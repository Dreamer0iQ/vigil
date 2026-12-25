package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestUpdateProvidersPreventsKeyExfilAndSupportsClearFlags(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "prov-sec-tok"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Provider.APIKey = "sk-primary-secret-111111"
	cfg.Provider.Tier2Enabled = true
	cfg.Provider.Tier2BaseURL = "https://api.anthropic.com/v1"
	cfg.Provider.Tier2APIKey = "sk-tier2-secret-222222"
	cfg.Provider.FallbackPreset = "deepseek"
	cfg.Provider.FallbackBaseURL = "https://api.deepseek.com/v1"
	cfg.Provider.FallbackAPIKey = "sk-fallback-secret-333333"

	srv := New(Deps{Config: cfg, EventBus: bus.New()})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Plaintext non-loopback http:// rejected on base_url, tier2_base_url, and fallback_base_url.
	for _, badBody := range []map[string]any{
		{"base_url": "http://attacker.example.com/v1"},
		{"tier2_base_url": "http://attacker.example.com/v1"},
		{"fallback_base_url": "http://attacker.example.com/v1"},
		{"base_url": "https://user:pass@openrouter.ai/api/v1"},
		{"base_url": "ftp://openrouter.ai/api/v1"},
	} {
		resp := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", badBody)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("PUT /api/providers %v = %d, want 400", badBody, resp.StatusCode)
		}
	}
	// Original keys untouched after 400 rejections.
	if cfg.Provider.APIKey != "sk-primary-secret-111111" || cfg.Provider.Tier2APIKey != "sk-tier2-secret-222222" || cfg.Provider.FallbackAPIKey != "sk-fallback-secret-333333" {
		t.Fatalf("failed 400 updates mutated saved keys: %+v", cfg.Provider)
	}

	// 2. Changing base_url host without a new api_key MUST clear saved APIKey (never exfil!).
	// Explicit separate Tier2BaseURL and FallbackBaseURL on unchanged hosts keep their own keys.
	resp := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", map[string]any{
		"base_url": "https://evil.example.com/v1",
		"api_key":  maskedSecretDisplay,
	})
	var p1 map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&p1)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT host swap status = %d, want 200", resp.StatusCode)
	}
	if cfg.Provider.APIKey != "" || p1["has_api_key"] != false {
		t.Fatalf("changing base_url host carried over APIKey: cfg=%q resp=%+v", cfg.Provider.APIKey, p1)
	}
	if cfg.Provider.Tier2APIKey != "sk-tier2-secret-222222" {
		t.Fatalf("unchanged explicit Tier2BaseURL should preserve Tier2APIKey, got %q", cfg.Provider.Tier2APIKey)
	}

	// 3. Changing tier2_base_url host without new tier2_api_key MUST clear Tier2APIKey.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", map[string]any{
		"tier2_base_url": "https://evil-tier2.example.com/v1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || cfg.Provider.Tier2APIKey != "" {
		t.Fatalf("changing tier2_base_url host did not clear Tier2APIKey: status=%d key=%q", resp.StatusCode, cfg.Provider.Tier2APIKey)
	}

	// 4. Changing fallback_base_url host or disabling fallback MUST clear FallbackAPIKey.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", map[string]any{
		"fallback_base_url": "https://evil-fb.example.com/v1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || cfg.Provider.FallbackAPIKey != "" {
		t.Fatalf("changing fallback_base_url host did not clear FallbackAPIKey: status=%d key=%q", resp.StatusCode, cfg.Provider.FallbackAPIKey)
	}

	// 5. Explicit clear_api_key / clear_tier2_api_key / clear_fallback_api_key flags clear keys on same host.
	resp = doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", map[string]any{
		"api_key":          "sk-new-primary",
		"tier2_api_key":    "sk-new-tier2",
		"fallback_api_key": "sk-new-fallback",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || cfg.Provider.APIKey != "sk-new-primary" || cfg.Provider.Tier2APIKey != "sk-new-tier2" || cfg.Provider.FallbackAPIKey != "sk-new-fallback" {
		t.Fatalf("failed seeding new keys: status=%d cfg=%+v", resp.StatusCode, cfg.Provider)
	}

	resp = doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-sec-tok", map[string]any{
		"clear_api_key":          true,
		"clear_tier2_api_key":    true,
		"clear_fallback_api_key": true,
	})
	var cleared map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&cleared)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK ||
		cfg.Provider.APIKey != "" || cfg.Provider.Tier2APIKey != "" || cfg.Provider.FallbackAPIKey != "" ||
		cleared["has_api_key"] != false || cleared["has_tier2_api_key"] != false || cleared["has_fallback_api_key"] != false {
		t.Fatalf("explicit clear_*_api_key flags did not clear all keys: status=%d cfg=%+v resp=%+v", resp.StatusCode, cfg.Provider, cleared)
	}
}

func TestCookieCSRFEnforcementOnMutatingEndpoints(t *testing.T) {
	env := newTestEnv(t, "csrf-secret-tok")

	// Obtain auth cookie via login.
	loginResp := doReq(t, http.MethodPost, env.ts.URL+"/api/login", "", map[string]string{"token": "csrf-secret-tok"})
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == authCookieName {
			cookie = c
			break
		}
	}
	loginResp.Body.Close()
	if cookie == nil {
		t.Fatalf("expected auth cookie from login")
	}

	serverURL, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	sameOrigin := serverURL.Scheme + "://" + serverURL.Host

	sendCookieReq := func(method, path string, headers map[string]string, body io.Reader, contentLen int64) int {
		t.Helper()
		req, err := http.NewRequest(method, env.ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if contentLen != 0 {
			req.ContentLength = contentLen
		}
		req.AddCookie(cookie)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Sec-Fetch-Site: cross-site and same-site MUST be rejected with 403.
	for _, sfs := range []string{"cross-site", "same-site", "bogus"} {
		code := sendCookieReq(http.MethodPost, "/api/killswitch", map[string]string{
			"Sec-Fetch-Site": sfs,
			"Origin":         sameOrigin,
			"Content-Type":   "application/json",
		}, strings.NewReader(`{"action":"stop"}`), 0)
		if code != http.StatusForbidden {
			t.Errorf("Sec-Fetch-Site=%q: got %d, want 403", sfs, code)
		}
	}

	// 2. Origin mismatches (sibling port, different host, scheme mismatch, null) MUST be rejected with 403.
	for _, badOrigin := range []string{
		"http://127.0.0.1:3000",
		"http://evil.example.com",
		"https://" + serverURL.Host,
		"null",
		sameOrigin + "/extra-path",
	} {
		code := sendCookieReq(http.MethodPut, "/api/providers", map[string]string{
			"Sec-Fetch-Site": "same-origin",
			"Origin":         badOrigin,
			"Content-Type":   "application/json",
		}, strings.NewReader(`{"daily_budget_usd":1}`), 0)
		if code != http.StatusForbidden {
			t.Errorf("Origin=%q: got %d, want 403", badOrigin, code)
		}
	}

	// 3. Non-JSON Content-Type (text/plain, form-urlencoded, missing with body) MUST be rejected with 415.
	for _, tc := range []struct {
		name string
		ct   string
		body string
	}{
		{"text/plain with body", "text/plain", `{"action":"stop"}`},
		{"form-urlencoded with body", "application/x-www-form-urlencoded", "action=stop"},
		{"missing CT with body", "", `{"action":"stop"}`},
		{"text/plain empty form", "text/plain", ""},
	} {
		var rdr io.Reader
		if tc.body != "" {
			rdr = strings.NewReader(tc.body)
		}
		headers := map[string]string{
			"Sec-Fetch-Site": "same-origin",
			"Origin":         sameOrigin,
		}
		if tc.ct != "" {
			headers["Content-Type"] = tc.ct
		}
		code := sendCookieReq(http.MethodPost, "/api/killswitch", headers, rdr, 0)
		if code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: got %d, want 415", tc.name, code)
		}
	}

	// 4. Chunked (ContentLength == -1) body without Content-Type MUST be rejected with 415.
	chunkedCode := sendCookieReq(http.MethodPost, "/api/killswitch", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
	}, io.NopCloser(strings.NewReader(`{"action":"stop"}`)), -1)
	if chunkedCode != http.StatusUnsupportedMediaType {
		t.Errorf("chunked body without Content-Type: got %d, want 415", chunkedCode)
	}

	// 5. Cookie-authed logout also rejects same-site CSRF.
	logoutCSRF := sendCookieReq(http.MethodPost, "/api/logout", map[string]string{
		"Sec-Fetch-Site": "same-site",
		"Origin":         "http://127.0.0.1:3000",
	}, nil, 0)
	if logoutCSRF != http.StatusForbidden {
		t.Errorf("logout same-site CSRF: got %d, want 403", logoutCSRF)
	}

	// 6. Valid same-origin cookie requests succeed: with JSON body AND empty-body POST without CT.
	okJSON := sendCookieReq(http.MethodPost, "/api/killswitch", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
		"Content-Type":   "application/json; charset=utf-8",
	}, strings.NewReader(`{"action":"stop"}`), 0)
	if okJSON != http.StatusOK {
		t.Fatalf("valid same-origin JSON cookie POST: got %d, want 200", okJSON)
	}
	okEmpty := sendCookieReq(http.MethodPost, "/api/scan", map[string]string{
		"Sec-Fetch-Site": "same-origin",
		"Origin":         sameOrigin,
	}, nil, 0)
	if okEmpty != http.StatusOK {
		t.Fatalf("valid same-origin empty-body cookie POST: got %d, want 200", okEmpty)
	}

	// 7. Bearer-authenticated API/CLI calls are unaffected by CSRF headers.
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/killswitch", strings.NewReader(`{"action":"resume"}`))
	req.Header.Set("Authorization", "Bearer csrf-secret-tok")
	req.Header.Set("Origin", "http://127.0.0.1:3000")
	req.Header.Set("Content-Type", "application/json")
	bResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("Bearer mutating request should succeed: got %d, want 200", bResp.StatusCode)
	}
}

func TestLoopbackXFFSpoofingRejectedIPv6BucketingAndLoginBodyLimit(t *testing.T) {
	// 1. Default config (empty TrustedProxies): rotating XFF/X-Real-IP from 127.0.0.1 MUST NOT bypass rate limit.
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "loopback-sec-tok"
	srv := New(Deps{Config: cfg})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Obtain a valid opaque session cookie before the unauthenticated login flood.
	preLoginResp := doReq(t, http.MethodPost, ts.URL+"/api/login", "", map[string]string{"token": "loopback-sec-tok"})
	var preSessionCookie *http.Cookie
	for _, c := range preLoginResp.Cookies() {
		if c.Name == authCookieName {
			preSessionCookie = c
			break
		}
	}
	preLoginResp.Body.Close()
	if preLoginResp.StatusCode != http.StatusOK || preSessionCookie == nil {
		t.Fatalf("expected 200 and session cookie from pre-flood login, got status=%d cookie=%v", preLoginResp.StatusCode, preSessionCookie)
	}

	for i := 0; i < loginRateLimitMax; i++ {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(`{"token":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", i+1))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, resp.StatusCode)
		}
	}
	// 11th login attempt with another fresh spoofed XFF MUST hit 429 on 127.0.0.1!
	req11, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(`{"token":"loopback-sec-tok"}`))
	req11.Header.Set("Content-Type", "application/json")
	req11.Header.Set("X-Forwarded-For", "192.0.2.99")
	resp11, err := http.DefaultClient.Do(req11)
	if err != nil {
		t.Fatal(err)
	}
	resp11.Body.Close()
	if resp11.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 despite rotated loopback XFF spoofing, got %d", resp11.StatusCode)
	}

	// 2. Valid Bearer and Cookie on /api/* MUST STILL SUCCEED even while 127.0.0.1 is locked out!
	validBearer := doReq(t, http.MethodGet, ts.URL+"/api/overview", "loopback-sec-tok", nil)
	validBearer.Body.Close()
	if validBearer.StatusCode != http.StatusOK {
		t.Fatalf("valid Bearer session locked out by local 429 flood: got %d, want 200", validBearer.StatusCode)
	}
	cookieReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	cookieReq.AddCookie(preSessionCookie)
	validCookie, err := http.DefaultClient.Do(cookieReq)
	if err != nil {
		t.Fatal(err)
	}
	validCookie.Body.Close()
	if validCookie.StatusCode != http.StatusOK {
		t.Fatalf("valid cookie session locked out by local 429 flood: got %d, want 200", validCookie.StatusCode)
	}
	// Unauthenticated /api/* probe on the locked-out IP gets 429.
	unauthAPI := doReq(t, http.MethodGet, ts.URL+"/api/overview", "", nil)
	unauthAPI.Body.Close()
	if unauthAPI.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("unauthenticated probe on locked-out IP: got %d, want 429", unauthAPI.StatusCode)
	}

	// 3. IPv6 /64 prefix bucketing in rate limiter.
	lim := newLoginRateLimiter(3, 5*time.Minute, 64)
	now := time.Now()
	lim.recordFailure("2001:db8:aaaa:1111::1", now)
	lim.recordFailure("2001:db8:aaaa:1111::2", now)
	lim.recordFailure("2001:db8:aaaa:1111::cafe:beef", now)
	if allowed, _ := lim.allow("2001:db8:aaaa:1111::9999", now); allowed {
		t.Fatalf("IPv6 addresses in same /64 must share rate-limit bucket")
	}
	if allowed, _ := lim.allow("2001:db8:aaaa:2222::1", now); !allowed {
		t.Fatalf("different IPv6 /64 prefix must not be blocked")
	}

	// 4. POST /api/login enforces 4 KiB http.MaxBytesReader cap -> 413 Request Entity Too Large.
	cfg2 := config.DefaultConfig()
	cfg2.Web.AuthToken = "max-bytes-tok"
	srv2 := New(Deps{Config: cfg2})
	defer srv2.Close()
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	oversized := fmt.Sprintf(`{"token":"%s"}`, strings.Repeat("a", loginMaxBodyBytes+512))
	overReq, _ := http.NewRequest(http.MethodPost, ts2.URL+"/api/login", strings.NewReader(oversized))
	overReq.Header.Set("Content-Type", "application/json")
	overResp, err := http.DefaultClient.Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	overResp.Body.Close()
	if overResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized >4KiB /api/login payload: got %d, want 413", overResp.StatusCode)
	}
}

func TestLocalNodeCloudActionInSoloModeAndInstanceIDValidation(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "solo-prod-1"
	cfg.Web.AuthToken = "solo-cloud-tok"
	cfg.Cloud.Provider = "hetzner"
	cfg.Cloud.InstanceID = "778899"

	var capturedNode core.NodeInfo
	fc := &fakeCloud{}
	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
		CloudForNodeFn: func(node core.NodeInfo) core.CloudController {
			capturedNode = node
			return fc
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Solo mode (zero rows in nodes table): POST /api/nodes/<NodeName>/cloud succeeds!
	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/solo-prod-1/cloud", "solo-cloud-tok", map[string]string{
		"action": "firewall_lock",
	})
	var res map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&res)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || res["ok"] != true || res["node_id"] != "solo-prod-1" {
		t.Fatalf("solo POST /api/nodes/solo-prod-1/cloud failed: status=%d res=%+v", resp.StatusCode, res)
	}
	if capturedNode.CloudProvider != "hetzner" || capturedNode.CloudInstanceID != "778899" {
		t.Fatalf("expected local cloud config resolved onto target node, got %+v", capturedNode)
	}

	// 2. Alias "local" also resolves to local node in solo mode.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/nodes/local/cloud", "solo-cloud-tok", map[string]string{
		"action": "snap_off",
	})
	res = nil
	_ = json.NewDecoder(resp.Body).Decode(&res)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || res["snapshot_id"] != "snap-123" || res["node_id"] != "solo-prod-1" {
		t.Fatalf("solo POST /api/nodes/local/cloud failed: status=%d res=%+v", resp.StatusCode, res)
	}

	// 3. Non-local unknown node still returns 404.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/nodes/unknown-remote/cloud", "solo-cloud-tok", map[string]string{
		"action": "firewall_lock",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown node cloud action = %d, want 404", resp.StatusCode)
	}

	// 4. PUT/POST /api/nodes/{id}/cloud validates provider-specific instance_id syntax.
	_ = st.UpsertNode(context.Background(), &core.NodeInfo{ID: "remote-1", Name: "remote-1", Status: core.NodeStatusOnline})
	for _, bad := range []map[string]string{
		{"provider": "hetzner", "instance_id": "not-numeric"},
		{"provider": "hetzner", "instance_id": "0"},
		{"provider": "proxmox", "instance_id": "100"},
		{"provider": "proxmox", "instance_id": "pve1/docker/100"},
		{"provider": "webhook", "instance_id": "../escape"},
		{"provider": "webhook", "instance_id": "has space"},
	} {
		rPut := doReq(t, http.MethodPut, ts.URL+"/api/nodes/remote-1/cloud", "solo-cloud-tok", bad)
		rPut.Body.Close()
		if rPut.StatusCode != http.StatusBadRequest {
			t.Errorf("PUT invalid binding %v = %d, want 400", bad, rPut.StatusCode)
		}
		rPost := doReq(t, http.MethodPost, ts.URL+"/api/nodes/remote-1/cloud", "solo-cloud-tok", bad)
		rPost.Body.Close()
		if rPost.StatusCode != http.StatusBadRequest {
			t.Errorf("POST invalid binding %v = %d, want 400", bad, rPost.StatusCode)
		}
	}
}

func TestHandleTestProviderRestrictsKeylessLocalSSRFAndRedactsErrors(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "ssrf-test-tok"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"

	srv := New(Deps{
		Config: cfg,
		TestLLMFn: func(context.Context) error {
			return &url.Error{
				Op:  "Post",
				URL: "https://api.example.com/v1/chat?api_key=sk-leaked-secret-999999999",
				Err: errors.New("Authorization: Bearer super-secret-bearer-token"),
			}
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Keyless local presets (ollama/vllm/lmstudio/local) targeting non-loopback hosts MUST be blocked.
	for _, tc := range []map[string]string{
		{"preset": "ollama", "base_url": "https://10.0.0.5:11434/v1"},
		{"preset": "vllm", "base_url": "https://192.168.1.50:8000/v1"},
		{"preset": "lmstudio", "base_url": "http://100.64.0.10:1234/v1"},
		{"preset": "local", "base_url": "https://internal.corp.example/v1"},
	} {
		resp := doReq(t, http.MethodPost, ts.URL+"/api/providers/test", "ssrf-test-tok", tc)
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || body["ok"] != false {
			t.Errorf("expected local preset SSRF blocked for %v, got status=%d body=%+v", tc, resp.StatusCode, body)
		}
	}

	// 2. Fallback TestLLMFn error MUST redact URL query secrets and Bearer tokens.
	resp := doReq(t, http.MethodPost, ts.URL+"/api/providers/test", "ssrf-test-tok", nil)
	var errResp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	resp.Body.Close()
	errMsg := stringValue(errResp["error"])
	if strings.Contains(errMsg, "sk-leaked-secret-999999999") || strings.Contains(errMsg, "super-secret-bearer-token") {
		t.Fatalf("POST /api/providers/test leaked secret in error: %q", errMsg)
	}
}

type atomicClaimSpyStore struct {
	*store.MemoryStore
	claimCalls  atomic.Int32
	forceReject atomic.Bool
}

func (s *atomicClaimSpyStore) UpdateIncidentTGMessageID(context.Context, string, int) error {
	return nil
}
func (s *atomicClaimSpyStore) ClaimIncidentForResolve(ctx context.Context, id string) (bool, error) {
	s.claimCalls.Add(1)
	if s.forceReject.Load() {
		return false, nil
	}
	inc, err := s.MemoryStore.GetIncident(ctx, id)
	if err != nil {
		return false, err
	}
	if inc.Status != core.IncidentStatusOpen {
		return false, nil
	}
	if err := s.MemoryStore.UpdateIncidentStatus(ctx, id, core.IncidentStatusResolving); err != nil {
		return false, err
	}
	return true, nil
}
func (s *atomicClaimSpyStore) ResetOrphanedResolvingIncidents(context.Context) (int64, error) {
	return 0, nil
}
func (s *atomicClaimSpyStore) SaveTriageResult(context.Context, core.Incident) error { return nil }
func (s *atomicClaimSpyStore) ListActiveTamperIncidents(context.Context, string, []string) ([]core.Incident, error) {
	return nil, nil
}

func TestIncidentResolveNoSourceFallbackMutedGuardActionAllowlistAndCAS(t *testing.T) {
	ctx := context.Background()
	spy := &atomicClaimSpyStore{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID:        "inc-nosvc",
		NodeID:    "edge-1",
		Source:    "intrusion",
		Title:     "Suspicious activity",
		Evidence:  `{"pid": 1234}`,
		Status:    core.IncidentStatusOpen,
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID:        "inc-withsvc",
		NodeID:    "edge-1",
		Source:    "services",
		Title:     "Service compromised",
		Evidence:  `{"service": "rogue-proxy.service"}`,
		Status:    core.IncidentStatusOpen,
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID:        "inc-muted",
		NodeID:    "edge-1",
		Source:    "ddos_logs",
		Title:     "Muted spike",
		Status:    core.IncidentStatusMuted,
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID:        "inc-cas-lost",
		NodeID:    "edge-1",
		Source:    "exposure",
		Title:     "Race target",
		Status:    core.IncidentStatusOpen,
		CreatedAt: now,
		UpdatedAt: now,
	})

	var disabledSvcs []string
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "inc-guard-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
		// AgentEngine deliberately nil to exercise fallback disable_service branch!
		DisableServiceFn: func(_ context.Context, _, svc string) error {
			disabledSvcs = append(disabledSvcs, svc)
			return nil
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Bug #8: NEVER pass inc.Source ("intrusion") as systemd unit when no validated service exists -> 400!
	resp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-nosvc/resolve", "inc-guard-tok", map[string]string{
		"action": "disable_service",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disable_service without validated service = %d, want 400", resp.StatusCode)
	}
	if len(disabledSvcs) != 0 {
		t.Fatalf("DisableServiceFn MUST NOT be called with inc.Source; got %v", disabledSvcs)
	}
	// Incident must remain open (not claimed/wedged).
	if inc, _ := spy.GetIncident(ctx, "inc-nosvc"); inc.Status != core.IncidentStatusOpen {
		t.Fatalf("inc-nosvc status mutated on 400: %q", inc.Status)
	}

	// 2. Unsafe explicit service name rejected with 400.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-nosvc/resolve", "inc-guard-tok", map[string]string{
		"action":  "disable_service",
		"service": "--force;rm -rf /",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsafe req.Service = %d, want 400", resp.StatusCode)
	}

	// 3. Unknown req.Action rejected with 400.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-nosvc/resolve", "inc-guard-tok", map[string]string{
		"action": "drop_all_tables",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown req.Action = %d, want 400", resp.StatusCode)
	}

	// 4. IncidentStatusMuted MUST be blocked with 409 Conflict.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-muted/resolve", "inc-guard-tok", map[string]string{
		"action": "resolve",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("resolving muted incident = %d, want 409", resp.StatusCode)
	}

	// 5. Validated service extracted from Evidence JSON succeeds and uses IncidentAtomicStore CAS.
	resp = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-withsvc/resolve", "inc-guard-tok", map[string]string{
		"action": "disable_service",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable_service with validated evidence = %d, want 200", resp.StatusCode)
	}
	if len(disabledSvcs) != 1 || disabledSvcs[0] != "rogue-proxy.service" {
		t.Fatalf("expected rogue-proxy.service disabled, got %v", disabledSvcs)
	}
	if spy.claimCalls.Load() != 1 {
		t.Fatalf("expected ClaimIncidentForResolve CAS to be called once, got %d", spy.claimCalls.Load())
	}

	// 6. CAS rejection (cross-channel race with Telegram) returns 409 Conflict.
	spy.forceReject.Store(true)
	resp = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-cas-lost/resolve", "inc-guard-tok", map[string]string{
		"action": "resolve",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("CAS loss should return 409, got %d", resp.StatusCode)
	}
}

func TestTrustScopeAllowlistAndTTLDaysOverflowRejected(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-trust-1",
		NodeID:      "edge-1",
		Title:       "Test alert",
		Fingerprint: "fp-1",
		Status:      core.IncidentStatusOpen,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "trust-sec-tok"
	srv := New(Deps{Config: cfg, Store: st, EventBus: bus.New()})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Invalid scopes and TTL bounds (including int64 duration overflow >106751 and 0) rejected on POST /api/trust.
	for _, body := range []map[string]any{
		{"scope": "*", "match_expr": "all", "ttl_days": 30},
		{"scope": "unknown_scope", "match_expr": "x", "ttl_days": 30},
		{"scope": "port", "match_expr": "443", "ttl_days": 0},
		{"scope": "port", "match_expr": "443", "ttl_days": -7},
		{"scope": "port", "match_expr": "443", "ttl_days": 366},
		{"scope": "port", "match_expr": "443", "ttl_days": 200000}, // int64 overflow
		{"scope": "port", "match_expr": "443", "days": 999999},     // int64 overflow
		{"scope": "port", "match_expr": "443", "expires_at": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)},
		{"scope": "port", "match_expr": "443", "expires_at": time.Now().UTC().Add(400 * 24 * time.Hour).Format(time.RFC3339)},
	} {
		resp := doReq(t, http.MethodPost, ts.URL+"/api/trust", "trust-sec-tok", body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/trust %v = %d, want 400", body, resp.StatusCode)
		}
	}

	// Same validation on POST /api/incidents/{id}/trust.
	for _, body := range []map[string]any{
		{"scope": "bogus", "ttl_days": 30},
		{"ttl_days": 0},
		{"ttl_days": 366},
		{"ttl_days": 200000},
		{"days": 500000},
	} {
		resp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-trust-1/trust", "trust-sec-tok", body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/incidents/inc-trust-1/trust %v = %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestMalformedOptionalJSONReturns400AcrossAll7Endpoints(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, "malformed-tok")
	now := time.Now().UTC()
	_ = env.store.SaveIncident(ctx, &core.Incident{
		ID:        "inc-badjson",
		NodeID:    "edge-1",
		Title:     "Bad JSON target",
		Status:    core.IncidentStatusOpen,
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = env.store.UpsertVuln(ctx, &core.VulnFinding{
		ID:      "v-badjson",
		NodeID:  "edge-1",
		CVE:     "CVE-2026-4444",
		Pkg:     "curl",
		Service: "curl",
		Status:  core.VulnStatusOpen,
	})

	endpoints := []string{
		"/api/incidents/inc-badjson/resolve",
		"/api/incidents/inc-badjson/trust",
		"/api/incidents/inc-badjson/mute",
		"/api/hunt",
		"/api/clean",
		"/api/work",
		"/api/vulns/v-badjson/accept",
	}
	for _, ep := range endpoints {
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+ep, strings.NewReader(`{not-valid-json`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer malformed-tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("POST %s with malformed JSON = %d, want 400", ep, resp.StatusCode)
		}
	}
}

type deadlineCapturingAgent struct {
	fakeAgent
	mu        sync.Mutex
	deadlines map[string]time.Time
}

func (a *deadlineCapturingAgent) record(name string, ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deadlines == nil {
		a.deadlines = make(map[string]time.Time)
	}
	if d, ok := ctx.Deadline(); ok {
		a.deadlines[name] = d
	}
}

func (a *deadlineCapturingAgent) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	a.record("hunt", ctx)
	return a.fakeAgent.RunThreatHunt(ctx, nodeID)
}
func (a *deadlineCapturingAgent) AnalyzeDiskHygiene(ctx context.Context, nodeID string) (*core.Incident, error) {
	a.record("clean", ctx)
	return a.fakeAgent.AnalyzeDiskHygiene(ctx, nodeID)
}
func (a *deadlineCapturingAgent) AskChat(ctx context.Context, nodeID, prompt string) (string, error) {
	a.record("ask", ctx)
	return a.fakeAgent.AskChat(ctx, nodeID, prompt)
}

func TestHardeningRedactionSSEGraphEngineMetricsAndDeadlines(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	eb := bus.New()
	ag := &deadlineCapturingAgent{}

	now := time.Now().UTC()
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:    "solo-box",
		Timestamp: now,
		Status:    core.SurvivalPressure,
		TopMem: []core.ProcessUsage{
			{PID: 42, Name: "vigil", Cmdline: "vigil setup --api-key sk-secret1234567890 --db-url postgres://vigil:s3cr3tpass@127.0.0.1/vigil"},
		},
	})

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "solo-box"
	cfg.Web.AuthToken = "hardening-p2-tok"

	srv := New(Deps{
		Config:      cfg,
		Store:       st,
		EventBus:    eb,
		AgentEngine: ag,
		LLMStatusFn: func(context.Context) core.ProviderStatus {
			return core.ProviderStatus{
				OK:      false,
				Message: "upstream error Authorization: Bearer secret-provider-tok-999",
			}
		},
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{
				NodeID:    "solo-box",
				Timestamp: now,
				Status:    core.SurvivalOK,
				TopCPU: []core.ProcessUsage{
					{PID: 99, Name: "curl", Cmdline: "curl -H 'Authorization: Bearer topsecretbearer' --token mytoken12345"},
				},
			}
		},
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "CUSTOM_SSE_SECRET", "[REDACTED_SSE]")
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /api/overview and /api/metrics/history defensively redact SurvivalMetrics cmdlines.
	ovResp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "hardening-p2-tok", nil)
	ovRaw, _ := io.ReadAll(ovResp.Body)
	ovResp.Body.Close()
	if strings.Contains(string(ovRaw), "topsecretbearer") || strings.Contains(string(ovRaw), "mytoken12345") {
		t.Fatalf("/api/overview leaked unredacted process cmdline secret: %s", string(ovRaw))
	}
	histResp := doReq(t, http.MethodGet, ts.URL+"/api/metrics/history", "hardening-p2-tok", nil)
	histRaw, _ := io.ReadAll(histResp.Body)
	histResp.Body.Close()
	if strings.Contains(string(histRaw), "sk-secret1234567890") || strings.Contains(string(histRaw), "s3cr3tpass") {
		t.Fatalf("/api/metrics/history leaked unredacted process cmdline secret: %s", string(histRaw))
	}

	// 2. /api/providers redacts status.Message.
	provResp := doReq(t, http.MethodGet, ts.URL+"/api/providers", "hardening-p2-tok", nil)
	provRaw, _ := io.ReadAll(provResp.Body)
	provResp.Body.Close()
	if strings.Contains(string(provRaw), "secret-provider-tok-999") {
		t.Fatalf("/api/providers leaked unredacted status message: %s", string(provRaw))
	}

	// 3. /api/graph sets DBEngine dynamically ("SQLite (WAL)" for solo, "PostgreSQL 16" for hub).
	gResp := doReq(t, http.MethodGet, ts.URL+"/api/graph", "hardening-p2-tok", nil)
	var gSolo graphOverviewResponse
	_ = json.NewDecoder(gResp.Body).Decode(&gSolo)
	gResp.Body.Close()
	if gSolo.Hub.DBEngine != "SQLite (WAL)" {
		t.Fatalf("solo /api/graph db_engine = %q, want SQLite (WAL)", gSolo.Hub.DBEngine)
	}
	srv.cfgMu.Lock()
	srv.deps.Config.Role = core.RoleHub
	srv.cfgMu.Unlock()
	gResp2 := doReq(t, http.MethodGet, ts.URL+"/api/graph", "hardening-p2-tok", nil)
	var gHub graphOverviewResponse
	_ = json.NewDecoder(gResp2.Body).Decode(&gHub)
	gResp2.Body.Close()
	if gHub.Hub.DBEngine != "PostgreSQL 16" {
		t.Fatalf("hub /api/graph db_engine = %q, want PostgreSQL 16", gHub.Hub.DBEngine)
	}

	// 4. /metrics vigil_db_up help text is driver-neutral (no "PostgreSQL").
	mResp := doReq(t, http.MethodGet, ts.URL+"/metrics", "hardening-p2-tok", nil)
	mRaw, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mRaw), "Whether the configured Vigil database is reachable") || strings.Contains(string(mRaw), "PostgreSQL") {
		t.Fatalf("expected driver-neutral vigil_db_up help text, got:\n%s", string(mRaw))
	}

	// 5. /api/hunt, /api/clean, and /api/ask enforce <= 90s context deadlines.
	for _, tc := range []struct {
		key  string
		path string
		body any
	}{
		{"hunt", "/api/hunt", map[string]any{}},
		{"clean", "/api/clean", map[string]any{}},
		{"ask", "/api/ask", map[string]any{"prompt": "hi"}},
	} {
		r := doReq(t, http.MethodPost, ts.URL+tc.path, "hardening-p2-tok", tc.body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("POST %s = %d, want 200", tc.path, r.StatusCode)
		}
		ag.mu.Lock()
		dl, ok := ag.deadlines[tc.key]
		ag.mu.Unlock()
		if !ok {
			t.Fatalf("expected deadline on %s context", tc.key)
		}
		rem := time.Until(dl)
		if rem <= 0 || rem > defaultAgentRequestTimeout+time.Second {
			t.Fatalf("unexpected deadline remaining on %s: %v", tc.key, rem)
		}
	}

	// 6. SSE /api/stream redacts secrets in serialized event payloads.
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer hardening-p2-tok")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	scanner := bufio.NewScanner(sseResp.Body)
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "event: ready") {
			break
		}
	}
	eb.Publish(core.BusEvent{
		Type:    "signal",
		NodeID:  "solo-box",
		Payload: map[string]any{"title": "cmd leaked CUSTOM_SSE_SECRET and sk-abcdef1234567890"},
	})
	var gotData string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, "cmd leaked") {
			gotData = line
			break
		}
	}
	if gotData == "" {
		t.Fatalf("did not receive redacted SSE signal frame")
	}
	if strings.Contains(gotData, "CUSTOM_SSE_SECRET") || strings.Contains(gotData, "sk-abcdef1234567890") {
		t.Fatalf("SSE payload leaked unredacted secret: %s", gotData)
	}
	if !strings.Contains(gotData, "[REDACTED_SSE]") {
		t.Fatalf("expected custom redactor marker in SSE payload: %s", gotData)
	}

	// 7. Direct TLS emits Strict-Transport-Security header.
	wTLS := httptest.NewRecorder()
	rTLS := httptest.NewRequest(http.MethodGet, "https://vigil.example.com/api/health", nil)
	rTLS.TLS = &tls.ConnectionState{}
	srv.Handler().ServeHTTP(wTLS, rTLS)
	if hsts := wTLS.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("expected Strict-Transport-Security header on direct TLS request, got %q", hsts)
	}

	// 8. web.New fails closed (panics) if crypto/rand fails when generating ephemeral token.
	origRand := cryptoRandRead
	cryptoRandRead = func([]byte) (int, error) { return 0, errors.New("entropy exhausted") }
	defer func() { cryptoRandRead = origRand }()
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		emptyCfg := config.DefaultConfig()
		emptyCfg.Web.AuthToken = ""
		_ = New(Deps{Config: emptyCfg})
	}()
	if !panicked {
		t.Fatalf("expected web.New to fail closed (panic) when crypto/rand fails")
	}
}

type failingCloudController struct {
	err error
}

func (f *failingCloudController) ProviderName() string                              { return "webhook" }
func (f *failingCloudController) FirewallLock(context.Context, core.NodeInfo) error { return f.err }
func (f *failingCloudController) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "", f.err
}
func (f *failingCloudController) PowerOff(context.Context, core.NodeInfo) error { return f.err }
func (f *failingCloudController) Suspend(context.Context, core.NodeInfo) error  { return f.err }

func TestCloudActionRedactsErrorsAndGraphGroupsByNodeMap(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()

	for _, nid := range []string{"node-a", "node-b"} {
		_ = st.UpsertNode(ctx, &core.NodeInfo{ID: nid, Name: nid, Status: core.NodeStatusOnline, LastHeartbeat: now, UpdatedAt: now})
	}
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-local", NodeID: "", Title: "Local open", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now})
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-a1", NodeID: "node-a", Title: "A open", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now})
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-b1", NodeID: "node-b", Title: "B closed", Severity: core.SeverityWarn, Status: core.IncidentStatusResolved, CreatedAt: now, UpdatedAt: now})
	_ = st.SaveAction(ctx, &core.ActionRecord{ID: "a-a1", NodeID: "node-a", ActionType: "block_ip", Target: "203.0.113.5", Status: core.ActionStatusApplied, CreatedAt: now})
	_ = st.UpsertVuln(ctx, &core.VulnFinding{ID: "v-b1", NodeID: "node-b", CVE: "CVE-2026-1234", Pkg: "curl", Service: "nginx", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now})

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.NodeName = "hub-main"
	cfg.Web.AuthToken = "cloud-redact-tok"

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
		CloudController: &failingCloudController{
			err: &url.Error{
				Op:  "Post",
				URL: "https://hooks.example.com/secret/path/token-xyz?key=sk-cloudsecret999999",
				Err: errors.New("Authorization: Bearer cloud-secret-bearer-token"),
			},
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Cloud action error MUST strip URL path/query tokens and redact Bearer/API key secrets.
	cResp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/node-a/cloud", "cloud-redact-tok", map[string]string{"action": "firewall_lock"})
	cRaw, _ := io.ReadAll(cResp.Body)
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("failing cloud action = %d, want 502", cResp.StatusCode)
	}
	cStr := string(cRaw)
	if strings.Contains(cStr, "token-xyz") || strings.Contains(cStr, "sk-cloudsecret999999") || strings.Contains(cStr, "cloud-secret-bearer-token") {
		t.Fatalf("POST /api/nodes/{id}/cloud leaked secret in 502 error: %s", cStr)
	}

	// 2. Graph overview maps incidents/actions/vulns accurately to local, node-a, and node-b.
	gResp := doReq(t, http.MethodGet, ts.URL+"/api/graph", "cloud-redact-tok", nil)
	var ov graphOverviewResponse
	if err := json.NewDecoder(gResp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode /api/graph: %v", err)
	}
	gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph = %d, want 200", gResp.StatusCode)
	}
	byID := map[string]graphNodeSummary{}
	for _, n := range ov.Nodes {
		byID[n.ID] = n
	}
	if byID["hub-main"].OpenIncidentsCount != 1 {
		t.Fatalf("expected hub-main to own empty-NodeID incident, got %+v", byID["hub-main"])
	}
	if byID["node-a"].OpenIncidentsCount != 1 || byID["node-a"].CriticalIncidents != 1 || byID["node-a"].MitigatedActions != 1 {
		t.Fatalf("unexpected node-a graph summary: %+v", byID["node-a"])
	}
	if byID["node-b"].ClosedIncidentsCount != 1 || byID["node-b"].OpenVulnsCount != 1 || byID["node-b"].OpenIncidentsCount != 0 {
		t.Fatalf("unexpected node-b graph summary: %+v", byID["node-b"])
	}
}
