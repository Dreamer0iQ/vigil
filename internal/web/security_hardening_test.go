package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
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

type deadlineCaptureWriter struct {
	*httptest.ResponseRecorder
	called   bool
	deadline time.Time
}

func (w *deadlineCaptureWriter) SetWriteDeadline(t time.Time) error {
	w.called = true
	w.deadline = t
	return nil
}

func TestPerRequestWriteDeadlinesMiddleware(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "deadline-tok"
	srv := New(Deps{Config: cfg})
	defer srv.Close()

	cases := []struct {
		method      string
		path        string
		wantCleared bool
		wantDur     time.Duration
	}{
		{method: http.MethodGet, path: "/api/stream", wantCleared: true},
		{method: http.MethodPost, path: "/api/ask", wantDur: longRunningWriteDeadline},
		{method: http.MethodPost, path: "/api/hunt", wantDur: longRunningWriteDeadline},
		{method: http.MethodPost, path: "/api/clean", wantDur: longRunningWriteDeadline},
		{method: http.MethodPost, path: "/api/vulns/scan", wantDur: longRunningWriteDeadline},
		{method: http.MethodPost, path: "/api/incidents/inc-42/resolve", wantDur: longRunningWriteDeadline},
		{method: http.MethodPost, path: "/api/nodes/node-1/cloud", wantDur: longRunningWriteDeadline},
		{method: http.MethodGet, path: "/api/overview", wantDur: defaultWriteDeadline},
		{method: http.MethodGet, path: "/api/health", wantDur: defaultWriteDeadline},
		{method: http.MethodPost, path: "/api/login", wantDur: defaultWriteDeadline},
		{method: http.MethodGet, path: "/api/incidents/inc-42", wantDur: defaultWriteDeadline},
		{method: http.MethodGet, path: "/api/incidents/resolve", wantDur: defaultWriteDeadline},
		{method: http.MethodGet, path: "/api/nodes/cloud", wantDur: defaultWriteDeadline},
		{method: http.MethodGet, path: "/", wantDur: defaultWriteDeadline},
	}

	for _, tc := range cases {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			before := time.Now()
			w := &deadlineCaptureWriter{ResponseRecorder: httptest.NewRecorder()}
			req := httptest.NewRequest(tc.method, tc.path, nil)
			// For /api/stream we do NOT authenticate so it returns 401 immediately after withWriteDeadline runs.
			srv.Handler().ServeHTTP(w, req)

			if !w.called {
				t.Fatalf("withWriteDeadline did not call SetWriteDeadline for %s %s", tc.method, tc.path)
			}
			if tc.wantCleared {
				if !w.deadline.IsZero() {
					t.Fatalf("%s %s write deadline = %v, want zero (cleared)", tc.method, tc.path, w.deadline)
				}
				return
			}
			rem := w.deadline.Sub(before)
			if rem < tc.wantDur-5*time.Second || rem > tc.wantDur+5*time.Second {
				t.Fatalf("%s %s write deadline offset = %v, want ~%v", tc.method, tc.path, rem, tc.wantDur)
			}
		})
	}
}

func TestBodilessCookieCSRFRejectedWithoutOriginSignals(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, "bodiless-csrf-tok")
	now := time.Now().UTC()
	if err := env.store.SaveIncident(ctx, &core.Incident{
		ID:        "inc-bodiless-csrf",
		NodeID:    "edge-1",
		Source:    "intrusion",
		Title:     "Suspicious cron job",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SaveTrustRule(ctx, &core.TrustRule{
		ID:        "tr-bodiless-csrf",
		Scope:     "port",
		MatchExpr: "443",
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	cookie := loginForCookie(t, env.ts.URL, "bodiless-csrf-tok")
	serverURL, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	sameOrigin := serverURL.Scheme + "://" + serverURL.Host

	sendBodiless := func(method, path string, headers map[string]string) int {
		t.Helper()
		req, err := http.NewRequest(method, env.ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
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

	// Adversarial: bodiless cookie POST /api/incidents/{id}/resolve with NO Origin,
	// NO Referer, NO Sec-Fetch-Site, and NO Content-Type MUST return 403 Forbidden.
	if code := sendBodiless(http.MethodPost, "/api/incidents/inc-bodiless-csrf/resolve", nil); code != http.StatusForbidden {
		t.Fatalf("bodiless cookie POST /api/incidents/{id}/resolve without headers = %d, want 403", code)
	}
	incAfter, err := env.store.GetIncident(ctx, "inc-bodiless-csrf")
	if err != nil || incAfter.Status != core.IncidentStatusOpen {
		t.Fatalf("incident mutated despite rejected bodiless CSRF: inc=%+v err=%v", incAfter, err)
	}

	// Adversarial: bodiless cookie DELETE and bodiless cookie logout without headers MUST also return 403.
	if code := sendBodiless(http.MethodDelete, "/api/trust/tr-bodiless-csrf", nil); code != http.StatusForbidden {
		t.Fatalf("bodiless cookie DELETE without headers = %d, want 403", code)
	}
	if code := sendBodiless(http.MethodPost, "/api/logout", nil); code != http.StatusForbidden {
		t.Fatalf("bodiless cookie POST /api/logout without headers = %d, want 403", code)
	}
	// Session MUST still be valid after rejected bodiless logout.
	checkReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	checkReq.AddCookie(cookie)
	checkResp, err := http.DefaultClient.Do(checkReq)
	if err != nil {
		t.Fatal(err)
	}
	checkResp.Body.Close()
	if checkResp.StatusCode != http.StatusOK {
		t.Fatalf("session revoked after rejected bodiless logout: status=%d", checkResp.StatusCode)
	}

	// Legitimate bodiless cookie mutations with ANY one valid signal succeed.
	if code := sendBodiless(http.MethodPost, "/api/scan", map[string]string{
		"Sec-Fetch-Site": "same-origin",
	}); code != http.StatusOK {
		t.Fatalf("bodiless cookie POST with Sec-Fetch-Site: same-origin = %d, want 200", code)
	}
	if code := sendBodiless(http.MethodPost, "/api/scan", map[string]string{
		"Origin": sameOrigin,
	}); code != http.StatusOK {
		t.Fatalf("bodiless cookie POST with matching Origin = %d, want 200", code)
	}
	if code := sendBodiless(http.MethodPost, "/api/scan", map[string]string{
		"Referer": sameOrigin + "/incidents",
	}); code != http.StatusOK {
		t.Fatalf("bodiless cookie POST with matching Referer = %d, want 200", code)
	}
	if code := sendBodiless(http.MethodPost, "/api/incidents/inc-bodiless-csrf/resolve", map[string]string{
		"Content-Type": "application/json",
	}); code != http.StatusOK {
		t.Fatalf("bodiless cookie POST with Content-Type: application/json = %d, want 200", code)
	}

	// Bearer-authenticated bodiless POST without CSRF headers remains allowed.
	bResp := doReq(t, http.MethodPost, env.ts.URL+"/api/scan", "bodiless-csrf-tok", nil)
	bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("Bearer bodiless POST without headers = %d, want 200", bResp.StatusCode)
	}
}

type countingMetricsCacheStore struct {
	*store.MemoryStore
	pingCalls          atomic.Int32
	countIncCalls      atomic.Int32
	countVulnsCalls    atomic.Int32
	dailySpendCalls    atomic.Int32
	latestMetricsCalls atomic.Int32
	pingStarted        chan struct{}
	pingGate           chan struct{}
}

func (s *countingMetricsCacheStore) Ping(ctx context.Context) error {
	s.pingCalls.Add(1)
	if s.pingStarted != nil {
		select {
		case s.pingStarted <- struct{}{}:
		default:
		}
	}
	if s.pingGate != nil {
		select {
		case <-s.pingGate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.MemoryStore.Ping(ctx)
}

func (s *countingMetricsCacheStore) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	s.countIncCalls.Add(1)
	return s.MemoryStore.CountIncidentsByStatus(ctx)
}

func (s *countingMetricsCacheStore) CountOpenVulnsBySeverity(ctx context.Context) (map[string]int, error) {
	s.countVulnsCalls.Add(1)
	return s.MemoryStore.CountOpenVulnsBySeverity(ctx)
}

func (s *countingMetricsCacheStore) GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error) {
	s.dailySpendCalls.Add(1)
	return s.MemoryStore.GetDailySpend(ctx, date)
}

func (s *countingMetricsCacheStore) LatestMetricsAllNodes(ctx context.Context) (map[string]core.SurvivalMetrics, error) {
	s.latestMetricsCalls.Add(1)
	return s.MemoryStore.LatestMetricsAllNodes(ctx)
}

func TestMetricsResponseCache5sCoalescingAndExpiry(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	defer mem.Close()
	now := time.Now().UTC()
	_ = mem.UpsertNode(ctx, &core.NodeInfo{
		ID: "node-m1", Name: "node-m1", Status: core.NodeStatusOnline, LastHeartbeat: now, UpdatedAt: now,
	})
	_ = mem.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID: "node-m1", Timestamp: now, CPUPct: 17.5, MemTotalBytes: 1000, MemAvailBytes: 500, DiskPct: 33.0,
	})

	cs := &countingMetricsCacheStore{
		MemoryStore: mem,
		pingStarted: make(chan struct{}, 1),
		pingGate:    make(chan struct{}),
	}
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "metrics-cache-tok"
	cfg.Web.MetricsPublic = true
	cfg.Web.TrustedProxies = []string{"127.0.0.1"}

	srv := New(Deps{
		Config: cfg,
		Store:  cs,
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{CPUPct: 11.0, MemTotalBytes: 2048, MemAvailBytes: 1024, DiskPct: 22.0}
		},
	})
	defer srv.Close()
	if srv.metricsCacheTTL != 5*time.Second {
		t.Fatalf("default metricsCacheTTL = %v, want 5s", srv.metricsCacheTTL)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	scrapeFrom := func(ip string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Forwarded-For", ip)
		return http.DefaultClient.Do(req)
	}

	// 1. Fire 12 concurrent public /metrics scrapes from distinct scraper IPs while the first
	// render is in flight. Singleflight MUST coalesce all 12 into exactly ONE DB query cycle.
	const concurrency = 12
	var wg sync.WaitGroup
	bodies := make([]string, concurrency)
	codes := make([]int, concurrency)
	wg.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		i := i
		go func() {
			defer wg.Done()
			resp, err := scrapeFrom(fmt.Sprintf("198.51.100.%d", i+1))
			if err != nil {
				t.Errorf("GET /metrics #%d: %v", i, err)
				return
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			codes[i] = resp.StatusCode
			bodies[i] = string(raw)
		}()
	}

	select {
	case <-cs.pingStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for initial /metrics Ping")
	}
	// Give remaining goroutines time to join the singleflight waiter queue.
	time.Sleep(40 * time.Millisecond)
	close(cs.pingGate)
	wg.Wait()

	for i := 0; i < concurrency; i++ {
		if codes[i] != http.StatusOK || !strings.Contains(bodies[i], "vigil_db_up 1") {
			t.Fatalf("concurrent scrape #%d status=%d body=%q", i, codes[i], bodies[i])
		}
		if bodies[i] != bodies[0] {
			t.Fatalf("concurrent scrape #%d payload mismatch", i)
		}
	}

	// 2. Rapid sequential scrapes within 5s window MUST serve from cache (still 1 DB query each).
	for i := 0; i < 10; i++ {
		resp, err := scrapeFrom(fmt.Sprintf("198.51.100.%d", 50+i))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "vigil_up 1") {
			t.Fatalf("cached scrape #%d status=%d", i, resp.StatusCode)
		}
	}

	if got := cs.pingCalls.Load(); got != 1 {
		t.Fatalf("Ping calls = %d across 22 scrapes within 5s cache, want 1", got)
	}
	if got := cs.countIncCalls.Load(); got != 1 {
		t.Fatalf("CountIncidentsByStatus calls = %d, want 1", got)
	}
	if got := cs.countVulnsCalls.Load(); got != 1 {
		t.Fatalf("CountOpenVulnsBySeverity calls = %d, want 1", got)
	}
	if got := cs.dailySpendCalls.Load(); got != 1 {
		t.Fatalf("GetDailySpend calls = %d, want 1", got)
	}
	if got := cs.latestMetricsCalls.Load(); got != 1 {
		t.Fatalf("LatestMetricsAllNodes calls = %d, want 1", got)
	}

	// 3. After TTL expires, next scrape refreshes cleanly.
	srv.metricsCacheMu.Lock()
	srv.metricsCacheTTL = 25 * time.Millisecond
	srv.metricsCacheAt = time.Now().Add(-50 * time.Millisecond)
	srv.metricsCacheMu.Unlock()

	resp, err := scrapeFrom("198.51.100.200")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-expiry scrape status = %d, want 200", resp.StatusCode)
	}
	if got := cs.pingCalls.Load(); got != 2 {
		t.Fatalf("Ping calls after TTL expiry = %d, want 2", got)
	}
}

func TestPublicMetricsRateLimiterPerIPAndAuthBypass(t *testing.T) {
	t.Run("token_bucket_refill_ipv6_and_bounded_map", func(t *testing.T) {
		lim := newMetricsRateLimiter(12, 5, 8)
		t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

		// Burst of 5 succeeds, 6th is rejected with ~5s Retry-After.
		for i := 0; i < 5; i++ {
			if ok, _ := lim.allow("203.0.113.10", t0); !ok {
				t.Fatalf("burst request #%d unexpectedly denied", i+1)
			}
		}
		if ok, retry := lim.allow("203.0.113.10", t0); ok || retry < 4*time.Second {
			t.Fatalf("6th request: ok=%v retry=%v, want denied with ~5s retry", ok, retry)
		}

		// After 5 seconds, 1 token refills.
		if ok, _ := lim.allow("203.0.113.10", t0.Add(5*time.Second)); !ok {
			t.Fatal("expected 1 refilled token after 5s")
		}
		if ok, _ := lim.allow("203.0.113.10", t0.Add(5*time.Second)); ok {
			t.Fatal("expected immediate follow-up to be denied")
		}

		// IPv6 addresses in the same /64 share one bucket.
		for i := 0; i < 5; i++ {
			if ok, _ := lim.allow(fmt.Sprintf("2001:db8:1:2::%x", i+1), t0); !ok {
				t.Fatalf("IPv6 /64 burst #%d unexpectedly denied", i+1)
			}
		}
		if ok, _ := lim.allow("2001:db8:1:2::9999", t0); ok {
			t.Fatal("IPv6 /64 rotation bypassed per-IP rate limit")
		}

		// Map stays strictly bounded at maxEntries under IP flood.
		for i := 0; i < 64; i++ {
			lim.allow(fmt.Sprintf("198.51.100.%d", i+1), t0.Add(time.Duration(i)*time.Millisecond))
		}
		lim.mu.Lock()
		size := len(lim.entries)
		lim.mu.Unlock()
		if size > 8 {
			t.Fatalf("metricsRateLimiter map size = %d, exceeds maxEntries=8", size)
		}
	})

	t.Run("http_public_metrics_429_and_authenticated_bypass", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "metrics-rl-tok"
		cfg.Web.MetricsPublic = true
		cfg.Web.TrustedProxies = []string{"127.0.0.1"}

		srv := New(Deps{
			Config: cfg,
			Store:  store.NewMemoryStore(),
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		doMetrics := func(ip, bearer string, cookie *http.Cookie) *http.Response {
			req, err := http.NewRequest(http.MethodGet, ts.URL+"/metrics", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Forwarded-For", ip)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			if cookie != nil {
				req.AddCookie(cookie)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp
		}

		// First 5 unauthenticated scrapes from abusive IP succeed (burst=5).
		for i := 0; i < 5; i++ {
			resp := doMetrics("203.0.113.55", "", nil)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("unauth scrape #%d status = %d, want 200", i+1, resp.StatusCode)
			}
		}

		// 6th unauthenticated scrape from same IP MUST return 429 + Retry-After.
		resp429 := doMetrics("203.0.113.55", "", nil)
		resp429.Body.Close()
		if resp429.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("6th unauth scrape status = %d, want 429", resp429.StatusCode)
		}
		ra := strings.TrimSpace(resp429.Header.Get("Retry-After"))
		raSecs, err := strconv.Atoi(ra)
		if err != nil || raSecs < 1 {
			t.Fatalf("expected positive integer Retry-After header on 429, got %q", ra)
		}

		// Different unauthenticated IP is unaffected.
		respOther := doMetrics("203.0.113.99", "", nil)
		respOther.Body.Close()
		if respOther.StatusCode != http.StatusOK {
			t.Fatalf("other IP scrape status = %d, want 200", respOther.StatusCode)
		}

		// Authenticated Bearer request from the SAME rate-limited IP stays unaffected.
		respBearer := doMetrics("203.0.113.55", "metrics-rl-tok", nil)
		respBearer.Body.Close()
		if respBearer.StatusCode != http.StatusOK {
			t.Fatalf("authenticated Bearer scrape from limited IP status = %d, want 200", respBearer.StatusCode)
		}

		// Authenticated session cookie from the SAME rate-limited IP stays unaffected.
		cookie := loginForCookie(t, ts.URL, "metrics-rl-tok")
		respCookie := doMetrics("203.0.113.55", "", cookie)
		respCookie.Body.Close()
		if respCookie.StatusCode != http.StatusOK {
			t.Fatalf("authenticated cookie scrape from limited IP status = %d, want 200", respCookie.StatusCode)
		}
	})
}

func TestMetricsExposesPerNodeResourceGauges(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()

	// Enroll two nodes and persist their metrics_history snapshots.
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-eu-1",
		Name:          "edge-eu-1",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-us-2",
		Name:          "edge-us-2",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// Older sample for edge-eu-1 (must be superseded by newer sample).
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:        "edge-eu-1",
		Timestamp:     time.Now().UTC().Add(-2 * time.Minute),
		CPUPct:        10.0,
		MemTotalBytes: 1000,
		MemAvailBytes: 900,
		DiskPct:       20.0,
	})
	// Latest sample for edge-eu-1: CPU 42.50%, Mem used 75.00% (250 avail / 1000 total), Disk 61.25%.
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:        "edge-eu-1",
		Timestamp:     time.Now().UTC().Add(-10 * time.Second),
		CPUPct:        42.50,
		MemTotalBytes: 1000,
		MemAvailBytes: 250,
		DiskPct:       61.25,
	})
	// Latest sample for edge-us-2: CPU 88.10%, Mem used 50.00%, Disk 77.80%.
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:        "edge-us-2",
		Timestamp:     time.Now().UTC().Add(-5 * time.Second),
		CPUPct:        88.10,
		MemTotalBytes: 2000,
		MemAvailBytes: 1000,
		DiskPct:       77.80,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "node-metrics-tok"
	srv := New(Deps{
		Config: cfg,
		Store:  st,
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{
				CPUPct:        15.0,
				MemTotalBytes: 4000,
				MemAvailBytes: 3000,
				DiskPct:       33.3,
			}
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/metrics", "node-metrics-tok", nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", resp.StatusCode)
	}
	body := string(raw)

	wants := []string{
		"vigil_cpu_pct 15.00",
		"vigil_disk_pct 33.30",
		"# TYPE vigil_node_cpu_percent gauge",
		`vigil_node_cpu_percent{node="edge-eu-1"} 42.50`,
		`vigil_node_cpu_percent{node="edge-us-2"} 88.10`,
		"# TYPE vigil_node_mem_percent gauge",
		`vigil_node_mem_percent{node="edge-eu-1"} 75.00`,
		`vigil_node_mem_percent{node="edge-us-2"} 50.00`,
		"# TYPE vigil_node_disk_percent gauge",
		`vigil_node_disk_percent{node="edge-eu-1"} 61.25`,
		`vigil_node_disk_percent{node="edge-us-2"} 77.80`,
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\nfull output:\n%s", want, body)
		}
	}
}

type scopeCapturingAgent struct {
	fakeAgent
	mu       sync.Mutex
	ctxReprs []string
}

func (a *scopeCapturingAgent) AskChat(ctx context.Context, _ string, prompt string) (string, error) {
	a.mu.Lock()
	a.ctxReprs = append(a.ctxReprs, fmt.Sprintf("%v", ctx))
	a.mu.Unlock()
	return "ok:" + prompt, nil
}

func TestAskDerivesOperatorSessionChatScope(t *testing.T) {
	const secretTok = "super-secret-web-token-999"
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = secretTok
	cfg.Web.TrustedProxies = []string{"127.0.0.1", "::1"}
	ag := &scopeCapturingAgent{}
	srv := New(Deps{
		Config:      cfg,
		AgentEngine: ag,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	sessionCookie := srv.issueSessionCookieForTest(t)

	// Request 1: Bearer token from IP A.
	sendAsk := func(useCookie bool, xff string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/ask", bytes.NewBufferString(`{"node_id":"hub","prompt":"status?"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		if useCookie {
			req.AddCookie(sessionCookie)
		} else {
			req.Header.Set("Authorization", "Bearer "+secretTok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /api/ask status=%d body=%s", resp.StatusCode, string(b))
		}
		ag.mu.Lock()
		defer ag.mu.Unlock()
		return ag.ctxReprs[len(ag.ctxReprs)-1]
	}

	// Verify unit helper determinism and distinctness behind trusted proxy.
	rBearerA1 := httptest.NewRequest(http.MethodPost, "/api/ask", nil)
	rBearerA1.RemoteAddr = "127.0.0.1:1234"
	rBearerA1.Header.Set("Authorization", "Bearer "+secretTok)
	rBearerA1.Header.Set("X-Forwarded-For", "203.0.113.10")

	rBearerA2 := httptest.NewRequest(http.MethodPost, "/api/ask", nil)
	rBearerA2.RemoteAddr = "127.0.0.1:5678"
	rBearerA2.Header.Set("Authorization", "Bearer "+secretTok)
	rBearerA2.Header.Set("X-Forwarded-For", "203.0.113.10")

	rCookieA := httptest.NewRequest(http.MethodPost, "/api/ask", nil)
	rCookieA.RemoteAddr = "127.0.0.1:1234"
	rCookieA.AddCookie(sessionCookie)
	rCookieA.Header.Set("X-Forwarded-For", "203.0.113.10")

	rCookieB := httptest.NewRequest(http.MethodPost, "/api/ask", nil)
	rCookieB.RemoteAddr = "127.0.0.1:1234"
	rCookieB.AddCookie(sessionCookie)
	rCookieB.Header.Set("X-Forwarded-For", "203.0.113.20")

	scopeBearerA1 := srv.webChatScope(rBearerA1)
	scopeBearerA2 := srv.webChatScope(rBearerA2)
	scopeCookieA := srv.webChatScope(rCookieA)
	scopeCookieB := srv.webChatScope(rCookieB)

	if scopeBearerA1 != scopeBearerA2 {
		t.Fatalf("same operator should get stable scope: %q != %q", scopeBearerA1, scopeBearerA2)
	}
	if !strings.HasPrefix(scopeBearerA1, "web:") || len(scopeBearerA1) != len("web:")+16 {
		t.Fatalf("unexpected scope format: %q", scopeBearerA1)
	}
	if strings.Contains(scopeBearerA1, secretTok) || strings.Contains(scopeCookieA, secretTok) || strings.Contains(scopeCookieA, sessionCookie.Value) {
		t.Fatalf("raw auth token or session id leaked into chat scope")
	}
	if scopeBearerA1 == scopeCookieA {
		t.Fatalf("bearer and cookie sessions should have distinct scopes")
	}
	if scopeCookieA == scopeCookieB {
		t.Fatalf("different operator IPs should have distinct scopes")
	}

	// Verify handleAsk actually attaches the scope to AskChat's context.
	ctxBearer := sendAsk(false, "203.0.113.10")
	ctxCookie := sendAsk(true, "203.0.113.20")
	if !strings.Contains(ctxBearer, scopeBearerA1) {
		t.Fatalf("AskChat context missing bearer scope %q: %s", scopeBearerA1, ctxBearer)
	}
	if !strings.Contains(ctxCookie, scopeCookieB) {
		t.Fatalf("AskChat context missing cookie scope %q: %s", scopeCookieB, ctxCookie)
	}
	if strings.Contains(ctxBearer, secretTok) || strings.Contains(ctxCookie, secretTok) || strings.Contains(ctxCookie, sessionCookie.Value) {
		t.Fatalf("AskChat context leaked raw auth token or session id")
	}
}

type spyMetricsStore struct {
	*store.MemoryStore
	pingErr               error
	pingCalls             atomic.Int32
	listIncidentsCalls    atomic.Int32
	countByStatusCalls    atomic.Int32
	listVulnsCalls        atomic.Int32
	countOpenVulnsCalls   atomic.Int32
	listMetricsCalls      atomic.Int32
	latestMetricsAllCalls atomic.Int32
}

func (s *spyMetricsStore) Ping(ctx context.Context) error {
	s.pingCalls.Add(1)
	if s.pingErr != nil {
		return s.pingErr
	}
	return s.MemoryStore.Ping(ctx)
}

func (s *spyMetricsStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	s.listIncidentsCalls.Add(1)
	return s.MemoryStore.ListIncidents(ctx, filter)
}

func (s *spyMetricsStore) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	s.countByStatusCalls.Add(1)
	return s.MemoryStore.CountIncidentsByStatus(ctx)
}

func (s *spyMetricsStore) ListVulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	s.listVulnsCalls.Add(1)
	return s.MemoryStore.ListVulns(ctx, nodeID, status)
}

func (s *spyMetricsStore) CountOpenVulnsBySeverity(ctx context.Context) (map[string]int, error) {
	s.countOpenVulnsCalls.Add(1)
	return s.MemoryStore.CountOpenVulnsBySeverity(ctx)
}

func (s *spyMetricsStore) ListMetrics(ctx context.Context, nodeID string, since time.Time, limit int) ([]core.SurvivalMetrics, error) {
	s.listMetricsCalls.Add(1)
	return s.MemoryStore.ListMetrics(ctx, nodeID, since, limit)
}

func (s *spyMetricsStore) LatestMetricsAllNodes(ctx context.Context) (map[string]core.SurvivalMetrics, error) {
	s.latestMetricsAllCalls.Add(1)
	return s.MemoryStore.LatestMetricsAllNodes(ctx)
}

func TestHealthEndpointPingsStoreAndReturns503OnDBError(t *testing.T) {
	spy := &spyMetricsStore{MemoryStore: store.NewMemoryStore()}
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "health-tok"
	srv := New(Deps{Config: cfg, Store: spy})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Healthy DB -> 200 {"ok":true}, and rapid flood hits the 2s cache (single Store.Ping).
	for i := 0; i < 10; i++ {
		resp, err := http.Get(ts.URL + "/api/health")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("healthy /api/health #%d = %d (%s), want 200", i, resp.StatusCode, string(body))
		}
		var okPayload map[string]any
		if err := json.Unmarshal(body, &okPayload); err != nil {
			t.Fatalf("unmarshal ok health: %v", err)
		}
		if okPayload["ok"] != true {
			t.Fatalf("expected ok=true, got %v", okPayload)
		}
	}
	if got := spy.pingCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Store.Ping across 10 rapid /api/health requests (2s cache), got %d", got)
	}

	// Expire the 2s cache and simulate unreachable DB -> 503 {"ok":false,"db":"unreachable"}.
	spy.pingErr = errors.New("connection refused")
	srv.healthPingMu.Lock()
	srv.healthPingAt = time.Time{}
	srv.healthPingMu.Unlock()

	resp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy /api/health = %d (%s), want 503", resp.StatusCode, string(body))
	}
	var errPayload map[string]any
	if err := json.Unmarshal(body, &errPayload); err != nil {
		t.Fatalf("unmarshal unhealthy health: %v", err)
	}
	if errPayload["ok"] != false || errPayload["db"] != "unreachable" {
		t.Fatalf("unexpected 503 payload: %v", errPayload)
	}
}

func TestMetricsDBUpAndNoNPlusOneOrFullRowIncidentFetch(t *testing.T) {
	ctx := context.Background()
	spy := &spyMetricsStore{MemoryStore: store.NewMemoryStore()}

	_ = spy.SaveIncident(ctx, &core.Incident{
		ID: "inc-open-1", NodeID: "edge-1", Status: core.IncidentStatusOpen, Title: "Open 1",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID: "inc-res-1", NodeID: "edge-1", Status: core.IncidentStatusResolving, Title: "Resolving 1",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID: "inc-closed-1", NodeID: "edge-1", Status: core.IncidentStatusResolved, Title: "Closed 1",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})

	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-kev", NodeID: "edge-1", CVE: "CVE-2026-0001", KEV: true, CVSS: 9.8, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-exp", NodeID: "edge-1", CVE: "CVE-2026-0002", Exposed: true, CVSS: 5.5, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-low", NodeID: "edge-1", CVE: "CVE-2026-0003", CVSS: 3.1, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-fixed", NodeID: "edge-1", CVE: "CVE-2026-0004", KEV: true, CVSS: 9.0, Status: core.VulnStatusFixed,
	})

	for _, id := range []string{"edge-1", "edge-2", "edge-3"} {
		_ = spy.UpsertNode(ctx, &core.NodeInfo{
			ID: id, Name: id, Status: core.NodeStatusOnline, LastHeartbeat: time.Now().UTC(),
		})
		_ = spy.SaveMetrics(ctx, &core.SurvivalMetrics{
			NodeID: id, Timestamp: time.Now().UTC(), CPUPct: 25.0,
			MemTotalBytes: 1000, MemAvailBytes: 400, DiskPct: 55.0,
		})
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "metrics-r4-tok"
	srv := New(Deps{
		Config: cfg,
		Store:  spy,
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{CPUPct: 12.5, MemTotalBytes: 1000, MemAvailBytes: 500, DiskPct: 40.0}
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/metrics", "metrics-r4-tok", nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200", resp.StatusCode)
	}
	text := string(raw)
	for _, want := range []string{
		"vigil_up 1",
		"vigil_db_up 1",
		"vigil_incidents_open 2",
		"vigil_vulns_open 3",
		"vigil_vulns_kev 1",
		"vigil_vulns_actionable 2",
		`vigil_node_cpu_percent{node="edge-1"} 25.00`,
		`vigil_node_cpu_percent{node="edge-2"} 25.00`,
		`vigil_node_cpu_percent{node="edge-3"} 25.00`,
		`vigil_node_mem_percent{node="edge-1"} 60.00`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("GET /metrics missing %q:\n%s", want, text)
		}
	}

	if got := spy.listIncidentsCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ListIncidents full-row calls during /metrics scrape, got %d", got)
	}
	if got := spy.countByStatusCalls.Load(); got != 1 {
		t.Fatalf("expected 1 CountIncidentsByStatus call, got %d", got)
	}
	if got := spy.listVulnsCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ListVulns full-row calls during /metrics scrape, got %d", got)
	}
	if got := spy.countOpenVulnsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 CountOpenVulnsBySeverity call, got %d", got)
	}
	if got := spy.listMetricsCalls.Load(); got != 0 {
		t.Fatalf("expected 0 per-node ListMetrics N+1 calls during /metrics scrape, got %d", got)
	}
	if got := spy.latestMetricsAllCalls.Load(); got != 1 {
		t.Fatalf("expected 1 LatestMetricsAllNodes call, got %d", got)
	}

	// Simulate unreachable Postgres: expire the 5s /metrics cache, then verify vigil_db_up 0 and vigil_up 0.
	spy.pingErr = errors.New("postgres down")
	srv.metricsCacheMu.Lock()
	srv.metricsCacheAt = time.Time{}
	srv.metricsCacheMu.Unlock()
	resp = doReq(t, http.MethodGet, ts.URL+"/metrics", "metrics-r4-tok", nil)
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics (db down) = %d, want 200", resp.StatusCode)
	}
	text = string(raw)
	if !strings.Contains(text, "vigil_db_up 0") || !strings.Contains(text, "vigil_up 0") {
		t.Fatalf("expected vigil_db_up 0 and vigil_up 0 when DB is unreachable, got:\n%s", text)
	}
}

func TestEmbeddedStaticServesSplitChunksAndCSS(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "static-chunk-tok"
	srv := New(Deps{Config: cfg})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	entries, err := fs.ReadDir(srv.staticSub, ".")
	if err != nil {
		t.Fatalf("read embedded static dir: %v", err)
	}

	var foundAppJS, foundAppCSS, foundGraphChunk, foundXYFlowChunk bool
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		switch {
		case name == "app.js":
			foundAppJS = true
		case name == "app.css":
			foundAppCSS = true
		case strings.HasPrefix(name, "chunk-") && strings.Contains(name, "GraphView") && strings.HasSuffix(name, ".js"):
			foundGraphChunk = true
		case strings.HasPrefix(name, "chunk-") && strings.Contains(name, "xyflow") && strings.HasSuffix(name, ".js"):
			foundXYFlowChunk = true
		}

		if strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css") {
			resp, err := http.Get(ts.URL + "/static/" + name)
			if err != nil {
				t.Fatalf("GET /static/%s: %v", name, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /static/%s = %d, want 200", name, resp.StatusCode)
			}
			if len(body) == 0 {
				t.Fatalf("GET /static/%s returned empty body", name)
			}
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.HasSuffix(name, ".js") && !strings.Contains(ct, "javascript") {
				t.Fatalf("GET /static/%s Content-Type = %q, want javascript", name, ct)
			}
			if strings.HasSuffix(name, ".css") && !strings.Contains(ct, "text/css") {
				t.Fatalf("GET /static/%s Content-Type = %q, want text/css", name, ct)
			}
		}
	}

	if !foundAppJS || !foundAppCSS {
		t.Fatalf("missing base assets: app.js=%v app.css=%v", foundAppJS, foundAppCSS)
	}
	if !foundGraphChunk || !foundXYFlowChunk {
		t.Fatalf("expected split lazy chunks in embedded static FS: graph=%v xyflow=%v", foundGraphChunk, foundXYFlowChunk)
	}
}

func TestOverviewUsesCountOpenVulnsBySeverityWithoutListVulns(t *testing.T) {
	ctx := context.Background()
	spy := &spyMetricsStore{MemoryStore: store.NewMemoryStore()}
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-kev", NodeID: "edge-1", CVE: "CVE-2026-1001", KEV: true, CVSS: 9.1, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-med", NodeID: "edge-1", CVE: "CVE-2026-1002", CVSS: 5.0, Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "ov-acc", NodeID: "edge-1", CVE: "CVE-2026-1003", KEV: true, CVSS: 9.8, Status: core.VulnStatusAccepted,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "overview-r5-tok"
	srv := New(Deps{Config: cfg, Store: spy})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "overview-r5-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if payload["open_vulns"] != float64(2) || payload["kev_vulns"] != float64(1) || payload["actionable_vulns"] != float64(1) {
		t.Fatalf("unexpected overview vuln counts: open=%v kev=%v actionable=%v",
			payload["open_vulns"], payload["kev_vulns"], payload["actionable_vulns"])
	}
	if got := spy.listVulnsCalls.Load(); got != 0 {
		t.Fatalf("expected 0 ListVulns calls on /api/overview, got %d", got)
	}
	if got := spy.countOpenVulnsCalls.Load(); got != 1 {
		t.Fatalf("expected 1 CountOpenVulnsBySeverity call on /api/overview, got %d", got)
	}
}

func TestOverviewNoUndercountBeyond500ClosedIncidents(t *testing.T) {
	ctx := context.Background()
	spy := &spyR6Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	base := time.Now().UTC().Add(-24 * time.Hour)

	// Insert 3 older open incidents (2 critical, 1 warn) and 1 older resolving compromise incident.
	activeSeed := []core.Incident{
		{ID: "open-crit-1", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictAttack, Status: core.IncidentStatusOpen, Title: "Crit 1", CreatedAt: base, UpdatedAt: base},
		{ID: "open-crit-2", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictMisconfig, Status: core.IncidentStatusOpen, Title: "Crit 2", CreatedAt: base.Add(time.Second), UpdatedAt: base.Add(time.Second)},
		{ID: "open-warn-1", NodeID: "edge-1", Severity: core.SeverityWarn, Verdict: core.VerdictMisconfig, Status: core.IncidentStatusOpen, Title: "Warn 1", CreatedAt: base.Add(2 * time.Second), UpdatedAt: base.Add(2 * time.Second)},
		{ID: "resolving-comp-1", NodeID: "edge-1", Severity: core.SeverityHigh, Verdict: core.VerdictCompromise, Status: core.IncidentStatusResolving, Title: "Compromise 1", CreatedAt: base.Add(3 * time.Second), UpdatedAt: base.Add(3 * time.Second)},
	}
	for i := range activeSeed {
		if err := spy.SaveIncident(ctx, &activeSeed[i]); err != nil {
			t.Fatalf("SaveIncident active %d: %v", i, err)
		}
	}

	// Insert 520 newer resolved incidents so an unfiltered Limit:500 query would drop all 4 active incidents.
	for i := 0; i < 520; i++ {
		ts := base.Add(time.Hour + time.Duration(i)*time.Second)
		if err := spy.SaveIncident(ctx, &core.Incident{
			ID:        fmt.Sprintf("closed-%04d", i),
			NodeID:    "edge-1",
			Severity:  core.SeverityInfo,
			Status:    core.IncidentStatusResolved,
			Title:     fmt.Sprintf("Closed %d", i),
			CreatedAt: ts,
			UpdatedAt: ts,
		}); err != nil {
			t.Fatalf("SaveIncident closed %d: %v", i, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "overview-500-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "overview-500-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", resp.StatusCode)
	}
	var ov map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if got := int(ov["active_incidents"].(float64)); got != 4 {
		t.Fatalf("active_incidents = %d, want 4 (520 newer closed incidents must not crowd out active incidents)", got)
	}
	if got := int(ov["critical_incidents"].(float64)); got != 3 {
		t.Fatalf("critical_incidents = %d, want 3 (2 critical + 1 compromise resolving)", got)
	}
	if spy.countIncidentsCalls.Load() < 1 {
		t.Fatalf("expected CountIncidentsByStatus to be called by handleOverview")
	}
}

func TestOverviewUsesCountOpenCriticalIncidentsWithoutListingIncidents(t *testing.T) {
	ctx := context.Background()
	spy := &spyR7Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	seed := []core.Incident{
		{ID: "r7-open-crit", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictAttack, Status: core.IncidentStatusOpen, Title: "Crit", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-res-comp", NodeID: "edge-1", Severity: core.SeverityHigh, Verdict: core.VerdictCompromise, Status: core.IncidentStatusResolving, Title: "Compromise", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-open-warn", NodeID: "edge-1", Severity: core.SeverityWarn, Verdict: core.VerdictMisconfig, Status: core.IncidentStatusOpen, Title: "Warn", CreatedAt: now, UpdatedAt: now},
		{ID: "r7-closed-crit", NodeID: "edge-1", Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, Status: core.IncidentStatusResolved, Title: "Closed Crit", CreatedAt: now, UpdatedAt: now},
	}
	for i := range seed {
		if err := spy.SaveIncident(ctx, &seed[i]); err != nil {
			t.Fatalf("SaveIncident %d: %v", i, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "r7-ov-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/overview", "r7-ov-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", resp.StatusCode)
	}

	var ov map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if got := int(ov["active_incidents"].(float64)); got != 3 {
		t.Fatalf("active_incidents = %d, want 3", got)
	}
	if got := int(ov["critical_incidents"].(float64)); got != 2 {
		t.Fatalf("critical_incidents = %d, want 2", got)
	}
	if got := spy.countCriticalCalls.Load(); got != 1 {
		t.Fatalf("CountOpenCriticalIncidents calls = %d, want 1", got)
	}
	if got := spy.listIncidentCalls.Load(); got != 0 {
		t.Fatalf("ListIncidents calls during /api/overview = %d, want 0 (must use SQL count)", got)
	}
}

func TestOverviewHuntAndAskDefaultLocalNodeID(t *testing.T) {
	t.Run("configured_node_name", func(t *testing.T) {
		ag := &r8BlockingAgent{}
		eb := bus.New()
		subCh, unsub := eb.Subscribe(16)
		defer unsub()

		cfg := config.DefaultConfig()
		cfg.NodeName = "hub-prod-1"
		cfg.Web.AuthToken = "r8-node-tok"

		srv := New(Deps{
			Config:      cfg,
			EventBus:    eb,
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// Empty node_id on /api/hunt defaults to configured NodeName.
		resp := doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-node-tok", map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt = %d, want 200", resp.StatusCode)
		}
		select {
		case ev := <-subCh:
			if ev.Type != "hunt" || ev.NodeID != "hub-prod-1" {
				t.Fatalf("hunt bus event = %+v, want NodeID=hub-prod-1", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("expected hunt bus event")
		}

		// Explicit node_id on /api/hunt is preserved.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-node-tok", map[string]string{"node_id": "remote-edge-9"})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt explicit = %d, want 200", resp.StatusCode)
		}

		// Empty node_id on /api/ask defaults to configured NodeName.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-node-tok", map[string]string{"prompt": "check ports"})
		var askResp map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/ask = %d, want 200", resp.StatusCode)
		}
		if askResp["node_id"] != "hub-prod-1" {
			t.Fatalf("POST /api/ask response node_id = %q, want hub-prod-1", askResp["node_id"])
		}

		// Explicit node_id on /api/ask is preserved.
		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-node-tok", map[string]string{"node_id": "remote-edge-9", "prompt": "check ram"})
		askResp = nil
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || askResp["node_id"] != "remote-edge-9" {
			t.Fatalf("POST /api/ask explicit = (%d, %v), want (200, remote-edge-9)", resp.StatusCode, askResp)
		}

		ag.mu.Lock()
		defer ag.mu.Unlock()
		if len(ag.huntNodeIDs) != 2 || ag.huntNodeIDs[0] != "hub-prod-1" || ag.huntNodeIDs[1] != "remote-edge-9" {
			t.Fatalf("RunThreatHunt nodeIDs = %v, want [hub-prod-1 remote-edge-9]", ag.huntNodeIDs)
		}
		if len(ag.askNodeIDs) != 2 || ag.askNodeIDs[0] != "hub-prod-1" || ag.askNodeIDs[1] != "remote-edge-9" {
			t.Fatalf("AskChat nodeIDs = %v, want [hub-prod-1 remote-edge-9]", ag.askNodeIDs)
		}
	})

	t.Run("empty_node_name_falls_back_to_local", func(t *testing.T) {
		ag := &r8BlockingAgent{}
		cfg := config.DefaultConfig()
		cfg.NodeName = "   "
		cfg.Web.AuthToken = "r8-local-tok"

		srv := New(Deps{
			Config:      cfg,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		resp := doReq(t, http.MethodPost, ts.URL+"/api/hunt", "r8-local-tok", map[string]string{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/hunt = %d, want 200", resp.StatusCode)
		}

		resp = doReq(t, http.MethodPost, ts.URL+"/api/ask", "r8-local-tok", map[string]string{"prompt": "status?"})
		var askResp map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&askResp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || askResp["node_id"] != "local" {
			t.Fatalf("POST /api/ask = (%d, %v), want (200, local)", resp.StatusCode, askResp)
		}

		ag.mu.Lock()
		defer ag.mu.Unlock()
		if len(ag.huntNodeIDs) != 1 || ag.huntNodeIDs[0] != "local" {
			t.Fatalf("RunThreatHunt nodeIDs = %v, want [local]", ag.huntNodeIDs)
		}
		if len(ag.askNodeIDs) != 1 || ag.askNodeIDs[0] != "local" {
			t.Fatalf("AskChat nodeIDs = %v, want [local]", ag.askNodeIDs)
		}
	})
}

func TestHandleCleanEndpoint(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-clean"
	cfg.NodeName = "hub-test"
	srv := New(Deps{
		Config:      cfg,
		AgentEngine: &fakeAgent{},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/clean", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer tok-clean")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var res map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if resp.StatusCode != http.StatusOK || res["ok"] != true {
		t.Fatalf("POST /api/clean failed: status=%d body=%+v", resp.StatusCode, res)
	}
	incMap, _ := res["incident"].(map[string]any)
	if incMap == nil || incMap["id"] != "inc-disk-1" || incMap["node_id"] != "hub-test" {
		t.Fatalf("unexpected /api/clean incident payload: %+v", res)
	}
}

func TestMiddlewareLimitsHelpers(t *testing.T) {
	t.Run("keyedLocker_reclaims_idle_entries", func(t *testing.T) {
		var kl keyedLocker
		rel1 := kl.lock("node-1")
		kl.mu.Lock()
		if refs := kl.entries["node-1"].refs; refs != 1 {
			kl.mu.Unlock()
			t.Fatalf("refs while locked = %d, want 1", refs)
		}
		kl.mu.Unlock()
		rel1()
		kl.mu.Lock()
		remaining := len(kl.entries)
		kl.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected keyedLocker entry to be reclaimed on unlock, remaining=%d", remaining)
		}
	})

	t.Run("tryAcquireSlot_and_tryClaimInFlight", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		rec1 := httptest.NewRecorder()
		rel, ok := tryAcquireSlot(sem, rec1, 7, "busy")
		if !ok {
			t.Fatal("expected first tryAcquireSlot to succeed")
		}
		rec2 := httptest.NewRecorder()
		_, ok2 := tryAcquireSlot(sem, rec2, 7, "busy")
		if ok2 || rec2.Code != http.StatusTooManyRequests || rec2.Header().Get("Retry-After") != "7" {
			t.Fatalf("second tryAcquireSlot = (ok=%v code=%d Retry-After=%q), want (false, 429, 7)",
				ok2, rec2.Code, rec2.Header().Get("Retry-After"))
		}
		rel()

		var m sync.Map
		doneClaim, claimed := tryClaimInFlight(&m, "inc-1")
		if !claimed {
			t.Fatal("expected initial tryClaimInFlight to succeed")
		}
		if _, dup := tryClaimInFlight(&m, "inc-1"); dup {
			t.Fatal("expected duplicate tryClaimInFlight to fail")
		}
		doneClaim()
		doneReclaim, reclaimed := tryClaimInFlight(&m, "inc-1")
		if !reclaimed {
			t.Fatal("expected tryClaimInFlight after release to succeed")
		}
		doneReclaim()
	})

	t.Run("acquireOperationLimit_releases_sem_when_rate_limited", func(t *testing.T) {
		sem := make(chan struct{}, 1)
		lim := newMetricsRateLimiter(1, 1, 10)
		// Consume the only burst token at current time via allowRateLimit.
		recWarm := httptest.NewRecorder()
		if !allowRateLimit(lim, "op-key", time.Now(), recWarm, "rate limited") {
			t.Fatal("expected first allowRateLimit call to pass")
		}

		recFail := httptest.NewRecorder()
		_, ok := acquireOperationLimit(sem, lim, "op-key", recFail, "busy", "rate limited")
		if ok || recFail.Code != http.StatusTooManyRequests {
			t.Fatalf("expected acquireOperationLimit to return 429, got ok=%v code=%d", ok, recFail.Code)
		}
		// Semaphore slot must have been released on rate-limit rejection.
		if len(sem) != 0 {
			t.Fatalf("semaphore leaked slot after rate-limit rejection: len=%d", len(sem))
		}
	})
}
