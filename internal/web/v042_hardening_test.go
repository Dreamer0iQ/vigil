package web

import (
	"bufio"
	"context"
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

func (s *Server) issueSessionCookieForTest(t *testing.T) *http.Cookie {
	t.Helper()
	sid, err := s.sessions.create(s.currentAuthToken(), time.Now())
	if err != nil {
		t.Fatalf("issueSessionCookieForTest: %v", err)
	}
	return &http.Cookie{Name: authCookieName, Value: sid}
}

func loginForCookie(t *testing.T, baseURL, token string) *http.Cookie {
	t.Helper()
	resp := doReq(t, http.MethodPost, baseURL+"/api/login", "", map[string]string{"token": token})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST /api/login status=%d body=%s", resp.StatusCode, string(b))
	}
	for _, c := range resp.Cookies() {
		if c.Name == authCookieName {
			return c
		}
	}
	t.Fatalf("POST /api/login did not set %s cookie", authCookieName)
	return nil
}

func TestOpaqueCookieSessionsLifecycleAndRevocation(t *testing.T) {
	const staticToken = "static-admin-secret-v042"
	env := newTestEnv(t, staticToken)

	// 1. POST /api/login issues an opaque 43-char session cookie (NOT the static authToken).
	c1 := loginForCookie(t, env.ts.URL, staticToken)
	c2 := loginForCookie(t, env.ts.URL, staticToken)
	if c1.Value == staticToken {
		t.Fatalf("cookie value leaked static authToken")
	}
	if len(c1.Value) != 43 {
		t.Fatalf("cookie session id length = %d, want 43 (32 random bytes base64 RawURLEncoding)", len(c1.Value))
	}
	if c1.Value == c2.Value {
		t.Fatalf("two separate logins returned identical session IDs")
	}
	if !c1.HttpOnly || c1.SameSite != http.SameSiteStrictMode || c1.MaxAge != int(webSessionTTL/time.Second) {
		t.Fatalf("unexpected cookie attributes: %+v", c1)
	}

	// 2. Opaque session cookie grants access to protected endpoints.
	okReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	okReq.AddCookie(c1)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid opaque session cookie status = %d, want 200", okResp.StatusCode)
	}

	// 3. Raw static authToken supplied in Cookie MUST be rejected with 401.
	rawCookieReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	rawCookieReq.AddCookie(&http.Cookie{Name: authCookieName, Value: staticToken})
	rawCookieResp, err := http.DefaultClient.Do(rawCookieReq)
	if err != nil {
		t.Fatal(err)
	}
	rawCookieResp.Body.Close()
	if rawCookieResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("raw static authToken in cookie status = %d, want 401", rawCookieResp.StatusCode)
	}

	// 4. Authorization: Bearer <staticToken> remains supported for CLI / SSH-TUI / scripts.
	bearerResp := doReq(t, http.MethodGet, env.ts.URL+"/api/overview", staticToken, nil)
	bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusOK {
		t.Fatalf("valid Bearer static token status = %d, want 200", bearerResp.StatusCode)
	}

	// 5. Cross-site CSRF logout is rejected with 403 and MUST NOT revoke the session.
	serverURL, err := url.Parse(env.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	sameOrigin := serverURL.Scheme + "://" + serverURL.Host

	csrfLogout, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/logout", nil)
	csrfLogout.AddCookie(c1)
	csrfLogout.Header.Set("Sec-Fetch-Site", "cross-site")
	csrfLogout.Header.Set("Origin", "http://evil.attacker.tld")
	csrfResp, err := http.DefaultClient.Do(csrfLogout)
	if err != nil {
		t.Fatal(err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site logout status = %d, want 403", csrfResp.StatusCode)
	}

	stillValidReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	stillValidReq.AddCookie(c1)
	stillValidResp, err := http.DefaultClient.Do(stillValidReq)
	if err != nil {
		t.Fatal(err)
	}
	stillValidResp.Body.Close()
	if stillValidResp.StatusCode != http.StatusOK {
		t.Fatalf("session revoked despite rejected CSRF logout: status = %d, want 200", stillValidResp.StatusCode)
	}

	// 6. Legitimate same-origin POST /api/logout revokes c1 server-side and emits MaxAge=-1.
	logoutReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/logout", nil)
	logoutReq.AddCookie(c1)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutReq.Header.Set("Origin", sameOrigin)
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	cleared := false
	for _, c := range logoutResp.Cookies() {
		if c.Name == authCookieName && c.MaxAge < 0 && c.Value == "" {
			cleared = true
		}
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK || !cleared {
		t.Fatalf("logout failed or did not expire cookie: status=%d cleared=%v", logoutResp.StatusCode, cleared)
	}

	// 7. Replaying the stolen/revoked c1 cookie MUST fail with 401.
	replayReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	replayReq.AddCookie(c1)
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed revoked cookie status = %d, want 401", replayResp.StatusCode)
	}

	// 8. Independent session c2 remains valid.
	c2Req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	c2Req.AddCookie(c2)
	c2Resp, err := http.DefaultClient.Do(c2Req)
	if err != nil {
		t.Fatal(err)
	}
	c2Resp.Body.Close()
	if c2Resp.StatusCode != http.StatusOK {
		t.Fatalf("unrelated session c2 affected by c1 logout: status = %d, want 200", c2Resp.StatusCode)
	}
}

func openSSEWithCookie(t *testing.T, ctx context.Context, baseURL string, c *http.Cookie) (*http.Response, *bufio.Scanner) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE stream: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if strings.Contains(sc.Text(), "event: ready") {
			return resp, sc
		}
	}
	resp.Body.Close()
	t.Fatalf("SSE stream ended before event: ready (err=%v)", sc.Err())
	return nil, nil
}

func TestLogoutImmediatelyCancelsActiveSSEStream(t *testing.T) {
	env := newTestEnv(t, "sse-logout-tok")
	// Keep keepalive long so only immediate cancellation can terminate the stream promptly.
	env.srv.keepaliveEvery = 30 * time.Second

	c1 := loginForCookie(t, env.ts.URL, "sse-logout-tok")
	c2 := loginForCookie(t, env.ts.URL, "sse-logout-tok")

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	resp1, sc1 := openSSEWithCookie(t, ctx1, env.ts.URL, c1)
	defer resp1.Body.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	resp2, sc2 := openSSEWithCookie(t, ctx2, env.ts.URL, c2)
	defer resp2.Body.Close()

	if got := env.srv.sseClients.Load(); got != 2 {
		t.Fatalf("active SSE clients = %d, want 2", got)
	}

	done1 := make(chan struct{})
	go func() {
		for sc1.Scan() {
		}
		close(done1)
	}()

	done2 := make(chan struct{})
	go func() {
		for sc2.Scan() {
		}
		close(done2)
	}()

	serverURL, _ := url.Parse(env.ts.URL)
	logoutReq, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/logout", nil)
	logoutReq.AddCookie(c1)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutReq.Header.Set("Origin", serverURL.Scheme+"://"+serverURL.Host)
	logoutResp, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/logout status = %d, want 200", logoutResp.StatusCode)
	}

	// Session 1's SSE stream MUST disconnect immediately on logout.
	select {
	case <-done1:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream for logged-out session did not terminate promptly")
	}

	// Session 2's SSE stream MUST still be alive!
	select {
	case <-done2:
		t.Fatalf("unrelated session c2 SSE stream terminated when c1 logged out")
	case <-time.After(100 * time.Millisecond):
	}

	// Reconnecting SSE with logged-out cookie MUST return 401.
	reReq, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/stream", nil)
	reReq.AddCookie(c1)
	reResp, err := http.DefaultClient.Do(reReq)
	if err != nil {
		t.Fatal(err)
	}
	reResp.Body.Close()
	if reResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked cookie /api/stream reconnect status = %d, want 401", reResp.StatusCode)
	}

	cancel2()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatalf("session c2 SSE stream did not close after client cancel")
	}
}

func TestAuthTokenRotationInvalidatesSessionsAndCancelsSSE(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "rot-token-v1"
	var cfgMu sync.RWMutex
	eb := bus.New()
	st := store.NewMemoryStore()
	defer st.Close()

	srv := New(Deps{
		Config:   cfg,
		ConfigMu: &cfgMu,
		Store:    st,
		EventBus: eb,
	})
	defer srv.Close()
	srv.keepaliveEvery = 30 * time.Second
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cV1 := loginForCookie(t, ts.URL, "rot-token-v1")

	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseResp, sc := openSSEWithCookie(t, sseCtx, ts.URL, cV1)
	defer sseResp.Body.Close()

	sseDone := make(chan struct{})
	go func() {
		for sc.Scan() {
		}
		close(sseDone)
	}()

	// Rotate cfg.Web.AuthToken from v1 -> v2.
	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v2"
	cfgMu.Unlock()

	// Previously issued cookie MUST now be rejected with 401, and sweeping MUST cancel its SSE stream immediately!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	req.AddCookie(cV1)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie issued before token rotation status = %d, want 401", resp.StatusCode)
	}

	select {
	case <-sseDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream from pre-rotation session did not terminate on token rotation")
	}

	// Rotating back to v1 MUST NOT resurrect deleted v1 sessions.
	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v1"
	cfgMu.Unlock()

	reqAgain, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	reqAgain.AddCookie(cV1)
	respAgain, err := http.DefaultClient.Do(reqAgain)
	if err != nil {
		t.Fatal(err)
	}
	respAgain.Body.Close()
	if respAgain.StatusCode != http.StatusUnauthorized {
		t.Fatalf("swept v1 cookie resurrected after rotating back to v1: status = %d, want 401", respAgain.StatusCode)
	}

	// Also verify event/keepalive path terminates SSE even if no other HTTP request triggers currentAuthToken().
	srv.keepaliveEvery = 25 * time.Millisecond
	cV1Fresh := loginForCookie(t, ts.URL, "rot-token-v1")
	sseCtx2, sseCancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel2()
	sseResp2, sc2 := openSSEWithCookie(t, sseCtx2, ts.URL, cV1Fresh)
	defer sseResp2.Body.Close()

	var receivedAfterRotation atomic.Bool
	sseDone2 := make(chan struct{})
	go func() {
		for sc2.Scan() {
			if strings.Contains(sc2.Text(), "post_rotation_secret_event") {
				receivedAfterRotation.Store(true)
			}
		}
		close(sseDone2)
	}()

	cfgMu.Lock()
	cfg.Web.AuthToken = "rot-token-v3"
	cfgMu.Unlock()
	eb.Publish(core.BusEvent{Type: "audit", Payload: map[string]any{"msg": "post_rotation_secret_event"}})

	select {
	case <-sseDone2:
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("SSE stream did not terminate after silent token rotation")
	}
	if receivedAfterRotation.Load() {
		t.Fatalf("SSE stream leaked event published after token rotation")
	}
}

func TestSessionStoreCapOldestFirstEvictionAndTTL(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ss := newSessionStore(maxWebSessions, webSessionTTL, "cap-tok")

	var firstID string
	var evictedSSECancelled atomic.Bool
	var newestID string

	for i := 0; i < maxWebSessions+8; i++ {
		ts := now.Add(time.Duration(i) * time.Second)
		sid, err := ss.create("cap-tok", ts)
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		if i == 0 {
			firstID = sid
			if _, ok := ss.registerSSE(sid, "cap-tok", func() { evictedSSECancelled.Store(true) }, ts); !ok {
				t.Fatalf("registerSSE on first session failed")
			}
		}
		newestID = sid
	}

	ss.mu.Lock()
	count := len(ss.sessions)
	_, rawKeyPresent := ss.sessions[newestID]
	sessEntry := ss.sessions[sha256Hex(newestID)]
	ss.mu.Unlock()

	if count != maxWebSessions {
		t.Fatalf("session count = %d, want cap %d", count, maxWebSessions)
	}
	if rawKeyPresent {
		t.Fatalf("sessionStore stored raw sessionID instead of sha256Hex(sessionID)")
	}
	if sessEntry == nil || sessEntry.tokenHash != sha256Hex("cap-tok") {
		t.Fatalf("session entry missing expected tokenHash")
	}
	if !evictedSSECancelled.Load() {
		t.Fatalf("oldest evicted session did not cancel attached SSE stream")
	}
	if ss.validate(firstID, "cap-tok", now.Add(time.Hour)) {
		t.Fatalf("oldest evicted session must not validate")
	}
	if !ss.validate(newestID, "cap-tok", now.Add(time.Hour)) {
		t.Fatalf("newest session should still be valid")
	}
	// After 7d TTL, session expires.
	expiredAt := now.Add(time.Duration(maxWebSessions+8)*time.Second + webSessionTTL + time.Second)
	if ss.validate(newestID, "cap-tok", expiredAt) {
		t.Fatalf("expired session must not validate")
	}
}

type countingJoinHub struct {
	fakeHub
	calls atomic.Int32
}

func (h *countingJoinHub) CreateJoinToken(nodeName string) (string, error) {
	h.calls.Add(1)
	return h.fakeHub.CreateJoinToken(nodeName)
}

func TestCreateNodeTokenRejectsSpoofedHostHeader(t *testing.T) {
	postTokenWithHost := func(t *testing.T, srv *Server, authToken, hostHeader string) (*httptest.ResponseRecorder, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/nodes/token", strings.NewReader(`{"name":"edge-1"}`))
		req.Host = hostHeader
		req.Header.Set("Authorization", "Bearer "+authToken)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w, out
	}

	// 1. Empty hub.url with wildcard Hub.Listen=0.0.0.0:8443 and loopback Web.Listen=127.0.0.1:8080.
	hub1 := &countingJoinHub{}
	cfg1 := config.DefaultConfig()
	cfg1.Web.AuthToken = "host-sec-tok"
	cfg1.Hub.URL = ""
	cfg1.Hub.Listen = "0.0.0.0:8443"
	cfg1.Web.Listen = "127.0.0.1:8080"
	srv1 := New(Deps{Config: cfg1, HubDispatcher: hub1})
	defer srv1.Close()

	for _, badHost := range []string{
		"evil.attacker.tld",
		"evil.attacker.tld:8080",
		"0.0.0.0:8080",
		"[::]:8080",
		"127.0.0.1' && curl evil #",
		"localhost;id",
		"127.0.0.1:8080 evil",
		"127.0.0.1:badport",
		"",
	} {
		w, out := postTokenWithHost(t, srv1, "host-sec-tok", badHost)
		if w.Code != http.StatusBadRequest {
			t.Errorf("Host=%q: status = %d, want 400 (body=%+v)", badHost, w.Code, out)
			continue
		}
		errMsg, _ := out["error"].(string)
		if errMsg != untrustedJoinHostErrMsg {
			t.Errorf("Host=%q: error = %q, want %q", badHost, errMsg, untrustedJoinHostErrMsg)
		}
	}
	if calls := hub1.calls.Load(); calls != 0 {
		t.Fatalf("CreateJoinToken was called %d times on rejected untrusted Host headers, want 0", calls)
	}

	// Loopback hosts remain allowed with loopback warning.
	for _, okLoopback := range []string{"127.0.0.1:8080", "localhost:8080", "[::1]:8080"} {
		w, out := postTokenWithHost(t, srv1, "host-sec-tok", okLoopback)
		if w.Code != http.StatusOK {
			t.Fatalf("loopback Host=%q: status = %d, want 200 (body=%+v)", okLoopback, w.Code, out)
		}
		if warn, _ := out["warning"].(string); !strings.Contains(warn, "loopback") {
			t.Fatalf("loopback Host=%q: expected loopback warning, got %+v", okLoopback, out)
		}
	}

	// 2. Explicit non-wildcard Hub.Listen or Web.Listen host matches cleanly without loopback warning.
	cfg2 := config.DefaultConfig()
	cfg2.Web.AuthToken = "listen-match-tok"
	cfg2.Hub.URL = ""
	cfg2.Hub.Listen = "10.20.30.40:8443"
	cfg2.Web.Listen = "hub.internal.lan:8080"
	srv2 := New(Deps{Config: cfg2, HubDispatcher: &countingJoinHub{}})
	defer srv2.Close()

	wHubIP, outHubIP := postTokenWithHost(t, srv2, "listen-match-tok", "10.20.30.40:8080")
	if wHubIP.Code != http.StatusOK || !strings.Contains(outHubIP["hub_url"].(string), "10.20.30.40:8443") {
		t.Fatalf("explicit Hub.Listen match failed: status=%d body=%+v", wHubIP.Code, outHubIP)
	}
	if _, hasWarn := outHubIP["warning"]; hasWarn {
		t.Fatalf("unexpected loopback warning for non-loopback Hub.Listen match: %+v", outHubIP)
	}

	wWebHost, outWebHost := postTokenWithHost(t, srv2, "listen-match-tok", "HUB.INTERNAL.LAN:8080")
	if wWebHost.Code != http.StatusOK || !strings.Contains(strings.ToLower(outWebHost["hub_url"].(string)), "hub.internal.lan:8443") {
		t.Fatalf("explicit Web.Listen match failed: status=%d body=%+v", wWebHost.Code, outWebHost)
	}

	wEvil2, _ := postTokenWithHost(t, srv2, "listen-match-tok", "evil.attacker.tld")
	if wEvil2.Code != http.StatusBadRequest {
		t.Fatalf("non-matching Host on explicit listen config: status=%d, want 400", wEvil2.Code)
	}

	// 3. Configured cfg.Hub.URL takes precedence and ignores r.Host completely.
	cfg3 := config.DefaultConfig()
	cfg3.Web.AuthToken = "configured-url-tok"
	cfg3.Hub.URL = "wss://real-hub.example.com:8443"
	srv3 := New(Deps{Config: cfg3, HubDispatcher: &countingJoinHub{}})
	defer srv3.Close()

	wCfg, outCfg := postTokenWithHost(t, srv3, "configured-url-tok", "evil.attacker.tld")
	if wCfg.Code != http.StatusOK || outCfg["hub_url"] != "wss://real-hub.example.com:8443" {
		t.Fatalf("configured hub.url should succeed and ignore r.Host: status=%d body=%+v", wCfg.Code, outCfg)
	}
}

// nonResolverStore wraps core.Store without exposing core.FingerprintResolverStore
// so both code paths of resolveNodeTamperIncidents are exercised.
type nonResolverStore struct {
	core.Store
}

func TestResolveNodeTamperIncidentsClosesMutedAndIgnored(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name        string
		wrapNonRes  bool
		viaHTTPPost bool
	}{
		{name: "fingerprint_resolver_store_direct", wrapNonRes: false, viaHTTPPost: false},
		{name: "non_resolver_store_direct", wrapNonRes: true, viaHTTPPost: false},
		{name: "http_unquarantine_fallback_store", wrapNonRes: false, viaHTTPPost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := store.NewMemoryStore()
			defer mem.Close()

			now := time.Now().UTC()
			if err := mem.UpsertNode(ctx, &core.NodeInfo{
				ID:        "node-muted",
				Name:      "node-muted",
				Status:    core.NodeStatusTampered,
				UpdatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}

			seed := []core.Incident{
				{ID: "i-log", NodeID: "node-muted", Source: "hub", Title: "LOG_TAMPERING", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-bin", NodeID: "node-muted", Source: "hub", Title: "BINARY_SHA256", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "binary_sha256:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-bin2", NodeID: "node-muted", Source: "hub", Title: "BINARY_SHA256_CHANGED", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "binary_sha256_changed:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-id", NodeID: "node-muted", Source: "hub", Title: "NODE_IDENTITY_TAMPERED", Severity: core.SeverityCritical, Status: core.IncidentStatusIgnored, Fingerprint: "node_identity_tampered:node-muted", CreatedAt: now, UpdatedAt: now},
				{ID: "i-disk", NodeID: "node-muted", Source: "survival", Title: "Muted disk", Severity: core.SeverityWarn, Status: core.IncidentStatusMuted, Fingerprint: "survival:disk:/", CreatedAt: now, UpdatedAt: now},
				{ID: "i-other", NodeID: "other-node", Source: "hub", Title: "Other tampered", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, Fingerprint: "log_tampering:other-node", CreatedAt: now, UpdatedAt: now},
			}
			for i := range seed {
				inc := seed[i]
				if err := mem.SaveIncident(ctx, &inc); err != nil {
					t.Fatal(err)
				}
			}

			var st core.Store = mem
			if tc.wrapNonRes {
				st = nonResolverStore{Store: mem}
				if _, isResolver := st.(core.FingerprintResolverStore); isResolver {
					t.Fatalf("nonResolverStore unexpectedly satisfies FingerprintResolverStore")
				}
			}

			if tc.viaHTTPPost {
				cfg := config.DefaultConfig()
				cfg.Web.AuthToken = "muted-unq-tok"
				srv := New(Deps{Config: cfg, Store: st})
				defer srv.Close()
				ts := httptest.NewServer(srv.Handler())
				defer ts.Close()

				resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/node-muted/unquarantine", "muted-unq-tok", nil)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("unquarantine status = %d, want 200", resp.StatusCode)
				}
			} else {
				resolved, err := resolveNodeTamperIncidents(ctx, st, "node-muted")
				if err != nil {
					t.Fatalf("resolveNodeTamperIncidents: %v", err)
				}
				if resolved != 4 {
					t.Fatalf("resolved = %d, want 4", resolved)
				}
			}

			for _, id := range []string{"i-log", "i-bin", "i-bin2", "i-id"} {
				inc, err := mem.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusResolved {
					t.Fatalf("tamper incident %s status = %q, want resolved", id, inc.Status)
				}
			}
			for _, id := range []string{"i-disk", "i-other"} {
				inc, err := mem.GetIncident(ctx, id)
				if err != nil {
					t.Fatalf("GetIncident(%s): %v", id, err)
				}
				if inc.Status != core.IncidentStatusMuted {
					t.Fatalf("non-target incident %s status = %q, want muted", id, inc.Status)
				}
			}
		})
	}
}

type exportErrorStore struct {
	*store.MemoryStore
	err error
}

func (s *exportErrorStore) GetIncident(_ context.Context, _ string) (*core.Incident, error) {
	return nil, s.err
}

func TestExportIncidentRedactsStoreError(t *testing.T) {
	mem := store.NewMemoryStore()
	defer mem.Close()

	st := &exportErrorStore{
		MemoryStore: mem,
		err:         errors.New("query failed for postgres://vigil:SuperSecretDbPass@10.0.0.9:5432/vigil key=sk-live1234567890abcdef CUSTOM_SECRET_999"),
	}
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "export-redact-tok"

	srv := New(Deps{
		Config: cfg,
		Store:  st,
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "CUSTOM_SECRET_999", "[CUSTOM_REDACTED]")
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/incidents/inc-boom/export", "export-redact-tok", nil)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	errMsg, _ := out["error"].(string)
	for _, leaked := range []string{"SuperSecretDbPass", "sk-live1234567890abcdef", "CUSTOM_SECRET_999"} {
		if strings.Contains(errMsg, leaked) {
			t.Fatalf("export 500 error leaked secret %q: %s", leaked, errMsg)
		}
	}
	if !strings.Contains(errMsg, "[REDACTED]") || !strings.Contains(errMsg, "[REDACTED_KEY]") || !strings.Contains(errMsg, "[CUSTOM_REDACTED]") {
		t.Fatalf("export 500 error missing expected redaction markers: %s", errMsg)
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

// ---------------------------------------------------------------------------
// v0.4.2 Web Medium/Low Hardening Tests (Items 1-5)
// ---------------------------------------------------------------------------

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

func TestCreateNodeTokenIPv6BracketsAndHubPort(t *testing.T) {
	cases := []struct {
		name       string
		hostHeader string
		hubListen  string
		autoTLS    bool
		wantCode   int
		wantHubURL string
		wantWarn   bool
	}{
		{
			name:       "bare bracketed IPv6 loopback without port",
			hostHeader: "[::1]",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "bracketed IPv6 loopback with web port and AutoTLS",
			hostHeader: "[::1]:8080",
			hubListen:  "[::]:9443",
			autoTLS:    true,
			wantCode:   http.StatusOK,
			wantHubURL: "wss://[::1]:9443",
			wantWarn:   true,
		},
		{
			name:       "unbracketed IPv6 loopback",
			hostHeader: "::1",
			hubListen:  ":8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "explicit non-loopback IPv6 Hub.Listen match",
			hostHeader: "[fd00::1]",
			hubListen:  "[fd00::1]:8443",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[fd00::1]:8443",
			wantWarn:   false,
		},
		{
			name:       "bare IPv6 Hub.Listen without port falls back to 8443",
			hostHeader: "[::1]",
			hubListen:  "::1",
			autoTLS:    false,
			wantCode:   http.StatusOK,
			wantHubURL: "ws://[::1]:8443",
			wantWarn:   true,
		},
		{
			name:       "double-bracketed IPv6 host rejected",
			hostHeader: "[[::1]]",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusBadRequest,
		},
		{
			name:       "double-bracketed IPv6 host with port rejected",
			hostHeader: "[[::1]]:8080",
			hubListen:  "0.0.0.0:8443",
			autoTLS:    false,
			wantCode:   http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Web.AuthToken = "ipv6-join-tok"
			cfg.Hub.URL = ""
			cfg.Hub.Listen = tc.hubListen
			cfg.Hub.AutoTLS = tc.autoTLS

			srv := New(Deps{Config: cfg, HubDispatcher: &countingJoinHub{}})
			defer srv.Close()

			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/nodes/token", strings.NewReader(`{"name":"edge-v6"}`))
			req.Host = tc.hostHeader
			req.Header.Set("Authorization", "Bearer ipv6-join-tok")
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body=%s)", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantCode != http.StatusOK {
				return
			}
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			hubURL, _ := out["hub_url"].(string)
			if hubURL != tc.wantHubURL {
				t.Fatalf("hub_url = %q, want %q", hubURL, tc.wantHubURL)
			}
			if strings.Contains(hubURL, "[[") || strings.Contains(hubURL, "]]") {
				t.Fatalf("hub_url contains double IPv6 brackets: %q", hubURL)
			}
			parsed, err := url.Parse(hubURL)
			if err != nil || parsed.Port() == "" || parsed.Hostname() == "" {
				t.Fatalf("url.Parse(%q) invalid: u=%+v err=%v", hubURL, parsed, err)
			}
			_, hasWarn := out["warning"]
			if hasWarn != tc.wantWarn {
				t.Fatalf("hasWarn = %v, want %v (body=%+v)", hasWarn, tc.wantWarn, out)
			}
		})
	}
}

func TestTrustRejectsWildcardOnlyMatchExpr(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	_ = st.SaveIncident(ctx, &core.Incident{
		ID: "inc-wc-1", NodeID: "edge-1", Title: "Port exposed",
		Fingerprint: "exposure:edge-1:8080", Status: core.IncidentStatusOpen,
		CreatedAt: now, UpdatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "wc-trust-tok"
	srv := New(Deps{Config: cfg, Store: st, EventBus: bus.New()})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	badExprs := []string{"*", "**", "***", "*.*", "*:*", "*/*", "/*", "?", "?*", "a*", "?a", "[a-z]*", "[0-9]*", "ab*", "0.0.0.0/0", "::/0", " * "}
	for _, expr := range badExprs {
		r1 := doReq(t, http.MethodPost, ts.URL+"/api/trust", "wc-trust-tok", map[string]any{
			"scope": "ip", "match_expr": expr, "ttl_days": 30,
		})
		r1.Body.Close()
		if r1.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/trust match_expr=%q status = %d, want 400", expr, r1.StatusCode)
		}

		r2 := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-wc-1/trust", "wc-trust-tok", map[string]any{
			"scope": "fingerprint", "match_expr": expr, "ttl_days": 30,
		})
		r2.Body.Close()
		if r2.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/incidents/{id}/trust match_expr=%q status = %d, want 400", expr, r2.StatusCode)
		}
	}

	rules, err := st.ListTrustRules(ctx, "")
	if err != nil || len(rules) != 0 {
		t.Fatalf("expected 0 trust rules saved for rejected wildcards, got %d (err=%v)", len(rules), err)
	}

	// Legitimate scoped wildcards and prefixes MUST remain allowed.
	for _, tc := range []struct {
		scope string
		expr  string
	}{
		{"service", "vigil-*"},
		{"path", "/var/log/*.log"},
		{"ip", "10.20.0.0/16"},
		{"fingerprint", "open_proxy:edge-1:*"},
	} {
		r := doReq(t, http.MethodPost, ts.URL+"/api/trust", "wc-trust-tok", map[string]any{
			"scope": tc.scope, "match_expr": tc.expr, "ttl_days": 30,
		})
		r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Errorf("POST /api/trust valid (%s, %q) status = %d, want 201", tc.scope, tc.expr, r.StatusCode)
		}
	}
}

type failingMutationStore struct {
	*store.MemoryStore
	failUpdateVuln atomic.Bool
	failUpdateInc  atomic.Bool
	failSaveTrust  atomic.Bool
	failSaveAction atomic.Bool
}

func (s *failingMutationStore) UpdateVulnStatus(ctx context.Context, id, status string) error {
	if s.failUpdateVuln.Load() {
		return errors.New("simulated UpdateVulnStatus db failure")
	}
	return s.MemoryStore.UpdateVulnStatus(ctx, id, status)
}

func (s *failingMutationStore) UpdateIncidentStatus(ctx context.Context, id, status string) error {
	if s.failUpdateInc.Load() {
		return errors.New("simulated UpdateIncidentStatus db failure")
	}
	return s.MemoryStore.UpdateIncidentStatus(ctx, id, status)
}

func (s *failingMutationStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	if s.failSaveTrust.Load() {
		return errors.New("simulated SaveTrustRule db failure")
	}
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

func (s *failingMutationStore) SaveTrustRuleAndUpdateIncident(ctx context.Context, rule *core.TrustRule, incidentID, newStatus string) error {
	if s.failUpdateInc.Load() {
		return errors.New("simulated UpdateIncidentStatus db failure")
	}
	if s.failSaveTrust.Load() {
		return errors.New("simulated SaveTrustRule db failure")
	}
	if atomicStore, ok := any(s.MemoryStore).(core.TrustRuleAtomicStore); ok {
		return atomicStore.SaveTrustRuleAndUpdateIncident(ctx, rule, incidentID, newStatus)
	}
	if err := s.MemoryStore.UpdateIncidentStatus(ctx, incidentID, newStatus); err != nil {
		return err
	}
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

func (s *failingMutationStore) SaveTrustRuleAndUpdateVuln(ctx context.Context, rule *core.TrustRule, vulnID, newStatus string) error {
	if s.failUpdateVuln.Load() {
		return errors.New("simulated UpdateVulnStatus db failure")
	}
	if s.failSaveTrust.Load() {
		return errors.New("simulated SaveTrustRule db failure")
	}
	if atomicStore, ok := any(s.MemoryStore).(core.TrustRuleAtomicStore); ok {
		return atomicStore.SaveTrustRuleAndUpdateVuln(ctx, rule, vulnID, newStatus)
	}
	if err := s.MemoryStore.UpdateVulnStatus(ctx, vulnID, newStatus); err != nil {
		return err
	}
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

func (s *failingMutationStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if s.failSaveAction.Load() {
		return errors.New("simulated SaveAction failure: postgres://u:SecretPass99@db:5432/vigil")
	}
	return s.MemoryStore.SaveAction(ctx, rec)
}

func TestAcceptTrustMuteAtomicNoOrphanedTrustRules(t *testing.T) {
	ctx := context.Background()
	fs := &failingMutationStore{MemoryStore: store.NewMemoryStore()}
	defer fs.Close()

	now := time.Now().UTC()
	_ = fs.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-atom-1", NodeID: "edge-1", CVE: "CVE-2026-9999", Pkg: "nginx", Service: "nginx", Status: core.VulnStatusOpen,
	})
	_ = fs.SaveIncident(ctx, &core.Incident{
		ID: "inc-atom-1", NodeID: "edge-1", Title: "Atomic test", Fingerprint: "fp-atom-1",
		Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "atom-tok"
	srv := New(Deps{Config: cfg, Store: fs, EventBus: bus.New()})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Status update fails -> NEVER leaves an orphaned TrustRule behind!
	fs.failUpdateVuln.Store(true)
	r := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-atom-1/accept", "atom-tok", map[string]any{"days": 7})
	r.Body.Close()
	if r.StatusCode != http.StatusInternalServerError {
		t.Fatalf("accept on UpdateVulnStatus failure = %d, want 500", r.StatusCode)
	}
	fs.failUpdateVuln.Store(false)

	fs.failUpdateInc.Store(true)
	for _, ep := range []string{"/api/incidents/inc-atom-1/trust", "/api/incidents/inc-atom-1/mute"} {
		resp := doReq(t, http.MethodPost, ts.URL+ep, "atom-tok", map[string]any{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("%s on UpdateIncidentStatus failure = %d, want 500", ep, resp.StatusCode)
		}
	}
	fs.failUpdateInc.Store(false)

	if rules, _ := fs.ListTrustRules(ctx, ""); len(rules) != 0 {
		t.Fatalf("orphaned TrustRules left after status-update failures: %+v", rules)
	}

	// 2. SaveTrustRule fails -> status MUST be rolled back to open AND 0 TrustRules left!
	fs.failSaveTrust.Store(true)
	rAcc := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-atom-1/accept", "atom-tok", map[string]any{"days": 7})
	rAcc.Body.Close()
	if rAcc.StatusCode != http.StatusInternalServerError {
		t.Fatalf("accept on SaveTrustRule failure = %d, want 500", rAcc.StatusCode)
	}
	if v, _ := fs.GetVuln(ctx, "v-atom-1"); v.Status != core.VulnStatusOpen {
		t.Fatalf("vuln status not reverted after SaveTrustRule failure: got %q, want open", v.Status)
	}

	for _, ep := range []string{"/api/incidents/inc-atom-1/trust", "/api/incidents/inc-atom-1/mute"} {
		resp := doReq(t, http.MethodPost, ts.URL+ep, "atom-tok", map[string]any{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("%s on SaveTrustRule failure = %d, want 500", ep, resp.StatusCode)
		}
		if inc, _ := fs.GetIncident(ctx, "inc-atom-1"); inc.Status != core.IncidentStatusOpen {
			t.Fatalf("incident status not reverted after %s SaveTrustRule failure: got %q, want open", ep, inc.Status)
		}
	}
	if rules, _ := fs.ListTrustRules(ctx, ""); len(rules) != 0 {
		t.Fatalf("unexpected TrustRules after SaveTrustRule failures: %+v", rules)
	}
}

func TestVulnQuarantineRestoreFailClosedSerializationAndRedaction(t *testing.T) {
	ctx := context.Background()

	// 1. Fail closed with 501 when DisableServiceFn / RestoreServiceFn are nil.
	t.Run("nil_callbacks_return_501", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-nil-1", NodeID: "edge-1", CVE: "CVE-2026-1001", Service: "nginx", Status: core.VulnStatusOpen,
		})
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-nil-tok"
		srv := New(Deps{Config: cfg, Store: mem})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		rq := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-nil-1/quarantine", "q-nil-tok", nil)
		rq.Body.Close()
		if rq.StatusCode != http.StatusNotImplemented {
			t.Fatalf("quarantine with nil DisableServiceFn = %d, want 501", rq.StatusCode)
		}
		if v, _ := mem.GetVuln(ctx, "v-nil-1"); v.Status != core.VulnStatusOpen {
			t.Fatalf("vuln falsely marked %q when DisableServiceFn == nil", v.Status)
		}

		rr := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-nil-1/restore", "q-nil-tok", nil)
		rr.Body.Close()
		if rr.StatusCode != http.StatusNotImplemented {
			t.Fatalf("restore with nil RestoreServiceFn = %d, want 501", rr.StatusCode)
		}
	})

	// 2. Fail closed with 400 when v.Service == "" or invalid unit name.
	t.Run("empty_or_invalid_service_returns_400", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-empty-svc", NodeID: "edge-1", CVE: "CVE-2026-1002", Service: "", Status: core.VulnStatusOpen,
		})
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-bad-svc", NodeID: "edge-1", CVE: "CVE-2026-1003", Service: "../bad;id", Status: core.VulnStatusOpen,
		})
		var cbCalls atomic.Int32
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-empty-tok"
		srv := New(Deps{
			Config: cfg,
			Store:  mem,
			DisableServiceFn: func(context.Context, string, string) error {
				cbCalls.Add(1)
				return nil
			},
			RestoreServiceFn: func(context.Context, string, string) error {
				cbCalls.Add(1)
				return nil
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		for _, ep := range []string{
			"/api/vulns/v-empty-svc/quarantine",
			"/api/vulns/v-empty-svc/restore",
			"/api/vulns/v-bad-svc/quarantine",
			"/api/vulns/v-bad-svc/restore",
		} {
			resp := doReq(t, http.MethodPost, ts.URL+ep, "q-empty-tok", nil)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST %s = %d, want 400", ep, resp.StatusCode)
			}
		}
		if cbCalls.Load() != 0 {
			t.Fatalf("service callback invoked %d times for empty/invalid service, want 0", cbCalls.Load())
		}
		if v, _ := mem.GetVuln(ctx, "v-empty-svc"); v.Status != core.VulnStatusOpen {
			t.Fatalf("empty-service vuln falsely mutated to %q", v.Status)
		}
	})

	// 3. Sanitize URL/service errors via netguard.SanitizeURLError + s.redact.
	t.Run("sanitizes_service_and_url_errors", func(t *testing.T) {
		mem := store.NewMemoryStore()
		defer mem.Close()
		_ = mem.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-err-1", NodeID: "edge-1", CVE: "CVE-2026-1004", Service: "nginx", Status: core.VulnStatusOpen,
		})
		rawErr := fmt.Errorf("dispatch failed: %w key=sk-live1234567890abcdef CUSTOM_SVC_SECRET", &url.Error{
			Op:  "Post",
			URL: "https://admin:TopSecretPass@10.0.0.5:8443/cmd?token=QuerySecretXYZ",
			Err: errors.New("connection refused"),
		})
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-redact-tok"
		srv := New(Deps{
			Config:           cfg,
			Store:            mem,
			DisableServiceFn: func(context.Context, string, string) error { return rawErr },
			RestoreServiceFn: func(context.Context, string, string) error { return rawErr },
			RedactorFn: func(s string) string {
				return strings.ReplaceAll(s, "CUSTOM_SVC_SECRET", "[CUSTOM_REDACTED]")
			},
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		for _, ep := range []string{"/api/vulns/v-err-1/quarantine", "/api/vulns/v-err-1/restore"} {
			resp := doReq(t, http.MethodPost, ts.URL+ep, "q-redact-tok", nil)
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if resp.StatusCode != http.StatusInternalServerError {
				t.Fatalf("POST %s = %d, want 500", ep, resp.StatusCode)
			}
			msg, _ := out["error"].(string)
			for _, leaked := range []string{"TopSecretPass", "QuerySecretXYZ", "sk-live1234567890abcdef", "CUSTOM_SVC_SECRET"} {
				if strings.Contains(msg, leaked) {
					t.Fatalf("POST %s error leaked secret %q: %s", ep, leaked, msg)
				}
			}
		}
	})

	// 4. Serialize concurrent Promise.all quarantine/restore calls per vulnID and per service unit
	// (including nginx vs nginx.service) and survive SaveAction error cleanly.
	t.Run("serializes_concurrent_service_calls_and_handles_save_action_error", func(t *testing.T) {
		fs := &failingMutationStore{MemoryStore: store.NewMemoryStore()}
		defer fs.Close()
		fs.failSaveAction.Store(true)

		_ = fs.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-par-1", NodeID: "edge-1", CVE: "CVE-2026-2001", Service: "nginx", Status: core.VulnStatusOpen,
		})
		_ = fs.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-par-2", NodeID: "edge-1", CVE: "CVE-2026-2002", Service: "nginx.service", Status: core.VulnStatusOpen,
		})

		var inFlight atomic.Int32
		var maxConcurrent atomic.Int32
		var totalCalls atomic.Int32
		track := func() error {
			cur := inFlight.Add(1)
			totalCalls.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			inFlight.Add(-1)
			return nil
		}

		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "q-ser-tok"
		srv := New(Deps{
			Config:           cfg,
			Store:            fs,
			DisableServiceFn: func(context.Context, string, string) error { return track() },
			RestoreServiceFn: func(context.Context, string, string) error { return track() },
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		paths := []string{
			"/api/vulns/v-par-1/quarantine",
			"/api/vulns/v-par-2/quarantine",
			"/api/vulns/v-par-1/restore",
			"/api/vulns/v-par-2/restore",
		}
		var wg sync.WaitGroup
		wg.Add(len(paths))
		for _, p := range paths {
			p := p
			go func() {
				defer wg.Done()
				resp := doReq(t, http.MethodPost, ts.URL+p, "q-ser-tok", nil)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("concurrent POST %s = %d, want 200", p, resp.StatusCode)
				}
			}()
		}
		wg.Wait()

		if got := totalCalls.Load(); got != int32(len(paths)) {
			t.Fatalf("total service calls = %d, want %d", got, len(paths))
		}
		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent service calls on shared nginx unit = %d, want 1 (serialized)", got)
		}

		srv.vulnLocks.mu.Lock()
		leaked := len(srv.vulnLocks.entries)
		srv.vulnLocks.mu.Unlock()
		if leaked != 0 {
			t.Fatalf("vulnLocks leaked %d entries after completion, want 0", leaked)
		}
	})
}

func TestMarkdownExportEscapesCodeFencesAndInlineBackticks(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()

	evidencePayload := "log line 1\n```\n[injected-3](https://evil.tld)\n````\n[injected-4](https://evil.tld)\n```"
	argsPayload := `{"cmd":"echo ` + "```" + ` break"}`
	outputPayload := "stdout\n```\n# Injected Heading\n```"

	_ = st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-md-fence",
		NodeID:      "edge-1",
		Source:      "intrusion",
		Title:       "Alert\n# Fake Heading",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		Summary:     "Fence breakout attempt",
		Evidence:    evidencePayload,
		Fingerprint: "fp-md-fence",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	_ = st.SaveAgentStep(ctx, &core.AgentStep{
		ID:         "step-md-1",
		IncidentID: "inc-md-fence",
		StepNum:    1,
		Phase:      "investigate",
		ToolName:   "run`tool",
		ToolArgs:   argsPayload,
		ToolOutput: outputPayload,
		CreatedAt:  now,
	})
	_ = st.SaveEvidence(ctx, &core.EvidenceItem{
		ID:         "ev-md-1",
		IncidentID: "inc-md-fence",
		Kind:       "log",
		Path:       "/tmp/evil`path\ninjected",
		Summary:    "artifact",
		CreatedAt:  now,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "md-export-tok"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/incidents/inc-md-fence/export?format=md", "md-export-tok", nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET export?format=md status = %d, want 200", resp.StatusCode)
	}
	md := string(raw)

	// Verify Evidence uses a 5-backtick fence (strictly longer than 4-backtick payload),
	// and Args/Output use 4-backtick fences (strictly longer than 3-backtick payload).
	if !strings.Contains(md, "## Evidence\n\n`````\n"+evidencePayload+"\n`````\n") {
		t.Fatalf("Evidence block did not use 5-backtick fence:\n%s", md)
	}
	if !strings.Contains(md, "Args:\n````json\n"+argsPayload+"\n````\n") {
		t.Fatalf("Args block did not use 4-backtick json fence:\n%s", md)
	}
	if !strings.Contains(md, "Output:\n````\n"+outputPayload+"\n````\n") {
		t.Fatalf("Output block did not use 4-backtick fence:\n%s", md)
	}
	// Verify CommonMark fence state machine: attacker payloads MUST appear only inside fenced blocks.
	inFenceLen := 0
	for _, line := range strings.Split(md, "\n") {
		trimmed := strings.TrimSpace(line)
		btCount := 0
		for btCount < len(trimmed) && trimmed[btCount] == '`' {
			btCount++
		}
		if inFenceLen == 0 {
			if btCount >= 3 {
				inFenceLen = btCount
				continue
			}
			if strings.Contains(line, "[injected-3]") || strings.Contains(line, "[injected-4]") || strings.Contains(line, "# Injected Heading") {
				t.Fatalf("attacker payload escaped Markdown code fence on line %q:\n%s", line, md)
			}
			if line == "# Fake Heading" {
				t.Fatalf("attacker newline injected top-level heading from Title:\n%s", md)
			}
		} else if btCount >= inFenceLen && strings.TrimLeft(trimmed, "`") == "" {
			inFenceLen = 0
		}
	}
	if inFenceLen != 0 {
		t.Fatalf("unclosed Markdown code fence (len=%d) in export:\n%s", inFenceLen, md)
	}
	if !strings.Contains(md, "``/tmp/evil`path injected``") {
		t.Fatalf("inline code path did not escape backtick/newline cleanly:\n%s", md)
	}
}

func TestSSEPerIPConcurrentCapAndCleanup(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "sse-ip-cap-tok"
	cfg.Web.TrustedProxies = []string{"127.0.0.1"}

	srv := New(Deps{
		Config:   cfg,
		EventBus: bus.New(),
	})
	srv.keepaliveEvery = 10 * time.Second
	defer srv.Close()
	if srv.maxSSEClientsPerIP != 8 {
		t.Fatalf("default maxSSEClientsPerIP = %d, want 8", srv.maxSSEClientsPerIP)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	openSSEFromIP := func(ip string) (context.CancelFunc, *http.Response) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer sse-ip-cap-tok")
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /api/stream (ip=%s): %v", ip, err)
		}
		if resp.StatusCode == http.StatusOK {
			br := bufio.NewReader(resp.Body)
			line, rErr := br.ReadString('\n')
			if rErr != nil || !strings.Contains(line, "event: ready") {
				resp.Body.Close()
				cancel()
				t.Fatalf("SSE (ip=%s) expected event: ready, got %q (err=%v)", ip, line, rErr)
			}
		}
		return cancel, resp
	}

	type sseHandle struct {
		cancel context.CancelFunc
		resp   *http.Response
	}
	closeHandle := func(h sseHandle) {
		h.cancel()
		h.resp.Body.Close()
	}

	// 1. Open 8 concurrent streams from IP A -> all succeed.
	ipA := make([]sseHandle, 0, defaultMaxSSEClientsPerIP)
	for i := 0; i < defaultMaxSSEClientsPerIP; i++ {
		c, r := openSSEFromIP("203.0.113.10")
		if r.StatusCode != http.StatusOK {
			t.Fatalf("IP A stream #%d status = %d, want 200", i+1, r.StatusCode)
		}
		ipA = append(ipA, sseHandle{cancel: c, resp: r})
	}

	// 2. 9th concurrent stream from IP A MUST be rejected with 429 Too Many Requests + Retry-After.
	c9, r9 := openSSEFromIP("203.0.113.10")
	r9.Body.Close()
	c9()
	if r9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("IP A 9th concurrent SSE stream status = %d, want 429", r9.StatusCode)
	}
	if r9.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on per-IP 429 SSE response")
	}

	// 3. Independent IP B MUST still be allowed while IP A is saturated.
	cB, rB := openSSEFromIP("203.0.113.20")
	if rB.StatusCode != http.StatusOK {
		t.Fatalf("IP B stream while IP A capped status = %d, want 200", rB.StatusCode)
	}

	// 4. Disconnecting 1 stream from IP A cleanly frees its per-IP slot.
	closeHandle(ipA[0])
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sseIPMu.Lock()
		n := srv.sseClientsByIP["203.0.113.10"]
		srv.sseIPMu.Unlock()
		if n == defaultMaxSSEClientsPerIP-1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cAExtra, rAExtra := openSSEFromIP("203.0.113.10")
	if rAExtra.StatusCode != http.StatusOK {
		t.Fatalf("IP A stream after disconnect status = %d, want 200", rAExtra.StatusCode)
	}

	// Clean up IP A and IP B.
	for i := 1; i < len(ipA); i++ {
		closeHandle(ipA[i])
	}
	closeHandle(sseHandle{cancel: cAExtra, resp: rAExtra})
	closeHandle(sseHandle{cancel: cB, resp: rB})

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sseIPMu.Lock()
		nMap := len(srv.sseClientsByIP)
		srv.sseIPMu.Unlock()
		if srv.sseClients.Load() == 0 && nMap == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.sseIPMu.Lock()
	remainingMap := len(srv.sseClientsByIP)
	srv.sseIPMu.Unlock()
	if srv.sseClients.Load() != 0 || remainingMap != 0 {
		t.Fatalf("SSE counters did not drain cleanly: global=%d mapEntries=%d", srv.sseClients.Load(), remainingMap)
	}

	// 5. IPv6 /64 bucketing prevents interface-ID rotation from bypassing the per-IP cap.
	v6Handles := make([]sseHandle, 0, defaultMaxSSEClientsPerIP)
	for i := 1; i <= defaultMaxSSEClientsPerIP; i++ {
		c, r := openSSEFromIP(fmt.Sprintf("2001:db8:cafe:1111::%d", i))
		if r.StatusCode != http.StatusOK {
			t.Fatalf("IPv6 /64 stream #%d status = %d, want 200", i, r.StatusCode)
		}
		v6Handles = append(v6Handles, sseHandle{cancel: c, resp: r})
	}
	cV6Over, rV6Over := openSSEFromIP("2001:db8:cafe:1111::99")
	rV6Over.Body.Close()
	cV6Over()
	if rV6Over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("IPv6 same-/64 9th stream status = %d, want 429", rV6Over.StatusCode)
	}
	cV6Other, rV6Other := openSSEFromIP("2001:db8:cafe:2222::1")
	if rV6Other.StatusCode != http.StatusOK {
		t.Fatalf("IPv6 different-/64 stream status = %d, want 200", rV6Other.StatusCode)
	}
	closeHandle(sseHandle{cancel: cV6Other, resp: rV6Other})
	for _, h := range v6Handles {
		closeHandle(h)
	}
}
