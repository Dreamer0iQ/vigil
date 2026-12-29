package web

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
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

func TestV051SessionProbeNeverTripsLoginRateLimiter(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-session-probe"
	srv := New(Deps{Config: cfg})
	defer srv.Close()

	// Polling /api/session unauthenticated 30 times MUST return 200 {authenticated:false} and NEVER increment loginLimiter -> no 429!
	for i := 0; i < 30; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		req.RemoteAddr = "203.0.113.44:12345"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("probe #%d status = %d, want 200", i, rr.Code)
		}
		var out map[string]bool
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		if out["authenticated"] {
			t.Fatalf("expected unauthenticated probe false")
		}
	}

	// Now login from the exact same IP succeeds cleanly (not locked out by boot probes!).
	loginBody, _ := json.Marshal(map[string]string{"token": cfg.Web.AuthToken})
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(loginBody))
	reqLogin.RemoteAddr = "203.0.113.44:12345"
	reqLogin.Header.Set("Content-Type", "application/json")
	rrLogin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrLogin, reqLogin)
	if rrLogin.Code != http.StatusOK {
		t.Fatalf("login after session probes = %d, want 200", rrLogin.Code)
	}
	cookies := rrLogin.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie set on login")
	}

	// Session probe WITH cookie returns {authenticated:true}; Bearer header alone does NOT trigger session cookie true.
	reqCookie := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	reqCookie.AddCookie(cookies[0])
	rrCookie := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrCookie, reqCookie)
	var authedOut map[string]bool
	_ = json.Unmarshal(rrCookie.Body.Bytes(), &authedOut)
	if !authedOut["authenticated"] {
		t.Fatal("expected /api/session with valid cookie to return authenticated:true")
	}
}

func TestClientIPRightmostXFFAndRateLimitSpoofResistance(t *testing.T) {
	loopbackTrusted := []string{"127.0.0.1", "::1"}
	cases := []struct {
		name       string
		trusted    []string
		remoteAddr string
		xff        []string
		xRealIP    string
		want       string
	}{
		{
			name:       "spoofed leftmost behind Caddy resolves rightmost real client",
			trusted:    loopbackTrusted,
			remoteAddr: "127.0.0.1:42100",
			xff:        []string{"1.2.3.4, 203.0.113.9"},
			want:       "203.0.113.9",
		},
		{
			name:       "skips trailing trusted loopback hops in XFF",
			trusted:    loopbackTrusted,
			remoteAddr: "[::1]:42100",
			xff:        []string{"1.2.3.4, 203.0.113.9, 127.0.0.1"},
			want:       "203.0.113.9",
		},
		{
			name:       "multiple XFF header lines uses rightmost non-trusted",
			trusted:    loopbackTrusted,
			remoteAddr: "127.0.0.1:42100",
			xff:        []string{"198.51.100.1", "198.51.100.2, 203.0.113.42"},
			want:       "203.0.113.42",
		},
		{
			name:       "spoofed X-Real-IP ignored when XFF present behind Caddy",
			trusted:    loopbackTrusted,
			remoteAddr: "127.0.0.1:42100",
			xff:        []string{"1.2.3.4, 203.0.113.9"},
			xRealIP:    "9.9.9.9",
			want:       "203.0.113.9",
		},
		{
			name:       "falls back to X-Real-IP when XFF absent behind trusted proxy",
			trusted:    loopbackTrusted,
			remoteAddr: "127.0.0.1:42100",
			xRealIP:    "198.51.100.55",
			want:       "198.51.100.55",
		},
		{
			name:       "loopback peer WITHOUT trusted_proxies ignores spoofed forwarded headers",
			trusted:    nil,
			remoteAddr: "127.0.0.1:42100",
			xff:        []string{"1.2.3.4, 203.0.113.9"},
			xRealIP:    "198.51.100.55",
			want:       "127.0.0.1",
		},
		{
			name:       "direct non-loopback peer ignores forwarded headers",
			trusted:    loopbackTrusted,
			remoteAddr: "198.51.100.8:55555",
			xff:        []string{"1.2.3.4, 203.0.113.9"},
			xRealIP:    "198.51.100.55",
			want:       "198.51.100.8",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if tc.xRealIP != "" {
				req.Header.Set("X-Real-IP", tc.xRealIP)
			}
			if got := clientIPWithTrustedProxies(req, tc.trusted); got != tc.want {
				t.Fatalf("clientIPWithTrustedProxies() = %q, want %q", got, tc.want)
			}
		})
	}

	// End-to-end login 429 test: attacker rotating spoofed leftmost XFF behind Caddy
	// must still hit HTTP 429 on the real client IP (203.0.113.9).
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "real-secret-tok"
	cfg.Web.TrustedProxies = []string{"127.0.0.1", "::1"}
	srv := New(Deps{Config: cfg})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for i := 0; i < loginRateLimitMax; i++ {
		body := bytes.NewBufferString(`{"token":"wrong"}`)
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d, 203.0.113.9", i+1))
		req.Header.Set("X-Real-IP", fmt.Sprintf("10.1.0.%d", i+1))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, resp.StatusCode)
		}
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", bytes.NewBufferString(`{"token":"wrong"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "10.0.0.99, 203.0.113.9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after rotating spoofed leftmost XFF, got %d", resp.StatusCode)
	}
}

func TestClientIPTrustedProxiesCIDRRightmostXFF(t *testing.T) {
	trusted := []string{"172.18.0.0/16", "10.0.0.10", "fd00:1::/64", "127.0.0.1"}
	cases := []struct {
		name       string
		remoteAddr string
		xff        []string
		xRealIP    string
		want       string
	}{
		{
			name:       "CIDR trusted proxy extracts rightmost client IP ignoring spoofed leftmost",
			remoteAddr: "172.18.0.5:51234",
			xff:        []string{"9.9.9.9, 203.0.113.88"},
			want:       "203.0.113.88",
		},
		{
			name:       "multi-hop trusted proxies skipped right-to-left",
			remoteAddr: "172.18.0.5:51234",
			xff:        []string{"1.1.1.1, 198.51.100.77, 10.0.0.10, 127.0.0.1"},
			want:       "198.51.100.77",
		},
		{
			name:       "single trusted IP accepts X-Real-IP fallback",
			remoteAddr: "10.0.0.10:44321",
			xRealIP:    "203.0.113.19",
			want:       "203.0.113.19",
		},
		{
			name:       "IPv6 CIDR trusted proxy honors XFF",
			remoteAddr: "[fd00:1::42]:5555",
			xff:        []string{"198.51.100.3, 203.0.113.99"},
			want:       "203.0.113.99",
		},
		{
			name:       "untrusted peer outside CIDR ignores spoofed XFF",
			remoteAddr: "172.19.0.5:51234",
			xff:        []string{"203.0.113.88"},
			xRealIP:    "203.0.113.88",
			want:       "172.19.0.5",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			if tc.xRealIP != "" {
				req.Header.Set("X-Real-IP", tc.xRealIP)
			}
			if got := clientIPWithTrustedProxies(req, trusted); got != tc.want {
				t.Fatalf("clientIPWithTrustedProxies() = %q, want %q", got, tc.want)
			}
		})
	}

	// Verify Server.clientIP uses cfg.Web.TrustedProxies.
	cfg := config.DefaultConfig()
	cfg.Web.TrustedProxies = []string{"172.18.0.0/16"}
	srv := New(Deps{Config: cfg})
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.RemoteAddr = "172.18.0.22:40000"
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.45")
	if got := srv.clientIP(req); got != "203.0.113.45" {
		t.Fatalf("srv.clientIP() = %q, want 203.0.113.45", got)
	}
}

func TestIsHTTPSTrustedProxyGate(t *testing.T) {
	// 1. Untrusted remote peer spoofing X-Forwarded-Proto: https must NOT be trusted.
	untrustedReq := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	untrustedReq.RemoteAddr = "203.0.113.9:44321"
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	if isHTTPSWithTrustedProxies(untrustedReq, []string{"10.10.0.0/24"}) {
		t.Fatalf("untrusted peer 203.0.113.9 must not be trusted for X-Forwarded-Proto: https")
	}

	// 2. Loopback peer is NOT implicitly trusted when trusted_proxies is empty,
	// and IS trusted once explicitly listed in trusted_proxies.
	loopbackReq := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	loopbackReq.RemoteAddr = "127.0.0.1:44321"
	loopbackReq.Header.Set("X-Forwarded-Proto", "https")
	if isHTTPSWithTrustedProxies(loopbackReq, nil) {
		t.Fatalf("loopback peer 127.0.0.1 must NOT be implicitly trusted when trusted_proxies is empty")
	}
	if !isHTTPSWithTrustedProxies(loopbackReq, []string{"127.0.0.1"}) {
		t.Fatalf("loopback peer 127.0.0.1 should be trusted when explicitly listed in trusted_proxies")
	}

	// 3. Explicitly configured trusted proxy CIDR uses RIGHTMOST X-Forwarded-Proto hop.
	proxyReq := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	proxyReq.RemoteAddr = "10.10.0.5:55555"
	proxyReq.Header.Set("X-Forwarded-Proto", "http, https")
	if !isHTTPSWithTrustedProxies(proxyReq, []string{"10.10.0.0/24"}) {
		t.Fatalf("configured trusted proxy 10.10.0.5 should treat rightmost hop https as HTTPS")
	}
	proxyDowngraded := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	proxyDowngraded.RemoteAddr = "10.10.0.5:55555"
	proxyDowngraded.Header.Set("X-Forwarded-Proto", "https, http")
	if isHTTPSWithTrustedProxies(proxyDowngraded, []string{"10.10.0.0/24"}) {
		t.Fatalf("rightmost hop http must NOT be treated as HTTPS even if client spoofed leftmost https")
	}

	// 4. Direct TLS is always HTTPS regardless of peer IP.
	tlsReq := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	tlsReq.RemoteAddr = "198.51.100.7:12345"
	tlsReq.TLS = &tls.ConnectionState{}
	if !isHTTPSWithTrustedProxies(tlsReq, nil) {
		t.Fatalf("direct TLS request must be treated as HTTPS")
	}

	// 5. End-to-end /api/login cookie Secure attribute + HSTS respects trusted_proxies.
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "https-gate-tok"
	cfg.Web.TrustedProxies = []string{"10.10.0.0/24"}
	st := store.NewMemoryStore()
	defer st.Close()
	srv := New(Deps{Config: cfg, Store: st, EventBus: bus.New()})
	defer srv.Close()

	// Untrusted peer spoofing X-Forwarded-Proto -> Secure must be false, no HSTS.
	w1 := httptest.NewRecorder()
	r1 := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"token":"https-gate-tok"}`))
	r1.RemoteAddr = "203.0.113.9:41000"
	r1.Header.Set("X-Forwarded-Proto", "https")
	srv.Handler().ServeHTTP(w1, r1)
	if w1.Code != http.StatusOK {
		t.Fatalf("login from untrusted peer status = %d, want 200", w1.Code)
	}
	cookies1 := w1.Result().Cookies()
	if len(cookies1) == 0 || cookies1[0].Secure {
		t.Fatalf("expected Secure=false cookie for untrusted peer spoofing X-Forwarded-Proto, got %+v", cookies1)
	}
	if hsts := w1.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Fatalf("expected no HSTS for untrusted HTTP peer, got %q", hsts)
	}

	// Trusted proxy peer forwarding X-Forwarded-Proto: http, https -> Secure must be true + HSTS emitted.
	w2 := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"token":"https-gate-tok"}`))
	r2.RemoteAddr = "10.10.0.5:41001"
	r2.Header.Set("X-Forwarded-Proto", "http, https")
	srv.Handler().ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("login from trusted proxy status = %d, want 200", w2.Code)
	}
	cookies2 := w2.Result().Cookies()
	if len(cookies2) == 0 || !cookies2[0].Secure {
		t.Fatalf("expected Secure=true cookie for trusted proxy with rightmost X-Forwarded-Proto: https, got %+v", cookies2)
	}
	if hsts := w2.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("expected Strict-Transport-Security header for HTTPS request, got %q", hsts)
	}
}

func TestHTTPServerErrorLoggerDemotesTLSHandshakeToDebug(t *testing.T) {
	var infoBuf bytes.Buffer
	infoLogger := slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	errLog := newHTTPServerErrorLogger(infoLogger)

	errLog.Println("http: TLS handshake error from [::1]:54321: tls: first record does not look like a TLS handshake")
	if infoBuf.Len() != 0 {
		t.Fatalf("expected TLS handshake error suppressed at INFO level, got %q", infoBuf.String())
	}

	errLog.Println("http: Accept error: too many open files")
	if !strings.Contains(infoBuf.String(), "level=WARN") || !strings.Contains(infoBuf.String(), "too many open files") {
		t.Fatalf("expected non-TLS error logged at WARN, got %q", infoBuf.String())
	}

	var debugBuf bytes.Buffer
	debugLogger := slog.New(slog.NewTextHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	debugErrLog := newHTTPServerErrorLogger(debugLogger)
	debugErrLog.Println("http: TLS handshake error from 127.0.0.1:44444: EOF")
	if !strings.Contains(debugBuf.String(), "level=DEBUG") || !strings.Contains(debugBuf.String(), "TLS handshake error") {
		t.Fatalf("expected TLS handshake error logged at DEBUG, got %q", debugBuf.String())
	}
}
