package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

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

func TestCreateNodeTokenOneCommandParityAndWSS(t *testing.T) {
	cases := []struct {
		name       string
		autoTLS    bool
		tlsCert    string
		wantScheme string
	}{
		{
			name:       "AutoTLS enabled uses wss over loopback HTTP",
			autoTLS:    true,
			wantScheme: "wss://",
		},
		{
			name:       "explicit Hub TLSCertPath uses wss over loopback HTTP",
			autoTLS:    false,
			tlsCert:    "/etc/vigil/hub.crt",
			wantScheme: "wss://",
		},
		{
			name:       "no Hub TLS falls back to ws over HTTP",
			autoTLS:    false,
			tlsCert:    "",
			wantScheme: "ws://",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Web.AuthToken = "join-tok"
			cfg.Hub.URL = ""
			cfg.Hub.Listen = "0.0.0.0:8443"
			cfg.Hub.AutoTLS = tc.autoTLS
			cfg.Hub.TLSCertPath = tc.tlsCert

			srv := New(Deps{
				Config:         cfg,
				HubDispatcher:  &fakeHub{},
				HubFingerprint: "SHA256:hub-fp-test",
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/token", "join-tok", map[string]string{"name": "edge-01"})
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d, want 200", resp.StatusCode)
			}
			hubURL, _ := out["hub_url"].(string)
			cmd, _ := out["command"].(string)
			if !strings.HasPrefix(hubURL, tc.wantScheme) {
				t.Fatalf("hub_url=%q, want prefix %q", hubURL, tc.wantScheme)
			}
			wantPrefix := "curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sudo sh -s -- --join "
			if !strings.HasPrefix(cmd, wantPrefix) {
				t.Fatalf("command=%q, want prefix %q", cmd, wantPrefix)
			}
			if !strings.Contains(cmd, "--token 'tok-edge-01'") ||
				!strings.Contains(cmd, "--node-name 'edge-01'") ||
				!strings.Contains(cmd, "--hub-fp 'SHA256:hub-fp-test'") {
				t.Fatalf("command missing expected join flags: %q", cmd)
			}
		})
	}
}
