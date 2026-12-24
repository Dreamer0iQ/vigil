package web

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

type spyR6Store struct {
	*store.MemoryStore
	upsertVulnCalls        atomic.Int32
	getNodeSnapshotCalls   atomic.Int32
	listLatestSnapCalls    atomic.Int32
	countIncidentsCalls    atomic.Int32
	mu                     sync.Mutex
	listVulnStatusRequests []string
}

func (s *spyR6Store) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
	s.upsertVulnCalls.Add(1)
	return s.MemoryStore.UpsertVuln(ctx, v)
}

func (s *spyR6Store) GetNodeSnapshot(ctx context.Context, nodeID string) (*core.NodeSnapshot, error) {
	s.getNodeSnapshotCalls.Add(1)
	return s.MemoryStore.GetNodeSnapshot(ctx, nodeID)
}

func (s *spyR6Store) ListLatestNodeSnapshots(ctx context.Context) (map[string]core.NodeSnapshot, error) {
	s.listLatestSnapCalls.Add(1)
	return s.MemoryStore.ListLatestNodeSnapshots(ctx)
}

func (s *spyR6Store) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	s.countIncidentsCalls.Add(1)
	return s.MemoryStore.CountIncidentsByStatus(ctx)
}

func (s *spyR6Store) ListVulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	s.mu.Lock()
	s.listVulnStatusRequests = append(s.listVulnStatusRequests, status)
	s.mu.Unlock()
	return s.MemoryStore.ListVulns(ctx, nodeID, status)
}

func TestUpdateProvidersCustomLoopbackZeroesPricingImmediately(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "prov-order-tok"

	// DefaultConfig applies openrouter preset ($0.15/$0.60/$0.003).
	if cfg.Provider.InputCostPerM == 0 || cfg.Provider.OutputCostPerM == 0 {
		t.Fatalf("expected non-zero initial openrouter pricing, got %+v", cfg.Provider)
	}

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Switching from openrouter to custom + loopback base_url in a single PUT must zero pricing immediately.
	resp := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "custom",
		"base_url": "http://127.0.0.1:11434/v1",
		"model":    "qwen2.5:7b",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers status = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if payload["preset"] != "custom" {
		t.Fatalf("preset = %v, want custom", payload["preset"])
	}
	if payload["base_url"] != "http://127.0.0.1:11434/v1" {
		t.Fatalf("base_url = %v, want http://127.0.0.1:11434/v1", payload["base_url"])
	}
	if payload["input_cost_per_m"].(float64) != 0 || payload["output_cost_per_m"].(float64) != 0 || payload["cached_input_cost_per_m"].(float64) != 0 {
		t.Fatalf("expected $0 pricing for custom loopback endpoint, got in=%v out=%v cached=%v",
			payload["input_cost_per_m"], payload["output_cost_per_m"], payload["cached_input_cost_per_m"])
	}

	// Switching to a named preset (ollama) while providing an explicit custom HTTPS base_url must preserve the explicit base_url and $0 pricing.
	resp2 := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "ollama",
		"base_url": "https://192.168.1.50:11434/v1",
		"model":    "qwen2.5:14b",
	})
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers (ollama) status = %d, want 200", resp2.StatusCode)
	}
	var payload2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&payload2); err != nil {
		t.Fatalf("decode response2: %v", err)
	}
	if payload2["preset"] != "ollama" || payload2["base_url"] != "https://192.168.1.50:11434/v1" {
		t.Fatalf("expected preset=ollama base_url=https://192.168.1.50:11434/v1, got preset=%v base_url=%v",
			payload2["preset"], payload2["base_url"])
	}
	if payload2["input_cost_per_m"].(float64) != 0 || payload2["output_cost_per_m"].(float64) != 0 {
		t.Fatalf("expected $0 pricing for ollama preset, got in=%v out=%v",
			payload2["input_cost_per_m"], payload2["output_cost_per_m"])
	}

	// Plaintext http:// on a non-loopback host must be rejected with 400 Bad Request.
	respBad := doReq(t, http.MethodPut, ts.URL+"/api/providers", "prov-order-tok", map[string]any{
		"preset":   "ollama",
		"base_url": "http://192.168.1.50:11434/v1",
		"model":    "qwen2.5:14b",
	})
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT /api/providers non-loopback http:// status = %d, want 400", respBad.StatusCode)
	}
}

func TestVulnScanDoesNotRedundantlyUpsertVulns(t *testing.T) {
	spy := &spyR6Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "vuln-scan-tok"

	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
		VulnScanFn: func(ctx context.Context) ([]core.VulnFinding, error) {
			findings := []core.VulnFinding{
				{ID: "v-1", NodeID: "edge-1", CVE: "CVE-2026-1001", Pkg: "openssl", CVSS: 9.1},
				{ID: "v-2", NodeID: "edge-1", CVE: "CVE-2026-1002", Pkg: "curl", CVSS: 7.5},
			}
			_ = spy.UpsertVulnsBatch(ctx, findings)
			return findings, nil
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodPost, ts.URL+"/api/vulns/scan", "vuln-scan-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/vulns/scan = %d, want 200", resp.StatusCode)
	}
	if got := spy.upsertVulnCalls.Load(); got != 0 {
		t.Fatalf("expected 0 redundant per-row UpsertVuln calls in handleVulnScan, got %d", got)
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

func TestGraphOverviewUsesBatchSnapshotsAndScopedVulns(t *testing.T) {
	ctx := context.Background()
	spy := &spyR6Store{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	for _, nid := range []string{"remote-1", "remote-2", "remote-3"} {
		_ = spy.UpsertNode(ctx, &core.NodeInfo{
			ID:            nid,
			Name:          nid,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: now,
			UpdatedAt:     now,
		})
		_ = spy.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
			NodeID: nid,
			Services: []core.ServiceStatus{
				{Name: "nginx.service", Kind: "systemd", State: "active", Active: true, Healthy: true, UpdatedAt: now},
				{Name: "sshd.service", Kind: "systemd", State: "active", Active: true, Healthy: true, UpdatedAt: now},
			},
			Ports: []core.PortExposure{
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx", Service: "nginx.service"},
			},
			CollectedAt: now,
		})
	}
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-open-1", NodeID: "remote-1", CVE: "CVE-2026-1111", Pkg: "openssl", Service: "nginx.service", Status: core.VulnStatusOpen,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-fixed-1", NodeID: "remote-2", CVE: "CVE-2026-2222", Pkg: "curl", Service: "nginx.service", Status: core.VulnStatusFixed,
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-local"
	cfg.Web.AuthToken = "graph-batch-tok"
	srv := New(Deps{
		Config:   cfg,
		Store:    spy,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/graph", "graph-batch-tok", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph = %d, want 200", resp.StatusCode)
	}
	var ov graphOverviewResponse
	if err := json.NewDecoder(resp.Body).Decode(&ov); err != nil {
		t.Fatalf("decode graph overview: %v", err)
	}

	if got := spy.getNodeSnapshotCalls.Load(); got != 0 {
		t.Fatalf("expected 0 N+1 GetNodeSnapshot calls during /api/graph, got %d", got)
	}
	if got := spy.listLatestSnapCalls.Load(); got != 1 {
		t.Fatalf("expected 1 ListLatestNodeSnapshots call during /api/graph, got %d", got)
	}

	spy.mu.Lock()
	statuses := append([]string(nil), spy.listVulnStatusRequests...)
	spy.mu.Unlock()
	if len(statuses) == 0 {
		t.Fatalf("expected scoped ListVulns calls")
	}
	for _, stVal := range statuses {
		if stVal == "" {
			t.Fatalf("ListVulns called with unbounded empty status in /api/graph: %v", statuses)
		}
	}

	remoteCount := 0
	for _, n := range ov.Nodes {
		if strings.HasPrefix(n.ID, "remote-") {
			remoteCount++
			if n.ServicesCount != 2 || n.ExposedPortsCount != 1 {
				t.Fatalf("node %s snapshot mismatch: services=%d exposed=%d", n.ID, n.ServicesCount, n.ExposedPortsCount)
			}
		}
	}
	if remoteCount != 3 {
		t.Fatalf("expected 3 remote nodes in graph overview, got %d", remoteCount)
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
