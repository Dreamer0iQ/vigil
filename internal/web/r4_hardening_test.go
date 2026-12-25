package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
)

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

func TestCreateNodeTokenIncludesTLSFPAndLoopbackWarning(t *testing.T) {
	dataDir := t.TempDir()
	_, _, caFP, err := hub.EnsureAutoTLS(filepath.Join(dataDir, "tls"), []string{"hub.example.com"})
	if err != nil {
		t.Fatalf("EnsureAutoTLS: %v", err)
	}

	// Case 1: Configured hub.url -> no warning, includes --hub-fp and --tls-fp.
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	cfg.Web.AuthToken = "tok-r4"
	cfg.Hub.URL = "wss://hub.example.com:8443"
	cfg.Hub.AutoTLS = true

	srv := New(Deps{
		Config:         cfg,
		HubDispatcher:  &fakeHub{},
		HubFingerprint: "SHA256:hubed25519fp",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodPost, ts.URL+"/api/nodes/token", "tok-r4", map[string]string{"name": "prod-eu-1"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	cmdStr, _ := payload["command"].(string)
	if !strings.Contains(cmdStr, " --tls-fp "+shellQuote(caFP)) {
		t.Fatalf("expected --tls-fp %s in join command, got: %s", shellQuote(caFP), cmdStr)
	}
	if payload["tls_fp"] != caFP {
		t.Fatalf("expected tls_fp=%q, got %v", caFP, payload["tls_fp"])
	}
	if _, hasWarn := payload["warning"]; hasWarn {
		t.Fatalf("unexpected warning when hub.url is configured: %v", payload["warning"])
	}

	// Case 2: Unset hub.url accessed over loopback -> warning included alongside --tls-fp.
	cfg2 := config.DefaultConfig()
	cfg2.DataDir = dataDir
	cfg2.Web.AuthToken = "tok-r4-warn"
	cfg2.Hub.URL = ""
	cfg2.Hub.AutoTLS = true

	srv2 := New(Deps{
		Config:         cfg2,
		HubDispatcher:  &fakeHub{},
		HubFingerprint: "SHA256:hubed25519fp",
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	resp2 := doReq(t, http.MethodPost, ts2.URL+"/api/nodes/token", "tok-r4-warn", map[string]string{"name": "prod-eu-2"})
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
	var payload2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&payload2); err != nil {
		t.Fatal(err)
	}
	warn, _ := payload2["warning"].(string)
	if !strings.Contains(strings.ToLower(warn), "loopback") || !strings.Contains(warn, "hub.url") {
		t.Fatalf("expected loopback hub.url warning, got %q", warn)
	}
	cmdStr2, _ := payload2["command"].(string)
	if !strings.Contains(cmdStr2, " --tls-fp "+shellQuote(caFP)) {
		t.Fatalf("expected --tls-fp %s in join command, got: %s", shellQuote(caFP), cmdStr2)
	}
}
