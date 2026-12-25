package web

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

type fakeAgent struct {
	mu          sync.Mutex
	paused      bool
	canceled    int
	lastAction  core.RecommendedAction
	lastHuntID  string
	lastPrompt  string
	resolveResp *core.Incident
	huntResp    *core.Incident
	askResp     string
}

func (f *fakeAgent) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}
func (f *fakeAgent) RunThreatHunt(_ context.Context, nodeID string) (*core.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastHuntID = nodeID
	return f.huntResp, nil
}
func (f *fakeAgent) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (f *fakeAgent) AnalyzeDiskHygiene(_ context.Context, nodeID string) (*core.Incident, error) {
	return &core.Incident{ID: "inc-disk-1", NodeID: nodeID, Source: "disk_hygiene", Status: core.IncidentStatusOpen}, nil
}
func (f *fakeAgent) ExecuteResolve(_ context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAction = act
	if f.resolveResp != nil {
		return f.resolveResp, nil
	}
	cp := *inc
	cp.Status = core.IncidentStatusResolved
	if act == core.ActionContain {
		cp.Status = core.IncidentStatusContained
	}
	return &cp, nil
}
func (f *fakeAgent) AskChat(_ context.Context, _ string, prompt string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastPrompt = prompt
	if f.askResp != "" {
		return f.askResp, nil
	}
	return "all clear", nil
}
func (f *fakeAgent) CancelAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.canceled++
}
func (f *fakeAgent) SetPaused(p bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paused = p
}
func (f *fakeAgent) IsPaused() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.paused
}

type fakeHub struct {
	nodes []core.NodeInfo
}

func (h *fakeHub) DispatchCommand(_ context.Context, _ string, _ core.CommandRequest) (*core.CommandResponse, error) {
	return &core.CommandResponse{OK: true}, nil
}
func (h *fakeHub) ListNodes() []core.NodeInfo { return h.nodes }
func (h *fakeHub) CreateJoinToken(name string) (string, error) {
	return "tok-" + name, nil
}

type fakeCloud struct {
	mu      sync.Mutex
	actions []string
}

func (c *fakeCloud) FirewallLock(_ context.Context, n core.NodeInfo) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.actions = append(c.actions, "firewall_lock:"+n.ID)
	return nil
}
func (c *fakeCloud) Snapshot(_ context.Context, n core.NodeInfo) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.actions = append(c.actions, "snapshot:"+n.ID)
	return "snap-123", nil
}
func (c *fakeCloud) PowerOff(_ context.Context, n core.NodeInfo) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.actions = append(c.actions, "power_off:"+n.ID)
	return nil
}
func (c *fakeCloud) Suspend(_ context.Context, n core.NodeInfo) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.actions = append(c.actions, "suspend:"+n.ID)
	return nil
}
func (c *fakeCloud) ProviderName() string { return "hetzner" }

type testEnv struct {
	srv   *Server
	ts    *httptest.Server
	store *store.MemoryStore
	bus   *bus.Bus
	cfg   *config.Config
	agent *fakeAgent
	cloud *fakeCloud
	hub   *fakeHub
}

func newTestEnv(t *testing.T, token string) *testEnv {
	t.Helper()
	st := store.NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.DefaultConfig()
	cfg.NodeName = "edge-1"
	cfg.Role = core.RoleHub
	cfg.Web.AuthToken = token
	cfg.Provider.APIKey = "sk-super-secret-initial-key"
	cfg.Provider.Tier2APIKey = "sk-tier2-secret-key"

	eb := bus.New()
	ag := &fakeAgent{askResp: "2 exposed ports checked"}
	cloud := &fakeCloud{}
	hub := &fakeHub{
		nodes: []core.NodeInfo{
			{
				ID:            "node-1",
				Name:          "prod-eu-1",
				Status:        core.NodeStatusOnline,
				LastHeartbeat: time.Now().UTC(),
				LastSeq:       42,
				BinarySHA256:  "abcdef1234567890",
				CloudProvider: "hetzner",
			},
		},
	}

	srv := New(Deps{
		Config:          cfg,
		Store:           st,
		EventBus:        eb,
		AgentEngine:     ag,
		HubDispatcher:   hub,
		HubFingerprint:  "SHA256:test-web-hub-fp",
		CloudController: cloud,
		TestLLMFn:       func(context.Context) error { return nil },
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{
				NodeID:        "edge-1",
				Timestamp:     time.Now().UTC(),
				CPUPct:        22.5,
				MemTotalBytes: 8 << 30,
				MemAvailBytes: 5 << 30,
				DiskPct:       41.2,
				Load1:         0.45,
				Status:        core.SurvivalOK,
			}
		},
		PortsFn: func(context.Context) []core.PortExposure {
			return []core.PortExposure{
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx"},
				{Proto: "tcp", LocalAddr: "127.0.0.1", Port: 5432, Public: false, ProcessName: "postgres"},
			}
		},
		ServicesFn: func(context.Context) []core.ServiceStatus {
			return []core.ServiceStatus{
				{Name: "nginx", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true},
			}
		},
		ScanFn: func(context.Context) error { return nil },
		VulnScanFn: func(scanCtx context.Context) ([]core.VulnFinding, error) {
			findings := []core.VulnFinding{
				{
					ID:             "v-1",
					NodeID:         "edge-1",
					CVE:            "CVE-2026-0001",
					KEV:            true,
					CVSS:           9.8,
					Pkg:            "openssl",
					Version:        "3.0.1",
					Ecosystem:      "deb",
					Service:        "nginx",
					Exposed:        true,
					PatchAvailable: true,
					PatchVersion:   "3.0.2",
					Status:         core.VulnStatusOpen,
					DetectedAt:     time.Now().UTC(),
					UpdatedAt:      time.Now().UTC(),
				},
			}
			_ = st.UpsertVulnsBatch(scanCtx, findings)
			return findings, nil
		},
		DisableServiceFn: func(context.Context, string, string) error { return nil },
		RestoreServiceFn: func(context.Context, string, string) error { return nil },
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "TOPSECRET", "[REDACTED_CUSTOM]")
		},
	})
	srv.keepaliveEvery = 50 * time.Millisecond

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{srv: srv, ts: ts, store: st, bus: eb, cfg: cfg, agent: ag, cloud: cloud, hub: hub}
}

func doReq(t *testing.T, method, url, bearer string, body any) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp
}

func TestAuthEnforcementAndCookieLogin(t *testing.T) {
	env := newTestEnv(t, "test-token-123")

	// /api/health is public and includes security headers.
	res := doReq(t, http.MethodGet, env.ts.URL+"/api/health", "", nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", res.StatusCode)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}

	// Protected endpoints return 401 without token.
	for _, path := range []string{"/api/overview", "/api/incidents", "/api/providers", "/api/stream"} {
		r := doReq(t, http.MethodGet, env.ts.URL+path, "", nil)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s without auth, got %d", path, r.StatusCode)
		}
	}

	// Valid Bearer header succeeds.
	r := doReq(t, http.MethodGet, env.ts.URL+"/api/overview", "test-token-123", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", r.StatusCode)
	}

	// Bad login returns 401.
	bad := doReq(t, http.MethodPost, env.ts.URL+"/api/login", "", map[string]string{"token": "wrong"})
	bad.Body.Close()
	if bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on bad login, got %d", bad.StatusCode)
	}

	// Valid login sets HttpOnly SameSite=Strict cookie.
	loginRes := doReq(t, http.MethodPost, env.ts.URL+"/api/login", "", map[string]string{"token": "test-token-123"})
	defer loginRes.Body.Close()
	if loginRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginRes.StatusCode)
	}
	var authCookie *http.Cookie
	for _, c := range loginRes.Cookies() {
		if c.Name == authCookieName {
			authCookie = c
			break
		}
	}
	if authCookie == nil {
		t.Fatalf("expected %s cookie to be set", authCookieName)
	}
	if !authCookie.HttpOnly || authCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly + SameSite=Strict cookie, got %+v", authCookie)
	}

	// Cookie grants access to protected endpoint.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/overview", nil)
	req.AddCookie(authCookie)
	cr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("cookie request failed: %v", err)
	}
	cr.Body.Close()
	if cr.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with cookie, got %d", cr.StatusCode)
	}

	// Empty configured token generates an ephemeral token (no open bypass).
	ephemeral := newTestEnv(t, "")
	unauth := doReq(t, http.MethodGet, ephemeral.ts.URL+"/api/overview", "", nil)
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when AuthToken is empty, got %d", unauth.StatusCode)
	}
	okEph := doReq(t, http.MethodGet, ephemeral.ts.URL+"/api/overview", ephemeral.srv.AuthToken(), nil)
	okEph.Body.Close()
	if okEph.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with ephemeral token, got %d", okEph.StatusCode)
	}
}

func TestEndpointsCRUDAndWorkflows(t *testing.T) {
	env := newTestEnv(t, "tok")
	ctx := context.Background()

	// Seed metrics, incident, step, evidence, audit action, spend.
	now := time.Now().UTC()
	_ = env.store.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:        "edge-1",
		Timestamp:     now.Add(-2 * time.Minute),
		CPUPct:        15,
		MemTotalBytes: 8 << 30,
		MemAvailBytes: 6 << 30,
		Status:        core.SurvivalOK,
	})
	_ = env.store.SaveMetrics(ctx, &core.SurvivalMetrics{
		NodeID:        "edge-1",
		Timestamp:     now.Add(-1 * time.Minute),
		CPUPct:        35,
		MemTotalBytes: 8 << 30,
		MemAvailBytes: 4 << 30,
		Status:        core.SurvivalOK,
	})
	inc := &core.Incident{
		ID:                "inc-1",
		NodeID:            "edge-1",
		Source:            "intrusion",
		Title:             "Suspicious shell",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		Summary:           "Found token TOPSECRET and api_key=sk-1234567890abcdef",
		Evidence:          "Authorization: Bearer supersecretvalue",
		CanResolve:        true,
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "fp-shell-1",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := env.store.SaveIncident(ctx, inc); err != nil {
		t.Fatalf("save incident: %v", err)
	}
	_ = env.store.SaveAgentStep(ctx, &core.AgentStep{
		ID:         "step-1",
		IncidentID: "inc-1",
		StepNum:    1,
		Phase:      core.PhaseTriage,
		ToolName:   "proc_list",
		Reasoning:  "checking process tree",
		TokensIn:   1000,
		TokensOut:  200,
		CostUSD:    0.001,
		CreatedAt:  now,
	})
	_ = env.store.SaveEvidence(ctx, &core.EvidenceItem{
		ID:         "ev-1",
		IncidentID: "inc-1",
		NodeID:     "edge-1",
		Kind:       "log",
		Path:       "/var/log/auth.log",
		Summary:    "matched TOPSECRET",
		CreatedAt:  now,
	})
	deadman := now.Add(5 * time.Minute)
	_ = env.store.SaveAction(ctx, &core.ActionRecord{
		ID:               "act-1",
		IncidentID:       "inc-1",
		NodeID:           "edge-1",
		ActionType:       "firewall_block",
		Target:           "203.0.113.9",
		Status:           core.ActionStatusApplied,
		DeadmanExpiresAt: &deadman,
		CreatedAt:        now,
	})
	_ = env.store.RecordLLMUsage(ctx, &core.LLMUsage{
		ID:           "u-1",
		Date:         now.Format("2006-01-02"),
		Provider:     "openrouter",
		Model:        "deepseek-flash",
		TokensIn:     1000,
		TokensOut:    200,
		CachedTokens: 600,
		CostUSD:      0.15,
		CreatedAt:    now,
	})

	// Overview.
	r := doReq(t, http.MethodGet, env.ts.URL+"/api/overview", "tok", nil)
	var ov map[string]any
	_ = json.NewDecoder(r.Body).Decode(&ov)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || ov["exposed_ports"].(float64) != 1 || ov["active_incidents"].(float64) != 1 {
		t.Fatalf("unexpected overview: %d %+v", r.StatusCode, ov)
	}

	// Metrics history sorted chronologically (oldest -> newest).
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/metrics/history", "tok", nil)
	var hist []core.SurvivalMetrics
	_ = json.NewDecoder(r.Body).Decode(&hist)
	r.Body.Close()
	if len(hist) != 2 || !hist[0].Timestamp.Before(hist[1].Timestamp) {
		t.Fatalf("expected 2 chronologically ordered metrics, got %+v", hist)
	}

	// Incidents list + compromise filter + detail.
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/incidents?filter=compromise", "tok", nil)
	var incs []core.Incident
	_ = json.NewDecoder(r.Body).Decode(&incs)
	r.Body.Close()
	if len(incs) != 1 || incs[0].ID != "inc-1" {
		t.Fatalf("unexpected compromise filter result: %+v", incs)
	}

	r = doReq(t, http.MethodGet, env.ts.URL+"/api/incidents/inc-1", "tok", nil)
	var detail map[string]any
	_ = json.NewDecoder(r.Body).Decode(&detail)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || len(detail["agent_steps"].([]any)) != 1 || len(detail["evidence"].([]any)) != 1 {
		t.Fatalf("unexpected incident detail: %d %+v", r.StatusCode, detail)
	}

	// Export Markdown & HTML must redact secrets.
	for _, fmtName := range []string{"md", "html"} {
		er := doReq(t, http.MethodGet, env.ts.URL+"/api/incidents/inc-1/export?format="+fmtName, "tok", nil)
		raw, _ := io.ReadAll(er.Body)
		er.Body.Close()
		s := string(raw)
		if er.StatusCode != http.StatusOK {
			t.Fatalf("export %s failed: %d", fmtName, er.StatusCode)
		}
		if strings.Contains(s, "TOPSECRET") || strings.Contains(s, "sk-1234567890abcdef") || strings.Contains(s, "supersecretvalue") {
			t.Fatalf("export %s leaked unredacted secret: %s", fmtName, s)
		}
		if !strings.Contains(s, "[REDACTED_CUSTOM]") {
			t.Fatalf("export %s missing custom redaction marker", fmtName)
		}
	}

	// Ports, services, and vulns GET endpoints.
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/ports", "tok", nil)
	var gotPorts []core.PortExposure
	if err := json.NewDecoder(r.Body).Decode(&gotPorts); err != nil {
		t.Fatalf("decode /api/ports: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || len(gotPorts) != 2 || gotPorts[0].Port != 443 {
		t.Fatalf("unexpected /api/ports: status=%d ports=%+v", r.StatusCode, gotPorts)
	}

	r = doReq(t, http.MethodGet, env.ts.URL+"/api/services", "tok", nil)
	var gotServices []core.ServiceStatus
	if err := json.NewDecoder(r.Body).Decode(&gotServices); err != nil {
		t.Fatalf("decode /api/services: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || len(gotServices) != 1 || gotServices[0].Name != "nginx" {
		t.Fatalf("unexpected /api/services: status=%d services=%+v", r.StatusCode, gotServices)
	}

	// Resolve incident (decode JSON + check agent call).
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/incidents/inc-1/resolve", "tok", map[string]string{"action": "contain"})
	var resolvedInc core.Incident
	if err := json.NewDecoder(r.Body).Decode(&resolvedInc); err != nil {
		t.Fatalf("decode resolve response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || env.agent.lastAction != core.ActionContain || resolvedInc.Status != core.IncidentStatusContained {
		t.Fatalf("resolve failed: status=%d action=%s inc=%+v", r.StatusCode, env.agent.lastAction, resolvedInc)
	}

	// Trust & mute incident (decode JSON + verify store side effects).
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/incidents/inc-1/trust", "tok", map[string]any{"ttl_days": 30, "note": "known"})
	var trustResp struct {
		TrustRule core.TrustRule `json:"trust_rule"`
		Incident  core.Incident  `json:"incident"`
	}
	if err := json.NewDecoder(r.Body).Decode(&trustResp); err != nil {
		t.Fatalf("decode trust incident response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || trustResp.Incident.Status != core.IncidentStatusIgnored || trustResp.TrustRule.ID == "" {
		t.Fatalf("trust incident failed: status=%d resp=%+v", r.StatusCode, trustResp)
	}
	if storedInc, err := env.store.GetIncident(ctx, "inc-1"); err != nil || storedInc.Status != core.IncidentStatusIgnored {
		t.Fatalf("expected inc-1 status=ignored in store, got %+v (err=%v)", storedInc, err)
	}
	if rules, err := env.store.ListTrustRules(ctx, "fingerprint"); err != nil || len(rules) == 0 {
		t.Fatalf("expected persisted fingerprint trust rule in store, got %+v (err=%v)", rules, err)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/incidents/inc-1/mute", "tok", map[string]any{"hours": 24})
	var muteResp struct {
		TrustRule core.TrustRule `json:"trust_rule"`
		Incident  core.Incident  `json:"incident"`
	}
	if err := json.NewDecoder(r.Body).Decode(&muteResp); err != nil {
		t.Fatalf("decode mute incident response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || muteResp.Incident.Status != core.IncidentStatusMuted || muteResp.TrustRule.ID == "" {
		t.Fatalf("mute incident failed: status=%d resp=%+v", r.StatusCode, muteResp)
	}
	if storedInc, err := env.store.GetIncident(ctx, "inc-1"); err != nil || storedInc.Status != core.IncidentStatusMuted {
		t.Fatalf("expected inc-1 status=muted in store, got %+v (err=%v)", storedInc, err)
	}

	// Trust CRUD: GET /api/trust + POST /api/trust + DELETE /api/trust/{id}.
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/trust", "tok", map[string]any{
		"scope":      "ip",
		"match_expr": "198.51.100.7",
		"note":       "office vpn",
		"ttl_days":   14,
	})
	var createdRule core.TrustRule
	if err := json.NewDecoder(r.Body).Decode(&createdRule); err != nil {
		t.Fatalf("decode create trust rule: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusCreated || createdRule.ID == "" || createdRule.Scope != "ip" {
		t.Fatalf("create trust failed: status=%d rule=%+v", r.StatusCode, createdRule)
	}
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/trust?scope=ip", "tok", nil)
	var listedRules []core.TrustRule
	if err := json.NewDecoder(r.Body).Decode(&listedRules); err != nil {
		t.Fatalf("decode GET /api/trust: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || len(listedRules) != 1 || listedRules[0].ID != createdRule.ID {
		t.Fatalf("GET /api/trust mismatch: status=%d rules=%+v", r.StatusCode, listedRules)
	}
	r = doReq(t, http.MethodDelete, env.ts.URL+"/api/trust/"+createdRule.ID, "tok", nil)
	var delResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&delResp); err != nil {
		t.Fatalf("decode DELETE /api/trust: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || delResp["ok"] != true {
		t.Fatalf("DELETE /api/trust failed: status=%d resp=%+v", r.StatusCode, delResp)
	}
	if remaining, _ := env.store.ListTrustRules(ctx, "ip"); len(remaining) != 0 {
		t.Fatalf("expected deleted trust rule removed from store, got %+v", remaining)
	}

	// Vulns scan + GET /api/vulns + quarantine + restore + accept (decode JSON + check store effects).
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/vulns/scan", "tok", nil)
	var scanResp struct {
		OK    bool               `json:"ok"`
		Count int                `json:"count"`
		Vulns []core.VulnFinding `json:"vulns"`
	}
	if err := json.NewDecoder(r.Body).Decode(&scanResp); err != nil {
		t.Fatalf("decode vuln scan response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !scanResp.OK || scanResp.Count != 1 || len(scanResp.Vulns) != 1 || scanResp.Vulns[0].ID != "v-1" {
		t.Fatalf("vuln scan failed: status=%d resp=%+v", r.StatusCode, scanResp)
	}
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/vulns", "tok", nil)
	var listedVulns []core.VulnFinding
	if err := json.NewDecoder(r.Body).Decode(&listedVulns); err != nil {
		t.Fatalf("decode GET /api/vulns: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || len(listedVulns) != 1 || listedVulns[0].ID != "v-1" {
		t.Fatalf("GET /api/vulns failed: status=%d vulns=%+v", r.StatusCode, listedVulns)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/vulns/v-1/quarantine", "tok", nil)
	var qVuln core.VulnFinding
	if err := json.NewDecoder(r.Body).Decode(&qVuln); err != nil {
		t.Fatalf("decode quarantine response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || qVuln.Status != core.VulnStatusQuarantined {
		t.Fatalf("quarantine failed: status=%d vuln=%+v", r.StatusCode, qVuln)
	}
	if storedV, err := env.store.GetVuln(ctx, "v-1"); err != nil || storedV.Status != core.VulnStatusQuarantined {
		t.Fatalf("expected v-1 quarantined in store, got %+v (err=%v)", storedV, err)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/vulns/v-1/restore", "tok", nil)
	var restVuln core.VulnFinding
	if err := json.NewDecoder(r.Body).Decode(&restVuln); err != nil {
		t.Fatalf("decode restore response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || restVuln.Status != core.VulnStatusOpen {
		t.Fatalf("restore failed: status=%d vuln=%+v", r.StatusCode, restVuln)
	}
	if storedV, err := env.store.GetVuln(ctx, "v-1"); err != nil || storedV.Status != core.VulnStatusOpen {
		t.Fatalf("expected v-1 restored to open in store, got %+v (err=%v)", storedV, err)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/vulns/v-1/accept", "tok", map[string]any{"days": 7})
	var accResp struct {
		Vuln      core.VulnFinding `json:"vuln"`
		TrustRule core.TrustRule   `json:"trust_rule"`
	}
	if err := json.NewDecoder(r.Body).Decode(&accResp); err != nil {
		t.Fatalf("decode accept response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || accResp.Vuln.Status != core.VulnStatusAccepted || accResp.TrustRule.Scope != "cve" || accResp.TrustRule.MatchExpr != "CVE-2026-0001" {
		t.Fatalf("accept failed: status=%d resp=%+v", r.StatusCode, accResp)
	}
	if storedV, err := env.store.GetVuln(ctx, "v-1"); err != nil || storedV.Status != core.VulnStatusAccepted {
		t.Fatalf("expected v-1 accepted in store, got %+v (err=%v)", storedV, err)
	}

	// Nodes + join token + cloud action.
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/nodes", "tok", nil)
	var nodes []core.NodeInfo
	_ = json.NewDecoder(r.Body).Decode(&nodes)
	r.Body.Close()
	if len(nodes) != 1 || nodes[0].ID != "node-1" {
		t.Fatalf("unexpected nodes: %+v", nodes)
	}
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/token", "tok", map[string]string{"name": "prod-us-1"})
	var tokResp map[string]any
	_ = json.NewDecoder(r.Body).Decode(&tokResp)
	r.Body.Close()
	cmdStr, _ := tokResp["command"].(string)
	hubURLStr, _ := tokResp["hub_url"].(string)
	if r.StatusCode != http.StatusOK ||
		!strings.Contains(cmdStr, "curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sudo sh -s -- --join ") ||
		strings.Contains(cmdStr, "vigil join ") ||
		!strings.Contains(cmdStr, "tok-prod-us-1") ||
		!strings.Contains(cmdStr, "--node-name 'prod-us-1'") ||
		!strings.Contains(cmdStr, "--hub-fp 'SHA256:test-web-hub-fp'") ||
		!strings.HasPrefix(hubURLStr, "wss://") ||
		!strings.Contains(hubURLStr, ":8443") {
		t.Fatalf("unexpected join token response: %d %+v", r.StatusCode, tokResp)
	}
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/nodes/node-1/cloud", "tok", map[string]string{"action": "snapshot"})
	var cloudResp map[string]any
	_ = json.NewDecoder(r.Body).Decode(&cloudResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || cloudResp["snapshot_id"] != "snap-123" {
		t.Fatalf("unexpected cloud response: %d %+v", r.StatusCode, cloudResp)
	}

	// Providers GET never exposes raw API key; same-host PUT preserves keys;
	// changing preset/base_url host WITHOUT a new key MUST CLEAR saved keys (never exfil!).
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/providers", "tok", nil)
	rawProv, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if strings.Contains(string(rawProv), "sk-super-secret-initial-key") {
		t.Fatalf("GET /api/providers leaked raw api_key")
	}
	// Same preset & same host preserves masked/omitted keys.
	r = doReq(t, http.MethodPut, env.ts.URL+"/api/providers", "tok", map[string]any{
		"api_key":          maskedSecretDisplay,
		"tier2_api_key":    "",
		"daily_budget_usd": 4.25,
	})
	var sameHostProv map[string]any
	_ = json.NewDecoder(r.Body).Decode(&sameHostProv)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || env.cfg.Provider.APIKey != "sk-super-secret-initial-key" || env.cfg.Provider.Tier2APIKey != "sk-tier2-secret-key" {
		t.Fatalf("same-host PUT /api/providers unexpectedly altered keys: status=%d cfg=%+v", r.StatusCode, env.cfg.Provider)
	}
	// Changing preset to deepseek without a newly supplied non-masked key MUST clear saved API keys!
	r = doReq(t, http.MethodPut, env.ts.URL+"/api/providers", "tok", map[string]any{
		"preset":           "deepseek",
		"api_key":          maskedSecretDisplay,
		"tier2_api_key":    "",
		"daily_budget_usd": 5.5,
	})
	var changedProv map[string]any
	_ = json.NewDecoder(r.Body).Decode(&changedProv)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers failed: %d", r.StatusCode)
	}
	if env.cfg.Provider.APIKey != "" {
		t.Fatalf("preset change carried over saved APIKey (key exfil bug): %q", env.cfg.Provider.APIKey)
	}
	if env.cfg.Provider.Tier2APIKey != "" {
		t.Fatalf("preset change carried over inherited Tier2APIKey (key exfil bug): %q", env.cfg.Provider.Tier2APIKey)
	}
	if changedProv["has_api_key"] != false || changedProv["has_tier2_api_key"] != false {
		t.Fatalf("expected has_api_key=false and has_tier2_api_key=false after preset switch, got %+v", changedProv)
	}
	if env.cfg.Provider.Preset != "deepseek" || env.cfg.Provider.DailyBudgetUSD != 5.5 {
		t.Fatalf("PUT /api/providers did not apply updates: %+v", env.cfg.Provider)
	}
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/providers/test", "tok", nil)
	var testResp map[string]any
	_ = json.NewDecoder(r.Body).Decode(&testResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || testResp["ok"] != true {
		t.Fatalf("provider test failed: %d %+v", r.StatusCode, testResp)
	}

	// Audit list + confirm + undo (decode JSON + verify store effects).
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/audit", "tok", nil)
	var acts []core.ActionRecord
	_ = json.NewDecoder(r.Body).Decode(&acts)
	r.Body.Close()
	if len(acts) < 1 {
		t.Fatalf("expected audit actions")
	}
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/audit/act-1/confirm", "tok", nil)
	var confirmResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&confirmResp); err != nil {
		t.Fatalf("decode audit confirm: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || confirmResp["ok"] != true || confirmResp["status"] != core.ActionStatusConfirmed {
		t.Fatalf("audit confirm failed: status=%d resp=%+v", r.StatusCode, confirmResp)
	}
	if actsAfter, _ := env.store.ListActions(ctx, "inc-1", "", 10); len(actsAfter) != 1 || actsAfter[0].Status != core.ActionStatusConfirmed {
		t.Fatalf("expected act-1 confirmed in store, got %+v", actsAfter)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/audit/act-1/undo", "tok", nil)
	var undoResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&undoResp); err != nil {
		t.Fatalf("decode audit undo: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || undoResp["ok"] != true || undoResp["status"] != core.ActionStatusUndone {
		t.Fatalf("audit undo failed: status=%d resp=%+v", r.StatusCode, undoResp)
	}
	if actsAfter, _ := env.store.ListActions(ctx, "inc-1", "", 10); len(actsAfter) != 1 || actsAfter[0].Status != core.ActionStatusUndone {
		t.Fatalf("expected act-1 undone in store, got %+v", actsAfter)
	}

	// Kill switch stop/get/resume.
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/killswitch", "tok", map[string]string{"action": "stop"})
	var ksResp map[string]any
	_ = json.NewDecoder(r.Body).Decode(&ksResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || ksResp["paused"] != true || !env.agent.IsPaused() || env.agent.canceled != 1 {
		t.Fatalf("killswitch stop failed: status=%d resp=%+v paused=%v canceled=%d", r.StatusCode, ksResp, env.agent.IsPaused(), env.agent.canceled)
	}
	r = doReq(t, http.MethodGet, env.ts.URL+"/api/killswitch", "tok", nil)
	ksResp = nil
	_ = json.NewDecoder(r.Body).Decode(&ksResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || ksResp["paused"] != true {
		t.Fatalf("GET /api/killswitch failed: status=%d resp=%+v", r.StatusCode, ksResp)
	}
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/killswitch", "tok", map[string]string{"action": "resume"})
	ksResp = nil
	_ = json.NewDecoder(r.Body).Decode(&ksResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || ksResp["paused"] != false || env.agent.IsPaused() {
		t.Fatalf("killswitch resume failed: status=%d resp=%+v", r.StatusCode, ksResp)
	}

	// Work window, scan, hunt, ask (decode JSON + verify state/agent side effects).
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/work", "tok", map[string]any{"minutes": 30})
	var workResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&workResp); err != nil {
		t.Fatalf("decode /api/work: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || workResp["ok"] != true || workResp["phase"] != string(core.DeployDeploying) || workResp["until"] == "" {
		t.Fatalf("/api/work unexpected response: status=%d resp=%+v", r.StatusCode, workResp)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/scan", "tok", nil)
	var scanOK map[string]any
	if err := json.NewDecoder(r.Body).Decode(&scanOK); err != nil {
		t.Fatalf("decode /api/scan: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || scanOK["ok"] != true {
		t.Fatalf("/api/scan unexpected response: status=%d resp=%+v", r.StatusCode, scanOK)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/hunt", "tok", map[string]any{"node_id": "edge-1"})
	var huntResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&huntResp); err != nil {
		t.Fatalf("decode /api/hunt: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || huntResp["ok"] != true || env.agent.lastHuntID != "edge-1" {
		t.Fatalf("/api/hunt unexpected response: status=%d resp=%+v lastHuntID=%q", r.StatusCode, huntResp, env.agent.lastHuntID)
	}

	r = doReq(t, http.MethodPost, env.ts.URL+"/api/ask", "tok", map[string]any{"prompt": "status?"})
	var askResp map[string]any
	if err := json.NewDecoder(r.Body).Decode(&askResp); err != nil {
		t.Fatalf("decode /api/ask: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || askResp["answer"] != "2 exposed ports checked" || env.agent.lastPrompt != "status?" {
		t.Fatalf("/api/ask unexpected response: status=%d resp=%+v lastPrompt=%q", r.StatusCode, askResp, env.agent.lastPrompt)
	}

	// Logout clears auth cookie with MaxAge=-1.
	r = doReq(t, http.MethodPost, env.ts.URL+"/api/logout", "", nil)
	var logoutResp map[string]any
	_ = json.NewDecoder(r.Body).Decode(&logoutResp)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || logoutResp["ok"] != true {
		t.Fatalf("POST /api/logout failed: status=%d resp=%+v", r.StatusCode, logoutResp)
	}
	clearedCookie := false
	for _, c := range r.Cookies() {
		if c.Name == authCookieName && c.MaxAge < 0 && c.Value == "" {
			clearedCookie = true
		}
	}
	if !clearedCookie {
		t.Fatalf("expected POST /api/logout to expire %s cookie, got %+v", authCookieName, r.Cookies())
	}
}

func TestSSEStreamDeliversBusEvent(t *testing.T) {
	env := newTestEnv(t, "sse-token")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.ts.URL+"/api/stream", nil)
	req.Header.Set("Authorization", "Bearer sse-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}

	scanner := bufio.NewScanner(resp.Body)
	// Consume initial ready event.
	gotReady := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "event: ready") {
			gotReady = true
			break
		}
	}
	if !gotReady {
		t.Fatalf("did not receive ready event")
	}

	env.bus.Publish(core.BusEvent{
		Type:       "agent_step",
		NodeID:     "edge-1",
		IncidentID: "inc-42",
		Payload:    map[string]any{"phase": "triage", "tokens_in": 120},
	})

	foundEvent := false
	foundData := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "event: agent_step" {
			foundEvent = true
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, "inc-42") {
			foundData = true
			break
		}
	}
	if !foundEvent || !foundData {
		t.Fatalf("expected agent_step event with inc-42 payload, got event=%v data=%v", foundEvent, foundData)
	}
}

func TestEmbeddedStaticAssetsZeroExternalURLs(t *testing.T) {
	for _, name := range []string{"static/index.html", "static/app.css"} {
		data, err := fs.ReadFile(staticFS, name)
		if err != nil {
			t.Fatalf("missing embedded asset %s: %v", name, err)
		}
		content := strings.ToLower(string(data))
		if strings.Contains(content, "http://") || strings.Contains(content, "https://") {
			t.Fatalf("embedded asset %s must not contain external http/https URLs", name)
		}
	}
	jsData, err := fs.ReadFile(staticFS, "static/app.js")
	if err != nil {
		t.Fatalf("missing embedded asset static/app.js: %v", err)
	}
	jsLower := strings.ToLower(string(jsData))
	for _, forbidden := range []string{"unpkg.com", "jsdelivr.net", "cdnjs.cloudflare.com", "fonts.googleapis.com", "fonts.gstatic.com", "cdn."} {
		if strings.Contains(jsLower, forbidden) {
			t.Fatalf("embedded static/app.js must not reference external CDN %q", forbidden)
		}
	}
}

func TestSSEStreamTerminatesOnClose(t *testing.T) {
	env := newTestEnv(t, "sse-close-token")
	env.srv.keepaliveEvery = 10 * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.ts.URL+"/api/stream", nil)
	req.Header.Set("Authorization", "Bearer sse-close-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()

	scanner := bufio.NewScanner(resp.Body)
	gotReady := false
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "event: ready") {
			gotReady = true
			break
		}
	}
	if !gotReady {
		t.Fatalf("did not receive ready event")
	}

	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(resp.Body)
		done <- err
	}()

	start := time.Now()
	env.srv.Close()
	env.srv.Close() // must be safe to call multiple times

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean EOF after Close(), got err: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("SSE handler took too long to terminate after Close(): %v", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("active SSE handler did not terminate promptly after Server.Close()")
	}
}

func TestSecureCookieBehindProxyAndPerNodeCloudSnapOff(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "proxy-tok"
	cfg.Web.TrustedProxies = []string{"127.0.0.1", "::1"}
	cfg.Role = core.RoleHub

	perNodeCloud := &fakeCloud{}
	globalCloud := &fakeCloud{}
	hub := &fakeHub{
		nodes: []core.NodeInfo{
			{ID: "pve-1", Name: "proxmox-1", Status: core.NodeStatusOnline, CloudProvider: "proxmox"},
		},
	}

	srv := New(Deps{
		Config:          cfg,
		Store:           st,
		HubDispatcher:   hub,
		CloudController: globalCloud,
		CloudForNodeFn: func(n core.NodeInfo) core.CloudController {
			if n.CloudProvider == "proxmox" {
				return perNodeCloud
			}
			return globalCloud
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Secure cookie set behind TLS-terminating reverse proxy.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/login", bytes.NewBufferString(`{"token":"proxy-tok"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	foundSecure := false
	for _, c := range resp.Cookies() {
		if c.Name == authCookieName && c.Secure {
			foundSecure = true
		}
	}
	if !foundSecure {
		t.Fatalf("expected Secure cookie when X-Forwarded-Proto=https, got %+v", resp.Cookies())
	}

	// Per-node CloudForNodeFn + atomic snap_off.
	r := doReq(t, http.MethodPost, ts.URL+"/api/nodes/pve-1/cloud", "proxy-tok", map[string]string{"action": "snap_off"})
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || body["snapshot_id"] != "snap-123" {
		t.Fatalf("snap_off failed: %d %+v", r.StatusCode, body)
	}
	perNodeCloud.mu.Lock()
	gotPerNode := strings.Join(perNodeCloud.actions, ",")
	perNodeCloud.mu.Unlock()
	if gotPerNode != "snapshot:pve-1,power_off:pve-1" {
		t.Fatalf("expected per-node snapshot+power_off, got %q", gotPerNode)
	}
	globalCloud.mu.Lock()
	gotGlobal := len(globalCloud.actions)
	globalCloud.mu.Unlock()
	if gotGlobal != 0 {
		t.Fatalf("expected global cloud controller unused for pve-1, got %d actions", gotGlobal)
	}

	// Freeze resolve action transitions status to contained cleanly.
	inc := &core.Incident{
		ID:       "inc-freeze-1",
		NodeID:   "pve-1",
		Title:    "Crypto miner",
		Severity: core.SeverityCritical,
		Status:   core.IncidentStatusOpen,
	}
	if err := st.SaveIncident(context.Background(), inc); err != nil {
		t.Fatal(err)
	}
	r = doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-freeze-1/resolve", "proxy-tok", map[string]string{"action": "freeze"})
	var resolved core.Incident
	_ = json.NewDecoder(r.Body).Decode(&resolved)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || resolved.Status != core.IncidentStatusContained {
		t.Fatalf("freeze resolve failed: %d %+v", r.StatusCode, resolved)
	}
}

func TestGraphOverviewAndNodeDrillDown(t *testing.T) {
	const tok = "graph-test-token"
	env := newTestEnv(t, tok)
	st := env.store
	ts := env.ts
	ctx := context.Background()
	now := time.Now().UTC()

	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "vps-edge-1",
		Name:          "vps-edge-1",
		Status:        core.NodeStatusOnline,
		PubKeyFP:      "SHA256:abc123",
		LastHeartbeat: now.Add(-10 * time.Second),
		UptimeSec:     3600,
		UpdatedAt:     now,
	})
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:                "inc-closed-1",
		NodeID:            "vps-edge-1",
		Source:            "fanotify",
		Title:             "Blocked /root canary read on php8.3-fpm",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionFreeze,
		Status:            core.IncidentStatusContained,
		CreatedAt:         now.Add(-5 * time.Minute),
		UpdatedAt:         now.Add(-2 * time.Minute),
	})
	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID:         "vuln-q-1",
		NodeID:     "vps-edge-1",
		CVE:        "CVE-2026-9999",
		KEV:        true,
		CVSS:       9.8,
		Pkg:        "php8.3-fpm",
		Service:    "php8.3-fpm.service",
		Exposed:    true,
		Status:     core.VulnStatusQuarantined,
		DetectedAt: now.Add(-1 * time.Hour),
		UpdatedAt:  now.Add(-30 * time.Minute),
	})
	undoExp := now.Add(23 * time.Hour)
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-g-1",
		IncidentID:    "inc-closed-1",
		NodeID:        "vps-edge-1",
		ActionType:    "freeze_process",
		Target:        "php8.3-fpm.service",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     now.Add(-2 * time.Minute),
	})

	// Hub topology overview.
	r := doReq(t, http.MethodGet, ts.URL+"/api/graph", tok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph status = %d", r.StatusCode)
	}
	var ov graphOverviewResponse
	if err := json.NewDecoder(r.Body).Decode(&ov); err != nil {
		t.Fatalf("decode graph overview: %v", err)
	}
	r.Body.Close()
	if ov.Totals.NodesTotal < 2 {
		t.Fatalf("expected >= 2 nodes (local + vps-edge-1), got %d", ov.Totals.NodesTotal)
	}
	if ov.Totals.ClosedTotal < 3 {
		t.Fatalf("expected >= 3 closed items on graph, got %d", ov.Totals.ClosedTotal)
	}

	// Node drill-down.
	r = doReq(t, http.MethodGet, ts.URL+"/api/graph/vps-edge-1", tok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph/vps-edge-1 status = %d", r.StatusCode)
	}
	var detail graphNodeDetailResponse
	if err := json.NewDecoder(r.Body).Decode(&detail); err != nil {
		t.Fatalf("decode graph node detail: %v", err)
	}
	r.Body.Close()
	if detail.Node.ID != "vps-edge-1" {
		t.Fatalf("expected node vps-edge-1, got %q", detail.Node.ID)
	}
	if len(detail.Services) == 0 || detail.Services[0].LastMonitoredAt.IsZero() {
		t.Fatalf("expected services with last_monitored_at, got %+v", detail.Services)
	}
	if len(detail.Mitigations) < 3 {
		t.Fatalf("expected >= 3 mitigations, got %d", len(detail.Mitigations))
	}
	if len(detail.Edges) == 0 {
		t.Fatalf("expected directed edges in node graph")
	}

	// Unknown node returns 404.
	r = doReq(t, http.MethodGet, ts.URL+"/api/graph/does-not-exist", tok, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown node, got %d", r.StatusCode)
	}
}

type fakeRePinHub struct {
	fakeHub
	mu         sync.Mutex
	lastNodeID string
	lastSHA256 string
	repinCalls int
}

func (h *fakeRePinHub) RePinNode(_ context.Context, nodeID, newBinarySHA256 string) (core.NodeInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.repinCalls++
	h.lastNodeID = nodeID
	h.lastSHA256 = newBinarySHA256
	for i := range h.nodes {
		if h.nodes[i].ID == nodeID {
			h.nodes[i].BinarySHA256 = newBinarySHA256
			h.nodes[i].Status = core.NodeStatusOnline
			return h.nodes[i], nil
		}
	}
	return core.NodeInfo{}, core.ErrNotFound
}

func TestNodeRePinAPI(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Web.AuthToken = "repin-tok"

	hub := &fakeRePinHub{
		fakeHub: fakeHub{
			nodes: []core.NodeInfo{
				{
					ID:           "msk-node-1",
					Name:         "msk-node-1",
					Status:       core.NodeStatusTampered,
					BinarySHA256: "oldhash",
				},
			},
		},
	}

	srv := New(Deps{
		Config:        cfg,
		Store:         st,
		EventBus:      bus.New(),
		HubDispatcher: hub,
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated rejected.
	r := doReq(t, http.MethodPost, ts.URL+"/api/nodes/msk-node-1/repin", "", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", r.StatusCode)
	}

	// Re-pin with explicit binary_sha256.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/msk-node-1/repin", "repin-tok", map[string]string{
		"binary_sha256": "newhash123",
	})
	var resp struct {
		OK   bool          `json:"ok"`
		Node core.NodeInfo `json:"node"`
	}
	if err := json.NewDecoder(r.Body).Decode(&resp); err != nil {
		t.Fatalf("decode repin response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !resp.OK || resp.Node.BinarySHA256 != "newhash123" || resp.Node.Status != core.NodeStatusOnline {
		t.Fatalf("unexpected repin response: status=%d resp=%+v", r.StatusCode, resp)
	}

	// Re-pin with empty body clears binary_sha256.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/msk-node-1/repin", "repin-tok", nil)
	resp = struct {
		OK   bool          `json:"ok"`
		Node core.NodeInfo `json:"node"`
	}{}
	if err := json.NewDecoder(r.Body).Decode(&resp); err != nil {
		t.Fatalf("decode empty repin response: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK || !resp.OK || resp.Node.BinarySHA256 != "" {
		t.Fatalf("unexpected empty-body repin response: status=%d resp=%+v", r.StatusCode, resp)
	}

	// Unknown node returns 404.
	r = doReq(t, http.MethodPost, ts.URL+"/api/nodes/no-such-node/repin", "repin-tok", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown node, got %d", r.StatusCode)
	}
}

func TestGraphActiveServicesNotDroppedAndVulnFields(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-local"
	cfg.Web.AuthToken = "graph-active-tok"

	ctx := context.Background()
	now := time.Now().UTC()

	// 25 alphabetically early quiet services plus zzz-sshd.service with a KEV/patchable CVE.
	svcs := make([]core.ServiceStatus, 0, 26)
	for i := 0; i < 25; i++ {
		svcs = append(svcs, core.ServiceStatus{
			Name:      fmt.Sprintf("aa-quiet-%02d.service", i),
			Kind:      "systemd",
			State:     "active",
			Active:    true,
			Healthy:   true,
			UpdatedAt: now,
		})
	}
	svcs = append(svcs, core.ServiceStatus{
		Name:      "zzz-sshd.service",
		Kind:      "systemd",
		State:     "active",
		Active:    true,
		Healthy:   true,
		UpdatedAt: now,
	})

	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID:             "v-kev-1",
		NodeID:         "hub-local",
		CVE:            "CVE-2026-9999",
		KEV:            true,
		CVSS:           9.8,
		Pkg:            "openssh-server",
		Service:        "zzz-sshd.service",
		Exposed:        true,
		PatchAvailable: true,
		PatchVersion:   "9.9p1",
		Status:         core.VulnStatusOpen,
		DetectedAt:     now,
		UpdatedAt:      now,
	})
	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID:         "v-low-1",
		NodeID:     "hub-local",
		CVE:        "CVE-2026-0001",
		CVSS:       3.1,
		Pkg:        "tzdata",
		Status:     core.VulnStatusOpen,
		DetectedAt: now,
		UpdatedAt:  now,
	})

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
		ServicesFn: func(context.Context) []core.ServiceStatus {
			return svcs
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Overview must expose actionable_vulns = 1 (out of 2 open).
	r := doReq(t, http.MethodGet, ts.URL+"/api/overview", "graph-active-tok", nil)
	var ov map[string]any
	if err := json.NewDecoder(r.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	r.Body.Close()
	if int(ov["open_vulns"].(float64)) != 2 || int(ov["actionable_vulns"].(float64)) != 1 {
		t.Fatalf("expected open_vulns=2 actionable_vulns=1, got open=%v actionable=%v", ov["open_vulns"], ov["actionable_vulns"])
	}

	// Graph node detail must keep zzz-sshd.service, populate kev & patch_available, and have zero dangling edges.
	r = doReq(t, http.MethodGet, ts.URL+"/api/graph/hub-local", "graph-active-tok", nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph/hub-local status = %d", r.StatusCode)
	}
	var detail graphNodeDetailResponse
	if err := json.NewDecoder(r.Body).Decode(&detail); err != nil {
		t.Fatalf("decode graph detail: %v", err)
	}
	r.Body.Close()

	svcSet := map[string]bool{}
	foundSSH := false
	for _, s := range detail.Services {
		svcSet[s.ID] = true
		if s.Name == "zzz-sshd.service" {
			foundSSH = true
		}
	}
	if !foundSSH {
		t.Fatalf("expected active service zzz-sshd.service to be preserved before quiet cap")
	}

	foundKevRisk := false
	for _, rk := range detail.OpenRisks {
		if rk.ID == "vrisk:v-kev-1" {
			foundKevRisk = true
			if !rk.KEV || !rk.PatchAvailable {
				t.Fatalf("expected KEV=true and PatchAvailable=true on graphRiskItem, got %+v", rk)
			}
			if !svcSet[rk.ServiceID] {
				t.Fatalf("expected v-kev-1 ServiceID %q to be in kept services", rk.ServiceID)
			}
		}
	}
	if !foundKevRisk {
		t.Fatalf("expected vrisk:v-kev-1 in open_risks")
	}

	for _, e := range detail.Edges {
		if strings.HasPrefix(e.From, "svc:") && !svcSet[e.From] {
			t.Fatalf("dangling edge from dropped service %q -> %q", e.From, e.To)
		}
	}
}

func TestTrustRuleTTLDaysAndFallback(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "trust-tok"

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, body := range []map[string]any{
		{"scope": "port", "match_expr": "443", "ttl_days": 30},
		{"scope": "port", "match_expr": "8443", "days": 14},
	} {
		r := doReq(t, http.MethodPost, ts.URL+"/api/trust", "trust-tok", body)
		var rule core.TrustRule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			t.Fatalf("decode trust rule: %v", err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("expected 201 for %v, got %d", body, r.StatusCode)
		}
		if rule.ExpiresAt == nil || !rule.ExpiresAt.After(time.Now().UTC().Add(13*24*time.Hour)) {
			t.Fatalf("expected non-nil future expires_at for %v, got %+v", body, rule.ExpiresAt)
		}
	}
}

func TestLoginRateLimiting429AndBoundedMap(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "real-secret-tok"
	cfg.Web.TrustedProxies = []string{"127.0.0.1", "::1"}
	srv := New(Deps{Config: cfg})
	defer srv.Close()

	// Test bounded map capacity on loginRateLimiter directly.
	lim := newLoginRateLimiter(3, 5*time.Minute, 2)
	base := time.Now()
	lim.recordFailure("10.0.0.1", base)
	lim.recordFailure("10.0.0.2", base.Add(time.Second))
	lim.recordFailure("10.0.0.3", base.Add(2*time.Second))
	if len(lim.entries) > 2 {
		t.Fatalf("expected bounded limiter map <= 2, got %d", len(lim.entries))
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 10 failed login attempts from the same IP should return 401.
	for i := 0; i < loginRateLimitMax; i++ {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(`{"token":"wrong"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", "198.51.100.10")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	// 11th attempt must be rate-limited with 429 and Retry-After header.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(`{"token":"real-secret-tok"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "198.51.100.10")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after %d failures, got %d", loginRateLimitMax, resp.StatusCode)
	}
	if ra := resp.Header.Get("Retry-After"); ra == "" {
		t.Fatalf("expected non-empty Retry-After header on 429 response")
	}

	// A different IP must still succeed and not be affected.
	req2, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login", strings.NewReader(`{"token":"real-secret-tok"}`))
	if err != nil {
		t.Fatal(err)
	}
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Real-IP", "198.51.100.11")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for separate IP, got %d", resp2.StatusCode)
	}
}

func TestPrometheusMetricsEndpoint(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-open-1",
		NodeID:    "edge-1",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		Title:     "Suspicious login",
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-closed-1",
		NodeID:    "edge-1",
		Severity:  core.SeverityWarn,
		Status:    core.IncidentStatusResolved,
		Title:     "Old warning",
		CreatedAt: now,
		UpdatedAt: now,
	})
	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-1", NodeID: "edge-1", CVE: "CVE-2026-1111", Pkg: "openssl",
		CVSS: 9.8, KEV: true, Exposed: true, Status: core.VulnStatusOpen,
	})
	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-2", NodeID: "edge-1", CVE: "CVE-2026-2222", Pkg: "curl",
		CVSS: 4.3, KEV: false, Exposed: false, Status: core.VulnStatusOpen,
	})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "edge-1", Name: "edge-1", Status: core.NodeStatusOnline, LastHeartbeat: now})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "edge-2", Name: "edge-2", Status: core.NodeStatusTampered, LastHeartbeat: now})
	_ = st.RecordLLMUsage(ctx, &core.LLMUsage{
		ID:        "u-metrics-1",
		Date:      now.Format("2006-01-02"),
		Provider:  "openrouter",
		Model:     "deepseek-flash",
		TokensIn:  1000,
		TokensOut: 200,
		CostUSD:   0.125,
		CreatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "metrics-tok"
	cfg.Web.MetricsPublic = false

	srv := New(Deps{
		Config: cfg,
		Store:  st,
		SurvivalFn: func(context.Context) core.SurvivalMetrics {
			return core.SurvivalMetrics{
				CPUPct:        42.5,
				MemAvailBytes: 1073741824,
				DiskPct:       61.25,
				Timestamp:     now,
			}
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated must be rejected when MetricsPublic is false.
	r := doReq(t, http.MethodGet, ts.URL+"/metrics", "", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on private /metrics without auth, got %d", r.StatusCode)
	}

	// Authenticated scrape must return Prometheus text format with all required metrics.
	r = doReq(t, http.MethodGet, ts.URL+"/metrics", "metrics-tok", nil)
	bodyBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /metrics, got %d", r.StatusCode)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("expected Prometheus content-type, got %q", ct)
	}
	body := string(bodyBytes)
	for _, want := range []string{
		"vigil_up 1",
		"vigil_cpu_pct 42.50",
		"vigil_mem_avail_bytes 1073741824",
		"vigil_disk_pct 61.25",
		"vigil_incidents_open 1",
		"vigil_vulns_open 2",
		"vigil_vulns_kev 1",
		"vigil_vulns_actionable 1",
		"vigil_nodes_total 2",
		"vigil_nodes_online 1",
		"vigil_nodes_tampered 1",
		"vigil_llm_spend_usd_today 0.125000",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\nfull output:\n%s", want, body)
		}
	}

	// Flipping MetricsPublic=true must permit unauthenticated scrapes.
	srv.cfgMu.Lock()
	srv.deps.Config.Web.MetricsPublic = true
	srv.cfgMu.Unlock()

	r = doReq(t, http.MethodGet, ts.URL+"/metrics", "", nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on public /metrics without auth, got %d", r.StatusCode)
	}
}

func TestGraphRemoteNodeSnapshotVisibility(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "remote-eu-1",
		Name:          "remote-eu-1",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: now,
		UpdatedAt:     now,
	})
	if err := st.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
		NodeID: "remote-eu-1",
		Services: []core.ServiceStatus{
			{Name: "nginx.service", Kind: "systemd", State: "running", Active: true, Healthy: true, User: "www-data", UpdatedAt: now},
			{Name: "postgres.service", Kind: "systemd", State: "running", Active: true, Healthy: true, User: "postgres", UpdatedAt: now},
		},
		Ports: []core.PortExposure{
			{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx", Service: "nginx.service"},
			{Proto: "tcp", LocalAddr: "127.0.0.1", Port: 5432, Public: false, ProcessName: "postgres", Service: "postgres.service"},
		},
		CollectedAt: now,
	}); err != nil {
		t.Fatalf("SaveNodeSnapshot: %v", err)
	}
	_ = st.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-remote-1", NodeID: "remote-eu-1", CVE: "CVE-2026-9999",
		Pkg: "nginx", Service: "nginx.service", CVSS: 8.6, Exposed: true,
		Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
	})
	_ = st.SaveIncident(ctx, &core.Incident{
		ID: "inc-remote-1", NodeID: "remote-eu-1", Severity: core.SeverityHigh,
		Status: core.IncidentStatusOpen, Title: "HTTP flood against nginx",
		Source: "ddos_logs", CreatedAt: now, UpdatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-local"
	cfg.Web.AuthToken = "graph-remote-tok"

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: bus.New(),
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Overview must report real services_count and exposed_ports_count from snapshot.
	r := doReq(t, http.MethodGet, ts.URL+"/api/graph", "graph-remote-tok", nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph status = %d", r.StatusCode)
	}
	var ov graphOverviewResponse
	if err := json.NewDecoder(r.Body).Decode(&ov); err != nil {
		t.Fatalf("decode graph overview: %v", err)
	}
	r.Body.Close()

	var remoteSum *graphNodeSummary
	for i := range ov.Nodes {
		if ov.Nodes[i].ID == "remote-eu-1" {
			remoteSum = &ov.Nodes[i]
			break
		}
	}
	if remoteSum == nil {
		t.Fatalf("remote-eu-1 missing from graph overview")
	}
	if remoteSum.ServicesCount != 2 || remoteSum.ExposedPortsCount != 1 {
		t.Fatalf("expected services_count=2 exposed_ports_count=1, got %+v", remoteSum)
	}

	// Node detail must include snapshot services, ports, and edges attached to nginx.service.
	r = doReq(t, http.MethodGet, ts.URL+"/api/graph/remote-eu-1", "graph-remote-tok", nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph/remote-eu-1 status = %d", r.StatusCode)
	}
	var detail graphNodeDetailResponse
	if err := json.NewDecoder(r.Body).Decode(&detail); err != nil {
		t.Fatalf("decode graph detail: %v", err)
	}
	r.Body.Close()

	if len(detail.Services) != 2 {
		t.Fatalf("expected 2 remote services, got %d (%+v)", len(detail.Services), detail.Services)
	}
	if len(detail.Ports) != 2 {
		t.Fatalf("expected 2 remote ports, got %d", len(detail.Ports))
	}

	var nginxSvc *graphServiceItem
	for i := range detail.Services {
		if detail.Services[i].Name == "nginx.service" {
			nginxSvc = &detail.Services[i]
			break
		}
	}
	if nginxSvc == nil || !nginxSvc.Exposed || len(nginxSvc.Ports) != 1 || nginxSvc.Ports[0] != 443 {
		t.Fatalf("expected exposed nginx.service with port 443, got %+v", nginxSvc)
	}

	attachedVulnEdge := false
	attachedIncEdge := false
	for _, e := range detail.Edges {
		if e.From == nginxSvc.ID && e.To == "vrisk:v-remote-1" {
			attachedVulnEdge = true
		}
		if e.From == nginxSvc.ID && e.To == "risk:inc-remote-1" {
			attachedIncEdge = true
		}
	}
	if !attachedVulnEdge || !attachedIncEdge {
		t.Fatalf("expected remote CVE and incident edges attached to %s, got edges=%+v", nginxSvc.ID, detail.Edges)
	}
}

func TestWebServerTLSConfigHelper(t *testing.T) {
	cfg := config.DefaultConfig()
	srv := New(Deps{Config: cfg})
	defer srv.Close()

	if _, _, ok := srv.TLSConfigured(); ok {
		t.Fatalf("expected TLSConfigured=false by default")
	}
	if err := srv.ListenAndServeWithTLS(nil); err == nil {
		t.Fatalf("expected error for nil http.Server")
	}

	srv.cfgMu.Lock()
	srv.deps.Config.Web.TLSCertPath = "/etc/vigil/web.crt"
	srv.deps.Config.Web.TLSKeyPath = "/etc/vigil/web.key"
	srv.cfgMu.Unlock()

	cert, key, ok := srv.TLSConfigured()
	if !ok || cert != "/etc/vigil/web.crt" || key != "/etc/vigil/web.key" {
		t.Fatalf("unexpected TLSConfigured: cert=%q key=%q ok=%v", cert, key, ok)
	}
}

func TestGraphIPAndCIDRTargetsNeverPromotedToServices(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-fw-1",
		Name:          "edge-fw-1",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: now,
		UpdatedAt:     now,
	})
	_ = st.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
		NodeID: "edge-fw-1",
		Services: []core.ServiceStatus{
			{Name: "nginx.service", Kind: "systemd", State: "running", Active: true, Healthy: true, UpdatedAt: now},
		},
		CollectedAt: now,
	})
	// Attacker IP, CIDR, and IPv6 firewall blocks must NEVER become monitored services.
	for _, a := range []core.ActionRecord{
		{ID: "act-ip4", NodeID: "edge-fw-1", ActionType: "firewall_block", Target: "185.220.101.42", Status: core.ActionStatusConfirmed, CreatedAt: now},
		{ID: "act-cidr", NodeID: "edge-fw-1", ActionType: "firewall_block", Target: "203.0.113.0/24", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-ip6", NodeID: "edge-fw-1", ActionType: "firewall_block", Target: "2001:db8::42", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-svc", NodeID: "edge-fw-1", ActionType: "disable_service", Target: "rogue-proxy.service", Status: core.ActionStatusApplied, CreatedAt: now},
	} {
		rec := a
		_ = st.SaveAction(ctx, &rec)
	}

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-local"
	cfg.Web.AuthToken = "graph-ip-tok"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	r := doReq(t, http.MethodGet, ts.URL+"/api/graph/edge-fw-1", "graph-ip-tok", nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/graph/edge-fw-1 status = %d", r.StatusCode)
	}
	var detail graphNodeDetailResponse
	if err := json.NewDecoder(r.Body).Decode(&detail); err != nil {
		t.Fatalf("decode graph detail: %v", err)
	}
	r.Body.Close()

	svcByID := map[string]bool{}
	for _, sv := range detail.Services {
		svcByID[sv.ID] = true
		if isIPOrCIDRTarget(sv.Name) {
			t.Fatalf("banned IP/CIDR %q was wrongly promoted into services column: %+v", sv.Name, detail.Services)
		}
	}
	if !svcByID["svc:nginx.service"] || !svcByID["svc:rogue-proxy.service"] {
		t.Fatalf("expected nginx.service and rogue-proxy.service in services, got %+v", detail.Services)
	}

	hostAttached := 0
	for _, m := range detail.Mitigations {
		if isIPOrCIDRTarget(m.Target) {
			if m.ServiceID != hostServiceID {
				t.Fatalf("expected IP/CIDR mitigation %s (%s) to attach to %q, got %q", m.ID, m.Target, hostServiceID, m.ServiceID)
			}
			hostAttached++
		}
	}
	if hostAttached != 3 {
		t.Fatalf("expected 3 IP/CIDR mitigations attached to %q, got %d", hostServiceID, hostAttached)
	}

	// Ensure zero dangling svc:* edges.
	for _, e := range detail.Edges {
		if strings.HasPrefix(e.From, "svc:") && !svcByID[e.From] {
			t.Fatalf("dangling edge %+v references absent service", e)
		}
	}
}

func TestAPIBearerAndCookieAuthRateLimiting429(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "api-real-secret"
	cfg.Web.TrustedProxies = []string{"127.0.0.1", "::1"}
	srv := New(Deps{Config: cfg})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 10 failed Bearer/Cookie auth attempts on /api/overview must return 401.
	for i := 0; i < loginRateLimitMax; i++ {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Real-IP", "198.51.100.77")
		if i%2 == 0 {
			req.Header.Set("Authorization", "Bearer wrong-token")
		} else {
			req.AddCookie(&http.Cookie{Name: authCookieName, Value: "wrong-cookie"})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, resp.StatusCode)
		}
	}

	// 11th invalid/unauthenticated request from same IP must return 429 with Retry-After.
	reqBad, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	reqBad.Header.Set("X-Real-IP", "198.51.100.77")
	reqBad.Header.Set("Authorization", "Bearer still-wrong")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failed API auth attempts, got %d", loginRateLimitMax, respBad.StatusCode)
	}
	if respBad.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Valid Bearer and Cookie requests from the same IP MUST remain unaffected (no pre-auth lockout DoS).
	reqValid, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	reqValid.Header.Set("X-Real-IP", "198.51.100.77")
	reqValid.Header.Set("Authorization", "Bearer api-real-secret")
	respValid, err := http.DefaultClient.Do(reqValid)
	if err != nil {
		t.Fatal(err)
	}
	respValid.Body.Close()
	if respValid.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid Bearer despite unauthenticated 429 flood, got %d", respValid.StatusCode)
	}

	// A separate IP with a few failures followed by valid auth must succeed.
	for i := 0; i < 3; i++ {
		badReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
		badReq.Header.Set("X-Real-IP", "198.51.100.88")
		badReq.Header.Set("Authorization", "Bearer nope")
		badResp, err := http.DefaultClient.Do(badReq)
		if err != nil {
			t.Fatal(err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", badResp.StatusCode)
		}
	}
	okReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/overview", nil)
	okReq.Header.Set("X-Real-IP", "198.51.100.88")
	okReq.Header.Set("Authorization", "Bearer api-real-secret")
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid Bearer token for separate IP, got %d", okResp.StatusCode)
	}
}

func TestPrometheusPerNodeStatusMetric(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-a", Name: "node-a", Status: core.NodeStatusOnline, LastHeartbeat: now})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-b", Name: "node-b", Status: core.NodeStatusOffline, LastHeartbeat: now})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-c", Name: "node-c", Status: core.NodeStatusTampered, LastHeartbeat: now})
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-open", NodeID: "node-a", Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now})
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-res", NodeID: "node-a", Status: core.IncidentStatusResolving, CreatedAt: now, UpdatedAt: now})
	_ = st.SaveIncident(ctx, &core.Incident{ID: "i-done", NodeID: "node-a", Status: core.IncidentStatusResolved, CreatedAt: now, UpdatedAt: now})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "prom-tok"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	r := doReq(t, http.MethodGet, ts.URL+"/metrics", "prom-tok", nil)
	raw, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d", r.StatusCode)
	}
	body := string(raw)
	for _, want := range []string{
		"vigil_incidents_open 2",
		`vigil_node_status{node="node-a",status="online"} 1`,
		`vigil_node_status{node="node-b",status="offline"} 1`,
		`vigil_node_status{node="node-c",status="tampered"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q\nfull output:\n%s", want, body)
		}
	}
}

func TestProvidersTier2PricingAndFallbackAPI(t *testing.T) {
	env := newTestEnv(t, "prov-tok")

	payload := map[string]any{
		"tier2_enabled":           true,
		"tier2_model":             "anthropic/claude-sonnet-4",
		"tier2_input_cost_per_m":  3.0,
		"tier2_output_cost_per_m": 15.0,
		"fallback_preset":         "deepseek",
		"fallback_base_url":       "https://api.deepseek.com/v1",
		"fallback_model":          "deepseek-flash",
		"fallback_api_key":        "sk-fallback-secret-1234",
	}
	r := doReq(t, http.MethodPut, env.ts.URL+"/api/providers", "prov-tok", payload)
	raw, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/providers status = %d body = %s", r.StatusCode, string(raw))
	}
	if strings.Contains(string(raw), "sk-fallback-secret-1234") {
		t.Fatalf("raw fallback_api_key leaked in response: %s", string(raw))
	}

	var resp map[string]any
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode providers response: %v", err)
	}
	if resp["tier2_input_cost_per_m"] != 3.0 || resp["tier2_output_cost_per_m"] != 15.0 {
		t.Fatalf("unexpected tier2 pricing: %+v", resp)
	}
	if resp["fallback_preset"] != "deepseek" || resp["fallback_model"] != "deepseek-flash" || resp["has_fallback_api_key"] != true {
		t.Fatalf("unexpected fallback provider fields: %+v", resp)
	}
	if env.cfg.Provider.FallbackAPIKey != "sk-fallback-secret-1234" {
		t.Fatalf("expected FallbackAPIKey persisted on config, got %q", env.cfg.Provider.FallbackAPIKey)
	}
}
