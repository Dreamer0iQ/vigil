package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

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

type spyAtomicTrustStore struct {
	*store.MemoryStore
	atomicIncCalls  atomic.Int32
	atomicVulnCalls atomic.Int32
	splitSaveCalls  atomic.Int32
	splitIncCalls   atomic.Int32
	splitVulnCalls  atomic.Int32
}

var _ core.TrustRuleAtomicStore = (*spyAtomicTrustStore)(nil)

func (s *spyAtomicTrustStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	s.splitSaveCalls.Add(1)
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

func (s *spyAtomicTrustStore) UpdateIncidentStatus(ctx context.Context, id, status string) error {
	s.splitIncCalls.Add(1)
	return s.MemoryStore.UpdateIncidentStatus(ctx, id, status)
}

func (s *spyAtomicTrustStore) UpdateVulnStatus(ctx context.Context, id, status string) error {
	s.splitVulnCalls.Add(1)
	return s.MemoryStore.UpdateVulnStatus(ctx, id, status)
}

func (s *spyAtomicTrustStore) SaveTrustRuleAndUpdateIncident(ctx context.Context, rule *core.TrustRule, incidentID, newStatus string) error {
	s.atomicIncCalls.Add(1)
	if atomicStore, ok := any(s.MemoryStore).(core.TrustRuleAtomicStore); ok {
		return atomicStore.SaveTrustRuleAndUpdateIncident(ctx, rule, incidentID, newStatus)
	}
	if err := s.MemoryStore.UpdateIncidentStatus(ctx, incidentID, newStatus); err != nil {
		return err
	}
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

func (s *spyAtomicTrustStore) SaveTrustRuleAndUpdateVuln(ctx context.Context, rule *core.TrustRule, vulnID, newStatus string) error {
	s.atomicVulnCalls.Add(1)
	if atomicStore, ok := any(s.MemoryStore).(core.TrustRuleAtomicStore); ok {
		return atomicStore.SaveTrustRuleAndUpdateVuln(ctx, rule, vulnID, newStatus)
	}
	if err := s.MemoryStore.UpdateVulnStatus(ctx, vulnID, newStatus); err != nil {
		return err
	}
	return s.MemoryStore.SaveTrustRule(ctx, rule)
}

type nonAtomicTrustStore struct {
	core.Store
	failSaveTrust bool
}

func (s *nonAtomicTrustStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	if s.failSaveTrust {
		return errors.New("mock non-atomic SaveTrustRule error")
	}
	return s.Store.SaveTrustRule(ctx, rule)
}

func TestTrustRuleValidationAndAtomicStoreInvocation(t *testing.T) {
	ctx := context.Background()
	spy := &spyAtomicTrustStore{MemoryStore: store.NewMemoryStore()}
	defer spy.Close()

	now := time.Now().UTC()
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID: "inc-at-1", NodeID: "edge-1", Title: "Trust test", Fingerprint: "exposure:edge-1:8080",
		Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
	})
	_ = spy.SaveIncident(ctx, &core.Incident{
		ID: "inc-at-2", NodeID: "edge-1", Title: "Mute test", Fingerprint: "exposure:edge-1:8081",
		Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
	})
	_ = spy.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-at-1", NodeID: "edge-1", CVE: "CVE-2026-4242", Pkg: "openssl", Service: "nginx", Status: core.VulnStatusOpen,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "atomic-tr-tok"
	srv := New(Deps{Config: cfg, Store: spy, EventBus: bus.New()})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Overly broad wildcard expressions (a*, ?a, [a-z]*, 0.0.0.0/0, ::/0) MUST return 400.
	for _, expr := range []string{"*", "a*", "?a", "[a-z]*", "0.0.0.0/0", "::/0"} {
		r1 := doReq(t, http.MethodPost, ts.URL+"/api/trust", "atomic-tr-tok", map[string]any{
			"scope": "service", "match_expr": expr, "ttl_days": 7,
		})
		r1.Body.Close()
		if r1.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/trust expr=%q status=%d, want 400", expr, r1.StatusCode)
		}
		r2 := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-at-1/trust", "atomic-tr-tok", map[string]any{
			"scope": "fingerprint", "match_expr": expr, "ttl_days": 7,
		})
		r2.Body.Close()
		if r2.StatusCode != http.StatusBadRequest {
			t.Errorf("POST /api/incidents/{id}/trust expr=%q status=%d, want 400", expr, r2.StatusCode)
		}
	}

	// 2. Trust, Mute, and Accept Vuln MUST use core.TrustRuleAtomicStore single-tx methods (not split writes).
	rTrust := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-at-1/trust", "atomic-tr-tok", map[string]any{"ttl_days": 7})
	rTrust.Body.Close()
	if rTrust.StatusCode != http.StatusOK {
		t.Fatalf("trust incident status = %d, want 200", rTrust.StatusCode)
	}
	rMute := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-at-2/mute", "atomic-tr-tok", map[string]any{"hours": 12})
	rMute.Body.Close()
	if rMute.StatusCode != http.StatusOK {
		t.Fatalf("mute incident status = %d, want 200", rMute.StatusCode)
	}
	rAccept := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-at-1/accept", "atomic-tr-tok", map[string]any{"days": 7})
	rAccept.Body.Close()
	if rAccept.StatusCode != http.StatusOK {
		t.Fatalf("accept vuln status = %d, want 200", rAccept.StatusCode)
	}

	if spy.atomicIncCalls.Load() != 2 || spy.atomicVulnCalls.Load() != 1 {
		t.Fatalf("atomic calls = (inc=%d, vuln=%d), want (2, 1)", spy.atomicIncCalls.Load(), spy.atomicVulnCalls.Load())
	}
	if spy.splitSaveCalls.Load() != 0 || spy.splitIncCalls.Load() != 0 || spy.splitVulnCalls.Load() != 0 {
		t.Fatalf("unexpected split writes on atomic store: save=%d inc=%d vuln=%d",
			spy.splitSaveCalls.Load(), spy.splitIncCalls.Load(), spy.splitVulnCalls.Load())
	}

	// 3. Minimal non-atomic mock store still rolls back cleanly on SaveTrustRule failure.
	mem := store.NewMemoryStore()
	defer mem.Close()
	_ = mem.SaveIncident(ctx, &core.Incident{
		ID: "inc-na-1", NodeID: "edge-1", Title: "Fallback", Fingerprint: "fp-na-1",
		Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
	})
	_ = mem.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-na-1", NodeID: "edge-1", CVE: "CVE-2026-5555", Pkg: "curl", Service: "nginx", Status: core.VulnStatusOpen,
	})
	na := &nonAtomicTrustStore{Store: mem, failSaveTrust: true}
	if _, ok := any(na).(core.TrustRuleAtomicStore); ok {
		t.Fatal("nonAtomicTrustStore must not implement TrustRuleAtomicStore")
	}
	srvNA := New(Deps{Config: cfg, Store: na})
	defer srvNA.Close()
	tsNA := httptest.NewServer(srvNA.Handler())
	defer tsNA.Close()

	rFailInc := doReq(t, http.MethodPost, tsNA.URL+"/api/incidents/inc-na-1/trust", "atomic-tr-tok", map[string]any{})
	rFailInc.Body.Close()
	if rFailInc.StatusCode != http.StatusInternalServerError {
		t.Fatalf("non-atomic trust status = %d, want 500", rFailInc.StatusCode)
	}
	if inc, _ := mem.GetIncident(ctx, "inc-na-1"); inc.Status != core.IncidentStatusOpen {
		t.Fatalf("non-atomic rollback failed: incident status=%q, want open", inc.Status)
	}
	rFailVuln := doReq(t, http.MethodPost, tsNA.URL+"/api/vulns/v-na-1/accept", "atomic-tr-tok", map[string]any{})
	rFailVuln.Body.Close()
	if rFailVuln.StatusCode != http.StatusInternalServerError {
		t.Fatalf("non-atomic accept status = %d, want 500", rFailVuln.StatusCode)
	}
	if v, _ := mem.GetVuln(ctx, "v-na-1"); v.Status != core.VulnStatusOpen {
		t.Fatalf("non-atomic rollback failed: vuln status=%q, want open", v.Status)
	}
}

type stubRePinHub struct {
	node core.NodeInfo
}

func (h *stubRePinHub) DispatchCommand(context.Context, string, core.CommandRequest) (*core.CommandResponse, error) {
	return &core.CommandResponse{OK: true}, nil
}
func (h *stubRePinHub) ListNodes() []core.NodeInfo             { return []core.NodeInfo{h.node} }
func (h *stubRePinHub) CreateJoinToken(string) (string, error) { return "tok", nil }
func (h *stubRePinHub) RePinNode(context.Context, string, string) (core.NodeInfo, error) {
	return h.node, nil
}

type stubOKCloud struct{}

func (stubOKCloud) FirewallLock(context.Context, core.NodeInfo) error { return nil }
func (stubOKCloud) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "snap-1", nil
}
func (stubOKCloud) PowerOff(context.Context, core.NodeInfo) error { return nil }
func (stubOKCloud) Suspend(context.Context, core.NodeInfo) error  { return nil }
func (stubOKCloud) ProviderName() string                          { return "hetzner" }

func TestSecurityHandlersSurfaceRedactedAuditWarningOnSaveActionFailure(t *testing.T) {
	ctx := context.Background()
	fs := &failingMutationStore{MemoryStore: store.NewMemoryStore()}
	defer fs.Close()
	fs.failSaveAction.Store(true)

	now := time.Now().UTC()
	_ = fs.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-warn-1", NodeID: "edge-1", CVE: "CVE-2026-7777", Pkg: "nginx", Service: "nginx", Status: core.VulnStatusOpen,
	})
	node := core.NodeInfo{
		ID: "edge-1", Name: "edge-1", Status: core.NodeStatusTampered, BinarySHA256: "abc123", LastHeartbeat: now, UpdatedAt: now,
	}
	_ = fs.UpsertNode(ctx, &node)

	var logBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError})))
	defer slog.SetDefault(origLogger)

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "audit-warn-tok"
	srv := New(Deps{
		Config:           cfg,
		Store:            fs,
		HubDispatcher:    &stubRePinHub{node: node},
		CloudController:  stubOKCloud{},
		DisableServiceFn: func(context.Context, string, string) error { return nil },
		RestoreServiceFn: func(context.Context, string, string) error { return nil },
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cases := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"quarantine_vuln", http.MethodPost, "/api/vulns/v-warn-1/quarantine", nil},
		{"restore_vuln", http.MethodPost, "/api/vulns/v-warn-1/restore", nil},
		{"set_cloud_binding", http.MethodPut, "/api/nodes/edge-1/cloud", map[string]any{"provider": "hetzner", "instance_id": "12345"}},
		{"cloud_action", http.MethodPost, "/api/nodes/edge-1/cloud", map[string]any{"action": "firewall_lock"}},
		{"node_repin", http.MethodPost, "/api/nodes/edge-1/repin", map[string]any{}},
		{"node_unquarantine", http.MethodPost, "/api/nodes/edge-1/unquarantine", map[string]any{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := doReq(t, tc.method, ts.URL+tc.path, "audit-warn-tok", tc.body)
			var out map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s %s status = %d, want 200 (body=%+v)", tc.method, tc.path, resp.StatusCode, out)
			}
			warn, _ := out["audit_warning"].(string)
			if strings.TrimSpace(warn) == "" {
				t.Fatalf("%s %s missing audit_warning on SaveAction failure: %+v", tc.method, tc.path, out)
			}
			if strings.Contains(warn, "SecretPass99") {
				t.Fatalf("%s %s audit_warning leaked password: %q", tc.method, tc.path, warn)
			}
		})
	}

	// Verify structured slog.Error output was emitted and redacted.
	logged := logBuf.String()
	if !strings.Contains(logged, `"level":"ERROR"`) || !strings.Contains(logged, "failed to persist audit action") {
		t.Fatalf("expected slog.Error entry for failed audit action, got: %s", logged)
	}
	if strings.Contains(logged, "SecretPass99") {
		t.Fatalf("slog.Error leaked secret password: %s", logged)
	}

	// Verify audit_warning is omitted when SaveAction succeeds.
	fs.failSaveAction.Store(false)
	okResp := doReq(t, http.MethodPost, ts.URL+"/api/vulns/v-warn-1/quarantine", "audit-warn-tok", nil)
	var okOut map[string]any
	_ = json.NewDecoder(okResp.Body).Decode(&okOut)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("quarantine ok status = %d, want 200", okResp.StatusCode)
	}
	if _, present := okOut["audit_warning"]; present {
		t.Fatalf("unexpected audit_warning when SaveAction succeeded: %+v", okOut)
	}
}

func TestV051AuditReversibilityGraphAnd409(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	futureUndo := now.Add(12 * time.Hour)
	futureDM := now.Add(3 * time.Minute)
	pastUndo := now.Add(-1 * time.Hour)

	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:               "act-reversible",
		NodeID:           "hub-main",
		ActionType:       "firewall_action",
		Target:           "203.0.113.10",
		Status:           core.ActionStatusApplied,
		UndoExpiresAt:    &futureUndo,
		DeadmanExpiresAt: &futureDM,
		CreatedAt:        now,
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-confirmed",
		NodeID:        "hub-main",
		ActionType:    "firewall_action",
		Target:        "203.0.113.11",
		Status:        core.ActionStatusConfirmed,
		UndoExpiresAt: &futureUndo,
		CreatedAt:     now.Add(-time.Minute),
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-nonrev-quarantine",
		NodeID:        "hub-main",
		ActionType:    "vuln_quarantine",
		Target:        "nginx.service",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &futureUndo,
		CreatedAt:     now.Add(-2 * time.Minute),
	})
	_ = st.SaveAction(ctx, &core.ActionRecord{
		ID:            "act-expired",
		NodeID:        "hub-main",
		ActionType:    "firewall_action",
		Target:        "203.0.113.12",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &pastUndo,
		CreatedAt:     now.Add(-25 * time.Hour),
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-main"
	cfg.Web.AuthToken = "tok-v051-audit"
	srv := New(Deps{
		Config: cfg,
		Store:  st,
		UndoFn: func(_ context.Context, _ string) error {
			return fmt.Errorf("%w: cannot undo confirmed action", policy.ErrActionNotUndoable)
		},
		ConfirmFn: func(_ context.Context, _ string) error {
			return fmt.Errorf("%w: action not confirmable", policy.ErrActionNotUndoable)
		},
	})
	defer srv.Close()

	// 1. GET /api/audit returns accurate can_undo & can_confirm flags.
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/audit?limit=10", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rrAudit := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAudit, reqAudit)
	if rrAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d, want 200", rrAudit.Code)
	}
	var auditRows []auditActionResponse
	if err := json.Unmarshal(rrAudit.Body.Bytes(), &auditRows); err != nil {
		t.Fatal(err)
	}
	byID := map[string]auditActionResponse{}
	for _, r := range auditRows {
		byID[r.ID] = r
	}
	if !byID["act-reversible"].CanUndo || !byID["act-reversible"].CanConfirm {
		t.Fatalf("act-reversible flags = (%v,%v), want (true,true)", byID["act-reversible"].CanUndo, byID["act-reversible"].CanConfirm)
	}
	if byID["act-confirmed"].CanUndo || byID["act-confirmed"].CanConfirm {
		t.Fatalf("act-confirmed flags = (%v,%v), want (false,false)", byID["act-confirmed"].CanUndo, byID["act-confirmed"].CanConfirm)
	}
	if byID["act-nonrev-quarantine"].CanUndo || byID["act-nonrev-quarantine"].CanConfirm {
		t.Fatalf("act-nonrev-quarantine flags = (%v,%v), want (false,false)", byID["act-nonrev-quarantine"].CanUndo, byID["act-nonrev-quarantine"].CanConfirm)
	}
	if byID["act-expired"].CanUndo {
		t.Fatalf("act-expired can_undo = true, want false")
	}

	// 2. GET /api/graph/hub-main also honors policy.CanUndoAction (never confirmed or vuln_quarantine!).
	reqGraph := httptest.NewRequest(http.MethodGet, "/api/graph/hub-main", nil)
	reqGraph.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rrGraph := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrGraph, reqGraph)
	if rrGraph.Code != http.StatusOK {
		t.Fatalf("GET /api/graph/hub-main = %d", rrGraph.Code)
	}
	var graphDet graphNodeDetailResponse
	_ = json.Unmarshal(rrGraph.Body.Bytes(), &graphDet)
	for _, m := range graphDet.Mitigations {
		switch m.ID {
		case "act:act-reversible":
			if !m.CanUndo || m.UndoExpiresAt == nil {
				t.Fatalf("graph act-reversible expected can_undo=true and undo_expires_at, got %+v", m)
			}
		case "act:act-confirmed", "act:act-nonrev-quarantine", "act:act-expired":
			if m.CanUndo {
				t.Fatalf("graph %s MUST have can_undo=false, got %+v", m.ID, m)
			}
		}
	}

	// 3. POST /undo and POST /confirm return 409 Conflict (not 500) on ErrActionNotUndoable.
	for _, ep := range []string{"/api/audit/act-confirmed/undo", "/api/audit/act-confirmed/confirm"} {
		req := httptest.NewRequest(http.MethodPost, ep, nil)
		req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusConflict {
			t.Fatalf("POST %s status = %d, want 409", ep, rr.Code)
		}
	}
}

func TestV052AutonomyEndpointsAndOverviewField(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-auto-web"
	cfg.Web.AuthToken = "tok-v052-web"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: evBus,
		OnConfigUpdate: func(updated *config.Config) error {
			return updated.Save(cfgPath)
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated requests rejected (401).
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/autonomy", ""},
		{http.MethodPost, "/api/autonomy", `{"autonomous_mode":true}`},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", tc.method, tc.path, resp.StatusCode)
		}
	}

	doAuth := func(method, path, body string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-v052-web")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		resp.Body.Close()
		return resp, m
	}

	// 2. Initial state is false across /api/autonomy and /api/overview.
	r1, g1 := doAuth(http.MethodGet, "/api/autonomy", "")
	if r1.StatusCode != http.StatusOK || g1["autonomous_mode"] != false {
		t.Fatalf("GET /api/autonomy = (%d, %+v), want 200 false", r1.StatusCode, g1)
	}
	rOv1, ov1 := doAuth(http.MethodGet, "/api/overview", "")
	if rOv1.StatusCode != http.StatusOK || ov1["autonomous_mode"] != false {
		t.Fatalf("GET /api/overview autonomous_mode = (%d, %v), want 200 false", rOv1.StatusCode, ov1["autonomous_mode"])
	}

	// 3. Invalid payloads return 400.
	for _, bad := range []string{`{}`, `{bad`, `{"autonomous_mode":true,"enabled":false}`} {
		rBad, _ := doAuth(http.MethodPost, "/api/autonomy", bad)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/autonomy %s = %d, want 400", bad, rBad.StatusCode)
		}
	}

	// 4. Enable Autonomous Mode via POST /api/autonomy -> persists, audits, updates /api/overview, emits SSE.
	rEnable, resEnable := doAuth(http.MethodPost, "/api/autonomy", `{"autonomous_mode":true}`)
	if rEnable.StatusCode != http.StatusOK || resEnable["autonomous_mode"] != true || resEnable["ok"] != true {
		t.Fatalf("POST /api/autonomy enable = (%d, %+v)", rEnable.StatusCode, resEnable)
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil || !reloaded.Policy.AutonomousMode {
		t.Fatalf("expected config on disk to persist autonomous_mode=true, err=%v cfg=%+v", err, reloaded)
	}
	_, ov2 := doAuth(http.MethodGet, "/api/overview", "")
	if ov2["autonomous_mode"] != true {
		t.Fatalf("expected GET /api/overview autonomous_mode=true, got %+v", ov2)
	}
	actions, err := st.ListActions(ctx, "", "", 10)
	if err != nil || len(actions) == 0 || actions[0].ActionType != "autonomy_toggle" {
		t.Fatalf("expected autonomy_toggle audit action saved, got %+v err=%v", actions, err)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "autonomy_updated" {
			t.Fatalf("expected autonomy_updated SSE event, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for autonomy_updated SSE event")
	}

	// 5. Disable via alias `enabled: false`.
	rDisable, resDisable := doAuth(http.MethodPost, "/api/autonomy", `{"enabled":false}`)
	if rDisable.StatusCode != http.StatusOK || resDisable["autonomous_mode"] != false {
		t.Fatalf("POST /api/autonomy disable = (%d, %+v)", rDisable.StatusCode, resDisable)
	}

	// 6. AI Mode REST endpoints (/api/ai-mode, /api/overview, PUT /api/providers).
	for _, unauthReq := range []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/ai-mode", ""},
		{http.MethodPost, "/api/ai-mode", `{"ai_mode":"eco"}`},
	} {
		req, _ := http.NewRequest(unauthReq.method, ts.URL+unauthReq.path, strings.NewReader(unauthReq.body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d, want 401", unauthReq.method, unauthReq.path, resp.StatusCode)
		}
	}

	rMode0, gMode0 := doAuth(http.MethodGet, "/api/ai-mode", "")
	if rMode0.StatusCode != http.StatusOK || gMode0["ai_mode"] != "balanced" {
		t.Fatalf("GET /api/ai-mode = (%d, %+v), want 200 balanced", rMode0.StatusCode, gMode0)
	}
	for _, bad := range []string{`{}`, `{"ai_mode":"turbo"}`, `{"ai_mode":"eco","mode":"deep"}`} {
		rBad, _ := doAuth(http.MethodPost, "/api/ai-mode", bad)
		if rBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /api/ai-mode %s = %d, want 400", bad, rBad.StatusCode)
		}
	}
	rEco, resEco := doAuth(http.MethodPost, "/api/ai-mode", `{"ai_mode":"eco"}`)
	if rEco.StatusCode != http.StatusOK || resEco["ai_mode"] != "eco" || resEco["ok"] != true {
		t.Fatalf("POST /api/ai-mode eco = (%d, %+v)", rEco.StatusCode, resEco)
	}
	_, ovEco := doAuth(http.MethodGet, "/api/overview", "")
	if ovEco["ai_mode"] != "eco" {
		t.Fatalf("expected /api/overview ai_mode=eco, got %+v", ovEco)
	}
	rProv, resProv := doAuth(http.MethodPut, "/api/providers", `{"ai_mode":"deep"}`)
	if rProv.StatusCode != http.StatusOK || resProv["ai_mode"] != "deep" {
		t.Fatalf("PUT /api/providers ai_mode=deep = (%d, %+v)", rProv.StatusCode, resProv)
	}
	reloaded2, err := config.Load(cfgPath)
	if err != nil || reloaded2.Provider.AIMode != "deep" {
		t.Fatalf("expected persisted ai_mode=deep, err=%v cfg=%+v", err, reloaded2)
	}
}

func TestAuditMetadataAndListAuditTrackActionsRegistry(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()
	futureUndo := now.Add(12 * time.Hour)

	for _, rec := range []*core.ActionRecord{
		{
			ID:            "act-cloud-lock-rev",
			NodeID:        "hub-main",
			ActionType:    "cloud_firewall_lock",
			Target:        "hub-main",
			Status:        core.ActionStatusApplied,
			SnapshotJSON:  `{"instance_id":"123"}`,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now,
		},
		{
			ID:            "act-cloud-lock-nonrev",
			NodeID:        "hub-main",
			ActionType:    "cloud_firewall_lock",
			Target:        "hub-main",
			Status:        core.ActionStatusApplied,
			SnapshotJSON:  `{"reversible":false}`,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-time.Second),
		},
		{
			ID:            "act-systemd-restart",
			NodeID:        "hub-main",
			ActionType:    "systemd_restart",
			Target:        "nginx.service",
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-2 * time.Second),
		},
		{
			ID:            "act-docker-restart",
			NodeID:        "hub-main",
			ActionType:    "docker_restart",
			Target:        "web",
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-3 * time.Second),
		},
		{
			ID:            "act-autonomy-toggle",
			NodeID:        "hub-main",
			ActionType:    "autonomy_toggle",
			Target:        "autonomous_mode",
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-4 * time.Second),
		},
		{
			ID:            "act-ai-mode-change",
			NodeID:        "hub-main",
			ActionType:    "ai_mode_change",
			Target:        "ai_mode",
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-5 * time.Second),
		},
		{
			ID:            "act-unknown-action",
			NodeID:        "hub-main",
			ActionType:    "unregistered_action",
			Target:        "target",
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
			CreatedAt:     now.Add(-6 * time.Second),
		},
	} {
		if err := st.SaveAction(ctx, rec); err != nil {
			t.Fatalf("SaveAction(%s): %v", rec.ID, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-audit-meta"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()

	// 1. GET /api/audit/metadata requires authentication.
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/audit/metadata", nil)
	unauthRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRR, unauthReq)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/audit/metadata = %d, want 401", unauthRR.Code)
	}

	// 2. Authenticated GET /api/audit/metadata matches core.CanonicalActionDescriptors().
	req := httptest.NewRequest(http.MethodGet, "/api/audit/metadata", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/audit/metadata = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
	}
	var meta auditMetadataResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	wantDescs := core.CanonicalActionDescriptors()
	if !reflect.DeepEqual(meta.Descriptors, wantDescs) {
		t.Fatalf("GET /api/audit/metadata descriptors mismatch:\ngot:  %+v\nwant: %+v", meta.Descriptors, wantDescs)
	}
	wantNR := core.NonReversibleActionTypes()
	if !reflect.DeepEqual(meta.NonReversibleActionTypes, wantNR) {
		t.Fatalf("GET /api/audit/metadata non_reversible_action_types = %v, want %v", meta.NonReversibleActionTypes, wantNR)
	}

	byName := make(map[string]core.ActionDescriptor, len(meta.Descriptors))
	for _, d := range meta.Descriptors {
		byName[d.Name] = d
	}
	if !byName["cloud_firewall_lock"].Reversible {
		t.Fatal("expected cloud_firewall_lock descriptor to be reversible=true")
	}
	for _, nr := range []string{
		"patch_package", "clean_cache", "kill_process",
		"vuln_quarantine", "vuln_restore",
		"node_repin", "node_unquarantine", "node_set_cloud",
		"cloud_snapshot", "cloud_power_off", "cloud_suspend", "cloud_snap_off",
		"systemd_restart", "docker_restart", "autonomy_toggle", "ai_mode_change",
	} {
		d, ok := byName[nr]
		if !ok || d.Reversible {
			t.Fatalf("expected %q descriptor with reversible=false, got ok=%v desc=%+v", nr, ok, d)
		}
	}

	// 3. GET /api/audit honors internal/actions reversibility (even for non-reversible types missed by policy).
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/audit?limit=20", nil)
	reqAudit.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rrAudit := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAudit, reqAudit)
	if rrAudit.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d, want 200", rrAudit.Code)
	}
	var rows []auditActionResponse
	if err := json.Unmarshal(rrAudit.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode /api/audit: %v", err)
	}
	byID := make(map[string]auditActionResponse, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	if !byID["act-cloud-lock-rev"].CanUndo {
		t.Fatal("expected cloud_firewall_lock with valid undo window to have can_undo=true")
	}
	for _, nonUndoID := range []string{
		"act-cloud-lock-nonrev",
		"act-systemd-restart",
		"act-docker-restart",
		"act-autonomy-toggle",
		"act-ai-mode-change",
		"act-unknown-action",
	} {
		if byID[nonUndoID].CanUndo {
			t.Fatalf("expected %s (%s) to have can_undo=false", nonUndoID, byID[nonUndoID].ActionType)
		}
	}
}

func TestSystemdRestartSnapshotNilUndoExpiryAndAuditCanUndoFalse(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := policy.NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	rec, err := j.RecordAndArm(
		ctx,
		"inc-sysd-restart",
		"hub-main",
		"systemd_action",
		"nginx.service",
		map[string]any{"op": "restart", "unit": "nginx.service"},
		map[string]any{"op": "restart", "reversible": false},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm: %v", err)
	}
	if rec.UndoExpiresAt != nil {
		t.Fatalf("expected systemd_action restart UndoExpiresAt == nil, got %v", rec.UndoExpiresAt)
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-sysd-restart"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/audit?limit=10", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.Web.AuthToken)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/audit = %d, want 200", rr.Code)
	}
	var rows []auditActionResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &rows); err != nil {
		t.Fatalf("decode /api/audit: %v", err)
	}
	var found *auditActionResponse
	for i := range rows {
		if rows[i].ID == rec.ID {
			found = &rows[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("recorded action %s missing from GET /api/audit", rec.ID)
	}
	if found.UndoExpiresAt != nil {
		t.Fatalf("GET /api/audit returned UndoExpiresAt = %v, want nil", found.UndoExpiresAt)
	}
	if found.CanUndo {
		t.Fatalf("GET /api/audit returned can_undo=true for systemd_action restart, want false")
	}
}
