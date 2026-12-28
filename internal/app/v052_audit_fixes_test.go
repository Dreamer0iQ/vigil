package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/web"
)

func TestV052AuditH1_AutonomyCloudKillSafeguardsRemoteUnlockAndMaydayWiring(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := openV052SQLiteStore(t)
	evBus := bus.New()

	var (
		hetznerMu      sync.Mutex
		hetznerActions []string
		createdFWID    = "707"
		createdFWTaken atomic.Bool
		createdFWGone  atomic.Bool
	)
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hetznerMu.Lock()
		hetznerActions = append(hetznerActions, r.Method+" "+r.URL.Path)
		hetznerMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/servers/55555":
			_, _ = w.Write([]byte(`{"server":{"id":55555,"name":"edge-cloud-1","public_net":{"firewalls":[]},"private_net":[]}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/firewalls":
			_, _ = w.Write([]byte(`{"firewalls":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/firewalls":
			createdFWTaken.Store(true)
			_, _ = w.Write([]byte(`{"firewall":{"id":707,"name":"vigil-lock-55555"},"actions":[{"id":1,"status":"success"}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/apply_to_resources"):
			_, _ = w.Write([]byte(`{"actions":[{"id":2,"status":"success"}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/remove_from_resources"):
			_, _ = w.Write([]byte(`{"actions":[{"id":3,"status":"success"}]}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/firewalls/"+createdFWID:
			createdFWGone.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/actions/"):
			_, _ = w.Write([]byte(`{"action":{"id":1,"status":"success"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hetznerSrv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-h1"
	cfg.Policy.AutonomousMode = true
	cfg.Provider.Preset = "openai"
	cfg.Provider.APIKey = "sk-test-h1"
	cfg.Cloud.Provider = "hetzner"
	cfg.Cloud.Endpoint = hetznerSrv.URL + "/v1"
	cfg.Cloud.APIToken = "hz-test-tok"
	cfg.Cloud.InstanceID = "99999" // Hub host's own ID must never be used for self-lock or remote nodes!

	// Enroll remote node with explicit Hetzner binding and an unbound remote node.
	now := time.Now().UTC()
	for _, n := range []core.NodeInfo{
		{
			ID:              "edge-cloud-1",
			Name:            "edge-cloud-1",
			PubKeyFP:        "ed25519:edge-cloud-1",
			Status:          core.NodeStatusOnline,
			CloudProvider:   "hetzner",
			CloudInstanceID: "55555",
			UpdatedAt:       now,
		},
		{
			ID:        "edge-unbound",
			Name:      "edge-unbound",
			PubKeyFP:  "ed25519:edge-unbound",
			Status:    core.NodeStatusOnline,
			UpdatedAt: now,
		},
	} {
		n := n
		if err := st.UpsertNode(ctx, &n); err != nil {
			t.Fatal(err)
		}
	}

	eng := &v052TestAgentEngine{
		triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
			cp := *inc
			cp.Severity = core.SeverityCritical
			cp.Verdict = core.VerdictCompromise
			cp.RecommendedAction = core.ActionCloudKill
			if strings.Contains(inc.ID, "contain") {
				cp.RecommendedAction = core.ActionContain
			}
			cp.Summary = "Compromised remote host"
			cp.UpdatedAt = time.Now().UTC()
			return &cp, nil
		},
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: st, Bus: evBus},
		routedEngine: &hubRoutingEngine{
			inner:     eng,
			localNode: cfg.NodeName,
			store:     st,
			bus:       evBus,
		},
		triage: newTriagePool(1, 32),
	}

	// Wire real hub.Server with wiring.go-style OnMayday -> triage enqueue!
	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:         st,
		Bus:           evBus,
		HubPrivKey:    priv,
		LocalNodeName: cfg.NodeName,
		OnMayday: func(mCtx context.Context, node core.NodeInfo, ev core.SignedEvent) {
			inc, gErr := st.GetIncidentByFingerprint(mCtx, node.ID, fmt.Sprintf("mayday:%s:%d", node.ID, ev.Seq))
			if gErr == nil && inc != nil && inc.Status == core.IncidentStatusOpen && a.triage != nil {
				a.triage.enqueueWithCooldownResult(inc, true)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSrv.Close()
	a.hubSrv = hubSrv

	// 1. Refuse ActionCloudKill on LLM-escalated ordinary warn/high incident (not collector-confirmed MAYDAY/tamper).
	escalatedDDOS := &core.Incident{
		ID:                "inc-llm-escalated-ddos",
		NodeID:            "edge-cloud-1",
		Source:            "ddos_logs",
		Title:             "SSH brute",
		Severity:          core.SeverityCritical, // LLM promoted
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "ssh_brute:edge-cloud-1:203.0.113.10",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = st.SaveIncident(ctx, escalatedDDOS)
	if a.tryAutonomousRemediate(ctx, escalatedDDOS, true) {
		t.Fatal("ActionCloudKill must NOT execute on non-collector-confirmed ddos_logs incident")
	}

	// 2. Deploy/Work window is NOT bypassed when severity/verdict was only LLM-promoted without collector emergency signal.
	a.workMu.Lock()
	a.workUntil = time.Now().UTC().Add(10 * time.Minute)
	a.workMu.Unlock()
	nonEmergencyContain := &core.Incident{
		ID:                "inc-llm-contain-work",
		NodeID:            "edge-cloud-1",
		Source:            "services",
		Title:             "service restarted",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "service_down:edge-cloud-1:systemd:worker.service",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = st.SaveIncident(ctx, nonEmergencyContain)
	if a.tryAutonomousRemediate(ctx, nonEmergencyContain, true) {
		t.Fatal("Deploy/Work window must block LLM-promoted emergency when collector did not emit MAYDAY/tamper/canary")
	}
	a.workMu.Lock()
	a.workUntil = time.Time{}
	a.workMu.Unlock()

	// 3. Pass-2 prompt injection warning MUST block ActionCloudKill even on a mayday: fingerprint.
	pass2PoisonInc := &core.Incident{
		ID:                "inc-pass2-poison-mayday",
		NodeID:            "edge-cloud-1",
		Source:            "intrusion",
		Title:             "MAYDAY: /etc/vigil accessed",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Summary:           "Compromise suspected\n[WARNING: prompt injection signals detected during Pass-2 tool inspection; autonomous actions disabled]",
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "mayday:edge-cloud-1:pass2-poison",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = st.SaveIncident(ctx, pass2PoisonInc)
	if a.tryAutonomousRemediate(ctx, pass2PoisonInc, true) {
		t.Fatal("Pass-2 injection warning must block ActionCloudKill")
	}

	// 4. Unbound remote node cannot trigger Hub's own cloud lock.
	unboundMayday := &core.Incident{
		ID:                "inc-unbound-mayday",
		NodeID:            "edge-unbound",
		Source:            "intrusion",
		Title:             "MAYDAY: canary tripped",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "mayday:edge-unbound:42",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_ = st.SaveIncident(ctx, unboundMayday)
	if a.tryAutonomousRemediate(ctx, unboundMayday, true) {
		t.Fatal("unbound remote node must fail closed for ActionCloudKill")
	}
	if createdFWTaken.Load() {
		t.Fatal("unbound remote node should never hit Hetzner API")
	}

	// 5. Real remote MAYDAY delivered to triagePool executes Hetzner FirewallLockWithSnapshot,
	//    sets 24h UndoExpiresAt, AND undoActionByID executes FirewallUnlock out-of-band!
	triagedDone := make(chan struct{}, 1)
	a.triage.start(ctx, func(wCtx context.Context, inc *core.Incident) {
		a.triageIncident(wCtx, inc)
		select {
		case triagedDone <- struct{}{}:
		default:
		}
	})

	remoteMayday := &core.Incident{
		ID:          "inc-remote-mayday-1",
		NodeID:      "edge-cloud-1",
		Source:      "hub",
		Title:       "MAYDAY: canary",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "mayday:edge-cloud-1:7",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, remoteMayday); err != nil {
		t.Fatal(err)
	}
	// Simulate OnMayday callback finding the saved incident and queueing it!
	loadedMayday, err := st.GetIncidentByFingerprint(ctx, "edge-cloud-1", "mayday:edge-cloud-1:7")
	if err != nil || loadedMayday == nil {
		t.Fatal("expected persisted mayday incident")
	}
	a.triage.enqueueWithCooldownResult(loadedMayday, true)

	select {
	case <-triagedDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for remote MAYDAY triage + autonomous cloud lock")
	}

	if !createdFWTaken.Load() {
		t.Fatal("expected remote MAYDAY ActionCloudKill to create Hetzner firewall lock")
	}
	updatedRemote, err := st.GetIncident(ctx, "inc-remote-mayday-1")
	if err != nil || updatedRemote.Status != core.IncidentStatusContained {
		t.Fatalf("remote MAYDAY status = %q, want contained (err=%v)", updatedRemote.Status, err)
	}

	acts, err := st.ListActions(ctx, "", "edge-cloud-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	var lockAct *core.ActionRecord
	for i := range acts {
		if acts[i].ActionType == "autonomous_cloud_lock" && acts[i].IncidentID == "inc-remote-mayday-1" {
			lockAct = &acts[i]
			break
		}
	}
	if lockAct == nil || lockAct.UndoExpiresAt == nil {
		t.Fatalf("expected reversible autonomous_cloud_lock ActionRecord with 24h UndoExpiresAt, got %+v", acts)
	}

	undoMsg, err := a.undoActionByID(ctx, lockAct.ID)
	if err != nil {
		t.Fatalf("undoActionByID on autonomous_cloud_lock failed: %v", err)
	}
	if !createdFWGone.Load() || !strings.Contains(undoMsg, "Unlocked") {
		t.Fatalf("expected Hetzner FirewallUnlock executed and reported, got gone=%v msg=%q", createdFWGone.Load(), undoMsg)
	}
	reloadedAct, err := st.GetAction(ctx, lockAct.ID)
	if err != nil || reloadedAct.Status != core.ActionStatusUndone {
		t.Fatalf("expected action status undone after cloud unlock, got %+v err=%v", reloadedAct, err)
	}
}

func TestV052AuditH2_EcoModeHonorsPlannedActionsAndPhaseVerify(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-h2"
	cfg.Provider.Preset = "deepseek"
	cfg.Provider.APIKey = "sk-test-h2"
	cfg.Provider.AIMode = core.AIModeEco
	router := llm.NewRouter(cfg.Provider, st)

	var (
		mu          sync.Mutex
		execCalls   []map[string]any
		svcActive   atomic.Bool
		llmResolves atomic.Int32
	)
	svcActive.Store(true)

	reg := newV050StubRegistry(
		&v050StubTool{
			spec: core.ToolSpec{Name: "systemd_action", Mode: core.ToolModeAction},
			fn: func(_ context.Context, raw json.RawMessage) (string, error) {
				var p map[string]any
				_ = json.Unmarshal(raw, &p)
				mu.Lock()
				execCalls = append(execCalls, p)
				mu.Unlock()
				if op, _ := p["op"].(string); op == "stop" {
					svcActive.Store(false)
				}
				return `{"ok":true}`, nil
			},
		},
		&v050StubTool{
			spec: core.ToolSpec{Name: "list_services", Mode: core.ToolModeReadOnly},
			fn: func(_ context.Context, raw json.RawMessage) (string, error) {
				active := svcActive.Load()
				state := "inactive"
				if active {
					state = "active"
				}
				return mustMarshalJSON(map[string]any{
					"services": []core.ServiceStatus{
						{Name: "bad-worker.service", Kind: "systemd", State: state, Active: active, Healthy: true},
					},
				}), nil
			},
		},
	)

	mockLLM := &v052TestAgentEngine{
		resolveFn: func(_ context.Context, inc *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
			llmResolves.Add(1)
			cp := *inc
			cp.Status = core.IncidentStatusResolved
			return &cp, nil
		},
	}

	e := &hubRoutingEngine{
		inner:     mockLLM,
		router:    router,
		baseTools: reg,
		localNode: cfg.NodeName,
		store:     st,
		bus:       evBus,
	}

	// 1. Eco mode MUST follow PlannedActions[0] (stop bad-worker.service), NOT evidence fallback (restart fallback.service),
	//    and MUST execute read-only PhaseVerify (saving Phase: verify AgentStep)!
	now := time.Now().UTC()
	incOK := &core.Incident{
		ID:                "inc-h2-planned-stop",
		NodeID:            cfg.NodeName,
		Source:            "services",
		Title:             "Suspicious worker unit",
		Severity:          core.SeverityHigh,
		Verdict:           core.VerdictMisconfig,
		RecommendedAction: core.ActionResolve,
		CanResolve:        true,
		Status:            core.IncidentStatusOpen,
		Evidence:          `{"unit":"fallback.service"}`,
		PlannedActions: []core.PlannedAction{
			{Tool: "systemd_action", Op: "stop", Target: "bad-worker.service"},
		},
		Fingerprint: "service_down:hub-h2:systemd:fallback.service",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	_ = st.SaveIncident(ctx, incOK)

	res, err := e.ExecuteResolve(ctx, incOK, core.ActionResolve)
	if err != nil {
		t.Fatalf("eco PlannedActions[0] resolve failed: %v", err)
	}
	if res.Status != core.IncidentStatusContained {
		t.Fatalf("expected Contained for PlannedActions[0] stop, got %q", res.Status)
	}
	mu.Lock()
	gotCalls := append([]map[string]any(nil), execCalls...)
	mu.Unlock()
	if len(gotCalls) != 1 || gotCalls[0]["op"] != "stop" || gotCalls[0]["unit"] != "bad-worker.service" {
		t.Fatalf("expected systemd_action op=stop unit=bad-worker.service from PlannedActions[0], got %+v", gotCalls)
	}
	steps, err := st.ListAgentSteps(ctx, "inc-h2-planned-stop")
	if err != nil {
		t.Fatal(err)
	}
	foundVerify := false
	for _, s := range steps {
		if s.Phase == core.PhaseVerify && s.ToolName == "list_services" {
			foundVerify = true
			break
		}
	}
	if !foundVerify {
		t.Fatalf("expected deterministic PhaseVerify AgentStep recorded in store, got %+v", steps)
	}

	// 2. When fresh list_services contradicts expected state after restart (active=false), PhaseVerify reverts incident to open!
	svcActive.Store(false)
	incVerifyFail := &core.Incident{
		ID:                "inc-h2-verify-fail",
		NodeID:            cfg.NodeName,
		Source:            "services",
		Title:             "Worker remains crashed",
		Severity:          core.SeverityHigh,
		RecommendedAction: core.ActionResolve,
		CanResolve:        true,
		Status:            core.IncidentStatusOpen,
		PlannedActions: []core.PlannedAction{
			{Tool: "systemd_action", Op: "restart", Target: "bad-worker.service"},
		},
		Fingerprint: "service_down:hub-h2:systemd:bad-worker.service",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	_ = st.SaveIncident(ctx, incVerifyFail)

	if _, err := e.ExecuteResolve(ctx, incVerifyFail, core.ActionResolve); err == nil {
		t.Fatal("expected ExecuteResolve error when PhaseVerify detects unit stayed inactive")
	}
	gotFail, err := st.GetIncident(ctx, "inc-h2-verify-fail")
	if err != nil || gotFail.Status != core.IncidentStatusOpen || !strings.Contains(gotFail.Summary, "verification failed") {
		t.Fatalf("expected reverted open status + verification failed summary, got status=%q summary=%q err=%v",
			gotFail.Status, gotFail.Summary, err)
	}

	// 3. Multi-step PlannedActions (>1) bypasses ecoDirect and delegates to LLM ExecuteResolve.
	incMulti := &core.Incident{
		ID:                "inc-h2-multistep",
		NodeID:            cfg.NodeName,
		Source:            "services",
		Title:             "Multi-step plan",
		Severity:          core.SeverityHigh,
		RecommendedAction: core.ActionResolve,
		CanResolve:        true,
		Status:            core.IncidentStatusOpen,
		PlannedActions: []core.PlannedAction{
			{Tool: "systemd_action", Op: "stop", Target: "a.service"},
			{Tool: "systemd_action", Op: "restart", Target: "b.service"},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := e.ExecuteResolve(ctx, incMulti, core.ActionResolve); err != nil {
		t.Fatalf("multi-step eco resolve failed: %v", err)
	}
	if llmResolves.Load() != 1 {
		t.Fatalf("multi-step PlannedActions in eco mode must invoke LLM ExecuteResolve, got calls=%d", llmResolves.Load())
	}
}

func TestV052AuditChain4And5AndAutonomyRegressions(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()

	// --- Chain 4: Per-node daily USD spend cap + 1h cap isolates triage & urgent vulns ---
	baseTime := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	curTime := baseTime
	pool := newTriagePoolWithNodeQueueCap(1, 32, 6)
	pool.now = func() time.Time { return curTime }

	// Global budget $2.00 -> per-node daily cap $0.50 (25%).
	if !pool.allowRemoteNodeLLMWithBudget("edge-burn", core.SeverityHigh, 2.00) {
		t.Fatal("initial call below daily cap should be allowed")
	}
	pool.recordRemoteNodeSpend("edge-burn", 0.55)
	if !pool.remoteNodeSpendExceeded("edge-burn", 2.00) {
		t.Fatal("expected remoteNodeSpendExceeded == true after $0.55 on $2.00 global budget")
	}
	if pool.allowRemoteNodeLLMWithBudget("edge-burn", core.SeverityCritical, 2.00) {
		t.Fatal("compromised node over daily USD cap must be denied even for Critical alerts")
	}
	if !pool.allowRemoteNodeLLMWithBudget("edge-healthy", core.SeverityHigh, 2.00) {
		t.Fatal("healthy sibling node must retain full LLM budget")
	}
	// Rollover to next UTC day resets per-node spend!
	curTime = baseTime.Add(24 * time.Hour)
	if pool.remoteNodeSpendExceeded("edge-burn", 2.00) {
		t.Fatal("UTC day rollover should reset per-node USD spend")
	}
	// 1h cap blocks after 20 non-critical calls spread across 10m windows within 1h.
	for i := 0; i < 4; i++ {
		for j := 0; j < 5; j++ {
			if !pool.allowRemoteNodeLLMWithBudget("edge-hour", core.SeverityHigh, 0) {
				t.Fatalf("expected call %d within 1h cap allowed", i*5+j+1)
			}
		}
		curTime = curTime.Add(11 * time.Minute)
	}
	if pool.allowRemoteNodeLLMWithBudget("edge-hour", core.SeverityHigh, 0) {
		t.Fatal("expected 21st high call within 1h rejected by per-node hourly cap")
	}

	// --- Chain 5: mirrorRemoteActionRecordWithArgs cross-checks Target, op, IncidentID ---
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-owned-a",
		NodeID:    "edge-5",
		Source:    "ddos_logs",
		Title:     "SSH brute",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: baseTime,
		UpdatedAt: baseTime,
	}); err != nil {
		t.Fatal(err)
	}
	futureDM := time.Now().UTC().Add(5 * time.Minute)

	// Mismatched target MUST be rejected completely!
	mirrorRemoteActionRecordWithArgs(ctx, st, "edge-5", "firewall_action", map[string]any{
		"op":          "block_ip",
		"ip":          "203.0.113.10",
		"incident_id": "inc-owned-a",
	}, &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-chain5-bad-target",
			ActionType:       "firewall_action",
			Target:           "1.1.1.1", // forged target!
			ParamsJSON:       `{"op":"block_ip","ip":"1.1.1.1"}`,
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &futureDM,
		},
	})
	if _, err := st.GetAction(ctx, "act-chain5-bad-target"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("forged Target action must not be saved, err=%v", err)
	}

	// Non-mutating op (unblock_ip) MUST strip DeadmanExpiresAt!
	mirrorRemoteActionRecordWithArgs(ctx, st, "edge-5", "firewall_action", map[string]any{
		"op":          "unblock_ip",
		"ip":          "203.0.113.10",
		"incident_id": "inc-owned-a",
	}, &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-chain5-unblock-dm",
			ActionType:       "firewall_action",
			Target:           "203.0.113.10",
			ParamsJSON:       `{"op":"unblock_ip","ip":"203.0.113.10"}`,
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &futureDM,
		},
	})
	gotUnblock, err := st.GetAction(ctx, "act-chain5-unblock-dm")
	if err != nil || gotUnblock.DeadmanExpiresAt != nil {
		t.Fatalf("expected DeadmanExpiresAt stripped on unblock_ip, got %+v err=%v", gotUnblock, err)
	}

	// Matching block_ip preserves DeadmanExpiresAt!
	mirrorRemoteActionRecordWithArgs(ctx, st, "edge-5", "firewall_action", map[string]any{
		"op":          "block_ip",
		"ip":          "203.0.113.10",
		"incident_id": "inc-owned-a",
	}, &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-chain5-block-ok",
			ActionType:       "firewall_action",
			Target:           "203.0.113.10",
			ParamsJSON:       `{"op":"block_ip","ip":"203.0.113.10"}`,
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &futureDM,
		},
	})
	gotBlock, err := st.GetAction(ctx, "act-chain5-block-ok")
	if err != nil || gotBlock.DeadmanExpiresAt == nil {
		t.Fatalf("expected DeadmanExpiresAt preserved on valid block_ip, got %+v err=%v", gotBlock, err)
	}

	// --- Autonomy regression 1: SeverityHigh persistence/cron/rootkit/suid/ssh_non_owner_login NEVER auto-dismissed ---
	for _, tc := range []struct {
		id, src, fp string
		sev         core.Severity
	}{
		{"r-pers", "persistence", "persistence:hub:systemd-dropin", core.SeverityHigh},
		{"r-cron", "cron", "cron_suspicious:hub:etc-cron", core.SeverityHigh},
		{"r-rootkit", "intrusion", "rootkit:hub:ldpreload", core.SeverityHigh},
		{"r-suid", "intrusion", "suid:hub:/tmp/sh", core.SeverityHigh},
		{"r-ssh", "ddos_logs", "ssh_non_owner_login:hub:root:1.2.3.4:fp", core.SeverityHigh},
	} {
		inc := &core.Incident{
			ID:                tc.id,
			NodeID:            "hub",
			Source:            tc.src,
			Title:             tc.id,
			Severity:          tc.sev,
			Verdict:           core.VerdictBenignNoise,
			RecommendedAction: core.ActionNone,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tc.fp,
		}
		if shouldAutoDismissBenignNoiseForMode(inc, true) {
			t.Fatalf("Autonomous Mode MUST NOT auto-dismiss high-risk signal %s (%s)", tc.id, tc.fp)
		}
	}

	// --- Autonomy regression 2: Concurrent SetAutonomousMode + SetAIMode + PUT /api/providers loses ZERO updates ---
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-race"
	cfg.Web.AuthToken = "tok-race"
	cfg.Provider.Preset = "openai"
	cfg.Provider.APIKey = "sk-race"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	a := &App{
		cfg:     cfg,
		cfgPath: cfgPath,
		router:  llm.NewRouter(cfg.Provider, st),
		sub:     &Subsystems{Config: cfg, Store: st, Bus: evBus},
	}
	srv := web.New(a.buildWebDeps())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_ = a.SetAutonomousMode(ctx, i%2 == 0)
		}
		_ = a.SetAutonomousMode(ctx, true)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			mode := core.AIModeEco
			if i%2 == 1 {
				mode = core.AIModeDeep
			}
			_, _ = a.SetAIMode(ctx, mode)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			body, _ := json.Marshal(map[string]any{"daily_budget_usd": float64(5 + i)})
			req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/providers", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer tok-race")
			req.Header.Set("Content-Type", "application/json")
			resp, rErr := http.DefaultClient.Do(req)
			if rErr == nil {
				_ = resp.Body.Close()
			}
		}
	}()
	wg.Wait()

	// Final sequential updates settle cleanly without losing earlier unrelated fields.
	if err := a.SetAutonomousMode(ctx, true); err != nil {
		t.Fatal(err)
	}
	reqFinal, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/providers", strings.NewReader(`{"daily_budget_usd":12.5}`))
	reqFinal.Header.Set("Authorization", "Bearer tok-race")
	reqFinal.Header.Set("Content-Type", "application/json")
	respFinal, err := http.DefaultClient.Do(reqFinal)
	if err != nil {
		t.Fatal(err)
	}
	_ = respFinal.Body.Close()

	onDisk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !onDisk.Policy.AutonomousMode || onDisk.Provider.DailyBudgetUSD != 12.5 {
		t.Fatalf("lost update across concurrent config writers: autonomous=%v budget=%v",
			onDisk.Policy.AutonomousMode, onDisk.Provider.DailyBudgetUSD)
	}
}
