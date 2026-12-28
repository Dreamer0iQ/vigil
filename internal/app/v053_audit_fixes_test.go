package app

import (
	"context"
	"encoding/json"
	"errors"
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
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestV053AuditHigh1_OnMaydayRespectsBudgetAndNeverRunsEmergencyLLM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	var llmCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-v053"
	cfg.Role = core.RoleHub
	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = srv.URL
	cfg.Provider.APIKey = "sk-test"
	cfg.Provider.Model = "m"
	cfg.Provider.DailyBudgetUSD = 1.0

	router := llm.NewRouter(cfg.Provider, st, llm.WithMaxRetries(0))
	pool := newTriagePoolWithNodeQueueCap(1, 2, 10)
	var notifCount atomic.Int32

	a := &App{
		cfg:    cfg,
		router: router,
		sub:    &Subsystems{Store: st, Bus: evBus},
		triage: pool,
		notifierFn: func(_ context.Context, _ *core.Incident) {
			notifCount.Add(1)
		},
		remoteDisp: &stubRemoteDispatcherPatch{},
	}

	// 1. Over per-node daily USD cap -> enqueueRemoteMaydayForTriage MUST bypass LLM completely
	//    and dispatch deterministic Tier-0 triage instead, WITHOUT duplicating open MAYDAY alerts.
	pool.recordRemoteNodeSpend("edge-storm", 0.50) // >= 25% of $1.00 daily budget
	incBudget := &core.Incident{
		ID:          "inc-mayday-budget",
		NodeID:      "edge-storm",
		Source:      "hub",
		Title:       "MAYDAY: canary",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "mayday:edge-storm:1",
	}
	_ = st.SaveIncident(ctx, incBudget)
	a.enqueueRemoteMaydayForTriage(ctx, "edge-storm", incBudget)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := st.GetIncident(ctx, incBudget.ID)
		if got != nil && got.Verdict != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if llmCalls.Load() != 0 {
		t.Fatalf("expected 0 LLM calls when MAYDAY exceeds per-node budget, got %d", llmCalls.Load())
	}
	if notifCount.Load() != 0 {
		t.Fatalf("expected 0 duplicate notifierFn calls for open remote MAYDAY, got %d", notifCount.Load())
	}

	// 2. When triage queue is completely full, enqueueRemoteMaydayForTriage MUST degrade to
	//    deterministic emergency triage (NEVER calling LLM engine across parallel emergency workers).
	_ = pool.ch // fill capacity 2 with dummy jobs (worker not started)
	pool.ch <- &core.Incident{ID: "fill-1", NodeID: "edge-other", Fingerprint: "fp-fill-1"}
	pool.ch <- &core.Incident{ID: "fill-2", NodeID: "edge-other", Fingerprint: "fp-fill-2"}

	incQueueFull := &core.Incident{
		ID:          "inc-mayday-full",
		NodeID:      "edge-healthy-mayday",
		Source:      "hub",
		Title:       "MAYDAY: config",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "mayday:edge-healthy-mayday:9",
	}
	_ = st.SaveIncident(ctx, incQueueFull)
	a.enqueueRemoteMaydayForTriage(ctx, "edge-healthy-mayday", incQueueFull)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := st.GetIncident(ctx, incQueueFull.ID)
		if got != nil && got.Verdict != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	gotFull, _ := st.GetIncident(ctx, incQueueFull.ID)
	if gotFull == nil || gotFull.Verdict == "" {
		t.Fatalf("expected deterministic verdict persisted on emergency fast-path, got %+v", gotFull)
	}
	if llmCalls.Load() != 0 {
		t.Fatalf("expected 0 LLM calls on queue-full emergency fast-path, got %d", llmCalls.Load())
	}
	if notifCount.Load() != 0 {
		t.Fatalf("expected 0 duplicate notifierFn calls on queue-full remote MAYDAY, got %d", notifCount.Load())
	}
}

func TestV053AuditHigh3_SpoofedHeadlineDoesNotSuppressAlertsBypassDeployOrPoisonExtractors(t *testing.T) {
	spoofedRemote := &core.Incident{
		ID:          "inc-spoof-hl",
		NodeID:      "edge-1",
		Source:      "ddos_logs",
		Title:       "MAYDAY: fake headline with LOG_TAMPERING docker container evil-spoof port: 9999/tcp pid=9999 unit: sshd.service",
		Severity:    core.SeverityHigh,
		Verdict:     core.VerdictAttack,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "ssh_brute:edge-1:203.0.113.99",
		Evidence:    "unstructured collector summary without explicit targets",
	}
	if isHubTamperOrMaydayIncident(spoofedRemote) {
		t.Fatal("spoofed MAYDAY:/LOG_TAMPERING Title MUST NOT trigger isHubTamperOrMaydayIncident alert suppression")
	}
	if isCollectorConfirmedEmergency(spoofedRemote) {
		t.Fatal("spoofed MAYDAY: Title MUST NOT bypass deploy window via isCollectorConfirmedEmergency")
	}

	// Once Verdict != "", Title-based target extractors must ignore spoofed Title text.
	if ctr := extractTargetContainer(spoofedRemote); ctr != "" {
		t.Fatalf("extractTargetContainer parsed untrusted post-triage Title: %q", ctr)
	}
	if port, _ := extractTargetPort(spoofedRemote); port != 0 {
		t.Fatalf("extractTargetPort parsed untrusted post-triage Title: %d", port)
	}
	if unit, err := ExtractServiceUnit(spoofedRemote); err == nil {
		t.Fatalf("ExtractServiceUnit parsed untrusted post-triage Title: %q", unit)
	}
	if pid := extractTargetPID(spoofedRemote); pid != 0 {
		t.Fatalf("extractTargetPID parsed untrusted post-triage Title: %d", pid)
	}
	if isExposureOrPortIncident(spoofedRemote) {
		t.Fatal("isExposureOrPortIncident MUST NOT classify non-exposure incident from Title")
	}

	// Authentic Hub tamper incident (by immutable Fingerprint) still deduplicates properly.
	realHub := &core.Incident{
		ID:          "inc-real-tamper",
		NodeID:      "edge-1",
		Source:      "hub",
		Title:       "BINARY_SHA256_CHANGED",
		Fingerprint: "binary_sha256:edge-1",
		Status:      core.IncidentStatusOpen,
	}
	if !isHubTamperOrMaydayIncident(realHub) {
		t.Fatal("expected authentic binary_sha256: fingerprint recognized by isHubTamperOrMaydayIncident")
	}
}

func TestV053AuditVulnPatchGuards_OpenStatusQuarantineDryRunAndNodeSerialization(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	now := time.Now().UTC()

	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-quar", Name: "node-quar", Status: core.NodeStatusTampered})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-ok", Name: "node-ok", Status: core.NodeStatusOnline})
	_ = st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "v-fixed", NodeID: "node-ok", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusFixed, DetectedAt: now, UpdatedAt: now},
		{ID: "v-quar", NodeID: "node-quar", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-blocked", NodeID: "node-ok", Pkg: "brotli", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-p1", NodeID: "node-ok", Pkg: "pkg-one", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-p2", NodeID: "node-ok", Pkg: "pkg-two", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
	})

	var (
		patchActive   atomic.Int32
		maxConcurrent atomic.Int32
		firstStarted  = make(chan struct{}, 1)
		releaseFirst  = make(chan struct{})
	)
	disp := &stubRemoteDispatcherPatch{
		handler: func(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
			switch req.Action {
			case "run_tool":
				toolName, _ := req.Params["tool"].(string)
				if toolName == "simulate_package_patch" {
					argsMap, _ := req.Params["args"].(map[string]any)
					pkg, _ := argsMap["package"].(string)
					if pkg == "brotli" {
						raw, _ := json.Marshal(core.VulnPatchSimulation{
							Package:         "brotli",
							CanPatch:        false,
							RemovedPackages: []string{"openssh-server"},
							BlockReason:     "apt --simulate proposes removing openssh-server",
						})
						return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
					}
					raw, _ := json.Marshal(core.VulnPatchSimulation{Package: pkg, CanPatch: true})
					return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
				}
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"services":[]}`}, nil
			case "patch_package":
				cur := patchActive.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				pkg, _ := req.Params["package"].(string)
				if pkg == "pkg-one" {
					select {
					case firstStarted <- struct{}{}:
					default:
					}
					<-releaseFirst
				}
				patchActive.Add(-1)
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"action_id":"a1","upgraded":true}`}, nil
			case "vuln_scan":
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"complete":false,"findings":[]}`}, nil
			}
			return &core.CommandResponse{ID: req.ID, OK: false, Error: "unexpected"}, nil
		},
	}

	reg := tools.NewRegistry(tools.Deps{NodeID: "hub-v053"})
	a := &App{
		cfg:        &config.Config{NodeName: "hub-v053", Role: core.RoleHub},
		sub:        &Subsystems{Store: st, Bus: evBus, Registry: reg},
		remoteDisp: disp,
	}

	// 1. Non-open status rejected.
	if _, err := a.ApplyVulnPatch(ctx, "v-fixed"); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Fatalf("expected non-open vuln refused, got %v", err)
	}
	// 2. Quarantined node rejected.
	if _, err := a.ApplyVulnPatch(ctx, "v-quar"); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("expected quarantined node refused, got %v", err)
	}
	// 3. Dry-run failure in ApplyVulnPatch refuses execution.
	if _, err := a.ApplyVulnPatch(ctx, "v-blocked"); err == nil || !strings.Contains(err.Error(), "dry-run refused") {
		t.Fatalf("expected failed dry-run refused in ApplyVulnPatch, got %v", err)
	}

	// 4. Different packages on the SAME node serialize via App.lockNodePatch.
	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err1 = a.ApplyVulnPatch(ctx, "v-p1")
	}()
	<-firstStarted
	go func() {
		defer wg.Done()
		_, err2 = a.ApplyVulnPatch(ctx, "v-p2")
	}()
	time.Sleep(40 * time.Millisecond)
	if maxConcurrent.Load() > 1 {
		close(releaseFirst)
		wg.Wait()
		t.Fatalf("expected same-node different-package patches serialized (maxConcurrent=1), got %d", maxConcurrent.Load())
	}
	close(releaseFirst)
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent serialized patches failed: err1=%v err2=%v", err1, err2)
	}
}

func TestV053AuditVerifyDeterministicResolve_FailClosedOnEmptyOrMissing(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	makeEngine := func(respMap map[string]string) *hubRoutingEngine {
		reg := newV050StubRegistry(
			&v050StubTool{spec: core.ToolSpec{Name: "list_services", Mode: core.ToolModeReadOnly}, fn: func(context.Context, json.RawMessage) (string, error) { return respMap["list_services"], nil }},
			&v050StubTool{spec: core.ToolSpec{Name: "firewall_status", Mode: core.ToolModeReadOnly}, fn: func(context.Context, json.RawMessage) (string, error) { return respMap["firewall_status"], nil }},
			&v050StubTool{spec: core.ToolSpec{Name: "crowdsec_status", Mode: core.ToolModeReadOnly}, fn: func(context.Context, json.RawMessage) (string, error) { return respMap["crowdsec_status"], nil }},
		)
		return &hubRoutingEngine{
			baseTools: reg,
			localNode: "hub-verify",
			store:     st,
		}
	}

	incSvc := &core.Incident{ID: "v-empty-svc", NodeID: "hub-verify"}
	// Empty list_services -> FAIL CLOSED
	if ok, reason := makeEngine(map[string]string{"list_services": `{"services":[]}`}).verifyDeterministicResolve(ctx, incSvc, core.CommandRequest{
		Action: "systemd_action",
		Params: map[string]any{"op": "restart", "unit": "nginx.service"},
	}); ok {
		t.Fatalf("empty list_services MUST fail verification, reason=%q", reason)
	}

	// Non-empty list_services missing target unit -> FAIL CLOSED
	if ok, _ := makeEngine(map[string]string{"list_services": `{"services":[{"name":"other.service","active":true,"state":"active"}]}`}).verifyDeterministicResolve(ctx, incSvc, core.CommandRequest{
		Action: "systemd_action",
		Params: map[string]any{"op": "restart", "unit": "nginx.service"},
	}); ok {
		t.Fatal("missing target service in list_services MUST fail verification")
	}

	// Empty firewall_status for block_ip -> FAIL CLOSED
	if ok, _ := makeEngine(map[string]string{"firewall_status": "   "}).verifyDeterministicResolve(ctx, &core.Incident{ID: "v-empty-fw", NodeID: "hub-verify"}, core.CommandRequest{
		Action: "firewall_action",
		Params: map[string]any{"op": "block_ip", "ip": "203.0.113.50"},
	}); ok {
		t.Fatal("empty firewall_status MUST fail verification for block_ip")
	}

	// Empty crowdsec_status for crowdsec_ban -> FAIL CLOSED
	if ok, _ := makeEngine(map[string]string{"crowdsec_status": ""}).verifyDeterministicResolve(ctx, &core.Incident{ID: "v-empty-cs", NodeID: "hub-verify"}, core.CommandRequest{
		Action: "crowdsec_ban",
		Params: map[string]any{"ip": "203.0.113.50"},
	}); ok {
		t.Fatal("empty crowdsec_status MUST fail verification for crowdsec_ban")
	}

	// Explicitly check benign errors unused warning avoided.
	_ = errors.New("")
}
