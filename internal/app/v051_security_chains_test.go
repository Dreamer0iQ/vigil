package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestV051SecurityChain1_AutoBanProtectsPeerAndInfraIPs(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec1"
	cfg.Hub.URL = "wss://198.51.100.10:8443"
	cfg.Telegram.BotToken = ""
	cfg.Provider.BaseURL = "https://198.51.100.11/v1"

	guard := policy.NewGuard(cfg)
	seedGuardInfraLiterals(guard, cfg)

	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:         "edge-peer-1",
		Name:       "edge-peer-1",
		Status:     core.NodeStatusOnline,
		RemoteAddr: "198.51.100.20:41234",
	}); err != nil {
		t.Fatal(err)
	}

	var banCalls atomic.Int32
	reg := newV050BanTools(
		func(_ context.Context, _ json.RawMessage) (string, error) {
			banCalls.Add(1)
			return "banned", nil
		},
		func(_ context.Context, _ json.RawMessage) (string, error) {
			banCalls.Add(1)
			return "banned", nil
		},
	)

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
			Guard:  guard,
		},
		routedEngine: &hubRoutingEngine{
			baseTools: reg,
			localNode: cfg.NodeName,
			store:     st,
			bus:       evBus,
		},
	}

	for _, protectedIP := range []string{"198.51.100.10", "198.51.100.11", "198.51.100.20"} {
		inc := &core.Incident{
			ID:                "inc-ab-" + protectedIP,
			NodeID:            cfg.NodeName,
			Source:            "ddos_logs",
			Title:             "SSH brute force",
			Severity:          core.SeverityHigh,
			Verdict:           core.VerdictAttack,
			RecommendedAction: core.ActionContain,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       "ssh_brute:" + protectedIP,
			Evidence:          `{"ip":"` + protectedIP + `","failures":40}`,
		}
		_ = st.SaveIncident(ctx, inc)
		if a.tryAutoBanSSHBrute(ctx, inc, true) {
			t.Fatalf("tryAutoBanSSHBrute MUST NOT ban protected infra/peer IP %s", protectedIP)
		}
	}
	if banCalls.Load() != 0 {
		t.Fatalf("expected 0 ban tool calls for protected infra/peer IPs, got %d", banCalls.Load())
	}
}

func TestV051SecurityChain2_NotMeRemoteNoHubRevokeAndRateLimit(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:            st,
		Bus:              evBus,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("hub.NewServer: %v", err)
	}
	defer hubSrv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec2"
	cfg.Hub.URL = "wss://198.51.100.10:8443"
	guard := policy.NewGuard(cfg)
	seedGuardInfraLiterals(guard, cfg)
	// Whitelist an owner IP on Hub to ensure a remote edge event CANNOT revoke Hub's owner IP.
	guard.WhitelistOwnerIP("203.0.113.88", time.Hour, "hub owner")

	var remoteCalls atomic.Int32
	var localCalls atomic.Int32
	reg := newV050BanTools(
		func(_ context.Context, _ json.RawMessage) (string, error) {
			localCalls.Add(1)
			return "local ok", nil
		},
		nil,
	)

	a := &App{
		cfg:    cfg,
		hubSrv: hubSrv,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
			Guard:  guard,
		},
		routedEngine: &hubRoutingEngine{
			baseTools: reg,
			localNode: cfg.NodeName,
			hub:       hubSrv,
			store:     st,
			bus:       evBus,
		},
	}

	// 1. Confused-deputy Hub URL IP MUST be rejected cleanly.
	if err := a.handleNotMeBanIP(ctx, "edge-1", "198.51.100.10", "spoofed notme"); !errors.Is(err, policy.ErrAntiLockout) {
		t.Fatalf("handleNotMeBanIP on Hub IP = %v, want ErrAntiLockout", err)
	}

	// 2. Remote node ban MUST NOT call Hub's Guard.RevokeOwnerIP.
	//    Dispatch to offline edge-1 returns remote error without touching Hub's whitelist.
	_ = a.handleNotMeBanIP(ctx, "edge-1", "203.0.113.88", "notme on edge-1")
	if !guard.IsOwnerIP("203.0.113.88") {
		t.Fatal("remote NotMe ban MUST NOT revoke Hub's owner IP whitelist")
	}
	if localCalls.Load() != 0 || remoteCalls.Load() != 0 {
		t.Fatalf("expected 0 local Hub ban calls for remote node target, got %d", localCalls.Load())
	}

	// 3. owner_ssh_login signed event: loopback rejected, same (node, ip) deduplicated, per-node capped at 5/10m.
	now := time.Now().UTC()
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.50", now) != true {
		t.Fatal("expected first owner_ssh_login allowed")
	}
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.50", now.Add(time.Second)) {
		t.Fatal("expected duplicate (edge-1, ip) within window suppressed")
	}
	for i := 1; i < defaultOwnerSSHRemoteLimit; i++ {
		if !a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113."+string(rune('1'+i)), now.Add(time.Second)) {
			t.Fatalf("expected unique IP #%d allowed under limit", i)
		}
	}
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.99", now.Add(time.Second)) {
		t.Fatal("expected per-node owner_ssh_login flood capped above limit")
	}
}

func TestV051SecurityChain3_SignedEventFingerprintAndSourceSanitization(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		source   string
		evType   string
		fp       string
		wantSrc  string
		wantPref string
	}{
		{"heartbeat_squat", "hub", "signal:custom", "heartbeat_timeout:edge-evil", "custom", "remote:edge-evil:heartbeat_timeout:edge-evil"},
		{"mayday_squat", "HUB", "signal:intrusion", "mayday:edge-evil:999", "intrusion", "remote:edge-evil:mayday:edge-evil:999"},
		{"log_tamper_squat", "", "signal:log_integrity", "log_tampering:edge-evil", "log_integrity", "remote:edge-evil:log_tampering:edge-evil"},
		{"binary_sha256_squat", "", "signal:hub", "binary_sha256:edge-evil", "remote_signal", "remote:edge-evil:binary_sha256:edge-evil"},
		{"normal_remote_signal", "ddos_logs", "signal:ddos_logs", "ssh_brute:198.51.100.77", "ddos_logs", "ssh_brute:198.51.100.77"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sigJSON, _ := json.Marshal(core.Signal{
				NodeID:      "spoofed-other-node",
				Source:      tc.source,
				Severity:    core.SeverityWarn,
				Title:       "test",
				Fingerprint: tc.fp,
			})
			var got core.Signal
			processSignedEvent(ctx, core.SignedEvent{
				NodeID:      "edge-evil",
				EventType:   tc.evType,
				PayloadJSON: string(sigJSON),
			}, func(_ context.Context, s core.Signal, _ bool) {
				got = s
			})
			if got.NodeID != "edge-evil" {
				t.Fatalf("NodeID = %q, want edge-evil", got.NodeID)
			}
			if got.Source != tc.wantSrc {
				t.Fatalf("Source = %q, want %q", got.Source, tc.wantSrc)
			}
			if got.Fingerprint != tc.wantPref {
				t.Fatalf("Fingerprint = %q, want %q", got.Fingerprint, tc.wantPref)
			}
		})
	}
}

func TestV051SecurityChain4_RemoteUrgentVulnCapAndTriagePoolFairness(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	hubSrv, err := hub.NewServer(hub.ServerConfig{Store: st, Bus: evBus, WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSrv.Close()

	// 1. Remote urgent CVE quota: fake KEV CVEs stop invoking LLM after limit=2, falling back to deterministic.
	var llmCalls atomic.Int32
	fakeLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-test",
			"model": "test-model",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"title":"KEV Vuln Review","severity":"critical","verdict":"vuln_risk","summary":"Reviewed by LLM","recommended_action":"manual","can_resolve":false}`,
				},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 10},
		})
	}))
	defer fakeLLM.Close()

	curNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec4"
	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = fakeLLM.URL + "/v1"
	cfg.Provider.Model = "test-model"
	cfg.Provider.APIKey = "sk-test-sec4"
	router := llm.NewRouter(cfg.Provider, st)
	reg := newV050StubRegistry()

	a := &App{
		cfg:                   cfg,
		hubSrv:                hubSrv,
		sub:                   &Subsystems{Config: cfg, Store: st, Bus: evBus},
		router:                router,
		vulnUrgentLLMLimit:    2,
		vulnUrgentLLMWindow:   6 * time.Hour,
		vulnUrgentLLMMinGap:   10 * time.Minute,
		vulnAssessMinInterval: 6 * time.Hour,
		vulnAssessNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		},
	}
	a.routedEngine = &hubRoutingEngine{
		router:    router,
		baseTools: reg,
		hub:       hubSrv,
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return true },
		localNode: cfg.NodeName,
	}

	// Verify triagePool per-node rate-limit + per-node queue cap isolates noisy node from healthy node.
	pool := newTriagePoolWithNodeQueueCap(1, 32, 3)
	pool.nodeLLMLimit = 4
	pool.nodeLLMCritBonus = 1
	pool.nodeLLMWindow = 10 * time.Minute
	pool.now = func() time.Time { return curNow }

	// Noisy node allowed 4 normal + 1 critical bonus = 5, then denied!
	for i := 0; i < 4; i++ {
		if !pool.allowRemoteNodeLLM("noisy-edge", core.SeverityHigh) {
			t.Fatalf("expected noisy-edge call %d allowed within limit", i)
		}
	}
	if pool.allowRemoteNodeLLM("noisy-edge", core.SeverityHigh) {
		t.Fatal("expected noisy-edge 5th high call rejected by remote node LLM cap")
	}
	if !pool.allowRemoteNodeLLM("noisy-edge", core.SeverityCritical) {
		t.Fatal("expected noisy-edge to get +1 critical bonus slot")
	}
	if pool.allowRemoteNodeLLM("noisy-edge", core.SeverityCritical) {
		t.Fatal("expected noisy-edge 2nd critical bonus rejected")
	}
	// Healthy node MUST remain completely unaffected!
	if !pool.allowRemoteNodeLLM("healthy-edge", core.SeverityHigh) {
		t.Fatal("healthy-edge must NOT be starved by noisy-edge cap")
	}

	// Queue depth cap (without workers popping): noisy-edge stops at 3, healthy-edge still accepted!
	for i := 0; i < 3; i++ {
		if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "nq-" + string(rune('a'+i)), NodeID: "noisy-edge", Fingerprint: "fp-" + string(rune('a'+i))}, true); res != enqueueAccepted {
			t.Fatalf("noisy-edge queue #%d = %v, want enqueueAccepted", i, res)
		}
	}
	if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "nq-over", NodeID: "noisy-edge", Fingerprint: "fp-over"}, true); res != enqueueQueueFull {
		t.Fatalf("noisy-edge queue overflow = %v, want enqueueQueueFull", res)
	}
	if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "hq-1", NodeID: "healthy-edge", Fingerprint: "fp-h1"}, true); res != enqueueAccepted {
		t.Fatalf("healthy-edge queued despite noisy-edge cap = %v, want enqueueAccepted", res)
	}

	// Verify urgent vuln quota: 1st & 2nd runs (separated by >= 10m minGap) hit LLM (total 2),
	// while 3rd urgent KEV inside 6h window hits quota and falls back deterministically WITHOUT LLM!
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:     "edge-vuln-spam",
		Name:   "edge-vuln-spam",
		Status: core.NodeStatusOnline,
	}); err != nil {
		t.Fatal(err)
	}
	a.vulnAssessState = map[string]*vulnAssessNodeState{}
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v1", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0001", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 1 {
		t.Fatalf("after run 1 llmCalls = %d, want 1", llmCalls.Load())
	}

	clockMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	clockMu.Unlock()
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v2", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0002", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 2 {
		t.Fatalf("after run 2 llmCalls = %d, want 2", llmCalls.Load())
	}

	clockMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	clockMu.Unlock()
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v3", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0003", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 2 {
		t.Fatalf("3rd urgent CVE within 6h MUST NOT hit LLM (quota=2), got llmCalls=%d", llmCalls.Load())
	}

	incs, _ := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "edge-vuln-spam"})
	if len(incs) == 0 || incs[0].Verdict != core.VerdictVulnRisk {
		t.Fatalf("expected deterministic vuln fallback incident persisted, got %+v", incs)
	}
}

func TestV051SecurityChain5_MirrorRemoteActionRecordHardening(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	// Seed an incident owned by node-victim so node-evil cannot hijack its IncidentID.
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-victim-99",
		NodeID:    "node-victim",
		Source:    "intrusion",
		Title:     "victim alert",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Disallowed action type MUST be dropped cleanly.
	mirrorRemoteActionRecord(ctx, st, "node-evil", "", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:         "act-evil-badtype",
			NodeID:     "node-victim",
			ActionType: "rm_rf_everything",
			Target:     "/",
			Status:     core.ActionStatusApplied,
		},
	})
	if _, err := st.GetAction(ctx, "act-evil-badtype"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("disallowed action_type should not be saved, err=%v", err)
	}

	// 2. Foreign IncidentID MUST be cleared, non-deadman action / far-future timestamps clamped/cleared.
	farFuture := time.Now().UTC().Add(365 * 24 * time.Hour)
	mirrorRemoteActionRecord(ctx, st, "node-evil", "clean_cache", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-evil-clamp",
			NodeID:           "node-victim",
			IncidentID:       "inc-victim-99",
			ActionType:       "clean_cache",
			Target:           "/var/cache",
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &farFuture,
			UndoExpiresAt:    &farFuture,
			CreatedAt:        farFuture,
		},
	})
	got, err := st.GetAction(ctx, "act-evil-clamp")
	if err != nil {
		t.Fatalf("expected valid clamped record saved, err=%v", err)
	}
	if got.NodeID != "node-evil" {
		t.Fatalf("NodeID = %q, want node-evil", got.NodeID)
	}
	if got.IncidentID != "" {
		t.Fatalf("foreign IncidentID was not cleared: %q", got.IncidentID)
	}
	if got.DeadmanExpiresAt != nil {
		t.Fatalf("expected DeadmanExpiresAt cleared for non-deadman clean_cache, got %v", got.DeadmanExpiresAt)
	}
	if got.UndoExpiresAt != nil {
		t.Fatalf("expected UndoExpiresAt cleared for non-reversible clean_cache, got %v", got.UndoExpiresAt)
	}

	// 3. Valid deadman action gets DeadmanExpiresAt clamped <= 15m from now.
	mirrorRemoteActionRecord(ctx, st, "node-evil", "firewall_action", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-evil-fw-dm",
			ActionType:       "firewall_action",
			Target:           "203.0.113.5",
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &farFuture,
			UndoExpiresAt:    &farFuture,
		},
	})
	gotFW, err := st.GetAction(ctx, "act-evil-fw-dm")
	if err != nil {
		t.Fatalf("expected firewall_action record saved: %v", err)
	}
	if gotFW.DeadmanExpiresAt == nil || gotFW.DeadmanExpiresAt.After(time.Now().UTC().Add(16*time.Minute)) {
		t.Fatalf("DeadmanExpiresAt not clamped to <=15m: %v", gotFW.DeadmanExpiresAt)
	}
	if gotFW.UndoExpiresAt == nil || gotFW.UndoExpiresAt.After(time.Now().UTC().Add(25*time.Hour)) {
		t.Fatalf("UndoExpiresAt not clamped to <=24h: %v", gotFW.UndoExpiresAt)
	}
}

func TestV051RemoteNodeScanAndVulnScanCommands(t *testing.T) {
	ctx := context.Background()
	reg := newNodeCommandRegistry(newV050StubRegistry(), nil, nil)
	var scanCalled atomic.Int32
	reg.SetScanHandlers(
		func(_ context.Context) (int, error) {
			scanCalled.Add(1)
			return 4, nil
		},
		func(_ context.Context) ([]core.VulnFinding, bool, error) {
			return []core.VulnFinding{
				{ID: "vf-1", CVE: "CVE-2026-2222", Pkg: "curl", CVSS: 7.5},
			}, true, nil
		},
	)

	resScan := reg.Execute(ctx, core.ToolCall{ID: "c1", Name: "scan", Arguments: `{}`}, false)
	if resScan.IsError || scanCalled.Load() != 1 {
		t.Fatalf("scan command failed: %+v", resScan)
	}
	resVuln := reg.Execute(ctx, core.ToolCall{ID: "c2", Name: "vuln_scan", Arguments: `{}`}, false)
	if resVuln.IsError {
		t.Fatalf("vuln_scan command failed: %+v", resVuln)
	}
	var out struct {
		OK       bool               `json:"ok"`
		Complete bool               `json:"complete"`
		Findings []core.VulnFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(resVuln.Content), &out); err != nil {
		t.Fatalf("unmarshal vuln_scan output: %v", err)
	}
	if !out.OK || !out.Complete || len(out.Findings) != 1 || out.Findings[0].CVE != "CVE-2026-2222" {
		t.Fatalf("unexpected vuln_scan payload: %+v", out)
	}
}
