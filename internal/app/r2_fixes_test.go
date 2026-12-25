package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestInitHubAllowInsecureWSFailClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. AutoTLS=false, AllowInsecureWS=false, no cert/key -> MUST fail closed.
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-failclosed"
	cfg.DataDir = t.TempDir()
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = false
	cfg.Hub.AllowInsecureWS = false
	a := &App{
		cfg:       cfg,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	err := a.initHub(ctx)
	if err == nil || !strings.Contains(err.Error(), "hub TLS required") || !strings.Contains(err.Error(), "hub.allow_insecure_ws") {
		t.Fatalf("expected fail-closed hub TLS error, got %v", err)
	}
	if a.hubSrv != nil {
		t.Fatal("hubSrv must remain nil on TLS fail-closed error")
	}

	// 2. Partial TLS config (cert without key) -> MUST fail closed.
	cfgPartial := config.DefaultConfig()
	cfgPartial.DataDir = t.TempDir()
	cfgPartial.Hub.TLSCertPath = "/tmp/cert.pem"
	cfgPartial.Hub.TLSKeyPath = ""
	aPartial := &App{
		cfg:       cfgPartial,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := aPartial.initHub(ctx); err == nil || !strings.Contains(err.Error(), "both hub.tls_cert_path and hub.tls_key_path") {
		t.Fatalf("expected error for partial TLS cert/key config, got %v", err)
	}

	// 3. AutoTLS=false, AllowInsecureWS=true -> explicitly allowed plaintext WS.
	cfgPlain := config.DefaultConfig()
	cfgPlain.NodeName = "hub-plain"
	cfgPlain.DataDir = t.TempDir()
	cfgPlain.Hub.Listen = "127.0.0.1:0"
	cfgPlain.Hub.AutoTLS = false
	cfgPlain.Hub.AllowInsecureWS = true
	aPlain := &App{
		cfg:       cfgPlain,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := aPlain.initHub(ctx); err != nil {
		t.Fatalf("expected initHub with AllowInsecureWS=true to succeed, got %v", err)
	}
	defer func() { _ = aPlain.hubSrv.Close() }()
	if aPlain.hubTLSCert != "" || aPlain.hubTLSKey != "" {
		t.Fatalf("expected empty TLS paths in plaintext mode, got cert=%q key=%q", aPlain.hubTLSCert, aPlain.hubTLSKey)
	}

	// 4. DefaultConfig() has AutoTLS=true and auto-generates TLS certs cleanly.
	cfgDef := config.DefaultConfig()
	cfgDef.NodeName = "hub-default-autotls"
	cfgDef.DataDir = t.TempDir()
	cfgDef.Hub.Listen = "127.0.0.1:0"
	aDef := &App{
		cfg:       cfgDef,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := aDef.initHub(ctx); err != nil {
		t.Fatalf("expected default initHub with AutoTLS=true to succeed, got %v", err)
	}
	defer func() { _ = aDef.hubSrv.Close() }()
	if aDef.hubTLSCert == "" || aDef.hubTLSKey == "" {
		t.Fatal("expected AutoTLS to populate hubTLSCert and hubTLSKey by default")
	}
}

func TestAlertWebhookNotifierSignedDeliveryAndFiltering(t *testing.T) {
	if n := NewAlertWebhookNotifier("", "secret"); n != nil {
		t.Fatal("expected nil notifier for empty URL")
	}
	if n := NewAlertWebhookNotifier("ftp://invalid.example.com/hook", "secret"); n != nil {
		t.Fatal("expected nil notifier for non-http(s) URL")
	}

	const secret = "super-secret-hmac-key"
	type capturedReq struct {
		Event     string
		Timestamp string
		Sig       string
		RawBody   []byte
		Payload   AlertWebhookPayload
	}
	var mu sync.Mutex
	var got []capturedReq

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p AlertWebhookPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		got = append(got, capturedReq{
			Event:     r.Header.Get("X-Vigil-Event"),
			Timestamp: r.Header.Get("X-Vigil-Timestamp"),
			Sig:       r.Header.Get("X-Vigil-Signature-256"),
			RawBody:   body,
			Payload:   p,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	notifier := newLoopbackTestWebhookNotifier(srv.URL, secret)
	if notifier == nil {
		t.Fatal("expected non-nil AlertWebhookNotifier")
	}
	ctx := context.Background()

	// Info and Warn incidents must NOT be delivered.
	if err := notifier.NotifyIncident(ctx, &core.Incident{ID: "i-info", Severity: core.SeverityInfo, Title: "info"}); err != nil {
		t.Fatalf("NotifyIncident info: %v", err)
	}
	if err := notifier.NotifyIncident(ctx, &core.Incident{ID: "i-warn", Severity: core.SeverityWarn, Title: "warn"}); err != nil {
		t.Fatalf("NotifyIncident warn: %v", err)
	}
	// High incident, Tamper alert, and MAYDAY must all be delivered with valid HMAC-SHA256 signatures.
	if err := notifier.NotifyIncident(ctx, &core.Incident{
		ID:       "i-high",
		NodeID:   "edge-1",
		Source:   "intrusion",
		Severity: core.SeverityHigh,
		Title:    "Suspicious SSH key added",
		Summary:  "authorized_keys modified",
		Status:   core.IncidentStatusOpen,
	}); err != nil {
		t.Fatalf("NotifyIncident high: %v", err)
	}
	if err := notifier.NotifyTamper(ctx, "edge-1", "CRITICAL: NODE_TAMPERED", "binary hash mismatch"); err != nil {
		t.Fatalf("NotifyTamper: %v", err)
	}
	if err := notifier.NotifyMayday(ctx, "edge-1", "MAYDAY: intrusion", "canary file accessed"); err != nil {
		t.Fatalf("NotifyMayday: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 {
		t.Fatalf("expected 3 webhook deliveries (high incident, tamper, mayday), got %d", len(got))
	}

	wantEvents := []string{"incident", "tamper", "mayday"}
	for i, req := range got {
		if req.Event != wantEvents[i] || req.Payload.Event != wantEvents[i] {
			t.Errorf("req[%d] event = (%q, %q), want %q", i, req.Event, req.Payload.Event, wantEvents[i])
		}
		if req.Timestamp == "" {
			t.Errorf("req[%d] missing X-Vigil-Timestamp header", i)
		}
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(req.Timestamp))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write(req.RawBody)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if req.Sig != wantSig {
			t.Errorf("req[%d] X-Vigil-Signature-256 = %q, want %q", i, req.Sig, wantSig)
		}
	}

	// Non-2xx response must return an error and redact secret if echoed.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("failed with " + secret))
	}))
	defer errSrv.Close()
	errNotifier := newLoopbackTestWebhookNotifier(errSrv.URL, secret)
	errNotifier.retryBase = time.Millisecond
	if err := errNotifier.NotifyTamper(ctx, "edge-1", "t", "s"); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected redacted error on HTTP 502, got %v", err)
	}
}

func TestFileBaselineStorePersistsAcrossRestartsWith0600Perms(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baselines.json")
	ctx := context.Background()

	st1 := newFileBaselineStore(path)
	if _, err := st1.GetBaseline(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := st1.SetBaseline(ctx, "persistence:node-1", `{"/etc/crontab":"abc123"}`); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	if err := st1.SetBaseline(ctx, "persistence:node-2", `{"/etc/rc.local":"def456"}`); err != nil {
		t.Fatalf("SetBaseline 2: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat baselines.json: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("baselines.json permissions = %o, want 0600", perm)
	}

	// Simulate node restart by constructing a new fileBaselineStore against the same path.
	st2 := newFileBaselineStore(path)
	got, err := st2.GetBaseline(ctx, "persistence:node-1")
	if err != nil || got.ValueJSON != `{"/etc/crontab":"abc123"}` {
		t.Fatalf("reloaded baseline mismatch: got=%+v err=%v", got, err)
	}
	list, err := st2.ListBaselines(ctx, "persistence:")
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 baselines, got %+v err=%v", list, err)
	}
	if err := st2.DeleteBaseline(ctx, "persistence:node-2"); err != nil {
		t.Fatalf("DeleteBaseline: %v", err)
	}

	st3 := newFileBaselineStore(path)
	if _, err := st3.GetBaseline(ctx, "persistence:node-2"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected deleted baseline absent after reload, got err=%v", err)
	}

	// BuildSubsystems for RoleNode must automatically wire fileBaselineStore on IntrusionCollector.
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-baseline"
	cfg.DataDir = t.TempDir()
	sub, err := BuildSubsystems(ctx, cfg, filepath.Join(cfg.DataDir, "config.yaml"), false)
	if err != nil {
		t.Fatalf("BuildSubsystems RoleNode: %v", err)
	}
	defer sub.Close()
	if sub.Store != nil {
		t.Fatal("RoleNode BuildSubsystems should not open Postgres store")
	}
}

func TestRemoteActionMirroringConfirmAndUndoEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubDir := t.TempDir()
	nodeDir := t.TempDir()
	hubMem := store.NewMemoryStore()
	dmStore := &deadmanNotifyStore{Store: hubMem}
	dmNotified := make(chan *core.ActionRecord, 4)
	dmStore.setNotifier(func(_ context.Context, rec *core.ActionRecord) {
		dmNotified <- rec
	})

	hubCfg := config.DefaultConfig()
	hubCfg.NodeName = "hub-main"
	hubCfg.DataDir = hubDir
	hubCfg.Hub.Listen = "127.0.0.1:0"
	hubCfg.Hub.AutoTLS = false
	hubCfg.Hub.AllowInsecureWS = true

	hubSub := &Subsystems{
		Config:         hubCfg,
		Store:          hubMem,
		deadmanWrapper: dmStore,
		Bus:            bus.New(),
		Journal:        policy.NewJournal(hubDir, dmStore, 5),
	}
	hubSub.Journal.SetUseSystemdRun(false)
	defer hubSub.Close()

	a := &App{
		cfg:       hubCfg,
		sub:       hubSub,
		lazyNotif: &lazyNotifier{},
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	wsSrv := httptest.NewServer(a.hubSrv.Handler())
	defer wsSrv.Close()

	joinTok, err := a.hubSrv.CreateJoinToken("edge-dm")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, nodePriv, err := hub.LoadOrCreateKeyPair(filepath.Join(nodeDir, "node.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}

	// Node-side stateless Journal (store == nil) with reverter + firewall_action stub returning action_record.
	nodeJournal := policy.NewJournal(nodeDir, nil, 5)
	nodeJournal.SetUseSystemdRun(false)
	defer nodeJournal.Close()

	var revertedTargets []string
	var revMu sync.Mutex
	nodeJournal.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revMu.Lock()
		revertedTargets = append(revertedTargets, rec.Target)
		revMu.Unlock()
		return nil
	})

	nodeReg := tools.NewEmptyRegistry(policy.NewGuard(hubCfg), policy.NewRedactor())
	nodeReg.Register(&stubTool{
		spec: core.ToolSpec{Name: "firewall_action", Mode: core.ToolModeAction},
		fn: func(tCtx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op string `json:"op"`
				IP string `json:"ip"`
			}
			_ = json.Unmarshal(args, &p)
			rec, err := nodeJournal.RecordAndArm(tCtx, "inc-remote-1", "edge-dm", "firewall_action", p.IP,
				map[string]any{"op": p.Op, "ip": p.IP},
				map[string]any{"op": p.Op, "ip": p.IP},
				true,
			)
			if err != nil {
				return "", err
			}
			b, _ := json.Marshal(map[string]any{
				"action_id":     rec.ID,
				"action_record": rec,
				"deadman_armed": true,
			})
			return string(b), nil
		},
	})

	nodeCmdReg := newNodeCommandRegistry(nodeReg, collector.NewServicesCollector("edge-dm", time.Hour), nodeJournal)
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:            wsSrv.URL,
		NodeID:            "edge-dm",
		NodeName:          "edge-dm",
		JoinToken:         joinTok,
		PrivateKey:        nodePriv,
		PinnedHubFP:       a.hubFP,
		AllowInsecureWS:   true,
		Tools:             nodeCmdReg,
		HeartbeatInterval: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	go func() { _ = client.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		online := false
		for _, n := range a.hubSrv.ListNodes() {
			if n.ID == "edge-dm" && n.Status == core.NodeStatusOnline {
				online = true
				break
			}
		}
		if online {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 1. Execute remote action via remoteNodeRegistry -> mirrors ActionRecord to Hub store & fires deadmanNotifyStore!
	remReg := newRemoteNodeRegistry(nodeReg, "edge-dm", a.hubSrv, a.actionStore())
	res1 := remReg.Execute(ctx, core.ToolCall{
		ID:        "call-ban-1",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"198.51.100.50"}`,
	}, true)
	if res1.IsError {
		t.Fatalf("remote firewall_action failed: %+v", res1)
	}

	var rec1 *core.ActionRecord
	select {
	case rec1 = <-dmNotified:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for deadmanNotifyStore notification on mirrored remote action")
	}
	if rec1.NodeID != "edge-dm" || rec1.Target != "198.51.100.50" || rec1.DeadmanExpiresAt == nil {
		t.Fatalf("unexpected mirrored ActionRecord: %+v", rec1)
	}
	stored1, err := hubMem.GetAction(ctx, rec1.ID)
	if err != nil || stored1.NodeID != "edge-dm" || stored1.Status != core.ActionStatusApplied {
		t.Fatalf("Hub store missing mirrored remote action: got=%+v err=%v", stored1, err)
	}

	// 2. Hub confirmActionByID dispatches signed confirm_action to edge-dm AND marks Hub store confirmed.
	if err := a.confirmActionByID(ctx, rec1.ID); err != nil {
		t.Fatalf("confirmActionByID remote: %v", err)
	}
	stored1After, err := hubMem.GetAction(ctx, rec1.ID)
	if err != nil || stored1After.Status != core.ActionStatusConfirmed {
		t.Fatalf("expected Hub store status confirmed, got %+v err=%v", stored1After, err)
	}

	// 3. Second remote action -> Hub undoActionByID dispatches signed undo_action to edge-dm, runs reverter, marks undone!
	res2 := remReg.Execute(ctx, core.ToolCall{
		ID:        "call-ban-2",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"198.51.100.51"}`,
	}, true)
	if res2.IsError {
		t.Fatalf("second remote firewall_action failed: %+v", res2)
	}
	var rec2 *core.ActionRecord
	select {
	case rec2 = <-dmNotified:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second deadman notification")
	}

	msg, err := a.undoActionByID(ctx, rec2.ID)
	if err != nil || !strings.Contains(msg, "edge-dm") {
		t.Fatalf("undoActionByID remote failed: msg=%q err=%v", msg, err)
	}
	stored2After, err := hubMem.GetAction(ctx, rec2.ID)
	if err != nil || stored2After.Status != core.ActionStatusUndone {
		t.Fatalf("expected Hub store status undone, got %+v err=%v", stored2After, err)
	}
	revMu.Lock()
	defer revMu.Unlock()
	if len(revertedTargets) != 1 || revertedTargets[0] != "198.51.100.51" {
		t.Fatalf("expected remote node reverter to run for 198.51.100.51, got %v", revertedTargets)
	}
}

func TestNodeCommandRegistryRejectsReadOnlyAndNestedConfirmUndo(t *testing.T) {
	j := policy.NewJournal(t.TempDir(), nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := newNodeCommandRegistry(tools.NewEmptyRegistry(nil, nil), nil, j)

	// confirm_action and undo_action must fail closed when allowAction=false.
	if res := reg.Execute(context.Background(), core.ToolCall{ID: "1", Name: "confirm_action", Arguments: `{"action_id":"act-1"}`}, false); !res.IsError {
		t.Fatalf("expected confirm_action denied in read-only mode, got %+v", res)
	}
	if res := reg.Execute(context.Background(), core.ToolCall{ID: "2", Name: "undo_action", Arguments: `{"action_id":"act-1"}`}, false); !res.IsError {
		t.Fatalf("expected undo_action denied in read-only mode, got %+v", res)
	}
	// run_tool must not allow invoking confirm_action as a nested tool, and must deny undo_action in read-only mode.
	if res := reg.Execute(context.Background(), core.ToolCall{ID: "3", Name: "run_tool", Arguments: `{"tool":"confirm_action","args":{},"allow_action":true}`}, true); !res.IsError {
		t.Fatalf("expected nested confirm_action blocked in run_tool, got %+v", res)
	}
	if res := reg.Execute(context.Background(), core.ToolCall{ID: "4", Name: "run_tool", Arguments: `{"tool":"undo_action","args":{"action_id":"act-1"},"allow_action":false}`}, true); !res.IsError {
		t.Fatalf("expected nested undo_action denied when req.allow_action=false, got %+v", res)
	}
	if res := reg.Execute(context.Background(), core.ToolCall{ID: "5", Name: "run_tool", Arguments: `{"tool":"undo_action","args":{"action_id":"act-1"},"allow_action":true}`}, false); !res.IsError {
		t.Fatalf("expected nested undo_action denied when outer allowAction=false, got %+v", res)
	}
}

func TestSignedEventBusNonBlockingDropsWhenFull(t *testing.T) {
	// Tiny buffer with NO consumer: Publish MUST NEVER block.
	ch := make(chan core.SignedEvent, 2)
	b := newSignedEventBus(bus.New(), ch)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 1; i <= 5; i++ {
			b.Publish(core.BusEvent{
				Type:   "signed_event",
				NodeID: "edge-1",
				Payload: core.SignedEvent{
					NodeID:      "edge-1",
					Seq:         int64(i),
					EventType:   "signal:exposure",
					PayloadJSON: `{"title":"port"}`,
					TS:          time.Now().UTC(),
				},
			})
		}
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("signedEventBus.Publish blocked when channel was full")
	}

	if got := b.Dropped(); got != 3 {
		t.Fatalf("signedEventBus.Dropped() = %d, want 3", got)
	}
	if len(ch) != 2 {
		t.Fatalf("expected 2 buffered events, got %d", len(ch))
	}
}

func TestIngestVulnsSkipsDuplicateTriageWhenAssessHandles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mem := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-vulns"
	cfg.Provider.APIKey = "test-key"
	cfg.Provider.DailyBudgetUSD = 5.0
	router := llm.NewRouter(cfg.Provider, mem)

	// Seed a remote node's qualifying vuln into store so ingestSignal("vulns") triggers AssessVulns.
	if err := mem.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-1", NodeID: "edge-v1", CVE: "CVE-2026-9999", KEV: true, CVSS: 9.8,
		Pkg: "openssl", Exposed: true, Status: core.VulnStatusOpen,
	}); err != nil {
		t.Fatalf("UpsertVuln: %v", err)
	}

	mockEng := &mockAssessEngine{}
	var triageRuns atomic.Int32
	pool := newTriagePool(1, 8)
	pool.start(ctx, func(_ context.Context, _ *core.Incident) {
		triageRuns.Add(1)
	})

	a := &App{
		cfg:    cfg,
		router: router,
		sub: &Subsystems{
			Store:    mem,
			Bus:      bus.New(),
			Services: collector.NewServicesCollector("hub-vulns", time.Hour),
		},
		routedEngine: &hubRoutingEngine{inner: mockEng, router: router},
		triage:       pool,
	}

	// Signal with source="vulns": AssessVulns handles it, so NO duplicate signal incident or TriageIncident!
	a.ingestSignal(ctx, core.Signal{
		Source:      "vulns",
		NodeID:      "edge-v1",
		Fingerprint: "vulns:edge-v1:1",
		Title:       "Critical CVE detected",
		Severity:    core.SeverityCritical,
	}, false)

	a.vulnAssessWG.Wait()
	cancel()
	pool.wait()

	mockEng.mu.Lock()
	assessCalls := mockEng.calls
	mockEng.mu.Unlock()
	if assessCalls != 1 {
		t.Fatalf("expected AssessVulns called once, got %d", assessCalls)
	}
	if triageRuns.Load() != 0 {
		t.Fatalf("expected 0 redundant TriageIncident runs when AssessVulns handles vulns, got %d", triageRuns.Load())
	}
	incs, _ := mem.ListIncidents(context.Background(), core.IncidentFilter{NodeID: "edge-v1"})
	if len(incs) != 0 {
		t.Fatalf("expected no duplicate upsertSignalIncident when AssessVulns handles vulns, got %+v", incs)
	}
}

func TestTelegramDisableBypassRemovedAndRouterExposed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-wire"
	st := store.NewMemoryStore()
	router := llm.NewRouter(cfg.Provider, st)
	routed := &hubRoutingEngine{router: router, localNode: cfg.NodeName, store: st}

	if routed.Router() != router {
		t.Fatal("hubRoutingEngine.Router() must return configured *llm.Router")
	}

	a := &App{
		cfg:          cfg,
		router:       router,
		routedEngine: routed,
		sub:          &Subsystems{Store: st, Bus: bus.New()},
	}
	cbs := a.buildTelegramCallbacks()
	if cbs.OnDisableService != nil {
		t.Fatal("OnDisableService must be nil so Telegram Disable button routes through ExecuteResolve + PhaseVerify")
	}
	if cbs.OnConfirm == nil || cbs.OnUndo == nil {
		t.Fatal("OnConfirm and OnUndo callbacks must be wired")
	}
}
