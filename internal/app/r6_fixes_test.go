package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
	"vigil/internal/tools"
)

type funcTestTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (t *funcTestTool) Spec() core.ToolSpec { return t.spec }
func (t *funcTestTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return t.fn(ctx, args)
}

type wireDispatchBridge struct {
	mu       sync.Mutex
	lastReq  core.CommandRequest
	nodeReg  core.ToolRegistry
	allowAct bool
}

func (b *wireDispatchBridge) DispatchCommand(_ context.Context, _ string, req core.CommandRequest) (*core.CommandResponse, error) {
	b.mu.Lock()
	b.lastReq = req
	b.mu.Unlock()

	rawParams, err := json.Marshal(req.Params)
	if err != nil {
		return nil, err
	}
	// Intentionally pass a fresh context.Background() on the node side so the ONLY way
	// fresh_collect reaches the node's tool is via the serialized wire payload.
	res := b.nodeReg.Execute(context.Background(), core.ToolCall{
		ID:        req.ID,
		Name:      req.Action,
		Arguments: string(rawParams),
	}, b.allowAct)
	return &core.CommandResponse{
		ID:     req.ID,
		OK:     !res.IsError,
		Output: res.Content,
		Error: func() string {
			if res.IsError {
				return res.Content
			}
			return ""
		}(),
	}, nil
}

func TestRemoteNodeRegistryPropagatesFreshCollectOverWire(t *testing.T) {
	var observedFresh []bool
	innerReg := tools.NewRegistry(tools.Deps{NodeID: "edge-fresh", DataDir: t.TempDir()})
	innerReg.Register(&funcTestTool{
		spec: core.ToolSpec{
			Name:        "get_survival",
			Description: "test survival probe",
			Mode:        core.ToolModeReadOnly,
		},
		fn: func(ctx context.Context, _ json.RawMessage) (string, error) {
			fresh := tools.IsFreshCollect(ctx)
			observedFresh = append(observedFresh, fresh)
			if fresh {
				return `{"status":"ok","fresh":true}`, nil
			}
			return `{"status":"ok","fresh":false}`, nil
		},
	})

	nodeCmdReg := newNodeCommandRegistry(innerReg, nil, nil)
	bridge := &wireDispatchBridge{nodeReg: nodeCmdReg, allowAct: false}

	baseHubReg := tools.NewRegistry(tools.Deps{NodeID: "hub-1", DataDir: t.TempDir()})
	remoteReg := newRemoteNodeRegistry(baseHubReg, "edge-fresh", bridge, nil)

	// 1. Default context must send fresh_collect=false and keep node tool non-fresh.
	res1 := remoteReg.Execute(context.Background(), core.ToolCall{
		ID:        "tc-cached",
		Name:      "get_survival",
		Arguments: `{}`,
	}, false)
	if res1.IsError {
		t.Fatalf("cached remote get_survival failed: %s", res1.Content)
	}
	if v, ok := bridge.lastReq.Params["fresh_collect"].(bool); !ok || v {
		t.Fatalf("expected wire param fresh_collect=false, got %#v", bridge.lastReq.Params["fresh_collect"])
	}
	if !strings.Contains(res1.Content, `"fresh":false`) {
		t.Fatalf("expected fresh=false output, got %s", res1.Content)
	}

	// 2. tools.WithFreshCollect(ctx) must send fresh_collect=true and activate WithFreshCollect on the node.
	freshCtx := tools.WithFreshCollect(context.Background())
	res2 := remoteReg.Execute(freshCtx, core.ToolCall{
		ID:        "tc-fresh",
		Name:      "get_survival",
		Arguments: `{}`,
	}, false)
	if res2.IsError {
		t.Fatalf("fresh remote get_survival failed: %s", res2.Content)
	}
	if v, ok := bridge.lastReq.Params["fresh_collect"].(bool); !ok || !v {
		t.Fatalf("expected wire param fresh_collect=true, got %#v", bridge.lastReq.Params["fresh_collect"])
	}
	if !strings.Contains(res2.Content, `"fresh":true`) {
		t.Fatalf("expected fresh=true output, got %s", res2.Content)
	}

	if len(observedFresh) != 2 || observedFresh[0] || !observedFresh[1] {
		t.Fatalf("unexpected observedFresh sequence: %v, want [false true]", observedFresh)
	}
}

type stubInnerAgentEngine struct {
	paused      atomic.Bool
	resolveHits atomic.Int32
	resolveFn   func(ctx context.Context, inc *core.Incident, action core.RecommendedAction) (*core.Incident, error)
}

func (s *stubInnerAgentEngine) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}
func (s *stubInnerAgentEngine) RunThreatHunt(_ context.Context, _ string) (*core.Incident, error) {
	return nil, nil
}
func (s *stubInnerAgentEngine) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (s *stubInnerAgentEngine) AnalyzeDiskHygiene(_ context.Context, _ string) (*core.Incident, error) {
	return nil, nil
}
func (s *stubInnerAgentEngine) AskChat(_ context.Context, _, _ string) (string, error) {
	return "", nil
}
func (s *stubInnerAgentEngine) ExecuteResolve(ctx context.Context, inc *core.Incident, action core.RecommendedAction) (*core.Incident, error) {
	s.resolveHits.Add(1)
	if s.resolveFn != nil {
		return s.resolveFn(ctx, inc, action)
	}
	return inc, errors.New("HTTP 401 unauthorized: inner LLM should not be called in Tier-0")
}
func (s *stubInnerAgentEngine) CancelAll()            {}
func (s *stubInnerAgentEngine) SetPaused(paused bool) { s.paused.Store(paused) }
func (s *stubInnerAgentEngine) IsPaused() bool        { return s.paused.Load() }

func TestHubRoutingEngineLocalTier0DeterministicExecuteResolve(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	var toolCalls []string
	var failTool atomic.Bool
	localReg := tools.NewRegistry(tools.Deps{NodeID: "solo-host", DataDir: t.TempDir()})
	localReg.Register(&funcTestTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "stub systemd action",
			Mode:        core.ToolModeAction,
		},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			toolCalls = append(toolCalls, string(args))
			if failTool.Load() {
				return "", errors.New("systemctl restart denied")
			}
			return `{"status":"applied","unit":"nginx.service"}`, nil
		},
	})

	inner := &stubInnerAgentEngine{}
	llmReady := false
	routed := &hubRoutingEngine{
		inner:     inner,
		baseTools: localReg,
		localNode: "solo-host",
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return llmReady },
	}

	inc := &core.Incident{
		ID:       "inc-local-t0",
		NodeID:   "solo-host",
		Title:    "nginx.service crashed",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"unit":"nginx.service"}`,
	}
	if err := st.SaveIncident(ctx, inc); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}

	// 1. Local Tier-0 (no LLM configured): must run deterministic action locally without calling inner LLM.
	resolved, err := routed.ExecuteResolve(ctx, inc, core.ActionResolve)
	if err != nil {
		t.Fatalf("local Tier-0 ExecuteResolve failed: %v", err)
	}
	if inner.resolveHits.Load() != 0 {
		t.Fatalf("expected 0 inner LLM calls in Tier-0, got %d", inner.resolveHits.Load())
	}
	if resolved.Status != core.IncidentStatusResolved {
		t.Fatalf("incident status = %q, want %q", resolved.Status, core.IncidentStatusResolved)
	}
	if len(toolCalls) != 1 || !strings.Contains(toolCalls[0], `"op":"restart"`) || !strings.Contains(toolCalls[0], `"unit":"nginx.service"`) {
		t.Fatalf("unexpected local tool call args: %v", toolCalls)
	}

	storedInc, err := st.GetIncident(ctx, inc.ID)
	if err != nil || storedInc.Status != core.IncidentStatusResolved {
		t.Fatalf("stored incident status = %+v err=%v", storedInc, err)
	}
	steps, err := st.ListAgentSteps(ctx, inc.ID)
	if err != nil || len(steps) != 1 || steps[0].ToolName != "systemd_action" || steps[0].Phase != core.PhaseResolve {
		t.Fatalf("expected 1 PhaseResolve AgentStep, got %+v err=%v", steps, err)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "incident_updated" || ev.IncidentID != inc.ID {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected incident_updated bus event")
	}

	// 2. Local Tier-0 failure must return error and NOT mark incident resolved.
	incFail := &core.Incident{
		ID:       "inc-local-t0-fail",
		NodeID:   "solo-host",
		Title:    "nginx.service failed",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"unit":"nginx.service"}`,
	}
	_ = st.SaveIncident(ctx, incFail)
	failTool.Store(true)
	if _, err := routed.ExecuteResolve(ctx, incFail, core.ActionDisableService); err == nil {
		t.Fatal("expected error when local deterministic tool fails")
	}
	storedFail, _ := st.GetIncident(ctx, incFail.ID)
	if storedFail.Status != core.IncidentStatusOpen {
		t.Fatalf("failed Tier-0 action should leave status open, got %q", storedFail.Status)
	}
	failTool.Store(false)

	// 3. Paused engine must reject local Tier-0 ExecuteResolve with ErrPaused.
	routed.SetPaused(true)
	if _, err := routed.ExecuteResolve(ctx, incFail, core.ActionResolve); !errors.Is(err, agent.ErrPaused) {
		t.Fatalf("expected agent.ErrPaused when paused, got %v", err)
	}
	routed.SetPaused(false)

	// 4. When LLM IS configured, local node delegates to inner.ExecuteResolve.
	llmReady = true
	inner.resolveFn = func(_ context.Context, i *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
		i.Status = core.IncidentStatusContained
		return i, nil
	}
	gotLLM, err := routed.ExecuteResolve(ctx, incFail, core.ActionContain)
	if err != nil {
		t.Fatalf("local LLM ExecuteResolve: %v", err)
	}
	if inner.resolveHits.Load() != 1 || gotLLM.Status != core.IncidentStatusContained {
		t.Fatalf("expected delegation to inner engine, hits=%d status=%q", inner.resolveHits.Load(), gotLLM.Status)
	}
}

func TestSuppressSelfWriteOnConfigSaveAndAutoTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc")
	dataDir := filepath.Join(root, "data")
	tlsDir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatalf("mkdir tlsDir: %v", err)
	}

	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-selfwrite"
	cfg.DataDir = dataDir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = true
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("initial cfg.Save: %v", err)
	}

	intr := collector.NewIntrusionCollector("hub-selfwrite", time.Hour, nil, nil, nil)
	intr.AddKeyPaths(cfgDir, tlsDir)

	var maydayMu sync.Mutex
	var maydays []string
	intr.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		maydayMu.Lock()
		maydays = append(maydays, sig.Title)
		maydayMu.Unlock()
	})

	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		_ = intr.StartCanaryWatcher(ctx)
	}()
	// Wait briefly for inotify watches to attach.
	time.Sleep(120 * time.Millisecond)

	a := &App{
		cfg:       cfg,
		cfgPath:   cfgPath,
		sub:       &Subsystems{Config: cfg, Store: store.NewMemoryStore(), Bus: bus.New(), Intrusion: intr},
		intrusion: intr,
		lazyNotif: &lazyNotifier{},
	}

	// 1. handleConfigUpdate must suppress self-write MAYDAYs for config.Save.
	if err := a.handleConfigUpdate(cfg); err != nil {
		t.Fatalf("handleConfigUpdate: %v", err)
	}

	// 2. initHub with AutoTLS must suppress self-write MAYDAYs for <DataDir>/tls.
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	time.Sleep(200 * time.Millisecond)
	maydayMu.Lock()
	gotSelfMaydays := append([]string(nil), maydays...)
	maydayMu.Unlock()
	if len(gotSelfMaydays) != 0 {
		t.Fatalf("expected 0 self-inflicted MAYDAYs during config.Save + Auto-TLS startup, got %d: %v", len(gotSelfMaydays), gotSelfMaydays)
	}

	// 3. Verify wrapAutoTLSGetCertificate suppresses ONLY when leaf is near/past rotation threshold.
	var suppressCalls atomic.Int32
	now := time.Now().UTC()
	expiringCert := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now.Add(-350 * 24 * time.Hour), NotAfter: now.Add(10 * 24 * time.Hour)}}
	freshCert := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)}}
	var certCallNum atomic.Int32
	testTLSCfg := &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if certCallNum.Add(1) == 1 {
				return expiringCert, nil
			}
			return freshCert, nil
		},
	}
	wrapAutoTLSGetCertificate(testTLSCfg, func() { suppressCalls.Add(1) })
	// Initial seed saw expiringCert (<30d left), so first handshake triggers suppress() before rotation.
	if _, err := testTLSCfg.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate (rotate): %v", err)
	}
	if suppressCalls.Load() != 1 {
		t.Fatalf("expected 1 suppress call during rotation, got %d", suppressCalls.Load())
	}
	// After rotation updated cached leaf to freshCert (365d left), next handshake must NOT suppress.
	if _, err := testTLSCfg.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate (steady-state): %v", err)
	}
	if suppressCalls.Load() != 1 {
		t.Fatalf("steady-state TLS handshake must not call suppress, got %d", suppressCalls.Load())
	}

	// 4. Confirm the inotify watcher is truly active by writing an unsuppressed file in cfgDir.
	if err := os.WriteFile(filepath.Join(cfgDir, "rogue.key"), []byte("attacker"), 0o600); err != nil {
		t.Fatalf("write rogue.key: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		maydayMu.Lock()
		n := len(maydays)
		maydayMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	maydayMu.Lock()
	finalMaydays := len(maydays)
	maydayMu.Unlock()
	if finalMaydays == 0 {
		t.Fatal("expected inotify canary watcher to emit MAYDAY for unsuppressed rogue.key write")
	}

	cancel()
	<-watchDone
}

func TestAlertWebhookBlocksUnspecifiedAndIgnoresProxy(t *testing.T) {
	for _, rawIP := range []string{"::", "0.0.0.0", "::ffff:0.0.0.0", "169.254.169.254", "fe80::1", "127.0.0.1", "::1", "10.0.0.1"} {
		addr := netip.MustParseAddr(rawIP)
		if !isBlockedWebhookIP(addr) {
			t.Errorf("expected isBlockedWebhookIP(%s) == true", rawIP)
		}
	}
	for _, rawIP := range []string{"93.184.216.34", "1.1.1.1"} {
		addr := netip.MustParseAddr(rawIP)
		if isBlockedWebhookIP(addr) {
			t.Errorf("expected isBlockedWebhookIP(%s) == false", rawIP)
		}
	}

	client := newSafeWebhookHTTPClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected webhook http.Transport.Proxy to be nil (must never inherit HTTP_PROXY/HTTPS_PROXY)")
	}

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxySrv.Close()

	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	wh := newLoopbackTestWebhookNotifier(targetSrv.URL, "proxy-test-secret")
	wh.retryBase = time.Millisecond
	if err := wh.NotifyText(context.Background(), "direct delivery check"); err != nil {
		t.Fatalf("NotifyText failed: %v", err)
	}
	if targetHits.Load() != 1 {
		t.Fatalf("expected 1 direct target hit, got %d", targetHits.Load())
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("webhook must ignore HTTP_PROXY/HTTPS_PROXY, got %d proxy hits", proxyHits.Load())
	}
}

type stubCloudController struct {
	name string
}

func (c *stubCloudController) ProviderName() string { return c.name }
func (c *stubCloudController) FirewallLock(context.Context, core.NodeInfo) error {
	return nil
}
func (c *stubCloudController) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "snap-42", nil
}
func (c *stubCloudController) PowerOff(context.Context, core.NodeInfo) error {
	return nil
}
func (c *stubCloudController) Suspend(context.Context, core.NodeInfo) error {
	return nil
}

func TestTelegramCallbacksLocalizedRussianAndEnglish(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()
	mgr := collector.NewManager(st, evBus, time.Minute)

	cfg := config.DefaultConfig()
	cfg.NodeName = "vps-eu-1"
	cfg.Telegram.Lang = "en"

	a := &App{
		cfg:       cfg,
		sub:       &Subsystems{Config: cfg, Store: st, Bus: evBus, Manager: mgr},
		cloudCtrl: &stubCloudController{name: "hetzner"},
	}

	cbs := a.buildTelegramCallbacks()

	// English assertions
	scanEN, err := cbs.OnScan(ctx)
	if err != nil || !strings.Contains(scanEN, "Scan complete:") {
		t.Fatalf("EN OnScan = %q err=%v", scanEN, err)
	}
	lockEN, err := cbs.OnCloudLock(ctx, "vps-eu-1")
	if err != nil || !strings.Contains(lockEN, "Cloud firewall locked for vps-eu-1 (hetzner)") {
		t.Fatalf("EN OnCloudLock = %q err=%v", lockEN, err)
	}
	snapEN, err := cbs.OnCloudSnapOff(ctx, "vps-eu-1")
	if err != nil || !strings.Contains(snapEN, "Snapshot snap-42 created and vps-eu-1 powered off") {
		t.Fatalf("EN OnCloudSnapOff = %q err=%v", snapEN, err)
	}

	// Switch language to Russian
	a.cfgMu.Lock()
	a.cfg.Telegram.Lang = "ru"
	a.cfgMu.Unlock()

	scanRU, err := cbs.OnScan(ctx)
	if err != nil || !strings.Contains(scanRU, "Сканирование завершено") || strings.Contains(scanRU, "Scan complete") {
		t.Fatalf("RU OnScan = %q err=%v", scanRU, err)
	}
	lockRU, err := cbs.OnCloudLock(ctx, "vps-eu-1")
	if err != nil || !strings.Contains(lockRU, "Облачный брандмауэр заблокирован") || !strings.Contains(lockRU, "vps-eu-1 (hetzner)") {
		t.Fatalf("RU OnCloudLock = %q err=%v", lockRU, err)
	}
	snapRU, err := cbs.OnCloudSnapOff(ctx, "vps-eu-1")
	if err != nil || !strings.Contains(snapRU, "Снимок snap-42 создан") || !strings.Contains(snapRU, "vps-eu-1 выключен") {
		t.Fatalf("RU OnCloudSnapOff = %q err=%v", snapRU, err)
	}
}
