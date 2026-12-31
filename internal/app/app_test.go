package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestShouldSuppressInDeployPhase(t *testing.T) {
	warnSig := core.Signal{Source: "services", Severity: core.SeverityWarn, Title: "service restarted"}
	if ShouldSuppressInDeployPhase(core.DeployNormal, warnSig) {
		t.Fatal("should not suppress warn in normal phase")
	}
	if !ShouldSuppressInDeployPhase(core.DeployDeploying, warnSig) {
		t.Fatal("should suppress non-critical service restart during deploy window")
	}
	if !ShouldSuppressInDeployPhase(core.DeploySettling, warnSig) {
		t.Fatal("should suppress non-critical warn during settling window")
	}

	forcedSig := core.Signal{Source: "services", Severity: core.SeverityWarn, Title: "manual escalation", ForceImmediate: true}
	if ShouldSuppressInDeployPhase(core.DeployDeploying, forcedSig) {
		t.Fatal("must never suppress ForceImmediate signal")
	}

	critSig := core.Signal{Source: "exposure", Severity: core.SeverityCritical, Title: "open proxy"}
	if ShouldSuppressInDeployPhase(core.DeployDeploying, critSig) {
		t.Fatal("must never suppress critical signal")
	}

	for _, tc := range []struct {
		name string
		sig  core.Signal
	}{
		{"canary", core.Signal{Source: "intrusion", Severity: core.SeverityHigh, Title: "canary touched", Fingerprint: "canary:/etc/secret"}},
		{"tamper", core.Signal{Source: "hub", Severity: core.SeverityHigh, Title: "node tamper detected"}},
		{"compromise", core.Signal{Source: "intrusion", Severity: core.SeverityHigh, Title: "possible compromise"}},
		{"log_truncat", core.Signal{Source: "logs", Severity: core.SeverityHigh, Title: "auth log_truncated"}},
		{"identity", core.Signal{Source: "auth", Severity: core.SeverityHigh, Title: "identity changed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ShouldSuppressInDeployPhase(core.DeploySettling, tc.sig) {
				t.Fatalf("must never suppress %s signal", tc.name)
			}
		})
	}
}

func TestExtractServiceUnitAndTargets(t *testing.T) {
	incJSON := &core.Incident{
		ID:       "inc-1",
		Title:    "Suspicious exposed service",
		Evidence: `{"unit":"nginx.service","pid":4242,"ip":"203.0.113.10"}`,
	}
	unit, err := ExtractServiceUnit(incJSON)
	if err != nil || unit != "nginx.service" {
		t.Fatalf("expected nginx.service, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(incJSON); pid != 4242 {
		t.Fatalf("expected pid 4242, got %d", pid)
	}
	if ip := extractTargetIP(incJSON); ip != "203.0.113.10" {
		t.Fatalf("expected ip 203.0.113.10, got %q", ip)
	}

	incAltKeys := &core.Incident{
		ID:       "inc-alt",
		Evidence: `{"service":"caddy.service","pid":"5150","src_ip":"198.51.100.42"}`,
	}
	if unit, err := ExtractServiceUnit(incAltKeys); err != nil || unit != "caddy.service" {
		t.Fatalf("expected caddy.service, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(incAltKeys); pid != 5150 {
		t.Fatalf("expected string pid 5150, got %d", pid)
	}
	if ip := extractTargetIP(incAltKeys); ip != "198.51.100.42" {
		t.Fatalf("expected src_ip 198.51.100.42, got %q", ip)
	}

	incPlan := &core.Incident{
		ID:           "inc-2",
		Title:        "High CPU on worker",
		ProposedPlan: "Disable suspicious cron helper via systemctl disable evil-miner.service",
	}
	if unit, err := ExtractServiceUnit(incPlan); err == nil {
		t.Fatalf("must ignore untrusted ProposedPlan unit, got %q", unit)
	}
	if pid := extractTargetPID(&core.Incident{ID: "inc-pid", Title: "rogue pid=777"}); pid != 777 {
		t.Fatalf("expected regex pid 777, got %d", pid)
	}
	if pid := extractTargetPID(&core.Incident{ID: "inc-pid1", Evidence: `{"pid":1}`}); pid != 0 {
		t.Fatalf("must reject pid <= 1, got %d", pid)
	}
	if ip := extractTargetIP(&core.Incident{ID: "inc-badip", Evidence: `{"ip":"not-an-ip"}`}); ip != "" {
		t.Fatalf("expected empty string for invalid IP, got %q", ip)
	}

	incBad := &core.Incident{
		ID:       "inc-3",
		Title:    "Alert: multiple words without unit!",
		Evidence: `{"unit":"-dangerous"}`,
	}
	if _, err := ExtractServiceUnit(incBad); err == nil {
		t.Fatal("expected error when no safe unit name exists")
	}
	if _, err := ExtractServiceUnit(nil); err == nil {
		t.Fatal("expected error for nil incident")
	}
}

func TestBuildRemoteActionRequestUsesOpKey(t *testing.T) {
	inc := &core.Incident{
		ID:       "inc-r1",
		NodeID:   "prod-1",
		Title:    "Exposed vulnerable proxy",
		Evidence: `{"unit":"tinyproxy.service","pid":9001,"ip":"198.51.100.7"}`,
	}

	req, status, err := BuildRemoteActionRequest(inc, core.ActionDisableService)
	if err != nil {
		t.Fatalf("disable_service: %v", err)
	}
	if req.Action != "systemd_action" || req.Params["op"] != "disable" || req.Params["unit"] != "tinyproxy.service" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected disable_service req: %+v status=%s", req, status)
	}
	if _, hasOld := req.Params["action"]; hasOld {
		t.Fatalf("must not use legacy 'action' key: %+v", req.Params)
	}

	req, status, err = BuildRemoteActionRequest(inc, core.ActionFreeze)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 9001 || status != core.IncidentStatusContained {
		t.Fatalf("unexpected freeze req: %+v status=%s", req, status)
	}

	req, status, err = BuildRemoteActionRequest(inc, core.ActionContain)
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	if req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "198.51.100.7" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain req: %+v status=%s", req, status)
	}

	// Contain falls back to PID then systemd unit.
	incPIDOnly := &core.Incident{ID: "inc-r2", NodeID: "prod-1", Evidence: `{"pid":3333}`}
	req, status, err = BuildRemoteActionRequest(incPIDOnly, core.ActionContain)
	if err != nil || req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 3333 || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain PID fallback: %+v status=%s err=%v", req, status, err)
	}

	incUnitOnly := &core.Incident{ID: "inc-r3", NodeID: "prod-1", Evidence: `{"unit":"worker.service"}`}
	req, status, err = BuildRemoteActionRequest(incUnitOnly, core.ActionContain)
	if err != nil || req.Action != "systemd_action" || req.Params["op"] != "stop" || req.Params["unit"] != "worker.service" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain unit fallback: %+v status=%s err=%v", req, status, err)
	}

	// Resolve prioritizes unit restart, then IP block, then PID freeze.
	req, status, err = BuildRemoteActionRequest(inc, core.ActionResolve)
	if err != nil || req.Action != "systemd_action" || req.Params["op"] != "restart" || req.Params["unit"] != "tinyproxy.service" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve unit req: %+v status=%s err=%v", req, status, err)
	}

	incIPOnly := &core.Incident{ID: "inc-r4", NodeID: "prod-1", Evidence: `{"ip":"203.0.113.55"}`}
	req, status, err = BuildRemoteActionRequest(incIPOnly, core.ActionResolve)
	if err != nil || req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "203.0.113.55" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve IP req: %+v status=%s err=%v", req, status, err)
	}

	req, status, err = BuildRemoteActionRequest(incPIDOnly, core.ActionResolve)
	if err != nil || req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 3333 || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve PID req: %+v status=%s err=%v", req, status, err)
	}

	incEmpty := &core.Incident{ID: "inc-r5", NodeID: "prod-1", Title: "nothing actionable"}
	if _, _, err := BuildRemoteActionRequest(incEmpty, core.ActionContain); err == nil {
		t.Fatal("expected error when contain has no target")
	}
	if _, _, err := BuildRemoteActionRequest(incEmpty, core.ActionResolve); err == nil {
		t.Fatal("expected error when resolve has no target")
	}
	if _, _, err := BuildRemoteActionRequest(inc, core.RecommendedAction("unknown")); err == nil {
		t.Fatal("expected error for unsupported remote action")
	}
}

func TestParseOwnerSSHLine(t *testing.T) {
	user, fp := parseOwnerSSHLine("Accepted publickey for deploy from 198.51.100.2 port 55122 ssh2: ED25519 SHA256:abcdef123456")
	if user != "deploy" || fp != "SHA256:abcdef123456" {
		t.Fatalf("got (%q, %q), want (deploy, SHA256:abcdef123456)", user, fp)
	}
	user, fp = parseOwnerSSHLine("Accepted publickey for invalid user ghost from 203.0.113.9")
	if user != "ghost" || fp != "" {
		t.Fatalf("got (%q, %q), want (ghost, \"\")", user, fp)
	}
	user, _ = parseOwnerSSHLine("garbled line")
	if user != "unknown" {
		t.Fatalf("expected unknown user, got %q", user)
	}
}

func TestTriagePoolDeduplicatesAndBounds(t *testing.T) {
	pool := newTriagePool(1, 2)
	ctx, cancel := context.WithCancel(context.Background())

	started := make(chan string, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	var processed []string

	pool.start(ctx, func(_ context.Context, inc *core.Incident) {
		started <- inc.ID
		<-release
		mu.Lock()
		processed = append(processed, inc.ID)
		mu.Unlock()
	})

	if !pool.enqueue(&core.Incident{ID: "i1", Fingerprint: "fp-a"}) {
		t.Fatal("expected first incident to enqueue")
	}
	if pool.enqueue(&core.Incident{ID: "i1-dup", Fingerprint: "fp-a"}) {
		t.Fatal("expected duplicate in-flight fingerprint to be rejected")
	}
	<-started

	close(release)
	// Wait briefly for worker to remove fp-a from inFlight.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pool.mu.Lock()
		_, busy := pool.inFlight["fp-a"]
		pool.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	pool.wait()

	mu.Lock()
	defer mu.Unlock()
	if len(processed) != 1 || processed[0] != "i1" {
		t.Fatalf("expected [i1], got %v", processed)
	}
}

func TestSignedEventLoopFiltersAndIngests(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := make(chan core.SignedEvent, 8)
	b := newSignedEventBus(bus.New(), ch)

	gotCh := make(chan core.Signal, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		signedEventQueueLoop(ctx, ch, func(_ context.Context, sig core.Signal, checkLocalDeploy bool) {
			if checkLocalDeploy {
				t.Error("remote signed events must not check local deploy window")
			}
			gotCh <- sig
		})
	}()

	now := time.Now().UTC()
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         1,
			EventType:   "MAYDAY:intrusion",
			PayloadJSON: `{"title":"ignored here"}`,
			TS:          now,
		},
	})
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         2,
			EventType:   "heartbeat",
			PayloadJSON: `{}`,
			TS:          now,
		},
	})
	rawSig, _ := json.Marshal(core.Signal{Title: "Port 2375 exposed"})
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         3,
			EventType:   "signal:exposure",
			PayloadJSON: string(rawSig),
			TS:          now,
		},
	})

	select {
	case sig := <-gotCh:
		if sig.NodeID != "edge-1" || sig.Source != "exposure" || sig.Severity != core.SeverityWarn || sig.Title != "Port 2375 exposed" {
			t.Fatalf("unexpected ingested signal: %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for signed_event signal")
	}

	cancel()
	<-done
}

func TestLazyNotifierNilSafe(t *testing.T) {
	n := &lazyNotifier{}
	ctx := context.Background()
	if err := n.NotifyIncident(ctx, &core.Incident{ID: "i1"}); err != nil {
		t.Fatalf("expected nil error on unset NotifyIncident, got %v", err)
	}
	if err := n.NotifyText(ctx, "hello"); err != nil {
		t.Fatalf("expected nil error on unset NotifyText, got %v", err)
	}
	if err := n.notifyTamperAlert(ctx, "n1", "t", "s"); err != nil {
		t.Fatalf("expected nil error on unset notifyTamperAlert, got %v", err)
	}
}

func TestRunBrainFatalListenErrorDoesNotDeadlock(t *testing.T) {
	// Occupy a local TCP port so webHTTP.ListenAndServe fails immediately.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.NodeName = "test-brain"
	cfg.DataDir = dir
	cfg.Web.Listen = ln.Addr().String()
	cfg.Web.AuthToken = "test-token"
	// Use long intervals so collectors do not hammer the host during the test.
	cfg.Intervals = config.IntervalsConfig{
		SurvivalSec:  3600,
		ExposureSec:  3600,
		ServicesSec:  3600,
		IntrusionSec: 3600,
		VulnsHours:   24,
		DDOSec:       3600,
	}

	sub, err := BuildSubsystems(context.Background(), cfg, filepath.Join(dir, "config.yaml"), false)
	if err != nil {
		t.Fatalf("BuildSubsystems: %v", err)
	}
	sub.Store = store.NewMemoryStore()
	defer sub.Close()

	done := make(chan error, 1)
	go func() {
		// Pass a non-canceled background context; runBrainWithSubsystems must
		// cancel its own runCtx on fatal listen error instead of deadlocking.
		done <- runBrainWithSubsystems(context.Background(), cfg, filepath.Join(dir, "config.yaml"), false, sub)
	}()

	select {
	case runErr := <-done:
		if runErr == nil || !strings.Contains(runErr.Error(), "web server:") {
			t.Fatalf("expected web server listen error, got %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runBrainWithSubsystems deadlocked on fatal web server listen error")
	}
}

type failingSaveStore struct {
	core.Store
	saveErr error
}

func (f *failingSaveStore) SaveIncident(context.Context, *core.Incident) error {
	return f.saveErr
}

func (f *failingSaveStore) UpsertSignalIncident(context.Context, *core.Incident) (*core.Incident, bool, error) {
	return nil, false, f.saveErr
}

func TestIngestSignalPublishesValueCopyAndChecksSaveError(t *testing.T) {
	mem := store.NewMemoryStore()
	evBus := bus.New()
	ch, unsub := evBus.Subscribe(16)
	defer unsub()

	cfg := config.DefaultConfig()
	cfg.NodeName = "local-node"

	triageStarted := make(chan struct{})
	triageDone := make(chan struct{})
	pool := newTriagePool(1, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool.start(ctx, func(_ context.Context, inc *core.Incident) {
		close(triageStarted)
		// Mutate inc in-place (simulating TriageIncident / NotifyIncident) while
		// bus consumer concurrently marshals the published event.
		for i := 0; i < 50; i++ {
			inc.Status = core.IncidentStatusResolving
			inc.Summary = "mutated by triage worker"
			inc.TGMessageID = int64(i + 1)
		}
		close(triageDone)
	})

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Store:    mem,
			Bus:      evBus,
			Services: collector.NewServicesCollector("local-node", time.Hour),
		},
		triage: pool,
	}

	a.ingestSignal(ctx, core.Signal{
		Source:      "exposure",
		NodeID:      "local-node",
		Fingerprint: "fp-copy-test",
		Title:       "Open port 2375",
		Severity:    core.SeverityHigh,
	}, false)

	<-triageStarted
	select {
	case ev := <-ch:
		incVal, ok := ev.Payload.(core.Incident)
		if !ok {
			t.Fatalf("expected value core.Incident payload, got %T", ev.Payload)
		}
		if incVal.Title != "Open port 2375" {
			t.Fatalf("unexpected payload title: %q", incVal.Title)
		}
		for i := 0; i < 50; i++ {
			if _, err := json.Marshal(ev); err != nil {
				t.Fatalf("json.Marshal(ev): %v", err)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for incident_updated event")
	}
	<-triageDone
	cancel()
	pool.wait()

	// Verify failing SaveIncident prevents publishing incident_updated.
	failSt := &failingSaveStore{Store: store.NewMemoryStore(), saveErr: errors.New("disk full")}
	evBus2 := bus.New()
	ch2, unsub2 := evBus2.Subscribe(4)
	defer unsub2()
	a2 := &App{
		cfg: cfg,
		sub: &Subsystems{
			Store:    failSt,
			Bus:      evBus2,
			Services: collector.NewServicesCollector("local-node", time.Hour),
		},
		triage: newTriagePool(1, 2),
	}
	a2.ingestSignal(context.Background(), core.Signal{
		Source:      "exposure",
		NodeID:      "local-node",
		Fingerprint: "fp-fail-save",
		Title:       "Should fail",
		Severity:    core.SeverityHigh,
	}, false)
	select {
	case ev := <-ch2:
		t.Fatalf("must not publish event when SaveIncident fails, got %+v", ev)
	default:
	}
}

func TestConfigUpdateSerializationAndSaveBeforeRouter(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-node"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.Model = "initial-model"
	cfg.Cloud.Provider = "hetzner"
	cfg.Cloud.InstanceID = "12345"

	st := store.NewMemoryStore()
	router := llm.NewRouter(cfg.Provider, st)
	a := &App{
		cfg:     cfg,
		cfgPath: cfgPath,
		router:  router,
		sub:     &Subsystems{Store: st},
	}

	// Failure path: point cfgPath at an existing directory so Save fails;
	// router must NOT be mutated before Save succeeds.
	a.cfgPath = dir
	a.cfgMu.Lock()
	prev := *a.cfg
	a.cfg.Provider.Model = "should-not-apply"
	badCopy := *a.cfg
	a.cfgMu.Unlock()

	if err := a.handleConfigUpdate(&badCopy); err == nil {
		t.Fatal("expected handleConfigUpdate to fail when Save target is a directory")
	}
	if status := router.Status(context.Background()); status.Model != "initial-model" {
		t.Fatalf("router was mutated despite Save failure: got model %q, want %q", status.Model, "initial-model")
	}
	a.cfgMu.Lock()
	*a.cfg = prev
	a.cfgMu.Unlock()

	// Concurrent reads (resolveNodeInfo, localNodeName) and serialized writes
	// via handleConfigUpdate must remain race-free and consistent.
	a.cfgPath = cfgPath
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			model := "model-" + string(rune('a'+idx))
			a.cfgMu.Lock()
			a.cfg.Provider.Model = model
			cp := *a.cfg
			a.cfgMu.Unlock()
			if err := a.handleConfigUpdate(&cp); err != nil {
				t.Errorf("handleConfigUpdate(%s): %v", model, err)
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				n := a.resolveNodeInfo(context.Background(), "hub-node")
				if n.Name != "hub-node" || n.CloudProvider != "hetzner" {
					t.Errorf("unexpected resolveNodeInfo: %+v", n)
				}
				if got := a.localNodeName(); got != "hub-node" {
					t.Errorf("unexpected localNodeName: %q", got)
				}
			}
		}()
	}
	wg.Wait()

	// Final router model and saved YAML model must match *a.cfg.
	a.cfgMu.RLock()
	finalModel := a.cfg.Provider.Model
	a.cfgMu.RUnlock()
	if status := router.Status(context.Background()); status.Model != finalModel {
		t.Fatalf("router model %q != cfg model %q", status.Model, finalModel)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if loaded.Provider.Model != finalModel {
		t.Fatalf("disk model %q != cfg model %q", loaded.Provider.Model, finalModel)
	}
}

func TestAppHubStatePathPersistsWithoutTouchingConfigYAML(t *testing.T) {
	dir := t.TempDir()
	etcDir := filepath.Join(dir, "etc-vigil")
	if err := os.MkdirAll(etcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(etcDir, "config.yaml")
	origYAML := "role: hub\nnode_name: hub-1\nprovider:\n  preset: openrouter\n  model: base-model\n"
	if err := os.WriteFile(cfgPath, []byte(origYAML), 0o640); err != nil {
		t.Fatal(err)
	}
	// Make directory read-only when running unprivileged to prove cfgPath is never touched.
	if os.Geteuid() != 0 {
		_ = os.Chmod(etcDir, 0o550)
		t.Cleanup(func() { _ = os.Chmod(etcDir, 0o750) })
	}

	statePath := filepath.Join(dir, "hub-data", config.HubRuntimeStateFilename)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemoryStore()
	defer st.Close()
	router := llm.NewRouter(cfg.Provider, st)
	a := &App{
		cfg:          cfg,
		cfgPath:      cfgPath,
		hubStatePath: statePath,
		router:       router,
		sub:          &Subsystems{Store: st},
	}

	updated, err := a.updateConfig(func(cur config.Config) (config.Config, error) {
		cur.Provider.Model = "runtime-model"
		cur.Provider.AIMode = core.AIModeDeep
		cur.Policy.AutonomousMode = true
		return cur, nil
	})
	if err != nil {
		t.Fatalf("updateConfig with hubStatePath: %v", err)
	}
	if updated.Provider.Model != "runtime-model" {
		t.Fatalf("unexpected updated model %q", updated.Provider.Model)
	}

	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(rawCfg) != origYAML {
		t.Fatalf("config.yaml was mutated when hubStatePath is set:\ngot:\n%s\nwant:\n%s", string(rawCfg), origYAML)
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := config.ApplyHubRuntimeState(statePath, reloaded)
	if err != nil || !applied {
		t.Fatalf("ApplyHubRuntimeState: applied=%v err=%v", applied, err)
	}
	if reloaded.Provider.Model != "runtime-model" || reloaded.Provider.AIMode != core.AIModeDeep || !reloaded.Policy.AutonomousMode {
		t.Fatalf("unexpected overlaid hub state: provider=%+v autonomous=%v", reloaded.Provider, reloaded.Policy.AutonomousMode)
	}
}

func TestRemoteSignalHonorsTrustRules(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	evBus := bus.New()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"

	if err := mem.SaveTrustRule(ctx, &core.TrustRule{
		ID:        "tr-fp",
		Scope:     "fingerprint",
		MatchExpr: "fp-trusted-remote",
	}); err != nil {
		t.Fatalf("SaveTrustRule fp: %v", err)
	}
	if err := mem.SaveTrustRule(ctx, &core.TrustRule{
		ID:        "tr-src",
		Scope:     "exposure",
		MatchExpr: "open_proxy:edge-1:*",
	}); err != nil {
		t.Fatalf("SaveTrustRule src: %v", err)
	}
	if err := mem.SaveTrustRule(ctx, &core.TrustRule{
		ID:        "tr-ip",
		Scope:     "ip",
		MatchExpr: "203.0.113.0/24",
	}); err != nil {
		t.Fatalf("SaveTrustRule ip: %v", err)
	}

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Store:    mem,
			Bus:      evBus,
			Services: collector.NewServicesCollector("hub-1", time.Hour),
		},
		triage: newTriagePool(1, 8),
	}

	// All three trusted remote signals must be suppressed.
	a.ingestSignal(ctx, core.Signal{
		Source:      "intrusion",
		NodeID:      "edge-1",
		Fingerprint: "fp-trusted-remote",
		Title:       "Suppressed by fingerprint",
		Severity:    core.SeverityHigh,
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source:      "exposure",
		NodeID:      "edge-1",
		Fingerprint: "open_proxy:edge-1:8080",
		Title:       "Suppressed by source scope",
		Severity:    core.SeverityHigh,
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "edge-1",
		Fingerprint: "ssh_brute:edge-1:203.0.113.42",
		Title:       "Suppressed by IP CIDR",
		Severity:    core.SeverityHigh,
		RawData:     map[string]any{"src_ip": "203.0.113.42"},
	}, false)

	incs, err := mem.ListIncidents(ctx, core.IncidentFilter{})
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	if len(incs) != 0 {
		t.Fatalf("expected 0 incidents for trusted remote signals, got %+v", incs)
	}

	// Untrusted remote signal must still create an incident.
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "edge-1",
		Fingerprint: "ssh_brute:edge-1:198.51.100.99",
		Title:       "Untrusted attack",
		Severity:    core.SeverityHigh,
		RawData:     map[string]any{"ip": "198.51.100.99"},
	}, false)

	incs, err = mem.ListIncidents(ctx, core.IncidentFilter{})
	if err != nil || len(incs) != 1 || incs[0].Title != "Untrusted attack" {
		t.Fatalf("expected 1 untrusted remote incident, got %+v err=%v", incs, err)
	}
}

func TestSignedEventBusDoesNotDropUnderUIBusBackpressure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uiBus := bus.New()
	// Slow UI subscriber that never drains its 1-slot buffer.
	_, unsub := uiBus.Subscribe(1)
	defer unsub()

	signedCh := make(chan core.SignedEvent, 64)
	wrappedBus := newSignedEventBus(uiBus, signedCh)

	const totalAlerts = 50
	gotCh := make(chan core.Signal, totalAlerts)
	done := make(chan struct{})
	go func() {
		defer close(done)
		signedEventQueueLoop(ctx, signedCh, func(_ context.Context, sig core.Signal, checkLocalDeploy bool) {
			if checkLocalDeploy {
				t.Error("remote signed events must not check local deploy window")
			}
			// Simulate slow synchronous DB work.
			time.Sleep(time.Millisecond)
			gotCh <- sig
		})
	}()

	// Flood the UI bus with noisy agent_step events and interleave remote signal alerts.
	now := time.Now().UTC()
	for i := 0; i < totalAlerts; i++ {
		for j := 0; j < 10; j++ {
			uiBus.Publish(core.BusEvent{Type: "agent_step", Payload: j, TS: now})
		}
		rawSig, _ := json.Marshal(core.Signal{
			Title:       "Remote alert",
			Fingerprint: "fp-burst",
		})
		wrappedBus.Publish(core.BusEvent{
			Type:   "signed_event",
			NodeID: "edge-1",
			Payload: core.SignedEvent{
				NodeID:      "edge-1",
				Seq:         int64(i + 1),
				EventType:   "signal:exposure",
				PayloadJSON: string(rawSig),
				TS:          now,
			},
			TS: now,
		})
	}

	if uiBus.Dropped() == 0 {
		t.Fatal("expected UI bus to experience drops under flood")
	}

	for i := 0; i < totalAlerts; i++ {
		select {
		case <-gotCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("dropped remote signed alerts: received %d/%d", i, totalAlerts)
		}
	}

	cancel()
	<-done
}
