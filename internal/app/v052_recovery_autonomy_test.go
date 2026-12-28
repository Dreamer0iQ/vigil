package app

import (
	"context"
	"encoding/json"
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
	"vigil/internal/llm"
	"vigil/internal/store"
)

type v052TestAgentEngine struct {
	mu        sync.Mutex
	paused    bool
	triageFn  func(ctx context.Context, inc *core.Incident) (*core.Incident, error)
	resolveFn func(ctx context.Context, inc *core.Incident, action core.RecommendedAction) (*core.Incident, error)
	resolves  atomic.Int32
}

func (e *v052TestAgentEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if e.triageFn != nil {
		return e.triageFn(ctx, inc)
	}
	return inc, nil
}
func (e *v052TestAgentEngine) RunThreatHunt(context.Context, string) (*core.Incident, error) {
	return nil, nil
}
func (e *v052TestAgentEngine) AnalyzeDiskHygiene(context.Context, string) (*core.Incident, error) {
	return nil, nil
}
func (e *v052TestAgentEngine) AssessVulns(context.Context, string, []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (e *v052TestAgentEngine) ExecuteResolve(ctx context.Context, inc *core.Incident, action core.RecommendedAction) (*core.Incident, error) {
	e.resolves.Add(1)
	if e.resolveFn != nil {
		return e.resolveFn(ctx, inc, action)
	}
	cp := *inc
	switch action {
	case core.ActionContain, core.ActionFreeze, core.ActionDisableService, core.ActionCloudKill:
		cp.Status = core.IncidentStatusContained
	default:
		cp.Status = core.IncidentStatusResolved
	}
	cp.UpdatedAt = time.Now().UTC()
	return &cp, nil
}
func (e *v052TestAgentEngine) AskChat(context.Context, string, string) (string, error) {
	return "", nil
}
func (e *v052TestAgentEngine) CancelAll() {}
func (e *v052TestAgentEngine) SetPaused(p bool) {
	e.mu.Lock()
	e.paused = p
	e.mu.Unlock()
}
func (e *v052TestAgentEngine) IsPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

type v052FakeCloudCtrl struct {
	provider      string
	lockCalls     atomic.Int32
	powerOffCalls atomic.Int32
	suspendCalls  atomic.Int32
	lockNodeID    string
	lockErr       error
	mu            sync.Mutex
}

func (c *v052FakeCloudCtrl) ProviderName() string { return c.provider }
func (c *v052FakeCloudCtrl) FirewallLock(_ context.Context, node core.NodeInfo) error {
	c.lockCalls.Add(1)
	c.mu.Lock()
	c.lockNodeID = node.ID
	c.mu.Unlock()
	return c.lockErr
}
func (c *v052FakeCloudCtrl) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "snap-test", nil
}
func (c *v052FakeCloudCtrl) PowerOff(context.Context, core.NodeInfo) error {
	c.powerOffCalls.Add(1)
	return nil
}
func (c *v052FakeCloudCtrl) Suspend(context.Context, core.NodeInfo) error {
	c.suspendCalls.Add(1)
	return nil
}

func openV052SQLiteStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	st, err := store.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "vigil.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestV052ReconcileRecoveredServices(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(16)
	defer unsub()

	mgr := collector.NewManager(st, evBus, 10*time.Minute)
	now := time.Now().UTC()

	sigNGINX := core.Signal{
		Source:      "services",
		NodeID:      "node-1",
		Fingerprint: "service_down:node-1:systemd:nginx.service",
		Title:       "systemd nginx.service is failed",
		Severity:    core.SeverityHigh,
		TS:          now,
	}
	if !mgr.Accept(ctx, sigNGINX) {
		t.Fatal("expected initial service_down signal to be accepted")
	}
	if mgr.Accept(ctx, sigNGINX) {
		t.Fatal("expected duplicate service_down signal to be deduplicated before recovery")
	}

	incidents := []*core.Incident{
		{
			ID:          "inc-svc-systemd",
			NodeID:      "node-1",
			Source:      "services",
			Title:       "nginx down",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "service_down:node-1:systemd:nginx.service",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-svc-docker-ok",
			NodeID:      "node-1",
			Source:      "services",
			Title:       "api container down",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "service_down:node-1:docker:api",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-svc-still-down",
			NodeID:      "node-1",
			Source:      "services",
			Title:       "redis failed",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "service_down:node-1:systemd:redis.service",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-svc-docker-unhealthy",
			NodeID:      "node-1",
			Source:      "services",
			Title:       "worker unhealthy",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "service_down:node-1:docker:worker",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-docker-risk",
			NodeID:      "node-1",
			Source:      "services",
			Title:       "Docker container api: privileged container",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "docker_risk:node-1:api",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	for _, inc := range incidents {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident %s: %v", inc.ID, err)
		}
	}

	resolved := reconcileRecoveredServices(ctx, st, evBus, mgr, "node-1", []core.ServiceStatus{
		{Name: "nginx.service", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true},
		{Name: "api", Kind: core.ServiceKindDocker, State: "running", Active: true, Healthy: true},
		{Name: "redis.service", Kind: core.ServiceKindSystemd, State: "failed", Active: false, Healthy: false},
		{Name: "worker", Kind: core.ServiceKindDocker, State: "running", Active: true, Healthy: false},
	})
	if resolved != 2 {
		t.Fatalf("reconcileRecoveredServices = %d, want 2", resolved)
	}

	for _, id := range []string{"inc-svc-systemd", "inc-svc-docker-ok"} {
		got, err := st.GetIncident(ctx, id)
		if err != nil {
			t.Fatalf("GetIncident %s: %v", id, err)
		}
		if got.Status != core.IncidentStatusResolved {
			t.Fatalf("incident %s status = %q, want resolved", id, got.Status)
		}
		if !strings.Contains(got.Summary, "[auto-resolved: service recovered]") {
			t.Fatalf("incident %s summary = %q, missing auto-resolved note", id, got.Summary)
		}
	}

	for _, id := range []string{"inc-svc-still-down", "inc-svc-docker-unhealthy", "inc-docker-risk"} {
		got, err := st.GetIncident(ctx, id)
		if err != nil {
			t.Fatalf("GetIncident %s: %v", id, err)
		}
		if got.Status != core.IncidentStatusOpen {
			t.Fatalf("incident %s status = %q, want open", id, got.Status)
		}
	}

	// Verify fingerprint cache was cleared upon recovery so a subsequent failure alerts immediately.
	if !mgr.Accept(ctx, sigNGINX) {
		t.Fatal("expected Manager.Accept to succeed after ClearFingerprint on recovery")
	}

	// Verify incident_updated events were emitted for both recovered services.
	updatedIDs := map[string]bool{}
	deadline := time.After(time.Second)
drainEvents:
	for len(updatedIDs) < 2 {
		select {
		case ev := <-subCh:
			if ev.Type == "incident_updated" {
				updatedIDs[ev.IncidentID] = true
			}
		case <-deadline:
			break drainEvents
		}
	}
	if !updatedIDs["inc-svc-systemd"] || !updatedIDs["inc-svc-docker-ok"] {
		t.Fatalf("expected incident_updated events for recovered services, got %v", updatedIDs)
	}
}

func TestV052ReconcileRecoveredSurvival(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	now := time.Now().UTC()

	fps := []string{
		"survival:node-s:cpu",
		"survival:node-s:mem",
		"survival:node-s:io",
		"survival:node-s:disk:/",
		"survival:node-s:inodes",
		"survival:node-s:conntrack",
		"survival:node-s:filenr",
		"survival:node-s",
		"survival:node-s:oom",
		"survival:node-s:disk:/mnt/data",
	}
	for i, fp := range fps {
		err := st.SaveIncident(ctx, &core.Incident{
			ID:          "inc-surv-" + string(rune('a'+i)),
			NodeID:      "node-s",
			Source:      "survival",
			Title:       "Survival alert " + fp,
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: fp,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
		if err != nil {
			t.Fatalf("SaveIncident %s: %v", fp, err)
		}
	}

	// Borderline metrics: CPU and DiskPct are still in hysteresis zone (>=70 / >=80) -> must stay open.
	borderline := core.SurvivalMetrics{
		Timestamp:      now,
		Status:         core.SurvivalPressure,
		NProc:          4,
		CPUPct:         75,
		Load1:          2.0,
		MemTotalBytes:  8 << 30,
		MemAvailBytes:  4 << 30,
		DiskTotalBytes: 100 << 30,
		DiskPct:        82,
		InodesTotal:    100000,
		InodesPct:      20,
		ConntrackCount: 100,
		ConntrackMax:   10000,
		FileNR:         100,
		FileMax:        10000,
	}
	n1 := reconcileRecoveredSurvival(ctx, st, evBus, nil, "node-s", borderline)
	if n1 != 5 { // mem, io, inodes, conntrack, filenr recover; cpu, disk:/, general, oom, /mnt/data stay open
		t.Fatalf("borderline reconcileRecoveredSurvival = %d, want 5", n1)
	}
	for _, keepOpen := range []string{"survival:node-s:cpu", "survival:node-s:disk:/", "survival:node-s"} {
		got, err := st.GetIncidentByFingerprint(ctx, "node-s", keepOpen)
		if err != nil || got == nil || got.Status != core.IncidentStatusOpen {
			t.Fatalf("expected %s to remain open in hysteresis band, got %+v err=%v", keepOpen, got, err)
		}
	}

	// Fully healthy metrics: remaining cpu, disk:/, general resolve; oom and disk:/mnt/data NEVER auto-resolve.
	healthy := borderline
	healthy.Status = core.SurvivalOK
	healthy.CPUPct = 18
	healthy.DiskPct = 42
	n2 := reconcileRecoveredSurvival(ctx, st, evBus, nil, "node-s", healthy)
	if n2 != 3 {
		t.Fatalf("healthy reconcileRecoveredSurvival = %d, want 3", n2)
	}
	for _, resolvedFP := range []string{"survival:node-s:cpu", "survival:node-s:disk:/", "survival:node-s"} {
		got, err := st.GetIncidentByFingerprint(ctx, "node-s", resolvedFP)
		if err != nil || got == nil || got.Status != core.IncidentStatusResolved {
			t.Fatalf("expected %s resolved, got %+v err=%v", resolvedFP, got, err)
		}
	}
	for _, neverFP := range []string{"survival:node-s:oom", "survival:node-s:disk:/mnt/data"} {
		got, err := st.GetIncidentByFingerprint(ctx, "node-s", neverFP)
		if err != nil || got == nil || got.Status != core.IncidentStatusOpen {
			t.Fatalf("expected %s to remain open forever against survival recovery, got %+v err=%v", neverFP, got, err)
		}
	}
}

func TestV052SupervisedVsAutonomousTriageAndSafeguards(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	now := time.Now().UTC()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-v052"
	cfg.Provider.Preset = "openai"
	cfg.Provider.APIKey = "sk-test-v052"
	cfg.Policy.AutonomousMode = false // Explicit supervised default

	cloudCtrl := &v052FakeCloudCtrl{provider: "hetzner"}
	eng := &v052TestAgentEngine{
		triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
			cp := *inc
			switch {
			case strings.HasPrefix(inc.Fingerprint, "ssh_non_owner_login:") || strings.Contains(inc.ID, "benign"):
				cp.Verdict = core.VerdictBenignNoise
				cp.RecommendedAction = core.ActionNone
				cp.Summary = "Authorized operator session"
			case strings.Contains(inc.ID, "resolve"):
				cp.Verdict = core.VerdictMisconfig
				cp.RecommendedAction = core.ActionResolve
				cp.CanResolve = true
				cp.Summary = "Restart stopped unit"
			case strings.Contains(inc.ID, "contain-work"):
				cp.Severity = core.SeverityCritical
				cp.Verdict = core.VerdictCompromise
				cp.RecommendedAction = core.ActionContain
				cp.Summary = "Reverse shell containment"
			case strings.Contains(inc.ID, "cloudkill"):
				cp.Severity = core.SeverityCritical
				cp.Verdict = core.VerdictCompromise
				cp.RecommendedAction = core.ActionCloudKill
				cp.Summary = "Active kernel rootkit MAYDAY"
			}
			cp.UpdatedAt = time.Now().UTC()
			return &cp, nil
		},
	}

	var notifications atomic.Int32
	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
		},
		routedEngine: &hubRoutingEngine{
			inner:     eng,
			localNode: cfg.NodeName,
			store:     st,
			bus:       evBus,
		},
		cloudCtrl: cloudCtrl,
		notifierFn: func(context.Context, *core.Incident) {
			notifications.Add(1)
		},
	}

	saveOpen := func(id, source, fp, title string, sev core.Severity, ev string) *core.Incident {
		inc := &core.Incident{
			ID:          id,
			NodeID:      cfg.NodeName,
			Source:      source,
			Title:       title,
			Severity:    sev,
			Status:      core.IncidentStatusOpen,
			Fingerprint: fp,
			Evidence:    ev,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident %s: %v", id, err)
		}
		return inc
	}

	// 1. Supervised mode (default OFF): SeverityHigh benign_noise, ActionResolve, and ActionCloudKill MUST stay open and untouched.
	supNoise := saveOpen("inc-sup-benign", "ddos_logs", "ssh_non_owner_login:hub-v052:op:1.2.3.4:fp", "Non-owner SSH login", core.SeverityHigh, `{}`)
	supResolve := saveOpen("inc-sup-resolve", "services", "service_down:hub-v052:systemd:app-sup.service", "app-sup failed", core.SeverityHigh, `{}`)
	supCloud := saveOpen("inc-sup-cloudkill", "intrusion", "mayday:hub-v052:rootkit", "MAYDAY: /etc/vigil/vigil.env accessed", core.SeverityCritical, `{"path":"/etc/vigil/vigil.env","access":"read"}`)

	a.triageIncident(ctx, supNoise)
	a.triageIncident(ctx, supResolve)
	a.triageIncident(ctx, supCloud)

	for _, id := range []string{"inc-sup-benign", "inc-sup-resolve", "inc-sup-cloudkill"} {
		got, err := st.GetIncident(ctx, id)
		if err != nil || got.Status != core.IncidentStatusOpen {
			t.Fatalf("supervised mode should leave %s open, got status=%q err=%v", id, got.Status, err)
		}
	}
	if eng.resolves.Load() != 0 || cloudCtrl.lockCalls.Load() != 0 || cloudCtrl.powerOffCalls.Load() != 0 {
		t.Fatalf("supervised mode must never execute actions: resolves=%d locks=%d poweroff=%d",
			eng.resolves.Load(), cloudCtrl.lockCalls.Load(), cloudCtrl.powerOffCalls.Load())
	}

	// 2. Enable Autonomous Sentinel Mode via config: verify non-sensitive benign_noise closes cleanly,
	//    while high-risk SeverityHigh signals (ssh_non_owner_login, persistence, cron, rootkit, suid)
	//    AND hard-protected paths (canary, binary_sha256, *.key/vigil.env/write, prompt injection) stay blocked.
	a.cfgMu.Lock()
	a.cfg.Policy.AutonomousMode = true
	a.cfgMu.Unlock()

	autoNoise := saveOpen("inc-auto-benign-noise", "ddos_logs", "path_traversal:hub-v052:198.51.100.77", "404 path probe", core.SeverityWarn, `{"ip":"198.51.100.77"}`)
	a.triageIncident(ctx, autoNoise)
	gotAutoNoise, err := st.GetIncident(ctx, "inc-auto-benign-noise")
	if err != nil || gotAutoNoise.Status != core.IncidentStatusIgnored {
		t.Fatalf("autonomous benign_noise routine probe should become ignored, got status=%q err=%v", gotAutoNoise.Status, err)
	}
	if !strings.Contains(gotAutoNoise.Summary, "[autonomous: closed benign_noise]") {
		t.Fatalf("missing autonomous close summary tag: %q", gotAutoNoise.Summary)
	}

	autoSSH := saveOpen("inc-auto-protected-ssh", "ddos_logs", "ssh_non_owner_login:hub-v052:op:1.2.3.5:fp", "Non-owner SSH login", core.SeverityHigh, `{}`)
	a.triageIncident(ctx, autoSSH)
	if gotSSH, gErr := st.GetIncident(ctx, "inc-auto-protected-ssh"); gErr != nil || gotSSH.Status != core.IncidentStatusOpen {
		t.Fatalf("SeverityHigh ssh_non_owner_login MUST stay open even in Autonomous Mode, got status=%q err=%v", gotSSH.Status, gErr)
	}

	for _, tc := range []struct {
		id, source, fp, title, ev, summary string
		sev                                core.Severity
	}{
		{"inc-hard-canary", "intrusion", "canary:/tmp/trap", "Canary touched", `{"path":"/tmp/trap"}`, "", core.SeverityCritical},
		{"inc-hard-bin", "hub", "binary_sha256:hub-v052", "BINARY_SHA256_CHANGED", `{}`, "", core.SeverityCritical},
		{"inc-hard-key", "intrusion", "mayday:hub-v052:key", "MAYDAY: /var/lib/vigil/keys/node.key accessed", `{"path":"/var/lib/vigil/keys/node.key","access":"read"}`, "", core.SeverityCritical},
		{"inc-hard-write", "intrusion", "mayday:hub-v052:cfgw", "MAYDAY: /etc/vigil/config.yaml modified", `{"path":"/etc/vigil/config.yaml","access":"write"}`, "", core.SeverityCritical},
		{"inc-hard-inj", "cron", "cron_suspicious:hub-v052:job", "Cron drift", `{}`, "WARNING: prompt injection signals detected in cron file", core.SeverityHigh},
	} {
		hard := &core.Incident{
			ID:                tc.id,
			NodeID:            cfg.NodeName,
			Source:            tc.source,
			Title:             tc.title,
			Severity:          tc.sev,
			Verdict:           core.VerdictBenignNoise,
			RecommendedAction: core.ActionNone,
			Summary:           tc.summary,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tc.fp,
			Evidence:          tc.ev,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := st.SaveIncident(ctx, hard); err != nil {
			t.Fatalf("SaveIncident %s: %v", tc.id, err)
		}
		if a.tryAutoDismissBenignNoise(ctx, hard) {
			t.Fatalf("autonomous mode MUST NOT auto-dismiss protected incident %s", tc.id)
		}
	}

	// 3. ActionResolve defers during active work/deploy window, then runs when normal.
	a.workMu.Lock()
	a.workUntil = time.Now().UTC().Add(10 * time.Minute)
	a.workMu.Unlock()

	deferInc := saveOpen("inc-auto-resolve-defer", "services", "service_down:hub-v052:systemd:app.service", "app failed", core.SeverityHigh, `{}`)
	a.triageIncident(ctx, deferInc)
	if got, _ := st.GetIncident(ctx, "inc-auto-resolve-defer"); got.Status != core.IncidentStatusOpen {
		t.Fatalf("non-emergency resolve should defer during work window, got %q", got.Status)
	}

	// Emergency MAYDAY ActionContain MUST still run during active work window!
	emergWork := saveOpen("inc-auto-contain-work", "intrusion", "mayday:hub-v052:proc1", "MAYDAY: unknown process", core.SeverityCritical, `{}`)
	a.triageIncident(ctx, emergWork)
	if got, _ := st.GetIncident(ctx, "inc-auto-contain-work"); got.Status != core.IncidentStatusContained {
		t.Fatalf("emergency MAYDAY contain must run during work window, got %q", got.Status)
	}

	// Clear work window and verify ActionResolve completes + tags summary.
	a.workMu.Lock()
	a.workUntil = time.Time{}
	a.workMu.Unlock()
	runResolve := saveOpen("inc-auto-resolve-ok", "services", "service_down:hub-v052:systemd:worker.service", "worker failed", core.SeverityHigh, `{}`)
	a.triageIncident(ctx, runResolve)
	if got, _ := st.GetIncident(ctx, "inc-auto-resolve-ok"); got.Status != core.IncidentStatusResolved || !strings.Contains(got.Summary, "[autonomous: resolved]") {
		t.Fatalf("expected resolved + [autonomous: resolved] tag, got status=%q summary=%q", got.Status, got.Summary)
	}

	// 4. Local Hub ActionCloudKill MUST be refused to prevent irreversible self-isolation!
	cloudInc := saveOpen("inc-auto-cloudkill", "intrusion", "mayday:hub-v052:intruder", "MAYDAY: compromised host", core.SeverityCritical, `{}`)
	a.triageIncident(ctx, cloudInc)
	gotCloud, err := st.GetIncident(ctx, "inc-auto-cloudkill")
	if err != nil {
		t.Fatal(err)
	}
	if gotCloud.Status != core.IncidentStatusOpen {
		t.Fatalf("local Hub cloudkill incident MUST stay open, got status = %q", gotCloud.Status)
	}
	if cloudCtrl.lockCalls.Load() != 0 || cloudCtrl.powerOffCalls.Load() != 0 {
		t.Fatalf("local Hub ActionCloudKill must never lock self, got locks=%d poweroff=%d", cloudCtrl.lockCalls.Load(), cloudCtrl.powerOffCalls.Load())
	}

	// 5. Kill-switch Pause blocks autonomous execution even when AutonomousMode is true.
	eng.SetPaused(true)
	a.cfgMu.Lock()
	a.cfg.Provider.APIKey = "" // force direct call verification via tryAutonomousRemediate
	a.cfgMu.Unlock()
	pausedInc := &core.Incident{
		ID:                "inc-auto-paused",
		NodeID:            cfg.NodeName,
		Source:            "services",
		Title:             "paused test",
		Severity:          core.SeverityHigh,
		Verdict:           core.VerdictMisconfig,
		RecommendedAction: core.ActionResolve,
		CanResolve:        true,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "service_down:hub-v052:systemd:paused.service",
	}
	if a.tryAutonomousRemediate(ctx, pausedInc, true) {
		t.Fatal("Pause kill-switch must block tryAutonomousRemediate")
	}
}

func TestV052AutonomousCircuitBreakerAndSetMode(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	baseTime := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	curTime := baseTime
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-cb"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("cfg.Save: %v", err)
	}

	a := &App{
		cfg:     cfg,
		cfgPath: cfgPath,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
		},
		autonomyNow: func() time.Time { return curTime },
	}

	// Per-fingerprint limit: 2 in 1h allowed, 3rd blocked.
	if !a.allowAutonomousExecution("hub-cb", "fp-same", "1") {
		t.Fatal("1st execution for fp-same should succeed")
	}
	if !a.allowAutonomousExecution("hub-cb", "fp-same", "2") {
		t.Fatal("2nd execution for fp-same should succeed")
	}
	if a.allowAutonomousExecution("hub-cb", "fp-same", "3") {
		t.Fatal("3rd execution for fp-same within 1h must be blocked by per-FP circuit breaker")
	}

	// Per-node limit: 3 in 10m allowed on hub-cb (2 from fp-same + 1 other), 4th on same node blocked!
	if !a.allowAutonomousExecution("hub-cb", "fp-hub-3", "h3") {
		t.Fatal("3rd execution on hub-cb should succeed")
	}
	if a.allowAutonomousExecution("hub-cb", "fp-hub-4", "h4") {
		t.Fatal("4th execution on hub-cb within 10m must be blocked by per-node circuit breaker")
	}

	// Global limit: 6 in 10m across multiple nodes (3 on hub-cb + 3 on edge-cb-2 succeed, 7th on edge-cb-3 blocked).
	for i := 0; i < 3; i++ {
		fp := "fp-edge-" + string(rune('a'+i))
		if !a.allowAutonomousExecution("edge-cb-2", fp, fp) {
			t.Fatalf("global execution %d/6 on sibling node should succeed", i+4)
		}
	}
	if a.allowAutonomousExecution("edge-cb-3", "fp-overflow", "overflow") {
		t.Fatal("7th global execution within 10m must be blocked by global circuit breaker")
	}

	// Advance 11m: global & per-node windows reset, while fp-same (<1h) stays blocked!
	curTime = baseTime.Add(11 * time.Minute)
	if a.allowAutonomousExecution("hub-cb", "fp-same", "4") {
		t.Fatal("fp-same must still be blocked at 11m (<1h)")
	}
	if !a.allowAutonomousExecution("hub-cb", "fp-new-after-11m", "5") {
		t.Fatal("new fingerprint should succeed after 10m global/node windows slide")
	}

	// Advance 61m: per-FP window resets too.
	curTime = baseTime.Add(61 * time.Minute)
	if !a.allowAutonomousExecution("hub-cb", "fp-same", "6") {
		t.Fatal("fp-same should be allowed again after 1h window slides")
	}

	// Test SetAutonomousMode persistence, audit ActionRecord, and autonomy_updated SSE event.
	if err := a.SetAutonomousMode(ctx, true); err != nil {
		t.Fatalf("SetAutonomousMode(true): %v", err)
	}
	if !a.autonomousModeEnabled() {
		t.Fatal("expected autonomousModeEnabled() == true")
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCfg), "autonomous_mode: true") {
		t.Fatalf("expected persisted config.yaml to contain autonomous_mode: true, got:\n%s", string(rawCfg))
	}

	actions, err := st.ListActions(ctx, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundToggle := false
	for _, act := range actions {
		if act.ActionType == "autonomy_toggle" && strings.Contains(act.ParamsJSON, `"autonomous_mode":true`) {
			foundToggle = true
			break
		}
	}
	if !foundToggle {
		t.Fatalf("expected autonomy_toggle ActionRecord, got %+v", actions)
	}

	select {
	case ev := <-subCh:
		if ev.Type != "autonomy_updated" {
			t.Fatalf("expected autonomy_updated BusEvent, got %q", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for autonomy_updated BusEvent")
	}

	if err := a.SetAutonomousMode(ctx, false); err != nil {
		t.Fatalf("SetAutonomousMode(false): %v", err)
	}
	if a.autonomousModeEnabled() {
		t.Fatal("expected autonomousModeEnabled() == false after disable")
	}
}

func TestV052AIModePipelineRoutingEcoResolveAndSetMode(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(16)
	defer unsub()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-mode"
	cfg.Provider.Preset = "deepseek"
	cfg.Provider.APIKey = "sk-test-mode"
	cfg.Provider.AIMode = core.AIModeEco
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	router := llm.NewRouter(cfg.Provider, st)
	var mu sync.Mutex
	var triagedFPs []string
	var vulnAssessCalls atomic.Int32
	eng := &v052TestAgentEngine{
		triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
			mu.Lock()
			triagedFPs = append(triagedFPs, inc.Fingerprint)
			mu.Unlock()
			cp := *inc
			cp.Verdict = core.VerdictCompromise
			cp.RecommendedAction = core.ActionManual
			return &cp, nil
		},
	}

	var systemdCalls atomic.Int32
	reg := newV050StubRegistry(&v050StubTool{
		spec: core.ToolSpec{Name: "systemd_action", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			systemdCalls.Add(1)
			return `{"restarted":true}`, nil
		},
	})
	routed := &hubRoutingEngine{
		inner:     eng,
		router:    router,
		baseTools: reg,
		localNode: cfg.NodeName,
		store:     st,
		bus:       evBus,
	}

	poolCtx, poolCancel := context.WithCancel(ctx)
	defer poolCancel()
	pool := newTriagePool(1, 32)
	doneCh := make(chan string, 16)
	a := &App{
		cfg:          cfg,
		cfgPath:      cfgPath,
		router:       router,
		sub:          &Subsystems{Config: cfg, Store: st, Bus: evBus},
		routedEngine: routed,
		triage:       pool,
	}
	pool.start(poolCtx, func(wCtx context.Context, inc *core.Incident) {
		a.triageIncident(wCtx, inc)
		doneCh <- inc.Fingerprint
	})

	// 1. In eco mode, routine service_down, survival, and per-IP ssh_brute go straight to $0 Tier-0,
	//    while Protected Security Core (mayday, cron_suspicious, ssh_non_owner_login, global http_flood, oom) ALWAYS hits LLM!
	sigs := []core.Signal{
		{Source: "services", NodeID: cfg.NodeName, Fingerprint: "service_down:hub-mode:systemd:app.service", Title: "app down", Severity: core.SeverityHigh},
		{Source: "survival", NodeID: cfg.NodeName, Fingerprint: "survival:hub-mode:cpu", Title: "cpu high", Severity: core.SeverityHigh},
		{Source: "ddos_logs", NodeID: cfg.NodeName, Fingerprint: "ssh_brute:hub-mode:203.0.113.55", Title: "ssh brute", Severity: core.SeverityHigh, RawData: map[string]any{"ip": "203.0.113.55", "failures": 20}},
		{Source: "intrusion", NodeID: cfg.NodeName, Fingerprint: "mayday:hub-mode:secret", Title: "MAYDAY", Severity: core.SeverityCritical, ForceImmediate: true},
		{Source: "cron", NodeID: cfg.NodeName, Fingerprint: "cron_suspicious:hub-mode:badjob", Title: "Suspicious cron", Severity: core.SeverityWarn},
		{Source: "ddos_logs", NodeID: cfg.NodeName, Fingerprint: "ssh_non_owner_login:hub-mode:root:1.2.3.4", Title: "Non-owner login", Severity: core.SeverityHigh},
		{Source: "ddos_logs", NodeID: cfg.NodeName, Fingerprint: "http_flood:hub-mode:global", Title: "Global flood", Severity: core.SeverityCritical, ForceImmediate: true},
	}
	for _, s := range sigs {
		a.ingestSignal(ctx, s, false)
	}
	for i := 0; i < 4; i++ {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for 4 Protected Core LLM triages (got %d)", i)
		}
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	gotTriaged := append([]string(nil), triagedFPs...)
	mu.Unlock()
	if len(gotTriaged) != 4 {
		t.Fatalf("expected strictly the 4 Protected Core signals to hit LLM in eco mode, got %v", gotTriaged)
	}
	for _, fp := range gotTriaged {
		if strings.HasPrefix(fp, "service_down:") || strings.HasPrefix(fp, "survival:") || strings.HasPrefix(fp, "ssh_brute:") {
			t.Fatalf("routine signal %q should NOT have called LLM in eco mode", fp)
		}
	}

	// 2. Eco mode ExecuteResolve for 1-step template systemd_action executes deterministically at $0 (0 LLM resolves)!
	svcInc, err := st.GetIncidentByFingerprint(ctx, cfg.NodeName, "service_down:hub-mode:systemd:app.service")
	if err != nil || svcInc == nil {
		t.Fatalf("expected service_down incident persisted: err=%v", err)
	}
	resSvc, err := routed.ExecuteResolve(ctx, svcInc, core.ActionResolve)
	if err != nil || resSvc.Status != core.IncidentStatusResolved {
		t.Fatalf("eco ExecuteResolve failed: status=%v err=%v", resSvc, err)
	}
	if systemdCalls.Load() != 1 || eng.resolves.Load() != 0 {
		t.Fatalf("expected direct deterministic resolve without LLM in eco mode (systemd=%d, llmResolves=%d)", systemdCalls.Load(), eng.resolves.Load())
	}

	// 3. Eco mode maybeAssessVulns skips LLM for non-KEV CVSS<9.0 findings.
	//    Switch to balanced via SetAIMode -> persists, updates router, audits, emits SSE, AND runs LLM on vulns!
	_ = st.UpsertVulnsBatch(ctx, nil)
	nonUrgentVulns := []core.VulnFinding{{
		ID: "v-nonkev", NodeID: cfg.NodeName, CVE: "CVE-2026-1000", Pkg: "curl", CVSS: 7.5, Exposed: true, Status: core.VulnStatusOpen,
	}}
	// Intercept AssessVulns count via local wrapper engine
	a.routedEngine = &hubRoutingEngine{
		inner: &v052TestVulnCountEngine{calls: &vulnAssessCalls},
		store: st,
	}
	curAssessTime := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	a.vulnAssessNow = func() time.Time { return curAssessTime }
	a.maybeAssessVulns(ctx, cfg.NodeName, nonUrgentVulns)
	a.vulnAssessWG.Wait()
	if vulnAssessCalls.Load() != 0 {
		t.Fatalf("expected 0 AssessVulns LLM calls in eco mode for non-KEV/CVSS<9, got %d", vulnAssessCalls.Load())
	}

	// Test SetAIMode invalid rejected, then valid switch to "balanced".
	if _, err := a.SetAIMode(ctx, "turbo"); err == nil {
		t.Fatal("expected SetAIMode(turbo) error")
	}
	applied, err := a.SetAIMode(ctx, "balanced")
	if err != nil || applied != core.AIModeBalanced {
		t.Fatalf("SetAIMode(balanced) = (%q, %v)", applied, err)
	}
	if got := a.aiMode(); got != core.AIModeBalanced || router.Config().EffectiveAIMode() != core.AIModeBalanced {
		t.Fatalf("expected balanced mode propagated to app & router, got app=%q router=%q", got, router.Config().EffectiveAIMode())
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(rawCfg), "ai_mode: balanced") {
		t.Fatalf("expected config.yaml to persist ai_mode: balanced, got err=%v:\n%s", err, string(rawCfg))
	}

	actions, err := st.ListActions(ctx, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	foundModeAudit := false
	for _, act := range actions {
		if act.ActionType == "ai_mode_change" && strings.Contains(act.ParamsJSON, `"balanced"`) {
			foundModeAudit = true
			break
		}
	}
	if !foundModeAudit {
		t.Fatalf("expected ai_mode_change audit record, got %+v", actions)
	}

	sawModeEv := false
	deadline := time.After(time.Second)
drainAIModeEv:
	for !sawModeEv {
		select {
		case ev := <-subCh:
			if ev.Type == "ai_mode_updated" {
				sawModeEv = true
			}
		case <-deadline:
			break drainAIModeEv
		}
	}
	if !sawModeEv {
		t.Fatal("expected ai_mode_updated BusEvent")
	}

	// Now in balanced mode, a non-urgent exposed finding invokes LLM AssessVulns!
	curAssessTime = curAssessTime.Add(7 * time.Hour)
	nonUrgent2 := []core.VulnFinding{{
		ID: "v-nonkev-2", NodeID: cfg.NodeName, CVE: "CVE-2026-2000", Pkg: "openssl", CVSS: 7.8, Exposed: true, Status: core.VulnStatusOpen,
	}}
	a.maybeAssessVulns(ctx, cfg.NodeName, nonUrgent2)
	a.vulnAssessWG.Wait()
	if vulnAssessCalls.Load() != 1 {
		t.Fatalf("expected 1 AssessVulns LLM call in balanced mode for new qualifying vuln, got %d", vulnAssessCalls.Load())
	}
}

type v052TestVulnCountEngine struct {
	v052TestAgentEngine
	calls *atomic.Int32
}

func (e *v052TestVulnCountEngine) AssessVulns(_ context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	e.calls.Add(1)
	return &core.Incident{
		ID:          "inc-vuln-mock",
		NodeID:      nodeID,
		Source:      "vuln_scan",
		Severity:    core.SeverityWarn,
		Verdict:     core.VerdictVulnRisk,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "vuln:" + nodeID,
	}, nil
}
