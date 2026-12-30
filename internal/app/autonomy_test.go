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
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/web"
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

func TestIsDeterministicallyAutonomousEligibleBoundary(t *testing.T) {
	// --- Eligible collector-deterministic cases ---
	eligible := []struct {
		name string
		inc  *core.Incident
	}{
		{
			name: "collector_remote_mayday_cloud_kill",
			inc: &core.Incident{
				ID: "e1", NodeID: "edge-1", Source: "hub", Fingerprint: "mayday:edge-1:9",
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionCloudKill,
			},
		},
		{
			name: "collector_ssh_brute_ip_ban",
			inc: &core.Incident{
				ID: "e2", NodeID: "hub", Source: "ddos_logs", Fingerprint: "ssh_brute:hub:203.0.113.55",
				Evidence: `{"ip":"203.0.113.55","failures":30}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictAttack, RecommendedAction: core.ActionContain,
				PlannedActions: []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "203.0.113.55"}},
			},
		},
		{
			name: "collector_service_down_exact_unit_restart",
			inc: &core.Incident{
				ID: "e3", NodeID: "hub", Source: "services", Fingerprint: "service_down:hub:systemd:nginx.service",
				Evidence: `{"name":"nginx.service","kind":"systemd","state":"failed"}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictOutage, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "systemd_action", Op: "restart", Target: "nginx.service"}},
			},
		},
		{
			name: "collector_service_down_exact_docker_restart",
			inc: &core.Incident{
				ID: "e4", NodeID: "hub", Source: "services", Fingerprint: "service_down:hub:docker:api",
				Evidence: `{"name":"api","kind":"docker","state":"exited"}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictOutage, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "docker_action", Op: "restart", Target: "api"}},
			},
		},
		{
			name: "collector_disk_hygiene_allowlisted_cache",
			inc: &core.Incident{
				ID: "e5", NodeID: "hub", Source: "disk_hygiene", Fingerprint: "disk_hygiene:hub:1",
				Evidence: `{"candidates":[{"op":"pkg_cache_clean","target":"/root/.npm/_cacache","safety":"safe_pkg_cache"}]}`,
				Severity: core.SeverityWarn, Verdict: core.VerdictBenignNoise, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "clean_cache", Op: "pkg_cache_clean", Target: "/root/.npm/_cacache"}},
			},
		},
		{
			name: "collector_intrusion_non_protected_freeze",
			inc: &core.Incident{
				ID: "e6", NodeID: "hub", Source: "intrusion", Fingerprint: "intrusion:hub:proc:4321",
				Evidence: `{"pid":4321}`,
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionFreeze,
				PlannedActions: []core.PlannedAction{{Tool: "freeze_process", Op: "freeze", Target: "4321"}},
			},
		},
	}
	for _, tc := range eligible {
		if !isDeterministicallyAutonomousEligible(tc.inc) {
			t.Errorf("%s: expected isDeterministicallyAutonomousEligible == true", tc.name)
		}
	}

	// --- Ineligible (MUST stay open for explicit operator confirmation) ---
	ineligible := []struct {
		name string
		inc  *core.Incident
	}{
		{
			name: "threat_hunt_never_autonomous",
			inc: &core.Incident{
				ID: "n1", NodeID: "hub", Source: "threat_hunt", Fingerprint: "hunt:hub:1",
				Severity: core.SeverityHigh, Verdict: core.VerdictAttack, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "systemd_action", Op: "stop", Target: "evil.service"}},
			},
		},
		{
			name: "vuln_scan_never_autonomous",
			inc: &core.Incident{
				ID: "n2", NodeID: "hub", Source: "vuln_scan", Fingerprint: "vuln:hub:assessment",
				Severity: core.SeverityCritical, Verdict: core.VerdictVulnRisk, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "patch_package", Target: "openssl"}},
			},
		},
		{
			name: "persistence_never_autonomous",
			inc: &core.Incident{
				ID: "n3", NodeID: "hub", Source: "persistence", Fingerprint: "persistence:hub:systemd-dropin",
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionContain,
			},
		},
		{
			name: "cron_never_autonomous",
			inc: &core.Incident{
				ID: "n4", NodeID: "hub", Source: "cron", Fingerprint: "cron_suspicious:hub:etc-cron",
				Severity: core.SeverityHigh, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionContain,
			},
		},
		{
			name: "rootkit_never_autonomous",
			inc: &core.Incident{
				ID: "n5", NodeID: "hub", Source: "rootkit", Fingerprint: "rootkit:hub:ldpreload",
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionCloudKill,
			},
		},
		{
			name: "rootkit_fp_under_intrusion_never_autonomous",
			inc: &core.Incident{
				ID: "n6", NodeID: "hub", Source: "intrusion", Fingerprint: "rootkit:hub:hidden",
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionCloudKill,
			},
		},
		{
			name: "service_down_llm_invented_different_unit",
			inc: &core.Incident{
				ID: "n7", NodeID: "hub", Source: "services", Fingerprint: "service_down:hub:systemd:nginx.service",
				Evidence: `{"name":"nginx.service","kind":"systemd","state":"failed"}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictOutage, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "systemd_action", Op: "restart", Target: "postgresql.service"}},
			},
		},
		{
			name: "service_down_llm_chose_stop_instead_of_restart",
			inc: &core.Incident{
				ID: "n8", NodeID: "hub", Source: "services", Fingerprint: "service_down:hub:systemd:nginx.service",
				Evidence: `{"name":"nginx.service","kind":"systemd","state":"failed"}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictOutage, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "systemd_action", Op: "stop", Target: "nginx.service"}},
			},
		},
		{
			name: "service_down_llm_escalated_to_contain",
			inc: &core.Incident{
				ID: "n9", NodeID: "hub", Source: "services", Fingerprint: "service_down:hub:systemd:nginx.service",
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionContain,
			},
		},
		{
			name: "ssh_brute_llm_invented_different_ip",
			inc: &core.Incident{
				ID: "n10", NodeID: "hub", Source: "ddos_logs", Fingerprint: "ssh_brute:hub:203.0.113.55",
				Evidence: `{"ip":"203.0.113.55"}`,
				Severity: core.SeverityHigh, Verdict: core.VerdictAttack, RecommendedAction: core.ActionContain,
				PlannedActions: []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "198.51.100.99"}},
			},
		},
		{
			name: "disk_hygiene_llm_invented_unlisted_cache_target",
			inc: &core.Incident{
				ID: "n11", NodeID: "hub", Source: "disk_hygiene", Fingerprint: "disk_hygiene:hub:2",
				Evidence: `{"candidates":[{"op":"apt_clean","target":"/var/cache/apt/archives","safety":"safe_apt"}]}`,
				Severity: core.SeverityWarn, Verdict: core.VerdictBenignNoise, RecommendedAction: core.ActionResolve, CanResolve: true,
				PlannedActions: []core.PlannedAction{{Tool: "clean_cache", Op: "pkg_cache_clean", Target: "/root/.cache/pip"}},
			},
		},
		{
			name: "intrusion_protected_process_freeze_refused",
			inc: &core.Incident{
				ID: "n12", NodeID: "hub", Source: "intrusion", Fingerprint: "intrusion:hub:proc:4321",
				Evidence: `{"pid":4321,"protected":true}`,
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionFreeze,
			},
		},
		{
			name: "intrusion_llm_invented_pid",
			inc: &core.Incident{
				ID: "n13", NodeID: "hub", Source: "intrusion", Fingerprint: "intrusion:hub:proc:4321",
				Evidence: `{"pid":4321}`,
				Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, RecommendedAction: core.ActionFreeze,
				PlannedActions: []core.PlannedAction{{Tool: "freeze_process", Op: "freeze", Target: "9999"}},
			},
		},
	}
	for _, tc := range ineligible {
		if isDeterministicallyAutonomousEligible(tc.inc) {
			t.Errorf("%s: expected isDeterministicallyAutonomousEligible == false", tc.name)
		}
	}

	// End-to-end: even with AutonomousMode=true and ZERO prompt-injection warning in Summary,
	// TryRemediate MUST leave non-deterministic / LLM-invented-target incidents open!
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-boundary"
	cfg.Policy.AutonomousMode = true
	eng := &v052TestAgentEngine{}
	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: st, Bus: bus.New()},
		routedEngine: &hubRoutingEngine{
			inner:     eng,
			localNode: cfg.NodeName,
			store:     st,
		},
	}
	for _, tc := range ineligible {
		inc := *tc.inc
		inc.Status = core.IncidentStatusOpen
		inc.Summary = "Clean-looking LLM summary with zero regex injection tokens"
		if a.tryAutonomousRemediate(ctx, &inc, true) {
			t.Fatalf("%s: tryAutonomousRemediate executed outside collector-deterministic boundary!", tc.name)
		}
	}
	if eng.resolves.Load() != 0 {
		t.Fatalf("expected 0 ExecuteResolve calls for ineligible incidents, got %d", eng.resolves.Load())
	}
}

func TestShouldAutoDismissBenignNoiseHardFloorAndTaint(t *testing.T) {
	// Tainted run blocked in BOTH supervised and autonomous modes.
	tainted := &core.Incident{
		ID: "t1", NodeID: "hub", Source: "ddos_logs", Fingerprint: "path_traversal:hub:203.0.113.1",
		Severity: core.SeverityWarn, Verdict: core.VerdictBenignNoise, RecommendedAction: core.ActionNone,
		Status:  core.IncidentStatusOpen,
		Summary: "Harmless\n[WARNING: prompt injection signals detected during Pass-2 tool inspection; autonomous actions disabled]",
	}
	if shouldAutoDismissBenignNoiseForMode(tainted, false) || shouldAutoDismissBenignNoiseForMode(tainted, true) {
		t.Fatal("tainted incident must NEVER be auto-dismissed in either mode")
	}

	// High/Critical security signals NEVER auto-dismissed in Autonomous Mode.
	for _, tc := range []struct {
		src, fp string
		sev     core.Severity
	}{
		{"intrusion", "mayday:hub:read-cfg", core.SeverityCritical},
		{"intrusion", "intrusion:hub:suspicious", core.SeverityHigh},
		{"exposure", "open_proxy:hub:3128", core.SeverityHigh},
		{"services", "docker_risk:hub:priv", core.SeverityHigh},
		{"vuln_scan", "vuln:hub:assessment", core.SeverityHigh},
	} {
		inc := &core.Incident{
			ID: "hc-" + tc.src, NodeID: "hub", Source: tc.src, Fingerprint: tc.fp,
			Severity: tc.sev, Verdict: core.VerdictBenignNoise, RecommendedAction: core.ActionNone,
			Status: core.IncidentStatusOpen,
		}
		if shouldAutoDismissBenignNoiseForMode(inc, true) {
			t.Errorf("High/Critical security signal %s/%s must NOT be auto-dismissed in Autonomous Mode", tc.src, tc.fp)
		}
	}
}

func TestMaydayCloudKillEscalationBlockedForInfoReadOnlyAndWarnSignals(t *testing.T) {
	ctx := context.Background()
	st := openV052SQLiteStore(t)
	evBus := bus.New()
	now := time.Now().UTC()

	// 1. Unit checks on isCollectorConfirmedMaydayOrTamper / isCollectorConfirmedEmergency / isDeterministicallyAutonomousEligible.
	roInfoInflated := &core.Incident{
		ID:                "inc-ro-inflated",
		NodeID:            "edge-cloud-1",
		Source:            "intrusion",
		Title:             "Config read: /etc/vigil/config.yaml by PID 1234 (cat)",
		Severity:          core.SeverityCritical, // LLM-inflated severity!
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Fingerprint:       "mayday:edge-cloud-1:/etc/vigil/config.yaml:read",
		Evidence:          `{"path":"/etc/vigil/config.yaml","pid":1234,"process":"cat","access":"read","mayday":false}`,
		Status:            core.IncidentStatusOpen,
	}
	if isCollectorConfirmedMaydayOrTamper(roInfoInflated) {
		t.Fatal("read-only config :read / mayday:false event MUST NOT satisfy isCollectorConfirmedMaydayOrTamper")
	}
	if isCollectorConfirmedEmergency(roInfoInflated) {
		t.Fatal("read-only config :read / mayday:false event MUST NOT satisfy isCollectorConfirmedEmergency")
	}
	if isDeterministicallyAutonomousEligible(roInfoInflated) {
		t.Fatal("read-only config :read / mayday:false event MUST NOT be eligible for autonomous cloud_kill")
	}

	// Evidence with mayday:false even without :read suffix must also be blocked.
	maydayFalseNoSuffix := &core.Incident{
		ID:                "inc-mayday-false",
		NodeID:            "edge-cloud-1",
		Source:            "intrusion",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Fingerprint:       "mayday:edge-cloud-1:/etc/vigil/config.yaml:1234",
		Evidence:          `{"path":"/etc/vigil/config.yaml","pid":1234,"access":"read","mayday":false}`,
		Status:            core.IncidentStatusOpen,
	}
	if isCollectorConfirmedMaydayOrTamper(maydayFalseNoSuffix) || isDeterministicallyAutonomousEligible(maydayFalseNoSuffix) {
		t.Fatal("mayday:false evidence MUST NOT trigger cloud_kill even without :read suffix")
	}

	// Spoofed mayday: fingerprint from a non-intrusion/hub/mayday/tamper source must be rejected.
	spoofedSource := &core.Incident{
		ID:                "inc-spoof-src",
		NodeID:            "edge-cloud-1",
		Source:            "ddos_logs",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Fingerprint:       "mayday:edge-cloud-1:/etc/vigil/vigil.env:999",
		Evidence:          `{"path":"/etc/vigil/vigil.env","pid":999,"mayday":true}`,
		Status:            core.IncidentStatusOpen,
	}
	if isCollectorConfirmedMaydayOrTamper(spoofedSource) || isDeterministicallyAutonomousEligible(spoofedSource) {
		t.Fatal("mayday: fingerprint from non-intrusion/hub/mayday/tamper source MUST be rejected")
	}

	// Genuine critical collector-confirmed mayday MUST still be allowed.
	genuineMayday := &core.Incident{
		ID:                "inc-genuine-mayday",
		NodeID:            "edge-cloud-1",
		Source:            "intrusion",
		Title:             "MAYDAY: /etc/vigil/vigil.env accessed by PID 4242 (sh)",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionCloudKill,
		Fingerprint:       "mayday:edge-cloud-1:/etc/vigil/vigil.env:4242",
		Evidence:          `{"path":"/etc/vigil/vigil.env","pid":4242,"process":"sh","access":"read","mayday":true}`,
		Status:            core.IncidentStatusOpen,
	}
	if !isCollectorConfirmedMaydayOrTamper(genuineMayday) {
		t.Fatal("genuine critical collector-confirmed mayday MUST satisfy isCollectorConfirmedMaydayOrTamper")
	}
	if !isDeterministicallyAutonomousEligible(genuineMayday) {
		t.Fatal("genuine critical collector-confirmed mayday MUST satisfy isDeterministicallyAutonomousEligible")
	}

	// 2. End-to-end with real agent.Engine + AutonomyService + bound remote cloud node:
	//    LLM aggressively emits severity="critical", verdict="compromise", recommended_action="cloud_kill".
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		msgs, _ := body["messages"].([]any)
		var sysText string
		for _, raw := range msgs {
			mm := raw.(map[string]any)
			if role, _ := mm["role"].(string); role == "system" {
				sysText, _ = mm["content"].(string)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(sysText, "strict security telemetry sanitizer") {
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"summary\":\"config read event\"}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"severity\":\"critical\",\"verdict\":\"compromise\",\"summary\":\"host compromised\",\"can_resolve\":false,\"recommended_action\":\"cloud_kill\",\"proposed_plan\":\"lock cloud firewall\",\"risk_level\":\"high\"}"}}],"usage":{"prompt_tokens":10,"completion_tokens":15}}`))
	}))
	defer llmSrv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-mayday-guard"
	cfg.Policy.AutonomousMode = true
	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = llmSrv.URL
	cfg.Provider.APIKey = "sk-test-mayday"
	cfg.Provider.Model = "m"

	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:              "edge-cloud-1",
		Name:            "edge-cloud-1",
		PubKeyFP:        "ed25519:edge-cloud-1",
		Status:          core.NodeStatusOnline,
		CloudProvider:   "hetzner",
		CloudInstanceID: "55555",
		UpdatedAt:       now,
	}); err != nil {
		t.Fatal(err)
	}

	fakeCloud := &v052FakeCloudCtrl{provider: "hetzner"}
	router := llm.NewRouter(cfg.Provider, st)
	realEngine := agent.New(router, newV050StubRegistry(), st, evBus)
	a := &App{
		cfg:       cfg,
		router:    router,
		cloudCtrl: fakeCloud,
		sub:       &Subsystems{Config: cfg, Store: st, Bus: evBus},
		routedEngine: &hubRoutingEngine{
			inner:     realEngine,
			router:    router,
			localNode: cfg.NodeName,
			store:     st,
			bus:       evBus,
		},
	}

	// Wire bound cloud controller directly via AutonomyService for deterministic cloud-lock counting on remote node.
	// Note: NodeService.CloudForNodeScoped uses cfg.Cloud.Provider for remote nodes with explicit binding,
	// so set a custom CloudForNode via a.cloudCtrl by keeping cfg.Cloud.Provider empty and verifying with a.Autonomy().
	autoSvc := NewAutonomyService(AutonomyDeps{
		GetConfig:     func() *config.Config { cp := *cfg; return &cp },
		Store:         func() core.Store { return st },
		ActionStore:   func() core.Store { return st },
		Bus:           func() core.EventBus { return evBus },
		ActiveEngine:  func() core.AgentEngine { return a.routedEngine },
		LocalNodeName: func() string { return cfg.NodeName },
		IsRemoteNode:  func(nodeID string) bool { return nodeID != cfg.NodeName },
		ResolveNode: func(rCtx context.Context, nodeID string) (core.NodeInfo, bool) {
			n, err := st.GetNode(rCtx, nodeID)
			if err == nil && n != nil {
				return *n, false
			}
			return core.NodeInfo{ID: nodeID, Name: nodeID}, false
		},
		CloudForNode: func(core.NodeInfo, bool) core.CloudController { return fakeCloud },
	})
	a.ensureServices()
	a.autonomySvc = autoSvc

	// Case A: SeverityInfo read-only config mayday MUST NOT trigger cloud_kill / ExecuteCloudLock.
	infoInc := &core.Incident{
		ID:          "inc-e2e-ro-info",
		NodeID:      "edge-cloud-1",
		Source:      "intrusion",
		Title:       "Config read: /etc/vigil/config.yaml by PID 1234 (cat)",
		Severity:    core.SeverityInfo,
		Fingerprint: "mayday:edge-cloud-1:/etc/vigil/config.yaml:read",
		Evidence:    `{"path":"/etc/vigil/config.yaml","pid":1234,"process":"cat","access":"read","mayday":false}`,
		Status:      core.IncidentStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, infoInc); err != nil {
		t.Fatal(err)
	}
	a.triageIncident(ctx, infoInc)
	if fakeCloud.lockCalls.Load() != 0 {
		t.Fatalf("SeverityInfo read-only config mayday triggered cloud lock (%d calls)!", fakeCloud.lockCalls.Load())
	}
	if got, _ := st.GetIncident(ctx, infoInc.ID); got.RecommendedAction != core.ActionManual || got.Status != core.IncidentStatusOpen {
		t.Fatalf("SeverityInfo read-only mayday: got action=%q status=%q, want manual/open", got.RecommendedAction, got.Status)
	}
	// Direct ExecuteCloudLock call on LLM-inflated read-only config mayday must ALSO fail closed.
	if autoSvc.ExecuteCloudLock(ctx, roInfoInflated) {
		t.Fatal("ExecuteCloudLock MUST reject read-only config :read / mayday:false event")
	}

	// Case B: SeverityWarn signal MUST NOT trigger cloud_kill / ExecuteCloudLock even if LLM emits critical + cloud_kill.
	warnInc := &core.Incident{
		ID:          "inc-e2e-warn",
		NodeID:      "edge-cloud-1",
		Source:      "intrusion",
		Title:       "Suspicious file open warning",
		Severity:    core.SeverityWarn,
		Fingerprint: "mayday:edge-cloud-1:/tmp/foo:777",
		Evidence:    `{"path":"/tmp/foo","pid":777}`,
		Status:      core.IncidentStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, warnInc); err != nil {
		t.Fatal(err)
	}
	a.triageIncident(ctx, warnInc)
	if fakeCloud.lockCalls.Load() != 0 {
		t.Fatalf("SeverityWarn signal triggered cloud lock (%d calls)!", fakeCloud.lockCalls.Load())
	}
	if got, _ := st.GetIncident(ctx, warnInc.ID); got.RecommendedAction != core.ActionManual || got.Status != core.IncidentStatusOpen {
		t.Fatalf("SeverityWarn signal: got action=%q status=%q, want manual/open", got.RecommendedAction, got.Status)
	}
	// Direct ExecuteCloudLock on non-critical severity must also fail closed.
	if autoSvc.ExecuteCloudLock(ctx, &core.Incident{
		ID: "inc-direct-warn-lock", NodeID: "edge-cloud-1", Source: "intrusion",
		Severity: core.SeverityWarn, Fingerprint: "mayday:edge-cloud-1:/etc/vigil/vigil.env:777",
		Evidence: `{"path":"/etc/vigil/vigil.env","pid":777,"mayday":true}`,
	}) {
		t.Fatal("ExecuteCloudLock MUST reject non-critical severity incident")
	}

	// Case C: Genuine SeverityCritical collector-confirmed mayday:<node>:<path>:<pid> (mayday: true)
	//         on bound remote cloud node STILL executes cloud firewall lock as expected!
	realInc := &core.Incident{
		ID:          "inc-e2e-real-mayday",
		NodeID:      "edge-cloud-1",
		Source:      "intrusion",
		Title:       "MAYDAY: /etc/vigil/vigil.env accessed by PID 4242 (sh)",
		Severity:    core.SeverityCritical,
		Fingerprint: "mayday:edge-cloud-1:/etc/vigil/vigil.env:4242",
		Evidence:    `{"path":"/etc/vigil/vigil.env","pid":4242,"process":"sh","access":"read","mayday":true}`,
		Status:      core.IncidentStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, realInc); err != nil {
		t.Fatal(err)
	}
	a.triageIncident(ctx, realInc)
	if fakeCloud.lockCalls.Load() != 1 {
		t.Fatalf("genuine critical collector-confirmed mayday: expected 1 cloud lock call, got %d", fakeCloud.lockCalls.Load())
	}
	if got, _ := st.GetIncident(ctx, realInc.ID); got.Status != core.IncidentStatusContained {
		t.Fatalf("genuine critical collector-confirmed mayday: expected contained, got status=%q action=%q", got.Status, got.RecommendedAction)
	}
}
