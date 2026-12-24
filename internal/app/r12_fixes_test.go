package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestIngestSignalSeverityInfoNotPersistedAndEscalationReTriages(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mem := store.NewMemoryStore()
	defer mem.Close()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	var triageCalls atomic.Int32
	pool := newTriagePool(1, 8)
	pool.start(ctx, func(_ context.Context, _ *core.Incident) {
		triageCalls.Add(1)
	})

	a := &App{
		cfg: config.DefaultConfig(),
		sub: &Subsystems{
			Store: mem,
			Bus:   evBus,
		},
		triage: pool,
	}

	// 1. SeverityInfo must NOT persist as an open incident (bus signal_info only).
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-1",
		Fingerprint: "path_traversal:msk-1:198.51.100.7",
		Title:       "Path traversal attempts from 198.51.100.7 (2 hits)",
		Severity:    core.SeverityInfo,
		RawData:     map[string]any{"ip": "198.51.100.7", "hits": 2, "success_hits": 0},
	}, false)

	incs, err := mem.ListIncidents(ctx, core.IncidentFilter{})
	if err != nil || len(incs) != 0 {
		t.Fatalf("expected 0 persisted incidents for SeverityInfo, got %d (err=%v)", len(incs), err)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "signal_info" {
			t.Fatalf("expected signal_info bus event, got %q", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("expected signal_info bus event for SeverityInfo signal")
	}

	// 2. Severity escalation warn -> high on same fingerprint bypasses cooldown and triggers LLM triage.
	a.ingestSignal(ctx, core.Signal{
		Source:      "exposure",
		NodeID:      "msk-1",
		Fingerprint: "fp-escalate",
		Title:       "Minor exposure",
		Severity:    core.SeverityWarn,
	}, false)
	// Wait for first triage to finish.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && triageCalls.Load() < 1 {
		time.Sleep(10 * time.Millisecond)
	}
	// Mark existing incident with a verdict so only escalation (not needsRetry) triggers re-triage.
	gotInc, _ := mem.GetIncidentByFingerprint(ctx, "msk-1", "fp-escalate")
	gotInc.Verdict = core.VerdictMisconfig
	_ = mem.SaveIncident(ctx, gotInc)

	a.ingestSignal(ctx, core.Signal{
		Source:      "exposure",
		NodeID:      "msk-1",
		Fingerprint: "fp-escalate",
		Title:       "Critical exposure escalated",
		Severity:    core.SeverityHigh,
	}, false)

	// 3. Untriaged (Verdict == "") existing open incident must retry triage on re-signal.
	_ = mem.SaveIncident(ctx, &core.Incident{
		ID: "inc-untriaged", NodeID: "msk-1", Source: "services",
		Title: "svc down", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
		Fingerprint: "service_down:msk-1:nginx", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	})
	a.ingestSignal(ctx, core.Signal{
		Source:      "services",
		NodeID:      "msk-1",
		Fingerprint: "service_down:msk-1:nginx",
		Title:       "svc down refreshed",
		Severity:    core.SeverityHigh,
	}, false)

	close(pool.ch)
	pool.wait()

	if triageCalls.Load() != 3 {
		t.Fatalf("expected 3 triage calls (initial + escalation + untriaged retry), got %d", triageCalls.Load())
	}
}

func TestIngestSignalDDOSWarnNonBlockingNoDupBusAndCDNSafety(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mem := store.NewMemoryStore()
	defer mem.Close()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(16)
	defer unsub()

	notifyStarted := make(chan struct{}, 4)
	releaseNotify := make(chan struct{})

	pool := newTriagePool(1, 8)
	pool.start(ctx, func(context.Context, *core.Incident) {})

	a := &App{
		cfg: config.DefaultConfig(),
		sub: &Subsystems{
			Store: mem,
			Bus:   evBus,
		},
		triage: pool,
		notifierFn: func(_ context.Context, _ *core.Incident) {
			notifyStarted <- struct{}{}
			<-releaseNotify
		},
	}

	// Cloudflare edge IP + high_egress + 404 path_traversal warn must NEVER get ActionContain,
	// and ingestSignal must return immediately without blocking on notifierFn.
	start := time.Now()
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-1",
		Fingerprint: "http_brute:msk-1:104.23.229.56",
		Title:       "HTTP auth brute-force from 104.23.229.56 (49 401/403 responses)",
		Severity:    core.SeverityWarn,
		RawData:     map[string]any{"ip": "104.23.229.56", "failures": 49},
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-1",
		Fingerprint: "high_egress:msk-1:198.51.100.5",
		Title:       "High 200 OK egress to 198.51.100.5 (150.0 MB)",
		Severity:    core.SeverityWarn,
		RawData:     map[string]any{"ip": "198.51.100.5", "bytes_200": 157286400},
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-1",
		Fingerprint: "path_traversal:msk-1:198.51.100.8",
		Title:       "Path traversal attempts from 198.51.100.8 (15 hits)",
		Severity:    core.SeverityWarn,
		RawData:     map[string]any{"ip": "198.51.100.8", "hits": 15, "success_hits": 0},
	}, false)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ingestSignal blocked synchronously on Tier-0 notifier (%v)", elapsed)
	}

	for i := 0; i < 3; i++ {
		select {
		case <-notifyStarted:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for async Tier-0 notification %d", i+1)
		}
	}
	close(releaseNotify)
	close(pool.ch)
	pool.wait()

	// Exactly 3 incident_updated events (1 per ddos_logs warn, NO duplicate pre-triage publish).
	var busCount int
	for {
		select {
		case ev := <-subCh:
			if ev.Type == "incident_updated" {
				busCount++
			}
		default:
			goto doneDrain
		}
	}
doneDrain:
	if busCount != 3 {
		t.Fatalf("expected exactly 3 incident_updated bus events (no duplicates), got %d", busCount)
	}

	cdnInc, _ := mem.GetIncidentByFingerprint(ctx, "msk-1", "http_brute:msk-1:104.23.229.56")
	if cdnInc.RecommendedAction != core.ActionManual || cdnInc.Verdict != core.VerdictMisconfig {
		t.Fatalf("Cloudflare CDN IP got (verdict=%q action=%q), want (misconfig, manual)", cdnInc.Verdict, cdnInc.RecommendedAction)
	}
	egressInc, _ := mem.GetIncidentByFingerprint(ctx, "msk-1", "high_egress:msk-1:198.51.100.5")
	if egressInc.RecommendedAction != core.ActionManual {
		t.Fatalf("high_egress got action=%q, want manual", egressInc.RecommendedAction)
	}
	travInc, _ := mem.GetIncidentByFingerprint(ctx, "msk-1", "path_traversal:msk-1:198.51.100.8")
	if travInc.RecommendedAction != core.ActionNone {
		t.Fatalf("404 path_traversal warn got action=%q, want none", travInc.RecommendedAction)
	}
}

type controllableAssessEngine struct {
	core.AgentEngine
	mu      sync.Mutex
	calls   int
	paused  bool
	failErr error
	blockCh chan struct{}
	entered chan struct{}
}

func (e *controllableAssessEngine) IsPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

func (e *controllableAssessEngine) AssessVulns(_ context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	e.mu.Lock()
	e.calls++
	err := e.failErr
	blk := e.blockCh
	ent := e.entered
	e.mu.Unlock()
	if ent != nil {
		select {
		case ent <- struct{}{}:
		default:
		}
	}
	if blk != nil {
		<-blk
	}
	if err != nil {
		return nil, err
	}
	return &core.Incident{ID: "inc-assess", NodeID: nodeID, Source: "vuln_scan", Fingerprint: "vuln:" + nodeID + ":assessment"}, nil
}

func TestMaybeAssessVulnsCVSSBucketInFlightBackoffAndLegacyCleanup(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	curTime := baseTime
	var tmu sync.Mutex
	nowFn := func() time.Time {
		tmu.Lock()
		defer tmu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		tmu.Lock()
		curTime = curTime.Add(d)
		tmu.Unlock()
	}

	mem := store.NewMemoryStore()
	defer mem.Close()
	// Seed a legacy summary vuln incident to verify auto-resolution on successful AssessVulns.
	_ = mem.SaveIncident(context.Background(), &core.Incident{
		ID: "inc-legacy-vuln", NodeID: "msk-1", Source: "vuln_scan",
		Title: "Legacy summary", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
		Fingerprint: "vuln:msk-1:summary:deadbeef", CreatedAt: baseTime, UpdatedAt: baseTime,
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Provider.APIKey = "test-key"

	eng := &controllableAssessEngine{
		blockCh: make(chan struct{}),
		entered: make(chan struct{}, 2),
	}
	pool := newTriagePool(1, 8)
	a := &App{
		cfg:                   cfg,
		sub:                   &Subsystems{Store: mem, Bus: bus.New()},
		routedEngine:          &hubRoutingEngine{inner: eng},
		triage:                pool,
		vulnAssessMinInterval: 6 * time.Hour,
		vulnAssessFailBackoff: 15 * time.Minute,
		vulnAssessNow:         nowFn,
	}

	// 1. In-flight guard serializes concurrent calls.
	lowExposed := []core.VulnFinding{{ID: "v1", CVE: "CVE-2026-1", Pkg: "openssl", CVSS: 0.0, Exposed: true, Status: core.VulnStatusOpen}}
	a.maybeAssessVulns(context.Background(), "msk-1", lowExposed)
	<-eng.entered

	// Concurrent urgent call while Run 1 is inFlight must be suppressed (no rollback race).
	critExposed := []core.VulnFinding{{ID: "v1", CVE: "CVE-2026-1", Pkg: "openssl", CVSS: 9.8, Exposed: true, Status: core.VulnStatusOpen}}
	a.maybeAssessVulns(context.Background(), "msk-1", critExposed)
	close(eng.blockCh)
	a.vulnAssessWG.Wait()

	eng.mu.Lock()
	eng.blockCh = nil
	calls := eng.calls
	eng.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected inFlight guard to prevent overlapping run (calls=1), got %d", calls)
	}
	// Legacy summary incident should now be resolved!
	if leg, _ := mem.GetIncident(context.Background(), "inc-legacy-vuln"); leg.Status != core.IncidentStatusResolved {
		t.Fatalf("expected legacy vuln summary incident resolved, got %q", leg.Status)
	}

	// 2. CVSS tier upgrade (0.0 -> 9.8 on same CVE|Pkg) must trigger re-assessment immediately!
	advance(5 * time.Minute)
	a.maybeAssessVulns(context.Background(), "msk-1", critExposed)
	a.vulnAssessWG.Wait()
	eng.mu.Lock()
	calls = eng.calls
	eng.mu.Unlock()
	if calls != 2 {
		t.Fatalf("expected CVSS 0->9.8 upgrade to trigger assessment (calls=2), got %d", calls)
	}

	// 3. Failure triggers 15m backoff (immediate retry skipped, retry after 16m runs).
	eng.mu.Lock()
	eng.failErr = errors.New("429 rate limited")
	eng.mu.Unlock()
	advance(10 * time.Minute)
	withNewKEV := append(append([]core.VulnFinding(nil), critExposed...), core.VulnFinding{
		ID: "v2", CVE: "CVE-2026-2", Pkg: "nginx", CVSS: 8.5, KEV: true, Exposed: true, Status: core.VulnStatusOpen,
	})
	a.maybeAssessVulns(context.Background(), "msk-1", withNewKEV)
	a.vulnAssessWG.Wait() // fails -> sets failedUntil = +15m

	advance(5 * time.Minute)
	a.maybeAssessVulns(context.Background(), "msk-1", withNewKEV)
	a.vulnAssessWG.Wait()
	eng.mu.Lock()
	calls = eng.calls
	eng.failErr = nil
	eng.mu.Unlock()
	if calls != 3 {
		t.Fatalf("expected 15m failure backoff to block retry at +5m (calls=3), got %d", calls)
	}

	advance(11 * time.Minute) // total +16m since failure
	a.maybeAssessVulns(context.Background(), "msk-1", withNewKEV)
	a.vulnAssessWG.Wait()
	eng.mu.Lock()
	calls = eng.calls
	eng.mu.Unlock()
	if calls != 4 {
		t.Fatalf("expected retry to succeed after 15m backoff (calls=4), got %d", calls)
	}

	// 4. ingestSignal("vulns") must NOT fall through to generic TriageIncident when LLM key is set
	// (even if paused or only medium CVEs exist).
	eng.mu.Lock()
	eng.paused = true
	eng.mu.Unlock()
	a.ingestSignal(context.Background(), core.Signal{
		Source:      "vulns",
		NodeID:      "msk-1",
		Fingerprint: "vuln:msk-1:summary:warn",
		Title:       "5 warn vulnerabilities",
		Severity:    core.SeverityWarn,
	}, false)
	if incs, _ := mem.ListIncidents(context.Background(), core.IncidentFilter{Source: "vulns"}); len(incs) != 0 {
		t.Fatalf("expected source==vulns NOT to fall through to generic incident when LLM configured, got %+v", incs)
	}

	// 5. Empty local LatestVulns() must NEVER wipe open vulns; non-empty findings reconcile absent open vulns to fixed.
	_ = mem.UpsertVulnsBatch(context.Background(), []core.VulnFinding{
		{ID: "hub-1:CVE-OLD:pkg@1.0", NodeID: "hub-1", CVE: "CVE-OLD", Pkg: "pkg", Status: core.VulnStatusOpen},
		{ID: "hub-1:CVE-KEEP:pkg@2.0", NodeID: "hub-1", CVE: "CVE-KEEP", Pkg: "pkg", Status: core.VulnStatusOpen},
	})
	a.sub.Vulns = collector.NewVulnsCollector("hub-1", time.Hour, "")
	a.ingestSignal(context.Background(), core.Signal{
		Source:      "vulns",
		NodeID:      "hub-1",
		Fingerprint: "vuln:hub-1:summary:warn",
		Title:       "empty local vuln scan",
		Severity:    core.SeverityWarn,
	}, true)
	if v, _ := mem.GetVuln(context.Background(), "hub-1:CVE-OLD:pkg@1.0"); v.Status != core.VulnStatusOpen {
		t.Fatalf("empty LatestVulns must NOT wipe open vulns, got %q", v.Status)
	}
	if err := reconcileNodeVulns(context.Background(), mem, "hub-1", []core.VulnFinding{
		{ID: "hub-1:CVE-KEEP:pkg@2.0", NodeID: "hub-1", CVE: "CVE-KEEP", Pkg: "pkg", Status: core.VulnStatusOpen},
	}); err != nil {
		t.Fatalf("reconcileNodeVulns non-empty: %v", err)
	}
	if v, _ := mem.GetVuln(context.Background(), "hub-1:CVE-OLD:pkg@1.0"); v.Status != core.VulnStatusFixed {
		t.Fatalf("expected absent local vuln reconciled to fixed, got %q", v.Status)
	}
	if v, _ := mem.GetVuln(context.Background(), "hub-1:CVE-KEEP:pkg@2.0"); v.Status != core.VulnStatusOpen {
		t.Fatalf("expected active local vuln preserved as open, got %q", v.Status)
	}
}

func TestVulnSyncTrackerGenerationAndAppErrorLog(t *testing.T) {
	var tr vulnSyncTracker
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	if tr.shouldSkipGeneration(1, t0) {
		t.Fatal("initial generation must not be skipped before first send")
	}
	tr.markSentGeneration("digest-1", 1, t0)

	if !tr.shouldSkipGeneration(1, t0.Add(10*time.Minute)) {
		t.Fatal("unchanged generation inside 30m refresh window should skip")
	}
	if tr.shouldSkipGeneration(2, t0.Add(10*time.Minute)) {
		t.Fatal("incremented generation must NOT skip")
	}
	if tr.shouldSkipGeneration(1, t0.Add(31*time.Minute)) {
		t.Fatal("30m refresh window expiry must NOT skip")
	}

	// Verify app-level http.Server.ErrorLog demotes TLS handshake noise to DEBUG.
	var infoBuf bytes.Buffer
	errLog := newHTTPServerErrorLogger(slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	errLog.Println("http: TLS handshake error from [::1]:12345: unexpected EOF")
	if infoBuf.Len() != 0 {
		t.Fatalf("expected TLS handshake error suppressed at INFO, got %q", infoBuf.String())
	}
	errLog.Println("http: server misbehaving")
	if !strings.Contains(infoBuf.String(), "level=WARN") {
		t.Fatalf("expected non-TLS error logged at WARN, got %q", infoBuf.String())
	}
}
