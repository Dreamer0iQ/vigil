package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/telegram"
	"vigil/internal/tools"
)

func TestForceImmediateReTriageCooldownPreventsSpendLoop(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	p := newTriagePool(1, 8)
	p.now = func() time.Time { return now }

	inc := &core.Incident{
		ID:          "inc-surv-1",
		NodeID:      "msk-node-1",
		Source:      "survival",
		Fingerprint: "survival:msk-node-1:critical",
		Severity:    core.SeverityCritical,
	}

	drainOne := func() {
		t.Helper()
		select {
		case got := <-p.ch:
			p.mu.Lock()
			delete(p.inFlight, triageIncidentKey(got))
			p.mu.Unlock()
		default:
			t.Fatal("expected incident in triage channel")
		}
	}

	// 1. Initial new incident enqueues immediately.
	if !p.enqueueWithCooldown(inc, true) {
		t.Fatal("expected initial isNew=true incident to enqueue")
	}
	drainOne()

	// 2. Repeated !isNew survival signal is suppressed for 24h.
	now = now.Add(2 * time.Minute)
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal within 24h cooldown to be suppressed")
	}
	now = now.Add(118 * time.Minute) // 2h elapsed total
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 2h to still be suppressed")
	}
	now = now.Add(21*time.Hour + 59*time.Minute) // 23h59m elapsed total
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 23h59m to still be suppressed")
	}

	// 3. After 24h cooldown expires, !isNew survival re-enqueues.
	now = now.Add(1 * time.Minute) // 24h elapsed total
	if !p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 24h to re-enqueue")
	}
	drainOne()

	// 3b. Non-survival (intrusion) signals keep the shorter 30m cooldown.
	intrInc := &core.Incident{
		ID:          "inc-intr-1",
		NodeID:      "msk-node-1",
		Source:      "intrusion",
		Fingerprint: "intrusion:msk-node-1:ssh",
		Severity:    core.SeverityCritical,
	}
	if !p.enqueueWithCooldown(intrInc, true) {
		t.Fatal("expected initial intrusion incident to enqueue")
	}
	drainOne()
	now = now.Add(29 * time.Minute)
	if p.enqueueWithCooldown(intrInc, false) {
		t.Fatal("expected repeated !isNew intrusion signal at 29m to be suppressed")
	}
	now = now.Add(1 * time.Minute)
	if !p.enqueueWithCooldown(intrInc, false) {
		t.Fatal("expected repeated !isNew intrusion signal at 30m to re-enqueue")
	}
	drainOne()

	// 4. Newly re-opened incident (isNew=true) always enqueues even within 2h.
	now = now.Add(1 * time.Minute)
	if !p.enqueueWithCooldown(inc, true) {
		t.Fatal("expected isNew=true incident to bypass re-triage cooldown")
	}
	drainOne()

	// 5. Full channel rolls back lastTriaged so a dropped incident is not falsely cooled down.
	pFull := newTriagePool(1, 1)
	pFull.now = func() time.Time { return now }
	if !pFull.enqueueWithCooldown(&core.Incident{ID: "fill", Fingerprint: "fp-fill"}, true) {
		t.Fatal("expected filler incident to enqueue")
	}
	if pFull.enqueueWithCooldown(&core.Incident{ID: "drop", Fingerprint: "fp-drop"}, true) {
		t.Fatal("expected second incident dropped on full queue")
	}
	pFull.mu.Lock()
	_, exists := pFull.lastTriaged["fp-drop"]
	pFull.mu.Unlock()
	if exists {
		t.Fatal("dropped incident must not stay recorded in lastTriaged")
	}
}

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

func TestLLMLimitAlertsDeduplicatedAndSilentWhenEcoOrPaused(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	b := bus.New()

	evCh, unsub := b.Subscribe(16)
	defer unsub()

	var tgMu sync.Mutex
	var tgMsgs []string

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"Insufficient Balance"}}`))
	}))
	defer srv.Close()

	router := llm.NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		APIKey:         "k-test",
		Model:          "m",
		DailyBudgetUSD: 5.0,
	}, st, llm.WithMaxRetries(0))

	eng := &v052TestAgentEngine{}
	a := &App{
		cfg: &config.Config{
			NodeName: "hub-de-1",
			Provider: config.ProviderConfig{
				Preset:         "custom",
				BaseURL:        srv.URL,
				APIKey:         "k-test",
				Model:          "m",
				AIMode:         "eco",
				DailyBudgetUSD: 5.0,
			},
		},
		sub:    &Subsystems{Store: st, Bus: b},
		router: router,
		engine: nil,
		autonomyNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
		tgTextFn: func(_ context.Context, text string) error {
			tgMu.Lock()
			tgMsgs = append(tgMsgs, text)
			tgMu.Unlock()
			return nil
		},
	}

	// 1. Eco-mode Tier-0 fallback WITHOUT exceeded budget or open circuit MUST NOT alert as limit reached.
	incEco := &core.Incident{
		ID:          "inc-eco",
		NodeID:      "hub-de-1",
		Source:      "survival",
		Title:       "Disk usage high",
		Severity:    core.SeverityWarn,
		Fingerprint: "disk_high:/:eco",
		Status:      core.IncidentStatusOpen,
	}
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		cp := *inc
		cp.Summary = "[tier-0 fallback: deterministic mode]"
		return &cp, nil
	}
	a.routedEngine = &hubRoutingEngine{inner: eng}
	a.triageIncident(context.Background(), incEco)

	tgMu.Lock()
	if len(tgMsgs) != 0 {
		t.Fatalf("expected 0 limit alerts in eco mode with healthy router, got %v", tgMsgs)
	}
	tgMu.Unlock()

	// 2. When ErrBudgetExceeded fires twice within cooldown, only 1 Telegram alert + 1 bus event are emitted.
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		return nil, llm.ErrBudgetExceeded
	}
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-b1",
		NodeID:      "hub-de-1",
		Source:      "ddos_logs",
		Title:       "SSH brute",
		Severity:    core.SeverityHigh,
		Fingerprint: "ssh_brute:198.51.100.1",
		Status:      core.IncidentStatusOpen,
	})
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-b2",
		NodeID:      "hub-de-1",
		Source:      "ddos_logs",
		Title:       "SSH brute 2",
		Severity:    core.SeverityHigh,
		Fingerprint: "ssh_brute:198.51.100.2",
		Status:      core.IncidentStatusOpen,
	})

	tgMu.Lock()
	if len(tgMsgs) != 1 || !strings.Contains(tgMsgs[0], "Daily LLM budget reached") {
		t.Fatalf("tgMsgs = %v, want 1 budget notification", tgMsgs)
	}
	tgMu.Unlock()

	// 3. Real 402 Quota exhausted via router (ErrCircuitOpen) sends 1 circuit notification.
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		return nil, llm.ErrCircuitOpen
	}
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-c1",
		NodeID:      "hub-de-1",
		Source:      "survival",
		Title:       "OOM killer",
		Severity:    core.SeverityHigh,
		Fingerprint: "oom:c1",
		Status:      core.IncidentStatusOpen,
	})

	// 4. Paused agent calling notifyLLMLimitFromRouter must NOT emit extra notifications.
	clockMu.Lock()
	now = now.Add(7 * time.Hour)
	clockMu.Unlock()
	eng.SetPaused(true)
	a.notifyLLMLimitFromRouter(context.Background())

	tgMu.Lock()
	if len(tgMsgs) != 2 {
		t.Fatalf("expected 2 total limit alerts (budget + circuit), got %d: %v", len(tgMsgs), tgMsgs)
	}
	tgMu.Unlock()

	limitEvents := 0
	for {
		select {
		case ev := <-evCh:
			if ev.Type == "llm_limit_reached" {
				limitEvents++
			}
		default:
			goto doneDrain
		}
	}
doneDrain:
	if limitEvents != 2 {
		t.Fatalf("llm_limit_reached bus events = %d, want 2", limitEvents)
	}
}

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

type r8FailingTriageEngine struct {
	err    error
	paused atomic.Bool
	hits   atomic.Int32
}

func (e *r8FailingTriageEngine) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	e.hits.Add(1)
	return inc, e.err
}

func (e *r8FailingTriageEngine) RunThreatHunt(context.Context, string) (*core.Incident, error) {
	return nil, nil
}

func (e *r8FailingTriageEngine) AssessVulns(context.Context, string, []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}

func (e *r8FailingTriageEngine) AnalyzeDiskHygiene(context.Context, string) (*core.Incident, error) {
	return nil, nil
}

func (e *r8FailingTriageEngine) AskChat(context.Context, string, string) (string, error) {
	return "", nil
}

func (e *r8FailingTriageEngine) ExecuteResolve(_ context.Context, inc *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
	return inc, e.err
}

func (e *r8FailingTriageEngine) CancelAll() {}

func (e *r8FailingTriageEngine) SetPaused(paused bool) { e.paused.Store(paused) }

func (e *r8FailingTriageEngine) IsPaused() bool { return e.paused.Load() }

// TestTriageIncidentProviderErrorAndBudgetFallback verifies that triageIncident runs
// deterministic Tier-0 applyDeterministicTriage (and persists/publishes) before notifying
// whenever LLM triage fails with a transient provider error or ErrBudgetExceeded.
func TestTriageIncidentProviderErrorAndBudgetFallback(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	cfg := config.DefaultConfig()
	cfg.NodeName = "solo-r8"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.APIKey = "sk-live"

	cases := []struct {
		name       string
		engineErr  error
		inc        *core.Incident
		wantVerd   core.VerdictType
		wantAction core.RecommendedAction
	}{
		{
			name:      "provider_http_503",
			engineErr: &llm.HTTPStatusError{StatusCode: http.StatusServiceUnavailable, Message: "service unavailable"},
			inc: &core.Incident{
				ID:       "inc-r8-triage-503",
				NodeID:   "solo-r8",
				Source:   "ddos_logs",
				Title:    "SSH brute force attack",
				Severity: core.SeverityHigh,
				Evidence: `{"source_ip":"198.51.100.77"}`,
				Status:   core.IncidentStatusOpen,
			},
			wantVerd:   core.VerdictAttack,
			wantAction: core.ActionContain,
		},
		{
			name:      "budget_exceeded",
			engineErr: llm.ErrBudgetExceeded,
			inc: &core.Incident{
				ID:       "inc-r8-triage-budget",
				NodeID:   "solo-r8",
				Source:   "services",
				Title:    "docker api-ctr is restarting",
				Severity: core.SeverityHigh,
				Evidence: `{"kind":"docker","name":"api-ctr","state":"restarting"}`,
				Status:   core.IncidentStatusOpen,
			},
			wantVerd:   core.VerdictOutage,
			wantAction: core.ActionResolve,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := st.SaveIncident(ctx, tc.inc); err != nil {
				t.Fatalf("SaveIncident: %v", err)
			}
			failEng := &r8FailingTriageEngine{err: tc.engineErr}
			var notified *core.Incident
			a := &App{
				cfg:          cfg,
				sub:          &Subsystems{Config: cfg, Store: st, Bus: evBus},
				routedEngine: &hubRoutingEngine{inner: failEng},
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notified = &cp
				},
			}

			a.triageIncident(ctx, tc.inc)

			if failEng.hits.Load() != 1 {
				t.Fatalf("expected 1 LLM triage attempt, got %d", failEng.hits.Load())
			}
			if notified == nil {
				t.Fatal("expected notifierFn to be called")
			}
			if notified.Verdict != tc.wantVerd || notified.RecommendedAction != tc.wantAction {
				t.Fatalf("notified incident = verdict:%q action:%q summary:%q, want %q/%q",
					notified.Verdict, notified.RecommendedAction, notified.Summary, tc.wantVerd, tc.wantAction)
			}
			if !strings.Contains(notified.Summary, "tier-0 deterministic triage") || notified.RiskLevel == "" {
				t.Fatalf("expected deterministic summary & risk_level, got summary=%q risk=%q", notified.Summary, notified.RiskLevel)
			}

			saved, err := st.GetIncident(ctx, tc.inc.ID)
			if err != nil {
				t.Fatalf("GetIncident: %v", err)
			}
			if saved.Verdict != tc.wantVerd || saved.RecommendedAction != tc.wantAction {
				t.Fatalf("persisted incident = verdict:%q action:%q, want %q/%q",
					saved.Verdict, saved.RecommendedAction, tc.wantVerd, tc.wantAction)
			}

			select {
			case ev := <-subCh:
				if ev.Type != "incident_updated" || ev.IncidentID != tc.inc.ID {
					t.Fatalf("unexpected bus event: %+v", ev)
				}
			case <-time.After(time.Second):
				t.Fatal("expected incident_updated bus event after deterministic fallback triage")
			}
		})
	}
}

// TestBudgetExhaustedTriageTelegramButtonParity verifies that when daily LLM budget
// is exhausted in a real agent.Engine + llm.Router, App.triageIncident produces the
// exact same actionable Verdict, RecommendedAction, CanResolve, and Telegram inline
// buttons ([Resolve] / [Contain]) as no-LLM Tier-0 deterministic triage for both
// outage (systemd service & docker container) and exposure (exposed port) incidents.
func TestBudgetExhaustedTriageTelegramButtonParity(t *testing.T) {
	ctx := context.Background()
	stBudget := store.NewMemoryStore()
	evBusBudget := bus.New()

	now := time.Now().UTC()
	if err := stBudget.RecordLLMUsage(ctx, &core.LLMUsage{
		ID:        "r9-budget-spent",
		Date:      now.Format("2006-01-02"),
		Provider:  "openrouter",
		Model:     "deepseek/deepseek-v4.1-flash-1214",
		Tier:      "tier1",
		CostUSD:   5.0,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("RecordLLMUsage: %v", err)
	}

	budgetCfg := config.DefaultConfig()
	budgetCfg.NodeName = "node-r9"
	budgetCfg.Provider.Preset = "openrouter"
	budgetCfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	budgetCfg.Provider.APIKey = "sk-paid-key"
	budgetCfg.Provider.Model = "deepseek/deepseek-v4.1-flash-1214"
	budgetCfg.Provider.InputCostPerM = 0.15
	budgetCfg.Provider.OutputCostPerM = 0.60
	budgetCfg.Provider.DailyBudgetUSD = 1.0

	router := llm.NewRouter(budgetCfg.Provider, stBudget)
	reg := tools.NewRegistry(tools.Deps{NodeID: "node-r9", DataDir: t.TempDir()})
	realEng := agent.New(router, reg, stBudget, evBusBudget)

	tier0Cfg := config.DefaultConfig()
	tier0Cfg.NodeName = "node-r9"
	tier0Cfg.Provider.Preset = "openrouter"
	tier0Cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	tier0Cfg.Provider.APIKey = ""

	hasButtonPrefix := func(kb *telegram.InlineKeyboardMarkup, prefix string) bool {
		if kb == nil {
			return false
		}
		for _, row := range kb.InlineKeyboard {
			for _, btn := range row {
				if strings.HasPrefix(btn.CallbackData, prefix) {
					return true
				}
			}
		}
		return false
	}

	cases := []struct {
		name           string
		mkIncident     func(id string) *core.Incident
		wantVerdict    core.VerdictType
		wantAction     core.RecommendedAction
		wantCanResolve bool
		wantBtnPrefix  string
	}{
		{
			name: "outage_systemd_service_down",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "services",
					Fingerprint: "service_down:node-r9:systemd:nginx.service",
					Title:       "nginx.service failed",
					Severity:    core.SeverityHigh,
					Evidence:    `{"service":"nginx.service","kind":"systemd","state":"failed"}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictOutage,
			wantAction:     core.ActionResolve,
			wantCanResolve: true,
			wantBtnPrefix:  "act:resolve:",
		},
		{
			name: "outage_docker_container_restarting",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "services",
					Fingerprint: "service_down:node-r9:docker:api-ctr",
					Title:       "docker api-ctr is restarting",
					Severity:    core.SeverityHigh,
					Evidence:    `{"kind":"docker","name":"api-ctr","state":"restarting"}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictOutage,
			wantAction:     core.ActionResolve,
			wantCanResolve: true,
			wantBtnPrefix:  "act:resolve:",
		},
		{
			name: "exposure_exposed_port_misconfig",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "exposure",
					Fingerprint: "unauth_redis:node-r9:6379",
					Title:       "Unauthenticated Redis exposed on port 6379 (0.0.0.0)",
					Severity:    core.SeverityHigh,
					Evidence:    `{"port":6379,"proto":"tcp","local_addr":"0.0.0.0","public":true}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictMisconfig,
			wantAction:     core.ActionContain,
			wantCanResolve: false,
			wantBtnPrefix:  "act:contain:",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Run budget-exhausted path through real agent.Engine -> App.triageIncident.
			incBudget := tc.mkIncident("inc-r9-budget-" + tc.name)
			if err := stBudget.SaveIncident(ctx, incBudget); err != nil {
				t.Fatalf("SaveIncident budget: %v", err)
			}
			var notifiedBudget *core.Incident
			appBudget := &App{
				cfg:    budgetCfg,
				sub:    &Subsystems{Config: budgetCfg, Store: stBudget, Bus: evBusBudget},
				engine: realEng,
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notifiedBudget = &cp
				},
			}
			appBudget.triageIncident(ctx, incBudget)

			if notifiedBudget == nil {
				t.Fatal("expected notifierFn to be called for budget-exhausted incident")
			}
			if !strings.Contains(notifiedBudget.Summary, "tier-0 fallback") {
				t.Fatalf("expected tier-0 fallback summary, got %q", notifiedBudget.Summary)
			}

			// Run baseline no-LLM Tier-0 path for exact parity comparison.
			stTier0 := store.NewMemoryStore()
			incTier0 := tc.mkIncident("inc-r9-tier0-" + tc.name)
			if err := stTier0.SaveIncident(ctx, incTier0); err != nil {
				t.Fatalf("SaveIncident tier0: %v", err)
			}
			var notifiedTier0 *core.Incident
			appTier0 := &App{
				cfg: tier0Cfg,
				sub: &Subsystems{Config: tier0Cfg, Store: stTier0, Bus: bus.New()},
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notifiedTier0 = &cp
				},
			}
			appTier0.triageIncident(ctx, incTier0)
			if notifiedTier0 == nil {
				t.Fatal("expected notifierFn to be called for no-LLM tier-0 incident")
			}

			// Check exact parity with no-LLM Tier-0 triage and expected values.
			if notifiedBudget.Verdict != tc.wantVerdict ||
				notifiedBudget.RecommendedAction != tc.wantAction ||
				notifiedBudget.CanResolve != tc.wantCanResolve {
				t.Fatalf("budget-exhausted triage = verdict:%q action:%q canResolve:%v, want %q/%q/%v",
					notifiedBudget.Verdict, notifiedBudget.RecommendedAction, notifiedBudget.CanResolve,
					tc.wantVerdict, tc.wantAction, tc.wantCanResolve)
			}
			if notifiedBudget.Verdict != notifiedTier0.Verdict ||
				notifiedBudget.RecommendedAction != notifiedTier0.RecommendedAction ||
				notifiedBudget.CanResolve != notifiedTier0.CanResolve {
				t.Fatalf("parity mismatch: budget=(%q,%q,%v) vs no-LLM tier0=(%q,%q,%v)",
					notifiedBudget.Verdict, notifiedBudget.RecommendedAction, notifiedBudget.CanResolve,
					notifiedTier0.Verdict, notifiedTier0.RecommendedAction, notifiedTier0.CanResolve)
			}

			// Persisted store incident must match notified incident.
			savedBudget, err := stBudget.GetIncident(ctx, incBudget.ID)
			if err != nil {
				t.Fatalf("GetIncident budget: %v", err)
			}
			if savedBudget.Verdict != tc.wantVerdict ||
				savedBudget.RecommendedAction != tc.wantAction ||
				savedBudget.CanResolve != tc.wantCanResolve {
				t.Fatalf("persisted budget incident = verdict:%q action:%q canResolve:%v, want %q/%q/%v",
					savedBudget.Verdict, savedBudget.RecommendedAction, savedBudget.CanResolve,
					tc.wantVerdict, tc.wantAction, tc.wantCanResolve)
			}

			// Telegram keyboard must render the expected actionable button.
			kb := telegram.BuildIncidentKeyboard(savedBudget)
			if !hasButtonPrefix(kb, tc.wantBtnPrefix) {
				t.Fatalf("expected Telegram button %q for budget-exhausted %s, keyboard=%+v",
					tc.wantBtnPrefix, tc.name, kb)
			}
		})
	}
}

func TestIncidentServiceStandaloneLifecycle(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	now := time.Now().UTC()
	inc := &core.Incident{
		ID:          "inc-svc-1",
		NodeID:      "local-node",
		Source:      "ddos_logs",
		Title:       "Noisy probe",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "path_traversal:local-node:203.0.113.5",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}

	svc := NewIncidentService(IncidentDeps{
		Store:         func() core.Store { return st },
		Bus:           func() core.EventBus { return evBus },
		LocalNodeName: func() string { return "local-node" },
	})

	muted, err := svc.MuteIncident(ctx, inc.ID)
	if err != nil || muted.Status != core.IncidentStatusIgnored {
		t.Fatalf("MuteIncident = %+v, err=%v", muted, err)
	}

	inc2 := &core.Incident{
		ID:          "inc-svc-2",
		NodeID:      "local-node",
		Source:      "exposure",
		Title:       "Trusted port",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "open_port:local-node:8080",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := st.SaveIncident(ctx, inc2); err != nil {
		t.Fatal(err)
	}
	if err := svc.TrustIncident(ctx, inc2, 7, "unit test trust"); err != nil {
		t.Fatalf("TrustIncident: %v", err)
	}
	if inc2.Status != core.IncidentStatusIgnored {
		t.Fatalf("expected ignored after TrustIncident, got %q", inc2.Status)
	}

	svc.RecordBenignDismiss("local-node", "fp-noise", core.SeverityWarn, now)
	if !svc.IsBenignDismissSuppressed("local-node", "fp-noise", core.SeverityWarn, now.Add(time.Minute)) {
		t.Fatal("expected benign dismiss suppression active")
	}
	if svc.IsBenignDismissSuppressed("local-node", "fp-noise", core.SeverityHigh, now.Add(time.Minute)) {
		t.Fatal("severity escalation must bypass benign dismiss suppression")
	}
}
