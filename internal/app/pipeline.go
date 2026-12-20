package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
)

const (
	defaultTriageWorkers = 2
	defaultTriageBufSize = 32
)

// ShouldSuppressInDeployPhase reports whether a signal should be muted while
// inside a deploy/settling window. Critical, compromise, canary, and tamper
// signals are never suppressed.
func ShouldSuppressInDeployPhase(phase core.DeployPhase, sig core.Signal) bool {
	if phase == core.DeployNormal {
		return false
	}
	if sig.ForceImmediate || sig.Severity == core.SeverityCritical {
		return false
	}
	src := strings.ToLower(sig.Source)
	fp := strings.ToLower(sig.Fingerprint)
	title := strings.ToLower(sig.Title)
	for _, needle := range []string{"canary", "tamper", "compromise", "log_truncat", "identity"} {
		if strings.Contains(src, needle) || strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return false
		}
	}
	return true
}

// triagePool bounds concurrent AI incident triage and deduplicates in-flight fingerprints.
type triagePool struct {
	workers  int
	ch       chan *core.Incident
	mu       sync.Mutex
	inFlight map[string]struct{}
	wg       sync.WaitGroup
}

func newTriagePool(workers, bufSize int) *triagePool {
	if workers <= 0 {
		workers = defaultTriageWorkers
	}
	if bufSize <= 0 {
		bufSize = defaultTriageBufSize
	}
	return &triagePool{
		workers:  workers,
		ch:       make(chan *core.Incident, bufSize),
		inFlight: make(map[string]struct{}),
	}
}

func (p *triagePool) start(ctx context.Context, fn func(context.Context, *core.Incident)) {
	for w := 0; w < p.workers; w++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case inc, ok := <-p.ch:
					if !ok {
						return
					}
					fn(ctx, inc)
					if inc.Fingerprint != "" {
						p.mu.Lock()
						delete(p.inFlight, inc.Fingerprint)
						p.mu.Unlock()
					}
				}
			}
		}()
	}
}

func (p *triagePool) enqueue(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if inc.Fingerprint != "" {
		p.mu.Lock()
		if _, busy := p.inFlight[inc.Fingerprint]; busy {
			p.mu.Unlock()
			return false
		}
		p.inFlight[inc.Fingerprint] = struct{}{}
		p.mu.Unlock()
	}
	select {
	case p.ch <- inc:
		return true
	default:
		if inc.Fingerprint != "" {
			p.mu.Lock()
			delete(p.inFlight, inc.Fingerprint)
			p.mu.Unlock()
		}
		slog.Warn("triage queue full; dropping incident triage", "incident", inc.ID, "source", inc.Source)
		return false
	}
}

func (p *triagePool) wait() {
	p.wg.Wait()
}

func (a *App) activeEngine() core.AgentEngine {
	if a.routedEngine != nil {
		return a.routedEngine
	}
	if a.engine != nil {
		return a.engine
	}
	return nil
}

func (a *App) hasLLMKey() bool {
	a.cfgMu.RLock()
	hasKey := a.cfg != nil && strings.TrimSpace(a.cfg.Provider.APIKey) != ""
	a.cfgMu.RUnlock()
	return hasKey
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	timeout := a.triageTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	eng := a.activeEngine()
	if eng != nil && a.hasLLMKey() && !eng.IsPaused() {
		if triaged, err := eng.TriageIncident(tCtx, inc); err == nil && triaged != nil {
			inc = triaged
		} else if err != nil && !errors.Is(err, agent.ErrPaused) {
			slog.Warn("agent triage failed", "incident", inc.ID, "err", err)
		}
	}
	if a.notifierFn != nil {
		// Detach from expired triage context so operator alerts are never dropped on timeout.
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		a.notifierFn(nCtx, inc)
	}
}

const defaultSignedEventBufSize = 2048

func isSignalTrusted(ctx context.Context, st core.Store, sig core.Signal) bool {
	if st == nil {
		return false
	}
	if sig.Fingerprint != "" {
		if trusted, err := st.IsTrusted(ctx, "fingerprint", sig.Fingerprint); err == nil && trusted {
			return true
		}
		if sig.Source != "" {
			if trusted, err := st.IsTrusted(ctx, sig.Source, sig.Fingerprint); err == nil && trusted {
				return true
			}
		}
	}
	if sig.RawData != nil {
		for _, k := range []string{"ip", "remote_ip", "src_ip", "attacker_ip"} {
			if rawIP, ok := sig.RawData[k].(string); ok {
				if ip := strings.TrimSpace(rawIP); ip != "" {
					if trusted, err := st.IsTrusted(ctx, "ip", ip); err == nil && trusted {
						return true
					}
				}
			}
		}
	}
	return false
}

// ingestSignal persists signals as incidents and dispatches eligible items to the bounded triage pool.
func (a *App) ingestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) {
	if checkLocalDeploy {
		if ShouldSuppressInDeployPhase(a.deployPhaseForNode(sig.NodeID), sig) {
			return
		}
	} else {
		if ShouldSuppressInDeployPhase(a.remoteWorkPhase(sig.NodeID), sig) {
			return
		}
		if isSignalTrusted(sCtx, a.sub.Store, sig) {
			return
		}
	}
	if sig.Source == "vulns" {
		handledByAssess := false
		if a.sub.Store != nil && a.sub.Vulns != nil && (sig.NodeID == "" || sig.NodeID == a.localNodeName()) {
			findings := a.sub.Vulns.LatestVulns()
			for _, f := range findings {
				fc := f
				if err := a.sub.Store.UpsertVuln(sCtx, &fc); err != nil {
					slog.Warn("upsert vuln failed", "vuln", fc.ID, "cve", fc.CVE, "err", err)
				}
			}
			handledByAssess = a.maybeAssessVulns(sCtx, firstNonEmpty(sig.NodeID, a.localNodeName()), findings)
		} else if sig.NodeID != "" && sig.NodeID != a.localNodeName() && a.sub.Store != nil {
			if findings, err := a.sub.Store.ListVulns(sCtx, sig.NodeID, core.VulnStatusOpen); err == nil && len(findings) > 0 {
				handledByAssess = a.maybeAssessVulns(sCtx, sig.NodeID, findings)
			}
		}
		if handledByAssess {
			// AssessVulns creates and notifies its own incident; skip redundant upsert + TriageIncident.
			return
		}
	}
	inc, isNew := upsertSignalIncident(sCtx, a.sub.Store, a.sub.Redactor, sig)
	if inc == nil {
		return
	}
	if a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         time.Now().UTC(),
		})
	}
	if !isNew && !sig.ForceImmediate {
		return
	}
	if sig.Severity == core.SeverityInfo {
		return
	}
	a.triage.enqueue(inc)
}

func upsertSignalIncident(ctx context.Context, st core.Store, red *policy.Redactor, sig core.Signal) (*core.Incident, bool) {
	if st == nil {
		return nil, false
	}
	now := time.Now().UTC()
	if !sig.TS.IsZero() {
		now = sig.TS.UTC()
	}

	rawBytes, _ := json.MarshalIndent(sig.RawData, "", "  ")
	evidence := string(rawBytes)
	if red != nil {
		evidence, _ = red.Redact(evidence)
	}

	inc := &core.Incident{
		ID:          newIncidentID(),
		NodeID:      sig.NodeID,
		Source:      sig.Source,
		Title:       sig.Title,
		Severity:    sig.Severity,
		Evidence:    evidence,
		Status:      core.IncidentStatusOpen,
		Fingerprint: sig.Fingerprint,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	saved, isNew, err := st.UpsertSignalIncident(ctx, inc)
	if err != nil {
		slog.Warn("upsert signal incident failed", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		return nil, false
	}
	return saved, isNew
}

// signedEventBus wraps the shared UI EventBus for hub.Server so remote signal
// signed_events are routed to a dedicated buffered channel without ever blocking
// hub WS read loops when PostgreSQL slows down (honoring core.EventBus contract).
type signedEventBus struct {
	core.EventBus
	ctx     context.Context
	ch      chan core.SignedEvent
	dropped atomic.Uint64
}

func newSignedEventBus(ctx context.Context, inner core.EventBus, ch chan core.SignedEvent) *signedEventBus {
	return &signedEventBus{
		EventBus: inner,
		ctx:      ctx,
		ch:       ch,
	}
}

func (b *signedEventBus) Dropped() uint64 {
	return b.dropped.Load()
}

func (b *signedEventBus) Publish(ev core.BusEvent) {
	if ev.Type == "signed_event" && b.ch != nil {
		if sev, ok := extractSignedEvent(ev.Payload); ok && isRemoteSignalEvent(sev) {
			select {
			case b.ch <- sev:
			default:
				n := b.dropped.Add(1)
				if n == 1 || n%100 == 0 {
					slog.Warn("signed event queue full; dropping remote signal to keep hub WS non-blocking",
						"node", sev.NodeID, "seq", sev.Seq, "event_type", sev.EventType, "dropped", n)
				}
			}
		}
	}
	if b.EventBus != nil {
		b.EventBus.Publish(ev)
	}
}

func extractSignedEvent(payload any) (core.SignedEvent, bool) {
	switch p := payload.(type) {
	case core.SignedEvent:
		return p, true
	case *core.SignedEvent:
		if p == nil {
			return core.SignedEvent{}, false
		}
		return *p, true
	default:
		return core.SignedEvent{}, false
	}
}

func isRemoteSignalEvent(ev core.SignedEvent) bool {
	if strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY") {
		// hub.Server already emits a critical incident and triggers OnMayday.
		return false
	}
	return strings.HasPrefix(ev.EventType, "signal:")
}

func processSignedEvent(ctx context.Context, ev core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	if !isRemoteSignalEvent(ev) {
		return
	}
	var sig core.Signal
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &sig); err != nil {
		slog.Debug("unmarshal remote signed signal failed", "node", ev.NodeID, "seq", ev.Seq, "err", err)
		return
	}
	sig.NodeID = ev.NodeID
	if sig.Source == "" {
		sig.Source = strings.TrimPrefix(ev.EventType, "signal:")
	}
	if sig.Severity == "" {
		sig.Severity = core.SeverityWarn
	}
	if sig.TS.IsZero() {
		sig.TS = ev.TS
	}
	if sig.Title == "" {
		sig.Title = fmt.Sprintf("Remote event %s (seq=%d)", ev.EventType, ev.Seq)
	}
	ingest(ctx, sig, false)
}

func signedEventQueueLoop(ctx context.Context, ch <-chan core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	if ch == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			processSignedEvent(ctx, ev, ingest)
		}
	}
}

func signedEventLoop(ctx context.Context, eventBus core.EventBus, ingest func(context.Context, core.Signal, bool)) {
	if eventBus == nil {
		return
	}
	ch, unsub := eventBus.Subscribe(128)
	defer unsub()
	for {
		select {
		case <-ctx.Done():
			return
		case busEv, ok := <-ch:
			if !ok {
				return
			}
			if busEv.Type != "signed_event" {
				continue
			}
			ev, ok := extractSignedEvent(busEv.Payload)
			if !ok {
				continue
			}
			processSignedEvent(ctx, ev, ingest)
		}
	}
}

func persistMetricsLoop(ctx context.Context, col *collector.SurvivalCollector, st core.Store) {
	if col == nil || st == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m := col.Latest()
			if !m.Timestamp.IsZero() {
				_ = st.SaveMetrics(ctx, &m)
			}
		}
	}
}

func parseOwnerSSHLine(line string) (user, fingerprint string) {
	fields := strings.Fields(line)
	for i := 0; i < len(fields); i++ {
		if fields[i] == "for" && i+1 < len(fields) && user == "" {
			if fields[i+1] == "invalid" && i+3 < len(fields) && fields[i+2] == "user" {
				user = fields[i+3]
			} else {
				user = fields[i+1]
			}
		}
		if strings.HasPrefix(fields[i], "SHA256:") && fingerprint == "" {
			fingerprint = fields[i]
		}
	}
	if user == "" {
		user = "unknown"
	}
	return user, fingerprint
}

// telemetrySender abstracts NodeClient.SendTelemetry for periodic remote node
// telemetry push (services/ports snapshot, survival metrics, and vulnerability findings).
type telemetrySender interface {
	SendTelemetry(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) error
}

// qualifyingVulnsForAssess filters open vulnerability findings that warrant AI assessment
// (CISA KEV, high/critical CVSS >= 7.0, or network-exposed services).
func qualifyingVulnsForAssess(findings []core.VulnFinding) []core.VulnFinding {
	var out []core.VulnFinding
	for _, f := range findings {
		if f.Status != "" && f.Status != core.VulnStatusOpen {
			continue
		}
		if f.KEV || f.CVSS >= 7.0 || f.Exposed {
			out = append(out, f)
		}
	}
	return out
}

func vulnDigest(findings []core.VulnFinding) string {
	keys := make([]string, 0, len(findings))
	for _, f := range findings {
		keys = append(keys, fmt.Sprintf("%s:%s:%s:%v:%.1f:%v", f.ID, f.CVE, f.Pkg, f.KEV, f.CVSS, f.Exposed))
	}
	sort.Strings(keys)
	return strings.Join(keys, "|")
}

// maybeAssessVulns dispatches an asynchronous AI AssessVulns run when findings include
// high/critical/KEV/exposed vulnerabilities and LLM + budget are available.
// It returns true when AssessVulns handled (or already assessed) the finding set.
func (a *App) maybeAssessVulns(ctx context.Context, nodeID string, findings []core.VulnFinding) bool {
	qualifying := qualifyingVulnsForAssess(findings)
	if len(qualifying) == 0 {
		return false
	}
	eng := a.activeEngine()
	if eng == nil || eng.IsPaused() || !a.hasLLMKey() {
		return false
	}
	if a.router != nil {
		st := a.router.Status(ctx)
		if st.DailyBudgetUSD > 0 && st.TodaySpendUSD >= st.DailyBudgetUSD {
			slog.Debug("skipping AssessVulns: daily LLM budget exhausted", "node", nodeID, "spend", st.TodaySpendUSD, "budget", st.DailyBudgetUSD)
			return false
		}
	}

	if nodeID == "" {
		nodeID = a.localNodeName()
	}
	digest := vulnDigest(qualifying)
	a.vulnAssessMu.Lock()
	if a.vulnAssessSeen == nil {
		a.vulnAssessSeen = make(map[string]string)
	}
	if a.vulnAssessSeen[nodeID] == digest {
		a.vulnAssessMu.Unlock()
		return true
	}
	a.vulnAssessSeen[nodeID] = digest
	a.vulnAssessMu.Unlock()

	copied := make([]core.VulnFinding, len(qualifying))
	copy(copied, qualifying)

	a.vulnAssessWG.Add(1)
	go func() {
		defer a.vulnAssessWG.Done()
		aCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		inc, err := eng.AssessVulns(aCtx, nodeID, copied)
		if err != nil {
			if !errors.Is(err, agent.ErrPaused) {
				slog.Warn("vuln assessment failed", "node", nodeID, "count", len(copied), "err", err)
			}
			// Clear digest on failure so a future scan can retry.
			a.vulnAssessMu.Lock()
			if a.vulnAssessSeen[nodeID] == digest {
				delete(a.vulnAssessSeen, nodeID)
			}
			a.vulnAssessMu.Unlock()
			return
		}
		if inc != nil && a.notifierFn != nil {
			nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer nCancel()
			a.notifierFn(nCtx, inc)
		}
	}()
	return true
}

// handleNodeTelemetry persists remote node snapshots, survival metrics, and vulnerability
// findings delivered from enrolled nodes, publishing updates and triggering AssessVulns.
func (a *App) handleNodeTelemetry(ctx context.Context, nodeID string, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) {
	if a.sub == nil || a.sub.Store == nil {
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if snap != nil {
		cp := *snap
		if cp.NodeID == "" {
			cp.NodeID = nodeID
		}
		if cp.NodeID != "" {
			if err := a.sub.Store.SaveNodeSnapshot(ctx, &cp); err != nil {
				slog.Warn("save remote node snapshot failed", "node", cp.NodeID, "err", err)
			}
		}
	}
	if metrics != nil {
		mc := *metrics
		if mc.NodeID == "" {
			mc.NodeID = nodeID
		}
		if err := a.sub.Store.SaveMetrics(ctx, &mc); err != nil {
			slog.Warn("save remote node metrics failed", "node", mc.NodeID, "err", err)
		}
	}
	if len(vulns) > 0 {
		normalized := make([]core.VulnFinding, 0, len(vulns))
		for _, v := range vulns {
			vc := v
			if vc.NodeID == "" {
				vc.NodeID = nodeID
			}
			if err := a.sub.Store.UpsertVuln(ctx, &vc); err != nil {
				slog.Warn("upsert remote vuln failed", "node", vc.NodeID, "cve", vc.CVE, "err", err)
			}
			normalized = append(normalized, vc)
		}
		a.maybeAssessVulns(ctx, nodeID, normalized)
	}
	if a.sub.Bus != nil && nodeID != "" {
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "node_telemetry",
			NodeID: nodeID,
			TS:     time.Now().UTC(),
		})
	}
}

// retentionLoop prunes expired metrics, agent steps, LLM usage, and closed incidents
// after initialDelay on startup and every interval thereafter (default 1m / 24h).
func retentionLoop(ctx context.Context, st core.Store, policy core.RetentionPolicy, initialDelay, interval time.Duration) {
	if st == nil {
		return
	}
	if policy.MetricsDays <= 0 && policy.AgentStepsDays <= 0 && policy.LLMUsageDays <= 0 && policy.ResolvedIncidentsDays <= 0 {
		return
	}
	if initialDelay <= 0 {
		initialDelay = time.Minute
	}
	if interval <= 0 {
		interval = 24 * time.Hour
	}

	runOnce := func() {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		stats, err := st.PruneOldData(rCtx, policy)
		if err != nil {
			slog.Warn("database retention prune failed", "err", err)
			return
		}
		if stats.Total() > 0 {
			slog.Info("database retention prune completed",
				"metrics", stats.Metrics,
				"agent_steps", stats.AgentSteps,
				"llm_usage", stats.LLMUsage,
				"resolved_incidents", stats.ResolvedIncidents,
			)
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		runOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

// telemetrySyncLoop runs on RoleNode to periodically push services/ports snapshots,
// survival metrics, and vulnerability findings to the Hub.
func telemetrySyncLoop(ctx context.Context, nodeID string, sender telemetrySender, sub *Subsystems, initialDelay, interval time.Duration) {
	if sender == nil || sub == nil {
		return
	}
	if initialDelay <= 0 {
		initialDelay = 5 * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}

	pushOnce := func() {
		now := time.Now().UTC()
		snap := &core.NodeSnapshot{
			NodeID:      nodeID,
			CollectedAt: now,
		}
		if sub.Services != nil {
			snap.Services = sub.Services.LatestServices()
		}
		if sub.Exposure != nil {
			snap.Ports = sub.Exposure.LatestPorts()
		}
		var metrics *core.SurvivalMetrics
		if sub.Survival != nil {
			if m := sub.Survival.Latest(); !m.Timestamp.IsZero() {
				mc := m
				metrics = &mc
			}
		}
		var vulns []core.VulnFinding
		if sub.Vulns != nil {
			vulns = sub.Vulns.LatestVulns()
		}

		tCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := sender.SendTelemetry(tCtx, snap, metrics, vulns); err != nil {
			if errors.Is(err, hub.ErrNotConnected) {
				slog.Debug("node telemetry push deferred (hub disconnected)", "node", nodeID)
			} else {
				slog.Warn("node telemetry push failed", "node", nodeID, "err", err)
			}
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		pushOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pushOnce()
		}
	}
}
