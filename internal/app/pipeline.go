package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
)

const (
	defaultTriageWorkers                  = 2
	defaultTriageBufSize                  = 32
	defaultForceImmediateReTriageCooldown = 30 * time.Minute
	defaultSurvivalReTriageCooldown       = 24 * time.Hour
	defaultVulnAssessMinInterval          = 6 * time.Hour
	maxTriageHistoryEntries               = 4096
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

// triagePool bounds concurrent AI incident triage, deduplicates in-flight fingerprints,
// and applies a cooldown to repeated (!isNew) ForceImmediate re-triage requests.
type triagePool struct {
	workers                  int
	ch                       chan *core.Incident
	mu                       sync.Mutex
	inFlight                 map[string]struct{}
	lastTriaged              map[string]time.Time
	reTriageCooldown         time.Duration
	survivalReTriageCooldown time.Duration
	now                      func() time.Time
	wg                       sync.WaitGroup
}

func newTriagePool(workers, bufSize int) *triagePool {
	if workers <= 0 {
		workers = defaultTriageWorkers
	}
	if bufSize <= 0 {
		bufSize = defaultTriageBufSize
	}
	return &triagePool{
		workers:                  workers,
		ch:                       make(chan *core.Incident, bufSize),
		inFlight:                 make(map[string]struct{}),
		lastTriaged:              make(map[string]time.Time),
		reTriageCooldown:         defaultForceImmediateReTriageCooldown,
		survivalReTriageCooldown: defaultSurvivalReTriageCooldown,
		now:                      func() time.Time { return time.Now().UTC() },
	}
}

func (p *triagePool) cooldownForIncident(inc *core.Incident) time.Duration {
	if inc != nil && inc.Source == "survival" && p.survivalReTriageCooldown > 0 {
		return p.survivalReTriageCooldown
	}
	return p.reTriageCooldown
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
	return p.enqueueWithCooldown(inc, true)
}

func (p *triagePool) enqueueWithCooldown(inc *core.Incident, isNew bool) bool {
	if inc == nil {
		return false
	}
	var prevTS time.Time
	var hadPrev bool
	if inc.Fingerprint != "" {
		now := p.now()
		cd := p.cooldownForIncident(inc)
		maxCD := p.reTriageCooldown
		if p.survivalReTriageCooldown > maxCD {
			maxCD = p.survivalReTriageCooldown
		}
		p.mu.Lock()
		if p.lastTriaged == nil {
			p.lastTriaged = make(map[string]time.Time)
		}
		if _, busy := p.inFlight[inc.Fingerprint]; busy {
			p.mu.Unlock()
			return false
		}
		if !isNew && cd > 0 {
			if prev, ok := p.lastTriaged[inc.Fingerprint]; ok && now.Sub(prev) < cd {
				p.mu.Unlock()
				return false
			}
		}
		if len(p.lastTriaged) >= maxTriageHistoryEntries {
			for k, ts := range p.lastTriaged {
				if maxCD <= 0 || now.Sub(ts) >= maxCD {
					delete(p.lastTriaged, k)
				}
			}
		}
		prevTS, hadPrev = p.lastTriaged[inc.Fingerprint]
		p.inFlight[inc.Fingerprint] = struct{}{}
		p.lastTriaged[inc.Fingerprint] = now
		p.mu.Unlock()
	}
	select {
	case p.ch <- inc:
		return true
	default:
		if inc.Fingerprint != "" {
			p.mu.Lock()
			delete(p.inFlight, inc.Fingerprint)
			if hadPrev {
				p.lastTriaged[inc.Fingerprint] = prevTS
			} else {
				delete(p.lastTriaged, inc.Fingerprint)
			}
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

// isKeylessLocalLLM reports whether preset or baseURL targets a local OpenAI-compatible
// inference server (Ollama, vLLM, LM Studio, or loopback base_url) that runs without an API key.
func isKeylessLocalLLM(preset, baseURL string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	}
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.Trim(strings.ToLower(strings.TrimSpace(u.Hostname())), "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isLLMProviderConfigured(cfg config.ProviderConfig) bool {
	if strings.TrimSpace(cfg.APIKey) != "" {
		return true
	}
	return isKeylessLocalLLM(cfg.Preset, cfg.BaseURL)
}

func (a *App) hasLLMKey() bool {
	a.cfgMu.RLock()
	configured := a.cfg != nil && isLLMProviderConfigured(a.cfg.Provider)
	a.cfgMu.RUnlock()
	return configured
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	timeout := a.triageTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runDeterministic := false
	eng := a.activeEngine()
	if eng != nil && a.hasLLMKey() && !eng.IsPaused() {
		if triaged, err := eng.TriageIncident(tCtx, inc); err == nil && triaged != nil {
			inc = triaged
			if isTier0BudgetFallback(inc) {
				prevAction, prevCanResolve := inc.RecommendedAction, inc.CanResolve
				if inc.RecommendedAction == "" || inc.RecommendedAction == core.ActionNone || inc.RecommendedAction == core.ActionManual {
					applyDeterministicAction(inc)
				}
				if inc.RecommendedAction != prevAction || inc.CanResolve != prevCanResolve {
					runDeterministic = true
				}
			}
		} else if err != nil && !errors.Is(err, agent.ErrPaused) {
			slog.Warn("agent triage failed; falling back to tier-0 deterministic triage", "incident", inc.ID, "err", err)
			if inc != nil && !errors.Is(ctx.Err(), context.Canceled) {
				runDeterministic = true
			}
		}
	} else if !a.hasLLMKey() && inc != nil {
		runDeterministic = true
	}

	if runDeterministic && inc != nil {
		applyDeterministicTriage(inc)
		if a.sub != nil && a.sub.Store != nil {
			sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := a.sub.Store.SaveIncident(sCtx, inc); err != nil {
				slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
			}
			sCancel()
		}
		if a.sub != nil && a.sub.Bus != nil {
			a.sub.Bus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
	}
	if a.notifierFn != nil {
		// Detach from expired triage context so operator alerts are never dropped on timeout.
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		a.notifierFn(nCtx, inc)
	}
}

func isTier0BudgetFallback(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	return strings.Contains(inc.Summary, "[tier-0 fallback:")
}

// applyDeterministicTriage populates Verdict, Severity, RecommendedAction, CanResolve,
// RiskLevel, and Summary when operating in pure Tier-0 mode (no LLM provider configured)
// or when LLM triage fails due to provider errors or budget exhaustion, so Telegram
// renders actionable Resolve/Contain buttons and Tier-0 handlers can execute.
func applyDeterministicTriage(inc *core.Incident) {
	if inc == nil {
		return
	}
	lower := strings.ToLower(inc.Title + " " + inc.Source + " " + inc.Evidence)
	if inc.Verdict == "" {
		switch {
		case strings.Contains(lower, "rootkit") || strings.Contains(lower, "canary") || strings.Contains(lower, "tamper"):
			inc.Severity = core.SeverityCritical
			inc.Verdict = core.VerdictCompromise
		case strings.Contains(lower, "ddos") || strings.Contains(lower, "brute") || strings.Contains(lower, "intrusion") || strings.Contains(lower, "syn_recv") || strings.Contains(lower, "flood"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case strings.Contains(lower, "oom") || strings.Contains(lower, "down") || strings.Contains(lower, "crash") || strings.Contains(lower, "failed") || strings.Contains(lower, "restarting") || strings.HasPrefix(strings.ToLower(inc.Fingerprint), "service_down:"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictOutage
		case strings.Contains(lower, "cve-") || strings.Contains(lower, "vuln"):
			inc.Verdict = core.VerdictVulnRisk
		default:
			inc.Verdict = core.VerdictMisconfig
		}
	}
	if inc.Severity == "" {
		inc.Severity = core.SeverityWarn
	}

	if inc.RecommendedAction == "" || inc.RecommendedAction == core.ActionNone {
		applyDeterministicAction(inc)
	}
	if inc.RiskLevel == "" {
		inc.RiskLevel = deterministicRiskFromSeverity(inc.Severity)
	}
	if strings.TrimSpace(inc.Summary) == "" {
		base := strings.TrimSpace(inc.Title)
		if base != "" {
			inc.Summary = "[tier-0 deterministic triage] " + base
		} else {
			inc.Summary = "[tier-0 deterministic triage]"
		}
	}
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicAction(inc *core.Incident) {
	if inc == nil {
		return
	}
	hasIP := extractTargetIP(inc) != ""
	hasPID := extractTargetPID(inc) > 1
	hasContainer := extractTargetContainer(inc) != ""
	port, _ := extractTargetPort(inc)
	hasPort := port > 0
	_, unitErr := ExtractServiceUnit(inc)
	hasUnit := unitErr == nil

	switch inc.Verdict {
	case core.VerdictCompromise, core.VerdictAttack:
		if hasIP || hasPID || hasContainer || hasUnit || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	case core.VerdictOutage:
		if hasContainer || hasUnit {
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		} else if hasIP || hasPID || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	default:
		switch {
		case strings.EqualFold(strings.TrimSpace(inc.Source), "services") && (hasContainer || hasUnit):
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		case hasIP || (hasPort && isExposureOrPortIncident(inc)):
			inc.RecommendedAction = core.ActionContain
		default:
			inc.RecommendedAction = core.ActionManual
		}
	}
}

func deterministicRiskFromSeverity(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical, core.SeverityHigh:
		return "high"
	case core.SeverityWarn:
		return "medium"
	default:
		return "low"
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
		for _, k := range []string{"ip", "source_ip", "remote_ip", "src_ip", "attacker_ip"} {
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
			if err := upsertVulns(sCtx, a.sub.Store, findings); err != nil {
				slog.Warn("upsert vulns failed", "count", len(findings), "err", err)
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
	if sig.Source == "ddos_logs" && sig.Severity == core.SeverityWarn {
		a.triageDeterministic(sCtx, inc)
		return
	}
	a.triage.enqueueWithCooldown(inc, isNew)
}

func (a *App) triageDeterministic(ctx context.Context, inc *core.Incident) {
	if inc == nil {
		return
	}
	applyDeterministicTriage(inc)
	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := a.sub.Store.SaveIncident(sCtx, inc); err != nil {
			slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
		}
		sCancel()
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	if a.notifierFn != nil {
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		a.notifierFn(nCtx, inc)
	}
}

func upsertVulns(ctx context.Context, st core.Store, findings []core.VulnFinding) error {
	if st == nil || len(findings) == 0 {
		return nil
	}
	return st.UpsertVulnsBatch(ctx, findings)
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
	ch      chan core.SignedEvent
	dropped atomic.Uint64
}

func newSignedEventBus(inner core.EventBus, ch chan core.SignedEvent) *signedEventBus {
	return &signedEventBus{
		EventBus: inner,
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

func vulnAssessKey(f core.VulnFinding) string {
	return fmt.Sprintf("%s|%s|%t|%t", f.CVE, f.Pkg, f.KEV, f.Exposed)
}

// maybeAssessVulns dispatches an asynchronous AssessVulns run when findings include
// new high/critical/KEV/exposed vulnerabilities and an LLM provider is configured.
// Already-assessed subsets (e.g. OSV enrichment oscillating between 254 and 339 findings)
// are suppressed, and non-urgent new findings respect a minimum interval (default 6h)
// while new KEV or CVSS>=9.0 findings bypass the cooldown immediately.
// Daily budget exhaustion is NOT pre-skipped so AssessVulns can execute its
// KEV/reachability-aware deterministic fallback instead of falling back to generic triage.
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

	if nodeID == "" {
		nodeID = a.localNodeName()
	}

	a.vulnAssessMu.Lock()
	if a.vulnAssessState == nil {
		a.vulnAssessState = make(map[string]*vulnAssessNodeState)
	}
	now := time.Now().UTC()
	if a.vulnAssessNow != nil {
		now = a.vulnAssessNow().UTC()
	}
	minInterval := a.vulnAssessMinInterval
	if minInterval <= 0 {
		minInterval = defaultVulnAssessMinInterval
	}

	st := a.vulnAssessState[nodeID]
	hasNew := false
	hasUrgentNew := false
	for _, f := range qualifying {
		key := vulnAssessKey(f)
		if st == nil {
			hasNew = true
			if f.KEV || f.CVSS >= 9.0 {
				hasUrgentNew = true
			}
			continue
		}
		if _, seen := st.seenKeys[key]; !seen {
			hasNew = true
			if f.KEV || f.CVSS >= 9.0 {
				hasUrgentNew = true
			}
		}
	}
	if st != nil {
		if !hasNew {
			a.vulnAssessMu.Unlock()
			return true
		}
		if !hasUrgentNew && minInterval > 0 && now.Sub(st.lastAssessed) < minInterval {
			a.vulnAssessMu.Unlock()
			return true
		}
	}

	hadPrev := st != nil
	var prevSeen map[string]struct{}
	var prevLast time.Time
	addedKeys := make([]string, 0, len(qualifying))
	if st != nil {
		prevLast = st.lastAssessed
		prevSeen = make(map[string]struct{}, len(st.seenKeys))
		for k := range st.seenKeys {
			prevSeen[k] = struct{}{}
		}
	} else {
		st = &vulnAssessNodeState{
			seenKeys: make(map[string]struct{}, len(qualifying)),
		}
		a.vulnAssessState[nodeID] = st
	}
	for _, f := range qualifying {
		key := vulnAssessKey(f)
		if _, exists := st.seenKeys[key]; !exists {
			st.seenKeys[key] = struct{}{}
			addedKeys = append(addedKeys, key)
		}
	}
	st.lastAssessed = now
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
			// Restore prior state on failure so a future scan can retry.
			a.vulnAssessMu.Lock()
			cur := a.vulnAssessState[nodeID]
			if cur != nil {
				if !hadPrev && cur.lastAssessed.Equal(now) {
					delete(a.vulnAssessState, nodeID)
				} else if cur.lastAssessed.Equal(now) {
					cur.seenKeys = prevSeen
					cur.lastAssessed = prevLast
				} else {
					for _, k := range addedKeys {
						if _, existed := prevSeen[k]; !existed {
							delete(cur.seenKeys, k)
						}
					}
				}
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

// retentionLoop prunes expired metrics, agent steps, LLM usage, closed/muted incidents,
// and expired trust rules after initialDelay on startup and every interval thereafter
// (default 1m / 24h).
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
				"expired_trust_rules", stats.ExpiredTrustRules,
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

const (
	telemetryVulnsRefreshInterval = 30 * time.Minute
	telemetrySendTimeout          = 10 * time.Second
	telemetryVulnsSendTimeout     = 30 * time.Second
)

func vulnFindingsDigest(vulns []core.VulnFinding) string {
	if len(vulns) == 0 {
		return ""
	}
	keys := make([]string, len(vulns))
	for i, v := range vulns {
		keys[i] = fmt.Sprintf("%s|%s|%s|%s|%t|%s|%t|%t|%.1f|%s",
			v.ID, v.Pkg, v.Version, v.PatchVersion, v.PatchAvailable, v.Status, v.KEV, v.Exposed, v.CVSS, v.Service)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

type vulnSyncTracker struct {
	lastDigest string
	lastSentAt time.Time
}

func (t *vulnSyncTracker) selectVulns(vulns []core.VulnFinding, now time.Time) (send []core.VulnFinding, digest string) {
	if len(vulns) == 0 {
		return nil, ""
	}
	digest = vulnFindingsDigest(vulns)
	if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
		return vulns, digest
	}
	return nil, digest
}

func (t *vulnSyncTracker) markSent(digest string, now time.Time) {
	if digest == "" {
		return
	}
	t.lastDigest = digest
	t.lastSentAt = now
}

// telemetrySyncLoop runs on RoleNode to periodically push services/ports snapshots,
// survival metrics, and vulnerability findings to the Hub. Unchanged vulnerability
// lists are skipped between 30-minute refresh windows to avoid redundant multi-chunk
// WAN transfers and unnecessary Hub DB writes; failures automatically retry on the next tick.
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

	var tracker vulnSyncTracker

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
		var (
			sendVulns []core.VulnFinding
			digest    string
		)
		if sub.Vulns != nil {
			sendVulns, digest = tracker.selectVulns(sub.Vulns.LatestVulns(), now)
		}

		timeout := telemetrySendTimeout
		if len(sendVulns) > 0 {
			timeout = telemetryVulnsSendTimeout
		}
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := sender.SendTelemetry(tCtx, snap, metrics, sendVulns); err != nil {
			if errors.Is(err, hub.ErrNotConnected) {
				slog.Debug("node telemetry push deferred (hub disconnected)", "node", nodeID)
			} else {
				slog.Warn("node telemetry push failed", "node", nodeID, "err", err)
			}
			return
		}
		if len(sendVulns) > 0 {
			tracker.markSent(digest, now)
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
