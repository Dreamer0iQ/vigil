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
	defaultTier0Workers                   = 4
	defaultForceImmediateReTriageCooldown = 30 * time.Minute
	defaultSurvivalReTriageCooldown       = 24 * time.Hour
	defaultVulnAssessMinInterval          = 6 * time.Hour
	defaultVulnAssessFailBackoff          = 15 * time.Minute
	maxTriageHistoryEntries               = 4096
)

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

type vulnGenerationProvider interface {
	Generation() uint64
}

func severityLevel(s core.Severity) int {
	switch s {
	case core.SeverityInfo:
		return 1
	case core.SeverityWarn:
		return 2
	case core.SeverityHigh:
		return 3
	case core.SeverityCritical:
		return 4
	default:
		return 0
	}
}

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
	tier0InFlight            map[string]struct{}
	tier0Sem                 chan struct{}
	lastTriaged              map[string]time.Time
	reTriageCooldown         time.Duration
	survivalReTriageCooldown time.Duration
	now                      func() time.Time
	wg                       sync.WaitGroup
	tier0WG                  sync.WaitGroup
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
		tier0InFlight:            make(map[string]struct{}),
		tier0Sem:                 make(chan struct{}, defaultTier0Workers),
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

// dispatchTier0 executes deterministic Tier-0 triage asynchronously on a bounded worker
// semaphore so signal ingestion and signedEventQueueLoop never block on DB or webhook I/O.
func (p *triagePool) dispatchTier0(inc *core.Incident, fn func(*core.Incident)) bool {
	if inc == nil || fn == nil {
		return false
	}
	p.mu.Lock()
	if p.tier0Sem == nil {
		p.tier0Sem = make(chan struct{}, defaultTier0Workers)
	}
	if p.tier0InFlight == nil {
		p.tier0InFlight = make(map[string]struct{})
	}
	if inc.Fingerprint != "" {
		if _, busy := p.tier0InFlight[inc.Fingerprint]; busy {
			p.mu.Unlock()
			return false
		}
		p.tier0InFlight[inc.Fingerprint] = struct{}{}
	}
	sem := p.tier0Sem
	p.mu.Unlock()

	select {
	case sem <- struct{}{}:
	default:
		if inc.Fingerprint != "" {
			p.mu.Lock()
			delete(p.tier0InFlight, inc.Fingerprint)
			p.mu.Unlock()
		}
		slog.Warn("tier-0 triage workers saturated; dropping async deterministic triage", "incident", inc.ID, "source", inc.Source)
		return false
	}

	cp := *inc
	p.tier0WG.Add(1)
	go func() {
		defer p.tier0WG.Done()
		defer func() { <-sem }()
		defer func() {
			if cp.Fingerprint != "" {
				p.mu.Lock()
				delete(p.tier0InFlight, cp.Fingerprint)
				p.mu.Unlock()
			}
		}()
		fn(&cp)
	}()
	return true
}

func (p *triagePool) wait() {
	p.wg.Wait()
	p.tier0WG.Wait()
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
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				slog.Debug("agent triage canceled during shutdown", "incident", inc.ID, "err", err)
			} else {
				slog.Warn("agent triage failed; falling back to tier-0 deterministic triage", "incident", inc.ID, "err", err)
				if inc != nil {
					runDeterministic = true
				}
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

func isDDOSPathTraversalWithoutSuccess(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fp, "path_traversal:") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil {
		if raw, ok := obj["success_hits"]; ok {
			switch v := raw.(type) {
			case float64:
				if v > 0 {
					return false
				}
			case int:
				if v > 0 {
					return false
				}
			}
		}
	}
	return inc.Severity == core.SeverityWarn || inc.Severity == core.SeverityInfo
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
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	ip := extractTargetIP(inc)
	isCDN := ip != "" && policy.IsKnownCDNIP(ip)

	if inc.Verdict == "" {
		switch {
		case strings.Contains(lower, "rootkit") || strings.Contains(lower, "canary") || strings.Contains(lower, "tamper"):
			inc.Severity = core.SeverityCritical
			inc.Verdict = core.VerdictCompromise
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && (isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:")):
			inc.Verdict = core.VerdictMisconfig
		case strings.Contains(lower, "ddos") || strings.Contains(lower, "brute") || strings.Contains(lower, "intrusion") || strings.Contains(lower, "syn_recv") || strings.Contains(lower, "flood"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case strings.Contains(lower, "oom") || strings.Contains(lower, "down") || strings.Contains(lower, "crash") || strings.Contains(lower, "failed") || strings.Contains(lower, "restarting") || strings.HasPrefix(fpLower, "service_down:"):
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
		switch {
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && isCDN:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (source IP %s is a known CDN/proxy edge; configure real-IP headers instead of firewall-blocking)", base, ip)
		case base != "":
			inc.Summary = "[tier-0 deterministic triage] " + base
		default:
			inc.Summary = "[tier-0 deterministic triage]"
		}
	}
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicAction(inc *core.Incident) {
	if inc == nil {
		return
	}
	ip := extractTargetIP(inc)
	isCDN := ip != "" && policy.IsKnownCDNIP(ip)
	hasIP := ip != "" && !isCDN
	hasPID := extractTargetPID(inc) > 1
	hasContainer := extractTargetContainer(inc) != ""
	port, _ := extractTargetPort(inc)
	hasPort := port > 0
	_, unitErr := ExtractServiceUnit(inc)
	hasUnit := unitErr == nil

	if strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") {
		fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
		switch {
		case isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:"):
			inc.RecommendedAction = core.ActionManual
			inc.CanResolve = false
			return
		case isDDOSPathTraversalWithoutSuccess(inc):
			inc.RecommendedAction = core.ActionNone
			inc.CanResolve = false
			return
		}
	}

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
			localNode := firstNonEmpty(sig.NodeID, a.localNodeName())
			findings := a.sub.Vulns.LatestVulns()
			if err := upsertVulns(sCtx, a.sub.Store, findings); err != nil {
				slog.Warn("upsert vulns failed", "count", len(findings), "err", err)
			} else if err := reconcileNodeVulns(sCtx, a.sub.Store, localNode, findings); err != nil {
				slog.Warn("reconcile local vulns failed", "node", localNode, "err", err)
			}
			handledByAssess = a.maybeAssessVulns(sCtx, localNode, findings)
		} else if sig.NodeID != "" && sig.NodeID != a.localNodeName() && a.sub.Store != nil {
			if findings, err := a.sub.Store.ListVulns(sCtx, sig.NodeID, core.VulnStatusOpen); err == nil && len(findings) > 0 {
				handledByAssess = a.maybeAssessVulns(sCtx, sig.NodeID, findings)
			}
		}
		// Never fall through to generic TriageIncident for source=="vulns" when an LLM
		// provider is configured (even if paused, medium-only, pre-sync, or in failure backoff).
		if handledByAssess || a.hasLLMKey() {
			return
		}
	}

	// Do not persist open incidents for SeverityInfo signals (publish on bus + debug log only).
	if sig.Severity == core.SeverityInfo {
		if a.sub != nil && a.sub.Bus != nil {
			a.sub.Bus.Publish(core.BusEvent{
				Type:    "signal_info",
				NodeID:  sig.NodeID,
				Payload: sig,
				TS:      time.Now().UTC(),
			})
		}
		slog.Debug("info signal observed (not persisted as open incident)",
			"node", sig.NodeID, "source", sig.Source, "fingerprint", sig.Fingerprint, "title", sig.Title)
		return
	}

	var prevSeverity core.Severity
	if sig.Fingerprint != "" && a.sub != nil && a.sub.Store != nil {
		if existing, err := a.sub.Store.GetIncidentByFingerprint(sCtx, sig.NodeID, sig.Fingerprint); err == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			prevSeverity = existing.Severity
		}
	}

	inc, isNew := upsertSignalIncident(sCtx, a.sub.Store, a.sub.Redactor, sig)
	if inc == nil {
		return
	}
	escalated := !isNew && prevSeverity != "" && severityLevel(inc.Severity) > severityLevel(prevSeverity)
	needsRetry := !isNew && inc.Verdict == ""
	shouldTriage := isNew || sig.ForceImmediate || escalated || needsRetry
	isDDOSWarn := sig.Source == "ddos_logs" && inc.Severity == core.SeverityWarn

	if !(isDDOSWarn && shouldTriage) && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         time.Now().UTC(),
		})
	}
	if !shouldTriage {
		return
	}
	if isDDOSWarn {
		tier0Ctx := context.WithoutCancel(sCtx)
		if a.triage != nil {
			a.triage.dispatchTier0(inc, func(cp *core.Incident) {
				a.triageDeterministic(tier0Ctx, cp)
			})
		} else {
			a.triageDeterministic(tier0Ctx, inc)
		}
		return
	}
	a.triage.enqueueWithCooldown(inc, isNew || escalated)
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

func reconcileNodeVulns(ctx context.Context, st core.Store, nodeID string, findings []core.VulnFinding) error {
	if st == nil || strings.TrimSpace(nodeID) == "" || len(findings) == 0 {
		return nil
	}
	reconciler, ok := st.(vulnReconciler)
	if !ok {
		return nil
	}
	activeIDs := make([]string, 0, len(findings))
	for _, f := range findings {
		if f.ID != "" {
			activeIDs = append(activeIDs, f.ID)
		}
	}
	if len(activeIDs) == 0 {
		return nil
	}
	_, err := reconciler.ReconcileNodeVulns(ctx, nodeID, activeIDs)
	return err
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
		if errors.Is(err, context.Canceled) {
			slog.Debug("upsert signal incident canceled during shutdown", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		} else {
			slog.Warn("upsert signal incident failed", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		}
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
	ticker := time.NewTicker(60 * time.Second)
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

func vulnCVSSBucket(cvss float64) string {
	switch {
	case cvss >= 9.0:
		return "crit"
	case cvss >= 7.0:
		return "high"
	case cvss >= 4.0:
		return "med"
	default:
		return "low"
	}
}

func vulnAssessKey(f core.VulnFinding) string {
	return fmt.Sprintf("%s|%s|%t|%t|%s", f.CVE, f.Pkg, f.KEV, f.Exposed, vulnCVSSBucket(f.CVSS))
}

// maybeAssessVulns dispatches an asynchronous AssessVulns run when findings include
// new high/critical/KEV/exposed vulnerabilities (or CVSS tier upgrades) and an LLM provider
// is configured. Already-assessed subsets are suppressed, per-node concurrent runs are serialized
// via inFlight, failures enforce a 15m backoff before retry, and non-urgent new findings respect
// a minimum interval (default 6h) while new KEV or CVSS>=9.0 findings bypass the cooldown immediately.
// Daily budget exhaustion is NOT pre-skipped so AssessVulns can execute its
// KEV/reachability-aware deterministic fallback instead of falling back to generic triage.
// It returns true when AssessVulns handled (or already assessed/deferred) the finding set.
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

	nowFn := func() time.Time {
		if a.vulnAssessNow != nil {
			return a.vulnAssessNow().UTC()
		}
		return time.Now().UTC()
	}

	a.vulnAssessMu.Lock()
	if a.vulnAssessState == nil {
		a.vulnAssessState = make(map[string]*vulnAssessNodeState)
	}
	now := nowFn()
	minInterval := a.vulnAssessMinInterval
	if minInterval <= 0 {
		minInterval = defaultVulnAssessMinInterval
	}
	failBackoff := a.vulnAssessFailBackoff
	if failBackoff <= 0 {
		failBackoff = defaultVulnAssessFailBackoff
	}

	st := a.vulnAssessState[nodeID]
	if st != nil {
		if st.inFlight {
			a.vulnAssessMu.Unlock()
			return true
		}
		if !st.failedUntil.IsZero() && now.Before(st.failedUntil) {
			a.vulnAssessMu.Unlock()
			return true
		}
	}

	hasNew := false
	hasUrgentNew := false
	for _, f := range qualifying {
		key := vulnAssessKey(f)
		if st == nil || len(st.seenKeys) == 0 {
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
	if st != nil && len(st.seenKeys) > 0 {
		if !hasNew {
			a.vulnAssessMu.Unlock()
			return true
		}
		if !hasUrgentNew && minInterval > 0 && !st.lastAssessed.IsZero() && now.Sub(st.lastAssessed) < minInterval {
			a.vulnAssessMu.Unlock()
			return true
		}
	}

	var prevSeen map[string]struct{}
	var prevLast time.Time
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
		st.seenKeys[vulnAssessKey(f)] = struct{}{}
	}
	st.lastAssessed = now
	st.inFlight = true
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
			if errors.Is(err, context.Canceled) {
				slog.Debug("vuln assessment canceled during shutdown", "node", nodeID, "count", len(copied), "err", err)
			} else if !errors.Is(err, agent.ErrPaused) {
				slog.Warn("vuln assessment failed", "node", nodeID, "count", len(copied), "err", err)
			}
			// Restore prior state on failure and enforce backoff so timeouts/429s do not retry storm.
			a.vulnAssessMu.Lock()
			if cur := a.vulnAssessState[nodeID]; cur != nil {
				cur.inFlight = false
				if prevSeen != nil {
					cur.seenKeys = prevSeen
				} else {
					cur.seenKeys = make(map[string]struct{})
				}
				cur.lastAssessed = prevLast
				if !errors.Is(err, agent.ErrPaused) && !errors.Is(err, context.Canceled) {
					cur.failedUntil = nowFn().Add(failBackoff)
				}
			}
			a.vulnAssessMu.Unlock()
			return
		}

		a.vulnAssessMu.Lock()
		if cur := a.vulnAssessState[nodeID]; cur != nil {
			cur.inFlight = false
			cur.failedUntil = time.Time{}
		}
		a.vulnAssessMu.Unlock()

		// Auto-close any legacy hashed/summary vuln incidents superseded by this assessment.
		if a.sub != nil && a.sub.Store != nil {
			if resolver, ok := a.sub.Store.(incidentLifecycleStore); ok {
				rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_, _ = resolver.ResolveIncidentsByFingerprint(rCtx, nodeID, "vuln:"+nodeID+":summary:")
				rCancel()
			}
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
	lastGen    uint64
	hasGen     bool
}

func (t *vulnSyncTracker) shouldSkipGeneration(gen uint64, now time.Time) bool {
	return t.hasGen && gen == t.lastGen && now.Sub(t.lastSentAt) < telemetryVulnsRefreshInterval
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

func (t *vulnSyncTracker) markSentGeneration(digest string, gen uint64, now time.Time) {
	t.markSent(digest, now)
	if digest != "" {
		t.lastGen = gen
		t.hasGen = true
	}
}

// telemetrySyncLoop runs on RoleNode to periodically push services/ports snapshots,
// survival metrics, and vulnerability findings to the Hub. Unchanged vulnerability
// lists are skipped between 30-minute refresh windows (using VulnsCollector.Generation()
// to avoid copying/hashing large finding slices every tick); failures automatically retry.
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
			vulnGen   uint64
			hasGen    bool
		)
		if sub.Vulns != nil {
			if gp, ok := any(sub.Vulns).(vulnGenerationProvider); ok {
				vulnGen = gp.Generation()
				hasGen = true
				if !tracker.shouldSkipGeneration(vulnGen, now) {
					sendVulns, digest = tracker.selectVulns(sub.Vulns.LatestVulns(), now)
				}
			} else {
				sendVulns, digest = tracker.selectVulns(sub.Vulns.LatestVulns(), now)
			}
		}

		timeout := telemetrySendTimeout
		if len(sendVulns) > 0 {
			timeout = telemetryVulnsSendTimeout
		}
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := sender.SendTelemetry(tCtx, snap, metrics, sendVulns); err != nil {
			if errors.Is(err, hub.ErrNotConnected) || errors.Is(err, context.Canceled) {
				slog.Debug("node telemetry push deferred (hub disconnected)", "node", nodeID)
			} else {
				slog.Warn("node telemetry push failed", "node", nodeID, "err", err)
			}
			return
		}
		if len(sendVulns) > 0 {
			if hasGen {
				tracker.markSentGeneration(digest, vulnGen, now)
			} else {
				tracker.markSent(digest, now)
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
