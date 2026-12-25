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
	"net/netip"
	"net/url"
	"regexp"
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
	"vigil/internal/web"
)

const (
	defaultTriageWorkers                  = 2
	defaultTriageBufSize                  = 32
	defaultTier0Workers                   = 4
	defaultEmergencyWorkers               = 16
	defaultForceImmediateReTriageCooldown = 30 * time.Minute
	defaultSurvivalReTriageCooldown       = 24 * time.Hour
	defaultVulnAssessMinInterval          = 6 * time.Hour
	defaultVulnAssessFailBackoff          = 15 * time.Minute
	maxTriageHistoryEntries               = 4096
	defaultPerIPDDOSLLMNodeLimit          = 3
	defaultPerIPDDOSLLMGlobalLimit        = 6
	defaultPerIPDDOSLLMWindow             = 10 * time.Minute
	maxPerIPDDOSRateNodes                 = 1024
)

var reOOMTitle = regexp.MustCompile(`(?i)\boom\b`)

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

type vulnGenerationProvider interface {
	Generation() uint64
}

type vulnScanCompletenessProvider interface {
	LastScanComplete() bool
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
// inside a deploy/settling window. Critical, compromise, canary, tamper, and
// persistence signals are never suppressed.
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
	for _, needle := range []string{"canary", "tamper", "compromise", "log_truncat", "log_integrity", "identity", "persistence"} {
		if strings.Contains(src, needle) || strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return false
		}
	}
	return true
}

func triageIncidentKey(inc *core.Incident) string {
	if inc == nil || inc.Fingerprint == "" {
		return ""
	}
	return inc.NodeID + "\x00" + inc.Fingerprint
}

type enqueueResult int

const (
	enqueueAccepted enqueueResult = iota
	enqueueDeduped
	enqueueQueueFull
)

// triagePool bounds concurrent AI incident triage, deduplicates in-flight
// (nodeID, fingerprint) keys, applies per-node cooldowns with hard oldest-first
// eviction at maxTriageHistoryEntries, rate-limits per-IP ddos_logs LLM spend,
// and provides a dedicated bounded emergency lane for Critical/ForceImmediate alerts.
type triagePool struct {
	workers                  int
	ch                       chan *core.Incident
	mu                       sync.Mutex
	inFlight                 map[string]struct{}
	tier0InFlight            map[string]struct{}
	tier0Sem                 chan struct{}
	emergencyInFlight        map[string]struct{}
	emergencySem             chan struct{}
	lastTriaged              map[string]time.Time
	reTriageCooldown         time.Duration
	survivalReTriageCooldown time.Duration
	ddosLLMLimit             int
	ddosLLMGlobalLimit       int
	ddosLLMWindow            time.Duration
	ddosLLMByNode            map[string][]time.Time
	ddosLLMGlobal            []time.Time
	now                      func() time.Time
	wg                       sync.WaitGroup
	tier0WG                  sync.WaitGroup
	emergencyWG              sync.WaitGroup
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
		emergencyInFlight:        make(map[string]struct{}),
		emergencySem:             make(chan struct{}, defaultEmergencyWorkers),
		lastTriaged:              make(map[string]time.Time),
		reTriageCooldown:         defaultForceImmediateReTriageCooldown,
		survivalReTriageCooldown: defaultSurvivalReTriageCooldown,
		ddosLLMLimit:             defaultPerIPDDOSLLMNodeLimit,
		ddosLLMGlobalLimit:       defaultPerIPDDOSLLMGlobalLimit,
		ddosLLMWindow:            defaultPerIPDDOSLLMWindow,
		ddosLLMByNode:            make(map[string][]time.Time),
		now:                      func() time.Time { return time.Now().UTC() },
	}
}

func (p *triagePool) cooldownForIncident(inc *core.Incident) time.Duration {
	if inc != nil && inc.Source == "survival" && p.survivalReTriageCooldown > 0 {
		return p.survivalReTriageCooldown
	}
	return p.reTriageCooldown
}

func (p *triagePool) nowTime() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now().UTC()
}

// evictTriageHistoryLocked removes expired entries first and, if still at or above
// maxTriageHistoryEntries, evicts oldest entries first so memory stays strictly bounded.
func (p *triagePool) evictTriageHistoryLocked(now time.Time, maxCD time.Duration) {
	if len(p.lastTriaged) < maxTriageHistoryEntries {
		return
	}
	for k, ts := range p.lastTriaged {
		if maxCD <= 0 || now.Sub(ts) >= maxCD {
			delete(p.lastTriaged, k)
		}
	}
	if len(p.lastTriaged) < maxTriageHistoryEntries {
		return
	}
	type histEntry struct {
		key string
		ts  time.Time
	}
	entries := make([]histEntry, 0, len(p.lastTriaged))
	for k, ts := range p.lastTriaged {
		entries = append(entries, histEntry{key: k, ts: ts})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ts.Before(entries[j].ts)
	})
	// Evict oldest entries down to strictly below cap (clearing a small headroom batch
	// of up to 64 entries so sustained floods don't re-sort on every single insertion).
	excess := len(entries) - (maxTriageHistoryEntries - 1)
	if excess < 64 && len(entries) > 64 {
		excess = 64
	}
	if excess > len(entries) {
		excess = len(entries)
	}
	for i := 0; i < excess; i++ {
		delete(p.lastTriaged, entries[i].key)
	}
}

func pruneTimestamps(list []time.Time, cutoff time.Time) []time.Time {
	dst := list[:0]
	for _, ts := range list {
		if !ts.Before(cutoff) {
			dst = append(dst, ts)
		}
	}
	return dst
}

// allowPerIPDDOSLLM enforces a bounded sliding-window rate limit on LLM triage for
// high-cardinality per-IP ddos_logs signals so rotating-IP scans cannot exhaust DailyBudgetUSD.
func (p *triagePool) allowPerIPDDOSLLM(nodeID string) bool {
	if p == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	nodeLimit := p.ddosLLMLimit
	if nodeLimit <= 0 {
		nodeLimit = defaultPerIPDDOSLLMNodeLimit
	}
	globalLimit := p.ddosLLMGlobalLimit
	if globalLimit <= 0 {
		globalLimit = defaultPerIPDDOSLLMGlobalLimit
	}
	win := p.ddosLLMWindow
	if win <= 0 {
		win = defaultPerIPDDOSLLMWindow
	}
	now := p.nowTime()
	cutoff := now.Add(-win)

	p.ddosLLMGlobal = pruneTimestamps(p.ddosLLMGlobal, cutoff)
	if len(p.ddosLLMGlobal) >= globalLimit {
		return false
	}

	if p.ddosLLMByNode == nil {
		p.ddosLLMByNode = make(map[string][]time.Time)
	}
	if len(p.ddosLLMByNode) >= maxPerIPDDOSRateNodes {
		for k, v := range p.ddosLLMByNode {
			pruned := pruneTimestamps(v, cutoff)
			if len(pruned) == 0 {
				delete(p.ddosLLMByNode, k)
			} else {
				p.ddosLLMByNode[k] = pruned
			}
		}
		if len(p.ddosLLMByNode) >= maxPerIPDDOSRateNodes {
			if _, exists := p.ddosLLMByNode[nodeID]; !exists {
				return false
			}
		}
	}

	nodeHist := pruneTimestamps(p.ddosLLMByNode[nodeID], cutoff)
	if len(nodeHist) >= nodeLimit {
		p.ddosLLMByNode[nodeID] = nodeHist
		return false
	}
	p.ddosLLMByNode[nodeID] = append(nodeHist, now)
	p.ddosLLMGlobal = append(p.ddosLLMGlobal, now)
	return true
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
					if key := triageIncidentKey(inc); key != "" {
						p.mu.Lock()
						delete(p.inFlight, key)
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
	return p.enqueueWithCooldownResult(inc, isNew) == enqueueAccepted
}

func (p *triagePool) enqueueWithCooldownResult(inc *core.Incident, isNew bool) enqueueResult {
	if inc == nil {
		return enqueueDeduped
	}
	key := triageIncidentKey(inc)
	var prevTS time.Time
	var hadPrev bool
	if key != "" {
		now := p.nowTime()
		cd := p.cooldownForIncident(inc)
		maxCD := p.reTriageCooldown
		if p.survivalReTriageCooldown > maxCD {
			maxCD = p.survivalReTriageCooldown
		}
		p.mu.Lock()
		if p.inFlight == nil {
			p.inFlight = make(map[string]struct{})
		}
		if p.lastTriaged == nil {
			p.lastTriaged = make(map[string]time.Time)
		}
		if _, busy := p.inFlight[key]; busy {
			p.mu.Unlock()
			return enqueueDeduped
		}
		if !isNew && cd > 0 {
			if prev, ok := p.lastTriaged[key]; ok && now.Sub(prev) < cd {
				p.mu.Unlock()
				return enqueueDeduped
			}
		}
		p.evictTriageHistoryLocked(now, maxCD)
		prevTS, hadPrev = p.lastTriaged[key]
		p.inFlight[key] = struct{}{}
		p.lastTriaged[key] = now
		p.mu.Unlock()
	}
	select {
	case p.ch <- inc:
		return enqueueAccepted
	default:
		if key != "" {
			p.mu.Lock()
			delete(p.inFlight, key)
			if hadPrev {
				p.lastTriaged[key] = prevTS
			} else {
				delete(p.lastTriaged, key)
			}
			p.mu.Unlock()
		}
		slog.Warn("triage queue full; dropping incident triage", "incident", inc.ID, "source", inc.Source)
		return enqueueQueueFull
	}
}

// dispatchTier0 executes deterministic Tier-0 triage asynchronously on a bounded worker
// semaphore so signal ingestion and signedEventQueueLoop never block on DB or webhook I/O.
func (p *triagePool) dispatchTier0(inc *core.Incident, fn func(*core.Incident)) bool {
	if inc == nil || fn == nil {
		return false
	}
	key := triageIncidentKey(inc)
	p.mu.Lock()
	if p.tier0Sem == nil {
		p.tier0Sem = make(chan struct{}, defaultTier0Workers)
	}
	if p.tier0InFlight == nil {
		p.tier0InFlight = make(map[string]struct{})
	}
	if key != "" {
		if _, busy := p.tier0InFlight[key]; busy {
			p.mu.Unlock()
			return false
		}
		p.tier0InFlight[key] = struct{}{}
	}
	sem := p.tier0Sem
	p.mu.Unlock()

	select {
	case sem <- struct{}{}:
	default:
		if key != "" {
			p.mu.Lock()
			delete(p.tier0InFlight, key)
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
			if key != "" {
				p.mu.Lock()
				delete(p.tier0InFlight, key)
				p.mu.Unlock()
			}
		}()
		fn(&cp)
	}()
	return true
}

// dispatchEmergency runs Critical / ForceImmediate alerts (MAYDAY, canary, tamper, OOM)
// in a dedicated bounded emergency lane when the normal triage queue is saturated so
// flooding low-priority traffic can never blind critical alerts.
func (p *triagePool) dispatchEmergency(inc *core.Incident, fn func(*core.Incident)) bool {
	if inc == nil || fn == nil {
		return false
	}
	key := triageIncidentKey(inc)
	p.mu.Lock()
	if p.emergencySem == nil {
		p.emergencySem = make(chan struct{}, defaultEmergencyWorkers)
	}
	if p.emergencyInFlight == nil {
		p.emergencyInFlight = make(map[string]struct{})
	}
	if key != "" {
		if _, busy := p.emergencyInFlight[key]; busy {
			p.mu.Unlock()
			return false
		}
		p.emergencyInFlight[key] = struct{}{}
	}
	sem := p.emergencySem
	p.mu.Unlock()

	select {
	case sem <- struct{}{}:
	default:
		if key != "" {
			p.mu.Lock()
			delete(p.emergencyInFlight, key)
			p.mu.Unlock()
		}
		slog.Warn("emergency triage lane saturated; dropping overflow emergency triage", "incident", inc.ID, "source", inc.Source)
		return false
	}

	cp := *inc
	p.emergencyWG.Add(1)
	go func() {
		defer p.emergencyWG.Done()
		defer func() { <-sem }()
		defer func() {
			if key != "" {
				p.mu.Lock()
				delete(p.emergencyInFlight, key)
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
	p.emergencyWG.Wait()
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

func (a *App) isPaused() bool {
	if a == nil {
		return false
	}
	if eng := a.activeEngine(); eng != nil {
		return eng.IsPaused()
	}
	return false
}

func (a *App) autoBanSSHBruteEnabled() bool {
	if a == nil {
		return false
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if a.cfg == nil {
		return false
	}
	return a.cfg.Policy.AutoBanSSHBruteEnabled()
}

// AnalyzeIncident runs on-demand read-only LLM triage and remediation planning
// on an open incident (routing through hubRoutingEngine for local or remote
// nodes), persists the updated triage via SaveTriageResult, and publishes
// incident_updated on the EventBus.
func (a *App) AnalyzeIncident(ctx context.Context, incidentID string) (*core.Incident, error) {
	id := strings.TrimSpace(incidentID)
	if id == "" {
		return nil, core.ErrNotFound
	}
	if a == nil || a.sub == nil || a.sub.Store == nil {
		return nil, errors.New("incident store unavailable")
	}
	inc, err := a.sub.Store.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	if inc == nil {
		return nil, core.ErrNotFound
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return nil, fmt.Errorf("%w: incident %s has status %q", web.ErrIncidentNotAnalyzable, inc.ID, inc.Status)
	}
	if a.isPaused() {
		return nil, fmt.Errorf("%w: agent is paused; resume kill-switch to analyze incidents", web.ErrAnalysisUnavailable)
	}
	if !a.hasLLMKey() {
		return nil, fmt.Errorf("%w: LLM provider not configured; set an API key or local provider first", web.ErrAnalysisUnavailable)
	}
	eng := a.activeEngine()
	if eng == nil {
		return nil, fmt.Errorf("%w: agent engine unavailable", web.ErrAnalysisUnavailable)
	}

	updated, err := eng.TriageIncident(ctx, inc)
	if err != nil {
		if errors.Is(err, agent.ErrPaused) {
			return nil, fmt.Errorf("%w: agent is paused; resume kill-switch to analyze incidents", web.ErrAnalysisUnavailable)
		}
		return nil, err
	}
	if updated == nil {
		updated = inc
	}

	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := saveIncidentTriage(saveCtx, a.sub.Store, updated); err != nil {
		return nil, fmt.Errorf("persist analyzed incident %s: %w", inc.ID, err)
	}
	if fresh, getErr := a.sub.Store.GetIncident(saveCtx, id); getErr == nil && fresh != nil {
		updated = fresh
	}
	if a.sub.Bus != nil {
		ts := updated.UpdatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     updated.NodeID,
			IncidentID: updated.ID,
			Payload:    *updated,
			TS:         ts,
		})
	}
	return updated, nil
}

func saveIncidentTriage(ctx context.Context, st core.Store, inc *core.Incident) error {
	if st == nil || inc == nil {
		return nil
	}
	if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
		return atomicStore.SaveTriageResult(ctx, *inc)
	}
	return st.SaveIncident(ctx, inc)
}

var autoBanCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isAutoBannablePublicIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if autoBanCGNATPrefix.Contains(addr) {
		return false
	}
	if policy.IsKnownCDNIP(addr.String()) {
		return false
	}
	return true
}

func sshBruteFailures(inc *core.Incident) int {
	if inc == nil {
		return 0
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &raw); err != nil || raw == nil {
		return 0
	}
	for _, k := range []string{"failures", "attempts", "hits", "count"} {
		if v, ok := raw[k]; ok {
			return int(numericJSONFloat(v))
		}
	}
	return 0
}

func isPolicyBlockError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, policy.ErrAntiLockout) || errors.Is(err, policy.ErrDangerousAction) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "policy denied") ||
		strings.Contains(lower, "anti-lockout") ||
		strings.Contains(lower, "dangerous or raw-shell")
}

func isProtectedFromAutoDismiss(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	if inc.Severity == core.SeverityCritical || isHubTamperOrMaydayIncident(inc) {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	title := strings.ToLower(strings.TrimSpace(inc.Title))
	for _, needle := range []string{"mayday", "canary", "tamper"} {
		if strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return true
		}
	}
	return false
}

func shouldAutoDismissBenignNoise(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if inc.Verdict != core.VerdictBenignNoise {
		return false
	}
	if inc.RecommendedAction != core.ActionNone {
		return false
	}
	if isProtectedFromAutoDismiss(inc) {
		return false
	}
	return true
}

// tryAutoDismissBenignNoise transitions non-critical LLM-confirmed benign_noise
// incidents (with ActionNone and non-mayday/canary/tamper fingerprints) to
// IncidentStatusIgnored so they stay out of the open queue and suppress noisy
// push alerts, without ever reopening or overwriting closed incidents.
func (a *App) tryAutoDismissBenignNoise(ctx context.Context, inc *core.Incident) bool {
	if a == nil || !shouldAutoDismissBenignNoise(inc) {
		return false
	}
	now := time.Now().UTC()
	inc.UpdatedAt = now

	if a.sub != nil && a.sub.Store != nil {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		if cur, err := a.sub.Store.GetIncident(sCtx, inc.ID); err == nil && cur != nil {
			if strings.ToLower(strings.TrimSpace(cur.Status)) != core.IncidentStatusOpen {
				return false
			}
			if cur.Severity == core.SeverityCritical || isProtectedFromAutoDismiss(cur) {
				return false
			}
		}
		if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save benign_noise triage before auto-dismiss failed", "incident", inc.ID, "err", err)
		}
		claimed := false
		if atomicStore, ok := a.sub.Store.(core.IncidentAtomicStore); ok {
			var cErr error
			claimed, cErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if cErr != nil {
				slog.Warn("claim benign_noise incident for auto-dismiss failed", "incident", inc.ID, "err", cErr)
				return false
			}
			if !claimed {
				return false
			}
		}
		if err := a.sub.Store.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusIgnored); err != nil {
			slog.Warn("auto-dismiss benign_noise UpdateIncidentStatus failed", "incident", inc.ID, "err", err)
			if claimed {
				_ = a.sub.Store.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusOpen)
			}
			return false
		}
	}

	inc.Status = core.IncidentStatusIgnored
	if a.sub != nil && a.sub.Manager != nil && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
		a.sub.Manager.ClearFingerprint(inc.Fingerprint)
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("auto-dismissed benign_noise incident", "incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint)
	return true
}

func (a *App) canExecAutoBan(nodeID string) bool {
	if a == nil {
		return false
	}
	if a.routedEngine != nil {
		if a.routedEngine.isRemote(nodeID) {
			return a.routedEngine.hub != nil
		}
		return a.routedEngine.baseTools != nil
	}
	if a.isRemoteNode(nodeID) {
		return a.hubSrv != nil
	}
	return a.sub != nil && a.sub.Registry != nil
}

func (a *App) execAutoBanTool(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error) {
	if a.routedEngine != nil {
		return a.routedEngine.ExecTool(ctx, nodeID, toolName, args, true)
	}
	return a.execActionTool(ctx, nodeID, toolName, args)
}

// tryAutoBanSSHBrute automatically bans confirmed public SSH brute-force
// attacker IPs on the target node (local or remote via hubRoutingEngine),
// strictly respecting PolicyConfig.AutoBanSSHBruteEnabled, PolicyGuard
// anti-lockout invariants, owner/CDN/private IP checks, and Action Journal
// 24h Undo + Dead-Man's Switch safety.
func (a *App) tryAutoBanSSHBrute(ctx context.Context, inc *core.Incident, usedTier0 bool) bool {
	if a == nil || inc == nil {
		return false
	}
	if !a.autoBanSSHBruteEnabled() || a.isPaused() {
		return false
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fpLower, "ssh_brute:") {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if inc.Verdict != core.VerdictAttack || inc.RecommendedAction != core.ActionContain {
		return false
	}
	if usedTier0 && sshBruteFailures(inc) < 10 {
		return false
	}

	targetIP := extractBlockableTargetIP(inc)
	if !isAutoBannablePublicIP(targetIP) {
		slog.Info("skipping ssh_brute auto-ban for non-public or CDN IP", "incident", inc.ID, "node", inc.NodeID, "ip", targetIP)
		return false
	}
	if a.sub != nil && a.sub.Guard != nil {
		if a.sub.Guard.IsOwnerIP(targetIP) {
			slog.Info("skipping ssh_brute auto-ban for owner IP", "incident", inc.ID, "node", inc.NodeID, "ip", targetIP)
			return false
		}
		if err := a.sub.Guard.CheckAction("firewall_action", targetIP, map[string]any{"op": "block_ip", "ip": targetIP}); err != nil {
			slog.Info("skipping ssh_brute auto-ban: policy guard denied", "incident", inc.ID, "node", inc.NodeID, "ip", targetIP, "err", err)
			return false
		}
	}

	targetNode := firstNonEmpty(strings.TrimSpace(inc.NodeID), a.localNodeName())
	if !a.canExecAutoBan(targetNode) {
		slog.Debug("skipping ssh_brute auto-ban: no tool executor configured for node", "incident", inc.ID, "node", targetNode, "ip", targetIP)
		return false
	}

	sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	claimed := false
	if a.sub != nil && a.sub.Store != nil {
		if cur, err := a.sub.Store.GetIncident(sCtx, inc.ID); err == nil && cur != nil {
			if strings.ToLower(strings.TrimSpace(cur.Status)) != core.IncidentStatusOpen {
				sCancel()
				return false
			}
		}
		if atomicStore, ok := a.sub.Store.(core.IncidentAtomicStore); ok {
			var cErr error
			claimed, cErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if cErr != nil || !claimed {
				sCancel()
				if cErr != nil {
					slog.Warn("ssh_brute auto-ban claim failed", "incident", inc.ID, "err", cErr)
				}
				return false
			}
		}
	}
	sCancel()

	revertClaim := func() {
		if !claimed || a.sub == nil || a.sub.Store == nil {
			return
		}
		rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = a.sub.Store.UpdateIncidentStatus(rCtx, inc.ID, core.IncidentStatusOpen)
		rCancel()
	}

	execCtx, execCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer execCancel()

	csArgs := map[string]any{
		"ip":          targetIP,
		"duration":    "4h",
		"reason":      fmt.Sprintf("auto-ban confirmed SSH brute-force (%s)", inc.ID),
		"incident_id": inc.ID,
	}
	usedTool := "crowdsec_ban"
	usedArgs := csArgs
	out, err := a.execAutoBanTool(execCtx, targetNode, "crowdsec_ban", csArgs)
	if err != nil {
		if isPolicyBlockError(err) {
			slog.Warn("ssh_brute auto-ban blocked by PolicyGuard", "incident", inc.ID, "node", targetNode, "ip", targetIP, "err", err)
			revertClaim()
			return false
		}
		fwArgs := map[string]any{
			"op":          "block_ip",
			"ip":          targetIP,
			"incident_id": inc.ID,
		}
		usedTool = "firewall_action"
		usedArgs = fwArgs
		out, err = a.execAutoBanTool(execCtx, targetNode, "firewall_action", fwArgs)
		if err != nil {
			slog.Warn("ssh_brute auto-ban execution failed; leaving incident open", "incident", inc.ID, "node", targetNode, "ip", targetIP, "err", err)
			revertClaim()
			return false
		}
	}

	now := time.Now().UTC()
	note := fmt.Sprintf("[auto-banned %s via %s]", targetIP, usedTool)
	if strings.TrimSpace(inc.Summary) == "" {
		inc.Summary = note
	} else if !strings.Contains(inc.Summary, note) {
		inc.Summary = strings.TrimSpace(inc.Summary) + " " + note
	}
	inc.UpdatedAt = now

	if a.sub != nil && a.sub.Store != nil {
		pCtx, pCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := saveIncidentTriage(pCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save auto-ban summary failed", "incident", inc.ID, "err", err)
		}
		if err := a.sub.Store.UpdateIncidentStatus(pCtx, inc.ID, core.IncidentStatusContained); err != nil {
			slog.Warn("update auto-banned incident status to contained failed", "incident", inc.ID, "err", err)
			revertClaim()
			pCancel()
			return false
		}
		_ = a.sub.Store.SaveAgentStep(pCtx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   usedTool,
			ToolArgs:   mustMarshalJSON(usedArgs),
			ToolOutput: truncateStr(out, 2048),
			Reasoning:  fmt.Sprintf("auto-banned confirmed SSH brute-force IP %s on %s via %s", targetIP, targetNode, usedTool),
			CreatedAt:  now,
		})
		pCancel()
	}

	inc.Status = core.IncidentStatusContained
	if a.sub != nil && a.sub.Manager != nil && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
		a.sub.Manager.ClearFingerprint(inc.Fingerprint)
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("auto-banned confirmed SSH brute-force IP", "incident", inc.ID, "node", targetNode, "ip", targetIP, "tool", usedTool)
	return true
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	timeout := a.triageTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runDeterministic := false
	usedLLM := false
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
			} else {
				usedLLM = true
			}
		} else if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				slog.Debug("agent triage canceled during shutdown", "incident", inc.ID, "err", err)
				return
			}
			if errors.Is(err, agent.ErrPaused) {
				slog.Info("agent paused; falling back to tier-0 deterministic triage", "incident", inc.ID)
			} else {
				slog.Warn("agent triage failed; falling back to tier-0 deterministic triage", "incident", inc.ID, "err", err)
			}
			if inc != nil {
				runDeterministic = true
			}
		}
	} else if inc != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		// Cover no-LLM-key, nil engine, AND eng.IsPaused() so incidents never stay
		// untriaged with inc.Verdict == "" in a notification loop.
		runDeterministic = true
	}

	if runDeterministic && inc != nil {
		applyDeterministicTriage(inc)
		if a.sub != nil && a.sub.Store != nil {
			sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
				slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
			}
			sCancel()
		}
	}

	if usedLLM && inc != nil {
		if a.tryAutoDismissBenignNoise(ctx, inc) {
			return
		}
	}

	autoBanned := false
	if inc != nil {
		autoBanned = a.tryAutoBanSSHBrute(ctx, inc, !usedLLM)
	}

	if runDeterministic && inc != nil && !autoBanned && a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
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
			if numericJSONFloat(raw) > 0 {
				return false
			}
		}
	}
	return inc.Severity == core.SeverityWarn || inc.Severity == core.SeverityInfo
}

func numericJSONFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case uint64:
		return float64(n)
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f
		}
	}
	return 0
}

// hasOOMIndicator detects real OOM incidents via structured oom_kills_recent > 0,
// OOM fingerprints, or explicit OOM title phrasing rather than naive substring
// matching on JSON evidence (which always contains "oom_kills_recent": 0).
func hasOOMIndicator(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.HasSuffix(fpLower, ":oom") || strings.Contains(fpLower, ":oom:") {
		return true
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil && obj != nil {
		if raw, ok := obj["oom_kills_recent"]; ok {
			if numericJSONFloat(raw) > 0 {
				return true
			}
		}
		if b, ok := obj["oom"].(bool); ok && b {
			return true
		}
	}
	titleLower := strings.ToLower(inc.Title)
	return strings.Contains(titleLower, "out of memory") ||
		strings.Contains(titleLower, "oom-killer") ||
		strings.Contains(titleLower, "oom killer") ||
		strings.Contains(titleLower, "oom_kill") ||
		reOOMTitle.MatchString(inc.Title)
}

func isPerIPDDOSSignal(sig core.Signal) bool {
	if !strings.EqualFold(strings.TrimSpace(sig.Source), "ddos_logs") {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	if isGlobalHTTPFloodFingerprint(fp) {
		return false
	}
	for _, pfx := range []string{"id_enum:", "http_brute:", "ssh_brute:", "path_traversal:", "http_flood:"} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	return false
}

// applyDeterministicTriage populates Verdict, Severity, RecommendedAction, CanResolve,
// RiskLevel, and Summary when operating in pure Tier-0 mode (no LLM provider configured)
// or when LLM triage is paused or fails due to provider errors or budget exhaustion,
// so Telegram renders actionable Resolve/Contain buttons and Tier-0 handlers can execute.
func applyDeterministicTriage(inc *core.Incident) {
	if inc == nil {
		return
	}
	lower := strings.ToLower(inc.Title + " " + inc.Source + " " + inc.Evidence)
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	isGlobalFlood := isGlobalHTTPFloodFingerprint(fpLower)
	isSYNFlood := isSYNFloodFingerprint(fpLower)
	ip := extractTargetIP(inc)
	isCDN := ip != "" && policy.IsKnownCDNIP(ip)

	if inc.Verdict == "" {
		switch {
		case strings.Contains(lower, "rootkit") || strings.Contains(lower, "canary") || strings.Contains(lower, "tamper"):
			inc.Severity = core.SeverityCritical
			inc.Verdict = core.VerdictCompromise
		case isGlobalFlood || isSYNFlood:
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && (isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:")):
			inc.Verdict = core.VerdictMisconfig
		case isPerIPHTTPFloodFingerprint(fpLower) || strings.Contains(lower, "ddos") || strings.Contains(lower, "brute") || strings.Contains(lower, "intrusion") || strings.Contains(lower, "syn_recv") || strings.Contains(lower, "flood"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case hasOOMIndicator(inc) || strings.Contains(lower, "down") || strings.Contains(lower, "crash") || strings.Contains(lower, "failed") || strings.Contains(lower, "restarting") || strings.HasPrefix(fpLower, "service_down:"):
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
		case isGlobalFlood:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (distributed L7 flood: enable CDN/Cloudflare Under Attack Mode, WAF rate limits, or nginx limit_req; do not firewall-block a single IP blindly)", firstNonEmpty(base, "Distributed L7 HTTP flood"))
		case isSYNFlood:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (L4 TCP SYN flood: verify sysctl net.ipv4.tcp_syncookies=1 and engage upstream L3/L4 DDoS filtering)", firstNonEmpty(base, "TCP SYN flood"))
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && isCDN:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (source IP %s is a known CDN/proxy edge; configure real-IP headers instead of firewall-blocking)", base, ip)
		case base != "":
			inc.Summary = "[tier-0 deterministic triage] " + base
		default:
			inc.Summary = "[tier-0 deterministic triage]"
		}
	}
	if strings.TrimSpace(inc.ProposedPlan) == "" {
		switch {
		case isGlobalFlood:
			inc.ProposedPlan = "Enable CDN/Cloudflare Under Attack Mode or WAF rate limiting and apply nginx/caddy limit_req rules rather than blocking a single IP."
		case isSYNFlood:
			inc.ProposedPlan = "Verify sysctl net.ipv4.tcp_syncookies=1, check net.core.somaxconn / tcp_max_syn_backlog, and enable upstream L3/L4 SYN filtering."
		}
	}
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicAction(inc *core.Incident) {
	if inc == nil {
		return
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if isGlobalHTTPFloodFingerprint(fpLower) || isSYNFloodFingerprint(fpLower) {
		inc.RecommendedAction = core.ActionNone
		inc.CanResolve = false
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
// Returns true when the signal was accepted/handled and false when suppressed in Deploy Quiet Mode
// or failed to persist so Manager.SetSignalHandlerWithResult avoids suppressing unaccepted signals.
func (a *App) ingestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) bool {
	if checkLocalDeploy {
		if ShouldSuppressInDeployPhase(a.deployPhaseForNode(sig.NodeID), sig) {
			return false
		}
	} else {
		if ShouldSuppressInDeployPhase(a.remoteWorkPhase(sig.NodeID), sig) {
			return false
		}
		if isSignalTrusted(sCtx, a.sub.Store, sig) {
			return true
		}
	}
	if sig.Source == "vulns" {
		handledByAssess := false
		if a.sub.Store != nil && a.sub.Vulns != nil && (sig.NodeID == "" || sig.NodeID == a.localNodeName()) {
			localNode := firstNonEmpty(sig.NodeID, a.localNodeName())
			findings := a.sub.Vulns.LatestVulns()
			complete := a.sub.Vulns.LastScanComplete()
			if err := syncLocalNodeVulns(sCtx, a.sub.Store, localNode, findings, complete); err != nil {
				slog.Warn("sync local vulns failed", "node", localNode, "count", len(findings), "complete", complete, "err", err)
			}
			handledByAssess = a.maybeAssessVulns(sCtx, localNode, findings)
		} else if sig.NodeID != "" && sig.NodeID != a.localNodeName() && a.sub.Store != nil {
			if findings, err := a.sub.Store.ListVulns(sCtx, sig.NodeID, core.VulnStatusOpen); err == nil && len(findings) > 0 {
				handledByAssess = a.maybeAssessVulns(sCtx, sig.NodeID, findings)
			}
		}
		// Never fall through to generic TriageIncident for source=="vulns" when AssessVulns
		// handled it or when an LLM provider is configured.
		if handledByAssess || a.hasLLMKey() {
			return true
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
		return true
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
		return false
	}
	escalated := !isNew && prevSeverity != "" && severityLevel(inc.Severity) > severityLevel(prevSeverity)
	needsRetry := !isNew && inc.Verdict == ""
	shouldTriage := isNew || sig.ForceImmediate || escalated || needsRetry
	isDDOSWarn := sig.Source == "ddos_logs" && inc.Severity == core.SeverityWarn
	routeToTier0 := isDDOSWarn
	if !routeToTier0 && shouldTriage && isPerIPDDOSSignal(sig) {
		fpLower := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
		if strings.HasPrefix(fpLower, "id_enum:") {
			routeToTier0 = true
		} else if a.triage != nil && !a.triage.allowPerIPDDOSLLM(inc.NodeID) {
			routeToTier0 = true
		}
	}

	if !(routeToTier0 && shouldTriage) && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         time.Now().UTC(),
		})
	}
	if !shouldTriage {
		return true
	}
	if routeToTier0 {
		tier0Ctx := context.WithoutCancel(sCtx)
		if a.triage != nil {
			a.triage.dispatchTier0(inc, func(cp *core.Incident) {
				a.triageDeterministic(tier0Ctx, cp)
			})
		} else {
			a.triageDeterministic(tier0Ctx, inc)
		}
		return true
	}

	if a.triage == nil {
		a.triageDeterministic(context.WithoutCancel(sCtx), inc)
		return true
	}
	res := a.triage.enqueueWithCooldownResult(inc, isNew || escalated)
	// Priority fast-path: if the normal triage queue is flooded/full, NEVER drop
	// Critical or ForceImmediate signals (MAYDAY, canary, tamper, OOM) — immediately
	// run deterministic triage + persist + notify in the dedicated bounded emergency lane.
	if res == enqueueQueueFull && (sig.ForceImmediate || sig.Severity == core.SeverityCritical || inc.Severity == core.SeverityCritical) {
		emergCtx := context.WithoutCancel(sCtx)
		slog.Warn("triage queue full for critical/immediate incident; dispatching on emergency fast-path",
			"incident", inc.ID, "node", inc.NodeID, "source", inc.Source, "severity", inc.Severity)
		a.triage.dispatchEmergency(inc, func(cp *core.Incident) {
			a.triageDeterministic(emergCtx, cp)
		})
	}
	return true
}

func (a *App) triageDeterministic(ctx context.Context, inc *core.Incident) {
	if inc == nil {
		return
	}
	applyDeterministicTriage(inc)
	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
		}
		sCancel()
	}
	autoBanned := a.tryAutoBanSSHBrute(ctx, inc, true)
	if !autoBanned && a.sub != nil && a.sub.Bus != nil {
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

func syncLocalNodeVulns(ctx context.Context, st core.Store, nodeID string, findings []core.VulnFinding, complete bool) error {
	if st == nil {
		return nil
	}
	nodeID = strings.TrimSpace(nodeID)
	if syncStore, ok := st.(core.VulnSyncStore); ok && nodeID != "" {
		_, err := syncStore.SyncNodeVulns(ctx, nodeID, findings, complete)
		return err
	}
	if err := upsertVulns(ctx, st, findings); err != nil {
		return err
	}
	if complete {
		return reconcileNodeVulns(ctx, st, nodeID, findings)
	}
	return nil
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
	// Always stamp incidents.created_at / updated_at with Hub clock and clamp
	// any future remote sig.TS so compromised nodes cannot poison time windows.
	now := time.Now().UTC()
	if !sig.TS.IsZero() && sig.TS.UTC().After(now) {
		sig.TS = now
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
// hub WS read loops when storage slows down (honoring core.EventBus contract).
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
		if sev, ok := extractSignedEvent(ev.Payload); ok && isRoutableRemoteEvent(sev) {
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

func extractBusIncident(payload any) (core.Incident, bool) {
	switch p := payload.(type) {
	case core.Incident:
		return p, true
	case *core.Incident:
		if p == nil {
			return core.Incident{}, false
		}
		return *p, true
	default:
		return core.Incident{}, false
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

func isRoutableRemoteEvent(ev core.SignedEvent) bool {
	return isRemoteSignalEvent(ev) || ev.EventType == "owner_ssh_login"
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
	now := time.Now().UTC()
	if sig.TS.IsZero() {
		sig.TS = ev.TS
	}
	if sig.TS.UTC().After(now) {
		sig.TS = now
	}
	if sig.Title == "" {
		sig.Title = fmt.Sprintf("Remote event %s (seq=%d)", ev.EventType, ev.Seq)
	}
	ingest(ctx, sig, false)
}

func (a *App) handleSignedEvent(ctx context.Context, ev core.SignedEvent) {
	if ev.EventType == "owner_ssh_login" {
		var payload struct {
			IP          string `json:"ip"`
			User        string `json:"user"`
			Fingerprint string `json:"fingerprint"`
			Line        string `json:"line"`
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
			slog.Debug("unmarshal remote owner_ssh_login failed", "node", ev.NodeID, "seq", ev.Seq, "err", err)
			return
		}
		user := strings.TrimSpace(payload.User)
		fp := strings.TrimSpace(payload.Fingerprint)
		if user == "" || fp == "" {
			parsedUser, parsedFP := parseOwnerSSHLine(payload.Line)
			if user == "" {
				user = parsedUser
			}
			if fp == "" {
				fp = parsedFP
			}
		}
		ip := strings.TrimSpace(payload.IP)
		if ip == "" {
			return
		}
		if a.lazyNotif != nil {
			nCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := a.lazyNotif.notifyOwnerSSHLogin(nCtx, ev.NodeID, user, ip, fp); err != nil {
				slog.Warn("telegram remote owner SSH notify failed", "node", ev.NodeID, "err", err)
			}
			cancel()
		}
		return
	}
	processSignedEvent(ctx, ev, func(c context.Context, s core.Signal, check bool) {
		a.ingestSignal(c, s, check)
	})
}

func signedEventQueueLoopWithHandler(ctx context.Context, ch <-chan core.SignedEvent, handle func(context.Context, core.SignedEvent)) {
	if ch == nil || handle == nil {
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
			handle(ctx, ev)
		}
	}
}

func signedEventQueueLoop(ctx context.Context, ch <-chan core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	signedEventQueueLoopWithHandler(ctx, ch, func(c context.Context, ev core.SignedEvent) {
		processSignedEvent(c, ev, ingest)
	})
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

// collectNodeSnapshot assembles a point-in-time NodeSnapshot (services, listening
// ports, and scheduled cron/timer entries) from the local collectors.
func collectNodeSnapshot(ctx context.Context, nodeID string, sub *Subsystems) *core.NodeSnapshot {
	id := strings.TrimSpace(nodeID)
	if id == "" {
		id = "local"
	}
	snap := &core.NodeSnapshot{
		NodeID:      id,
		CollectedAt: time.Now().UTC(),
	}
	if sub == nil {
		return snap
	}
	if sub.Services != nil {
		snap.Services = sub.Services.LatestServices()
	}
	if sub.Exposure != nil {
		snap.Ports = sub.Exposure.LatestPorts()
	}
	if sub.Cron != nil {
		snap.CronJobs = sub.Cron.Snapshot(ctx)
	}
	return snap
}

// persistLocalSnapshotLoop runs on solo and hub roles to persist the local node's
// latest NodeSnapshot (services, ports, and cron jobs) so fleet APIs such as
// GET /api/cron see both local and remote nodes uniformly via Store.ListLatestNodeSnapshots.
func persistLocalSnapshotLoop(ctx context.Context, nodeID string, sub *Subsystems, initialDelay, interval time.Duration) {
	if sub == nil || sub.Store == nil {
		return
	}
	if initialDelay <= 0 {
		initialDelay = 5 * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}

	saveOnce := func() {
		sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		snap := collectNodeSnapshot(sCtx, nodeID, sub)
		if err := sub.Store.SaveNodeSnapshot(sCtx, snap); err != nil && !errors.Is(err, context.Canceled) {
			slog.Warn("local node snapshot save failed", "node", snap.NodeID, "err", err)
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		saveOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			saveOnce()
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

// telemetryVulnCompleteSender is an optional extension implemented by *hub.NodeClient
// allowing explicit propagation of VulnsCollector.LastScanComplete() to the Hub.
type telemetryVulnCompleteSender interface {
	SendTelemetryWithVulnComplete(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding, vulnsComplete bool) error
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

func buildDeterministicVulnIncident(nodeID string, vulns []core.VulnFinding, reason string) *core.Incident {
	now := time.Now().UTC()
	hasKEV := false
	hasCritExposed := false
	pkgSet := make(map[string]struct{})
	cveSet := make(map[string]struct{})
	svcSet := make(map[string]struct{})
	for _, v := range vulns {
		if v.KEV {
			hasKEV = true
		}
		if v.Exposed && v.CVSS >= 9.0 {
			hasCritExposed = true
		}
		if pkg := strings.ToLower(strings.TrimSpace(v.Pkg)); pkg != "" {
			pkgSet[pkg] = struct{}{}
		}
		if cve := strings.ToUpper(strings.TrimSpace(v.CVE)); cve != "" {
			cveSet[cve] = struct{}{}
		}
		if svc := strings.TrimSpace(v.Service); svc != "" {
			svcSet[svc] = struct{}{}
		}
	}
	sortedKeys := func(m map[string]struct{}) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	sev := core.SeverityHigh
	risk := "medium"
	recAction := core.ActionManual
	if hasKEV || hasCritExposed {
		sev = core.SeverityCritical
		risk = "high"
		if len(svcSet) > 0 {
			recAction = core.ActionDisableService
		}
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "LLM unavailable"
	}
	evidence := mustMarshalJSON(map[string]any{
		"total_findings": len(vulns),
		"packages":       sortedKeys(pkgSet),
		"cves":           sortedKeys(cveSet),
		"services":       sortedKeys(svcSet),
	})
	return &core.Incident{
		ID:                newIncidentID(),
		NodeID:            nodeID,
		Source:            "vuln_scan",
		Title:             fmt.Sprintf("Vulnerability Assessment (%d findings)", len(vulns)),
		Severity:          sev,
		Verdict:           core.VerdictVulnRisk,
		Summary:           fmt.Sprintf("[tier-0 fallback: %s] %d vulnerability findings require review (kev=%v, exposed_critical=%v).", reason, len(vulns), hasKEV, hasCritExposed),
		Evidence:          evidence,
		CanResolve:        false,
		RecommendedAction: recAction,
		RiskLevel:         risk,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "vuln:" + nodeID + ":assessment",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
}

func (a *App) persistAndNotifyDeterministicVulnFallback(ctx context.Context, nodeID string, vulns []core.VulnFinding, reason string) *core.Incident {
	inc := buildDeterministicVulnIncident(nodeID, vulns, reason)
	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		existingActive := false
		if existing, err := a.sub.Store.GetIncidentByFingerprint(sCtx, nodeID, inc.Fingerprint); err == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			inc.ID = existing.ID
			inc.CreatedAt = existing.CreatedAt
			inc.TGMessageID = existing.TGMessageID
			existingActive = true
		}
		var saveErr error
		if existingActive {
			saveErr = saveIncidentTriage(sCtx, a.sub.Store, inc)
		} else {
			saveErr = a.sub.Store.SaveIncident(sCtx, inc)
		}
		if saveErr != nil {
			slog.Warn("save tier-0 vuln assessment fallback failed", "node", nodeID, "incident", inc.ID, "err", saveErr)
		}
		if resolver, ok := a.sub.Store.(incidentLifecycleStore); ok {
			_, _ = resolver.ResolveIncidentsByFingerprint(sCtx, nodeID, "vuln:"+nodeID+":summary:")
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
	return inc
}

// maybeAssessVulns dispatches an asynchronous AssessVulns run when findings include
// new high/critical/KEV/exposed vulnerabilities (or CVSS tier upgrades). When the LLM
// engine is paused, unconfigured, or fails (HTTP 429/500/400/timeout), it runs a
// KEV/reachability-aware deterministic fallback, persists, and notifies so Critical KEVs
// are never silently swallowed. Already-assessed subsets are suppressed, per-node runs
// are serialized via inFlight, failures enforce a 15m backoff before LLM retry, and
// non-urgent new findings respect a minimum interval (default 6h) while new KEV or
// CVSS>=9.0 findings bypass the cooldown immediately.
func (a *App) maybeAssessVulns(ctx context.Context, nodeID string, findings []core.VulnFinding) bool {
	qualifying := qualifyingVulnsForAssess(findings)
	if len(qualifying) == 0 {
		return false
	}
	eng := a.activeEngine()
	useDeterministicOnly := eng == nil || eng.IsPaused() || !a.hasLLMKey()
	fallbackReason := "LLM unconfigured"
	if eng != nil && eng.IsPaused() {
		fallbackReason = "agent paused"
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
		if !useDeterministicOnly && !st.failedUntil.IsZero() && now.Before(st.failedUntil) {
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
		if useDeterministicOnly {
			a.persistAndNotifyDeterministicVulnFallback(ctx, nodeID, copied, fallbackReason)
			a.vulnAssessMu.Lock()
			if cur := a.vulnAssessState[nodeID]; cur != nil {
				cur.inFlight = false
			}
			a.vulnAssessMu.Unlock()
			return
		}

		aCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		inc, err := eng.AssessVulns(aCtx, nodeID, copied)
		if err != nil {
			if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
				slog.Debug("vuln assessment canceled during shutdown", "node", nodeID, "count", len(copied), "err", err)
				a.vulnAssessMu.Lock()
				if cur := a.vulnAssessState[nodeID]; cur != nil {
					cur.inFlight = false
					if prevSeen != nil {
						cur.seenKeys = prevSeen
					} else {
						cur.seenKeys = make(map[string]struct{})
					}
					cur.lastAssessed = prevLast
				}
				a.vulnAssessMu.Unlock()
				return
			}
			if errors.Is(err, agent.ErrPaused) {
				slog.Info("vuln assessment paused; running tier-0 deterministic fallback", "node", nodeID, "count", len(copied))
			} else {
				slog.Warn("vuln assessment failed; running tier-0 deterministic fallback", "node", nodeID, "count", len(copied), "err", err)
			}
			// Persist and notify deterministic fallback immediately so Critical KEVs
			// are never silently swallowed during LLM 429/500/400/timeout or pause.
			a.persistAndNotifyDeterministicVulnFallback(ctx, nodeID, copied, err.Error())

			// Restore prior state on transient failure and enforce backoff so timeouts/429s
			// retry LLM assessment after backoff without causing a retry storm.
			a.vulnAssessMu.Lock()
			if cur := a.vulnAssessState[nodeID]; cur != nil {
				cur.inFlight = false
				if !errors.Is(err, agent.ErrPaused) {
					if prevSeen != nil {
						cur.seenKeys = prevSeen
					} else {
						cur.seenKeys = make(map[string]struct{})
					}
					cur.lastAssessed = prevLast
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
	emptyCompleteVulnDigest       = "empty-complete"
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

func (t *vulnSyncTracker) selectVulnsWithComplete(vulns []core.VulnFinding, complete bool, now time.Time) (send []core.VulnFinding, shouldSend bool, digest string) {
	if len(vulns) == 0 {
		if !complete {
			return nil, false, ""
		}
		digest = emptyCompleteVulnDigest
		if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
			return []core.VulnFinding{}, true, digest
		}
		return nil, false, digest
	}
	suffix := "|partial"
	if complete {
		suffix = "|complete"
	}
	digest = vulnFindingsDigest(vulns) + suffix
	if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
		return vulns, true, digest
	}
	return nil, false, digest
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
// Complete 0-finding scans are explicitly transmitted with vulnsComplete=true so the Hub
// reconciles previously open vulnerabilities to fixed, while partial/failed OSV scans send
// vulnsComplete=false so open vulnerabilities are preserved.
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
		snapCtx, snapCancel := context.WithTimeout(ctx, telemetrySendTimeout)
		snap := collectNodeSnapshot(snapCtx, nodeID, sub)
		snapCancel()
		snap.CollectedAt = now
		var metrics *core.SurvivalMetrics
		if sub.Survival != nil {
			if m := sub.Survival.Latest(); !m.Timestamp.IsZero() {
				mc := m
				metrics = &mc
			}
		}
		var (
			sendVulns       []core.VulnFinding
			shouldSendVulns bool
			vulnsComplete   bool
			digest          string
			vulnGen         uint64
			hasGen          bool
		)
		if sub.Vulns != nil {
			if cp, ok := any(sub.Vulns).(vulnScanCompletenessProvider); ok {
				vulnsComplete = cp.LastScanComplete()
			}
			if gp, ok := any(sub.Vulns).(vulnGenerationProvider); ok {
				vulnGen = gp.Generation()
				hasGen = true
				if !tracker.shouldSkipGeneration(vulnGen, now) {
					sendVulns, shouldSendVulns, digest = tracker.selectVulnsWithComplete(sub.Vulns.LatestVulns(), vulnsComplete, now)
				}
			} else {
				sendVulns, shouldSendVulns, digest = tracker.selectVulnsWithComplete(sub.Vulns.LatestVulns(), vulnsComplete, now)
			}
		}

		timeout := telemetrySendTimeout
		if shouldSendVulns && len(sendVulns) > 0 {
			timeout = telemetryVulnsSendTimeout
		}
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var sendErr error
		if cs, ok := sender.(telemetryVulnCompleteSender); ok {
			if shouldSendVulns {
				sendErr = cs.SendTelemetryWithVulnComplete(tCtx, snap, metrics, sendVulns, vulnsComplete)
			} else {
				sendErr = cs.SendTelemetryWithVulnComplete(tCtx, snap, metrics, nil, false)
			}
		} else {
			sendErr = sender.SendTelemetry(tCtx, snap, metrics, sendVulns)
		}
		if sendErr != nil {
			if errors.Is(sendErr, hub.ErrNotConnected) || errors.Is(sendErr, context.Canceled) {
				slog.Debug("node telemetry push deferred (hub disconnected)", "node", nodeID)
			} else {
				slog.Warn("node telemetry push failed", "node", nodeID, "err", sendErr)
			}
			return
		}
		if shouldSendVulns {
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
