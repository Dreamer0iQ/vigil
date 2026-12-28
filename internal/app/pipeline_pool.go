package app

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

const (
	defaultTriageWorkers                  = 2
	defaultTriageBufSize                  = 32
	defaultTier0Workers                   = 4
	defaultEmergencyWorkers               = 16
	defaultForceImmediateReTriageCooldown = 30 * time.Minute
	defaultSurvivalReTriageCooldown       = 24 * time.Hour
	maxTriageHistoryEntries               = 4096
	defaultPerIPDDOSLLMNodeLimit          = 3
	defaultPerIPDDOSLLMGlobalLimit        = 6
	defaultPerIPDDOSLLMWindow             = 10 * time.Minute
	maxPerIPDDOSRateNodes                 = 1024
	defaultTriageMaxQueuedPerNode         = 6
	defaultRemoteNodeLLMLimit             = 6
	defaultRemoteNodeLLMCritBonus         = 2
	defaultRemoteNodeLLMWindow            = 10 * time.Minute
	defaultRemoteNodeLLMHourlyLimit       = 20
	defaultRemoteNodeLLMCritHourlyBonus   = 4
	defaultRemoteNodeLLMHourlyWindow      = 1 * time.Hour
)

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
	maxQueuedPerNode         int
	queuedByNode             map[string]int
	nodeLLMLimit             int
	nodeLLMCritBonus         int
	nodeLLMWindow            time.Duration
	nodeLLMHourlyLimit       int
	nodeLLMCritHourlyBonus   int
	nodeLLMHourlyWindow      time.Duration
	nodeLLMByNode            map[string][]time.Time
	nodeLLMCritByNode        map[string][]time.Time
	nodeLLMHourByNode        map[string][]time.Time
	nodeLLMCritHourByNode    map[string][]time.Time
	nodeDailySpendDay        string
	nodeDailySpendUSD        map[string]float64
	nodeDailyUSDCapOverride  float64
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
		queuedByNode:             make(map[string]int),
		nodeLLMLimit:             defaultRemoteNodeLLMLimit,
		nodeLLMCritBonus:         defaultRemoteNodeLLMCritBonus,
		nodeLLMWindow:            defaultRemoteNodeLLMWindow,
		nodeLLMHourlyLimit:       defaultRemoteNodeLLMHourlyLimit,
		nodeLLMCritHourlyBonus:   defaultRemoteNodeLLMCritHourlyBonus,
		nodeLLMHourlyWindow:      defaultRemoteNodeLLMHourlyWindow,
		nodeLLMByNode:            make(map[string][]time.Time),
		nodeLLMCritByNode:        make(map[string][]time.Time),
		nodeLLMHourByNode:        make(map[string][]time.Time),
		nodeLLMCritHourByNode:    make(map[string][]time.Time),
		nodeDailySpendUSD:        make(map[string]float64),
		now:                      func() time.Time { return time.Now().UTC() },
	}
}

func newTriagePoolWithNodeQueueCap(workers, bufSize, maxQueuedPerNode int) *triagePool {
	p := newTriagePool(workers, bufSize)
	p.maxQueuedPerNode = maxQueuedPerNode
	return p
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

func (p *triagePool) remoteNodeDailyCapUSD(globalDailyBudgetUSD float64) float64 {
	if p != nil && p.nodeDailyUSDCapOverride > 0 {
		return p.nodeDailyUSDCapOverride
	}
	if globalDailyBudgetUSD <= 0 {
		return 0
	}
	capUSD := globalDailyBudgetUSD * 0.25
	if capUSD < 0.10 {
		capUSD = globalDailyBudgetUSD * 0.50
	}
	return capUSD
}

func (p *triagePool) syncSpendDayLocked(now time.Time) {
	day := now.UTC().Format("2006-01-02")
	if p.nodeDailySpendDay != day {
		p.nodeDailySpendDay = day
		p.nodeDailySpendUSD = make(map[string]float64)
	} else if p.nodeDailySpendUSD == nil {
		p.nodeDailySpendUSD = make(map[string]float64)
	}
}

func (p *triagePool) recordRemoteNodeSpend(nodeID string, costUSD float64) {
	if p == nil || costUSD <= 0 {
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.syncSpendDayLocked(p.nowTime())
	if len(p.nodeDailySpendUSD) >= maxPerIPDDOSRateNodes {
		if _, exists := p.nodeDailySpendUSD[nodeID]; !exists {
			return
		}
	}
	p.nodeDailySpendUSD[nodeID] += costUSD
}

func (p *triagePool) remoteNodeSpendExceeded(nodeID string, globalDailyBudgetUSD float64) bool {
	if p == nil {
		return false
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	capUSD := p.remoteNodeDailyCapUSD(globalDailyBudgetUSD)
	if capUSD <= 0 {
		return false
	}
	p.syncSpendDayLocked(p.nowTime())
	return p.nodeDailySpendUSD[nodeID] >= capUSD
}

// allowRemoteNodeLLM enforces a per-node sliding-window LLM triage budget for ALL
// remote node signals so a compromised node sending unique non-ddos_logs fingerprints
// cannot burn global DailyBudgetUSD or starve healthy nodes in triagePool.
func (p *triagePool) allowRemoteNodeLLM(nodeID string, sev core.Severity) bool {
	return p.allowRemoteNodeLLMWithBudget(nodeID, sev, 0)
}

func (p *triagePool) allowRemoteNodeLLMWithBudget(nodeID string, sev core.Severity, globalDailyBudgetUSD float64) bool {
	if p == nil {
		return true
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowTime()
	if capUSD := p.remoteNodeDailyCapUSD(globalDailyBudgetUSD); capUSD > 0 {
		p.syncSpendDayLocked(now)
		if p.nodeDailySpendUSD[nodeID] >= capUSD {
			return false
		}
	}

	limit := p.nodeLLMLimit
	if limit <= 0 {
		limit = defaultRemoteNodeLLMLimit
	}
	critBonus := p.nodeLLMCritBonus
	if critBonus < 0 {
		critBonus = 0
	}
	win := p.nodeLLMWindow
	if win <= 0 {
		win = defaultRemoteNodeLLMWindow
	}
	hourLimit := p.nodeLLMHourlyLimit
	if hourLimit <= 0 {
		hourLimit = defaultRemoteNodeLLMHourlyLimit
	}
	hourCritBonus := p.nodeLLMCritHourlyBonus
	if hourCritBonus < 0 {
		hourCritBonus = 0
	}
	hourWin := p.nodeLLMHourlyWindow
	if hourWin <= 0 {
		hourWin = defaultRemoteNodeLLMHourlyWindow
	}

	cutoff := now.Add(-win)
	cutoffHour := now.Add(-hourWin)

	if p.nodeLLMByNode == nil {
		p.nodeLLMByNode = make(map[string][]time.Time)
	}
	if p.nodeLLMCritByNode == nil {
		p.nodeLLMCritByNode = make(map[string][]time.Time)
	}
	if p.nodeLLMHourByNode == nil {
		p.nodeLLMHourByNode = make(map[string][]time.Time)
	}
	if p.nodeLLMCritHourByNode == nil {
		p.nodeLLMCritHourByNode = make(map[string][]time.Time)
	}

	if len(p.nodeLLMByNode) >= maxPerIPDDOSRateNodes {
		for k, v := range p.nodeLLMByNode {
			pruned := pruneTimestamps(v, cutoff)
			if len(pruned) == 0 {
				delete(p.nodeLLMByNode, k)
				delete(p.nodeLLMCritByNode, k)
			} else {
				p.nodeLLMByNode[k] = pruned
			}
		}
		if len(p.nodeLLMByNode) >= maxPerIPDDOSRateNodes {
			if _, exists := p.nodeLLMByNode[nodeID]; !exists {
				return false
			}
		}
	}
	if len(p.nodeLLMHourByNode) >= maxPerIPDDOSRateNodes {
		for k, v := range p.nodeLLMHourByNode {
			pruned := pruneTimestamps(v, cutoffHour)
			if len(pruned) == 0 {
				delete(p.nodeLLMHourByNode, k)
				delete(p.nodeLLMCritHourByNode, k)
			} else {
				p.nodeLLMHourByNode[k] = pruned
			}
		}
		if len(p.nodeLLMHourByNode) >= maxPerIPDDOSRateNodes {
			if _, exists := p.nodeLLMHourByNode[nodeID]; !exists {
				return false
			}
		}
	}

	hist := pruneTimestamps(p.nodeLLMByNode[nodeID], cutoff)
	p.nodeLLMByNode[nodeID] = hist
	critHist := pruneTimestamps(p.nodeLLMCritByNode[nodeID], cutoff)
	p.nodeLLMCritByNode[nodeID] = critHist

	hourHist := pruneTimestamps(p.nodeLLMHourByNode[nodeID], cutoffHour)
	p.nodeLLMHourByNode[nodeID] = hourHist
	critHourHist := pruneTimestamps(p.nodeLLMCritHourByNode[nodeID], cutoffHour)
	p.nodeLLMCritHourByNode[nodeID] = critHourHist

	needCrit10m := len(hist) >= limit
	if needCrit10m && (sev != core.SeverityCritical || len(critHist) >= critBonus) {
		return false
	}
	needCrit1h := len(hourHist) >= hourLimit
	if needCrit1h && (sev != core.SeverityCritical || len(critHourHist) >= hourCritBonus) {
		return false
	}

	if needCrit10m {
		p.nodeLLMCritByNode[nodeID] = append(critHist, now)
	} else {
		p.nodeLLMByNode[nodeID] = append(hist, now)
	}
	if needCrit1h {
		p.nodeLLMCritHourByNode[nodeID] = append(critHourHist, now)
	} else {
		p.nodeLLMHourByNode[nodeID] = append(hourHist, now)
	}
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
					if inc != nil && inc.NodeID != "" {
						p.mu.Lock()
						if q := p.queuedByNode[inc.NodeID]; q > 1 {
							p.queuedByNode[inc.NodeID] = q - 1
						} else {
							delete(p.queuedByNode, inc.NodeID)
						}
						p.mu.Unlock()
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
	nodeID := strings.TrimSpace(inc.NodeID)
	key := triageIncidentKey(inc)
	var prevTS time.Time
	var hadPrev bool
	now := p.nowTime()
	cd := p.cooldownForIncident(inc)
	maxCD := p.reTriageCooldown
	if p.survivalReTriageCooldown > maxCD {
		maxCD = p.survivalReTriageCooldown
	}

	p.mu.Lock()
	if nodeID != "" && p.maxQueuedPerNode > 0 && p.queuedByNode != nil && p.queuedByNode[nodeID] >= p.maxQueuedPerNode {
		p.mu.Unlock()
		slog.Warn("triage per-node queue cap reached; degrading incident triage", "incident", inc.ID, "node", nodeID, "cap", p.maxQueuedPerNode)
		return enqueueQueueFull
	}
	if key != "" {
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
	}
	if nodeID != "" {
		if p.queuedByNode == nil {
			p.queuedByNode = make(map[string]int)
		}
		p.queuedByNode[nodeID]++
	}
	p.mu.Unlock()

	select {
	case p.ch <- inc:
		return enqueueAccepted
	default:
		p.mu.Lock()
		if nodeID != "" && p.queuedByNode != nil {
			if q := p.queuedByNode[nodeID]; q > 1 {
				p.queuedByNode[nodeID] = q - 1
			} else {
				delete(p.queuedByNode, nodeID)
			}
		}
		if key != "" {
			delete(p.inFlight, key)
			if hadPrev {
				p.lastTriaged[key] = prevTS
			} else {
				delete(p.lastTriaged, key)
			}
		}
		p.mu.Unlock()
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
