package collector

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultPersistentHeartbeat = 6 * time.Hour
	defaultUrgentCooldown      = 2 * time.Minute
	defaultMaxLastSeen         = 16384
	defaultTargetLastSeen      = 8192
)

type seenSignal struct {
	ts       time.Time
	severity core.Severity
	state    string
}

type signalDeliveryObserver interface {
	OnSignalDelivery(sig core.Signal, accepted bool)
}

func severityRank(s core.Severity) int {
	switch core.Severity(strings.ToLower(strings.TrimSpace(string(s)))) {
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

func signalStateKey(sig core.Signal) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(strings.TrimSpace(string(sig.Severity))))
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	if sig.RawData != nil {
		for _, k := range []string{"status", "state", "sub_state"} {
			if v, ok := sig.RawData[k]; ok {
				b.WriteByte('|')
				b.WriteString(k)
				b.WriteByte('=')
				b.WriteString(fmt.Sprint(v))
			}
		}
		if sh, ok := sig.RawData["success_hits"].(int); ok && sh > 0 {
			b.WriteString("|success=1")
		}
		if h, ok := sig.RawData["hash"]; ok && fmt.Sprint(h) != "" {
			b.WriteString("|hash=")
			b.WriteString(fmt.Sprint(h))
		}
		if d, ok := sig.RawData["digest"]; ok && fmt.Sprint(d) != "" {
			b.WriteString("|digest=")
			b.WriteString(fmt.Sprint(d))
		} else if strings.HasPrefix(fp, "vuln:") {
			if cnt, ok := sig.RawData["count"]; ok {
				b.WriteString("|count=")
				b.WriteString(fmt.Sprint(cnt))
			}
		}
	}
	return b.String()
}

func isUrgentForceImmediateSignal(sig core.Signal) bool {
	if !sig.ForceImmediate {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	if strings.HasPrefix(fp, "mayday:") || strings.HasPrefix(fp, "canary:") ||
		strings.HasPrefix(fp, "log_integrity:") || strings.HasPrefix(fp, "syn_flood:") ||
		strings.HasPrefix(fp, "http_flood:") ||
		strings.HasPrefix(fp, "path_traversal:") || strings.HasPrefix(fp, "persistence:") ||
		strings.HasPrefix(fp, "open_proxy:") || strings.HasPrefix(fp, "unauth_redis:") ||
		strings.HasPrefix(fp, "unauth_docker:") {
		return true
	}
	if strings.HasSuffix(fp, ":syn_flood") {
		return true
	}
	if strings.HasPrefix(fp, "survival:") && (strings.HasSuffix(fp, ":oom") || strings.Contains(fp, ":oom:")) {
		return true
	}
	if sig.RawData != nil {
		if m, ok := sig.RawData["mayday"].(bool); ok && m {
			return true
		}
	}
	return false
}

var unredactedSignalRawKeys = map[string]struct{}{
	"hash":       {},
	"prev_hash":  {},
	"digest":     {},
	"status":     {},
	"state":      {},
	"sub_state":  {},
	"kind":       {},
	"rule":       {},
	"cve":        {},
	"ip":         {},
	"disk_mount": {},
	"resource":   {},
}

var reSSHPubKeyFP = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{16,64}$`)

func redactSignalValueForKey(key string, v any) any {
	switch val := v.(type) {
	case string:
		if val == "" {
			return val
		}
		redacted, _ := policy.RedactMapValue(key, val)
		return redacted
	case []string:
		if len(val) == 0 {
			return val
		}
		out := make([]string, len(val))
		for i, s := range val {
			if s != "" {
				out[i], _ = policy.RedactMapValue(key, s)
			}
		}
		return out
	case []any:
		if len(val) == 0 {
			return val
		}
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = redactSignalValueForKey(key, item)
		}
		return out
	case []map[string]any:
		if len(val) == 0 {
			return val
		}
		out := make([]map[string]any, len(val))
		for i, m := range val {
			out[i] = redactSignalMap(m)
		}
		return out
	case map[string]any:
		return redactSignalMap(val)
	default:
		return v
	}
}

func redactSignalMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if _, skip := unredactedSignalRawKeys[k]; skip {
			out[k] = v
			continue
		}
		if k == "fingerprint" {
			if fp, ok := v.(string); ok && reSSHPubKeyFP.MatchString(strings.TrimSpace(fp)) {
				out[k] = fp
				continue
			}
		}
		out[k] = redactSignalValueForKey(k, v)
	}
	return out
}

func redactSignalForPublish(sig core.Signal) core.Signal {
	if sig.Title != "" {
		sig.Title, _ = policy.Redact(sig.Title)
	}
	if sig.RawData != nil {
		sig.RawData = redactSignalMap(sig.RawData)
	}
	return sig
}

// Manager runs registered collectors on their polling intervals, filters out
// trusted signals via Store.IsTrusted, deduplicates by fingerprint, and emits
// signals to EventBus and an optional callback.
type Manager struct {
	mu                  sync.RWMutex
	store               core.Store
	bus                 core.EventBus
	collectors          []core.Collector
	onSignal            func(ctx context.Context, sig core.Signal)
	onSignalResult      func(ctx context.Context, sig core.Signal) bool
	dedupWindow         time.Duration
	persistentHeartbeat time.Duration
	lastSeen            map[string]seenSignal
	inFlight            map[string]chan struct{}
	maxLastSeen         int
	nowFn               func() time.Time
}

// NewManager initializes a collector Manager.
func NewManager(store core.Store, bus core.EventBus, dedupWindow time.Duration) *Manager {
	if dedupWindow <= 0 {
		dedupWindow = 10 * time.Minute
	}
	heartbeat := defaultPersistentHeartbeat
	if dedupWindow > heartbeat {
		heartbeat = dedupWindow
	}
	return &Manager{
		store:               store,
		bus:                 bus,
		dedupWindow:         dedupWindow,
		persistentHeartbeat: heartbeat,
		lastSeen:            make(map[string]seenSignal),
		inFlight:            make(map[string]chan struct{}),
		maxLastSeen:         defaultMaxLastSeen,
		nowFn:               time.Now,
	}
}

// SetSignalHandler registers a callback invoked for every non-deduplicated, non-trusted signal.
func (m *Manager) SetSignalHandler(fn func(ctx context.Context, sig core.Signal)) {
	m.mu.Lock()
	m.onSignal = fn
	m.onSignalResult = nil
	m.mu.Unlock()
}

// SetSignalHandlerWithResult registers a callback that returns whether the signal was
// accepted/delivered. When it returns false (e.g. Deploy Quiet Mode or transient failure),
// Manager does not record the fingerprint in lastSeen so the signal is not suppressed for 6h.
func (m *Manager) SetSignalHandlerWithResult(fn func(ctx context.Context, sig core.Signal) bool) {
	m.mu.Lock()
	m.onSignalResult = fn
	m.onSignal = nil
	m.mu.Unlock()
}

// ClearFingerprint removes fp from the deduplication cache (e.g. on incident resolution or recovery).
func (m *Manager) ClearFingerprint(fp string) {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return
	}
	m.mu.Lock()
	delete(m.lastSeen, fp)
	m.mu.Unlock()
}

// ClearFingerprintPrefix removes all cached fingerprints starting with prefix.
func (m *Manager) ClearFingerprintPrefix(prefix string) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return
	}
	m.mu.Lock()
	for k := range m.lastSeen {
		if strings.HasPrefix(k, prefix) {
			delete(m.lastSeen, k)
		}
	}
	m.mu.Unlock()
}

// Register adds a Collector to the manager.
func (m *Manager) Register(c core.Collector) {
	if c == nil {
		return
	}
	m.mu.Lock()
	m.collectors = append(m.collectors, c)
	m.mu.Unlock()
}

// Collectors returns a snapshot of registered collectors.
func (m *Manager) Collectors() []core.Collector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.Collector, len(m.collectors))
	copy(out, m.collectors)
	return out
}

// Start launches a goroutine per collector until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	cols := m.Collectors()
	var wg sync.WaitGroup
	for _, c := range cols {
		wg.Add(1)
		go func(col core.Collector) {
			defer wg.Done()
			interval := col.Interval()
			if interval <= 0 {
				interval = 30 * time.Second
			}
			// Initial collection immediately.
			m.runCollector(ctx, col)

			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					m.runCollector(ctx, col)
				}
			}
		}(c)
	}
	<-ctx.Done()
	wg.Wait()
}

// CollectOnce runs all registered collectors once sequentially and returns accepted signals.
func (m *Manager) CollectOnce(ctx context.Context) []core.Signal {
	var accepted []core.Signal
	for _, c := range m.Collectors() {
		accepted = append(accepted, m.runCollector(ctx, c)...)
	}
	return accepted
}

func (m *Manager) runCollector(ctx context.Context, col core.Collector) (accepted []core.Signal) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("collector panicked", "collector", col.Name(), "panic", r, "stack", string(debug.Stack()))
		}
	}()
	sigs, err := col.Collect(ctx)
	if err != nil {
		slog.Warn("collector run failed", "collector", col.Name(), "err", err)
		return nil
	}
	if len(sigs) == 0 {
		return nil
	}
	obs, hasObs := col.(signalDeliveryObserver)
	for _, sig := range sigs {
		ok := m.Accept(ctx, sig)
		if hasObs {
			obs.OnSignalDelivery(sig, ok)
		}
		if ok {
			accepted = append(accepted, sig)
		}
	}
	return accepted
}

func (m *Manager) commitLastSeen(fp string, now time.Time, sev core.Severity, stateKey string) {
	if fp == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lastSeen == nil {
		m.lastSeen = make(map[string]seenSignal)
	}
	heartbeat := m.persistentHeartbeat
	if heartbeat <= 0 {
		heartbeat = defaultPersistentHeartbeat
	}
	maxTTL := heartbeat
	if m.dedupWindow > maxTTL {
		maxTTL = m.dedupWindow
	}
	capLimit := m.maxLastSeen
	if capLimit <= 0 {
		capLimit = defaultMaxLastSeen
	}
	pruneThreshold := 1024
	if capLimit < pruneThreshold {
		pruneThreshold = capLimit
	}
	if len(m.lastSeen) >= pruneThreshold {
		for k, entry := range m.lastSeen {
			if now.Sub(entry.ts) >= maxTTL {
				delete(m.lastSeen, k)
			}
		}
	}
	// Hard bound: evict oldest entries deterministically (never random map iteration).
	if _, alreadyExists := m.lastSeen[fp]; !alreadyExists && len(m.lastSeen) >= capLimit {
		target := defaultTargetLastSeen
		if capLimit != defaultMaxLastSeen {
			target = capLimit / 2
			if target < 1 {
				target = 1
			}
			if target >= capLimit {
				target = capLimit - 1
			}
		}
		type seenKV struct {
			key string
			ts  time.Time
		}
		entries := make([]seenKV, 0, len(m.lastSeen))
		for k, entry := range m.lastSeen {
			entries = append(entries, seenKV{key: k, ts: entry.ts})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].ts.Equal(entries[j].ts) {
				return entries[i].key < entries[j].key
			}
			return entries[i].ts.Before(entries[j].ts)
		})
		evict := len(m.lastSeen) - target
		for i := 0; i < evict && i < len(entries); i++ {
			delete(m.lastSeen, entries[i].key)
		}
	}
	m.lastSeen[fp] = seenSignal{
		ts:       now,
		severity: sev,
		state:    stateKey,
	}
}

// Accept checks TrustRule suppression and fingerprint deduplication, redacts secrets,
// then emits sig to the handler and EventBus. Per-fingerprint in-flight serialization
// eliminates races between checking and updating lastSeen without blocking unrelated
// fingerprints or holding m.mu across external callbacks. lastSeen is updated only after
// delivery succeeds.
func (m *Manager) Accept(ctx context.Context, sig core.Signal) bool {
	if sig.TS.IsZero() {
		sig.TS = m.nowFn().UTC()
	}

	// Check active TrustRules (exact/CIDR/prefix/glob with expiry handled by Store.IsTrusted).
	if m.store != nil {
		if sig.Fingerprint != "" {
			if trusted, err := m.store.IsTrusted(ctx, "fingerprint", sig.Fingerprint); err == nil && trusted {
				return false
			}
			if sig.Source != "" {
				if trusted, err := m.store.IsTrusted(ctx, sig.Source, sig.Fingerprint); err == nil && trusted {
					return false
				}
			}
		}
		if ip, ok := sig.RawData["ip"].(string); ok && ip != "" {
			if trusted, err := m.store.IsTrusted(ctx, "ip", ip); err == nil && trusted {
				return false
			}
		}
	}

	// Deduplicate by fingerprint:
	// - New fingerprints and severity escalations (info < warn < high < critical) or state
	//   transitions bypass dedup immediately.
	// - Explicit urgent ForceImmediate security events (mayday/canary/tamper/syn_flood/http_flood/
	//   2xx traversal/persistence/open_proxy/unauth_redis/unauth_docker/survival:...:oom/syn_flood)
	//   use a bounded 2m cooldown.
	// - Unchanged persistent fingerprints (same severity & state) rate-limit re-emission to a 6h
	//   heartbeat to avoid flooding append-only event_chain.
	var now time.Time
	stateKey := ""
	var handler func(ctx context.Context, sig core.Signal)
	var handlerResult func(ctx context.Context, sig core.Signal) bool

	if sig.Fingerprint != "" {
		stateKey = signalStateKey(sig)
		var flightDone chan struct{}
		for {
			m.mu.Lock()
			if ch, busy := m.inFlight[sig.Fingerprint]; busy {
				m.mu.Unlock()
				if ctx != nil {
					select {
					case <-ch:
					case <-ctx.Done():
						return false
					}
				} else {
					<-ch
				}
				continue
			}
			now = m.nowFn()
			heartbeat := m.persistentHeartbeat
			if heartbeat <= 0 {
				heartbeat = defaultPersistentHeartbeat
			}
			prev, ok := m.lastSeen[sig.Fingerprint]
			dedupWindow := m.dedupWindow
			if ok {
				escalated := severityRank(sig.Severity) > severityRank(prev.severity)
				stateChanged := stateKey != prev.state
				if !escalated && !stateChanged {
					window := heartbeat
					if isUrgentForceImmediateSignal(sig) {
						window = dedupWindow
						if window > defaultUrgentCooldown {
							window = defaultUrgentCooldown
						}
					}
					if now.Sub(prev.ts) < window {
						m.mu.Unlock()
						return false
					}
				}
			}
			if m.inFlight == nil {
				m.inFlight = make(map[string]chan struct{})
			}
			flightDone = make(chan struct{})
			m.inFlight[sig.Fingerprint] = flightDone
			handler = m.onSignal
			handlerResult = m.onSignalResult
			m.mu.Unlock()
			break
		}
		defer func() {
			m.mu.Lock()
			delete(m.inFlight, sig.Fingerprint)
			close(flightDone)
			m.mu.Unlock()
		}()
	} else {
		now = m.nowFn()
		m.mu.RLock()
		handler = m.onSignal
		handlerResult = m.onSignalResult
		m.mu.RUnlock()
	}

	pubSig := redactSignalForPublish(sig)

	if handlerResult != nil {
		if !handlerResult(ctx, pubSig) {
			return false
		}
		m.commitLastSeen(sig.Fingerprint, now, sig.Severity, stateKey)
		if m.bus != nil {
			m.bus.Publish(core.BusEvent{
				Type:    "signal",
				NodeID:  pubSig.NodeID,
				Payload: pubSig,
				TS:      pubSig.TS,
			})
		}
		return true
	}

	if m.bus != nil {
		m.bus.Publish(core.BusEvent{
			Type:    "signal",
			NodeID:  pubSig.NodeID,
			Payload: pubSig,
			TS:      pubSig.TS,
		})
	}
	if handler != nil {
		handler(ctx, pubSig)
	}
	m.commitLastSeen(sig.Fingerprint, now, sig.Severity, stateKey)
	return true
}
