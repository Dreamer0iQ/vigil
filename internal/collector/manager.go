package collector

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

const (
	defaultPersistentHeartbeat = 6 * time.Hour
	defaultUrgentCooldown      = 2 * time.Minute
)

type seenSignal struct {
	ts       time.Time
	severity core.Severity
	state    string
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
		strings.HasPrefix(fp, "path_traversal:") {
		return true
	}
	if sig.RawData != nil {
		if m, ok := sig.RawData["mayday"].(bool); ok && m {
			return true
		}
	}
	return false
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
	dedupWindow         time.Duration
	persistentHeartbeat time.Duration
	lastSeen            map[string]seenSignal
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
		nowFn:               time.Now,
	}
}

// SetSignalHandler registers a callback invoked for every non-deduplicated, non-trusted signal.
func (m *Manager) SetSignalHandler(fn func(ctx context.Context, sig core.Signal)) {
	m.mu.Lock()
	m.onSignal = fn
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

func (m *Manager) runCollector(ctx context.Context, col core.Collector) []core.Signal {
	sigs, err := col.Collect(ctx)
	if err != nil || len(sigs) == 0 {
		return nil
	}
	var accepted []core.Signal
	for _, sig := range sigs {
		if m.Accept(ctx, sig) {
			accepted = append(accepted, sig)
		}
	}
	return accepted
}

// Accept checks TrustRule suppression and fingerprint deduplication, then publishes/emits sig.
func (m *Manager) Accept(ctx context.Context, sig core.Signal) bool {
	if sig.TS.IsZero() {
		sig.TS = m.nowFn().UTC()
	}

	// Check active TrustRules (exact/CIDR/prefix/glob with expiry handled by Store.IsTrusted).
	if m.store != nil {
		if trusted, err := m.store.IsTrusted(ctx, "fingerprint", sig.Fingerprint); err == nil && trusted {
			return false
		}
		if trusted, err := m.store.IsTrusted(ctx, sig.Source, sig.Fingerprint); err == nil && trusted {
			return false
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
	// - Explicit urgent ForceImmediate security events (mayday/canary/tamper/syn_flood/2xx traversal)
	//   use a bounded 2m cooldown.
	// - Unchanged persistent fingerprints (same severity & state, e.g. survival/services/intrusion/exposure)
	//   rate-limit re-emission to a 6h heartbeat to avoid flooding append-only event_chain.
	now := m.nowFn()
	if sig.Fingerprint != "" {
		stateKey := signalStateKey(sig)
		m.mu.Lock()
		heartbeat := m.persistentHeartbeat
		if heartbeat <= 0 {
			heartbeat = defaultPersistentHeartbeat
		}
		maxTTL := heartbeat
		if m.dedupWindow > maxTTL {
			maxTTL = m.dedupWindow
		}
		if len(m.lastSeen) > 1024 {
			for k, entry := range m.lastSeen {
				if now.Sub(entry.ts) >= maxTTL {
					delete(m.lastSeen, k)
				}
			}
			// Hard bound in case a burst of unique fingerprints arrives inside the window.
			if len(m.lastSeen) > 16384 {
				for k := range m.lastSeen {
					delete(m.lastSeen, k)
					if len(m.lastSeen) <= 8192 {
						break
					}
				}
			}
		}
		if prev, ok := m.lastSeen[sig.Fingerprint]; ok {
			escalated := severityRank(sig.Severity) > severityRank(prev.severity)
			stateChanged := stateKey != prev.state
			if !escalated && !stateChanged {
				window := heartbeat
				if isUrgentForceImmediateSignal(sig) {
					window = m.dedupWindow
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
		m.lastSeen[sig.Fingerprint] = seenSignal{
			ts:       now,
			severity: sig.Severity,
			state:    stateKey,
		}
		m.mu.Unlock()
	}

	if m.bus != nil {
		m.bus.Publish(core.BusEvent{
			Type:    "signal",
			NodeID:  sig.NodeID,
			Payload: sig,
			TS:      sig.TS,
		})
	}
	m.mu.RLock()
	handler := m.onSignal
	m.mu.RUnlock()
	if handler != nil {
		handler(ctx, sig)
	}
	return true
}
