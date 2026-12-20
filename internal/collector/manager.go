package collector

import (
	"context"
	"sync"
	"time"

	"vigil/internal/core"
)

// Manager runs registered collectors on their polling intervals, filters out
// trusted signals via Store.IsTrusted, deduplicates by fingerprint, and emits
// signals to EventBus and an optional callback.
type Manager struct {
	mu          sync.RWMutex
	store       core.Store
	bus         core.EventBus
	collectors  []core.Collector
	onSignal    func(ctx context.Context, sig core.Signal)
	dedupWindow time.Duration
	lastSeen    map[string]time.Time
	nowFn       func() time.Time
}

// NewManager initializes a collector Manager.
func NewManager(store core.Store, bus core.EventBus, dedupWindow time.Duration) *Manager {
	if dedupWindow <= 0 {
		dedupWindow = 10 * time.Minute
	}
	return &Manager{
		store:       store,
		bus:         bus,
		dedupWindow: dedupWindow,
		lastSeen:    make(map[string]time.Time),
		nowFn:       time.Now,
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

	// Deduplicate by fingerprint within dedupWindow (or a bounded 2m cooldown for ForceImmediate
	// so persistent critical states do not storm triage/alerts every 10-30s).
	now := m.nowFn()
	if sig.Fingerprint != "" {
		window := m.dedupWindow
		if sig.ForceImmediate && window > 2*time.Minute {
			window = 2 * time.Minute
		}
		m.mu.Lock()
		if len(m.lastSeen) > 1024 {
			for k, ts := range m.lastSeen {
				if now.Sub(ts) >= m.dedupWindow {
					delete(m.lastSeen, k)
				}
			}
			// Hard bound in case a burst of unique fingerprints arrives inside dedupWindow.
			if len(m.lastSeen) > 16384 {
				for k := range m.lastSeen {
					delete(m.lastSeen, k)
					if len(m.lastSeen) <= 8192 {
						break
					}
				}
			}
		}
		if last, ok := m.lastSeen[sig.Fingerprint]; ok && now.Sub(last) < window {
			m.mu.Unlock()
			return false
		}
		m.lastSeen[sig.Fingerprint] = now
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
