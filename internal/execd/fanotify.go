package execd

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultMaydaySubscriberBuf = 64

// FanotifyRelay hosts the privileged kernel file-access watcher (on Linux) and
// fans out MaydayEvent alerts to subscribed vigil-agent RPC streams.
type FanotifyRelay struct {
	mu          sync.RWMutex
	watchPaths  []string
	available   bool
	active      bool
	backend     string
	lastError   string
	subscribers map[uint64]chan MaydayEvent
	nextSubID   uint64

	emitted atomic.Uint64
	dropped atomic.Uint64
}

// NewFanotifyRelay creates a relay watching the provided sensitive file/directory paths.
func NewFanotifyRelay(watchPaths []string) *FanotifyRelay {
	seen := make(map[string]struct{}, len(watchPaths))
	clean := make([]string, 0, len(watchPaths))
	for _, p := range watchPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		c := filepath.Clean(p)
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		clean = append(clean, c)
	}
	sort.Strings(clean)
	return &FanotifyRelay{
		watchPaths:  clean,
		backend:     "idle",
		subscribers: make(map[uint64]chan MaydayEvent),
	}
}

// Status returns a point-in-time snapshot of the fanotify watcher state.
func (r *FanotifyRelay) Status() FanotifyStatus {
	if r == nil {
		return FanotifyStatus{Backend: "disabled"}
	}
	r.mu.RLock()
	paths := append([]string(nil), r.watchPaths...)
	st := FanotifyStatus{
		Available:     r.available,
		Active:        r.active,
		Backend:       r.backend,
		WatchedPaths:  paths,
		EventsEmitted: r.emitted.Load(),
		DroppedEvents: r.dropped.Load(),
		LastError:     r.lastError,
	}
	r.mu.RUnlock()
	return st
}

// Subscribe registers a non-blocking subscriber channel for MaydayEvent notifications.
// The returned unsubscribe function closes and removes the subscriber channel.
func (r *FanotifyRelay) Subscribe(bufSize int) (<-chan MaydayEvent, func()) {
	if bufSize <= 0 {
		bufSize = defaultMaydaySubscriberBuf
	}
	ch := make(chan MaydayEvent, bufSize)
	r.mu.Lock()
	r.nextSubID++
	id := r.nextSubID
	r.subscribers[id] = ch
	r.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			r.mu.Lock()
			if c, ok := r.subscribers[id]; ok {
				delete(r.subscribers, id)
				close(c)
			}
			r.mu.Unlock()
		})
	}
	return ch, unsub
}

// Emit broadcasts a MaydayEvent to all active subscribers without blocking the watcher.
func (r *FanotifyRelay) Emit(ev MaydayEvent) {
	if r == nil {
		return
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "critical"
	}
	r.emitted.Add(1)

	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ch := range r.subscribers {
		select {
		case ch <- ev:
		default:
			r.dropped.Add(1)
		}
	}
}

func (r *FanotifyRelay) setState(available, active bool, backend, lastErr string) {
	r.mu.Lock()
	r.available = available
	r.active = active
	r.backend = backend
	r.lastError = lastErr
	r.mu.Unlock()
}

// Run starts the platform watcher loop and blocks until ctx is canceled.
func (r *FanotifyRelay) Run(ctx context.Context) error {
	if r == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return r.runPlatform(ctx)
}
