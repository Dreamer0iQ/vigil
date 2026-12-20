// Package bus provides a thread-safe, non-blocking in-memory EventBus.
package bus

import (
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/core"
)

type subscriber struct {
	ch     chan core.BusEvent
	closed bool
}

// Bus implements core.EventBus with non-blocking fan-out delivery.
// Slow subscribers drop events rather than blocking publishers.
type Bus struct {
	mu      sync.RWMutex
	nextID  uint64
	subs    map[uint64]*subscriber
	dropped atomic.Uint64
}

var _ core.EventBus = (*Bus)(nil)

// New returns an initialized Bus.
func New() *Bus {
	return &Bus{
		subs: make(map[uint64]*subscriber),
	}
}

// Publish sends ev to all active subscribers without blocking.
// If ev.TS is zero, it is stamped with time.Now().UTC().
func (b *Bus) Publish(ev core.BusEvent) {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	for _, s := range b.subs {
		if s.closed {
			continue
		}
		select {
		case s.ch <- ev:
		default:
			b.dropped.Add(1)
		}
	}
}

// Subscribe registers a new subscriber channel with the given buffer size
// (defaulting to 64 if buffer <= 0) and returns an idempotent unsubscribe function.
func (b *Bus) Subscribe(buffer int) (<-chan core.BusEvent, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	sub := &subscriber{
		ch: make(chan core.BusEvent, buffer),
	}

	b.mu.Lock()
	b.nextID++
	id := b.nextID
	b.subs[id] = sub
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if existing, ok := b.subs[id]; ok {
				existing.closed = true
				delete(b.subs, id)
				close(existing.ch)
			}
			b.mu.Unlock()
		})
	}
	return sub.ch, unsub
}

// SubscriberCount returns the number of currently active subscribers.
func (b *Bus) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Dropped returns the total number of events dropped due to full subscriber buffers.
func (b *Bus) Dropped() uint64 {
	return b.dropped.Load()
}
