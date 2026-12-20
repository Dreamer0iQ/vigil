package bus

import (
	"sync"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestBusFanOutAndUnsubscribe(t *testing.T) {
	b := New()
	ch1, unsub1 := b.Subscribe(4)
	ch2, unsub2 := b.Subscribe(4)
	defer unsub2()

	if b.SubscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", b.SubscriberCount())
	}

	b.Publish(core.BusEvent{Type: "incident.created", NodeID: "n1", IncidentID: "i1", Payload: "hello"})

	for i, ch := range []<-chan core.BusEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.Type != "incident.created" || ev.NodeID != "n1" || ev.TS.IsZero() {
				t.Fatalf("sub %d got unexpected event: %+v", i, ev)
			}
		case <-time.After(time.Second):
			t.Fatalf("sub %d timed out waiting for event", i)
		}
	}

	// Idempotent unsubscribe.
	unsub1()
	unsub1()
	if b.SubscriberCount() != 1 {
		t.Fatalf("expected 1 subscriber after unsub, got %d", b.SubscriberCount())
	}
	if _, ok := <-ch1; ok {
		t.Fatal("expected unsubscribed channel to be closed")
	}
}

func TestBusNonBlockingDrop(t *testing.T) {
	b := New()
	ch, unsub := b.Subscribe(1)
	defer unsub()

	b.Publish(core.BusEvent{Type: "e1"})
	b.Publish(core.BusEvent{Type: "e2"})
	b.Publish(core.BusEvent{Type: "e3"})

	if got := b.Dropped(); got != 2 {
		t.Fatalf("expected 2 dropped events, got %d", got)
	}
	ev := <-ch
	if ev.Type != "e1" {
		t.Fatalf("expected first event e1, got %s", ev.Type)
	}
}

func TestBusConcurrentPublishUnsubscribe(t *testing.T) {
	b := New()
	var wg sync.WaitGroup

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				b.Publish(core.BusEvent{Type: "tick", Payload: j})
			}
		}()
	}

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, unsub := b.Subscribe(4)
				time.Sleep(time.Microsecond * 10)
				unsub()
			}
		}()
	}

	wg.Wait()
	if b.SubscriberCount() != 0 {
		t.Fatalf("expected 0 remaining subscribers, got %d", b.SubscriberCount())
	}
}
