package app

import (
	"testing"
	"time"

	"vigil/internal/core"
)

func TestForceImmediateReTriageCooldownPreventsSpendLoop(t *testing.T) {
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	p := newTriagePool(1, 8)
	p.now = func() time.Time { return now }

	inc := &core.Incident{
		ID:          "inc-surv-1",
		NodeID:      "msk-node-1",
		Source:      "survival",
		Fingerprint: "survival:msk-node-1:critical",
		Severity:    core.SeverityCritical,
	}

	drainOne := func() {
		t.Helper()
		select {
		case got := <-p.ch:
			p.mu.Lock()
			delete(p.inFlight, got.Fingerprint)
			p.mu.Unlock()
		default:
			t.Fatal("expected incident in triage channel")
		}
	}

	// 1. Initial new incident enqueues immediately.
	if !p.enqueueWithCooldown(inc, true) {
		t.Fatal("expected initial isNew=true incident to enqueue")
	}
	drainOne()

	// 2. Repeated !isNew ForceImmediate signal within 30m must be suppressed.
	now = now.Add(2 * time.Minute)
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew signal within 30m cooldown to be suppressed")
	}
	now = now.Add(27 * time.Minute) // 29m elapsed total
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew signal at 29m to still be suppressed")
	}

	// 3. After 30m cooldown expires, !isNew re-enqueues.
	now = now.Add(1 * time.Minute) // 30m elapsed total
	if !p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew signal at 30m to re-enqueue")
	}
	drainOne()

	// 4. Newly re-opened incident (isNew=true) always enqueues even within 30m.
	now = now.Add(1 * time.Minute)
	if !p.enqueueWithCooldown(inc, true) {
		t.Fatal("expected isNew=true incident to bypass re-triage cooldown")
	}
	drainOne()

	// 5. Full channel rolls back lastTriaged so a dropped incident is not falsely cooled down.
	pFull := newTriagePool(1, 1)
	pFull.now = func() time.Time { return now }
	if !pFull.enqueueWithCooldown(&core.Incident{ID: "fill", Fingerprint: "fp-fill"}, true) {
		t.Fatal("expected filler incident to enqueue")
	}
	if pFull.enqueueWithCooldown(&core.Incident{ID: "drop", Fingerprint: "fp-drop"}, true) {
		t.Fatal("expected second incident dropped on full queue")
	}
	pFull.mu.Lock()
	_, exists := pFull.lastTriaged["fp-drop"]
	pFull.mu.Unlock()
	if exists {
		t.Fatal("dropped incident must not stay recorded in lastTriaged")
	}
}
