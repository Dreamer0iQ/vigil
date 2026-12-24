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
			delete(p.inFlight, triageIncidentKey(got))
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

	// 2. Repeated !isNew survival signal is suppressed for 24h.
	now = now.Add(2 * time.Minute)
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal within 24h cooldown to be suppressed")
	}
	now = now.Add(118 * time.Minute) // 2h elapsed total
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 2h to still be suppressed")
	}
	now = now.Add(21*time.Hour + 59*time.Minute) // 23h59m elapsed total
	if p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 23h59m to still be suppressed")
	}

	// 3. After 24h cooldown expires, !isNew survival re-enqueues.
	now = now.Add(1 * time.Minute) // 24h elapsed total
	if !p.enqueueWithCooldown(inc, false) {
		t.Fatal("expected repeated !isNew survival signal at 24h to re-enqueue")
	}
	drainOne()

	// 3b. Non-survival (intrusion) signals keep the shorter 30m cooldown.
	intrInc := &core.Incident{
		ID:          "inc-intr-1",
		NodeID:      "msk-node-1",
		Source:      "intrusion",
		Fingerprint: "intrusion:msk-node-1:ssh",
		Severity:    core.SeverityCritical,
	}
	if !p.enqueueWithCooldown(intrInc, true) {
		t.Fatal("expected initial intrusion incident to enqueue")
	}
	drainOne()
	now = now.Add(29 * time.Minute)
	if p.enqueueWithCooldown(intrInc, false) {
		t.Fatal("expected repeated !isNew intrusion signal at 29m to be suppressed")
	}
	now = now.Add(1 * time.Minute)
	if !p.enqueueWithCooldown(intrInc, false) {
		t.Fatal("expected repeated !isNew intrusion signal at 30m to re-enqueue")
	}
	drainOne()

	// 4. Newly re-opened incident (isNew=true) always enqueues even within 2h.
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
