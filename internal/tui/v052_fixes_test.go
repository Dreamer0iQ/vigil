package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"vigil/internal/core"
)

type v052AutoFakeBackend struct {
	*fakeBackend
	autoCalls   []bool
	aiModeCalls []string
}

func (a *v052AutoFakeBackend) SetAutonomousMode(_ context.Context, enabled bool) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.actionErr != nil {
		return false, a.actionErr
	}
	a.autoCalls = append(a.autoCalls, enabled)
	a.meta.AutonomousMode = enabled
	return enabled, nil
}

func (a *v052AutoFakeBackend) SetAIMode(_ context.Context, mode string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.actionErr != nil {
		return "", a.actionErr
	}
	a.aiModeCalls = append(a.aiModeCalls, mode)
	a.meta.AIMode = mode
	return mode, nil
}

func TestV052_TUI_ManualNotResolvableAndAutonomousToggle(t *testing.T) {
	now := time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)

	t.Run("ActionManual incident is never marked READY [Enter/a]", func(t *testing.T) {
		m, fb, _ := bootstrapTestModel(t, 144, 44)
		fb.mu.Lock()
		fb.incidents = []core.Incident{
			{
				ID:                "inc-manual-mayday",
				NodeID:            "hub-de-1",
				Source:            "intrusion",
				Title:             "MAYDAY: /etc/vigil accessed (/etc/vigil/config.yaml) by PID 187337 (python3)",
				Severity:          core.SeverityCritical,
				Verdict:           core.VerdictCompromise,
				Summary:           "Authorized operator session",
				ProposedPlan:      "No host action.",
				CanResolve:        false,
				RecommendedAction: core.ActionManual,
				Status:            core.IncidentStatusOpen,
				CreatedAt:         now,
				UpdatedAt:         now,
			},
		}
		fb.mu.Unlock()

		m, cmd := pressKey(m, "2")
		m = drainCmd(m, cmd, 10)

		viewPlain := stripANSI(m.View())
		if strings.Contains(viewPlain, "READY [Enter/a]") {
			t.Fatalf("ActionManual incident must NOT show READY [Enter/a] badge, got:\n%s", viewPlain)
		}

		// Pressing Enter or 'a' must NOT open confirm modal and must explain manual review.
		m, cmd = pressKey(m, "enter")
		m = drainCmd(m, cmd, 5)
		if m.overlay != overlayNone {
			t.Fatalf("expected no confirm overlay on ActionManual incident, got %v", m.overlay)
		}
		if !strings.Contains(m.toastText, "Manual review required") {
			t.Fatalf("expected manual review toast, got %q", m.toastText)
		}
	})

	t.Run("Global hotkey A toggles Autonomous Sentinel Mode and renders AUTO badge", func(t *testing.T) {
		fb := newFakeBackend("hub-de-1")
		ab := &v052AutoFakeBackend{fakeBackend: fb}
		m := NewModel(Options{Backend: ab})
		m.nowFn = func() time.Time { return now }
		next, initCmd := m.Update(tea.WindowSizeMsg{Width: 144, Height: 44})
		m = next.(Model)
		if c := m.Init(); c != nil {
			m = drainCmd(m, c, 12)
		}
		m = drainCmd(m, initCmd, 12)

		if strings.Contains(stripANSI(m.View()), "⚡ AUTO") {
			t.Fatalf("AUTO badge must not be shown while autonomous mode is OFF")
		}

		// Press 'A' -> opens confirmAutonomousMode modal.
		m, _ = pressKey(m, "A")
		if m.overlay != overlayConfirm || m.confirm.kind != confirmAutonomousMode || !m.confirm.boolVal {
			t.Fatalf("expected confirmAutonomousMode(true) modal on 'A', got overlay=%v confirm=%+v", m.overlay, m.confirm)
		}
		m, cmd := pressKey(m, "y")
		m = drainCmd(m, cmd, 12)

		ab.mu.Lock()
		calls := append([]bool(nil), ab.autoCalls...)
		ab.mu.Unlock()
		if len(calls) != 1 || !calls[0] {
			t.Fatalf("expected SetAutonomousMode(true) call, got %v", calls)
		}
		if !strings.Contains(stripANSI(m.View()), "AUTO") {
			t.Fatalf("expected AUTO badge in header after enabling Autonomous Mode, got:\n%s", stripANSI(m.View()))
		}

		// Help overlay documents [A] and [M].
		m, _ = pressKey(m, "?")
		helpPlain := stripANSI(m.View())
		if !strings.Contains(helpPlain, "Toggle Autonomous Sentinel Mode") {
			t.Fatalf("expected Help overlay to document A shortcut")
		}
		if !strings.Contains(helpPlain, "Cycle AI mode (eco/bal/deep)") {
			t.Fatalf("expected Help overlay to document M shortcut")
		}
		m, _ = pressKey(m, "esc")

		// Press 'M' -> cycles balanced -> deep -> eco -> balanced.
		m, cmd = pressKey(m, "M")
		m = drainCmd(m, cmd, 12)
		if !strings.Contains(stripANSI(m.View()), "DEEP") {
			t.Fatalf("expected DEEP header badge after cycling from balanced, got:\n%s", stripANSI(m.View()))
		}
		m, cmd = pressKey(m, "M")
		m = drainCmd(m, cmd, 12)
		if !strings.Contains(stripANSI(m.View()), "ECO") {
			t.Fatalf("expected ECO header badge after second M press, got:\n%s", stripANSI(m.View()))
		}
	})

	t.Run("Tab 2 Incidents fetches and retains resolving incidents alongside open", func(t *testing.T) {
		m, fb, _ := bootstrapTestModel(t, 144, 44)
		fb.mu.Lock()
		fb.incidents = []core.Incident{
			{
				ID:        "inc-open-1",
				NodeID:    "hub-de-1",
				Source:    "services",
				Title:     "Open service alert",
				Severity:  core.SeverityHigh,
				Status:    core.IncidentStatusOpen,
				CreatedAt: now,
				UpdatedAt: now,
			},
			{
				ID:        "inc-resolving-1",
				NodeID:    "hub-de-1",
				Source:    "services",
				Title:     "Currently resolving service alert",
				Severity:  core.SeverityCritical,
				Status:    core.IncidentStatusResolving,
				CreatedAt: now.Add(-time.Minute),
				UpdatedAt: now.Add(time.Minute),
			},
		}
		fb.mu.Unlock()

		m, cmd := pressKey(m, "2")
		m = drainCmd(m, cmd, 12)

		var seenResolving bool
		for _, inc := range m.filteredIncidents() {
			if inc.ID == "inc-resolving-1" {
				seenResolving = true
				break
			}
		}
		if !seenResolving {
			t.Fatalf("expected Tab 2 Actionable filter to fetch & display resolving incident, got %+v", m.filteredIncidents())
		}
		if !strings.Contains(stripANSI(m.View()), "Currently resolving") {
			t.Fatalf("expected resolving incident visible in Tab 2 view, got:\n%s", stripANSI(m.View()))
		}
	})
}
