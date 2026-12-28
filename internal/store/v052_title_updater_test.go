package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestUpdateActiveIncidentTitleAndSaveTriageImmutability(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	sq, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "vigil.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = sq.Close() }()
	mem := NewMemoryStore()

	stores := []struct {
		name string
		st   core.Store
		upd  core.IncidentTitleUpdater
	}{
		{"sqlite", sq, sq},
		{"memory", mem, mem},
	}

	for _, tc := range stores {
		t.Run(tc.name, func(t *testing.T) {
			openInc := &core.Incident{
				ID:          "inc-open",
				NodeID:      "hub-de-1",
				Source:      "intrusion",
				Title:       "MAYDAY: /etc/vigil accessed (/etc/vigil/config.yaml) by PID 123 (python3)",
				Severity:    core.SeverityCritical,
				Status:      core.IncidentStatusOpen,
				Fingerprint: "fp-open",
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			closedInc := &core.Incident{
				ID:          "inc-closed",
				NodeID:      "hub-de-1",
				Source:      "intrusion",
				Title:       "Original closed title",
				Severity:    core.SeverityHigh,
				Status:      core.IncidentStatusResolved,
				Fingerprint: "fp-closed",
				CreatedAt:   now,
				UpdatedAt:   now,
			}
			if err := tc.st.SaveIncident(ctx, openInc); err != nil {
				t.Fatal(err)
			}
			if err := tc.st.SaveIncident(ctx, closedInc); err != nil {
				t.Fatal(err)
			}

			// SaveTriageResult MUST still keep Title immutable per r12 invariant.
			if err := tc.st.(core.IncidentAtomicStore).SaveTriageResult(ctx, core.Incident{
				ID:      openInc.ID,
				Title:   "Should not overwrite via SaveTriageResult",
				Summary: "Triaged summary",
				Verdict: core.VerdictBenignNoise,
			}); err != nil {
				t.Fatal(err)
			}
			gotOpen, _ := tc.st.GetIncident(ctx, openInc.ID)
			if gotOpen.Title != openInc.Title {
				t.Fatalf("SaveTriageResult unexpectedly mutated Title: got %q, want %q", gotOpen.Title, openInc.Title)
			}

			// UpdateActiveIncidentTitle updates open rows and ignores closed rows.
			if err := tc.upd.UpdateActiveIncidentTitle(ctx, openInc.ID, "Authorized python3 read config"); err != nil {
				t.Fatal(err)
			}
			if err := tc.upd.UpdateActiveIncidentTitle(ctx, closedInc.ID, "Should not touch closed"); err != nil {
				t.Fatal(err)
			}
			gotOpen, _ = tc.st.GetIncident(ctx, openInc.ID)
			gotClosed, _ := tc.st.GetIncident(ctx, closedInc.ID)
			if gotOpen.Title != "Authorized python3 read config" {
				t.Fatalf("got open Title = %q", gotOpen.Title)
			}
			if gotClosed.Title != "Original closed title" {
				t.Fatalf("closed incident Title mutated to %q", gotClosed.Title)
			}
		})
	}
}
