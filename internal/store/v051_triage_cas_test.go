package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestV051IncidentTriageCASStoreContract(t *testing.T) {
	ctx := context.Background()

	runSuite := func(t *testing.T, st interface {
		core.Store
		core.IncidentAtomicStore
		core.IncidentTriageCASStore
	}) {
		now := time.Now().UTC().Truncate(time.Microsecond)

		// 1. Open incident -> SaveTriageResultIfOpen returns (true, nil) and persists fields.
		if err := st.SaveIncident(ctx, &core.Incident{
			ID: "cas-triage-1", NodeID: "n1", Source: "ddos_logs", Title: "SSH brute",
			Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}
		saved, err := st.SaveTriageResultIfOpen(ctx, core.Incident{
			ID: "cas-triage-1", Severity: core.SeverityWarn, Verdict: core.VerdictAttack,
			Summary: "initial triage", RecommendedAction: core.ActionContain, UpdatedAt: now.Add(time.Second),
		})
		if err != nil || !saved {
			t.Fatalf("SaveTriageResultIfOpen(open) = (%v, %v), want (true, nil)", saved, err)
		}
		got, _ := st.GetIncident(ctx, "cas-triage-1")
		if got.Summary != "initial triage" || got.Verdict != core.VerdictAttack {
			t.Fatalf("unexpected open triage result: %+v", got)
		}

		// 2. ClaimIncidentForResolve -> status becomes 'resolving'.
		//    SaveTriageResultIfOpen and SaveTriageResult MUST NOT overwrite 'resolving'!
		claimed, err := st.ClaimIncidentForResolve(ctx, "cas-triage-1")
		if err != nil || !claimed {
			t.Fatalf("ClaimIncidentForResolve = (%v, %v), want (true, nil)", claimed, err)
		}
		// SaveResolvingSummary MUST NOT apply to 'open'/'resolved', ONLY 'resolving'.
		savedStale, err := st.SaveTriageResultIfOpen(ctx, core.Incident{
			ID: "cas-triage-1", Severity: core.SeverityCritical, Verdict: core.VerdictCompromise,
			Summary: "STALE TRIAGE MUST NOT OVERWRITE RESOLVING", RecommendedAction: core.ActionDisableService,
			UpdatedAt: now.Add(5 * time.Second),
		})
		if err != nil || savedStale {
			t.Fatalf("SaveTriageResultIfOpen(resolving) = (%v, %v), want (false, nil)", savedStale, err)
		}
		gotAfterStale, _ := st.GetIncident(ctx, "cas-triage-1")
		if gotAfterStale.Summary != "initial triage" || gotAfterStale.Status != core.IncidentStatusResolving || gotAfterStale.Severity != core.SeverityHigh {
			t.Fatalf("resolving incident mutated by SaveTriageResultIfOpen: %+v", gotAfterStale)
		}

		// 3. SaveResolvingSummary updates summary ONLY when 'resolving'.
		rsvSaved, err := st.SaveResolvingSummary(ctx, "cas-triage-1", "initial triage [auto-banned 203.0.113.10 via crowdsec_ban]", now.Add(6*time.Second))
		if err != nil || !rsvSaved {
			t.Fatalf("SaveResolvingSummary(resolving) = (%v, %v), want (true, nil)", rsvSaved, err)
		}
		gotRsv, _ := st.GetIncident(ctx, "cas-triage-1")
		if gotRsv.Summary != "initial triage [auto-banned 203.0.113.10 via crowdsec_ban]" || gotRsv.Status != core.IncidentStatusResolving {
			t.Fatalf("SaveResolvingSummary did not persist cleanly: %+v", gotRsv)
		}

		// 4. After closing to 'contained', neither SaveTriageResultIfOpen nor SaveResolvingSummary may write.
		if err := st.UpdateIncidentStatus(ctx, "cas-triage-1", core.IncidentStatusContained); err != nil {
			t.Fatalf("UpdateIncidentStatus: %v", err)
		}
		if ok, err := st.SaveTriageResultIfOpen(ctx, core.Incident{ID: "cas-triage-1", Summary: "clobber"}); err != nil || ok {
			t.Fatalf("SaveTriageResultIfOpen(contained) = (%v, %v), want (false, nil)", ok, err)
		}
		if ok, err := st.SaveResolvingSummary(ctx, "cas-triage-1", "clobber", now.Add(10*time.Second)); err != nil || ok {
			t.Fatalf("SaveResolvingSummary(contained) = (%v, %v), want (false, nil)", ok, err)
		}
		finalGot, _ := st.GetIncident(ctx, "cas-triage-1")
		if finalGot.Summary != "initial triage [auto-banned 203.0.113.10 via crowdsec_ban]" || finalGot.Status != core.IncidentStatusContained {
			t.Fatalf("closed incident modified: %+v", finalGot)
		}
	}

	t.Run("memory", func(t *testing.T) {
		st := NewMemoryStore()
		defer func() { _ = st.Close() }()
		runSuite(t, st)
	})

	t.Run("sqlite", func(t *testing.T) {
		st, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "triage_cas.db"))
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = st.Close() }()
		runSuite(t, st)
	})
}
