package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestV050_Medium22_TrustRuleWildcardRejectionAndRawStarBlocked(t *testing.T) {
	ctx := context.Background()

	badExprs := []string{
		"",
		"   ",
		"*",
		"a*",
		"?a",
		"[a-z]*",
		"*.*",
		"/*",
		"abc*",
		"0.0.0.0/0",
		"::/0",
	}
	goodExprs := []string{
		"/usr/sbin/sshd",
		"vigil-*",
		"/var/log/*.log",
		"10.20.0.0/16",
		"198.51.100.5",
		"CVE-2025-12345",
	}

	// Direct matchTrustExpr check: overly broad / universal rules MUST never match.
	ipAddr := netip.MustParseAddr("198.51.100.42")
	for _, bad := range badExprs {
		if matchTrustExpr(bad, "anything", netip.Addr{}, false) {
			t.Fatalf("matchTrustExpr(%q, %q) = true, want false", bad, "anything")
		}
		if matchTrustExpr(bad, bad, netip.Addr{}, false) {
			t.Fatalf("matchTrustExpr(%q, %q) = true, want false", bad, bad)
		}
		if matchTrustExpr(bad, "198.51.100.42", ipAddr, true) {
			t.Fatalf("matchTrustExpr(%q, IP) = true, want false", bad)
		}
	}

	for _, tc := range []struct {
		name  string
		build func(t *testing.T) core.Store
	}{
		{
			name:  "memory",
			build: func(*testing.T) core.Store { return NewMemoryStore() },
		},
		{
			name: "sqlite",
			build: func(t *testing.T) core.Store {
				st, err := OpenSQLite(ctx, ":memory:")
				if err != nil {
					t.Fatalf("OpenSQLite: %v", err)
				}
				return st
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.build(t)
			defer st.Close()

			if err := st.SaveTrustRule(ctx, nil); err == nil {
				t.Fatal("SaveTrustRule(nil) succeeded, want error")
			}
			for _, bad := range badExprs {
				err := st.SaveTrustRule(ctx, &core.TrustRule{
					ID:        "bad-" + bad,
					Scope:     "process",
					MatchExpr: bad,
				})
				if err == nil {
					t.Fatalf("SaveTrustRule(%q) succeeded, want validation error", bad)
				}
			}
			for i, good := range goodExprs {
				err := st.SaveTrustRule(ctx, &core.TrustRule{
					ID:        "good-" + string(rune('a'+i)),
					Scope:     "process",
					MatchExpr: good,
				})
				if err != nil {
					t.Fatalf("SaveTrustRule(%q) failed: %v", good, err)
				}
			}
		})
	}

	// Raw "*" row injected directly into SQLite DB must NEVER match in IsTrusted OR block vuln pruning.
	t.Run("sqlite_raw_star_in_db_inert", func(t *testing.T) {
		st, err := OpenSQLite(ctx, ":memory:")
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer st.Close()

		now := time.Now().UTC()
		old400d := now.AddDate(0, 0, -400)
		for _, row := range []struct{ id, scope, expr string }{
			{"raw-star-ip", "ip", "*"},
			{"raw-star-cve", "cve", "*"},
			{"raw-cidr0", "ip", "0.0.0.0/0"},
			{"raw-short", "service", "a*"},
		} {
			if _, err := st.writeDB.ExecContext(ctx,
				`INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at) VALUES (?, ?, ?, 'legacy', NULL, ?)`,
				row.id, row.scope, row.expr, formatSQLiteTime(now),
			); err != nil {
				t.Fatalf("raw insert %s: %v", row.id, err)
			}
		}

		for _, chk := range []struct{ scope, val string }{
			{"ip", "198.51.100.1"},
			{"ip", "*"},
			{"cve", "CVE-2025-9999"},
			{"service", "apache2"},
		} {
			trusted, err := st.IsTrusted(ctx, chk.scope, chk.val)
			if err != nil {
				t.Fatalf("IsTrusted(%q, %q): %v", chk.scope, chk.val, err)
			}
			if trusted {
				t.Fatalf("IsTrusted(%q, %q) = true for raw wildcard row in DB, want false", chk.scope, chk.val)
			}
		}

		// Stale accepted vuln MUST still be pruned despite raw match_expr='*' in trust_rules.
		if err := st.UpsertVuln(ctx, &core.VulnFinding{
			ID: "n1:CVE-2024-STALE:pkg@1", NodeID: "n1", CVE: "CVE-2024-STALE", Pkg: "pkg",
			Status: core.VulnStatusAccepted, DetectedAt: old400d, UpdatedAt: old400d,
		}); err != nil {
			t.Fatalf("UpsertVuln: %v", err)
		}
		if _, err := st.PruneOldData(ctx, core.RetentionPolicy{ResolvedIncidentsDays: 30}); err != nil {
			t.Fatalf("PruneOldData: %v", err)
		}
		if _, err := st.GetVuln(ctx, "n1:CVE-2024-STALE:pkg@1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("stale accepted vuln survived due to raw '*' trust rule; GetVuln err = %v", err)
		}
	})

	// Raw "*" row injected directly into MemoryStore must NEVER match in IsTrusted OR block vuln pruning.
	t.Run("memory_raw_star_inert", func(t *testing.T) {
		m := NewMemoryStore()
		defer m.Close()

		now := time.Now().UTC()
		old400d := now.AddDate(0, 0, -400)
		m.mu.Lock()
		m.trustRules["raw-star"] = core.TrustRule{ID: "raw-star", Scope: "cve", MatchExpr: "*", CreatedAt: now}
		m.mu.Unlock()

		if trusted, err := m.IsTrusted(ctx, "cve", "CVE-2024-STALE"); err != nil || trusted {
			t.Fatalf("MemoryStore IsTrusted with raw '*' = (%v, %v), want (false, nil)", trusted, err)
		}
		if err := m.UpsertVuln(ctx, &core.VulnFinding{
			ID: "n1:CVE-2024-STALE:pkg@1", NodeID: "n1", CVE: "CVE-2024-STALE", Pkg: "pkg",
			Status: core.VulnStatusAccepted, DetectedAt: old400d, UpdatedAt: old400d,
		}); err != nil {
			t.Fatalf("UpsertVuln: %v", err)
		}
		if _, err := m.PruneOldData(ctx, core.RetentionPolicy{ResolvedIncidentsDays: 30}); err != nil {
			t.Fatalf("PruneOldData: %v", err)
		}
		if _, err := m.GetVuln(ctx, "n1:CVE-2024-STALE:pkg@1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("MemoryStore stale accepted vuln survived due to raw '*' rule; GetVuln err = %v", err)
		}
	})
}

func TestV050_Medium22_TrustRuleAtomicStoreCommitAndRollback(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		build func(t *testing.T) core.Store
	}{
		{
			name:  "memory",
			build: func(*testing.T) core.Store { return NewMemoryStore() },
		},
		{
			name: "sqlite",
			build: func(t *testing.T) core.Store {
				st, err := OpenSQLite(ctx, ":memory:")
				if err != nil {
					t.Fatalf("OpenSQLite: %v", err)
				}
				return st
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.build(t)
			defer st.Close()

			atomicStore, ok := st.(core.TrustRuleAtomicStore)
			if !ok {
				t.Fatalf("%s does not implement core.TrustRuleAtomicStore", tc.name)
			}

			// Seed an existing rule to verify rollback does NOT overwrite existing rules either.
			if err := st.SaveTrustRule(ctx, &core.TrustRule{
				ID:        "tr-existing",
				Scope:     "ip",
				MatchExpr: "198.51.100.10",
				Note:      "original",
			}); err != nil {
				t.Fatalf("SaveTrustRule seed: %v", err)
			}

			// 1. Missing incident -> returns core.ErrNotFound and leaves ZERO orphan rule.
			err := atomicStore.SaveTrustRuleAndUpdateIncident(ctx, &core.TrustRule{
				ID:        "tr-orphan-inc",
				Scope:     "process",
				MatchExpr: "/usr/bin/backup-agent",
				Note:      "should rollback",
			}, "missing-inc", core.IncidentStatusMuted)
			if !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("SaveTrustRuleAndUpdateIncident(missing) = %v, want ErrNotFound", err)
			}
			if _, err := st.GetTrustRule(ctx, "tr-orphan-inc"); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("orphan trust rule leaked after missing incident: err=%v", err)
			}

			// Upsert conflict on existing rule ID with missing incident MUST also roll back.
			err = atomicStore.SaveTrustRuleAndUpdateIncident(ctx, &core.TrustRule{
				ID:        "tr-existing",
				Scope:     "ip",
				MatchExpr: "198.51.100.99",
				Note:      "should not overwrite",
			}, "missing-inc", core.IncidentStatusMuted)
			if !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("SaveTrustRuleAndUpdateIncident(existing rule, missing inc) = %v, want ErrNotFound", err)
			}
			gotExisting, err := st.GetTrustRule(ctx, "tr-existing")
			if err != nil || gotExisting.MatchExpr != "198.51.100.10" || gotExisting.Note != "original" {
				t.Fatalf("existing trust rule mutated despite rollback: %+v err=%v", gotExisting, err)
			}

			// 2. Existing incident + invalid wildcard -> rejected, incident remains open, no rule saved.
			if err := st.SaveIncident(ctx, &core.Incident{
				ID: "inc-atomic-1", NodeID: "n1", Source: "proc", Title: "test",
				Severity: core.SeverityHigh, Verdict: core.VerdictAttack, Status: core.IncidentStatusOpen,
			}); err != nil {
				t.Fatalf("SaveIncident: %v", err)
			}
			for _, bad := range []string{"*", "a*", "?a", "[a-z]*", "0.0.0.0/0", "::/0"} {
				err := atomicStore.SaveTrustRuleAndUpdateIncident(ctx, &core.TrustRule{
					ID:        "tr-bad-inc",
					Scope:     "process",
					MatchExpr: bad,
				}, "inc-atomic-1", core.IncidentStatusMuted)
				if err == nil {
					t.Fatalf("SaveTrustRuleAndUpdateIncident(%q) succeeded, want validation error", bad)
				}
			}
			incAfterBad, err := st.GetIncident(ctx, "inc-atomic-1")
			if err != nil || incAfterBad.Status != core.IncidentStatusOpen {
				t.Fatalf("incident status changed after invalid rule: %+v err=%v", incAfterBad, err)
			}
			if _, err := st.GetTrustRule(ctx, "tr-bad-inc"); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("invalid trust rule was persisted: err=%v", err)
			}

			// 3. Existing incident + valid rule -> commits BOTH atomically!
			if err := atomicStore.SaveTrustRuleAndUpdateIncident(ctx, &core.TrustRule{
				ID:        "tr-good-inc",
				Scope:     "process",
				MatchExpr: "/usr/bin/backup-agent",
				Note:      "approved",
			}, "inc-atomic-1", core.IncidentStatusMuted); err != nil {
				t.Fatalf("SaveTrustRuleAndUpdateIncident(valid): %v", err)
			}
			incAfterOK, err := st.GetIncident(ctx, "inc-atomic-1")
			if err != nil || incAfterOK.Status != core.IncidentStatusMuted {
				t.Fatalf("incident status = %+v (err=%v), want muted", incAfterOK, err)
			}
			trInc, err := st.GetTrustRule(ctx, "tr-good-inc")
			if err != nil || trInc.MatchExpr != "/usr/bin/backup-agent" {
				t.Fatalf("saved incident trust rule = %+v (err=%v)", trInc, err)
			}

			// 4. Missing vuln -> returns core.ErrNotFound and leaves ZERO orphan rule.
			err = atomicStore.SaveTrustRuleAndUpdateVuln(ctx, &core.TrustRule{
				ID:        "tr-orphan-vuln",
				Scope:     "cve",
				MatchExpr: "CVE-2025-1111",
			}, "missing-vuln", core.VulnStatusAccepted)
			if !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("SaveTrustRuleAndUpdateVuln(missing) = %v, want ErrNotFound", err)
			}
			if _, err := st.GetTrustRule(ctx, "tr-orphan-vuln"); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("orphan trust rule leaked after missing vuln: err=%v", err)
			}

			// 5. Existing vuln + invalid wildcard -> rejected, vuln remains open, no rule saved.
			if err := st.UpsertVuln(ctx, &core.VulnFinding{
				ID: "n1:CVE-2025-2222:openssl@3.0", NodeID: "n1", CVE: "CVE-2025-2222",
				Pkg: "openssl", Version: "3.0", Status: core.VulnStatusOpen,
			}); err != nil {
				t.Fatalf("UpsertVuln: %v", err)
			}
			for _, bad := range []string{"*", "a*", "?a", "[a-z]*"} {
				err := atomicStore.SaveTrustRuleAndUpdateVuln(ctx, &core.TrustRule{
					ID:        "tr-bad-vuln",
					Scope:     "cve",
					MatchExpr: bad,
				}, "n1:CVE-2025-2222:openssl@3.0", core.VulnStatusAccepted)
				if err == nil {
					t.Fatalf("SaveTrustRuleAndUpdateVuln(%q) succeeded, want validation error", bad)
				}
			}
			vAfterBad, err := st.GetVuln(ctx, "n1:CVE-2025-2222:openssl@3.0")
			if err != nil || vAfterBad.Status != core.VulnStatusOpen {
				t.Fatalf("vuln status changed after invalid rule: %+v err=%v", vAfterBad, err)
			}

			// 6. Existing vuln + valid rule -> commits BOTH atomically!
			if err := atomicStore.SaveTrustRuleAndUpdateVuln(ctx, &core.TrustRule{
				ID:        "tr-good-vuln",
				Scope:     "cve",
				MatchExpr: "CVE-2025-2222",
				Note:      "accepted risk",
			}, "n1:CVE-2025-2222:openssl@3.0", core.VulnStatusAccepted); err != nil {
				t.Fatalf("SaveTrustRuleAndUpdateVuln(valid): %v", err)
			}
			vAfterOK, err := st.GetVuln(ctx, "n1:CVE-2025-2222:openssl@3.0")
			if err != nil || vAfterOK.Status != core.VulnStatusAccepted {
				t.Fatalf("vuln status = %+v (err=%v), want accepted", vAfterOK, err)
			}
			trVuln, err := st.GetTrustRule(ctx, "tr-good-vuln")
			if err != nil || trVuln.MatchExpr != "CVE-2025-2222" {
				t.Fatalf("saved vuln trust rule = %+v (err=%v)", trVuln, err)
			}
		})
	}
}

type fullContractStore interface {
	core.Store
	core.IncidentAtomicStore
	core.VulnSyncStore
	core.FingerprintResolverStore
	core.HeartbeatTouchStore
	EventChainArchiver
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

func TestMemoryStoreR12AndHardeningContract(t *testing.T) {
	st := NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })
	runR12AndHardeningContractTests(t, st)
}

func runR12AndHardeningContractTests(t *testing.T, st fullContractStore) {
	t.Helper()
	ctx := context.Background()

	t.Run("reconcile_node_vulns", func(t *testing.T) {
		now := time.Now().UTC()
		seed := []core.VulnFinding{
			{ID: "rec-n1:CVE-1:openssl@1.0", NodeID: "rec-n1", CVE: "CVE-1", Pkg: "openssl", Version: "1.0", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
			{ID: "rec-n1:CVE-2:glibc@2.35", NodeID: "rec-n1", CVE: "CVE-2", Pkg: "glibc", Version: "2.35", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
			{ID: "rec-n1:CVE-3:curl@7.81", NodeID: "rec-n1", CVE: "CVE-3", Pkg: "curl", Version: "7.81", Status: core.VulnStatusAccepted, DetectedAt: now, UpdatedAt: now},
			{ID: "rec-n1:CVE-4:nginx@1.18", NodeID: "rec-n1", CVE: "CVE-4", Pkg: "nginx", Version: "1.18", Status: core.VulnStatusQuarantined, DetectedAt: now, UpdatedAt: now},
			{ID: "rec-n2:CVE-5:openssl@1.0", NodeID: "rec-n2", CVE: "CVE-5", Pkg: "openssl", Version: "1.0", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		}
		if err := st.UpsertVulnsBatch(ctx, seed); err != nil {
			t.Fatalf("UpsertVulnsBatch: %v", err)
		}

		// Only CVE-1 remains active on rec-n1: CVE-2 flips to fixed; accepted/quarantined and rec-n2 stay untouched.
		fixed, err := st.ReconcileNodeVulns(ctx, "rec-n1", []string{"rec-n1:CVE-1:openssl@1.0"})
		if err != nil {
			t.Fatalf("ReconcileNodeVulns: %v", err)
		}
		if fixed != 1 {
			t.Fatalf("fixed count = %d, want 1", fixed)
		}

		checks := map[string]string{
			"rec-n1:CVE-1:openssl@1.0": core.VulnStatusOpen,
			"rec-n1:CVE-2:glibc@2.35":  core.VulnStatusFixed,
			"rec-n1:CVE-3:curl@7.81":   core.VulnStatusAccepted,
			"rec-n1:CVE-4:nginx@1.18":  core.VulnStatusQuarantined,
			"rec-n2:CVE-5:openssl@1.0": core.VulnStatusOpen,
		}
		for id, want := range checks {
			v, err := st.GetVuln(ctx, id)
			if err != nil {
				t.Fatalf("GetVuln(%s): %v", id, err)
			}
			if v.Status != want {
				t.Fatalf("vuln %s status = %q, want %q", id, v.Status, want)
			}
		}

		// Empty activeIDs closes all remaining open vulns on rec-n1.
		fixed, err = st.ReconcileNodeVulns(ctx, "rec-n1", nil)
		if err != nil || fixed != 1 {
			t.Fatalf("ReconcileNodeVulns empty = (%d, %v), want (1, nil)", fixed, err)
		}
		if v, _ := st.GetVuln(ctx, "rec-n1:CVE-1:openssl@1.0"); v.Status != core.VulnStatusFixed {
			t.Fatalf("expected CVE-1 fixed after empty reconcile, got %q", v.Status)
		}
	})

	t.Run("upsert_signal_incident_guards", func(t *testing.T) {
		t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
		inc1, isNew, err := st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-1", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Path traversal (2 hits)", Severity: core.SeverityInfo,
			Evidence: `{"hits":2}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil || !isNew || inc1.Severity != core.SeverityInfo {
			t.Fatalf("initial upsert = (%+v, %v, %v)", inc1, isNew, err)
		}

		// 1. Escalating or equal severity with newer timestamp refreshes title/evidence/updated_at.
		t1 := t0.Add(time.Second)
		got, isNew, err := st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-warn", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Path traversal (12 hits)", Severity: core.SeverityWarn,
			Evidence: `{"hits":12}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t1, UpdatedAt: t1,
		})
		if err != nil || isNew || got.ID != "sig-guard-1" || got.Severity != core.SeverityWarn || got.Title != "Path traversal (12 hits)" || got.Evidence != `{"hits":12}` {
			t.Fatalf("warn escalation failed: got=%+v isNew=%v err=%v", got, isNew, err)
		}

		t2 := t1.Add(time.Second)
		got, isNew, err = st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-high", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Path traversal (200 OK)", Severity: core.SeverityHigh,
			Evidence: `{"status":200}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t2, UpdatedAt: t2,
		})
		if err != nil || isNew || got.Severity != core.SeverityHigh || got.Title != "Path traversal (200 OK)" || got.Evidence != `{"status":200}` {
			t.Fatalf("high escalation failed: got=%+v isNew=%v err=%v", got, isNew, err)
		}

		// 2. Strictly lower-severity signal MUST NOT overwrite higher-severity title/evidence/updated_at.
		t3 := t2.Add(time.Second)
		got, isNew, err = st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-lower", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Path traversal (noisy 404)", Severity: core.SeverityWarn,
			Evidence: `{"status":404}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t3, UpdatedAt: t3,
		})
		if err != nil || isNew || got.ID != "sig-guard-1" {
			t.Fatalf("lower-severity upsert: got=%+v isNew=%v err=%v", got, isNew, err)
		}
		if got.Severity != core.SeverityHigh || got.Title != "Path traversal (200 OK)" || got.Evidence != `{"status":200}` || !got.UpdatedAt.Equal(t2) {
			t.Fatalf("lower-severity signal overwrote higher-severity evidence: %+v (want title='Path traversal (200 OK)', evidence='{\"status\":200}', updated_at=%v)", got, t2)
		}

		// 3. Strictly older (delayed remote) signal MUST NOT overwrite newer title/evidence/updated_at.
		got, isNew, err = st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-stale", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Delayed old signal", Severity: core.SeverityHigh,
			Evidence: `{"stale":true}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil || isNew || got.Title != "Path traversal (200 OK)" || got.Evidence != `{"status":200}` || !got.UpdatedAt.Equal(t2) {
			t.Fatalf("delayed signal overwrote newer evidence: %+v err=%v", got, err)
		}

		// 4. Actively 'resolving' incident MUST NOT have title/evidence/updated_at mutated.
		claimed, err := st.ClaimIncidentForResolve(ctx, "sig-guard-1")
		if err != nil || !claimed {
			t.Fatalf("ClaimIncidentForResolve = (%v, %v), want (true, nil)", claimed, err)
		}
		resolvingSnap, err := st.GetIncident(ctx, "sig-guard-1")
		if err != nil {
			t.Fatalf("GetIncident resolving: %v", err)
		}
		t4 := resolvingSnap.UpdatedAt.Add(10 * time.Second)
		got, isNew, err = st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "sig-guard-crit-resolving", NodeID: "msk-1", Source: "ddos_logs",
			Title: "Mutate during resolve", Severity: core.SeverityCritical,
			Evidence: `{"poisoned_target":"sshd"}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t4, UpdatedAt: t4,
		})
		if err != nil || isNew || got.ID != "sig-guard-1" {
			t.Fatalf("resolving upsert: got=%+v isNew=%v err=%v", got, isNew, err)
		}
		if got.Title != "Path traversal (200 OK)" || got.Evidence != `{"status":200}` || !got.UpdatedAt.Equal(resolvingSnap.UpdatedAt) {
			t.Fatalf("UpsertSignalIncident mutated actively resolving row: %+v", got)
		}
		if got.Severity != core.SeverityCritical || got.Status != core.IncidentStatusResolving {
			t.Fatalf("expected critical monotonic upgrade & resolving status, got %+v", got)
		}
	})

	t.Run("resolve_incidents_by_fingerprint_and_touch_heartbeat", func(t *testing.T) {
		now := time.Now().UTC()
		for _, inc := range []*core.Incident{
			{ID: "fp-hb-1", NodeID: "fp-msk-1", Source: "hub", Title: "timeout", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "heartbeat_timeout:fp-msk-1", CreatedAt: now, UpdatedAt: now},
			{ID: "fp-v-1", NodeID: "fp-msk-1", Source: "vuln_scan", Title: "v1", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "vuln:fp-msk-1:summary:abc", CreatedAt: now, UpdatedAt: now},
			{ID: "fp-v-2", NodeID: "fp-msk-1", Source: "vuln_scan", Title: "v2", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "vuln:fp-msk-1:assessment", CreatedAt: now, UpdatedAt: now},
			{ID: "fp-case", NodeID: "fp-msk-1", Source: "vuln_scan", Title: "case", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "VULN:fp-msk-1:summary:UPPER", CreatedAt: now, UpdatedAt: now},
			{ID: "fp-other", NodeID: "fp-hub-1", Source: "hub", Title: "timeout", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "heartbeat_timeout:fp-hub-1", CreatedAt: now, UpdatedAt: now},
		} {
			if err := st.SaveIncident(ctx, inc); err != nil {
				t.Fatalf("SaveIncident %s: %v", inc.ID, err)
			}
		}

		n, err := st.ResolveIncidentsByFingerprint(ctx, "fp-msk-1", "heartbeat_timeout:fp-msk-1")
		if err != nil || n != 1 {
			t.Fatalf("ResolveIncidentsByFingerprint hb = (%d, %v), want (1, nil)", n, err)
		}
		if got, _ := st.GetIncident(ctx, "fp-hb-1"); got.Status != core.IncidentStatusResolved {
			t.Fatalf("expected fp-hb-1 resolved, got %q", got.Status)
		}
		if got, _ := st.GetIncident(ctx, "fp-other"); got.Status != core.IncidentStatusOpen {
			t.Fatalf("other node incident must stay open, got %q", got.Status)
		}

		// Case-sensitive prefix match must resolve "vuln:fp-msk-1:summary:abc" without touching "VULN:..."
		n, err = st.ResolveIncidentsByFingerprint(ctx, "fp-msk-1", "vuln:fp-msk-1:summary:")
		if err != nil || n != 1 {
			t.Fatalf("ResolveIncidentsByFingerprint vuln summary = (%d, %v), want (1, nil)", n, err)
		}
		if got, _ := st.GetIncident(ctx, "fp-v-1"); got.Status != core.IncidentStatusResolved {
			t.Fatalf("expected legacy summary fp-v-1 resolved, got %q", got.Status)
		}
		if got, _ := st.GetIncident(ctx, "fp-v-2"); got.Status != core.IncidentStatusOpen {
			t.Fatalf("expected new assessment fp-v-2 open, got %q", got.Status)
		}
		if got, _ := st.GetIncident(ctx, "fp-case"); got.Status != core.IncidentStatusOpen {
			t.Fatalf("expected uppercase VULN prefix untouched (case-sensitive), got %q", got.Status)
		}

		// TouchNodeHeartbeat
		if err := st.TouchNodeHeartbeat(ctx, "missing-touch-node", now, 10); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing node, got %v", err)
		}
		if err := st.UpsertNode(ctx, &core.NodeInfo{
			ID: "fp-msk-1", Name: "fp-msk-1", Status: core.NodeStatusOnline,
			BinarySHA256: "abc", CloudProvider: "hetzner", CloudInstanceID: "123",
			LastHeartbeat: now.Add(-time.Hour), UptimeSec: 100,
		}); err != nil {
			t.Fatalf("UpsertNode: %v", err)
		}
		hb := now.Add(5 * time.Second).Truncate(time.Millisecond)
		if err := st.TouchNodeHeartbeat(ctx, "fp-msk-1", hb, 250); err != nil {
			t.Fatalf("TouchNodeHeartbeat: %v", err)
		}
		gotNode, err := st.GetNode(ctx, "fp-msk-1")
		if err != nil || !gotNode.LastHeartbeat.Equal(hb) || gotNode.UptimeSec != 250 || gotNode.CloudProvider != "hetzner" {
			t.Fatalf("unexpected node after TouchNodeHeartbeat: %+v err=%v", gotNode, err)
		}
	})

	t.Run("planned_actions_and_pending_binary_persistence", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		until := now.Add(30 * time.Minute)

		actions := []core.PlannedAction{
			{Tool: "firewall_action", Op: "block_ip", Target: "203.0.113.55", Params: map[string]any{"ttl_sec": float64(3600)}},
			{Tool: "systemd_action", Op: "restart", Target: "nginx.service"},
		}
		inc := &core.Incident{
			ID: "pa-inc-1", NodeID: "pa-node", Source: "ddos_logs", Title: "Attack",
			Severity: core.SeverityHigh, Verdict: core.VerdictAttack,
			RecommendedAction: core.ActionContain, ProposedPlan: "Block IP and restart nginx",
			PlannedActions: actions, Status: core.IncidentStatusOpen,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident with PlannedActions: %v", err)
		}
		// Mutate caller slice to verify store isolation.
		actions[0].Target = "mutated"

		gotInc, err := st.GetIncident(ctx, "pa-inc-1")
		if err != nil {
			t.Fatalf("GetIncident: %v", err)
		}
		if len(gotInc.PlannedActions) != 2 || gotInc.PlannedActions[0].Target != "203.0.113.55" || gotInc.PlannedActions[1].Tool != "systemd_action" {
			t.Fatalf("PlannedActions roundtrip mismatch: %+v", gotInc.PlannedActions)
		}

		list, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "pa-node"})
		if err != nil || len(list) != 1 || len(list[0].PlannedActions) != 2 {
			t.Fatalf("ListIncidents PlannedActions mismatch: %+v err=%v", list, err)
		}

		// Node PendingBinarySHA256 & PendingBinaryUntil roundtrip.
		if err := st.UpsertNode(ctx, &core.NodeInfo{
			ID: "pa-node", Name: "pa-node", Status: core.NodeStatusOnline,
			BinarySHA256:        strings.Repeat("a", 64),
			PendingBinarySHA256: strings.Repeat("b", 64),
			PendingBinaryUntil:  &until,
			LastHeartbeat:       now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("UpsertNode with PendingBinary: %v", err)
		}
		gotNode, err := st.GetNode(ctx, "pa-node")
		if err != nil {
			t.Fatalf("GetNode: %v", err)
		}
		if gotNode.PendingBinarySHA256 != strings.Repeat("b", 64) || gotNode.PendingBinaryUntil == nil || !gotNode.PendingBinaryUntil.Equal(until) {
			t.Fatalf("PendingBinary roundtrip mismatch: %+v", gotNode)
		}
		nodes, err := st.ListNodes(ctx)
		if err != nil {
			t.Fatalf("ListNodes: %v", err)
		}
		found := false
		for _, n := range nodes {
			if n.ID == "pa-node" {
				found = true
				if n.PendingBinarySHA256 != strings.Repeat("b", 64) || n.PendingBinaryUntil == nil || !n.PendingBinaryUntil.Equal(until) {
					t.Fatalf("ListNodes PendingBinary mismatch: %+v", n)
				}
			}
		}
		if !found {
			t.Fatal("pa-node missing from ListNodes")
		}
	})

	t.Run("cross_node_overwrite_rejection", func(t *testing.T) {
		now := time.Now().UTC()

		// 1. Vulns: victim node-a has a critical KEV finding.
		victimVuln := &core.VulnFinding{
			ID: "victim-node:CVE-2026-9999:openssl@3.0.1", NodeID: "victim-node",
			CVE: "CVE-2026-9999", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0.1",
			Exposed: true, Status: core.VulnStatusOpen, Summary: "critical KEV",
			DetectedAt: now, UpdatedAt: now,
		}
		if err := st.UpsertVuln(ctx, victimVuln); err != nil {
			t.Fatalf("UpsertVuln victim: %v", err)
		}
		// Same-node idempotent re-upsert MUST succeed.
		if err := st.UpsertVuln(ctx, victimVuln); err != nil {
			t.Fatalf("same-node idempotent UpsertVuln must succeed: %v", err)
		}

		// Attacker node-b attempts to silence victim's vuln via global PK collision.
		spoofedVuln := &core.VulnFinding{
			ID: victimVuln.ID, NodeID: "attacker-node",
			CVE: "CVE-2026-9999", KEV: false, CVSS: 0, Pkg: "openssl", Version: "3.0.1",
			Exposed: false, Status: core.VulnStatusFixed, Summary: "silenced",
			DetectedAt: now, UpdatedAt: now,
		}
		if err := st.UpsertVuln(ctx, spoofedVuln); !errors.Is(err, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on cross-node UpsertVuln, got %v", err)
		}
		// Batch upsert containing a cross-node collision MUST fail and roll back atomically.
		batchErr := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
			{ID: "attacker-node:CVE-2026-1111:curl@8.0", NodeID: "attacker-node", CVE: "CVE-2026-1111", Pkg: "curl", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
			*spoofedVuln,
		})
		if !errors.Is(batchErr, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on cross-node UpsertVulnsBatch, got %v", batchErr)
		}
		// Verify rollback: attacker's sibling item was NOT persisted.
		if _, err := st.GetVuln(ctx, "attacker-node:CVE-2026-1111:curl@8.0"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected rolled-back sibling vuln not found, got %v", err)
		}
		// SyncNodeVulns with cross-node ID collision MUST reject and preserve victim.
		if _, err := st.SyncNodeVulns(ctx, "attacker-node", []core.VulnFinding{*spoofedVuln}, true); !errors.Is(err, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on cross-node SyncNodeVulns, got %v", err)
		}
		// SyncNodeVulns with mismatched NodeID field MUST reject.
		if _, err := st.SyncNodeVulns(ctx, "attacker-node", []core.VulnFinding{*victimVuln}, false); !errors.Is(err, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on NodeID mismatch in SyncNodeVulns, got %v", err)
		}
		// Verify victim vuln is 100% untouched.
		afterV, err := st.GetVuln(ctx, victimVuln.ID)
		if err != nil || afterV.NodeID != "victim-node" || !afterV.KEV || afterV.CVSS != 9.8 || afterV.Status != core.VulnStatusOpen {
			t.Fatalf("victim vuln tampered: %+v err=%v", afterV, err)
		}

		// 2. Audit actions cross-node protection.
		victimAct := &core.ActionRecord{
			ID: "xnode-act-1", IncidentID: "inc-x", NodeID: "victim-node",
			ActionType: "firewall_action", Target: "203.0.113.1", Status: core.ActionStatusApplied,
			SnapshotJSON: `{"ok":true}`, CreatedAt: now,
		}
		if err := st.SaveAction(ctx, victimAct); err != nil {
			t.Fatalf("SaveAction victim: %v", err)
		}
		if err := st.SaveAction(ctx, victimAct); err != nil {
			t.Fatalf("same-node idempotent SaveAction must succeed: %v", err)
		}
		spoofedAct := *victimAct
		spoofedAct.NodeID = "attacker-node"
		spoofedAct.Status = core.ActionStatusUndone
		if err := st.SaveAction(ctx, &spoofedAct); !errors.Is(err, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on cross-node SaveAction, got %v", err)
		}
		if afterA, err := st.GetAction(ctx, victimAct.ID); err != nil || afterA.NodeID != "victim-node" || afterA.Status != core.ActionStatusApplied {
			t.Fatalf("victim action tampered: %+v err=%v", afterA, err)
		}

		// 3. Evidence cross-node protection.
		victimEv := &core.EvidenceItem{
			ID: "xnode-ev-1", IncidentID: "inc-x", NodeID: "victim-node",
			Kind: "log", Path: "/var/log/auth.log", Summary: "original evidence", CreatedAt: now,
		}
		if err := st.SaveEvidence(ctx, victimEv); err != nil {
			t.Fatalf("SaveEvidence victim: %v", err)
		}
		if err := st.SaveEvidence(ctx, victimEv); err != nil {
			t.Fatalf("same-node idempotent SaveEvidence must succeed: %v", err)
		}
		spoofedEv := *victimEv
		spoofedEv.NodeID = "attacker-node"
		spoofedEv.Summary = "tampered evidence"
		if err := st.SaveEvidence(ctx, &spoofedEv); !errors.Is(err, ErrCrossNodeConflict) {
			t.Fatalf("expected ErrCrossNodeConflict on cross-node SaveEvidence, got %v", err)
		}
		evs, err := st.ListEvidence(ctx, "inc-x")
		if err != nil || len(evs) != 1 || evs[0].Summary != "original evidence" || evs[0].NodeID != "victim-node" {
			t.Fatalf("victim evidence tampered: %+v err=%v", evs, err)
		}
	})

	t.Run("atomic_tg_message_id_and_claim_cas_concurrency", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		if err := st.SaveIncident(ctx, &core.Incident{
			ID: "cas-inc-1", NodeID: "cas-node", Source: "intrusion", Title: "SSH intrusion",
			Severity: core.SeverityCritical, Verdict: core.VerdictAttack,
			Summary: "Active brute force", Evidence: `{"ip":"198.51.100.77"}`,
			Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		// UpdateIncidentTGMessageID updates ONLY tg_message_id.
		if err := st.UpdateIncidentTGMessageID(ctx, "cas-inc-1", 424242); err != nil {
			t.Fatalf("UpdateIncidentTGMessageID: %v", err)
		}
		if err := st.UpdateIncidentTGMessageID(ctx, "missing-tg-inc", 1); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for missing incident, got %v", err)
		}
		got, err := st.GetIncident(ctx, "cas-inc-1")
		if err != nil || got.TGMessageID != 424242 || got.Status != core.IncidentStatusOpen || got.Severity != core.SeverityCritical || got.Evidence != `{"ip":"198.51.100.77"}` || !got.UpdatedAt.Equal(now) {
			t.Fatalf("UpdateIncidentTGMessageID unexpected state: %+v err=%v", got, err)
		}

		// 16 concurrent callers race ClaimIncidentForResolve -> EXACTLY 1 wins!
		const racers = 16
		start := make(chan struct{})
		var wins atomic.Int32
		var errCount atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := st.ClaimIncidentForResolve(ctx, "cas-inc-1")
				if err != nil {
					errCount.Add(1)
					return
				}
				if ok {
					wins.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if errCount.Load() != 0 {
			t.Fatalf("ClaimIncidentForResolve had %d errors", errCount.Load())
		}
		if wins.Load() != 1 {
			t.Fatalf("ClaimIncidentForResolve concurrent wins = %d, want exactly 1", wins.Load())
		}
		if got, _ := st.GetIncident(ctx, "cas-inc-1"); got.Status != core.IncidentStatusResolving {
			t.Fatalf("expected status resolving after claim, got %q", got.Status)
		}

		// Claiming non-open or missing rows MUST return (false, nil).
		for _, status := range []string{core.IncidentStatusResolved, core.IncidentStatusContained, core.IncidentStatusMuted, core.IncidentStatusIgnored} {
			id := "cas-closed-" + status
			if err := st.SaveIncident(ctx, &core.Incident{
				ID: id, NodeID: "cas-node", Source: "s", Title: status,
				Severity: core.SeverityWarn, Status: status, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("SaveIncident %s: %v", id, err)
			}
			ok, err := st.ClaimIncidentForResolve(ctx, id)
			if err != nil || ok {
				t.Fatalf("ClaimIncidentForResolve on %s = (%v, %v), want (false, nil)", status, ok, err)
			}
		}
		if ok, err := st.ClaimIncidentForResolve(ctx, "nonexistent-cas"); err != nil || ok {
			t.Fatalf("ClaimIncidentForResolve missing = (%v, %v), want (false, nil)", ok, err)
		}

		// ResetOrphanedResolvingIncidents resets stuck 'resolving' back to 'open'.
		resetN, err := st.ResetOrphanedResolvingIncidents(ctx)
		if err != nil || resetN < 1 {
			t.Fatalf("ResetOrphanedResolvingIncidents = (%d, %v), want >= 1", resetN, err)
		}
		if got, _ := st.GetIncident(ctx, "cas-inc-1"); got.Status != core.IncidentStatusOpen {
			t.Fatalf("expected cas-inc-1 reset to open, got %q", got.Status)
		}
		if got, _ := st.GetIncident(ctx, "cas-closed-muted"); got.Status != core.IncidentStatusMuted {
			t.Fatalf("closed incident status changed by ResetOrphanedResolvingIncidents: %q", got.Status)
		}
	})

	t.Run("save_triage_result_never_reopens_closed_or_downgrades_severity", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)

		// Active incident: SaveTriageResult updates triage fields + planned_actions + monotonic severity
		// without clobbering status, evidence, title, or tg_message_id.
		if err := st.SaveIncident(ctx, &core.Incident{
			ID: "tr-open-1", NodeID: "tr-node", Source: "intrusion", Title: "Original title",
			Severity: core.SeverityHigh, Evidence: `{"fresh":"evidence"}`,
			Status: core.IncidentStatusOpen, TGMessageID: 7777, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SaveIncident open: %v", err)
		}
		if err := st.SaveTriageResult(ctx, core.Incident{
			ID:                "tr-open-1",
			Title:             "Should NOT overwrite title",
			Evidence:          "Should NOT overwrite evidence",
			Status:            core.IncidentStatusResolved, // Should NOT modify status
			TGMessageID:       0,                           // Should NOT clobber tg_message_id
			Severity:          core.SeverityWarn,           // Lower severity -> MUST NOT downgrade high!
			Verdict:           core.VerdictAttack,
			Summary:           "Triaged summary",
			CanResolve:        true,
			RecommendedAction: core.ActionContain,
			ProposedPlan:      "Block attacker",
			PlannedActions:    []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "198.51.100.88"}},
			RiskLevel:         "high",
			UpdatedAt:         now.Add(time.Second),
		}); err != nil {
			t.Fatalf("SaveTriageResult open: %v", err)
		}
		got, err := st.GetIncident(ctx, "tr-open-1")
		if err != nil {
			t.Fatalf("GetIncident tr-open-1: %v", err)
		}
		if got.Status != core.IncidentStatusOpen || got.Title != "Original title" || got.Evidence != `{"fresh":"evidence"}` || got.TGMessageID != 7777 {
			t.Fatalf("SaveTriageResult clobbered protected columns: %+v", got)
		}
		if got.Severity != core.SeverityHigh {
			t.Fatalf("SaveTriageResult downgraded severity: got %q, want high", got.Severity)
		}
		if got.Summary != "Triaged summary" || got.Verdict != core.VerdictAttack || !got.CanResolve ||
			got.RecommendedAction != core.ActionContain || got.ProposedPlan != "Block attacker" ||
			len(got.PlannedActions) != 1 || got.PlannedActions[0].Target != "198.51.100.88" {
			t.Fatalf("SaveTriageResult did not persist triage fields: %+v", got)
		}
		// Monotonic severity UPGRADE (high -> critical) MUST apply.
		if err := st.SaveTriageResult(ctx, core.Incident{
			ID: "tr-open-1", Severity: core.SeverityCritical, Summary: "Escalated", Verdict: core.VerdictCompromise,
			RecommendedAction: core.ActionContain, UpdatedAt: now.Add(2 * time.Second),
		}); err != nil {
			t.Fatalf("SaveTriageResult escalate: %v", err)
		}
		if got, _ := st.GetIncident(ctx, "tr-open-1"); got.Severity != core.SeverityCritical || got.Summary != "Escalated" {
			t.Fatalf("expected critical severity upgrade, got %+v", got)
		}

		// Closed/muted/ignored incidents MUST NEVER be reopened or modified by SaveTriageResult.
		for _, closedStatus := range []string{core.IncidentStatusResolved, core.IncidentStatusContained, core.IncidentStatusMuted, core.IncidentStatusIgnored} {
			id := "tr-closed-" + closedStatus
			if err := st.SaveIncident(ctx, &core.Incident{
				ID: id, NodeID: "tr-node", Source: "intrusion", Title: "Closed",
				Severity: core.SeverityWarn, Summary: "already closed",
				Status: closedStatus, CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("SaveIncident %s: %v", id, err)
			}
			if err := st.SaveTriageResult(ctx, core.Incident{
				ID: id, Status: core.IncidentStatusOpen, Severity: core.SeverityCritical,
				Summary: "LATE TRIAGE MUST NOT APPLY", Verdict: core.VerdictCompromise,
				RecommendedAction: core.ActionContain, UpdatedAt: now.Add(time.Minute),
			}); err != nil {
				t.Fatalf("SaveTriageResult closed %s: %v", id, err)
			}
			after, err := st.GetIncident(ctx, id)
			if err != nil {
				t.Fatalf("GetIncident %s: %v", id, err)
			}
			if after.Status != closedStatus || after.Summary != "already closed" || after.Severity != core.SeverityWarn {
				t.Fatalf("SaveTriageResult modified %s incident: %+v", closedStatus, after)
			}
		}
	})

	t.Run("list_active_tamper_incidents", func(t *testing.T) {
		now := time.Now().UTC()
		bigEvidence := strings.Repeat("E", 4096)
		seed := []*core.Incident{
			{ID: "tmp-open-log", NodeID: "tmp-n1", Source: "hub", Title: "log tamper", Severity: core.SeverityCritical, Evidence: bigEvidence, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:tmp-n1", CreatedAt: now, UpdatedAt: now},
			{ID: "tmp-rsv-bin", NodeID: "tmp-n1", Source: "hub", Title: "bin tamper", Severity: core.SeverityCritical, Evidence: bigEvidence, Status: core.IncidentStatusResolving, Fingerprint: "binary_sha256:tmp-n1", CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second)},
			{ID: "tmp-res-id", NodeID: "tmp-n1", Source: "hub", Title: "id resolved", Severity: core.SeverityCritical, Evidence: bigEvidence, Status: core.IncidentStatusResolved, Fingerprint: "node_identity_tampered:tmp-n1", CreatedAt: now, UpdatedAt: now},
			{ID: "tmp-unrelated", NodeID: "tmp-n1", Source: "services", Title: "svc down", Severity: core.SeverityHigh, Evidence: bigEvidence, Status: core.IncidentStatusOpen, Fingerprint: "service_down:tmp-n1:nginx", CreatedAt: now, UpdatedAt: now},
			{ID: "tmp-other-node", NodeID: "tmp-n2", Source: "hub", Title: "other node", Severity: core.SeverityCritical, Evidence: bigEvidence, Status: core.IncidentStatusOpen, Fingerprint: "log_tampering:tmp-n2", CreatedAt: now, UpdatedAt: now},
		}
		for _, inc := range seed {
			if err := st.SaveIncident(ctx, inc); err != nil {
				t.Fatalf("SaveIncident %s: %v", inc.ID, err)
			}
		}

		got, err := st.ListActiveTamperIncidents(ctx, "tmp-n1", []string{
			"log_tampering:tmp-n1",
			"node_identity_tampered:tmp-n1",
			"binary_sha256:tmp-n1",
		})
		if err != nil {
			t.Fatalf("ListActiveTamperIncidents: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("ListActiveTamperIncidents returned %d rows, want 2: %+v", len(got), got)
		}
		for _, inc := range got {
			if inc.Evidence != "" {
				t.Fatalf("ListActiveTamperIncidents must omit full evidence blob, got len=%d", len(inc.Evidence))
			}
			if inc.ID != "tmp-open-log" && inc.ID != "tmp-rsv-bin" {
				t.Fatalf("unexpected tamper incident returned: %+v", inc)
			}
		}
	})

	t.Run("sync_node_vulns_partial_and_zero_finding_reconcile", func(t *testing.T) {
		now := time.Now().UTC()
		initial := []core.VulnFinding{
			{ID: "sync-n1:CVE-1:openssl@3.0", NodeID: "sync-n1", CVE: "CVE-1", KEV: true, CVSS: 9.8, Pkg: "openssl", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
			{ID: "sync-n1:CVE-2:curl@8.0", NodeID: "sync-n1", CVE: "CVE-2", KEV: false, CVSS: 7.5, Pkg: "curl", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
			{ID: "sync-n1:CVE-3:zlib@1.2", NodeID: "sync-n1", CVE: "CVE-3", KEV: false, CVSS: 5.0, Pkg: "zlib", Status: core.VulnStatusAccepted, DetectedAt: now, UpdatedAt: now},
		}
		if _, err := st.SyncNodeVulns(ctx, "sync-n1", initial, true); err != nil {
			t.Fatalf("SyncNodeVulns initial: %v", err)
		}
		if err := st.UpsertVuln(ctx, &core.VulnFinding{
			ID: "sync-n2:CVE-9:ssh@9.0", NodeID: "sync-n2", CVE: "CVE-9", KEV: true, CVSS: 9.1, Pkg: "openssh", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("UpsertVuln sync-n2: %v", err)
		}

		// 1. complete=false upserts new finding WITHOUT wiping existing open findings.
		reconciled, err := st.SyncNodeVulns(ctx, "sync-n1", []core.VulnFinding{
			{ID: "sync-n1:CVE-4:nginx@1.24", NodeID: "sync-n1", CVE: "CVE-4", CVSS: 6.5, Pkg: "nginx", Status: core.VulnStatusOpen},
		}, false)
		if err != nil || reconciled != 0 {
			t.Fatalf("SyncNodeVulns partial = (%d, %v), want (0, nil)", reconciled, err)
		}
		if v, _ := st.GetVuln(ctx, "sync-n1:CVE-1:openssl@3.0"); v.Status != core.VulnStatusOpen {
			t.Fatalf("partial sync wiped CVE-1: %+v", v)
		}

		// 2. complete=true with subset reconciles absent open vulns while preserving accepted.
		reconciled, err = st.SyncNodeVulns(ctx, "sync-n1", []core.VulnFinding{
			{ID: "sync-n1:CVE-1:openssl@3.0", NodeID: "sync-n1", CVE: "CVE-1", KEV: true, CVSS: 9.8, Pkg: "openssl", Status: core.VulnStatusOpen},
		}, true)
		if err != nil || reconciled != 2 {
			t.Fatalf("SyncNodeVulns subset = (%d, %v), want (2, nil)", reconciled, err)
		}
		if v, _ := st.GetVuln(ctx, "sync-n1:CVE-2:curl@8.0"); v.Status != core.VulnStatusFixed {
			t.Fatalf("expected CVE-2 fixed, got %q", v.Status)
		}
		if v, _ := st.GetVuln(ctx, "sync-n1:CVE-4:nginx@1.24"); v.Status != core.VulnStatusFixed {
			t.Fatalf("expected CVE-4 fixed, got %q", v.Status)
		}
		if v, _ := st.GetVuln(ctx, "sync-n1:CVE-3:zlib@1.2"); v.Status != core.VulnStatusAccepted {
			t.Fatalf("expected CVE-3 accepted preserved, got %q", v.Status)
		}

		// 3. complete=true with ZERO findings (patched host!) clears remaining open KEVs!
		reconciled, err = st.SyncNodeVulns(ctx, "sync-n1", nil, true)
		if err != nil || reconciled != 1 {
			t.Fatalf("SyncNodeVulns zero-finding reconcile = (%d, %v), want (1, nil)", reconciled, err)
		}
		if v, _ := st.GetVuln(ctx, "sync-n1:CVE-1:openssl@3.0"); v.Status != core.VulnStatusFixed {
			t.Fatalf("expected patched host KEV CVE-1 cleared to fixed, got %q", v.Status)
		}
		// Other node MUST remain untouched.
		if v, _ := st.GetVuln(ctx, "sync-n2:CVE-9:ssh@9.0"); v.Status != core.VulnStatusOpen {
			t.Fatalf("other node vuln touched by sync-n1 reconcile: %+v", v)
		}
	})

	t.Run("delete_node_cascade_cleanup", func(t *testing.T) {
		now := time.Now().UTC()
		if err := st.UpsertNode(ctx, &core.NodeInfo{ID: "del_1", Name: "del_1", Status: core.NodeStatusOnline}); err != nil {
			t.Fatalf("UpsertNode del_1: %v", err)
		}
		if err := st.UpsertNode(ctx, &core.NodeInfo{ID: "delX1", Name: "delX1", Status: core.NodeStatusOnline}); err != nil {
			t.Fatalf("UpsertNode delX1: %v", err)
		}
		for _, k := range []string{
			"hub:pubkey:del_1",
			"hub:probe_url:del_1",
			"hub:probe_result:del_1",
			"ports:del_1",       // non-hub baseline must NOT be deleted
			"hub:pubkey:delX1",  // wildcard '_' lookalike must NOT be deleted
			"hub:pubkey:del_10", // prefix lookalike must NOT be deleted
		} {
			if err := st.SetBaseline(ctx, k, `{"ok":true}`); err != nil {
				t.Fatalf("SetBaseline %s: %v", k, err)
			}
		}
		if err := st.SaveNodeSnapshot(ctx, &core.NodeSnapshot{NodeID: "del_1", CollectedAt: now}); err != nil {
			t.Fatalf("SaveNodeSnapshot: %v", err)
		}
		if err := st.UpsertVuln(ctx, &core.VulnFinding{ID: "del_1:CVE-1:pkg@1", NodeID: "del_1", CVE: "CVE-1", Pkg: "pkg", Status: core.VulnStatusOpen}); err != nil {
			t.Fatalf("UpsertVuln: %v", err)
		}
		if err := st.SaveIncident(ctx, &core.Incident{ID: "del_1-inc", NodeID: "del_1", Source: "s", Title: "t", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen}); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}
		if err := st.AppendSignedEvent(ctx, &core.SignedEvent{
			Seq: 1, NodeID: "del_1", EventType: "enroll", PrevHash: "", Hash: "h1", Signature: "s1", PayloadJSON: `{}`, TS: now,
		}); err != nil {
			t.Fatalf("AppendSignedEvent: %v", err)
		}

		if err := st.DeleteNode(ctx, "del_1"); err != nil {
			t.Fatalf("DeleteNode: %v", err)
		}
		if _, err := st.GetNodeSnapshot(ctx, "del_1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected del_1 snapshot deleted, got %v", err)
		}
		if _, err := st.GetVuln(ctx, "del_1:CVE-1:pkg@1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected del_1 vuln deleted, got %v", err)
		}
		if _, err := st.GetIncident(ctx, "del_1-inc"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected del_1 incident deleted, got %v", err)
		}
		for _, goneKey := range []string{"hub:pubkey:del_1", "hub:probe_url:del_1", "hub:probe_result:del_1"} {
			if _, err := st.GetBaseline(ctx, goneKey); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("expected hub baseline %s deleted, got %v", goneKey, err)
			}
		}
		for _, keptKey := range []string{"ports:del_1", "hub:pubkey:delX1", "hub:pubkey:del_10"} {
			if _, err := st.GetBaseline(ctx, keptKey); err != nil {
				t.Fatalf("expected baseline %s preserved, got %v", keptKey, err)
			}
		}
		// event_chain MUST remain untouched!
		if evs, err := st.ListSignedEvents(ctx, "del_1", 0, 10); err != nil || len(evs) != 1 {
			t.Fatalf("DeleteNode must never touch event_chain: evs=%+v err=%v", evs, err)
		}
	})

	t.Run("prune_old_data_extended_and_archive_event_chain", func(t *testing.T) {
		now := time.Now().UTC()
		old400d := now.AddDate(0, 0, -400)
		old100d := now.AddDate(0, 0, -100)
		old40d := now.AddDate(0, 0, -40)
		old20d := now.AddDate(0, 0, -20)
		recent2d := now.AddDate(0, 0, -2)
		idle36h := now.Add(-36 * time.Hour)
		recent2h := now.Add(-2 * time.Hour)

		if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
			{ID: "p-v-old-fixed", NodeID: "p-n1", CVE: "CVE-1", Pkg: "a", Status: core.VulnStatusFixed, DetectedAt: old20d, UpdatedAt: old20d},
			{ID: "p-v-new-fixed", NodeID: "p-n1", CVE: "CVE-2", Pkg: "b", Status: core.VulnStatusFixed, DetectedAt: recent2d, UpdatedAt: recent2d},
			{ID: "p-v-400d-acc", NodeID: "p-n1", CVE: "CVE-3A", Pkg: "c1", Status: core.VulnStatusAccepted, DetectedAt: old400d, UpdatedAt: old400d},
			{ID: "p-v-old-acc", NodeID: "p-n1", CVE: "CVE-3", Pkg: "c", Status: core.VulnStatusAccepted, DetectedAt: old40d, UpdatedAt: old40d},
			{ID: "p-v-new-acc", NodeID: "p-n1", CVE: "CVE-4", Pkg: "d", Status: core.VulnStatusAccepted, DetectedAt: recent2d, UpdatedAt: recent2d},
			{ID: "p-v-old-quar", NodeID: "p-n1", CVE: "CVE-5", Pkg: "e", Status: core.VulnStatusQuarantined, DetectedAt: old400d, UpdatedAt: old400d},
			{ID: "p-v-old-open", NodeID: "p-n1", CVE: "CVE-6", Pkg: "f", Status: core.VulnStatusOpen, DetectedAt: old40d, UpdatedAt: old40d},
		}); err != nil {
			t.Fatalf("UpsertVulnsBatch: %v", err)
		}
		for _, inc := range []*core.Incident{
			{ID: "p-ddos-stale", NodeID: "p-n1", Source: "ddos_logs", Title: "old brute", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "ssh_brute:p-n1:1.2.3.4", CreatedAt: idle36h, UpdatedAt: idle36h},
			{ID: "p-ddos-fresh", NodeID: "p-n1", Source: "ddos_logs", Title: "fresh brute", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "ssh_brute:p-n1:5.6.7.8", CreatedAt: recent2h, UpdatedAt: recent2h},
			{ID: "p-svc-old", NodeID: "p-n1", Source: "services", Title: "svc down", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "service_down:p-n1:x", CreatedAt: idle36h, UpdatedAt: idle36h},
		} {
			if err := st.SaveIncident(ctx, inc); err != nil {
				t.Fatalf("SaveIncident: %v", err)
			}
		}
		for _, act := range []*core.ActionRecord{
			{ID: "p-act-old-conf", NodeID: "p-n1", ActionType: "fw", Target: "1.1.1.1", Status: core.ActionStatusConfirmed, CreatedAt: old100d},
			{ID: "p-act-old-fail", NodeID: "p-n1", ActionType: "fw", Target: "1.1.1.2", Status: core.ActionStatusFailed, CreatedAt: old100d},
			{ID: "p-act-old-applied", NodeID: "p-n1", ActionType: "fw", Target: "1.1.1.3", Status: core.ActionStatusApplied, CreatedAt: old100d},
			{ID: "p-act-new-conf", NodeID: "p-n1", ActionType: "fw", Target: "1.1.1.4", Status: core.ActionStatusConfirmed, CreatedAt: recent2d},
		} {
			if err := st.SaveAction(ctx, act); err != nil {
				t.Fatalf("SaveAction %s: %v", act.ID, err)
			}
		}
		// Detached evidence (incident_id = "") older than retention vs recent.
		if err := st.SaveEvidence(ctx, &core.EvidenceItem{ID: "p-ev-empty-old", IncidentID: "", NodeID: "p-n1", Kind: "log", CreatedAt: old100d}); err != nil {
			t.Fatalf("SaveEvidence old empty: %v", err)
		}
		if err := st.SaveEvidence(ctx, &core.EvidenceItem{ID: "p-ev-empty-new", IncidentID: "", NodeID: "p-n1", Kind: "log", CreatedAt: recent2d}); err != nil {
			t.Fatalf("SaveEvidence new empty: %v", err)
		}

		// Event chain entries for ArchiveEventChain test.
		for seq := int64(1); seq <= 3; seq++ {
			if err := st.AppendSignedEvent(ctx, &core.SignedEvent{
				Seq: seq, NodeID: "arch-n1", EventType: "heartbeat",
				PrevHash: "prev", Hash: "hash-" + string(rune('0'+seq)),
				Signature: "sig", PayloadJSON: `{"ok":true}`, TS: old100d.Add(time.Duration(seq) * time.Second),
			}); err != nil {
				t.Fatalf("AppendSignedEvent %d: %v", seq, err)
			}
		}

		if _, err := st.PruneOldData(ctx, core.RetentionPolicy{MetricsDays: 14, ResolvedIncidentsDays: 90}); err != nil {
			t.Fatalf("PruneOldData: %v", err)
		}

		// Vulns checks: fixed >14d and accepted >365d without active trust_rules are pruned;
		// accepted <365d and quarantined vulns are NEVER auto-pruned.
		for _, prunedID := range []string{"p-v-old-fixed", "p-v-400d-acc"} {
			if _, err := st.GetVuln(ctx, prunedID); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("expected vuln %s pruned, got err=%v", prunedID, err)
			}
		}
		for _, keptID := range []string{"p-v-new-fixed", "p-v-old-acc", "p-v-new-acc", "p-v-old-quar", "p-v-old-open"} {
			if _, err := st.GetVuln(ctx, keptID); err != nil {
				t.Fatalf("expected vuln %s kept, got err=%v", keptID, err)
			}
		}

		// Terminal audit_actions checks.
		for _, prunedID := range []string{"p-act-old-conf", "p-act-old-fail"} {
			if _, err := st.GetAction(ctx, prunedID); !errors.Is(err, core.ErrNotFound) {
				t.Fatalf("expected terminal action %s pruned, got err=%v", prunedID, err)
			}
		}
		for _, keptID := range []string{"p-act-old-applied", "p-act-new-conf"} {
			if _, err := st.GetAction(ctx, keptID); err != nil {
				t.Fatalf("expected action %s kept, got err=%v", keptID, err)
			}
		}

		// Detached evidence checks.
		emptyEvs, err := st.ListEvidence(ctx, "")
		if err != nil {
			t.Fatalf("ListEvidence empty: %v", err)
		}
		foundOld, foundNew := false, false
		for _, ev := range emptyEvs {
			if ev.ID == "p-ev-empty-old" {
				foundOld = true
			}
			if ev.ID == "p-ev-empty-new" {
				foundNew = true
			}
		}
		if foundOld || !foundNew {
			t.Fatalf("detached evidence pruning mismatch: foundOld=%v foundNew=%v", foundOld, foundNew)
		}

		// DDoS auto-resolve checks.
		if inc, _ := st.GetIncident(ctx, "p-ddos-stale"); inc.Status != core.IncidentStatusResolved {
			t.Fatalf("expected p-ddos-stale auto-resolved, got %q", inc.Status)
		}
		if inc, _ := st.GetIncident(ctx, "p-ddos-fresh"); inc.Status != core.IncidentStatusOpen {
			t.Fatalf("expected p-ddos-fresh still open, got %q", inc.Status)
		}
		if inc, _ := st.GetIncident(ctx, "p-svc-old"); inc.Status != core.IncidentStatusOpen {
			t.Fatalf("expected non-ddos p-svc-old still open, got %q", inc.Status)
		}

		// ArchiveEventChain export (seq <= 2) + digest verification + non-mutation check.
		var buf bytes.Buffer
		archRes, err := st.ArchiveEventChain(ctx, "arch-n1", 2, &buf)
		if err != nil {
			t.Fatalf("ArchiveEventChain: %v", err)
		}
		sum := sha256.Sum256(buf.Bytes())
		wantSHA := hex.EncodeToString(sum[:])
		if archRes.Count != 2 || archRes.MinSeq != 1 || archRes.MaxSeq != 2 || archRes.TipHash != "hash-2" || archRes.SHA256 != wantSHA {
			t.Fatalf("unexpected ArchiveEventChain result: %+v (want sha=%s)", archRes, wantSHA)
		}
		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 JSONL lines, got %d", len(lines))
		}
		var ev1 core.SignedEvent
		if err := json.Unmarshal([]byte(lines[0]), &ev1); err != nil || ev1.Seq != 1 || ev1.Hash != "hash-1" {
			t.Fatalf("invalid JSONL line 0: %q err=%v", lines[0], err)
		}
		// Full export (maxSeq == 0) exports all 3 rows, and event_chain stays untouched.
		buf.Reset()
		allRes, err := st.ArchiveEventChain(ctx, "arch-n1", 0, &buf)
		if err != nil || allRes.Count != 3 || allRes.MaxSeq != 3 || allRes.TipHash != "hash-3" {
			t.Fatalf("ArchiveEventChain all = (%+v, %v), want count=3", allRes, err)
		}
		if evs, err := st.ListSignedEvents(ctx, "arch-n1", 0, 10); err != nil || len(evs) != 3 {
			t.Fatalf("ArchiveEventChain or PruneOldData mutated event_chain: evs=%+v err=%v", evs, err)
		}
	})
}
