package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/core"
)

func testPostgresDSN() string {
	if dsn := os.Getenv("VIGIL_TEST_POSTGRES_DSN"); dsn != "" {
		return dsn
	}
	return os.Getenv("VIGIL_TEST_PG_DSN")
}

func TestMemoryStoreContract(t *testing.T) {
	st := NewMemoryStore()
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	runStoreContractTests(t, st)
}

func TestPostgresStoreContract(t *testing.T) {
	dsn := testPostgresDSN()
	if dsn == "" {
		t.Skip("VIGIL_TEST_POSTGRES_DSN / VIGIL_TEST_PG_DSN not set; skipping live PostgreSQL contract tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("Open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping postgres: %v", err)
	}

	// Reset tables cleanly before running the contract suite.
	// Temporarily disable the BEFORE TRUNCATE trigger only for test setup, then re-enable it.
	if _, err := st.pool.Exec(ctx, `ALTER TABLE event_chain DISABLE TRIGGER trg_event_chain_no_truncate`); err != nil {
		t.Fatalf("disable truncate trigger for test reset: %v", err)
	}
	_, err = st.pool.Exec(ctx, `
		TRUNCATE TABLE
			incidents, agent_steps, audit_actions, trust_rules,
			baselines, vulns, nodes, node_snapshots, event_chain, llm_usage,
			evidence, metrics_history
		RESTART IDENTITY
	`)
	if enableErr := func() error {
		_, e := st.pool.Exec(ctx, `ALTER TABLE event_chain ENABLE TRIGGER trg_event_chain_no_truncate`)
		return e
	}(); enableErr != nil {
		t.Fatalf("re-enable truncate trigger: %v", enableErr)
	}
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	runStoreContractTests(t, st)

	// Explicitly assert DB-level append-only triggers forbid UPDATE, DELETE, and TRUNCATE on event_chain.
	if _, err := st.pool.Exec(ctx,
		`UPDATE event_chain SET event_type = 'tampered' WHERE node_id = 'node-a' AND seq = 1`,
	); err == nil {
		t.Fatal("expected UPDATE on event_chain to fail due to append-only trigger")
	}
	if _, err := st.pool.Exec(ctx,
		`DELETE FROM event_chain WHERE node_id = 'node-a' AND seq = 1`,
	); err == nil {
		t.Fatal("expected DELETE on event_chain to fail due to append-only trigger")
	}
	if _, err := st.pool.Exec(ctx, `TRUNCATE TABLE event_chain`); err == nil {
		t.Fatal("expected TRUNCATE on event_chain to fail due to BEFORE TRUNCATE trigger")
	}

	// Verify row was untouched.
	evs, err := st.ListSignedEvents(ctx, "node-a", 0, 10)
	if err != nil || len(evs) != 2 || evs[0].EventType != "heartbeat" {
		t.Fatalf("event_chain modified despite trigger: evs=%+v err=%v", evs, err)
	}
}

func runStoreContractTests(t *testing.T, s core.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("incidents_steps_evidence", func(t *testing.T) {
		inc := &core.Incident{
			ID:                "inc-1",
			NodeID:            "node-a",
			Source:            "intrusion",
			Title:             "SSH brute force",
			Severity:          core.SeverityHigh,
			Verdict:           core.VerdictAttack,
			Summary:           "Multiple failed logins",
			Evidence:          "auth.log excerpt",
			CanResolve:        true,
			RecommendedAction: core.ActionContain,
			ProposedPlan:      "Block offending IP",
			RiskLevel:         "low",
			Fingerprint:       "fp-ssh-1",
		}
		if err := s.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		// Upsert should preserve CreatedAt and update mutable fields.
		incUpdate := *inc
		incUpdate.Title = "SSH brute force (updated)"
		incUpdate.UpdatedAt = inc.UpdatedAt.Add(time.Second)
		if err := s.SaveIncident(ctx, &incUpdate); err != nil {
			t.Fatalf("SaveIncident update: %v", err)
		}

		got, err := s.GetIncident(ctx, "inc-1")
		if err != nil {
			t.Fatalf("GetIncident: %v", err)
		}
		if got.Title != "SSH brute force (updated)" || !got.CanResolve || got.RecommendedAction != core.ActionContain {
			t.Fatalf("unexpected incident: %+v", got)
		}

		byFP, err := s.GetIncidentByFingerprint(ctx, "node-a", "fp-ssh-1")
		if err != nil || byFP.ID != "inc-1" {
			t.Fatalf("GetIncidentByFingerprint: got=%+v err=%v", byFP, err)
		}

		// Second incident for filtering/offset/limit checks.
		inc2 := &core.Incident{
			ID: "inc-2", NodeID: "node-b", Source: "survival", Title: "Disk full",
			Severity: core.SeverityCritical, Verdict: core.VerdictOutage,
			CreatedAt: got.CreatedAt.Add(time.Second),
		}
		if err := s.SaveIncident(ctx, inc2); err != nil {
			t.Fatalf("SaveIncident 2: %v", err)
		}

		list, err := s.ListIncidents(ctx, core.IncidentFilter{NodeID: "node-a", Severity: core.SeverityHigh, Limit: 10})
		if err != nil || len(list) != 1 || list[0].ID != "inc-1" {
			t.Fatalf("ListIncidents filtered: %+v err=%v", list, err)
		}
		paged, err := s.ListIncidents(ctx, core.IncidentFilter{Limit: 1, Offset: 1})
		if err != nil || len(paged) != 1 || paged[0].ID != "inc-1" {
			t.Fatalf("ListIncidents paged: %+v err=%v", paged, err)
		}

		if err := s.UpdateIncidentStatus(ctx, "inc-1", core.IncidentStatusContained); err != nil {
			t.Fatalf("UpdateIncidentStatus: %v", err)
		}
		if err := s.UpdateIncidentStatus(ctx, "missing", core.IncidentStatusResolved); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for UpdateIncidentStatus missing, got %v", err)
		}

		// Agent steps
		if err := s.SaveAgentStep(ctx, &core.AgentStep{
			ID: "st-2", IncidentID: "inc-1", StepNum: 2, Phase: core.PhaseVerify,
			ToolName: "check_port", ToolArgs: `{"port":22}`, ToolOutput: "open",
		}); err != nil {
			t.Fatalf("SaveAgentStep 2: %v", err)
		}
		if err := s.SaveAgentStep(ctx, &core.AgentStep{
			ID: "st-1", IncidentID: "inc-1", StepNum: 1, Phase: core.PhaseTriage,
			ToolName: "read_logs", ToolArgs: `{"lines":50}`, ToolOutput: "failed pwd",
			TokensIn: 100, TokensOut: 50, CachedTokens: 20, CostUSD: 0.001, DurationMS: 120,
		}); err != nil {
			t.Fatalf("SaveAgentStep 1: %v", err)
		}
		// Upsert step output.
		if err := s.SaveAgentStep(ctx, &core.AgentStep{
			ID: "st-1", IncidentID: "inc-1", StepNum: 1, Phase: core.PhaseTriage,
			ToolName: "read_logs", ToolOutput: "updated output", Reasoning: "bruteforce",
			TokensIn: 120, TokensOut: 60, CachedTokens: 30, CostUSD: 0.002, DurationMS: 150,
		}); err != nil {
			t.Fatalf("SaveAgentStep upsert: %v", err)
		}
		steps, err := s.ListAgentSteps(ctx, "inc-1")
		if err != nil || len(steps) != 2 || steps[0].ID != "st-1" || steps[0].ToolOutput != "updated output" || steps[1].ID != "st-2" {
			t.Fatalf("ListAgentSteps: %+v err=%v", steps, err)
		}

		// Evidence
		if err := s.SaveEvidence(ctx, &core.EvidenceItem{
			ID: "ev-1", IncidentID: "inc-1", NodeID: "node-a", Kind: "log", Path: "/var/log/auth.log", Summary: "excerpt",
		}); err != nil {
			t.Fatalf("SaveEvidence: %v", err)
		}
		if err := s.SaveEvidence(ctx, &core.EvidenceItem{
			ID: "ev-1", IncidentID: "inc-1", NodeID: "node-a", Kind: "log", Path: "/var/log/auth.log", Summary: "updated",
		}); err != nil {
			t.Fatalf("SaveEvidence upsert: %v", err)
		}
		evs, err := s.ListEvidence(ctx, "inc-1")
		if err != nil || len(evs) != 1 || evs[0].Summary != "updated" {
			t.Fatalf("ListEvidence: %+v err=%v", evs, err)
		}
		if err := s.DeleteEvidence(ctx, "ev-1"); err != nil {
			t.Fatalf("DeleteEvidence: %v", err)
		}
		if err := s.DeleteEvidence(ctx, "ev-1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing evidence, got %v", err)
		}

		if err := s.DeleteIncident(ctx, "inc-1"); err != nil {
			t.Fatalf("DeleteIncident: %v", err)
		}
		if _, err := s.GetIncident(ctx, "inc-1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
		if err := s.DeleteIncident(ctx, "inc-1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing incident, got %v", err)
		}
		_ = s.DeleteIncident(ctx, "inc-2")
	})

	t.Run("actions_and_deadman", func(t *testing.T) {
		past := time.Now().UTC().Add(-time.Minute)
		future := time.Now().UTC().Add(10 * time.Minute)

		if err := s.SaveAction(ctx, &core.ActionRecord{
			ID: "act-1", IncidentID: "inc-1", NodeID: "node-a", ActionType: "firewall_block",
			Target: "203.0.113.10", ParamsJSON: `{}`, SnapshotJSON: `{}`,
			DeadmanExpiresAt: &past, UndoExpiresAt: &future,
		}); err != nil {
			t.Fatalf("SaveAction 1: %v", err)
		}
		if err := s.SaveAction(ctx, &core.ActionRecord{
			ID: "act-2", IncidentID: "inc-1", NodeID: "node-a", ActionType: "firewall_block",
			Target: "203.0.113.11", ParamsJSON: `{}`, SnapshotJSON: `{}`,
			DeadmanExpiresAt: &future,
		}); err != nil {
			t.Fatalf("SaveAction 2: %v", err)
		}

		expired, err := s.ListExpiredDeadmanActions(ctx, time.Now().UTC())
		if err != nil || len(expired) != 1 || expired[0].ID != "act-1" {
			t.Fatalf("ListExpiredDeadmanActions: %+v err=%v", expired, err)
		}

		if err := s.UpdateActionStatus(ctx, "act-1", core.ActionStatusAutoReverted); err != nil {
			t.Fatalf("UpdateActionStatus: %v", err)
		}
		if err := s.UpdateActionStatus(ctx, "missing", core.ActionStatusConfirmed); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for UpdateActionStatus missing, got %v", err)
		}
		expired, err = s.ListExpiredDeadmanActions(ctx, time.Now().UTC())
		if err != nil || len(expired) != 0 {
			t.Fatalf("expected 0 expired after revert, got %+v err=%v", expired, err)
		}

		got, err := s.GetAction(ctx, "act-1")
		if err != nil || got.Status != core.ActionStatusAutoReverted {
			t.Fatalf("GetAction: %+v err=%v", got, err)
		}
		list, err := s.ListActions(ctx, "inc-1", "node-a", 10)
		if err != nil || len(list) != 2 {
			t.Fatalf("ListActions: len=%d err=%v", len(list), err)
		}
		limited, err := s.ListActions(ctx, "inc-1", "node-a", 1)
		if err != nil || len(limited) != 1 {
			t.Fatalf("ListActions limited: len=%d err=%v", len(limited), err)
		}
		if _, err := s.GetAction(ctx, "missing"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for GetAction missing, got %v", err)
		}
	})

	t.Run("trust_rules", func(t *testing.T) {
		past := time.Now().UTC().Add(-time.Hour)
		future := time.Now().UTC().Add(time.Hour)

		rules := []*core.TrustRule{
			{ID: "tr-exact", Scope: "process", MatchExpr: "/usr/sbin/sshd", Note: "ssh"},
			{ID: "tr-glob", Scope: "path", MatchExpr: "/var/log/*.log", Note: "logs", ExpiresAt: &future},
			{ID: "tr-prefix", Scope: "service", MatchExpr: "vigil-*", Note: "prefix"},
			{ID: "tr-cidr", Scope: "ip", MatchExpr: "10.20.0.0/16", Note: "internal"},
			{ID: "tr-any-scope", Scope: "*", MatchExpr: "always-trusted", Note: "wildcard scope"},
			{ID: "tr-expired", Scope: "ip", MatchExpr: "198.51.100.5", Note: "old", ExpiresAt: &past},
		}
		for _, r := range rules {
			if err := s.SaveTrustRule(ctx, r); err != nil {
				t.Fatalf("SaveTrustRule %s: %v", r.ID, err)
			}
		}

		gotRule, err := s.GetTrustRule(ctx, "tr-exact")
		if err != nil || gotRule.MatchExpr != "/usr/sbin/sshd" {
			t.Fatalf("GetTrustRule: %+v err=%v", gotRule, err)
		}
		listed, err := s.ListTrustRules(ctx, "ip")
		if err != nil || len(listed) != 2 {
			t.Fatalf("ListTrustRules(ip): %+v err=%v", listed, err)
		}
		allRules, err := s.ListTrustRules(ctx, "")
		if err != nil || len(allRules) != len(rules) {
			t.Fatalf("ListTrustRules(all): %+v err=%v", allRules, err)
		}

		checks := []struct {
			scope, val string
			want       bool
		}{
			{"process", "/usr/sbin/sshd", true},
			{"process", "/tmp/evil", false},
			{"path", "/var/log/syslog.log", true},
			{"service", "vigil-worker-1", true},
			{"ip", "10.20.5.7", true},
			{"ip", "8.8.8.8", false},
			{"ip", "198.51.100.5", false},
			{"custom", "always-trusted", true},
		}
		for _, tc := range checks {
			got, err := s.IsTrusted(ctx, tc.scope, tc.val)
			if err != nil {
				t.Fatalf("IsTrusted(%q, %q): %v", tc.scope, tc.val, err)
			}
			if got != tc.want {
				t.Fatalf("IsTrusted(%q, %q) = %v, want %v", tc.scope, tc.val, got, tc.want)
			}
		}

		if err := s.DeleteTrustRule(ctx, "tr-cidr"); err != nil {
			t.Fatalf("DeleteTrustRule: %v", err)
		}
		if err := s.DeleteTrustRule(ctx, "tr-cidr"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing trust rule, got %v", err)
		}
		if got, _ := s.IsTrusted(ctx, "ip", "10.20.5.7"); got {
			t.Fatal("expected deleted rule to stop matching")
		}

		// Storage-layer wildcard rejection.
		for _, bad := range []string{"*", "a*", "?a", "[a-z]*", "0.0.0.0/0", "::/0"} {
			if err := s.SaveTrustRule(ctx, &core.TrustRule{
				ID: "tr-bad-" + bad, Scope: "process", MatchExpr: bad,
			}); err == nil {
				t.Fatalf("SaveTrustRule(%q) succeeded, want error", bad)
			}
		}

		// Atomic SaveTrustRuleAndUpdateIncident / SaveTrustRuleAndUpdateVuln contract.
		atomicStore, ok := s.(core.TrustRuleAtomicStore)
		if !ok {
			t.Fatal("store does not implement core.TrustRuleAtomicStore")
		}
		if err := atomicStore.SaveTrustRuleAndUpdateIncident(ctx, &core.TrustRule{
			ID: "tr-contract-orphan-inc", Scope: "process", MatchExpr: "/usr/bin/ok-daemon",
		}, "no-such-incident", core.IncidentStatusMuted); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("SaveTrustRuleAndUpdateIncident(missing) = %v, want ErrNotFound", err)
		}
		if _, err := s.GetTrustRule(ctx, "tr-contract-orphan-inc"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("orphan incident trust rule leaked: %v", err)
		}
		if err := atomicStore.SaveTrustRuleAndUpdateVuln(ctx, &core.TrustRule{
			ID: "tr-contract-orphan-vuln", Scope: "cve", MatchExpr: "CVE-2025-8888",
		}, "no-such-vuln", core.VulnStatusAccepted); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("SaveTrustRuleAndUpdateVuln(missing) = %v, want ErrNotFound", err)
		}
		if _, err := s.GetTrustRule(ctx, "tr-contract-orphan-vuln"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("orphan vuln trust rule leaked: %v", err)
		}
	})

	t.Run("baselines", func(t *testing.T) {
		if err := s.SetBaseline(ctx, "ports:node-a", `[22,443]`); err != nil {
			t.Fatalf("SetBaseline 1: %v", err)
		}
		if err := s.SetBaseline(ctx, "ports_extra:node-a", `[80]`); err != nil {
			t.Fatalf("SetBaseline 2: %v", err)
		}
		if b, err := s.GetBaseline(ctx, "ports:node-a"); err != nil || b.ValueJSON != `[22,443]` {
			t.Fatalf("GetBaseline: %+v err=%v", b, err)
		}
		// Prefix with literal underscore must not match "portsX...".
		if bs, err := s.ListBaselines(ctx, "ports_"); err != nil || len(bs) != 1 || bs[0].Key != "ports_extra:node-a" {
			t.Fatalf("ListBaselines(ports_): %+v err=%v", bs, err)
		}
		if bs, err := s.ListBaselines(ctx, "ports"); err != nil || len(bs) != 2 {
			t.Fatalf("ListBaselines(ports): %+v err=%v", bs, err)
		}
		if err := s.DeleteBaseline(ctx, "ports:node-a"); err != nil {
			t.Fatalf("DeleteBaseline: %v", err)
		}
		if err := s.DeleteBaseline(ctx, "ports:node-a"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing baseline, got %v", err)
		}
	})

	t.Run("vulns", func(t *testing.T) {
		if err := s.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-1", NodeID: "node-a", CVE: "CVE-2025-0001", KEV: true, CVSS: 9.8,
			Pkg: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu", Service: "nginx",
			Exposed: true, PatchAvailable: true, PatchVersion: "3.0.2",
		}); err != nil {
			t.Fatalf("UpsertVuln 1: %v", err)
		}
		if err := s.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-2", NodeID: "node-a", CVE: "CVE-2025-0002", KEV: false, CVSS: 7.5,
			Pkg: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Service: "api",
		}); err != nil {
			t.Fatalf("UpsertVuln 2: %v", err)
		}
		if v, err := s.GetVuln(ctx, "v-1"); err != nil || !v.KEV {
			t.Fatalf("GetVuln: %+v err=%v", v, err)
		}
		allV, err := s.ListVulns(ctx, "node-a", "")
		if err != nil || len(allV) != 2 || allV[0].ID != "v-1" {
			t.Fatalf("ListVulns ordering: %+v err=%v", allV, err)
		}
		if err := s.UpdateVulnStatus(ctx, "v-1", core.VulnStatusQuarantined); err != nil {
			t.Fatalf("UpdateVulnStatus: %v", err)
		}
		// Re-upserting with scanner status="open" must preserve quarantined status while refreshing metadata.
		if err := s.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-1", NodeID: "node-a", CVE: "CVE-2025-0001", KEV: true, CVSS: 9.9,
			Pkg: "openssl", Version: "3.0.1", Ecosystem: "Ubuntu", Service: "nginx",
			Exposed: true, PatchAvailable: true, PatchVersion: "3.0.3", Summary: "refreshed",
			Status: core.VulnStatusOpen,
		}); err != nil {
			t.Fatalf("UpsertVuln re-scan quarantined: %v", err)
		}
		if v, err := s.GetVuln(ctx, "v-1"); err != nil || v.Status != core.VulnStatusQuarantined || v.Summary != "refreshed" {
			t.Fatalf("expected quarantined status preserved on re-scan, got %+v err=%v", v, err)
		}
		if err := s.UpdateVulnStatus(ctx, "v-2", core.VulnStatusAccepted); err != nil {
			t.Fatalf("UpdateVulnStatus accepted: %v", err)
		}
		if err := s.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-2", NodeID: "node-a", CVE: "CVE-2025-0002", KEV: false, CVSS: 7.5,
			Pkg: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Service: "api",
			Status: core.VulnStatusOpen,
		}); err != nil {
			t.Fatalf("UpsertVuln re-scan accepted: %v", err)
		}
		if v, err := s.GetVuln(ctx, "v-2"); err != nil || v.Status != core.VulnStatusAccepted {
			t.Fatalf("expected accepted status preserved on re-scan, got %+v err=%v", v, err)
		}
		// Explicit non-open status (e.g. fixed) should still transition.
		if err := s.UpsertVuln(ctx, &core.VulnFinding{
			ID: "v-2", NodeID: "node-a", CVE: "CVE-2025-0002", KEV: false, CVSS: 7.5,
			Pkg: "curl", Version: "8.0.0", Ecosystem: "Ubuntu", Service: "api",
			Status: core.VulnStatusFixed,
		}); err != nil {
			t.Fatalf("UpsertVuln fixed: %v", err)
		}
		if v, err := s.GetVuln(ctx, "v-2"); err != nil || v.Status != core.VulnStatusFixed {
			t.Fatalf("expected fixed status applied, got %+v err=%v", v, err)
		}
		if err := s.UpdateVulnStatus(ctx, "missing", core.VulnStatusFixed); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for UpdateVulnStatus missing, got %v", err)
		}
		if vs, err := s.ListVulns(ctx, "node-a", core.VulnStatusQuarantined); err != nil || len(vs) != 1 || !vs[0].KEV {
			t.Fatalf("ListVulns quarantined: %+v err=%v", vs, err)
		}
		if err := s.DeleteVuln(ctx, "v-1"); err != nil {
			t.Fatalf("DeleteVuln: %v", err)
		}
		if err := s.DeleteVuln(ctx, "v-1"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing vuln, got %v", err)
		}
	})

	t.Run("count_open_vulns_by_severity", func(t *testing.T) {
		seed := []core.VulnFinding{
			// Open: critical + KEV + exposed (actionable)
			{ID: "cv-crit-kev", NodeID: "node-c", CVE: "CVE-2026-0001", KEV: true, CVSS: 9.8, Pkg: "openssl", Exposed: true, Status: core.VulnStatusOpen},
			// Open: high (actionable via CVSS >= 7.0)
			{ID: "cv-high", NodeID: "node-c", CVE: "CVE-2026-0002", KEV: false, CVSS: 7.5, Pkg: "curl", Exposed: false, Status: core.VulnStatusOpen},
			// Open: medium + exposed (actionable via exposed)
			{ID: "cv-med-exp", NodeID: "node-c", CVE: "CVE-2026-0003", KEV: false, CVSS: 5.3, Pkg: "nginx", Exposed: true, Status: core.VulnStatusOpen},
			// Open: medium not exposed (not actionable)
			{ID: "cv-med", NodeID: "node-c", CVE: "CVE-2026-0004", KEV: false, CVSS: 4.0, Pkg: "zlib", Exposed: false, Status: core.VulnStatusOpen},
			// Open: low (not actionable)
			{ID: "cv-low", NodeID: "node-c", CVE: "CVE-2026-0005", KEV: false, CVSS: 2.5, Pkg: "gzip", Exposed: false, Status: core.VulnStatusOpen},
			// Non-open statuses must be excluded from all counts.
			{ID: "cv-fixed", NodeID: "node-c", CVE: "CVE-2026-0006", KEV: true, CVSS: 9.9, Pkg: "openssh", Exposed: true, Status: core.VulnStatusFixed},
			{ID: "cv-accepted", NodeID: "node-c", CVE: "CVE-2026-0007", KEV: false, CVSS: 8.1, Pkg: "sudo", Exposed: true, Status: core.VulnStatusAccepted},
			{ID: "cv-quarantined", NodeID: "node-c", CVE: "CVE-2026-0008", KEV: true, CVSS: 9.1, Pkg: "docker", Exposed: true, Status: core.VulnStatusQuarantined},
		}
		if err := s.UpsertVulnsBatch(ctx, seed); err != nil {
			t.Fatalf("UpsertVulnsBatch: %v", err)
		}
		counts, err := s.CountOpenVulnsBySeverity(ctx)
		if err != nil {
			t.Fatalf("CountOpenVulnsBySeverity: %v", err)
		}
		want := map[string]int{
			"open":       5,
			"kev":        1,
			"actionable": 3,
			"critical":   1,
			"high":       1,
			"medium":     2,
			"low":        1,
		}
		for k, w := range want {
			if counts[k] != w {
				t.Errorf("CountOpenVulnsBySeverity[%q] = %d, want %d (full=%v)", k, counts[k], w, counts)
			}
		}
		for _, v := range seed {
			_ = s.DeleteVuln(ctx, v.ID)
		}
	})

	t.Run("incident_fingerprint_ordering_and_signal_upsert", func(t *testing.T) {
		t1 := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Microsecond)
		t2 := t1.Add(time.Minute)

		// Closed incident has a newer UpdatedAt than the active open incident with the same fingerprint.
		closedInc := &core.Incident{
			ID: "inc-fp-closed", NodeID: "node-fp", Source: "exposure", Title: "Old closed",
			Severity: core.SeverityWarn, Status: core.IncidentStatusResolved,
			Fingerprint: "fp-active-wins", CreatedAt: t1, UpdatedAt: t2,
		}
		openInc := &core.Incident{
			ID: "inc-fp-open", NodeID: "node-fp", Source: "exposure", Title: "Current open",
			Severity: core.SeverityWarn, Status: core.IncidentStatusOpen,
			Fingerprint: "fp-active-wins", CreatedAt: t1, UpdatedAt: t1,
		}
		if err := s.SaveIncident(ctx, closedInc); err != nil {
			t.Fatalf("SaveIncident closed: %v", err)
		}
		if err := s.SaveIncident(ctx, openInc); err != nil {
			t.Fatalf("SaveIncident open: %v", err)
		}
		got, err := s.GetIncidentByFingerprint(ctx, "node-fp", "fp-active-wins")
		if err != nil || got.ID != "inc-fp-open" {
			t.Fatalf("GetIncidentByFingerprint must prefer active status over newer closed row: got=%+v err=%v", got, err)
		}

		// Duplicate open incident with different ID and same (node_id, fingerprint) must fail.
		dupOpen := &core.Incident{
			ID: "inc-fp-dup", NodeID: "node-fp", Source: "exposure", Title: "Dup open",
			Severity: core.SeverityWarn, Status: core.IncidentStatusOpen,
			Fingerprint: "fp-active-wins", CreatedAt: t2, UpdatedAt: t2,
		}
		if err := s.SaveIncident(ctx, dupOpen); err == nil {
			t.Fatal("expected SaveIncident to reject duplicate active (node_id, fingerprint)")
		}

		type signalUpserter interface {
			UpsertSignalIncident(ctx context.Context, inc *core.Incident) (*core.Incident, bool, error)
		}
		upserter, ok := s.(signalUpserter)
		if !ok {
			t.Fatalf("store %T must implement UpsertSignalIncident", s)
		}

		// Simulate concurrent triage + Telegram fields written onto inc-fp-open (still 'open').
		triaged := *openInc
		triaged.Verdict = core.VerdictAttack
		triaged.Summary = "Confirmed attack"
		triaged.CanResolve = true
		triaged.RecommendedAction = core.ActionContain
		triaged.ProposedPlan = "Block IP"
		triaged.PlannedActions = []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "203.0.113.9"}}
		triaged.RiskLevel = "high"
		triaged.Status = core.IncidentStatusOpen
		triaged.TGMessageID = 98765
		if err := s.SaveIncident(ctx, &triaged); err != nil {
			t.Fatalf("SaveIncident triaged: %v", err)
		}

		// Signal re-emission on an 'open' row updates title/evidence/updated_at/severity
		// without clobbering concurrent triage, planned actions, or Telegram fields.
		t3 := t2.Add(time.Minute)
		updated, isNew, err := upserter.UpsertSignalIncident(ctx, &core.Incident{
			ID: "inc-fp-fresh-candidate", NodeID: "node-fp", Source: "exposure", Title: "New signal",
			Severity: core.SeverityHigh, Evidence: `{"count":42}`, Status: core.IncidentStatusOpen,
			Fingerprint: "fp-active-wins", CreatedAt: t3, UpdatedAt: t3,
		})
		if err != nil {
			t.Fatalf("UpsertSignalIncident update: %v", err)
		}
		if isNew || updated.ID != "inc-fp-open" {
			t.Fatalf("expected existing incident update, got isNew=%v id=%s", isNew, updated.ID)
		}
		if updated.Title != "New signal" || updated.Evidence != `{"count":42}` || updated.Severity != core.SeverityHigh {
			t.Fatalf("expected updated title/evidence & high severity, got %+v", updated)
		}
		if updated.Verdict != core.VerdictAttack || updated.Summary != "Confirmed attack" ||
			!updated.CanResolve || updated.RecommendedAction != core.ActionContain ||
			updated.ProposedPlan != "Block IP" || len(updated.PlannedActions) != 1 ||
			updated.RiskLevel != "high" || updated.Status != core.IncidentStatusOpen || updated.TGMessageID != 98765 {
			t.Fatalf("UpsertSignalIncident clobbered triage/telegram fields: %+v", updated)
		}

		// Transition inc-fp-open to 'resolving': subsequent signals MUST NOT overwrite
		// title, evidence, or updated_at (protecting actionTargetScope mid-remediation),
		// while still deduplicating (isNew=false) and allowing monotonic severity upgrade.
		if err := s.UpdateIncidentStatus(ctx, "inc-fp-open", core.IncidentStatusResolving); err != nil {
			t.Fatalf("UpdateIncidentStatus resolving: %v", err)
		}
		beforeResolving, err := s.GetIncident(ctx, "inc-fp-open")
		if err != nil {
			t.Fatalf("GetIncident resolving: %v", err)
		}
		t4 := t3.Add(time.Minute)
		duringResolving, isNew, err := upserter.UpsertSignalIncident(ctx, &core.Incident{
			ID: "inc-fp-during-resolve", NodeID: "node-fp", Source: "exposure", Title: "Overwrite attempt",
			Severity: core.SeverityCritical, Evidence: `{"injected":true}`, Status: core.IncidentStatusOpen,
			Fingerprint: "fp-active-wins", CreatedAt: t4, UpdatedAt: t4,
		})
		if err != nil {
			t.Fatalf("UpsertSignalIncident during resolving: %v", err)
		}
		if isNew || duringResolving.ID != "inc-fp-open" {
			t.Fatalf("expected existing resolving incident dedup, got isNew=%v id=%s", isNew, duringResolving.ID)
		}
		if duringResolving.Title != "New signal" || duringResolving.Evidence != `{"count":42}` || !duringResolving.UpdatedAt.Equal(beforeResolving.UpdatedAt) {
			t.Fatalf("UpsertSignalIncident mutated resolving row: got title=%q evidence=%q updated_at=%v (want New signal, {\"count\":42}, %v)",
				duringResolving.Title, duringResolving.Evidence, duringResolving.UpdatedAt, beforeResolving.UpdatedAt)
		}
		if duringResolving.Severity != core.SeverityCritical || duringResolving.Status != core.IncidentStatusResolving {
			t.Fatalf("expected critical severity and resolving status preserved, got %+v", duringResolving)
		}

		// After closing inc-fp-open, a subsequent UpsertSignalIncident creates a new open incident.
		if err := s.UpdateIncidentStatus(ctx, "inc-fp-open", core.IncidentStatusResolved); err != nil {
			t.Fatalf("UpdateIncidentStatus resolved: %v", err)
		}
		created, isNew, err := upserter.UpsertSignalIncident(ctx, &core.Incident{
			ID: "inc-fp-reopened", NodeID: "node-fp", Source: "exposure", Title: "Reopened signal",
			Severity: core.SeverityHigh, Evidence: `{"count":1}`, Status: core.IncidentStatusOpen,
			Fingerprint: "fp-active-wins", CreatedAt: t4.Add(time.Second), UpdatedAt: t4.Add(time.Second),
		})
		if err != nil {
			t.Fatalf("UpsertSignalIncident after close: %v", err)
		}
		if !isNew || created.ID != "inc-fp-reopened" || created.Status != core.IncidentStatusOpen {
			t.Fatalf("expected brand-new open incident after close, got isNew=%v inc=%+v", isNew, created)
		}
	})

	t.Run("nodes", func(t *testing.T) {
		if err := s.UpsertNode(ctx, &core.NodeInfo{
			ID: "node-a", Name: "prod-1", PubKeyFP: "fp123", Status: core.NodeStatusOnline, LastSeq: 2, LastHash: "h2",
		}); err != nil {
			t.Fatalf("UpsertNode: %v", err)
		}
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.Name != "prod-1" {
			t.Fatalf("GetNode: %+v err=%v", n, err)
		}
		if ns, err := s.ListNodes(ctx); err != nil || len(ns) != 1 {
			t.Fatalf("ListNodes: %+v err=%v", ns, err)
		}
		if err := s.SetNodeCloudBinding(ctx, "node-a", " Hetzner ", " 998877 "); err != nil {
			t.Fatalf("SetNodeCloudBinding: %v", err)
		}
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.CloudProvider != "hetzner" || n.CloudInstanceID != "998877" || n.Name != "prod-1" || n.PubKeyFP != "fp123" {
			t.Fatalf("GetNode after SetNodeCloudBinding: %+v err=%v", n, err)
		}
		// Subsequent UpsertNode with stale empty cloud fields (e.g. heartbeat/event)
		// MUST preserve non-empty operator-configured cloud_provider & cloud_instance_id
		// in BOTH PostgresStore and MemoryStore.
		if err := s.UpsertNode(ctx, &core.NodeInfo{
			ID: "node-a", Name: "prod-1", PubKeyFP: "fp123", Status: core.NodeStatusOnline, LastSeq: 3, LastHash: "h3",
		}); err != nil {
			t.Fatalf("UpsertNode after SetNodeCloudBinding: %v", err)
		}
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.CloudProvider != "hetzner" || n.CloudInstanceID != "998877" || n.LastSeq != 3 {
			t.Fatalf("UpsertNode clobbered cloud binding: %+v err=%v", n, err)
		}
		if err := s.SetNodeCloudBinding(ctx, "node-a", "", ""); err != nil {
			t.Fatalf("SetNodeCloudBinding clear: %v", err)
		}
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.CloudProvider != "" || n.CloudInstanceID != "" {
			t.Fatalf("GetNode after clearing cloud binding: %+v err=%v", n, err)
		}
		// Stale UpsertNode carrying old non-empty cloud binding after explicit clear MUST NEVER resurrect it.
		if err := s.UpsertNode(ctx, &core.NodeInfo{
			ID: "node-a", Name: "prod-1", PubKeyFP: "fp123", Status: core.NodeStatusOnline,
			LastSeq: 4, LastHash: "h4", CloudProvider: "hetzner", CloudInstanceID: "998877",
		}); err != nil {
			t.Fatalf("stale UpsertNode after clear: %v", err)
		}
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.CloudProvider != "" || n.CloudInstanceID != "" || n.LastSeq != 4 {
			t.Fatalf("stale UpsertNode resurrected cleared cloud binding: %+v err=%v", n, err)
		}

		// Concurrent race: operator clears binding via SetNodeCloudBinding(id, "", "") while
		// concurrent heartbeats call UpsertNode with stale cached ("hetzner", "998877").
		if err := s.SetNodeCloudBinding(ctx, "node-a", "hetzner", "998877"); err != nil {
			t.Fatalf("re-bind cloud before race: %v", err)
		}
		var wg sync.WaitGroup
		clearDone := make(chan struct{})
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					_ = s.UpsertNode(ctx, &core.NodeInfo{
						ID: "node-a", Name: "prod-1", PubKeyFP: "fp123", Status: core.NodeStatusOnline,
						LastSeq: int64(10 + worker*100 + i), LastHash: "h-race",
						CloudProvider: "hetzner", CloudInstanceID: "998877",
					})
				}
			}(g)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.SetNodeCloudBinding(ctx, "node-a", "", ""); err != nil {
				t.Errorf("concurrent SetNodeCloudBinding clear: %v", err)
			}
			close(clearDone)
		}()
		<-clearDone
		wg.Wait()
		if n, err := s.GetNode(ctx, "node-a"); err != nil || n.CloudProvider != "" || n.CloudInstanceID != "" {
			t.Fatalf("concurrent stale UpsertNode resurrected cleared cloud binding: %+v err=%v", n, err)
		}

		if err := s.SetNodeCloudBinding(ctx, "missing-node", "hetzner", "123"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound for SetNodeCloudBinding on missing node, got %v", err)
		}
		if err := s.DeleteNode(ctx, "node-a"); err != nil {
			t.Fatalf("DeleteNode: %v", err)
		}
		if err := s.DeleteNode(ctx, "node-a"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound deleting missing node, got %v", err)
		}
	})

	t.Run("event_chain", func(t *testing.T) {
		if _, err := s.GetLastSignedEvent(ctx, "node-a"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("expected ErrNotFound on empty event_chain, got %v", err)
		}
		if err := s.AppendSignedEvent(ctx, &core.SignedEvent{
			Seq: 1, NodeID: "node-a", EventType: "heartbeat", PrevHash: "", Hash: "h1", Signature: "s1", PayloadJSON: `{}`,
		}); err != nil {
			t.Fatalf("AppendSignedEvent 1: %v", err)
		}
		if err := s.AppendSignedEvent(ctx, &core.SignedEvent{
			Seq: 2, NodeID: "node-a", EventType: "alert", PrevHash: "h1", Hash: "h2", Signature: "s2", PayloadJSON: `{"a":1}`,
		}); err != nil {
			t.Fatalf("AppendSignedEvent 2: %v", err)
		}
		// Duplicate seq must fail (append-only).
		if err := s.AppendSignedEvent(ctx, &core.SignedEvent{
			Seq: 1, NodeID: "node-a", EventType: "tamper", PrevHash: "", Hash: "bad", Signature: "bad", PayloadJSON: `{}`,
		}); err == nil {
			t.Fatal("expected duplicate event_chain seq to fail")
		}
		last, err := s.GetLastSignedEvent(ctx, "node-a")
		if err != nil || last.Seq != 2 || last.Hash != "h2" {
			t.Fatalf("GetLastSignedEvent: %+v err=%v", last, err)
		}
		evs, err := s.ListSignedEvents(ctx, "node-a", 1, 10)
		if err != nil || len(evs) != 1 || evs[0].Seq != 2 {
			t.Fatalf("ListSignedEvents: %+v err=%v", evs, err)
		}
	})

	t.Run("llm_usage", func(t *testing.T) {
		date := "2026-12-20"
		if err := s.RecordLLMUsage(ctx, &core.LLMUsage{
			ID: "u1", Date: date, Provider: "openrouter", Model: "m1", Tier: "1",
			TokensIn: 1000, TokensOut: 200, CachedTokens: 400, CostUSD: 0.0025, Task: "triage",
		}); err != nil {
			t.Fatalf("RecordLLMUsage 1: %v", err)
		}
		if err := s.RecordLLMUsage(ctx, &core.LLMUsage{
			ID: "u2", Date: date, Provider: "openrouter", Model: "m1", Tier: "1",
			TokensIn: 500, TokensOut: 100, CachedTokens: 100, CostUSD: 0.0015, Task: "chat",
		}); err != nil {
			t.Fatalf("RecordLLMUsage 2: %v", err)
		}
		ds, err := s.GetDailySpend(ctx, date)
		if err != nil || ds.Calls != 2 || ds.TokensIn != 1500 || ds.TokensOut != 300 || ds.CachedTokens != 500 {
			t.Fatalf("GetDailySpend: %+v err=%v", ds, err)
		}
		if ds.TotalUSD < 0.0039 || ds.TotalUSD > 0.0041 {
			t.Fatalf("unexpected TotalUSD: %f", ds.TotalUSD)
		}
		if us, err := s.ListLLMUsage(ctx, date, 10); err != nil || len(us) != 2 {
			t.Fatalf("ListLLMUsage: %+v err=%v", us, err)
		}
		if us, err := s.ListLLMUsage(ctx, date, 1); err != nil || len(us) != 1 {
			t.Fatalf("ListLLMUsage limited: %+v err=%v", us, err)
		}
	})

	t.Run("metrics_history", func(t *testing.T) {
		t0 := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
		mOK := &core.SurvivalMetrics{
			NodeID:    "node-a",
			Timestamp: t0,
			PSI:       core.PSISet{CPU: core.PSIStats{SomeAvg10: 1.5}},
			CPUPct:    42.5,
			DiskPct:   60.0,
			Status:    core.SurvivalOK,
			TopCPU:    []core.ProcessUsage{{PID: 123, Name: "nginx", CPUPct: 12.3}},
			TopMem:    []core.ProcessUsage{{PID: 124, Name: "postgres", RSSBytes: 1024}},
			TopIO:     []core.ProcessUsage{{PID: 125, Name: "kworker", WriteBps: 2048}},
		}
		if err := s.SaveMetrics(ctx, mOK); err != nil {
			t.Fatalf("SaveMetrics ok: %v", err)
		}
		if len(mOK.TopCPU) != 1 {
			t.Fatalf("SaveMetrics mutated caller's TopCPU slice")
		}
		ms, err := s.ListMetrics(ctx, "node-a", t0.Add(-time.Second), 10)
		if err != nil || len(ms) != 1 || ms[0].PSI.CPU.SomeAvg10 != 1.5 || len(ms[0].TopCPU) != 0 || len(ms[0].TopMem) != 0 || len(ms[0].TopIO) != 0 {
			t.Fatalf("ListMetrics ok (expected stripped process lists): %+v err=%v", ms, err)
		}

		// Pressure/critical samples must preserve TopCPU/TopMem/TopIO for forensics.
		t1 := t0.Add(time.Second)
		mPress := &core.SurvivalMetrics{
			NodeID:    "node-a",
			Timestamp: t1,
			PSI:       core.PSISet{CPU: core.PSIStats{SomeAvg10: 55.0}},
			CPUPct:    92.0,
			DiskPct:   88.0,
			Status:    core.SurvivalPressure,
			TopCPU:    []core.ProcessUsage{{PID: 123, Name: "nginx", CPUPct: 82.3}},
		}
		if err := s.SaveMetrics(ctx, mPress); err != nil {
			t.Fatalf("SaveMetrics pressure: %v", err)
		}
		ms, err = s.ListMetrics(ctx, "node-a", t0.Add(500*time.Millisecond), 10)
		if err != nil || len(ms) != 1 || len(ms[0].TopCPU) != 1 || ms[0].TopCPU[0].Name != "nginx" {
			t.Fatalf("ListMetrics pressure (expected preserved TopCPU): %+v err=%v", ms, err)
		}

		empty, err := s.ListMetrics(ctx, "node-a", t1.Add(time.Second), 10)
		if err != nil || len(empty) != 0 {
			t.Fatalf("ListMetrics future since: %+v err=%v", empty, err)
		}
	})

	t.Run("ping", func(t *testing.T) {
		if err := s.Ping(ctx); err != nil {
			t.Fatalf("Store.Ping: %v", err)
		}
	})

	t.Run("count_incidents_by_status", func(t *testing.T) {
		now := time.Now().UTC()
		seed := []core.Incident{
			{ID: "cnt-open-1", NodeID: "cnt-node", Source: "s", Title: "open 1", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now},
			{ID: "cnt-open-2", NodeID: "cnt-node", Source: "s", Title: "open 2", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now},
			{ID: "cnt-rsv-1", NodeID: "cnt-node", Source: "s", Title: "resolving 1", Severity: core.SeverityHigh, Status: core.IncidentStatusResolving, CreatedAt: now, UpdatedAt: now},
			{ID: "cnt-muted-1", NodeID: "cnt-node", Source: "s", Title: "muted 1", Severity: core.SeverityWarn, Status: core.IncidentStatusMuted, CreatedAt: now, UpdatedAt: now},
			{ID: "cnt-res-1", NodeID: "cnt-node", Source: "s", Title: "resolved 1", Severity: core.SeverityWarn, Status: core.IncidentStatusResolved, CreatedAt: now, UpdatedAt: now},
		}
		for i := range seed {
			inc := seed[i]
			if err := s.SaveIncident(ctx, &inc); err != nil {
				t.Fatalf("SaveIncident %s: %v", inc.ID, err)
			}
		}

		counts, err := s.CountIncidentsByStatus(ctx)
		if err != nil {
			t.Fatalf("CountIncidentsByStatus: %v", err)
		}
		// Compare against ListIncidents ground truth across the whole store.
		all, err := s.ListIncidents(ctx, core.IncidentFilter{})
		if err != nil {
			t.Fatalf("ListIncidents: %v", err)
		}
		want := make(map[string]int)
		for _, inc := range all {
			want[inc.Status]++
		}
		if len(counts) != len(want) {
			t.Fatalf("CountIncidentsByStatus = %v, want %v", counts, want)
		}
		for status, n := range want {
			if counts[status] != n {
				t.Errorf("CountIncidentsByStatus[%q] = %d, want %d", status, counts[status], n)
			}
		}
		if counts[core.IncidentStatusMuted] < 1 || counts[core.IncidentStatusOpen] < 2 || counts[core.IncidentStatusResolving] < 1 {
			t.Fatalf("unexpected counts for seeded statuses: %v", counts)
		}
	})

	t.Run("count_open_critical_incidents", func(t *testing.T) {
		now := time.Now().UTC()
		seed := []core.Incident{
			{ID: "crit-open-1", NodeID: "crit-node", Source: "intrusion", Title: "crit open", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now},
			{ID: "crit-rsv-1", NodeID: "crit-node", Source: "intrusion", Title: "crit resolving", Severity: core.SeverityCritical, Status: core.IncidentStatusResolving, CreatedAt: now, UpdatedAt: now},
			{ID: "comp-open-1", NodeID: "crit-node", Source: "intrusion", Title: "high compromise open", Severity: core.SeverityHigh, Verdict: core.VerdictCompromise, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now},
			{ID: "crit-res-1", NodeID: "crit-node", Source: "intrusion", Title: "crit resolved", Severity: core.SeverityCritical, Status: core.IncidentStatusResolved, CreatedAt: now, UpdatedAt: now},
			{ID: "crit-muted-1", NodeID: "crit-node", Source: "intrusion", Title: "crit muted", Severity: core.SeverityCritical, Status: core.IncidentStatusMuted, CreatedAt: now, UpdatedAt: now},
			{ID: "high-open-1", NodeID: "crit-node", Source: "intrusion", Title: "high open", Severity: core.SeverityHigh, Verdict: core.VerdictAttack, Status: core.IncidentStatusOpen, CreatedAt: now, UpdatedAt: now},
		}
		for i := range seed {
			inc := seed[i]
			if err := s.SaveIncident(ctx, &inc); err != nil {
				t.Fatalf("SaveIncident %s: %v", inc.ID, err)
			}
		}

		got, err := s.CountOpenCriticalIncidents(ctx)
		if err != nil {
			t.Fatalf("CountOpenCriticalIncidents: %v", err)
		}
		all, err := s.ListIncidents(ctx, core.IncidentFilter{})
		if err != nil {
			t.Fatalf("ListIncidents: %v", err)
		}
		want := 0
		for _, inc := range all {
			if (inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise) &&
				(inc.Status == core.IncidentStatusOpen || inc.Status == core.IncidentStatusResolving) {
				want++
			}
		}
		if got != want || got < 3 {
			t.Fatalf("CountOpenCriticalIncidents = %d, want %d (at least 3 seeded)", got, want)
		}

		// Resolving one critical incident must decrement the count by 1.
		if err := s.UpdateIncidentStatus(ctx, "crit-open-1", core.IncidentStatusResolved); err != nil {
			t.Fatalf("UpdateIncidentStatus: %v", err)
		}
		after, err := s.CountOpenCriticalIncidents(ctx)
		if err != nil {
			t.Fatalf("CountOpenCriticalIncidents after resolve: %v", err)
		}
		if after != got-1 {
			t.Fatalf("CountOpenCriticalIncidents after resolve = %d, want %d", after, got-1)
		}
	})

	t.Run("latest_metrics_all_nodes", func(t *testing.T) {
		base := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Millisecond)
		samples := []core.SurvivalMetrics{
			{NodeID: "lat-a", Timestamp: base.Add(2 * time.Minute), CPUPct: 22.0, DiskPct: 30.0, Status: core.SurvivalOK},
			{NodeID: "lat-a", Timestamp: base.Add(5 * time.Minute), CPUPct: 55.5, DiskPct: 31.0, Status: core.SurvivalPressure},
			{NodeID: "lat-a", Timestamp: base.Add(1 * time.Minute), CPUPct: 11.0, DiskPct: 29.0, Status: core.SurvivalOK},
			{NodeID: "lat-b", Timestamp: base.Add(3 * time.Minute), CPUPct: 10.0, DiskPct: 40.0, Status: core.SurvivalOK},
			{NodeID: "lat-b", Timestamp: base.Add(3 * time.Minute), CPUPct: 77.7, DiskPct: 45.0, Status: core.SurvivalCritical},
		}
		for i := range samples {
			m := samples[i]
			if err := s.SaveMetrics(ctx, &m); err != nil {
				t.Fatalf("SaveMetrics %d: %v", i, err)
			}
		}

		latest, err := s.LatestMetricsAllNodes(ctx)
		if err != nil {
			t.Fatalf("LatestMetricsAllNodes: %v", err)
		}
		gotA, ok := latest["lat-a"]
		if !ok || gotA.CPUPct != 55.5 || gotA.Status != core.SurvivalPressure {
			t.Fatalf("unexpected latest metrics for lat-a: ok=%v got=%+v", ok, gotA)
		}
		gotB, ok := latest["lat-b"]
		if !ok || gotB.CPUPct != 77.7 || gotB.Status != core.SurvivalCritical {
			t.Fatalf("unexpected latest metrics for lat-b (same-ts tie break): ok=%v got=%+v", ok, gotB)
		}
	})

	t.Run("list_latest_node_snapshots", func(t *testing.T) {
		empty, err := s.ListLatestNodeSnapshots(ctx)
		if err != nil {
			t.Fatalf("ListLatestNodeSnapshots (empty): %v", err)
		}
		if empty == nil {
			t.Fatal("expected non-nil map from ListLatestNodeSnapshots")
		}

		t1 := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
		t2 := t1.Add(time.Minute)

		if err := s.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
			NodeID:   "snap-a",
			Services: []core.ServiceStatus{{Name: "nginx.service", State: "active", Active: true}},
			Ports:    []core.PortExposure{{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 80, Public: true}},
			CronJobs: []core.CronJob{{
				NodeID:     "snap-a",
				Kind:       "cron",
				Source:     "/etc/cron.d/backup",
				Schedule:   "0 2 * * *",
				User:       "root",
				Command:    "/usr/local/bin/backup.sh",
				FilePath:   "/etc/cron.d/backup",
				Suspicious: false,
			}},
			CollectedAt: t1,
		}); err != nil {
			t.Fatalf("SaveNodeSnapshot snap-a v1: %v", err)
		}
		if err := s.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
			NodeID:      "snap-b",
			Services:    []core.ServiceStatus{{Name: "postgres.service", State: "active", Active: true}},
			Ports:       []core.PortExposure{{Proto: "tcp", LocalAddr: "127.0.0.1", Port: 5432, Warnings: []string{"local-only"}}},
			CollectedAt: t1,
		}); err != nil {
			t.Fatalf("SaveNodeSnapshot snap-b: %v", err)
		}
		// Upsert snap-a with newer state so ListLatestNodeSnapshots returns only the latest per node.
		if err := s.SaveNodeSnapshot(ctx, &core.NodeSnapshot{
			NodeID:   "snap-a",
			Services: []core.ServiceStatus{{Name: "caddy.service", State: "active", Active: true}},
			Ports:    []core.PortExposure{{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, Warnings: []string{"tls-ok"}}},
			CronJobs: []core.CronJob{{
				NodeID:     "snap-a",
				Kind:       "timer",
				Source:     "systemd",
				Schedule:   "daily",
				User:       "root",
				Command:    "/usr/bin/certbot renew",
				FilePath:   "/etc/systemd/system/certbot.timer",
				NextRun:    "2026-12-26T00:00:00Z",
				Suspicious: true,
				RiskReason: "custom timer",
			}},
			CollectedAt: t2,
		}); err != nil {
			t.Fatalf("SaveNodeSnapshot snap-a v2: %v", err)
		}

		gotSingle, err := s.GetNodeSnapshot(ctx, "snap-a")
		if err != nil {
			t.Fatalf("GetNodeSnapshot snap-a: %v", err)
		}
		if len(gotSingle.CronJobs) != 1 || gotSingle.CronJobs[0].Kind != "timer" || gotSingle.CronJobs[0].Command != "/usr/bin/certbot renew" || !gotSingle.CronJobs[0].Suspicious || gotSingle.CronJobs[0].RiskReason != "custom timer" {
			t.Fatalf("unexpected GetNodeSnapshot CronJobs for snap-a: %+v", gotSingle.CronJobs)
		}

		snaps, err := s.ListLatestNodeSnapshots(ctx)
		if err != nil {
			t.Fatalf("ListLatestNodeSnapshots: %v", err)
		}
		gotA, ok := snaps["snap-a"]
		if !ok || len(gotA.Services) != 1 || gotA.Services[0].Name != "caddy.service" || len(gotA.Ports) != 1 || gotA.Ports[0].Port != 443 || len(gotA.CronJobs) != 1 || gotA.CronJobs[0].Kind != "timer" {
			t.Fatalf("unexpected latest snapshot for snap-a: ok=%v got=%+v", ok, gotA)
		}
		if !gotA.CollectedAt.Equal(t2) {
			t.Fatalf("snap-a CollectedAt = %v, want %v", gotA.CollectedAt, t2)
		}
		gotB, ok := snaps["snap-b"]
		if !ok || len(gotB.Services) != 1 || gotB.Services[0].Name != "postgres.service" || len(gotB.Ports) != 1 || gotB.Ports[0].Port != 5432 {
			t.Fatalf("unexpected latest snapshot for snap-b: ok=%v got=%+v", ok, gotB)
		}

		// Verify returned snapshots are isolated copies (mutations do not leak back into store).
		gotA.Services[0].Name = "mutated.service"
		gotA.Ports[0].Warnings[0] = "mutated"
		gotA.CronJobs[0].Command = "mutated-cmd"
		reloaded, err := s.ListLatestNodeSnapshots(ctx)
		if err != nil {
			t.Fatalf("ListLatestNodeSnapshots reload: %v", err)
		}
		if reloaded["snap-a"].Services[0].Name != "caddy.service" || reloaded["snap-a"].Ports[0].Warnings[0] != "tls-ok" || reloaded["snap-a"].CronJobs[0].Command != "/usr/bin/certbot renew" {
			t.Fatalf("mutation leaked into store: %+v", reloaded["snap-a"])
		}
	})

	t.Run("deadman_actions_node_isolation", func(t *testing.T) {
		now := time.Now().UTC()
		past := now.Add(-2 * time.Minute)
		future := now.Add(5 * time.Minute)

		actions := []core.ActionRecord{
			{ID: "dm-hub-exp", NodeID: "hub-1", ActionType: "firewall_action", Target: "198.51.100.1", Status: core.ActionStatusApplied, DeadmanExpiresAt: &past},
			{ID: "dm-edge-exp", NodeID: "edge-1", ActionType: "firewall_action", Target: "198.51.100.2", Status: core.ActionStatusApplied, DeadmanExpiresAt: &past},
			{ID: "dm-legacy-exp", NodeID: "", ActionType: "firewall_action", Target: "198.51.100.3", Status: core.ActionStatusApplied, DeadmanExpiresAt: &past},
			{ID: "dm-hub-future", NodeID: "hub-1", ActionType: "firewall_action", Target: "198.51.100.4", Status: core.ActionStatusApplied, DeadmanExpiresAt: &future},
			{ID: "dm-hub-conf", NodeID: "hub-1", ActionType: "firewall_action", Target: "198.51.100.5", Status: core.ActionStatusConfirmed, DeadmanExpiresAt: &past},
		}
		for i := range actions {
			a := actions[i]
			if err := s.SaveAction(ctx, &a); err != nil {
				t.Fatalf("SaveAction %s: %v", a.ID, err)
			}
		}

		hubDue, err := s.ListExpiredDeadmanActionsForNode(ctx, "hub-1", now)
		if err != nil {
			t.Fatalf("ListExpiredDeadmanActionsForNode(hub-1): %v", err)
		}
		hubIDs := make(map[string]bool, len(hubDue))
		for _, a := range hubDue {
			hubIDs[a.ID] = true
		}
		if !hubIDs["dm-hub-exp"] || !hubIDs["dm-legacy-exp"] {
			t.Fatalf("expected hub-1 + legacy expired actions, got %+v", hubDue)
		}
		if hubIDs["dm-edge-exp"] || hubIDs["dm-hub-future"] || hubIDs["dm-hub-conf"] {
			t.Fatalf("unexpected action leaked into hub-1 deadman sweep: %+v", hubDue)
		}

		edgeDue, err := s.ListExpiredDeadmanActionsForNode(ctx, "edge-1", now)
		if err != nil {
			t.Fatalf("ListExpiredDeadmanActionsForNode(edge-1): %v", err)
		}
		edgeIDs := make(map[string]bool, len(edgeDue))
		for _, a := range edgeDue {
			edgeIDs[a.ID] = true
		}
		if !edgeIDs["dm-edge-exp"] || !edgeIDs["dm-legacy-exp"] {
			t.Fatalf("expected edge-1 + legacy expired actions, got %+v", edgeDue)
		}
		if edgeIDs["dm-hub-exp"] {
			t.Fatalf("hub-1 action leaked into edge-1 deadman sweep: %+v", edgeDue)
		}
	})

	t.Run("upsert_vulns_batch", func(t *testing.T) {
		if err := s.UpsertVulnsBatch(ctx, nil); err != nil {
			t.Fatalf("empty UpsertVulnsBatch: %v", err)
		}

		seed := []core.VulnFinding{
			{ID: "vb-1", NodeID: "batch-node", CVE: "CVE-2026-1001", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0.1", Exposed: true, Status: core.VulnStatusOpen},
			{ID: "vb-2", NodeID: "batch-node", CVE: "CVE-2026-1002", KEV: false, CVSS: 7.5, Pkg: "curl", Version: "8.0.0", Exposed: false, Status: core.VulnStatusAccepted},
			{ID: "vb-3", NodeID: "batch-node", CVE: "CVE-2026-1003", KEV: false, CVSS: 5.0, Pkg: "zlib", Version: "1.2.13"},
		}
		if err := s.UpsertVulnsBatch(ctx, seed); err != nil {
			t.Fatalf("UpsertVulnsBatch insert: %v", err)
		}

		// Re-batch with updated version and Status=open: accepted status on vb-2 must be preserved.
		update := []core.VulnFinding{
			{ID: "vb-1", NodeID: "batch-node", CVE: "CVE-2026-1001", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0.2", Exposed: true, Status: core.VulnStatusFixed},
			{ID: "vb-2", NodeID: "batch-node", CVE: "CVE-2026-1002", KEV: false, CVSS: 7.5, Pkg: "curl", Version: "8.1.0", Exposed: true, Status: core.VulnStatusOpen},
		}
		if err := s.UpsertVulnsBatch(ctx, update); err != nil {
			t.Fatalf("UpsertVulnsBatch update: %v", err)
		}

		v1, err := s.GetVuln(ctx, "vb-1")
		if err != nil || v1.Version != "3.0.2" || v1.Status != core.VulnStatusFixed {
			t.Fatalf("unexpected vb-1: %+v err=%v", v1, err)
		}
		v2, err := s.GetVuln(ctx, "vb-2")
		if err != nil || v2.Version != "8.1.0" || !v2.Exposed || v2.Status != core.VulnStatusAccepted {
			t.Fatalf("expected vb-2 accepted status preserved, got %+v err=%v", v2, err)
		}
		v3, err := s.GetVuln(ctx, "vb-3")
		if err != nil || v3.Status != core.VulnStatusOpen {
			t.Fatalf("expected vb-3 defaulted to open, got %+v err=%v", v3, err)
		}
	})
}

func TestParsePoolConfigClampsMinConns(t *testing.T) {
	cfg, err := parsePoolConfig("postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable&pool_min_conns=8", 2)
	if err != nil {
		t.Fatalf("parsePoolConfig: %v", err)
	}
	if cfg.MaxConns != 2 || cfg.MinConns != 2 {
		t.Fatalf("expected MaxConns=2 MinConns=2 (clamped), got MaxConns=%d MinConns=%d", cfg.MaxConns, cfg.MinConns)
	}

	cfg2, err := parsePoolConfig("postgres://vigil@127.0.0.1:5432/vigil?sslmode=disable&pool_min_conns=1", 4)
	if err != nil {
		t.Fatalf("parsePoolConfig 2: %v", err)
	}
	if cfg2.MaxConns != 4 || cfg2.MinConns != 1 {
		t.Fatalf("expected MaxConns=4 MinConns=1, got MaxConns=%d MinConns=%d", cfg2.MaxConns, cfg2.MinConns)
	}

	if _, err := parsePoolConfig("   ", 2); err == nil {
		t.Fatal("expected error for empty DSN")
	}
}

func TestMemoryStoreConcurrentUpsertSignalIncidentRace(t *testing.T) {
	st := NewMemoryStore()
	defer func() { _ = st.Close() }()
	runConcurrentUpsertSignalIncidentStress(t, st)
}

func TestPostgresConcurrentMigrationAndUpsertSignalIncidentRace(t *testing.T) {
	dsn := testPostgresDSN()
	if dsn == "" {
		t.Skip("VIGIL_TEST_POSTGRES_DSN / VIGIL_TEST_PG_DSN not set; skipping live PostgreSQL concurrent migration + upsert stress test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Concurrent Open() / migrate() callers must serialize cleanly on pg_advisory_xact_lock.
	const openers = 6
	openErrs := make(chan error, openers)
	stores := make(chan *PostgresStore, openers)
	for i := 0; i < openers; i++ {
		go func() {
			st, err := Open(ctx, dsn, 4)
			if err != nil {
				openErrs <- err
				return
			}
			stores <- st
			openErrs <- nil
		}()
	}
	var opened []*PostgresStore
	for i := 0; i < openers; i++ {
		if err := <-openErrs; err != nil {
			t.Fatalf("concurrent Open/migrate failed: %v", err)
		}
	}
	close(stores)
	for st := range stores {
		opened = append(opened, st)
	}
	defer func() {
		for _, st := range opened {
			_ = st.Close()
		}
	}()

	// Verify migration v4 index exists in pg_indexes.
	var idxCount int
	if err := opened[0].pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM pg_indexes WHERE tablename = 'evidence' AND indexname = 'idx_evidence_created_at'`,
	).Scan(&idxCount); err != nil || idxCount != 1 {
		t.Fatalf("expected idx_evidence_created_at in pg_indexes, count=%d err=%v", idxCount, err)
	}

	// Clean incidents table before concurrent UpsertSignalIncident stress.
	if _, err := opened[0].pool.Exec(ctx, `DELETE FROM incidents WHERE node_id = 'race-node'`); err != nil {
		t.Fatalf("cleanup race-node incidents: %v", err)
	}

	runConcurrentUpsertSignalIncidentStress(t, opened[0])
}

func runConcurrentUpsertSignalIncidentStress(t *testing.T, st core.Store) {
	t.Helper()
	ctx := context.Background()
	const workers = 16
	const fingerprints = 4

	start := make(chan struct{})
	errCh := make(chan error, workers)
	newCounts := make([]int64, fingerprints)
	countsCh := make(chan int, workers)

	for w := 0; w < workers; w++ {
		w := w
		go func() {
			<-start
			fpIdx := w % fingerprints
			fp := "race-fp-" + string(rune('a'+fpIdx))
			_, isNew, err := st.UpsertSignalIncident(ctx, &core.Incident{
				ID:          "race-inc-" + string(rune('A'+w)),
				NodeID:      "race-node",
				Source:      "intrusion",
				Title:       "Concurrent signal " + fp,
				Severity:    core.SeverityHigh,
				Fingerprint: fp,
				Status:      core.IncidentStatusOpen,
			})
			if err != nil {
				errCh <- err
				return
			}
			if isNew {
				countsCh <- fpIdx
			} else {
				countsCh <- -1
			}
			errCh <- nil
		}()
	}

	close(start)
	for i := 0; i < workers; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent UpsertSignalIncident failed: %v", err)
		}
		if idx := <-countsCh; idx >= 0 {
			newCounts[idx]++
		}
	}

	for fpIdx, c := range newCounts {
		if c != 1 {
			t.Fatalf("fingerprint %d reported isNew=%d times, want exactly 1", fpIdx, c)
		}
	}
	incs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "race-node", Status: core.IncidentStatusOpen})
	if err != nil {
		t.Fatalf("ListIncidents race-node: %v", err)
	}
	if len(incs) != fingerprints {
		t.Fatalf("expected exactly %d deduplicated open incidents, got %d", fingerprints, len(incs))
	}
}

func TestPostgresStoreAuditV042Fixes(t *testing.T) {
	dsn := testPostgresDSN()
	if dsn == "" {
		t.Skip("VIGIL_TEST_POSTGRES_DSN / VIGIL_TEST_PG_DSN not set; skipping live PostgreSQL v0.4.2 audit tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("Open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.pool.Exec(ctx, `ALTER TABLE event_chain DISABLE TRIGGER trg_event_chain_no_truncate`); err != nil {
		t.Fatalf("disable truncate trigger: %v", err)
	}
	_, err = st.pool.Exec(ctx, `
		TRUNCATE TABLE
			incidents, agent_steps, audit_actions, trust_rules,
			baselines, vulns, nodes, node_snapshots, event_chain, llm_usage,
			evidence, metrics_history
		RESTART IDENTITY
	`)
	_, enableErr := st.pool.Exec(ctx, `ALTER TABLE event_chain ENABLE TRIGGER trg_event_chain_no_truncate`)
	if enableErr != nil {
		t.Fatalf("re-enable truncate trigger: %v", enableErr)
	}
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	runAuditV042StoreTests(t, st)
}

func TestPostgresListMetricsSQLHasIDDescTieBreaker(t *testing.T) {
	src, err := os.ReadFile("pg_fleet.go")
	if err != nil {
		t.Fatalf("read pg_fleet.go: %v", err)
	}
	fnIdx := strings.Index(string(src), "func (s *PostgresStore) ListMetrics(")
	if fnIdx < 0 {
		t.Fatal("PostgresStore.ListMetrics not found")
	}
	endIdx := strings.Index(string(src)[fnIdx:], "\n}\n")
	if endIdx < 0 {
		t.Fatal("end of PostgresStore.ListMetrics not found")
	}
	body := string(src)[fnIdx : fnIdx+endIdx]
	if !strings.Contains(body, "ORDER BY ts DESC, id DESC") {
		t.Fatalf("PostgresStore.ListMetrics must include ', id DESC' tie-breaker:\n%s", body)
	}
}

func TestPostgresStoreR12AndHardeningContract(t *testing.T) {
	dsn := testPostgresDSN()
	if dsn == "" {
		t.Skip("VIGIL_TEST_POSTGRES_DSN / VIGIL_TEST_PG_DSN not set; skipping live PostgreSQL R12/hardening contract tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	st, err := Open(ctx, dsn, 4)
	if err != nil {
		t.Fatalf("Open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.pool.Exec(ctx, `ALTER TABLE event_chain DISABLE TRIGGER trg_event_chain_no_truncate`); err != nil {
		t.Fatalf("disable truncate trigger: %v", err)
	}
	_, err = st.pool.Exec(ctx, `
		TRUNCATE TABLE
			incidents, agent_steps, audit_actions, trust_rules,
			baselines, vulns, nodes, node_snapshots, event_chain, llm_usage,
			evidence, metrics_history
		RESTART IDENTITY
	`)
	_, enableErr := st.pool.Exec(ctx, `ALTER TABLE event_chain ENABLE TRIGGER trg_event_chain_no_truncate`)
	if enableErr != nil {
		t.Fatalf("re-enable truncate trigger: %v", enableErr)
	}
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	runR12AndHardeningContractTests(t, st)
}
