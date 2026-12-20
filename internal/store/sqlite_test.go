package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"vigil/internal/core"
)

func openTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vigil.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestIncidentsAndStepsAndEvidence(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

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

	got, err := s.GetIncident(ctx, "inc-1")
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if got.Title != inc.Title || !got.CanResolve || got.RecommendedAction != core.ActionContain {
		t.Fatalf("unexpected incident: %+v", got)
	}

	byFP, err := s.GetIncidentByFingerprint(ctx, "node-a", "fp-ssh-1")
	if err != nil || byFP.ID != "inc-1" {
		t.Fatalf("GetIncidentByFingerprint: got=%+v err=%v", byFP, err)
	}

	list, err := s.ListIncidents(ctx, core.IncidentFilter{NodeID: "node-a", Severity: core.SeverityHigh, Limit: 10})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListIncidents: len=%d err=%v", len(list), err)
	}

	if err := s.UpdateIncidentStatus(ctx, "inc-1", core.IncidentStatusContained); err != nil {
		t.Fatalf("UpdateIncidentStatus: %v", err)
	}

	// Agent steps
	if err := s.SaveAgentStep(ctx, &core.AgentStep{
		ID: "st-1", IncidentID: "inc-1", StepNum: 1, Phase: core.PhaseTriage,
		ToolName: "read_logs", ToolArgs: `{"lines":50}`, ToolOutput: "failed pwd",
		TokensIn: 100, TokensOut: 50, CachedTokens: 20, CostUSD: 0.001, DurationMS: 120,
	}); err != nil {
		t.Fatalf("SaveAgentStep: %v", err)
	}
	steps, err := s.ListAgentSteps(ctx, "inc-1")
	if err != nil || len(steps) != 1 || steps[0].ToolName != "read_logs" {
		t.Fatalf("ListAgentSteps: %+v err=%v", steps, err)
	}

	// Evidence
	if err := s.SaveEvidence(ctx, &core.EvidenceItem{
		ID: "ev-1", IncidentID: "inc-1", NodeID: "node-a", Kind: "log", Path: "/var/log/auth.log", Summary: "excerpt",
	}); err != nil {
		t.Fatalf("SaveEvidence: %v", err)
	}
	evs, err := s.ListEvidence(ctx, "inc-1")
	if err != nil || len(evs) != 1 {
		t.Fatalf("ListEvidence: %+v err=%v", evs, err)
	}
	if err := s.DeleteEvidence(ctx, "ev-1"); err != nil {
		t.Fatalf("DeleteEvidence: %v", err)
	}

	if err := s.DeleteIncident(ctx, "inc-1"); err != nil {
		t.Fatalf("DeleteIncident: %v", err)
	}
	if _, err := s.GetIncident(ctx, "inc-1"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestActionsAndDeadman(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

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
}

func TestTrustRulesExpiryAndMatching(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	past := time.Now().UTC().Add(-time.Hour)
	future := time.Now().UTC().Add(time.Hour)

	rules := []*core.TrustRule{
		{ID: "tr-exact", Scope: "process", MatchExpr: "/usr/sbin/sshd", Note: "ssh"},
		{ID: "tr-glob", Scope: "path", MatchExpr: "/var/log/*.log", Note: "logs", ExpiresAt: &future},
		{ID: "tr-cidr", Scope: "ip", MatchExpr: "10.20.0.0/16", Note: "internal"},
		{ID: "tr-expired", Scope: "ip", MatchExpr: "198.51.100.5", Note: "old", ExpiresAt: &past},
	}
	for _, r := range rules {
		if err := s.SaveTrustRule(ctx, r); err != nil {
			t.Fatalf("SaveTrustRule %s: %v", r.ID, err)
		}
	}

	checks := []struct {
		scope, val string
		want       bool
	}{
		{"process", "/usr/sbin/sshd", true},
		{"process", "/tmp/evil", false},
		{"path", "/var/log/syslog.log", true},
		{"ip", "10.20.5.7", true},
		{"ip", "8.8.8.8", false},
		{"ip", "198.51.100.5", false},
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
	got, _ := s.IsTrusted(ctx, "ip", "10.20.5.7")
	if got {
		t.Fatal("expected deleted rule to stop matching")
	}
}

func TestBaselinesVulnsNodesEventChainUsageMetrics(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	// Baselines
	if err := s.SetBaseline(ctx, "ports:node-a", `[22,443]`); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	if b, err := s.GetBaseline(ctx, "ports:node-a"); err != nil || b.ValueJSON != `[22,443]` {
		t.Fatalf("GetBaseline: %+v err=%v", b, err)
	}
	if bs, err := s.ListBaselines(ctx, "ports:"); err != nil || len(bs) != 1 {
		t.Fatalf("ListBaselines: %+v err=%v", bs, err)
	}
	if err := s.DeleteBaseline(ctx, "ports:node-a"); err != nil {
		t.Fatalf("DeleteBaseline: %v", err)
	}

	// Vulns
	if err := s.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-1", NodeID: "node-a", CVE: "CVE-2025-0001", KEV: true, CVSS: 9.8,
		Pkg: "openssl", Version: "3.0.1", Ecosystem: "deb", Service: "nginx", Exposed: true, PatchAvailable: true, PatchVersion: "3.0.2",
	}); err != nil {
		t.Fatalf("UpsertVuln: %v", err)
	}
	if err := s.UpdateVulnStatus(ctx, "v-1", core.VulnStatusQuarantined); err != nil {
		t.Fatalf("UpdateVulnStatus: %v", err)
	}
	if vs, err := s.ListVulns(ctx, "node-a", core.VulnStatusQuarantined); err != nil || len(vs) != 1 || !vs[0].KEV {
		t.Fatalf("ListVulns: %+v err=%v", vs, err)
	}
	if err := s.DeleteVuln(ctx, "v-1"); err != nil {
		t.Fatalf("DeleteVuln: %v", err)
	}

	// Nodes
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
	if err := s.DeleteNode(ctx, "node-a"); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}

	// Append-only signed event chain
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

	// LLM usage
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
	if err != nil || ds.Calls != 2 || ds.TokensIn != 1500 || ds.CachedTokens != 500 {
		t.Fatalf("GetDailySpend: %+v err=%v", ds, err)
	}
	if ds.TotalUSD < 0.0039 || ds.TotalUSD > 0.0041 {
		t.Fatalf("unexpected TotalUSD: %f", ds.TotalUSD)
	}
	if us, err := s.ListLLMUsage(ctx, date, 10); err != nil || len(us) != 2 {
		t.Fatalf("ListLLMUsage: %+v err=%v", us, err)
	}

	// Metrics history
	t0 := time.Now().UTC().Add(-time.Minute)
	m := &core.SurvivalMetrics{
		NodeID:    "node-a",
		Timestamp: t0,
		PSI:       core.PSISet{CPU: core.PSIStats{SomeAvg10: 1.5}},
		CPUPct:    42.5,
		DiskPct:   60.0,
		Status:    core.SurvivalOK,
		TopCPU:    []core.ProcessUsage{{PID: 123, Name: "nginx", CPUPct: 12.3}},
	}
	if err := s.SaveMetrics(ctx, m); err != nil {
		t.Fatalf("SaveMetrics: %v", err)
	}
	ms, err := s.ListMetrics(ctx, "node-a", t0.Add(-time.Second), 10)
	if err != nil || len(ms) != 1 || ms[0].PSI.CPU.SomeAvg10 != 1.5 || len(ms[0].TopCPU) != 1 {
		t.Fatalf("ListMetrics: %+v err=%v", ms, err)
	}
}
