package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestAuditToolsNeverReturnNullAndUseStructuredEnvelope(t *testing.T) {
	ctx := context.Background()
	intr := collector.NewIntrusionCollector("n1", time.Minute, nil, nil, nil)
	intr.SetJournaldChecker(func(context.Context) bool { return true })

	reg := NewRegistry(Deps{
		NodeID:    "n1",
		Intrusion: intr,
	})

	// Clean log integrity returns clean envelope with [] (never null).
	logRes := reg.Execute(ctx, core.ToolCall{ID: "li", Name: "audit_log_integrity", Arguments: `{}`}, false)
	if logRes.IsError {
		t.Fatalf("audit_log_integrity error: %+v", logRes)
	}
	if strings.TrimSpace(logRes.Content) == "null" {
		t.Fatalf("audit_log_integrity returned literal null")
	}
	var env struct {
		Status        string            `json:"status"`
		FindingsCount int               `json:"findings_count"`
		Findings      []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(logRes.Content), &env); err != nil {
		t.Fatalf("unmarshal audit_log_integrity envelope: %v (%s)", err, logRes.Content)
	}
	if env.Status != "clean" || env.FindingsCount != 0 || env.Findings == nil || len(env.Findings) != 0 {
		t.Fatalf("unexpected clean audit_log_integrity envelope: %+v", env)
	}

	// check_persistence and audit_isolation also return structured non-null envelopes.
	for _, name := range []string{"check_persistence", "audit_isolation"} {
		res := reg.Execute(ctx, core.ToolCall{ID: name, Name: name, Arguments: `{}`}, false)
		if res.IsError {
			t.Fatalf("%s error: %+v", name, res)
		}
		if strings.TrimSpace(res.Content) == "null" {
			t.Fatalf("%s returned literal null", name)
		}
		var e struct {
			Status        string            `json:"status"`
			FindingsCount int               `json:"findings_count"`
			Findings      []json.RawMessage `json:"findings"`
		}
		if err := json.Unmarshal([]byte(res.Content), &e); err != nil {
			t.Fatalf("unmarshal %s envelope: %v (%s)", name, err, res.Content)
		}
		if e.Findings == nil {
			t.Fatalf("%s returned nil findings slice", name)
		}
		wantStatus := "clean"
		if e.FindingsCount > 0 {
			wantStatus = "findings_detected"
		}
		if e.Status != wantStatus {
			t.Fatalf("%s status = %q, want %q (count=%d)", name, e.Status, wantStatus, e.FindingsCount)
		}
	}

	// When journald is stopped, audit_log_integrity switches to findings_detected.
	intr.SetJournaldChecker(func(context.Context) bool { return false })
	dirtyRes := reg.Execute(ctx, core.ToolCall{ID: "li-dirty", Name: "audit_log_integrity", Arguments: `{}`}, false)
	if dirtyRes.IsError {
		t.Fatalf("audit_log_integrity(dirty) error: %+v", dirtyRes)
	}
	var dirtyEnv struct {
		Status        string            `json:"status"`
		FindingsCount int               `json:"findings_count"`
		Findings      []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(dirtyRes.Content), &dirtyEnv); err != nil {
		t.Fatalf("unmarshal dirty envelope: %v", err)
	}
	if dirtyEnv.Status != "findings_detected" || dirtyEnv.FindingsCount == 0 {
		t.Fatalf("expected findings_detected when journald stopped, got %+v", dirtyEnv)
	}
}

func TestListVulnsPrioritizesKEVAndCriticalExposedAndNoNullSlices(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	reg := NewRegistry(Deps{
		NodeID: "n1",
		Store:  st,
	})

	// Empty list_vulns returns [] (never null).
	emptyRes := reg.Execute(ctx, core.ToolCall{ID: "lv-empty", Name: "list_vulns", Arguments: `{}`}, false)
	if emptyRes.IsError || strings.TrimSpace(emptyRes.Content) != "[]" {
		t.Fatalf("empty list_vulns = %+v, want []", emptyRes)
	}

	// Empty net_connections with unmatched TCP state returns [] (never null).
	ncRes := reg.Execute(ctx, core.ToolCall{ID: "nc-empty", Name: "net_connections", Arguments: `{"state":"FF"}`}, false)
	if ncRes.IsError || strings.TrimSpace(ncRes.Content) != "[]" {
		t.Fatalf("empty net_connections = %+v, want []", ncRes)
	}

	// Seed unsorted vulns and confirm KEV > Critical+Exposed > Critical > Exposed > Unexposed CVSS=0.
	unsorted := []core.VulnFinding{
		{ID: "v-low", NodeID: "n1", CVE: "CVE-2026-0001", Pkg: "acl", Version: "1.0", CVSS: 0, Exposed: false},
		{ID: "v-exp", NodeID: "n1", CVE: "CVE-2026-0002", Pkg: "nginx", Version: "1.24", CVSS: 5.5, Exposed: true, Service: "nginx"},
		{ID: "v-crit", NodeID: "n1", CVE: "CVE-2026-0003", Pkg: "curl", Version: "7.88", CVSS: 9.1, Exposed: false},
		{ID: "v-crit-exp", NodeID: "n1", CVE: "CVE-2026-0004", Pkg: "openssh", Version: "8.9", CVSS: 9.8, Exposed: true, Service: "sshd"},
		{ID: "v-kev", NodeID: "n1", CVE: "CVE-2026-0005", Pkg: "openssl", Version: "3.0", CVSS: 7.5, KEV: true},
	}
	if err := st.UpsertVulnsBatch(ctx, unsorted); err != nil {
		t.Fatalf("UpsertVulnsBatch: %v", err)
	}

	res := reg.Execute(ctx, core.ToolCall{ID: "lv-sorted", Name: "list_vulns", Arguments: `{}`}, false)
	if res.IsError {
		t.Fatalf("list_vulns error: %+v", res)
	}
	var got []core.VulnFinding
	if err := json.Unmarshal([]byte(res.Content), &got); err != nil {
		t.Fatalf("unmarshal list_vulns: %v", err)
	}
	wantOrder := []string{"CVE-2026-0005", "CVE-2026-0004", "CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0001"}
	if len(got) != len(wantOrder) {
		t.Fatalf("len(got) = %d, want %d", len(got), len(wantOrder))
	}
	for i, want := range wantOrder {
		if got[i].CVE != want {
			t.Fatalf("position %d: got %s, want %s (full: %+v)", i, got[i].CVE, want, got)
		}
	}
}
