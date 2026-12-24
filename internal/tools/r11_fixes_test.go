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

	// Empty net_connections with unmatched TCP state returns envelope with empty connections [] (never null).
	ncRes := reg.Execute(ctx, core.ToolCall{ID: "nc-empty", Name: "net_connections", Arguments: `{"state":"FF"}`}, false)
	if ncRes.IsError {
		t.Fatalf("empty net_connections error: %+v", ncRes)
	}
	var ncEnv netConnectionsEnvelope
	if err := json.Unmarshal([]byte(ncRes.Content), &ncEnv); err != nil {
		t.Fatalf("unmarshal net_connections envelope: %v (%s)", err, ncRes.Content)
	}
	if ncEnv.Connections == nil || len(ncEnv.Connections) != 0 || ncEnv.Filter != "state:FF" {
		t.Fatalf("unexpected empty net_connections envelope: %+v", ncEnv)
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
	var got []compactVulnGroup
	if err := json.Unmarshal([]byte(res.Content), &got); err != nil {
		t.Fatalf("unmarshal list_vulns: %v", err)
	}
	wantOrder := []string{"openssl", "openssh", "curl", "nginx", "acl"}
	if len(got) != len(wantOrder) {
		t.Fatalf("len(got) = %d, want %d", len(got), len(wantOrder))
	}
	for i, want := range wantOrder {
		if got[i].Pkg != want {
			t.Fatalf("position %d: got pkg %s, want %s (full: %+v)", i, got[i].Pkg, want, got)
		}
	}
}

func TestListVulnsDefaultCapAndPkgFilter(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	reg := NewRegistry(Deps{
		NodeID: "n1",
		Store:  st,
	})

	longSummary := strings.Repeat("S", 400)
	vulns := make([]core.VulnFinding, 500)
	for i := range vulns {
		vulns[i] = core.VulnFinding{
			ID:      "v-" + padInt4(i),
			NodeID:  "n1",
			CVE:     "CVE-2026-" + padInt4(i),
			Pkg:     "pkg-" + padInt4(i%120),
			Version: "1.0",
			CVSS:    2.0,
			Summary: longSummary,
		}
	}
	vulns[450].Pkg = "brotli"
	vulns[450].KEV = true
	vulns[450].CVSS = 9.8
	vulns[451].Pkg = "libssl3"
	vulns[451].Service = "nginx"
	vulns[451].Exposed = true
	vulns[451].CVSS = 9.1

	if err := st.UpsertVulnsBatch(ctx, vulns); err != nil {
		t.Fatalf("UpsertVulnsBatch: %v", err)
	}

	// Default cap is 40 package groups, KEV/Critical sorted first, repetitive 400-byte prose omitted, valid JSON.
	defRes := reg.Execute(ctx, core.ToolCall{ID: "lv-def", Name: "list_vulns", Arguments: `{}`}, false)
	if defRes.IsError {
		t.Fatalf("list_vulns default error: %+v", defRes)
	}
	if strings.Contains(defRes.Content, longSummary[:50]) {
		t.Fatalf("expected repetitive CVE prose omitted from compact list_vulns output")
	}
	var defGot []compactVulnGroup
	if err := json.Unmarshal([]byte(defRes.Content), &defGot); err != nil {
		t.Fatalf("unmarshal default list_vulns: %v", err)
	}
	if len(defGot) != defaultListVulnsLimit {
		t.Fatalf("len(defGot) = %d, want %d", len(defGot), defaultListVulnsLimit)
	}
	if defGot[0].Pkg != "brotli" || !defGot[0].KEV {
		t.Fatalf("expected KEV brotli first, got %+v", defGot[0])
	}
	if defGot[1].Pkg != "libssl3" || defGot[1].Service != "nginx" {
		t.Fatalf("expected exposed critical libssl3 second, got %+v", defGot[1])
	}

	// Custom limit > maxListVulnsLimit is clamped to maxListVulnsLimit (100).
	maxRes := reg.Execute(ctx, core.ToolCall{ID: "lv-max", Name: "list_vulns", Arguments: `{"limit":250}`}, false)
	if maxRes.IsError {
		t.Fatalf("list_vulns max error: %+v", maxRes)
	}
	var maxGot []compactVulnGroup
	if err := json.Unmarshal([]byte(maxRes.Content), &maxGot); err != nil {
		t.Fatalf("unmarshal max list_vulns: %v", err)
	}
	if len(maxGot) > maxListVulnsLimit {
		t.Fatalf("len(maxGot) = %d, exceeds maxListVulnsLimit %d", len(maxGot), maxListVulnsLimit)
	}

	// Package/service substring filter matches case-insensitively.
	pkgRes := reg.Execute(ctx, core.ToolCall{ID: "lv-pkg", Name: "list_vulns", Arguments: `{"pkg":"NGINX"}`}, false)
	if pkgRes.IsError {
		t.Fatalf("list_vulns pkg error: %+v", pkgRes)
	}
	var pkgGot []compactVulnGroup
	if err := json.Unmarshal([]byte(pkgRes.Content), &pkgGot); err != nil {
		t.Fatalf("unmarshal pkg list_vulns: %v", err)
	}
	if len(pkgGot) != 1 || pkgGot[0].Pkg != "libssl3" {
		t.Fatalf("unexpected pkg filter result: %+v", pkgGot)
	}
}

func padInt4(n int) string {
	b := []byte("0000")
	for i := 3; i >= 0 && n > 0; i-- {
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b)
}
