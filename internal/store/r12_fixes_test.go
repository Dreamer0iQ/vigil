package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestReconcileNodeVulns(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	seed := []core.VulnFinding{
		{ID: "n1:CVE-1:openssl@1.0", NodeID: "n1", CVE: "CVE-1", Pkg: "openssl", Version: "1.0", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "n1:CVE-2:glibc@2.35", NodeID: "n1", CVE: "CVE-2", Pkg: "glibc", Version: "2.35", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "n1:CVE-3:curl@7.81", NodeID: "n1", CVE: "CVE-3", Pkg: "curl", Version: "7.81", Status: core.VulnStatusAccepted, DetectedAt: now, UpdatedAt: now},
		{ID: "n1:CVE-4:nginx@1.18", NodeID: "n1", CVE: "CVE-4", Pkg: "nginx", Version: "1.18", Status: core.VulnStatusQuarantined, DetectedAt: now, UpdatedAt: now},
		{ID: "n2:CVE-5:openssl@1.0", NodeID: "n2", CVE: "CVE-5", Pkg: "openssl", Version: "1.0", Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
	}
	if err := st.UpsertVulnsBatch(ctx, seed); err != nil {
		t.Fatalf("UpsertVulnsBatch: %v", err)
	}

	// Only CVE-1 remains active on n1: CVE-2 must flip to fixed, while accepted/quarantined and n2 stay untouched.
	fixed, err := st.ReconcileNodeVulns(ctx, "n1", []string{"n1:CVE-1:openssl@1.0"})
	if err != nil {
		t.Fatalf("ReconcileNodeVulns: %v", err)
	}
	if fixed != 1 {
		t.Fatalf("fixed count = %d, want 1", fixed)
	}

	checks := map[string]string{
		"n1:CVE-1:openssl@1.0": core.VulnStatusOpen,
		"n1:CVE-2:glibc@2.35":  core.VulnStatusFixed,
		"n1:CVE-3:curl@7.81":   core.VulnStatusAccepted,
		"n1:CVE-4:nginx@1.18":  core.VulnStatusQuarantined,
		"n2:CVE-5:openssl@1.0": core.VulnStatusOpen,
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

	// Empty activeIDs closes all remaining open vulns on n1.
	fixed, err = st.ReconcileNodeVulns(ctx, "n1", nil)
	if err != nil || fixed != 1 {
		t.Fatalf("ReconcileNodeVulns empty = (%d, %v), want (1, nil)", fixed, err)
	}
	if v, _ := st.GetVuln(ctx, "n1:CVE-1:openssl@1.0"); v.Status != core.VulnStatusFixed {
		t.Fatalf("expected CVE-1 fixed after empty reconcile, got %q", v.Status)
	}
}

func TestUpsertSignalIncidentUpdatesTitleAndMonotonicSeverity(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	t0 := time.Now().UTC().Add(-2 * time.Minute)
	inc1, isNew, err := st.UpsertSignalIncident(ctx, &core.Incident{
		ID: "inc-1", NodeID: "msk-1", Source: "ddos_logs",
		Title: "Path traversal (2 hits)", Severity: core.SeverityInfo,
		Evidence: `{"hits":2}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
		CreatedAt: t0, UpdatedAt: t0,
	})
	if err != nil || !isNew || inc1.Severity != core.SeverityInfo {
		t.Fatalf("initial upsert = (%+v, %v, %v)", inc1, isNew, err)
	}

	// Escalate info -> warn -> high -> critical; title refreshes each time.
	for _, tc := range []struct {
		sev       core.Severity
		wantSev   core.Severity
		wantTitle string
	}{
		{core.SeverityWarn, core.SeverityWarn, "Path traversal (12 hits)"},
		{core.SeverityHigh, core.SeverityHigh, "Path traversal (200 OK)"},
		{core.SeverityWarn, core.SeverityHigh, "Path traversal (14 hits)"},
		{core.SeverityCritical, core.SeverityCritical, "Path traversal CRITICAL"},
		{core.SeverityHigh, core.SeverityCritical, "Path traversal latest"},
	} {
		t0 = t0.Add(time.Second)
		got, isNew, err := st.UpsertSignalIncident(ctx, &core.Incident{
			ID: "inc-cand-" + string(tc.sev), NodeID: "msk-1", Source: "ddos_logs",
			Title: tc.wantTitle, Severity: tc.sev,
			Evidence: `{"updated":true}`, Fingerprint: "path_traversal:msk-1:198.51.100.1",
			CreatedAt: t0, UpdatedAt: t0,
		})
		if err != nil || isNew || got.ID != "inc-1" {
			t.Fatalf("upsert %s = (%+v, %v, %v)", tc.sev, got, isNew, err)
		}
		if got.Severity != tc.wantSev || got.Title != tc.wantTitle {
			t.Fatalf("got (sev=%q, title=%q), want (%q, %q)", got.Severity, got.Title, tc.wantSev, tc.wantTitle)
		}
	}
}

func TestResolveIncidentsByFingerprintAndTouchNodeHeartbeat(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	for _, inc := range []*core.Incident{
		{ID: "i-hb-1", NodeID: "msk-1", Source: "hub", Title: "timeout", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "heartbeat_timeout:msk-1", CreatedAt: now, UpdatedAt: now},
		{ID: "i-v-1", NodeID: "msk-1", Source: "vuln_scan", Title: "v1", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "vuln:msk-1:summary:abc", CreatedAt: now, UpdatedAt: now},
		{ID: "i-v-2", NodeID: "msk-1", Source: "vuln_scan", Title: "v2", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "vuln:msk-1:assessment", CreatedAt: now, UpdatedAt: now},
		{ID: "i-other", NodeID: "hub-1", Source: "hub", Title: "timeout", Severity: core.SeverityCritical, Status: core.IncidentStatusOpen, Fingerprint: "heartbeat_timeout:hub-1", CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}
	}

	n, err := st.ResolveIncidentsByFingerprint(ctx, "msk-1", "heartbeat_timeout:msk-1")
	if err != nil || n != 1 {
		t.Fatalf("ResolveIncidentsByFingerprint hb = (%d, %v), want (1, nil)", n, err)
	}
	if got, _ := st.GetIncident(ctx, "i-hb-1"); got.Status != core.IncidentStatusResolved {
		t.Fatalf("expected i-hb-1 resolved, got %q", got.Status)
	}
	if got, _ := st.GetIncident(ctx, "i-other"); got.Status != core.IncidentStatusOpen {
		t.Fatalf("other node incident must stay open, got %q", got.Status)
	}

	n, err = st.ResolveIncidentsByFingerprint(ctx, "msk-1", "vuln:msk-1:summary:")
	if err != nil || n != 1 {
		t.Fatalf("ResolveIncidentsByFingerprint vuln summary = (%d, %v), want (1, nil)", n, err)
	}
	if got, _ := st.GetIncident(ctx, "i-v-1"); got.Status != core.IncidentStatusResolved {
		t.Fatalf("expected legacy summary i-v-1 resolved, got %q", got.Status)
	}
	if got, _ := st.GetIncident(ctx, "i-v-2"); got.Status != core.IncidentStatusOpen {
		t.Fatalf("expected new assessment i-v-2 open, got %q", got.Status)
	}

	// TouchNodeHeartbeat
	if err := st.TouchNodeHeartbeat(ctx, "missing", now, 10); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing node, got %v", err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID: "msk-1", Name: "msk-1", Status: core.NodeStatusOnline,
		BinarySHA256: "abc", CloudProvider: "hetzner", CloudInstanceID: "123",
		LastHeartbeat: now.Add(-time.Hour), UptimeSec: 100,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	hb := now.Add(5 * time.Second).Truncate(time.Millisecond)
	if err := st.TouchNodeHeartbeat(ctx, "msk-1", hb, 250); err != nil {
		t.Fatalf("TouchNodeHeartbeat: %v", err)
	}
	gotNode, err := st.GetNode(ctx, "msk-1")
	if err != nil || !gotNode.LastHeartbeat.Equal(hb) || gotNode.UptimeSec != 250 || gotNode.CloudProvider != "hetzner" {
		t.Fatalf("unexpected node after TouchNodeHeartbeat: %+v err=%v", gotNode, err)
	}
}

func TestPruneOldDataFixedVulnsAndStaleDDOS(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	old20d := now.AddDate(0, 0, -20)
	recent2d := now.AddDate(0, 0, -2)
	idle36h := now.Add(-36 * time.Hour)
	recent2h := now.Add(-2 * time.Hour)

	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "v-old-fixed", NodeID: "n1", CVE: "CVE-1", Pkg: "a", Status: core.VulnStatusFixed, DetectedAt: old20d, UpdatedAt: old20d},
		{ID: "v-new-fixed", NodeID: "n1", CVE: "CVE-2", Pkg: "b", Status: core.VulnStatusFixed, DetectedAt: recent2d, UpdatedAt: recent2d},
		{ID: "v-old-open", NodeID: "n1", CVE: "CVE-3", Pkg: "c", Status: core.VulnStatusOpen, DetectedAt: old20d, UpdatedAt: old20d},
	}); err != nil {
		t.Fatalf("UpsertVulnsBatch: %v", err)
	}
	for _, inc := range []*core.Incident{
		{ID: "ddos-stale", NodeID: "n1", Source: "ddos_logs", Title: "old brute", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "ssh_brute:n1:1.2.3.4", CreatedAt: idle36h, UpdatedAt: idle36h},
		{ID: "ddos-fresh", NodeID: "n1", Source: "ddos_logs", Title: "fresh brute", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen, Fingerprint: "ssh_brute:n1:5.6.7.8", CreatedAt: recent2h, UpdatedAt: recent2h},
		{ID: "svc-old", NodeID: "n1", Source: "services", Title: "svc down", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen, Fingerprint: "service_down:n1:x", CreatedAt: idle36h, UpdatedAt: idle36h},
	} {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}
	}

	if _, err := st.PruneOldData(ctx, core.RetentionPolicy{MetricsDays: 14}); err != nil {
		t.Fatalf("PruneOldData: %v", err)
	}

	if _, err := st.GetVuln(ctx, "v-old-fixed"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected v-old-fixed pruned, got err=%v", err)
	}
	if _, err := st.GetVuln(ctx, "v-new-fixed"); err != nil {
		t.Fatalf("expected v-new-fixed kept, got err=%v", err)
	}
	if _, err := st.GetVuln(ctx, "v-old-open"); err != nil {
		t.Fatalf("expected v-old-open kept, got err=%v", err)
	}

	if inc, _ := st.GetIncident(ctx, "ddos-stale"); inc.Status != core.IncidentStatusResolved {
		t.Fatalf("expected ddos-stale auto-resolved, got %q", inc.Status)
	}
	if inc, _ := st.GetIncident(ctx, "ddos-fresh"); inc.Status != core.IncidentStatusOpen {
		t.Fatalf("expected ddos-fresh still open, got %q", inc.Status)
	}
	if inc, _ := st.GetIncident(ctx, "svc-old"); inc.Status != core.IncidentStatusOpen {
		t.Fatalf("expected non-ddos svc-old still open, got %q", inc.Status)
	}
}
