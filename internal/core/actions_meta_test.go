package core

import (
	"slices"
	"testing"
	"time"
)

func TestCanonicalActionDescriptorsAndReversibility(t *testing.T) {
	descs := CanonicalActionDescriptors()
	if len(descs) < 30 {
		t.Fatalf("expected >= 30 canonical action descriptors, got %d", len(descs))
	}

	// Returned slice must be sorted by Name and isolated from internal state.
	for i := 1; i < len(descs); i++ {
		if descs[i-1].Name >= descs[i].Name {
			t.Fatalf("descriptors not strictly sorted: %q >= %q", descs[i-1].Name, descs[i].Name)
		}
	}
	origFirst := descs[0].Name
	descs[0].Name = "mutated"
	if CanonicalActionDescriptors()[0].Name != origFirst {
		t.Fatal("CanonicalActionDescriptors must return a fresh copy")
	}

	// Spot-check reversible, deadman, and non-reversible action metadata.
	cases := []struct {
		name     string
		wantRev  bool
		wantKn   bool
		wantNR   bool
		wantTTL  time.Duration
		wantDead bool
	}{
		{"firewall_action", true, true, false, DefaultActionUndoTTL, true},
		{"FIREWALL_BLOCK", true, true, false, DefaultActionUndoTTL, true},
		{"crowdsec_ban", true, true, false, DefaultActionUndoTTL, true},
		{"systemd_action", true, true, false, DefaultActionUndoTTL, false},
		{"systemd_restart", false, true, true, 0, false},
		{"docker_action", true, true, false, DefaultActionUndoTTL, false},
		{"docker_restart", false, true, true, 0, false},
		{"process_freeze", true, true, false, DefaultActionUndoTTL, false},
		{"kill_process", false, true, true, 0, false},
		{"patch_package", false, true, true, 0, false},
		{"clean_cache", false, true, true, 0, false},
		{"cloud_firewall_lock", true, true, false, DefaultActionUndoTTL, false},
		{"cloud_snap_off", false, true, true, 0, false},
		{"autonomy_toggle", false, true, true, 0, false},
		{"ai_mode_change", false, true, true, 0, false},
		{"custom_future_op", false, false, false, 0, false},
		{"", false, false, false, 0, false},
	}

	byName := make(map[string]ActionDescriptor, len(descs))
	for _, d := range CanonicalActionDescriptors() {
		byName[d.Name] = d
	}

	for _, tc := range cases {
		rev, known := IsReversibleActionType(tc.name)
		if rev != tc.wantRev || known != tc.wantKn {
			t.Errorf("IsReversibleActionType(%q) = (%v, %v), want (%v, %v)", tc.name, rev, known, tc.wantRev, tc.wantKn)
		}
		if nr := IsNonReversibleActionType(tc.name); nr != tc.wantNR {
			t.Errorf("IsNonReversibleActionType(%q) = %v, want %v", tc.name, nr, tc.wantNR)
		}
		if tc.wantKn {
			d, ok := byName[normalizeActionMetaName(tc.name)]
			if !ok {
				t.Errorf("CanonicalActionDescriptors missing %q", tc.name)
				continue
			}
			if d.Reversible != tc.wantRev || d.DefaultUndoTTL != tc.wantTTL || d.RequiresDeadman != tc.wantDead {
				t.Errorf("descriptor(%q) = %+v, want rev=%v ttl=%v deadman=%v", tc.name, d, tc.wantRev, tc.wantTTL, tc.wantDead)
			}
		}
	}

	// NonReversibleActionTypes must be sorted and match descriptors with Reversible == false.
	nrList := NonReversibleActionTypes()
	if !slices.IsSorted(nrList) {
		t.Fatalf("NonReversibleActionTypes() not sorted: %v", nrList)
	}
	wantNRCount := 0
	for _, d := range CanonicalActionDescriptors() {
		if !d.Reversible {
			wantNRCount++
			if !slices.Contains(nrList, d.Name) {
				t.Errorf("NonReversibleActionTypes() missing %q", d.Name)
			}
		} else if slices.Contains(nrList, d.Name) {
			t.Errorf("NonReversibleActionTypes() must not contain reversible %q", d.Name)
		}
	}
	if len(nrList) != wantNRCount {
		t.Fatalf("NonReversibleActionTypes() len = %d, want %d", len(nrList), wantNRCount)
	}
}

func TestIsSnapshotMarkedNonReversible(t *testing.T) {
	cases := []struct {
		snap string
		want bool
	}{
		{"", false},
		{"   ", false},
		{"{}", false},
		{"not-json", false},
		{`{"reversible":true}`, false},
		{`{"reversible":false}`, true},
		{`{"op":"restart","reversible":false}`, true},
		{`{"non_reversible":true}`, true},
		{`{"non_reversible":false}`, false},
		{`{"reversible":true,"non_reversible":true}`, true},
	}
	for _, tc := range cases {
		if got := IsSnapshotMarkedNonReversible(tc.snap); got != tc.want {
			t.Errorf("IsSnapshotMarkedNonReversible(%q) = %v, want %v", tc.snap, got, tc.want)
		}
	}
}
