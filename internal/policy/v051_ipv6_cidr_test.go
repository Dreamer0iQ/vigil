package policy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

func TestNormalizeBlockTarget(t *testing.T) {
	cases := []struct {
		raw       string
		wantCanon string
		wantCIDR  bool
		wantV6    bool
		wantOK    bool
	}{
		{"203.0.113.42", "203.0.113.42", false, false, true},
		{" [2001:0db8:0001::0005] ", "2001:db8:1::5", false, true, true},
		{"2001:db8:abcd:1234::99/64", "2001:db8:abcd:1234::/64", true, true, true},
		{"[2001:db8:abcd:1234:ffff::1]/64", "2001:db8:abcd:1234::/64", true, true, true},
		{"::ffff:198.51.100.7", "198.51.100.7", false, false, true},
		// Disallowed CIDRs & invalid inputs
		{"0.0.0.0/0", "", false, false, false},
		{"::/0", "", false, false, false},
		{"2001:db8::/32", "", false, false, false},
		{"2001:db8:abcd::/48", "", false, false, false},
		{"2001:db8:abcd:1::1/128", "", false, false, false},
		{"198.51.100.0/24", "", false, false, false},
		{"198.51.100.1/32", "", false, false, false},
		{"not-an-ip", "", false, false, false},
		{"", "", false, false, false},
	}

	for _, tc := range cases {
		canon, isCIDR, isV6, ok := NormalizeBlockTarget(tc.raw)
		if canon != tc.wantCanon || isCIDR != tc.wantCIDR || isV6 != tc.wantV6 || ok != tc.wantOK {
			t.Errorf("NormalizeBlockTarget(%q) = (%q, cidr=%v, v6=%v, ok=%v), want (%q, cidr=%v, v6=%v, ok=%v)",
				tc.raw, canon, isCIDR, isV6, ok, tc.wantCanon, tc.wantCIDR, tc.wantV6, tc.wantOK)
		}
	}
}

func TestGuardIsOwnerIPWithIPv6CIDR(t *testing.T) {
	newCleanGuard := func() *Guard {
		cfg := config.DefaultConfig()
		g := NewGuard(cfg)
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		return g
	}

	t.Run("overlaps reserved, owner IP, owner CIDR, active SSH, or WireGuard", func(t *testing.T) {
		g := newCleanGuard()
		// Loopback / link-local / ULA /0 overlaps:
		for _, reservedCIDR := range []string{"::/64", "fe80::/64", "fc00::/64", "fd12:3456:789a::/64"} {
			if !g.IsOwnerIP(reservedCIDR) {
				t.Errorf("IsOwnerIP(%q) = false, want true (reserved overlap)", reservedCIDR)
			}
		}

		// Explicit owner IP inside a public /64:
		g.WhitelistOwnerIP("2001:db8:cafe:1::42", time.Hour, "owner test")
		if !g.IsOwnerIP("2001:db8:cafe:1::/64") {
			t.Fatal("expected IsOwnerIP to protect /64 containing whitelisted owner IP")
		}
		// Revoking the owner IP removes /64 overlap unless another protection exists:
		g.RevokeOwnerIP("2001:db8:cafe:1::42")
		if g.IsOwnerIP("2001:db8:cafe:1::/64") {
			t.Fatal("expected revoked owner IP /64 to no longer match IsOwnerIP")
		}

		// Owner CIDR (configured /48 overlapping /64, or /80 inside /64):
		g.AddOwnerCIDRs("2001:db8:beef::/48", "2001:db8:feed:2:abcd::/80")
		if !g.IsOwnerIP("2001:db8:beef:99::/64") {
			t.Fatal("expected /64 inside owner /48 to be protected")
		}
		if !g.IsOwnerIP("2001:db8:feed:2::/64") {
			t.Fatal("expected /64 overlapping owner /80 to be protected")
		}

		// Active SSH IP inside /64:
		g.SetActiveSSHIPsFunc(func() []string { return []string{"2001:db8:aa11:2233::dead:beef"} })
		if !g.IsOwnerIP("2001:db8:aa11:2233::/64") {
			t.Fatal("expected /64 overlapping active SSH session IP to be protected")
		}

		// WireGuard subnet overlapping /64:
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("2001:db8:9988:7766::/64")}
		})
		if !g.IsOwnerIP("2001:db8:9988:7766::/64") {
			t.Fatal("expected /64 overlapping WireGuard subnet to be protected")
		}

		// Unrelated public /64 remains blockable, AND CheckAction allows it while blocking protected /64:
		if g.IsOwnerIP("2001:db8:d00d:1::/64") {
			t.Fatal("expected unrelated public /64 to return false")
		}
		if err := g.CheckAction("firewall_action", "2001:db8:d00d:1::/64", map[string]any{"op": "block_ip"}); err != nil {
			t.Fatalf("expected CheckAction to allow public IPv6 /64, got %v", err)
		}
		if err := g.CheckAction("firewall_action", "2001:db8:aa11:2233::/64", map[string]any{"op": "block_ip"}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected CheckAction on owner-overlapping /64 to fail with ErrAntiLockout, got %v", err)
		}
	})
}

func TestGuardInfraIPsNeverBypassedByRevokeOwnerIP(t *testing.T) {
	cfg := config.DefaultConfig()
	g := NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return []string{"198.51.100.77"} })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24")}
	})
	g.SetTailscaleActiveFunc(func() bool { return true })
	g.AddOwnerCIDRs("198.51.100.0/24")
	g.AddProtectedInfraIPs("203.0.113.200", "203.0.113.201:8443", "[2001:db8:cafe::10]:443")
	g.AddProtectedInfraHostURLs(context.Background(), "https://203.0.113.202:9090/ws")

	// Static owner CIDR, Tailscale, WireGuard, and infra IPs MUST remain protected even if RevokeOwnerIP is called.
	for _, protected := range []string{
		"198.51.100.50",
		"198.51.100.77",
		"100.64.0.12",
		"10.66.0.5",
		"203.0.113.200",
		"203.0.113.201",
		"2001:db8:cafe::10",
		"203.0.113.202",
	} {
		g.RevokeOwnerIP(protected)
		if !g.IsStaticOwnerOrInfraIP(protected) {
			t.Fatalf("IsStaticOwnerOrInfraIP(%q) = false, want true", protected)
		}
		if !g.IsOwnerIP(protected) {
			t.Fatalf("IsOwnerIP(%q) = false after RevokeOwnerIP, want true", protected)
		}
		if err := g.CheckAction("crowdsec_ban", protected, nil); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("CheckAction(crowdsec_ban, %q) = %v, want ErrAntiLockout", protected, err)
		}
	}

	// Dynamic whitelisted owner IP (outside static CIDRs) IS still revocable via "Not Me! Ban IP".
	g.WhitelistOwnerIP("203.0.113.99", time.Hour, "stolen key test")
	if !g.IsOwnerIP("203.0.113.99") {
		t.Fatal("expected dynamic owner IP 203.0.113.99 protected before revoke")
	}
	g.RevokeOwnerIP("203.0.113.99")
	if g.IsOwnerIP("203.0.113.99") {
		t.Fatal("expected dynamic owner IP 203.0.113.99 revoked after RevokeOwnerIP")
	}
}

func TestJournalReversibilityAndConfirmHelpers(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	futureUndo := now.Add(23 * time.Hour)
	pastUndo := now.Add(-1 * time.Minute)
	futureDM := now.Add(4 * time.Minute)
	pastDM := now.Add(-5 * time.Second)

	for _, nr := range []string{"patch_package", "clean_cache", "kill_process", "vuln_quarantine", "node_repin", "cloud_snap_off"} {
		if !IsNonReversibleActionType(nr) {
			t.Fatalf("expected IsNonReversibleActionType(%q) = true", nr)
		}
		if CanUndoAction(core.ActionRecord{ActionType: nr, Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
			t.Fatalf("expected CanUndoAction=false for %q", nr)
		}
	}

	// Reversible, applied, unexpired -> CanUndoAction=true.
	if !CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=true for applied firewall_action with future UndoExpiresAt")
	}
	// Confirmed or expired -> CanUndoAction=false.
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusConfirmed, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=false for confirmed action")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &pastUndo}, now) {
		t.Fatal("expected CanUndoAction=false for expired undo window")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"reversible":false}`}, now) {
		t.Fatal("expected CanUndoAction=false when snapshot marks reversible=false")
	}
	// Failed with undo_attempted -> retryable.
	if !CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusFailed, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"undo_attempted":true}`}, now) {
		t.Fatal("expected CanUndoAction=true for failed action with undo_attempted=true")
	}

	// CanConfirmAction checks applied + unexpired deadman_expires_at.
	if !CanConfirmAction(core.ActionRecord{Status: core.ActionStatusApplied, DeadmanExpiresAt: &futureDM}, now) {
		t.Fatal("expected CanConfirmAction=true for applied action with active deadman")
	}
	if CanConfirmAction(core.ActionRecord{Status: core.ActionStatusApplied, DeadmanExpiresAt: &pastDM}, now) {
		t.Fatal("expected CanConfirmAction=false for expired deadman")
	}
	if CanConfirmAction(core.ActionRecord{Status: core.ActionStatusConfirmed, DeadmanExpiresAt: &futureDM}, now) {
		t.Fatal("expected CanConfirmAction=false for confirmed action")
	}

	// v0.5.3: cloud_firewall_lock is 24h undoable when applied + UndoExpiresAt set, and
	// rejected when non_reversible/reversible=false is flagged in SnapshotJSON.
	if IsNonReversibleActionType("cloud_firewall_lock") {
		t.Fatal("cloud_firewall_lock must NOT be permanently non-reversible")
	}
	if !CanUndoAction(core.ActionRecord{ActionType: "cloud_firewall_lock", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=true for applied cloud_firewall_lock with valid UndoExpiresAt")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "cloud_firewall_lock", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"non_reversible":true}`}, now) {
		t.Fatal("expected CanUndoAction=false when snapshot sets non_reversible=true")
	}

	// v0.5.3: IsKernelPackageName & Guard.CheckAction("patch_package", kernel...) fail closed.
	g := NewGuard(config.DefaultConfig())
	for _, kp := range []string{"linux", "kernel", "linux-image-6.8.0-generic", "linux-headers-generic", "kernel-core"} {
		if !IsKernelPackageName(kp) {
			t.Fatalf("expected IsKernelPackageName(%q) = true", kp)
		}
		err := g.CheckAction("patch_package", kp, map[string]any{"package": kp})
		if !errors.Is(err, ErrDangerousAction) {
			t.Fatalf("expected CheckAction(patch_package, %q) ErrDangerousAction, got %v", kp, err)
		}
	}
	if IsKernelPackageName("openssl") {
		t.Fatal("openssl must not be classified as kernel package")
	}
}
