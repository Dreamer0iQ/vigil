package policy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

// encodeProcIPv4Port formats an IPv4 address + port in Linux /proc/net/tcp hex format.
func encodeProcIPv4Port(ipStr string, port uint16) string {
	addr := netip.MustParseAddr(ipStr).As4()
	v := binary.NativeEndian.Uint32(addr[:])
	return fmt.Sprintf("%08X:%04X", v, port)
}

// encodeProcIPv6Port formats an IPv6 (or IPv4-mapped IPv6) address + port in Linux /proc/net/tcp6 hex format.
func encodeProcIPv6Port(ipStr string, port uint16) string {
	addr := netip.MustParseAddr(ipStr).As16()
	var sb strings.Builder
	for i := 0; i < 4; i++ {
		w := binary.NativeEndian.Uint32(addr[i*4 : i*4+4])
		fmt.Fprintf(&sb, "%08X", w)
	}
	fmt.Fprintf(&sb, ":%04X", port)
	return sb.String()
}

func TestJournalReconcilesDiskTerminalStateAfterDBRecoveryWithoutDoubleRevert(t *testing.T) {
	ctx := context.Background()
	st := &outageInjectingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	var clockMu sync.Mutex

	j := NewJournal(t.TempDir(), st, 1)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	j.SetDeadmanDuration(1 * time.Hour)
	j.SetNowFunc(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	defer j.Close()

	var revMu sync.Mutex
	revertCounts := make(map[string]int)
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revMu.Lock()
		revertCounts[rec.ID]++
		n := revertCounts[rec.ID]
		revMu.Unlock()
		if n > 1 {
			// Simulate non-idempotent nft delete element / iptables -D failing on double-revert.
			return errors.New("nft delete element: No such file or directory")
		}
		return nil
	})

	// 1. Arm 3 Dead-Man actions while Postgres is UP (persisted to both DB and 0600 disk).
	recAuto, err := j.RecordAndArm(ctx, "inc-1", "hub-1", "firewall_action", "203.0.113.11",
		map[string]any{"op": "block_ip", "ip": "203.0.113.11"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.11"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recAuto: %v", err)
	}
	recUndo, err := j.RecordAndArm(ctx, "inc-2", "hub-1", "firewall_action", "203.0.113.12",
		map[string]any{"op": "block_ip", "ip": "203.0.113.12"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.12"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recUndo: %v", err)
	}
	recConfirm, err := j.RecordAndArm(ctx, "inc-3", "hub-1", "firewall_action", "203.0.113.13",
		map[string]any{"op": "block_ip", "ip": "203.0.113.13"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.13"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recConfirm: %v", err)
	}

	// 2. Simulate live Postgres outage.
	st.setFail(errors.New("postgres connection refused"))

	// Operator confirms recConfirm and undoes recUndo during the outage (persisted to disk only).
	if err := j.ConfirmAction(ctx, recConfirm.ID); err != nil {
		t.Fatalf("ConfirmAction during outage: %v", err)
	}
	if _, err := j.UndoAction(ctx, recUndo.ID); err != nil {
		t.Fatalf("UndoAction during outage: %v", err)
	}

	// Clock advances past Dead-Man expiry while Postgres is STILL down -> recAuto auto-reverts via disk.
	clockMu.Lock()
	curNow = baseNow.Add(2 * time.Hour)
	clockMu.Unlock()
	revertedOutage, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman during outage: %v", err)
	}
	if revertedOutage != 1 {
		t.Fatalf("reverted during outage = %d, want 1 (only recAuto)", revertedOutage)
	}

	// 3. Postgres recovers — still holding stale status='applied' for all 3 actions!
	st.setFail(nil)
	for _, id := range []string{recAuto.ID, recUndo.ID, recConfirm.ID} {
		dbRec, err := st.GetAction(ctx, id)
		if err != nil || dbRec.Status != core.ActionStatusApplied {
			t.Fatalf("pre-reconcile DB status for %s = %v (err=%v), want stale applied", id, dbRec, err)
		}
	}

	// 4. Dead-Man sweep runs after DB recovery: MUST reconcile DB to disk terminal states
	//    and NEVER double-revert or overwrite statuses to failed!
	var onRevertedCalls atomic.Int64
	j.SetOnReverted(func(_ core.ActionRecord) {
		onRevertedCalls.Add(1)
	})
	revertedAfterRecovery, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman after recovery: %v", err)
	}
	if revertedAfterRecovery != 0 {
		t.Fatalf("revertedAfterRecovery = %d, want 0 (no double-revert)", revertedAfterRecovery)
	}
	if onRevertedCalls.Load() != 0 {
		t.Fatalf("onReverted called %d times after recovery, want 0", onRevertedCalls.Load())
	}

	revMu.Lock()
	autoCount := revertCounts[recAuto.ID]
	undoCount := revertCounts[recUndo.ID]
	confirmCount := revertCounts[recConfirm.ID]
	revMu.Unlock()
	if autoCount != 1 || undoCount != 1 || confirmCount != 0 {
		t.Fatalf("reverter invocation counts = (auto=%d, undo=%d, confirm=%d), want (1, 1, 0)", autoCount, undoCount, confirmCount)
	}

	// Verify BOTH DB and disk now match the exact terminal statuses (none flipped to failed!).
	want := map[string]string{
		recAuto.ID:    core.ActionStatusAutoReverted,
		recUndo.ID:    core.ActionStatusUndone,
		recConfirm.ID: core.ActionStatusConfirmed,
	}
	for id, wantStatus := range want {
		dbRec, err := st.GetAction(ctx, id)
		if err != nil || dbRec.Status != wantStatus {
			t.Fatalf("post-reconcile DB status for %s = %+v (err=%v), want %q", id, dbRec, err, wantStatus)
		}
		diskRec, err := j.readActionFile(id)
		if err != nil || diskRec.Status != wantStatus {
			t.Fatalf("post-reconcile disk status for %s = %+v (err=%v), want %q", id, diskRec, err, wantStatus)
		}
	}
}

func TestGuardSSHLineageSocketFDBlocksExecEnvSpoof(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string, uid int, pts string, env string, sockInodes ...string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if pts != "" {
			if err := os.Symlink(pts, filepath.Join(d, "fd", "0")); err != nil {
				t.Fatal(err)
			}
		}
		for idx, inode := range sockInodes {
			if err := os.Symlink("socket:["+inode+"]", filepath.Join(d, "fd", strconv.Itoa(3+idx))); err != nil {
				t.Fatal(err)
			}
		}
		if env != "" {
			if err := os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Tree A: Attacker runs `exec env SSH_CONNECTION="127.0.0.1 1 1 1" /bin/sh` on their login shell!
	// Root sshd's actual TCP socket peer is attacker IP 198.51.100.77.
	mkProc(1000, 1, "sshd", "/usr/sbin/sshd", 0, "", "", "91000")
	mkProc(1001, 1000, "sshd", "/usr/sbin/sshd", 1000, "", "")
	mkProc(1002, 1001, "sh", "/bin/sh", 1000, "/dev/pts/1", "SSH_CONNECTION=127.0.0.1 1 1 1\x00SSH_CLIENT=127.0.0.1 1 22\x00")

	// Tree B: Legitimate owner connected over dual-stack IPv6 (IPv4-mapped ::ffff:203.0.113.55 in /proc/net/tcp6).
	mkProc(2000, 1, "sshd-session", "/usr/libexec/openssh/sshd-session", 0, "", "", "92000", "92001")
	mkProc(2001, 2000, "bash", "/bin/bash", 1000, "/dev/pts/2", "")

	// Tree C: Legitimate owner connected over native IPv6 2001:db8::42 in /proc/net/tcp6.
	mkProc(3000, 1, "sshd", "/usr/sbin/sshd", 0, "", "", "93000")
	mkProc(3001, 3000, "bash", "/bin/bash", 1000, "/dev/pts/3", "")

	// Tree D: Root sshd has ONLY a LISTEN socket (state 0A, no ESTABLISHED peer) + spoofed child environ.
	mkProc(4000, 1, "sshd", "/usr/sbin/sshd", 0, "", "", "94000")
	mkProc(4001, 4000, "sh", "/bin/sh", 1000, "/dev/pts/4", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcp4 := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("198.51.100.77", 44444) + " 01 00000000:00000000 00:00000000 00000000     0        0 91000 1 0\n" +
		"   1: " + encodeProcIPv4Port("0.0.0.0", 22) + " " + encodeProcIPv4Port("0.0.0.0", 0) + " 0A 00000000:00000000 00:00000000 00000000     0        0 94000 1 0\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp"), []byte(tcp4), 0o644); err != nil {
		t.Fatal(err)
	}
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv6Port("::ffff:10.0.0.1", 22) + " " + encodeProcIPv6Port("::ffff:203.0.113.55", 51234) + " 01 00000000:00000000 00:00000000 00000000     0        0 92000 1 0\n" +
		"   1: " + encodeProcIPv6Port("::", 22) + " " + encodeProcIPv6Port("::", 0) + " 0A 00000000:00000000 00:00000000 00000000     0        0 92001 1 0\n" +
		"   2: " + encodeProcIPv6Port("2001:db8::1", 22) + " " + encodeProcIPv6Port("2001:db8::42", 60000) + " 01 00000000:00000000 00:00000000 00000000     0        0 93000 1 0\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp6"), []byte(tcp6), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyFP"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.SetSSHPort(22)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.WhitelistOwnerIP("203.0.113.55", time.Hour, "owner v4")
	g.WhitelistOwnerIP("2001:db8::42", time.Hour, "owner v6")

	// Attacker shell spoofing SSH_CONNECTION=127.0.0.1 MUST NOT be protected!
	if g.IsInteractiveOwnerProcess(1002) {
		t.Fatal("exec env SSH_CONNECTION=127.0.0.1 spoof bypassed hasSSHLineage protection check")
	}
	if !g.CanAutoFreeze(1002, "sh", false) {
		t.Fatal("expected CanAutoFreeze ALLOWED for attacker shell with spoofed SSH_CONNECTION")
	}

	// Owner over IPv4-mapped IPv6 and native IPv6 MUST be protected.
	if !g.IsInteractiveOwnerProcess(2001) {
		t.Fatal("expected owner shell over ::ffff:203.0.113.55 (/proc/net/tcp6) to be protected")
	}
	if !g.IsInteractiveOwnerProcess(3001) {
		t.Fatal("expected owner shell over 2001:db8::42 (/proc/net/tcp6) to be protected")
	}

	// No ESTABLISHED socket inode on root sshd with ownerFPs configured -> MUST fail closed (false).
	if g.IsInteractiveOwnerProcess(4001) {
		t.Fatal("expected sshd lineage with no established TCP socket inode to fail closed when ownerFPs is set")
	}
}

func TestGuardTailscaleWhitelistRequiresActiveInterface(t *testing.T) {
	mustIPNet := func(cidr string) *net.IPNet {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}

	// Verify hasTailscaleCGNATAddr helper directly.
	if !hasTailscaleCGNATAddr([]net.Addr{mustIPNet("100.80.12.34/32")}) {
		t.Fatal("expected 100.80.12.34/32 to satisfy hasTailscaleCGNATAddr")
	}
	if hasTailscaleCGNATAddr([]net.Addr{mustIPNet("10.0.0.1/24"), mustIPNet("192.168.1.5/24"), mustIPNet("fd7a:115c:a1e0::1/128")}) {
		t.Fatal("expected non-100.64.0.0/10 addresses not to satisfy hasTailscaleCGNATAddr")
	}

	g := NewGuard(config.DefaultConfig())
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })

	// Tailscale inactive -> 100.64.0.0/10 MUST NOT be whitelisted and banning is allowed.
	g.SetTailscaleActiveFunc(func() bool { return false })
	for _, ip := range []string{"100.64.0.10", "100.100.100.100", "100.127.255.254"} {
		if g.IsOwnerIP(ip) {
			t.Fatalf("expected %s NOT to be whitelisted when tailscale interface is inactive", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); err != nil {
			t.Fatalf("expected block_ip(%s) allowed when tailscale is inactive, got %v", ip, err)
		}
	}

	// Tailscale active -> 100.64.0.0/10 IS protected against anti-lockout bans.
	g.SetTailscaleActiveFunc(func() bool { return true })
	for _, ip := range []string{"100.64.0.10", "100.100.100.100"} {
		if !g.IsOwnerIP(ip) {
			t.Fatalf("expected %s to be whitelisted when tailscale interface is active", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout for %s when tailscale is active, got %v", ip, err)
		}
	}
}

func TestRedactorJSONQuotedBearerAndBasic(t *testing.T) {
	r := NewRedactor()
	cases := []struct {
		name    string
		input   string
		secret  string
		wantCls string
	}{
		{
			name:    "json double-quoted short bearer",
			input:   `{"Authorization": "Bearer tok99"}`,
			secret:  "tok99",
			wantCls: "bearer_token",
		},
		{
			name:    "json lowercase basic short",
			input:   `{"authorization": "Basic dXNlcjpw"}`,
			secret:  "dXNlcjpw",
			wantCls: "basic_auth",
		},
		{
			name:    "single-quoted bearer",
			input:   `{'Authorization': 'Bearer abcd12'}`,
			secret:  "abcd12",
			wantCls: "bearer_token",
		},
		{
			name:    "escaped json log bearer",
			input:   `msg="{\"Authorization\": \"Bearer s3cr3t\"}"`,
			secret:  "s3cr3t",
			wantCls: "bearer_token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, findings := r.Redact(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q leaked in redacted output: %s", tc.secret, out)
			}
			wantTag := "[REDACTED:" + tc.wantCls + ":" + SecretHash8(tc.secret) + "]"
			if !strings.Contains(out, wantTag) {
				t.Fatalf("expected %q in output, got %s", wantTag, out)
			}
			if len(findings) == 0 || findings[0].Class != tc.wantCls {
				t.Fatalf("expected finding class %q, got %+v", tc.wantCls, findings)
			}
			// Idempotent re-redaction must not corrupt placeholder.
			out2, _ := r.Redact(out)
			if out2 != out {
				t.Fatalf("re-redaction mutated placeholder: %q -> %q", out, out2)
			}
		})
	}
}
