package policy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
)

func encodeTestProcIPv4Port(ipStr string, port uint16) string {
	addr := netip.MustParseAddr(ipStr).As4()
	v := binary.NativeEndian.Uint32(addr[:])
	return fmt.Sprintf("%08X:%04X", v, port)
}

func TestOwnerVerifiedSession12hTTLPreserves4hKeyLoginAndRevoke(t *testing.T) {
	procRoot := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string) {
		d := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "status"), []byte(fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t0\t0\t0\t0\n", comm, ppid)), 0o644)
		_ = os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		if exeTarget != "" {
			_ = os.Symlink(exeTarget, filepath.Join(d, "exe"))
		}
	}
	mkProc(7000, 1, "sshd", "/usr/sbin/sshd")
	_ = os.Symlink("socket:[70001]", filepath.Join(procRoot, "7000", "fd", "3"))
	mkProc(7001, 7000, "vim", "/usr/bin/vim")
	_ = os.MkdirAll(filepath.Join(procRoot, "net"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: "+encodeTestProcIPv4Port("10.0.0.1", 22)+" "+encodeTestProcIPv4Port("203.0.113.55", 50001)+" 01 00000000:00000000 00:00000000 00000000     0        0 70001 1 0000000000000000\n",
	), 0o644)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:TestOwnerKey12h"}
	g := NewGuard(cfg)
	g.SetProcRoot(procRoot)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	line := "Dec 27 08:00:00 host sshd[7000]: Accepted publickey for vigil from 203.0.113.55 port 50001 ssh2: ED25519 SHA256:TestOwnerKey12h"
	ip, matched, _ := g.ProcessSSHLogLine(line)
	if !matched || ip != "203.0.113.55" {
		t.Fatalf("ProcessSSHLogLine = (%q, %v), want 203.0.113.55/true", ip, matched)
	}

	// At +5h: dynamic 2h IsOwnerIP & 4h ownerKeyLoginIPs expired, but 12h IsVerifiedOwnerSSHProcess stays true!
	clockMu.Lock()
	now = now.Add(5 * time.Hour)
	clockMu.Unlock()
	if g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected IsOwnerIP expired after 5h without active `who` session")
	}
	if !g.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("expected IsVerifiedOwnerSSHProcess to remain true at +5h (within 12h TTL)")
	}

	// RevokeOwnerIP immediately revokes BOTH IsOwnerIP and 12h IsVerifiedOwnerSSHProcess!
	g.RevokeOwnerIP("203.0.113.55")
	if g.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("expected RevokeOwnerIP to revoke verified SSH session immediately")
	}

	// H3 regression: loopback, protectedInfraIPs, Tailscale, WireGuard, and generic activeSSHIPsFn
	// MUST NEVER satisfy IsVerifiedOwnerSSHProcess (blocking loopback SSH bounce & sibling-node bypass).
	g.AddProtectedInfraIPs("198.51.100.200")
	wgSubnet := netip.MustParsePrefix("10.8.0.0/24")
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return []netip.Prefix{wgSubnet} })
	g.SetTailscaleActiveFunc(func() bool { return true })
	g.SetActiveSSHIPsFunc(func() []string { return []string{"192.0.2.88"} })

	for idx, tc := range []struct {
		name string
		ip   string
		v6   bool
	}{
		{"loopback_v4", "127.0.0.1", false},
		{"protected_infra", "198.51.100.200", false},
		{"tailscale_cgnat", "100.64.5.6", false},
		{"wireguard_subnet", "10.8.0.5", false},
		{"generic_active_who_session", "192.0.2.88", false},
	} {
		sshdPID := 7100 + idx*10
		childPID := sshdPID + 1
		inode := 71000 + idx
		mkProc(sshdPID, 1, "sshd", "/usr/sbin/sshd")
		_ = os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(procRoot, strconv.Itoa(sshdPID), "fd", "3"))
		mkProc(childPID, sshdPID, "cat", "/bin/cat")
		tcpLine := "   1: " + encodeTestProcIPv4Port("10.0.0.1", 22) + " " + encodeTestProcIPv4Port(tc.ip, uint16(51000+idx)) + fmt.Sprintf(" 01 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000\n", inode)
		fTCP, fErr := os.OpenFile(filepath.Join(procRoot, "net", "tcp"), os.O_APPEND|os.O_WRONLY, 0o644)
		if fErr != nil {
			t.Fatal(fErr)
		}
		_, _ = fTCP.WriteString(tcpLine)
		_ = fTCP.Close()

		if g.IsVerifiedOwnerSSHProcess(childPID) {
			t.Fatalf("%s (%s) MUST NOT pass IsVerifiedOwnerSSHProcess", tc.name, tc.ip)
		}
		if !g.CanAutoFreeze(childPID, "cat", false) {
			t.Fatalf("%s (%s) MUST NOT gain CanAutoFreeze immunity", tc.name, tc.ip)
		}
	}

	// Broad /24 ownerCIDRs (e.g. shared office/VPN/NAT subnet) MUST NOT pass
	// IsVerifiedOwnerSSHProcess, even without configured key fingerprints.
	gCIDR := NewGuard(config.DefaultConfig())
	gCIDR.SetProcRoot(procRoot)
	gCIDR.AddOwnerCIDRs("203.0.113.0/24")
	if gCIDR.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("broad /24 ownerCIDRs MUST NOT satisfy IsVerifiedOwnerSSHProcess")
	}

	// Single-host /32 CIDR passes only when no owner SSH key fingerprints are configured.
	gSingle := NewGuard(config.DefaultConfig())
	gSingle.SetProcRoot(procRoot)
	gSingle.AddOwnerCIDRs("203.0.113.55/32")
	if !gSingle.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("explicit /32 ownerCIDRs without ownerKeyFingerprints should satisfy IsVerifiedOwnerSSHProcess")
	}
	cfgKeysOnly := config.DefaultConfig()
	cfgKeysOnly.Security.OwnerSSHFingerprints = []string{"SHA256:TestOwnerKey12h"}
	gKeyCIDR := NewGuard(cfgKeysOnly)
	gKeyCIDR.SetProcRoot(procRoot)
	gKeyCIDR.AddOwnerCIDRs("203.0.113.55/32")
	if gKeyCIDR.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("single-host /32 CIDR without verified key login MUST NOT satisfy IsVerifiedOwnerSSHProcess when owner_ssh_fingerprints is set")
	}
}
