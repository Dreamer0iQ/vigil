package policy

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"vigil/internal/config"
)

func TestVerifiedOwnerSSHProcessNonInteractiveAndFailClosed(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string, realUID, effUID int, ptsLink, env string) {
		t.Helper()
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, realUID, effUID, effUID, effUID)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if ptsLink != "" {
			if err := os.Symlink(ptsLink, filepath.Join(d, "fd", "0")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "tty"), []byte(ptsLink), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if env != "" {
			if err := os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Tree 1: Non-interactive owner SSH session (`sshd: vigil@notty -> sudo -> python3`) WITHOUT PTY.
	mkProc(8000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[80001]", filepath.Join(procDir, "8000", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(8001, 8000, "sudo", "/usr/bin/sudo", 0, 0, "", "")
	mkProc(8002, 8001, "python3", "/usr/bin/python3", 0, 0, "", "")

	// Tree 2: Interactive owner SSH session with PTY.
	mkProc(8100, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[81001]", filepath.Join(procDir, "8100", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(8101, 8100, "bash", "/bin/bash", 1000, 1000, "/dev/pts/1", "")

	// Tree 3: Non-owner / attacker SSH session even though child tries to spoof SSH_CONNECTION=127.0.0.1.
	mkProc(8200, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[82001]", filepath.Join(procDir, "8200", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(8201, 8200, "python3", "/usr/bin/python3", 0, 0, "", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	// Tree 4: Root sshd without established TCP socket inode (must fail closed!).
	mkProc(8300, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	mkProc(8301, 8300, "python3", "/usr/bin/python3", 0, 0, "", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	// Tree 5: Local non-sshd process with no sshd ancestor.
	mkProc(8400, 1, "awk", "/usr/bin/awk", 0, 0, "", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcpTable := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("203.0.113.44", 51111) + " 01 00000000:00000000 00:00000000 00000000     0        0 80001 1 0000000000000000\n" +
		"   1: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("203.0.113.44", 51112) + " 01 00000000:00000000 00:00000000 00000000     0        0 81001 1 0000000000000000\n" +
		"   2: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("198.51.100.99", 51113) + " 01 00000000:00000000 00:00000000 00000000     0        0 82001 1 0000000000000000\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp"), []byte(tcpTable), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyTestV052"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	line := "Dec 27 01:00:00 hub sshd[8000]: Accepted publickey for vigil from 203.0.113.44 port 51111 ssh2: ED25519 SHA256:OwnerKeyTestV052"
	if ip, matched, _ := g.ProcessSSHLogLine(line); !matched || ip != "203.0.113.44" {
		t.Fatalf("expected owner SSH log match, got ip=%q matched=%v", ip, matched)
	}

	// Non-interactive `sshd -> sudo -> python3` from verified owner IP MUST be verified AND protected from Auto-Freeze.
	if !g.IsVerifiedOwnerSSHProcess(8002) {
		t.Fatal("expected IsVerifiedOwnerSSHProcess(8002) = true for non-interactive owner SSH child")
	}
	if g.CanAutoFreeze(8002, "python3", false) {
		t.Fatal("expected CanAutoFreeze(8002) = false for verified non-interactive owner SSH child")
	}
	// Interactive owner PTY session also verified.
	if !g.IsVerifiedOwnerSSHProcess(8101) {
		t.Fatal("expected IsVerifiedOwnerSSHProcess(8101) = true for interactive owner SSH child")
	}

	// Attacker session, missing socket (fail-closed!), and local process must all return false.
	for _, tc := range []struct {
		pid  int
		desc string
	}{
		{8201, "non-owner SSH peer with spoofed SSH_CONNECTION"},
		{8301, "sshd missing TCP socket (fail closed)"},
		{8400, "local awk without sshd lineage"},
		{0, "pid <= 1"},
		{99999, "missing pid"},
	} {
		if g.IsVerifiedOwnerSSHProcess(tc.pid) {
			t.Fatalf("expected IsVerifiedOwnerSSHProcess(%d) = false for %s", tc.pid, tc.desc)
		}
	}

	// Revoking the owner IP immediately strips owner privilege from both active trees.
	g.RevokeOwnerIP("203.0.113.44")
	if g.IsVerifiedOwnerSSHProcess(8002) {
		t.Fatal("expected IsVerifiedOwnerSSHProcess(8002) = false after RevokeOwnerIP")
	}
	if !g.CanAutoFreeze(8002, "python3", false) {
		t.Fatal("expected CanAutoFreeze(8002) = true after RevokeOwnerIP")
	}
}

func TestV052RedactMapValue(t *testing.T) {
	red, findings := RedactMapValue("password", "SuperSecretPass123!")
	if red == "SuperSecretPass123!" || !strings.HasPrefix(red, "[REDACTED:kv_secret:") || len(findings) != 1 {
		t.Fatalf("RedactMapValue(password) = (%q, %+v), want kv_secret redaction", red, findings)
	}
	if again, f2 := RedactMapValue("password", red); again != red || len(f2) != 0 {
		t.Fatalf("RedactMapValue placeholder altered: (%q, %+v)", again, f2)
	}
	if safe, f3 := RedactMapValue("user", "vigil"); safe != "vigil" || len(f3) != 0 {
		t.Fatalf("RedactMapValue(user, vigil) = (%q, %+v), want unchanged", safe, f3)
	}
}
