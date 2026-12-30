package policy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
)

func TestGuardIsProtectedProcessAntiSpoofing(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid int, comm, exeTarget string, realUID, effUID int) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\n", comm, realUID, effUID, effUID, effUID)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Legitimate protected system daemons:
	mkProc(1001, "sshd", "/usr/sbin/sshd", 0, 0)
	mkProc(1002, "systemd-resolve", "/usr/lib/systemd/systemd-resolved", 102, 102)
	mkProc(1003, "vigil-daemon", "/opt/vigil/bin/vigil", os.Getuid(), os.Getuid())

	// Spoofed / malicious processes that MUST NOT be protected:
	// 1. /tmp/sshd running as root
	mkProc(2001, "sshd", "/tmp/sshd", 0, 0)
	// 2. prctl(PR_SET_NAME, "systemd-worker") on /usr/bin/python3 running as root
	mkProc(2002, "systemd-worker", "/usr/bin/python3", 0, 0)
	// 3. prctl(PR_SET_NAME, "systemd-worker") on /tmp/malware running as root
	mkProc(2003, "systemd-worker", "/tmp/malware", 0, 0)
	// 4. Unlinked / deleted binary claiming /usr/sbin/sshd (deleted)
	mkProc(2004, "sshd", "/usr/sbin/sshd (deleted)", 0, 0)
	// 5. Regular non-system UID (1000) executing /usr/sbin/sshd
	mkProc(2005, "sshd", "/usr/sbin/sshd", 1000, 1000)
	// 6. Path traversal escaping trusted prefix
	mkProc(2006, "sshd", "/usr/sbin/../../tmp/sshd", 0, 0)
	// 7. Process with only spoofed status Name: sshd and no exe symlink
	mkProc(2007, "sshd", "", 0, 0)

	g := NewGuard(config.DefaultConfig())
	g.SetProcRoot(procDir)
	g.SetSelfExe("/opt/vigil/bin/vigil")

	// Legitimate processes MUST be protected (even if caller passes a different/empty name).
	if !g.IsProtectedProcess(1001, "", false) {
		t.Fatal("expected /usr/sbin/sshd (UID 0) to be protected")
	}
	if !g.IsProtectedProcess(1001, "miner", false) {
		t.Fatal("expected /usr/sbin/sshd (UID 0) to remain protected regardless of caller name")
	}
	if !g.IsProtectedProcess(1002, "", false) {
		t.Fatal("expected /usr/lib/systemd/systemd-resolved (system UID 102) to be protected")
	}
	if !g.IsProtectedProcess(1003, "", false) {
		t.Fatal("expected vigil own resolved exe path (os.Getuid) to be protected")
	}

	// Spoofed processes MUST NOT be protected (even if caller passes spoofed name).
	cases := []struct {
		pid  int
		name string
		desc string
	}{
		{2001, "sshd", "/tmp/sshd"},
		{2002, "systemd-worker", "prctl-spoofed comm=systemd-worker on /usr/bin/python3"},
		{2003, "systemd-worker", "prctl-spoofed comm=systemd-worker on /tmp/malware"},
		{2004, "sshd", "/usr/sbin/sshd (deleted)"},
		{2005, "sshd", "non-system UID 1000 running /usr/sbin/sshd"},
		{2006, "sshd", "path traversal /usr/sbin/../../tmp/sshd"},
		{2007, "sshd", "spoofed status Name: sshd without /proc/<pid>/exe"},
	}
	for _, tc := range cases {
		if g.IsProtectedProcess(tc.pid, tc.name, false) {
			t.Fatalf("expected %s (pid=%d) NOT to be protected", tc.desc, tc.pid)
		}
		if !g.CanAutoFreeze(tc.pid, tc.name, false) {
			t.Fatalf("expected CanAutoFreeze ALLOWED for %s (pid=%d)", tc.desc, tc.pid)
		}
	}
}

func TestGuardInteractiveTTYAutoFreezeDenied(t *testing.T) {
	procDir := t.TempDir()
	// Synthetic process tree: 500 (sshd with TCP socket to 203.0.113.55) -> 501 (bash on pts/0) -> 502 (python3 on pts/0)
	mkProc := func(pid, ppid int, name, tty, exeTarget string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+name+"\nPPid:\t"+strconv.Itoa(ppid)+"\nUid:\t0\t0\t0\t0\n"), 0o644)
		if exeTarget != "" {
			_ = os.Symlink(exeTarget, filepath.Join(d, "exe"))
		}
		if tty != "" {
			_ = os.WriteFile(filepath.Join(d, "tty"), []byte(tty), 0o644)
		}
	}
	mkProc(500, 1, "sshd", "", "/usr/sbin/sshd")
	if err := os.Symlink("socket:[10500]", filepath.Join(procDir, "500", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Local 10.0.0.1:22 -> Remote 203.0.113.55:55555 (ESTABLISHED, inode 10500)
	tcpContent := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("203.0.113.55", 55555) + " 01 00000000:00000000 00:00000000 00000000     0        0 10500 1 0000000000000000\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp"), []byte(tcpContent), 0o644); err != nil {
		t.Fatal(err)
	}
	mkProc(501, 500, "bash", "pts/0", "/bin/bash")
	mkProc(502, 501, "python3", "pts/0", "/usr/bin/python3")
	// Non-interactive daemon without sshd lineage or PTY.
	mkProc(600, 1, "miner", "", "/tmp/miner")

	cfg := config.DefaultConfig()
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.WhitelistOwnerIP("203.0.113.55", time.Hour, "owner")

	if !g.IsInteractiveOwnerProcess(502) {
		t.Fatalf("expected pid 502 on pts/0 with sshd lineage to be detected as interactive owner process")
	}
	if g.CanAutoFreeze(502, "python3", false) {
		t.Fatalf("expected Auto-Freeze DENIED on owner interactive SSH session pid 502")
	}
	if g.CanAutoFreeze(1, "systemd", false) {
		t.Fatalf("expected Auto-Freeze DENIED on PID 1")
	}
	if g.CanAutoFreeze(500, "sshd", false) {
		t.Fatalf("expected Auto-Freeze DENIED on sshd")
	}
	if !g.CanAutoFreeze(600, "miner", false) {
		t.Fatalf("expected Auto-Freeze ALLOWED on non-protected daemon pid 600")
	}
}

func TestGuardProtectedProcsDeletedCgroupAndEACCESFailClosed(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid int, comm, exeTarget, cgroup string, uid int) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if cgroup != "" {
			if err := os.WriteFile(filepath.Join(d, "cgroup"), []byte(cgroup), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Expanded protected daemons.
	mkProc(3001, "dockerd", "/usr/bin/dockerd", "", 0)
	mkProc(3002, "containerd", "/usr/bin/containerd", "", 0)
	mkProc(3003, "containerd-shim", "/usr/bin/containerd-shim-runc-v2", "", 0)
	mkProc(3004, "crowdsec", "/usr/bin/crowdsec", "", 0)
	mkProc(3005, "fail2ban-server", "/usr/bin/python3", "0::/system.slice/fail2ban.service\n", 0)
	mkProc(3006, "NetworkManager", "/usr/sbin/NetworkManager", "", 0)
	mkProc(3007, "postgres", "/usr/lib/postgresql/16/bin/postgres", "0::/system.slice/postgresql@16-main.service\n", 112)
	mkProc(3008, "dbus-broker", "/usr/bin/dbus-broker", "", 103)
	mkProc(3009, "systemd-logind", "/usr/lib/systemd/systemd-logind", "", 0)

	// Upgraded legitimate sshd with " (deleted)" exe inside system.slice/ssh.service cgroup.
	mkProc(3010, "sshd", "/usr/sbin/sshd (deleted)", "0::/system.slice/ssh.service\n", 0)
	// Upgraded legitimate sshd-session with " (deleted)" exe moved by pam_systemd into session-*.scope.
	mkProc(3013, "sshd-session", "/usr/lib/openssh/sshd-session (deleted)", "0::/user.slice/user-1000.slice/session-5.scope\n", 0)
	// Attacker binary with " (deleted)" exe OUTSIDE ssh.service / session-*.scope (user@1000.service).
	mkProc(3011, "sshd", "/usr/sbin/sshd (deleted)", "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n", 0)
	// Ordinary non-protected user process.
	mkProc(3012, "miner", "/tmp/miner", "0::/user.slice/user-1000.slice/session-5.scope\n", 1000)

	g := NewGuard(config.DefaultConfig())
	g.SetProcRoot(procDir)

	for _, pid := range []int{3001, 3002, 3003, 3004, 3005, 3006, 3007, 3008, 3009, 3010, 3013} {
		if !g.IsProtectedProcess(pid, "", false) {
			t.Fatalf("expected pid %d to be protected", pid)
		}
	}
	if g.IsProtectedProcess(3011, "sshd", false) {
		t.Fatal("attacker deleted sshd outside ssh.service/session-*.scope cgroup must NOT be protected")
	}
	if g.IsProtectedProcess(3012, "miner", false) {
		t.Fatal("ordinary non-protected user process 3012 must NOT be protected")
	}
	if !isTrustedRootSSHD(procDir, 3010) {
		t.Fatal("upgraded sshd (deleted) inside ssh.service cgroup must satisfy isTrustedRootSSHD")
	}
	if !isTrustedRootSSHD(procDir, 3013) {
		t.Fatal("upgraded sshd-session (deleted) inside session-*.scope cgroup must satisfy isTrustedRootSSHD")
	}
	if isTrustedRootSSHD(procDir, 3011) {
		t.Fatal("deleted sshd outside ssh.service/session-*.scope cgroup must NOT satisfy isTrustedRootSSHD")
	}

	// EACCES reading /proc/<pid>/exe MUST FAIL CLOSED (when running as non-root).
	if os.Getuid() != 0 {
		noAccessDir := filepath.Join(procDir, "3099")
		if err := os.MkdirAll(noAccessDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/tmp/something", filepath.Join(noAccessDir, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(noAccessDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noAccessDir, 0o700) })

		if !g.IsProtectedProcess(3099, "miner", false) {
			t.Fatal("expected IsProtectedProcess to FAIL CLOSED (true) on EACCES reading /proc/<pid>/exe")
		}
	}
}

func TestGuardDeletedSSHDInSessionScopeAndEACCESHasSSHLineage(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget, cgroup string, uid int, pty string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if cgroup != "" {
			if err := os.WriteFile(filepath.Join(d, "cgroup"), []byte(cgroup), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if pty != "" {
			if err := os.Symlink(pty, filepath.Join(d, "fd", "0")); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Legitimate upgraded root sshd and sshd-session inside pam_systemd's session-*.scope.
	mkProc(5001, 1, "sshd", "/usr/sbin/sshd (deleted)", "0::/user.slice/user-0.slice/session-42.scope\n", 0, "")
	mkProc(5002, 1, "sshd-session", "/usr/lib/openssh/sshd-session (deleted)", "0::/user.slice/user-1000.slice/session-c7.scope\n", 0, "")
	// Spoof attempts inside session-*.scope MUST NOT be protected:
	mkProc(5003, 1, "sshd", "/usr/sbin/sshd (deleted)", "0::/user.slice/user-1000.slice/session-42.scope\n", 1000, "")
	mkProc(5004, 1, "sshd", "/tmp/sshd (deleted)", "0::/user.slice/user-0.slice/session-42.scope\n", 0, "")

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyXYZ"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	for _, pid := range []int{5001, 5002} {
		if !g.IsProtectedProcess(pid, "", false) {
			t.Fatalf("expected upgraded sshd pid %d in session-*.scope to stay protected", pid)
		}
		if !isTrustedRootSSHD(procDir, pid) {
			t.Fatalf("expected upgraded sshd pid %d in session-*.scope to satisfy isTrustedRootSSHD", pid)
		}
	}
	for _, pid := range []int{5003, 5004} {
		if g.IsProtectedProcess(pid, "sshd", false) {
			t.Fatalf("expected spoof pid %d NOT to be protected", pid)
		}
		if isTrustedRootSSHD(procDir, pid) {
			t.Fatalf("expected spoof pid %d NOT to satisfy isTrustedRootSSHD", pid)
		}
	}

	// EACCES reading /proc/<sshdPID>/fd MUST FAIL CLOSED (protect interactive session even with ownerFPs set).
	if os.Getuid() != 0 {
		mkProc(6000, 1, "sshd", "/usr/sbin/sshd", "0::/system.slice/ssh.service\n", 0, "")
		mkProc(6001, 6000, "bash", "/bin/bash", "0::/user.slice/user-1000.slice/session-9.scope\n", 1000, "/dev/pts/3")
		sshdFDDir := filepath.Join(procDir, "6000", "fd")
		if err := os.Chmod(sshdFDDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sshdFDDir, 0o755) })

		if !g.IsInteractiveOwnerProcess(6001) {
			t.Fatal("expected IsInteractiveOwnerProcess to FAIL CLOSED (true) on EACCES reading /proc/<sshdPID>/fd")
		}
		if g.CanAutoFreeze(6001, "bash", false) {
			t.Fatal("expected CanAutoFreeze to return false on EACCES reading /proc/<sshdPID>/fd")
		}
	}
}

func TestGuardBlocksPTYPrctlSSHDProcessSpoof(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string, realUID, effUID int, ptsLink, env string) {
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
			if err := os.WriteFile(filepath.Join(d, "tty"), []byte(strings.TrimPrefix(ptsLink, "/dev/")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if env != "" {
			if err := os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Attack 1: Unprivileged process opens a PTY (/dev/pts/9) and calls prctl(PR_SET_NAME, "sshd").
	mkProc(3001, 1, "sshd", "/tmp/malware", 1000, 1000, "/dev/pts/9", "")

	// Attack 2: Unprivileged process with PTY + prctl("sshd-session") + fake SSH_CONNECTION in own environ.
	mkProc(3002, 1, "sshd-session", "/usr/bin/python3", 1000, 1000, "/dev/pts/8", "SSH_CONNECTION=203.0.113.55 44444 10.0.0.1 22\x00")

	// Attack 3: Child with PTY under a rogue /tmp/sshd parent (even if parent runs as UID 0).
	mkProc(3100, 1, "sshd", "/tmp/sshd", 0, 0, "", "")
	mkProc(3101, 3100, "bash", "/bin/bash", 1000, 1000, "/dev/pts/7", "")

	// Attack 4: Child with PTY under a deleted /usr/sbin/sshd (deleted) ancestor.
	mkProc(3200, 1, "sshd", "/usr/sbin/sshd (deleted)", 0, 0, "", "")
	mkProc(3201, 3200, "bash", "/bin/bash", 1000, 1000, "/dev/pts/6", "")

	// Attack 5: Child with PTY under non-root UID 1000 running /usr/sbin/sshd.
	mkProc(3300, 1, "sshd", "/usr/sbin/sshd", 1000, 1000, "", "")
	mkProc(3301, 3300, "bash", "/bin/bash", 1000, 1000, "/dev/pts/5", "")

	// Attack 6: Child with PTY under parent that only spoofed status Name: sshd (exe is /bin/sh).
	mkProc(3400, 1, "sshd", "/bin/sh", 0, 0, "", "")
	mkProc(3401, 3400, "miner", "/tmp/miner", 1000, 1000, "/dev/pts/4", "")

	// Legitimate 1: Real child of root-owned /usr/sbin/sshd with owner SSH_CONNECTION.
	mkProc(4000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "SSH_CONNECTION=203.0.113.55 51234 10.0.0.1 22\x00")
	mkProc(4001, 4000, "bash", "/bin/bash", 1000, 1000, "/dev/pts/0", "")
	mkProc(4002, 4001, "vim", "/usr/bin/vim", 1000, 1000, "/dev/pts/0", "")

	// Legitimate 2: Real child of root-owned /usr/sbin/sshd where SSH_CONNECTION is absent/unreadable.
	mkProc(4100, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	mkProc(4101, 4100, "bash", "/bin/bash", 0, 0, "/dev/pts/1", "")

	g := NewGuard(config.DefaultConfig())
	g.SetProcRoot(procDir)
	g.WhitelistOwnerIP("203.0.113.55", time.Hour, "owner")

	spoofed := []struct {
		pid  int
		desc string
	}{
		{3001, "unprivileged PTY + prctl(PR_SET_NAME, sshd)"},
		{3002, "unprivileged PTY + prctl(sshd-session) + forged SSH_CONNECTION"},
		{3101, "PTY child of /tmp/sshd"},
		{3201, "PTY child of deleted /usr/sbin/sshd (deleted)"},
		{3301, "PTY child of non-root UID 1000 /usr/sbin/sshd"},
		{3401, "PTY child of /bin/sh with spoofed Name: sshd"},
	}
	for _, tc := range spoofed {
		if g.IsInteractiveOwnerProcess(tc.pid) {
			t.Fatalf("bypass: IsInteractiveOwnerProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if g.IsProtectedProcess(tc.pid, "sshd", false) {
			t.Fatalf("bypass: IsProtectedProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if !g.CanAutoFreeze(tc.pid, "sshd", false) {
			t.Fatalf("bypass: CanAutoFreeze(%d) = false for %s, want true", tc.pid, tc.desc)
		}
		if err := g.CheckAction("kill_process", strconv.Itoa(tc.pid), map[string]any{"pid": tc.pid, "name": "sshd"}); err != nil {
			t.Fatalf("bypass: kill_process unexpectedly denied for %s (pid=%d): %v", tc.desc, tc.pid, err)
		}
	}

	// Legitimate children of verified root-owned /usr/sbin/sshd MUST remain protected.
	for _, pid := range []int{4001, 4002, 4101} {
		if !g.IsInteractiveOwnerProcess(pid) {
			t.Fatalf("expected legitimate sshd child pid=%d to be protected by IsInteractiveOwnerProcess", pid)
		}
		if !g.IsProtectedProcess(pid, "", false) {
			t.Fatalf("expected legitimate sshd child pid=%d to be protected by IsProtectedProcess", pid)
		}
		if g.CanAutoFreeze(pid, "", false) {
			t.Fatalf("expected CanAutoFreeze DENIED for legitimate sshd child pid=%d", pid)
		}
	}
}

func TestGuardDoesNotProtectAttackerSSHSessionOrUnverifiedWhoIP(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string, realUID, effUID int, ptsLink, env string) {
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
			if err := os.WriteFile(filepath.Join(d, "tty"), []byte(strings.TrimPrefix(ptsLink, "/dev/")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if env != "" {
			if err := os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Real OpenSSH tree 1: ATTACKER session.
	// Root `sshd: attacker [priv]` holds the real TCP socket to 198.51.100.99; even if
	// the attacker runs `exec env SSH_CONNECTION="127.0.0.1 1 1 1" /bin/bash` to spoof
	// their shell's environ, PolicyGuard MUST read the real peer IP from root sshd's socket fd.
	mkProc(5000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[50001]", filepath.Join(procDir, "5000", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(5001, 5000, "sshd", "/usr/sbin/sshd", 1000, 1000, "", "")
	mkProc(5002, 5001, "bash", "/bin/bash", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")
	mkProc(5003, 5002, "miner", "/tmp/miner", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=198.51.100.99 54321 10.0.0.1 22\x00")
	// Child that tries to spoof SSH_CONNECTION=127.0.0.1 in its own environ.
	mkProc(5004, 5002, "evil", "/tmp/evil", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=127.0.0.1 1111 10.0.0.1 22\x00")

	// Real OpenSSH tree 2: OWNER session (root sshd [priv] holds real TCP socket to 203.0.113.55).
	mkProc(6000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[60001]", filepath.Join(procDir, "6000", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(6001, 6000, "bash", "/bin/bash", 1000, 1000, "/dev/pts/0", "")
	mkProc(6002, 6001, "vim", "/usr/bin/vim", 1000, 1000, "/dev/pts/0", "")

	// Real OpenSSH tree 3: No TCP socket fd on root sshd (must fail closed when ownerFPs is set).
	mkProc(7000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	mkProc(7001, 7000, "bash", "/bin/bash", 1000, 1000, "/dev/pts/3", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcpTable := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("198.51.100.99", 54321) + " 01 00000000:00000000 00:00000000 00000000     0        0 50001 1 0000000000000000\n" +
		"   1: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("203.0.113.55", 51234) + " 01 00000000:00000000 00:00000000 00000000     0        0 60001 1 0000000000000000\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp"), []byte(tcpTable), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyFingerprintABC123"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })

	baseNow := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	g.SetNowFunc(func() time.Time { return curNow })

	// Simulated `who` output showing BOTH owner IP and attacker IP logged in concurrently.
	g.mu.Lock()
	g.whoOutputFn = func() (string, error) {
		return "owner    pts/0        2026-12-20 10:00 (203.0.113.55)\n" +
			"attacker pts/2        2026-12-20 10:05 (198.51.100.99)\n", nil
	}
	g.mu.Unlock()

	// Owner logs in with configured owner SSH key fingerprint.
	ownerLine := "Dec 20 10:00:01 vps sshd[6000]: Accepted publickey for owner from 203.0.113.55 port 51234 ssh2: ED25519 SHA256:OwnerKeyFingerprintABC123"
	if ip, matched, _ := g.ProcessSSHLogLine(ownerLine); !matched || ip != "203.0.113.55" {
		t.Fatalf("expected owner SSH key log line to match, got ip=%q matched=%v", ip, matched)
	}

	// 1. Unverified `who` attacker IP MUST NOT be auto-whitelisted when ownerFPs is configured.
	if g.IsOwnerIP("198.51.100.99") {
		t.Fatal("attacker IP from `who` was blindly whitelisted despite configured ownerFPs")
	}
	if err := g.CheckAction("block_ip", "198.51.100.99", nil); err != nil {
		t.Fatalf("expected banning active attacker SSH IP to be allowed, got: %v", err)
	}

	// 2. Owner IP confirmed via ownerKeyLoginIPs stays protected via defaultActiveSSHIPs even after 2h TTL expires.
	if !g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected owner IP to be protected")
	}
	curNow = baseNow.Add(3 * time.Hour)
	if !g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected active owner SSH IP (confirmed via ownerKeyLoginIPs) to remain protected while still in `who`")
	}
	if g.IsOwnerIP("198.51.100.99") {
		t.Fatal("expected unverified attacker IP in `who` to remain unwhitelisted")
	}

	// 3. Attacker SSH shell, miner child, and spoofed-SSH_CONNECTION child MUST NOT be protected.
	for _, tc := range []struct {
		pid  int
		desc string
	}{
		{5002, "attacker interactive bash shell"},
		{5003, "attacker miner child"},
		{5004, "attacker child with spoofed SSH_CONNECTION=127.0.0.1"},
		{7001, "sshd child lacking SSH_CONNECTION when ownerFPs is configured"},
	} {
		if g.IsInteractiveOwnerProcess(tc.pid) {
			t.Fatalf("IsInteractiveOwnerProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if g.IsProtectedProcess(tc.pid, "bash", false) {
			t.Fatalf("IsProtectedProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if !g.CanAutoFreeze(tc.pid, "bash", false) {
			t.Fatalf("CanAutoFreeze(%d) = false for %s, want true", tc.pid, tc.desc)
		}
		if err := g.CheckAction("kill_process", strconv.Itoa(tc.pid), map[string]any{"pid": tc.pid}); err != nil {
			t.Fatalf("CheckAction(kill_process, %d) denied for %s: %v", tc.pid, tc.desc, err)
		}
	}

	// 4. Legitimate owner SSH shell & child MUST remain protected.
	for _, pid := range []int{6001, 6002} {
		if !g.IsInteractiveOwnerProcess(pid) {
			t.Fatalf("expected owner SSH process pid=%d to be protected", pid)
		}
		if g.CanAutoFreeze(pid, "", false) {
			t.Fatalf("expected CanAutoFreeze denied for owner SSH process pid=%d", pid)
		}
		if err := g.CheckAction("kill_process", strconv.Itoa(pid), map[string]any{"pid": pid}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected kill_process denied with ErrAntiLockout for owner pid=%d, got %v", pid, err)
		}
	}

	// 5. Even with empty ownerFPs, a non-whitelisted attacker IP in SSH_CONNECTION MUST NOT be protected!
	gNoFP := NewGuard(config.DefaultConfig())
	gNoFP.SetProcRoot(procDir)
	gNoFP.SetActiveSSHIPsFunc(func() []string { return nil })
	gNoFP.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	if gNoFP.IsInteractiveOwnerProcess(5002) {
		t.Fatal("expected attacker shell with non-whitelisted SSH_CONNECTION NOT to be protected even when ownerFPs is empty")
	}
	if !gNoFP.IsInteractiveOwnerProcess(7001) {
		t.Fatal("expected sshd child with no SSH_CONNECTION anywhere to remain protected when ownerFPs is empty")
	}
}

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

func TestGuardIsProtectedProcessSplitVigilBinaries(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid int, comm, exeTarget, cgroupUnit string, uid int) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if cgroupUnit != "" {
			cg := fmt.Sprintf("0::/system.slice/%s\n", cgroupUnit)
			if err := os.WriteFile(filepath.Join(d, "cgroup"), []byte(cg), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Legitimate split binaries running as root / system service UID (< 1000).
	mkProc(3001, "vigil-execd", "/usr/bin/vigil-execd", "vigil-execd.service", 0)
	mkProc(3002, "vigil-agent", "/usr/bin/vigil-agent", "vigil-agent.service", 995)
	mkProc(3003, "vigil-hub", "/usr/bin/vigil-hub", "vigil-hub.service", 995)

	// Upgraded "(deleted)" binaries inside protected systemd cgroups remain protected.
	mkProc(3004, "vigil-execd", "/usr/bin/vigil-execd (deleted)", "vigil-execd.service", 0)
	mkProc(3005, "vigil-agent", "/usr/bin/vigil-agent (deleted)", "vigil-agent.service", 995)
	mkProc(3006, "vigil-hub", "/usr/bin/vigil-hub (deleted)", "vigil-hub.service", 995)

	// Spoofed / non-system binaries MUST NOT be protected.
	mkProc(3101, "vigil-execd", "/tmp/vigil-execd", "", 0)
	mkProc(3102, "vigil-agent", "/usr/bin/vigil-agent", "", 1000)
	mkProc(3103, "vigil-hub", "/tmp/vigil-hub", "", 1000)

	g := NewGuard(config.DefaultConfig())
	g.SetProcRoot(procDir)

	for _, tc := range []struct {
		pid  int
		desc string
	}{
		{3001, "/usr/bin/vigil-execd (root)"},
		{3002, "/usr/bin/vigil-agent (uid 995)"},
		{3003, "/usr/bin/vigil-hub (uid 995)"},
		{3004, "upgraded vigil-execd in vigil-execd.service cgroup"},
		{3005, "upgraded vigil-agent in vigil-agent.service cgroup"},
		{3006, "upgraded vigil-hub in vigil-hub.service cgroup"},
	} {
		if !g.IsProtectedProcess(tc.pid, "", false) {
			t.Errorf("expected IsProtectedProcess(%d) = true for %s", tc.pid, tc.desc)
		}
		if g.CanAutoFreeze(tc.pid, "", false) {
			t.Errorf("expected CanAutoFreeze(%d) = false for %s", tc.pid, tc.desc)
		}
	}

	for _, tc := range []struct {
		pid  int
		name string
		desc string
	}{
		{3101, "vigil-execd", "spoofed /tmp/vigil-execd"},
		{3102, "vigil-agent", "non-system uid 1000 vigil-agent"},
		{3103, "vigil-hub", "spoofed /tmp/vigil-hub"},
	} {
		if g.IsProtectedProcess(tc.pid, tc.name, false) {
			t.Errorf("expected IsProtectedProcess(%d) = false for %s", tc.pid, tc.desc)
		}
	}
}
