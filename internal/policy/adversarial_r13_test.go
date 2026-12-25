package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func TestDecodeStrictLowerArgsBlocksCaseFoldingAndDuplicates(t *testing.T) {
	badInputs := []struct {
		name string
		raw  string
	}{
		{"uppercase_op_unit", `{"OP":"stop","UNIT":"sshd.service"}`},
		{"uppercase_ip", `{"op":"block_ip","IP":"127.0.0.1"}`},
		{"mixed_case_key", `{"Op":"close_port","Port":22}`},
		{"dup_lowercase", `{"op":"block_ip","ip":"203.0.113.5","ip":"127.0.0.1"}`},
		{"dup_mixed_case", `{"op":"block_ip","ip":"203.0.113.5","IP":"127.0.0.1"}`},
		{"unicode_kelvin_fold", "{\"op\":\"block_ip\",\"\u212aey\":\"val\"}"},
		{"unicode_long_s_fold", "{\"op\":\"block_ip\",\"\u017fource\":\"val\"}"},
		{"nested_uppercase_key", `{"op":"block_ip","meta":{"BadKey":1}}`},
		{"nested_dup_key", `{"op":"block_ip","meta":{"a":1,"a":2}}`},
		{"array_nested_uppercase", `{"items":[{"Upper":true}]}`},
		{"top_level_array", `["a","b"]`},
		{"top_level_null", `null`},
		{"trailing_garbage", `{"op":"block_ip"}{"extra":1}`},
		{"empty_key", `{"":"val"}`},
	}

	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if m, canon, err := DecodeStrictLowerArgs(json.RawMessage(tc.raw)); err == nil {
				t.Fatalf("DecodeStrictLowerArgs(%s) succeeded (map=%v canon=%s), want error", tc.raw, m, string(canon))
			}
		})
	}

	// Valid empty and lowercase JSON objects succeed and canonicalize cleanly.
	mEmpty, cEmpty, err := DecodeStrictLowerArgs(nil)
	if err != nil || len(mEmpty) != 0 || string(cEmpty) != "{}" {
		t.Fatalf("DecodeStrictLowerArgs(nil) = (%v, %s, %v), want empty {}", mEmpty, string(cEmpty), err)
	}
	mOK, cOK, err := DecodeStrictLowerArgs(json.RawMessage(`{"op":"block_ip","ip":"203.0.113.9","port":8080,"nested":{"ok":true}}`))
	if err != nil || mOK["op"] != "block_ip" || mOK["ip"] != "203.0.113.9" || !strings.Contains(string(cOK), `"ip":"203.0.113.9"`) {
		t.Fatalf("DecodeStrictLowerArgs(valid) = (%v, %s, %v)", mOK, string(cOK), err)
	}
}

func TestGuardDockerHexIDAndSelfCgroupProtection(t *testing.T) {
	const (
		selfCID    = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
		vigilPGCID = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
		benignCID  = "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa"
		unknownHex = "deadbeefcafe1234"
	)

	// Verify ParseSelfContainerID across Docker cgroup v1, systemd v2 scope, containerd, and mountinfo.
	for _, sample := range []string{
		"12:memory:/docker/" + selfCID + "\n",
		"0::/system.slice/docker-" + selfCID + ".scope\n",
		"0::/kubepods.slice/cri-containerd-" + selfCID + ".scope\n",
		"42 29 8:1 /var/lib/docker/containers/" + selfCID + "/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw\n",
	} {
		if got := ParseSelfContainerID(sample); got != selfCID {
			t.Fatalf("ParseSelfContainerID(%q) = %q, want %q", sample, got, selfCID)
		}
	}

	g := NewGuard(config.DefaultConfig())
	g.SetSelfCgroupFunc(func() string { return selfCID })
	g.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		switch {
		case strings.HasPrefix(vigilPGCID, strings.ToLower(target)):
			return "/vigil-postgres", "postgres:16-alpine", vigilPGCID, nil
		case target == "alias-for-vigil":
			return "/custom-agent", "ghcr.io/acme/vigil:v2.0", "22223333444455556666777788889999aaaabbbbccccddddeeeeffff11112222", nil
		case strings.HasPrefix(benignCID, strings.ToLower(target)):
			return "/worker-api", "nginx:1.25", benignCID, nil
		default:
			return "", "", "", fmt.Errorf("Error: No such object: %s", target)
		}
	})

	// 1. Hex prefix of vigil-postgres MUST be denied.
	if err := g.CheckAction("docker_action", vigilPGCID[:12], map[string]any{"op": "stop", "container": vigilPGCID[:12]}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout for vigil-postgres hex ID, got %v", err)
	}
	// 2. Hex prefix of self container ID (from /proc/self/cgroup) MUST be denied.
	if err := g.CheckAction("docker_action", selfCID[:12], map[string]any{"op": "kill", "container": selfCID[:12]}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout for self cgroup container hex ID, got %v", err)
	}
	// 3. Container with vigil image MUST be denied even with benign container name.
	if err := g.CheckAction("docker_action", "alias-for-vigil", map[string]any{"op": "restart", "container": "alias-for-vigil"}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout for container running vigil image, got %v", err)
	}
	// 4. Unresolvable hex container ID MUST FAIL CLOSED.
	if err := g.CheckAction("docker_action", unknownHex, map[string]any{"op": "stop", "container": unknownHex}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected fail-closed ErrAntiLockout for unverified hex container ID, got %v", err)
	}
	// 5. Verified benign hex container ID IS allowed.
	if err := g.CheckAction("docker_action", benignCID[:12], map[string]any{"op": "stop", "container": benignCID[:12]}); err != nil {
		t.Fatalf("expected benign verified container hex ID allowed, got %v", err)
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

func TestGuardSystemdUnitTypeLockoutAndExpandedProtectedServices(t *testing.T) {
	g := NewGuard(config.DefaultConfig())

	// Disallowed host-wide unit types (.target, .slice, .mount, .scope).
	for _, unit := range []string{"emergency.target", "rescue.target", "multi-user.target", "system.slice", "var-lib.mount", "session-1.scope"} {
		for _, op := range []string{"start", "stop", "restart"} {
			if err := g.CheckAction("systemd_action", unit, map[string]any{"op": op, "unit": unit}); !errors.Is(err, ErrAntiLockout) {
				t.Fatalf("expected ErrAntiLockout for systemd_action %s %q, got %v", op, unit, err)
			}
		}
	}

	// Restart on vigil.service / vigil must be blocked.
	for _, unit := range []string{"vigil", "vigil.service"} {
		if err := g.CheckAction("systemd_action", unit, map[string]any{"op": "restart", "unit": unit}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout restarting %q, got %v", unit, err)
		}
	}

	// Expanded protected services.
	for _, unit := range []string{
		"wg-quick@wg0.service",
		"wg-quick@wg1",
		"postgresql.service",
		"postgresql@16-main.service",
		"nftables.service",
		"firewalld.service",
		"crowdsec-firewall-bouncer.service",
		"dbus-broker.service",
		"systemd-logind.service",
	} {
		for _, op := range []string{"stop", "disable", "mask"} {
			if err := g.CheckAction("systemd_action", unit, map[string]any{"op": op, "unit": unit}); !errors.Is(err, ErrAntiLockout) {
				t.Fatalf("expected ErrAntiLockout for %s %q, got %v", op, unit, err)
			}
		}
	}

	// Legitimate non-protected .service/.socket/.timer units allowed.
	for _, unit := range []string{"nginx.service", "app.socket", "certbot.timer", "redis"} {
		if err := g.CheckAction("systemd_action", unit, map[string]any{"op": "restart", "unit": unit}); err != nil {
			t.Fatalf("expected legitimate unit %q allowed, got %v", unit, err)
		}
	}
}

func TestGuardRevokeOwnerIPTTLAndEmptyFingerprintsWhoRestriction(t *testing.T) {
	baseNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	curNow := baseNow

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyABC"}
	g := NewGuard(cfg)
	g.SetNowFunc(func() time.Time { return curNow })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.mu.Lock()
	g.whoOutputFn = func() (string, error) {
		return "owner pts/0 2026-12-24 12:00 (203.0.113.77)\n", nil
	}
	g.mu.Unlock()

	// 1. Stolen key logs in from 203.0.113.77 -> auto-whitelisted.
	line := "Dec 24 12:00:01 host sshd[100]: Accepted publickey for owner from 203.0.113.77 port 50000 ssh2: ED25519 SHA256:OwnerKeyABC"
	if ip, matched, isNew := g.ProcessSSHLogLine(line); !matched || !isNew || ip != "203.0.113.77" {
		t.Fatalf("ProcessSSHLogLine = (%q, %v, %v), want (203.0.113.77, true, true)", ip, matched, isNew)
	}
	if !g.IsOwnerIP("203.0.113.77") {
		t.Fatal("expected 203.0.113.77 whitelisted initially")
	}

	// 2. Owner clicks "Not Me! Ban IP" -> RevokeOwnerIP overrides even active `who` session!
	g.RevokeOwnerIP("203.0.113.77")
	if g.IsOwnerIP("203.0.113.77") {
		t.Fatal("revoked IP must NOT be protected by IsOwnerIP even while active in `who`")
	}
	if err := g.CheckAction("block_ip", "203.0.113.77", nil); err != nil {
		t.Fatalf("expected block_ip on revoked IP to succeed, got %v", err)
	}
	// Replaying the stolen key login during the 24h revoke window must NOT re-whitelist it.
	if _, matched, _ := g.ProcessSSHLogLine(line); matched || g.IsOwnerIP("203.0.113.77") {
		t.Fatal("revoked IP must NOT be re-whitelisted by ProcessSSHLogLine during 24h revoke window")
	}

	// Loopback and link-local MUST NEVER be revocable.
	for _, lo := range []string{"127.0.0.1", "::1", "fe80::1"} {
		g.RevokeOwnerIP(lo)
		if !g.IsOwnerIP(lo) {
			t.Fatalf("loopback/link-local %s must remain protected after RevokeOwnerIP", lo)
		}
	}

	// 3. Verify 4h TTL on ownerKeyLoginIPs.
	g2 := NewGuard(cfg)
	g2.SetNowFunc(func() time.Time { return curNow })
	g2.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g2.SetTailscaleActiveFunc(func() bool { return false })
	g2.mu.Lock()
	g2.whoOutputFn = func() (string, error) {
		return "owner pts/0 2026-12-24 12:00 (203.0.113.88)\n", nil
	}
	g2.mu.Unlock()
	line2 := "Dec 24 12:00:01 host sshd[101]: Accepted publickey for owner from 203.0.113.88 port 50001 ssh2: ED25519 SHA256:OwnerKeyABC"
	g2.ProcessSSHLogLine(line2)
	curNow = baseNow.Add(3*time.Hour + 50*time.Minute)
	if !g2.IsOwnerIP("203.0.113.88") {
		t.Fatal("expected ownerKeyLoginIPs still valid at 3h50m (< 4h TTL)")
	}
	curNow = baseNow.Add(4*time.Hour + 5*time.Minute)
	if g2.IsOwnerIP("203.0.113.88") {
		t.Fatal("expected ownerKeyLoginIPs expired after 4h TTL")
	}

	// 4. Empty owner_ssh_fingerprints must NOT blindly trust unprivileged SSH users in `who`,
	//    while still protecting root interactive TTY and explicit owner CIDRs.
	gNoFP := NewGuard(config.DefaultConfig())
	gNoFP.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	gNoFP.SetTailscaleActiveFunc(func() bool { return false })
	gNoFP.AddOwnerCIDRs("198.51.100.0/24")
	gNoFP.mu.Lock()
	gNoFP.whoOutputFn = func() (string, error) {
		return "root     pts/0 2026-12-24 12:00 (203.0.113.10)\n" +
			"attacker pts/1 2026-12-24 12:01 (203.0.113.99)\n", nil
	}
	gNoFP.mu.Unlock()

	if gNoFP.IsOwnerIP("203.0.113.99") {
		t.Fatal("unprivileged user in `who` must NOT be auto-whitelisted when owner_ssh_fingerprints is empty")
	}
	if !gNoFP.IsOwnerIP("203.0.113.10") {
		t.Fatal("root interactive TTY in `who` should remain protected when owner_ssh_fingerprints is empty")
	}
	if !gNoFP.IsOwnerIP("198.51.100.42") {
		t.Fatal("explicit owner CIDR 198.51.100.0/24 must be protected")
	}
}

func TestGuardProtectedPortsMultiSSHAndConfDropIns(t *testing.T) {
	// Parse multiple Port directives across main sshd_config + sshd_config.d/*.conf.
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "sshd_config.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "10-custom.conf"), []byte("# comment\nPort 2222 # primary\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(tmp, "sshd_config")
	if err := os.WriteFile(mainConf, []byte("Port 22\nPort 22022\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ports := ParseSSHPortsFromFiles(mainConf, confDir)
	if len(ports) != 3 || ports[0] != 2222 || ports[1] != 22 || ports[2] != 22022 {
		t.Fatalf("ParseSSHPortsFromFiles = %v, want [2222 22 22022]", ports)
	}

	cfg := config.DefaultConfig()
	cfg.Hub.Listen = "0.0.0.0:8443"
	cfg.Web.Listen = "127.0.0.1:9090"
	cfg.Database.Port = 5433
	g := NewGuard(cfg)
	g.AddProtectedPorts(6443)

	for _, p := range []int{22, 51820, 41641, 8443, 9090, 5432, 5433, 6443} {
		if err := g.CheckAction("firewall_action", strconv.Itoa(p), map[string]any{"op": "close_port", "port": p}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout closing protected port %d, got %v", p, err)
		}
	}
	if err := g.CheckAction("firewall_action", "8080", map[string]any{"op": "close_port", "port": 8080}); err != nil {
		t.Fatalf("expected non-protected port 8080 allowed, got %v", err)
	}
}

func TestJournalUndoOwnershipNonReversibleAndDeadmanRevertAction(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	defer j.Close()

	var revertCalls atomic.Int32
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		revertCalls.Add(1)
		time.Sleep(15 * time.Millisecond)
		return nil
	})

	// 1. Remote-node action MUST NOT be undone locally and status stays applied.
	remoteRec, err := j.RecordAndArm(ctx, "inc-rem", "edge-remote-2", "firewall_action", "203.0.113.10", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, remoteRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for remote node action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, remoteRec.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("remote action status mutated to %q, want applied", got.Status)
	}

	// 2. Confirmed, failed, and non-reversible (patch_package/clean_cache/kill_process) actions
	//    MUST be rejected by UndoAction WITHOUT mutating their status to ActionStatusFailed.
	confRec, _ := j.RecordAndArm(ctx, "inc-c", "hub-1", "firewall_action", "203.0.113.11", nil, nil, true)
	if err := j.ConfirmAction(ctx, confRec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, confRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable undoing confirmed action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, confRec.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed action status = %q, want confirmed", got.Status)
	}
	// DeadmanRevertAction MUST NEVER revert a confirmed action!
	if _, err := j.DeadmanRevertAction(ctx, confRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected DeadmanRevertAction rejected for confirmed action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, confRec.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed action status after DeadmanRevertAction = %q, want confirmed", got.Status)
	}

	failRec, _ := j.RecordAndArm(ctx, "inc-f", "hub-1", "firewall_action", "203.0.113.12", nil, nil, false)
	if err := j.MarkFailed(ctx, failRec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, failRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable undoing failed action, got %v", err)
	}

	for _, nrType := range []string{"patch_package", "clean_cache", "kill_process"} {
		nrRec, err := j.RecordAndArm(ctx, "inc-nr", "hub-1", nrType, "tgt", nil, map[string]any{"reversible": false}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := j.UndoAction(ctx, nrRec.ID); !errors.Is(err, ErrActionNotUndoable) {
			t.Fatalf("expected ErrActionNotUndoable for %s, got %v", nrType, err)
		}
		if got, _ := st.GetAction(ctx, nrRec.ID); got.Status != core.ActionStatusApplied {
			t.Fatalf("%s status corrupted to %q after UndoAction, want applied", nrType, got.Status)
		}
	}

	// 3. DeadmanRevertAction concurrent serialization: racing multiple callers executes reverter strictly once.
	dmRec, err := j.RecordAndArm(ctx, "inc-dm", "hub-1", "firewall_action", "203.0.113.13", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	revertCalls.Store(0)
	var cbCalls atomic.Int32
	j.SetOnReverted(func(_ core.ActionRecord) {
		cbCalls.Add(1)
	})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = j.DeadmanRevertAction(ctx, dmRec.ID)
		}()
	}
	wg.Wait()

	if revertCalls.Load() != 1 || cbCalls.Load() != 1 {
		t.Fatalf("expected DeadmanRevertAction reverter=1 cb=1, got reverter=%d cb=%d", revertCalls.Load(), cbCalls.Load())
	}
	if got, _ := st.GetAction(ctx, dmRec.ID); got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("deadman reverted status = %q, want %q", got.Status, core.ActionStatusAutoReverted)
	}
}
