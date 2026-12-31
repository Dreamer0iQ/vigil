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
	"testing"

	"vigil/internal/config"
)

func TestGuardAntiLockoutAndOwnerSSHWhitelist(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyFP1234567890"}
	g := NewGuard(cfg)
	g.SetSSHPort(2222)
	g.SetActiveSSHIPsFunc(func() []string { return []string{"198.51.100.5"} })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")} })
	g.SetTailscaleActiveFunc(func() bool { return true })

	// Loopback, active Tailscale, active SSH, active WG assigned subnet must never be bannable.
	for _, ip := range []string{"127.0.0.1", "::1", "100.64.0.10", "100.100.100.100", "198.51.100.5", "10.0.0.5"} {
		if !g.IsOwnerIP(ip) {
			t.Fatalf("expected %s to be protected owner IP", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout blocking %s, got %v", ip, err)
		}
	}

	// Untrusted public IP allowed.
	if err := g.CheckAction("block_ip", "203.0.113.99", nil); err != nil {
		t.Fatalf("unexpected error blocking untrusted IP: %v", err)
	}

	// Owner SSH key fingerprint auto-whitelists IP for 2h and flags isNewIP.
	line := "Dec 20 11:00:00 host sshd[1234]: Accepted publickey for root from 203.0.113.77 port 54321 ssh2: ED25519 SHA256:OwnerKeyFP1234567890"
	ip, matched, isNew := g.ProcessSSHLogLine(line)
	if !matched || !isNew || ip != "203.0.113.77" {
		t.Fatalf("unexpected ProcessSSHLogLine result: ip=%q matched=%v isNew=%v", ip, matched, isNew)
	}
	if !g.IsOwnerIP("203.0.113.77") {
		t.Fatalf("expected auto-whitelisted owner IP to be protected")
	}
	// Second login from same IP -> isNewIP == false.
	_, matched2, isNew2 := g.ProcessSSHLogLine(line)
	if !matched2 || isNew2 {
		t.Fatalf("expected second login matched=true isNew=false, got %v %v", matched2, isNew2)
	}

	// Wrong fingerprint must NOT whitelist.
	badLine := "Dec 20 11:00:00 host sshd[1234]: Accepted publickey for root from 203.0.113.88 port 54321 ssh2: ED25519 SHA256:AttackerKey"
	if _, m, _ := g.ProcessSSHLogLine(badLine); m || g.IsOwnerIP("203.0.113.88") {
		t.Fatalf("attacker fingerprint must not whitelist")
	}

	// Protected ports, services, PIDs, and dangerous raw shell patterns.
	if err := g.CheckAction("close_port", "2222", nil); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout closing SSH port 2222, got %v", err)
	}
	if err := g.CheckAction("systemd_action", "sshd.service", map[string]any{"op": "stop"}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout stopping sshd, got %v", err)
	}
	if err := g.CheckAction("kill_process", "1", map[string]any{"name": "systemd"}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout killing PID 1, got %v", err)
	}
	if err := g.CheckAction("bash", "rm -rf /", nil); !errors.Is(err, ErrDangerousAction) {
		t.Fatalf("expected ErrDangerousAction for raw bash, got %v", err)
	}
	if err := g.CheckAction("systemd_action", "nginx", map[string]any{"op": "restart", "note": "dd if=/dev/zero of=/dev/sda"}); !errors.Is(err, ErrDangerousAction) {
		t.Fatalf("expected ErrDangerousAction for dd if=, got %v", err)
	}
	if p := ParseSSHPort("permitrootlogin yes\nPort 22022\n"); p != 22022 {
		t.Fatalf("expected parsed ssh port 22022, got %d", p)
	}
}

func TestSecurityHardeningPolicy(t *testing.T) {
	// 1. PID-only IsProtectedProcess / CheckAction must inspect /proc/<pid> exe and UID.
	procDir := t.TempDir()
	mkProc := func(pid int, name, exeTarget string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if name != "" {
			_ = os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+name+"\nPPid:\t1\nUid:\t0\t0\t0\t0\n"), 0o644)
		}
		if exeTarget != "" {
			_ = os.Symlink(exeTarget, filepath.Join(d, "exe"))
		}
	}
	mkProc(700, "sshd", "/usr/sbin/sshd")
	mkProc(701, "generic", "/usr/sbin/tailscaled")
	mkProc(702, "miner", "/tmp/miner")

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyFP1234567890"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)

	if !g.IsProtectedProcess(700, "", false) {
		t.Fatal("expected PID 700 (sshd) protected even when name is omitted")
	}
	if !g.IsProtectedProcess(700, "miner", false) {
		t.Fatal("expected PID 700 (sshd) protected even when name is spoofed")
	}
	if !g.IsProtectedProcess(701, "", false) {
		t.Fatal("expected PID 701 (exe -> tailscaled) protected even when comm/name differ")
	}
	if !g.IsProtectedProcess(0, "miner", false) || !g.IsProtectedProcess(-1, "miner", false) {
		t.Fatal("expected PID <= 1 always protected")
	}
	if g.IsProtectedProcess(702, "", false) {
		t.Fatal("expected ordinary non-protected PID 702 not protected")
	}
	if err := g.CheckAction("kill_process", "700", map[string]any{"force": true}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected kill_process on sshd PID 700 denied with ErrAntiLockout, got %v", err)
	}
	if err := g.CheckAction("freeze_process", "701", nil); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected freeze_process on tailscaled PID 701 denied with ErrAntiLockout, got %v", err)
	}

	// 2. Systemd glob bypass and missing socket/network units blocked.
	for _, globUnit := range []string{"ssh*", "vigil?", "tailscale[d]", "nginx;id"} {
		if err := g.CheckAction("systemd_action", globUnit, map[string]any{"op": "stop"}); !errors.Is(err, ErrDangerousAction) {
			t.Fatalf("expected glob unit %q rejected with ErrDangerousAction, got %v", globUnit, err)
		}
	}
	for _, critUnit := range []string{"ssh.socket", "sshd.socket", "systemd-journald.socket", "systemd-networkd.service", "systemd-resolved.service", "dbus.socket"} {
		if err := g.CheckAction("systemd_action", critUnit, map[string]any{"op": "stop"}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected critical unit %q protected with ErrAntiLockout, got %v", critUnit, err)
		}
	}

	// 3. firewall_action checks params["ip"] even if target differs.
	if err := g.CheckAction("firewall_action", "203.0.113.5", map[string]any{"op": "block_ip", "ip": "127.0.0.1"}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected firewall_action params[ip]=127.0.0.1 rejected, got %v", err)
	}

	// 4. SSH log injection rejected, valid sshd-session RFC3339 line accepted.
	injected1 := "Dec 20 11:00:00 host sshd[999]: Invalid user Accepted publickey for root from 203.0.113.66 port 1 ssh2: ED25519 SHA256:OwnerKeyFP1234567890 from 203.0.113.66 port 55555"
	injected2 := "Dec 20 11:00:00 host logger: sshd[1234]: Accepted publickey for root from 203.0.113.66 port 1 ssh2: ED25519 SHA256:OwnerKeyFP1234567890"
	for _, line := range []string{injected1, injected2} {
		if _, matched, _ := g.ProcessSSHLogLine(line); matched || g.IsOwnerIP("203.0.113.66") {
			t.Fatalf("SSH log injection must not whitelist attacker IP: %s", line)
		}
	}
	validSessionLine := "2026-12-20T11:00:00.123456+00:00 host sshd-session[42]: Accepted publickey for root from 203.0.113.67 port 44444 ssh2: ED25519 SHA256:OwnerKeyFP1234567890"
	if ip, matched, _ := g.ProcessSSHLogLine(validSessionLine); !matched || ip != "203.0.113.67" {
		t.Fatalf("expected valid RFC3339 sshd-session line to match, got ip=%q matched=%v", ip, matched)
	}

	// 5. Redactor catches prefixed env vars and 24-31 char high-entropy tokens.
	shortHighEnt := "aB3_xY9kL2mN5pQ8rS1tU4vW7z" // 26 chars
	envInput := strings.Join([]string{
		"POSTGRES_PASSWORD=pgSuperSecret99",
		"JWT_SECRET=jwtSecretVal88",
		"STRIPE_API_KEY=rk_live_987654321",
		"VIGIL_AUTH_TOKEN=abcdef0123456789",
		"raw " + shortHighEnt,
	}, "\n")
	redOut, _ := Redact(envInput)
	for _, secret := range []string{"pgSuperSecret99", "jwtSecretVal88", "rk_live_987654321", "abcdef0123456789", shortHighEnt} {
		if strings.Contains(redOut, secret) {
			t.Fatalf("secret %q leaked after redaction:\n%s", secret, redOut)
		}
	}

	// 6. Journal rejects wildcard/glob action IDs.
	j := NewJournal(t.TempDir(), nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	for _, badID := range []string{"*", "act-*", "a?b", "act[0]", "bad id"} {
		if err := j.ConfirmAction(context.Background(), badID); !errors.Is(err, ErrActionNotUndoable) {
			t.Fatalf("expected ConfirmAction(%q) rejected, got %v", badID, err)
		}
		if _, err := j.UndoAction(context.Background(), badID); !errors.Is(err, ErrActionNotUndoable) {
			t.Fatalf("expected UndoAction(%q) rejected, got %v", badID, err)
		}
	}
}

func TestGuardProtectedSecurityAndContainerServices(t *testing.T) {
	g := NewGuard(config.DefaultConfig())
	for _, svc := range []string{
		"ufw", "ufw.service",
		"crowdsec", "crowdsec.service",
		"fail2ban", "fail2ban.service",
		"docker", "docker.service", "docker.socket",
		"dockerd", "dockerd.service",
		"containerd", "containerd.service",
	} {
		for _, op := range []string{"stop", "disable", "mask"} {
			if err := g.CheckAction("systemd_action", svc, map[string]any{"op": op}); !errors.Is(err, ErrAntiLockout) {
				t.Fatalf("expected %s on %s rejected with ErrAntiLockout, got %v", op, svc, err)
			}
		}
	}
}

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

func TestGuardSystemdUnitTypeLockoutAndExpandedProtectedServices(t *testing.T) {
	g := NewGuard(config.DefaultConfig())
	g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})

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

func TestGuardSystemdAliasResolverFailClosed(t *testing.T) {
	g := NewGuard(config.DefaultConfig())
	g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		switch unit {
		case "dbus-org.freedesktop.network1.service":
			return "systemd-networkd.service", []string{"systemd-networkd.service", "dbus-org.freedesktop.network1.service"}, nil
		case "dbus-org.freedesktop.resolve1.service":
			return "systemd-resolved.service", []string{"systemd-resolved.service", "dbus-org.freedesktop.resolve1.service"}, nil
		case "dbus-org.freedesktop.login1.service":
			return "systemd-logind.service", []string{"systemd-logind.service", "dbus-org.freedesktop.login1.service"}, nil
		case "custom-vigil-alias.service":
			return "vigil.service", []string{"vigil.service", "custom-vigil-alias.service"}, nil
		case "sneaky-alias.service":
			return "app-wrapper.service", []string{"app-wrapper.service", "sshd.service"}, nil
		case "panic-alias.service":
			return "emergency.service", []string{"emergency.service", "panic-alias.service"}, nil
		case "target-alias.service":
			return "multi-user.target", []string{"multi-user.target"}, nil
		case "broken-show.service":
			return "", nil, errors.New("systemd bus unreachable")
		case "empty-show.service":
			return "", nil, nil
		default:
			return unit, []string{unit}, nil
		}
	})

	// Aliases to protected services must be blocked on stop/disable/mask.
	for _, u := range []string{
		"dbus-org.freedesktop.network1.service",
		"dbus-org.freedesktop.resolve1.service",
		"dbus-org.freedesktop.login1.service",
		"custom-vigil-alias.service",
		"sneaky-alias.service",
	} {
		for _, op := range []string{"stop", "disable", "mask"} {
			if err := g.CheckAction("systemd_action", u, map[string]any{"op": op, "unit": u}); !errors.Is(err, ErrAntiLockout) {
				t.Fatalf("expected ErrAntiLockout for %s %q, got %v", op, u, err)
			}
		}
	}

	// Alias to vigil.service must also be blocked on restart!
	if err := g.CheckAction("systemd_action", "custom-vigil-alias.service", map[string]any{"op": "restart", "unit": "custom-vigil-alias.service"}); !errors.Is(err, ErrAntiLockout) {
		t.Fatalf("expected ErrAntiLockout restarting vigil alias, got %v", err)
	}

	// Alias to dangerous unit or disallowed .target must be blocked even on start.
	for _, u := range []string{"panic-alias.service", "target-alias.service"} {
		if err := g.CheckAction("systemd_action", u, map[string]any{"op": "start", "unit": u}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout starting %q, got %v", u, err)
		}
	}

	// Resolver failure or empty metadata MUST FAIL CLOSED.
	for _, u := range []string{"broken-show.service", "empty-show.service"} {
		if err := g.CheckAction("systemd_action", u, map[string]any{"op": "restart", "unit": u}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected fail-closed ErrAntiLockout for %q, got %v", u, err)
		}
	}

	// Non-protected legitimate unit passes cleanly.
	if err := g.CheckAction("systemd_action", "nginx.service", map[string]any{"op": "restart", "unit": "nginx.service"}); err != nil {
		t.Fatalf("expected legitimate nginx.service allowed, got %v", err)
	}
}

func TestV050Low9SystemdTemplateUnitInstancesProtected(t *testing.T) {
	// 1. Direct helper checks for vigil@*, sshd@*, and ssh@* (including mixed case and suffixes).
	vigilCases := []string{
		"vigil",
		"vigil.service",
		"vigil@prod",
		"vigil@prod.service",
		"VIGIL@node-01.service",
		"vigil@.service",
		"vigil@edge.socket",
		"vigil@edge.timer",
	}
	for _, unit := range vigilCases {
		if !isVigilService(unit) {
			t.Errorf("isVigilService(%q) = false, want true", unit)
		}
		if !isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = false, want true", unit)
		}
	}

	sshTemplateCases := []string{
		"sshd@1-10.0.0.1:22-10.0.0.2:54321.service",
		"sshd@inst",
		"SSHD@Conn1.service",
		"sshd@.service",
		"sshd@custom.socket",
		"ssh@1-192.0.2.1:22-198.51.100.2:41234.service",
		"ssh@inst",
		"SSH@Conn2.service",
		"ssh@.socket",
	}
	for _, unit := range sshTemplateCases {
		if !isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = false, want true", unit)
		}
		if isVigilService(unit) {
			t.Errorf("isVigilService(%q) = true, want false", unit)
		}
	}

	nonProtectedCases := []string{
		"vigil-exporter.service",
		"vigilant@1.service",
		"ssh-agent.service",
		"sshd-exporter.service",
		"nginx@worker1.service",
	}
	for _, unit := range nonProtectedCases {
		if isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = true, want false", unit)
		}
		if isVigilService(unit) {
			t.Errorf("isVigilService(%q) = true, want false", unit)
		}
	}

	// 2. End-to-end Guard.CheckAction("systemd_action", ...) rejects:
	//    - restart/stop/disable/mask on vigil@*
	//    - stop/disable/mask on sshd@* and ssh@*
	//    - alias resolution mapping a benign-looking unit name to a template instance.
	g := NewGuard(config.DefaultConfig())
	g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		if unit == "alias-to-vigil.service" {
			return "vigil@prod.service", []string{"vigil@prod.service", "alias-to-vigil.service"}, nil
		}
		if unit == "alias-to-sshd.service" {
			return "sshd@1-10.0.0.1:22.service", []string{"sshd@1-10.0.0.1:22.service", "alias-to-sshd.service"}, nil
		}
		return unit, []string{unit}, nil
	})

	blockedActions := []struct {
		op   string
		unit string
	}{
		{"restart", "vigil@prod.service"},
		{"restart", "VIGIL@edge1.service"},
		{"stop", "vigil@prod.service"},
		{"disable", "vigil@prod.service"},
		{"mask", "vigil@prod.service"},
		{"restart", "alias-to-vigil.service"},
		{"stop", "alias-to-vigil.service"},
		{"stop", "sshd@1-10.0.0.1:22-10.0.0.2:50000.service"},
		{"disable", "SSHD@custom.service"},
		{"mask", "sshd@custom.socket"},
		{"stop", "ssh@1-10.0.0.1:22-10.0.0.2:50001.service"},
		{"disable", "SSH@custom.service"},
		{"stop", "alias-to-sshd.service"},
	}
	for _, tc := range blockedActions {
		err := g.CheckAction("systemd_action", tc.unit, map[string]any{"op": tc.op, "unit": tc.unit})
		if !errors.Is(err, ErrAntiLockout) {
			t.Errorf("CheckAction(systemd_action, op=%q, unit=%q) = %v, want ErrAntiLockout", tc.op, tc.unit, err)
		}
	}

	// Non-protected template instance remains allowed.
	if err := g.CheckAction("systemd_action", "nginx@worker1.service", map[string]any{"op": "restart", "unit": "nginx@worker1.service"}); err != nil {
		t.Errorf("expected non-protected template nginx@worker1.service restart allowed, got %v", err)
	}
}

func TestGuardProtectsSplitVigilServices(t *testing.T) {
	g := NewGuard(config.DefaultConfig())
	g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		switch unit {
		case "alias-execd.service":
			return "vigil-execd.service", []string{"vigil-execd.service", "alias-execd.service"}, nil
		case "alias-agent.service":
			return "vigil-agent.service", []string{"vigil-agent.service", "alias-agent.service"}, nil
		case "alias-hub.service":
			return "vigil-hub.service", []string{"vigil-hub.service", "alias-hub.service"}, nil
		default:
			return unit, []string{unit}, nil
		}
	})

	units := []string{
		"vigil-execd",
		"vigil-execd.service",
		"vigil-execd@node1.service",
		"vigil-agent",
		"vigil-agent.service",
		"vigil-agent@node1.service",
		"vigil-hub",
		"vigil-hub.service",
		"vigil-hub@main.service",
		"alias-execd.service",
		"alias-agent.service",
		"alias-hub.service",
	}
	ops := []string{"stop", "disable", "mask", "restart"}

	for _, unit := range units {
		for _, op := range ops {
			err := g.CheckAction("systemd_action", unit, map[string]any{"op": op, "unit": unit})
			if !errors.Is(err, ErrAntiLockout) {
				t.Errorf("CheckAction(systemd_action, op=%q, unit=%q) = %v, want ErrAntiLockout", op, unit, err)
			}
		}
	}

	// Unrelated vigil-* exporter service remains manageable.
	if err := g.CheckAction("systemd_action", "vigil-exporter.service", map[string]any{"op": "restart", "unit": "vigil-exporter.service"}); err != nil {
		t.Errorf("expected unrelated vigil-exporter.service restart allowed, got %v", err)
	}
}
