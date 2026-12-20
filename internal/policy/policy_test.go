package policy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestRedactorMasksSecretsAndPreservesHash8(t *testing.T) {
	openAIKey := "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	ghToken := "ghp_" + "1234567890abcdefghijklmnopQRSTUVWX"
	ghFine := "github_pat_" + "11ABCDEFG0123456789abcdef_GHIJKLMNOPQRSTUVWXYZ"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	tgToken := "123456789:" + "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\n-----END RSA PRIVATE KEY-----"
	dsn := "postgres://admin:SuperSecretPass123!@db.internal:5432/prod"
	highEnt := "x9K2mP7qR4tW8yB5vN3cF6jL1zH0dG4sQ"

	input := strings.Join([]string{
		"openai=" + openAIKey,
		"gh=" + ghToken,
		"gh2=" + ghFine,
		"aws=" + awsKey,
		"tg=" + tgToken,
		"jwt=" + jwt,
		"pem:\n" + pem,
		"dsn=" + dsn,
		"misc=" + highEnt,
		"safe=hello-world-status-ok",
	}, "\n")

	out, findings := Redact(input)
	if len(findings) < 8 {
		t.Fatalf("expected >= 8 findings, got %d (%+v)", len(findings), findings)
	}
	for _, secret := range []string{openAIKey, ghToken, ghFine, awsKey, tgToken, jwt, "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF", "SuperSecretPass123!", highEnt} {
		if strings.Contains(out, secret) {
			t.Fatalf("raw secret leaked in redacted output: %q\nfull output:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "[REDACTED:openai_key:"+SecretHash8(openAIKey)+"]") {
		t.Fatalf("expected hash8 placeholder for openai key, got:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED:github_token:"+SecretHash8(ghToken)+"]") {
		t.Fatalf("expected hash8 placeholder for github token")
	}
	if !strings.Contains(out, "[REDACTED:aws_key:"+SecretHash8(awsKey)+"]") {
		t.Fatalf("expected hash8 placeholder for aws key")
	}
	if !strings.Contains(out, "[REDACTED:telegram_token:"+SecretHash8(tgToken)+"]") {
		t.Fatalf("expected hash8 placeholder for telegram token")
	}
	if !strings.Contains(out, "[REDACTED:jwt:"+SecretHash8(jwt)+"]") {
		t.Fatalf("expected hash8 placeholder for jwt")
	}
	if !strings.Contains(out, "[REDACTED:pem_key:") {
		t.Fatalf("expected pem_key redaction")
	}
	if !strings.Contains(out, "postgres://admin:[REDACTED:dsn_password:"+SecretHash8("SuperSecretPass123!")+"]@db.internal:5432/prod") {
		t.Fatalf("expected DSN password-only redaction, got:\n%s", out)
	}
	if !strings.Contains(out, "safe=hello-world-status-ok") {
		t.Fatalf("expected benign text preserved")
	}
	if ent := ShannonEntropy(highEnt); ent < 4.1 {
		t.Fatalf("expected high entropy > 4.1, got %.2f", ent)
	}
}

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

func TestJournalSnapshotUndoAndConfirm(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reverted := ""
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		reverted = rec.Target
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.42",
		map[string]any{"op": "block_ip", "ip": "203.0.113.42"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.42"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	if rec.DeadmanExpiresAt == nil || rec.UndoExpiresAt == nil {
		t.Fatalf("expected DeadmanExpiresAt and UndoExpiresAt to be set")
	}
	snapPath := filepath.Join(j.SnapshotsDir(), rec.ID+".json")
	if _, err := os.Stat(snapPath); err != nil {
		t.Fatalf("expected snapshot file at %s: %v", snapPath, err)
	}

	undone, err := j.UndoAction(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if undone.Status != core.ActionStatusUndone || reverted != "203.0.113.42" {
		t.Fatalf("unexpected undo result: status=%s reverted=%q", undone.Status, reverted)
	}

	// Double-undo fails cleanly.
	if _, err := j.UndoAction(ctx, rec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable on double undo, got %v", err)
	}

	// Confirm disarms dead-man timer.
	rec2, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.43",
		map[string]any{"op": "block_ip"}, map[string]any{"op": "block_ip"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.ConfirmAction(ctx, rec2.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetAction(ctx, rec2.ID)
	if got.Status != core.ActionStatusConfirmed {
		t.Fatalf("expected confirmed status, got %s", got.Status)
	}

	// Path traversal ID must be rejected in UndoAction and ConfirmAction.
	if _, err := j.UndoAction(ctx, "../../etc/passwd"); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected traversal undo rejected, got %v", err)
	}
	if err := j.ConfirmAction(ctx, "../bad"); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected traversal confirm rejected, got %v", err)
	}
}

func TestRedactorBroadKVAndBearerAndGuardIPv6ULA(t *testing.T) {
	input := strings.Join([]string{
		"DB_PASS=mySecret99",
		"PGPASSWORD=pgPass1234",
		"REDIS_PASS=redisPass1",
		"API_SECRET=apiSec9876",
		"Authorization: Bearer eyShortTok12345",
	}, "\n")
	out, findings := Redact(input)
	if len(findings) < 5 {
		t.Fatalf("expected >= 5 findings, got %d: %+v\nout=%s", len(findings), findings, out)
	}
	for _, raw := range []string{"mySecret99", "pgPass1234", "redisPass1", "apiSec9876", "eyShortTok12345"} {
		if strings.Contains(out, raw) {
			t.Fatalf("secret %q leaked in output: %s", raw, out)
		}
	}

	g := NewGuard(config.DefaultConfig())
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("fd00::/64")} })
	if !g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 protected when WireGuard subnet fd00::/64 is assigned")
	}
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	if g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 not protected when WireGuard is inactive")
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

func TestJournalRemoteNodeStoreNilDeadmanAndUndo(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Simulate role: node where store == nil.
	j := NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	j.SetDeadmanDuration(35 * time.Millisecond)
	defer j.Close()

	revertedCh := make(chan core.ActionRecord, 4)
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revertedCh <- rec
		return nil
	})

	// 1. Unconfirmed network action MUST auto-revert via in-process dead-man timer even with store == nil!
	rec1, err := j.RecordAndArm(ctx, "inc-node-1", "edge-1", "firewall_action", "203.0.113.10",
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(1): %v", err)
	}
	// Verify disk file permissions are 0600 and full ActionRecord is persisted.
	filePath := filepath.Join(j.SnapshotsDir(), rec1.ID+".json")
	fi, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("stat action file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("journal file perm = %o, want 0600", perm)
	}

	select {
	case rev := <-revertedCh:
		if rev.ID != rec1.ID || rev.ActionType != "firewall_action" || rev.Target != "203.0.113.10" {
			t.Fatalf("unexpected auto-reverted record: %+v", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for store==nil Dead-Man auto-revert")
	}

	// Status on disk must now be auto_reverted, so UndoAction rejects double-revert.
	if _, err := j.UndoAction(ctx, rec1.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after auto-revert, got %v", err)
	}

	// 2. Confirmed action MUST update disk status and MUST NOT auto-revert!
	rec2, err := j.RecordAndArm(ctx, "inc-node-2", "edge-1", "firewall_action", "203.0.113.20",
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(2): %v", err)
	}
	if err := j.ConfirmAction(ctx, rec2.ID); err != nil {
		t.Fatalf("ConfirmAction(2): %v", err)
	}
	select {
	case rev := <-revertedCh:
		t.Fatalf("confirmed action %s was unexpectedly auto-reverted: %+v", rec2.ID, rev)
	case <-time.After(100 * time.Millisecond):
	}

	// 3. UndoAction round-trip from a brand-new Journal process (simulating `vigil undo <id>` on remote node).
	rec3, err := j.RecordAndArm(ctx, "inc-node-3", "edge-1", "firewall_action", "203.0.113.30",
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(3): %v", err)
	}

	cliJournal := NewJournal(tmp, nil, 5)
	cliJournal.SetUseSystemdRun(false)
	defer cliJournal.Close()
	var cliReverted core.ActionRecord
	cliJournal.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		cliReverted = rec
		return nil
	})
	undone, err := cliJournal.UndoAction(ctx, rec3.ID)
	if err != nil {
		t.Fatalf("CLI UndoAction(store==nil): %v", err)
	}
	if undone.Status != core.ActionStatusUndone || cliReverted.ActionType != "firewall_action" || cliReverted.Target != "203.0.113.30" {
		t.Fatalf("unexpected CLI undo result: status=%s reverted=%+v", undone.Status, cliReverted)
	}
	if _, err := cliJournal.UndoAction(ctx, rec3.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected double undo rejected on disk journal, got %v", err)
	}

	// 4. Startup RevertExpiredDeadman sweeps expired disk-only actions when store == nil.
	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	j4 := NewJournal(t.TempDir(), nil, 5)
	j4.SetUseSystemdRun(false)
	j4.SetDeadmanDuration(5 * time.Minute)
	j4.SetNowFunc(func() time.Time { return baseNow })
	defer j4.Close()

	recExp, err := j4.RecordAndArm(ctx, "inc-exp", "edge-1", "firewall_action", "203.0.113.40",
		map[string]any{"op": "block_ip", "ip": "203.0.113.40"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.40"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	j4.Close() // simulate process crash before timer fired

	j4Restart := NewJournal(j4.dataDir, nil, 5)
	j4Restart.SetUseSystemdRun(false)
	j4Restart.SetNowFunc(func() time.Time { return baseNow.Add(10 * time.Minute) })
	defer j4Restart.Close()
	var sweepTarget string
	j4Restart.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		sweepTarget = rec.Target
		return nil
	})
	count, err := j4Restart.RevertExpiredDeadman(ctx)
	if err != nil || count != 1 || sweepTarget != "203.0.113.40" {
		t.Fatalf("RevertExpiredDeadman(store==nil) = (%d, %v, target=%q), want (1, nil, 203.0.113.40)", count, err, sweepTarget)
	}
	if _, err := j4Restart.UndoAction(ctx, recExp.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after startup sweep, got %v", err)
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

func TestRedactorBase64WithSlashesVsFilesystemPaths(t *testing.T) {
	b64Secret1 := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	b64Secret2 := "AbCdEf12/GhIjKl34/MnOpQr56/StUvWx78+90zQ"
	absPath := "/var/log/MyApp2026/Service_A1b2C3d4E5f6G7h8"
	customAbsPath := "/custom/Path_A1b2/Sub_C3d4/File_E5f6G7h8I9j0"
	relDotPath := "./rel/Path_A1b2/Sub_C3d4/File_E5f6G7h8I9j0"
	relVarPath := "var/lib/MyApp2026/Cache_A1b2C3d4E5f6G7h8"

	input := strings.Join([]string{
		"key1 " + b64Secret1,
		"key2 " + b64Secret2,
		"path1 " + absPath,
		"path2 " + customAbsPath,
		"path3 " + relDotPath,
		"path4 " + relVarPath,
	}, "\n")

	out, _ := Redact(input)

	for _, sec := range []string{b64Secret1, b64Secret2} {
		if strings.Contains(out, sec) {
			t.Fatalf("base64 secret with slashes %q leaked in redacted output:\n%s", sec, out)
		}
	}
	for _, p := range []string{absPath, customAbsPath, relDotPath, relVarPath} {
		if !strings.Contains(out, p) {
			t.Fatalf("legitimate filesystem path %q was falsely redacted:\n%s", p, out)
		}
	}
}

func TestRedactorJSONQuotedKeysAndHex256Secrets(t *testing.T) {
	hexSecret1 := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	hexSecret2 := "4a7d1ed414474e4033ac29ccb8653d9b2c1743a391305fbf367cf894946854f9"
	hexSafeFP := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	hexSafePrev := "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730"

	input := strings.Join([]string{
		`{"password": "MySecret123!", "api_key": "abc987654321"}`,
		`'client_secret': 'JsonSingleQuoteSecret1'`,
		`{"hmac_key": "` + hexSecret1 + `"}`,
		`CUSTOM_KEY=` + hexSecret2,
		`hub_fp=SHA256:` + hexSafeFP,
		`image=ghcr.io/vigil/app@sha256:` + hexSafeFP,
		`{"binary_sha256": "` + hexSafeFP + `", "prev_hash": "` + hexSafePrev + `", "hub_tls_cert_fp": "SHA256:` + hexSafeFP + `"}`,
	}, "\n")

	out, _ := Redact(input)

	for _, leaked := range []string{"MySecret123!", "abc987654321", "JsonSingleQuoteSecret1", hexSecret1, hexSecret2} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", leaked, out)
		}
	}
	if !strings.Contains(out, `"password": "[REDACTED:kv_secret:`) {
		t.Fatalf("expected JSON password kv_secret placeholder, got:\n%s", out)
	}
	if !strings.Contains(out, `"api_key": "[REDACTED:kv_secret:`) {
		t.Fatalf("expected JSON api_key kv_secret placeholder, got:\n%s", out)
	}
	if !strings.Contains(out, "SHA256:"+hexSafeFP) {
		t.Fatalf("expected SHA256 fingerprint preserved, got:\n%s", out)
	}
	if !strings.Contains(out, "sha256:"+hexSafeFP) {
		t.Fatalf("expected lowercase sha256 digest preserved, got:\n%s", out)
	}
	if !strings.Contains(out, `"binary_sha256": "`+hexSafeFP+`"`) {
		t.Fatalf("expected binary_sha256 hash preserved, got:\n%s", out)
	}
	if !strings.Contains(out, `"prev_hash": "`+hexSafePrev+`"`) {
		t.Fatalf("expected prev_hash preserved, got:\n%s", out)
	}

	// Idempotency: redacting already-redacted output must not alter placeholders.
	out2, findings2 := Redact(out)
	if out2 != out || len(findings2) != 0 {
		t.Fatalf("redaction was not idempotent: findings=%+v\nout2=%s", findings2, out2)
	}
}

func TestJournalConcurrentRevertSerialization(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	j := NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	j.SetDeadmanDuration(15 * time.Millisecond)
	defer j.Close()

	var revertCalls int64
	reverterEntered := make(chan struct{}, 4)
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		revertCalls++
		select {
		case reverterEntered <- struct{}{}:
		default:
		}
		time.Sleep(25 * time.Millisecond)
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-race", "edge-1", "firewall_action", "203.0.113.99",
		map[string]any{"op": "block_ip", "ip": "203.0.113.99"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.99"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Wait until autoRevertIfUnconfirmed enters the slow reverter, then race UndoAction, ConfirmAction,
	// and RevertExpiredDeadman concurrently against it.
	select {
	case <-reverterEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auto-revert to start")
	}

	errCh := make(chan error, 4)
	go func() {
		_, uErr := j.UndoAction(ctx, rec.ID)
		errCh <- uErr
	}()
	go func() {
		errCh <- j.ConfirmAction(ctx, rec.ID)
	}()
	go func() {
		_, sErr := j.RevertExpiredDeadman(ctx)
		errCh <- sErr
	}()

	uErr := <-errCh
	cErr := <-errCh
	sErr := <-errCh
	_ = uErr
	_ = cErr
	_ = sErr

	// After all concurrent callers finish, reverter MUST have executed strictly once.
	if revertCalls != 1 {
		t.Fatalf("expected reverter to execute exactly once under concurrent race, got %d", revertCalls)
	}
	if _, err := j.UndoAction(ctx, rec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after serialized revert, got %v", err)
	}
}
