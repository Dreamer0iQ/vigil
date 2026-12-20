package policy

import (
	"context"
	"errors"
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
	g.SetWireGuardActiveFunc(func() bool { return true })

	// Loopback, Tailscale, active SSH, active WG private mgmt must never be bannable.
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
	// Synthetic process tree: 500 (sshd) -> 501 (bash on pts/0) -> 502 (vim on pts/0)
	mkProc := func(pid, ppid int, name, tty, env string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "status"), []byte("Name:\t"+name+"\nPPid:\t"+strconv.Itoa(ppid)+"\n"), 0o644)
		if tty != "" {
			_ = os.WriteFile(filepath.Join(d, "tty"), []byte(tty), 0o644)
		}
		if env != "" {
			_ = os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644)
		}
	}
	mkProc(500, 1, "sshd", "", "SSH_CONNECTION=203.0.113.55 55555 10.0.0.1 22\x00")
	mkProc(501, 500, "bash", "pts/0", "")
	mkProc(502, 501, "python3", "pts/0", "")
	// Non-interactive daemon without sshd lineage or PTY.
	mkProc(600, 1, "miner", "", "")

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
	g.SetWireGuardActiveFunc(func() bool { return true })
	if !g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 protected when WireGuard is active")
	}
	g.SetWireGuardActiveFunc(func() bool { return false })
	if g.IsOwnerIP("fd00::42") {
		t.Fatalf("expected IPv6 ULA fd00::42 not protected when WireGuard is inactive")
	}
}
