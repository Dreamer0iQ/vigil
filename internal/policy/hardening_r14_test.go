package policy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestJournalMarkFailedNeverOverwritesTerminalStatus(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		return nil
	})

	// 1. Confirmed action cannot be overwritten by MarkFailed.
	recConf, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.10", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.ConfirmAction(ctx, recConf.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recConf.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking confirmed action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recConf.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed status overwritten to %q", got.Status)
	}

	// 2. Undone action cannot be overwritten by MarkFailed.
	recUndo, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.11", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, recUndo.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recUndo.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking undone action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recUndo.ID); got.Status != core.ActionStatusUndone {
		t.Fatalf("undone status overwritten to %q", got.Status)
	}

	// 3. Auto-reverted action cannot be overwritten by MarkFailed.
	recAuto, err := j.RecordAndArm(ctx, "inc-3", "node-1", "firewall_action", "203.0.113.12", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.DeadmanRevertAction(ctx, recAuto.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recAuto.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking auto_reverted action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recAuto.ID); got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("auto_reverted status overwritten to %q", got.Status)
	}

	// 4. Applied action CAN still be marked failed cleanly.
	recApp, err := j.RecordAndArm(ctx, "inc-4", "node-1", "firewall_action", "203.0.113.13", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recApp.ID); err != nil {
		t.Fatalf("MarkFailed on applied action failed: %v", err)
	}
	if got, _ := st.GetAction(ctx, recApp.ID); got.Status != core.ActionStatusFailed {
		t.Fatalf("applied status after MarkFailed = %q, want failed", got.Status)
	}
}

func TestJournalReverterRetryAndRetryableFailedUndo(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetReverterRetryConfig(3, 5*time.Millisecond)
	defer j.Close()

	var attempts atomic.Int32
	var failUntil atomic.Int32
	var returnNonUndoable atomic.Bool

	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		n := attempts.Add(1)
		if returnNonUndoable.Load() {
			return fmt.Errorf("%w: permanent", ErrActionNotUndoable)
		}
		if n <= failUntil.Load() {
			return errors.New("Another app is currently holding the xtables lock")
		}
		return nil
	})

	// 1. UndoAction retries transient lock errors and succeeds on attempt 3.
	attempts.Store(0)
	failUntil.Store(2)
	rec1, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.20", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	undone, err := j.UndoAction(ctx, rec1.ID)
	if err != nil {
		t.Fatalf("UndoAction should succeed on 3rd attempt, got err=%v", err)
	}
	if undone.Status != core.ActionStatusUndone || attempts.Load() != 3 {
		t.Fatalf("status=%q attempts=%d, want undone / 3", undone.Status, attempts.Load())
	}

	// 2. DeadmanRevertAction retries transient errors and succeeds on attempt 3.
	attempts.Store(0)
	failUntil.Store(2)
	rec2, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.21", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	dmRev, err := j.DeadmanRevertAction(ctx, rec2.ID)
	if err != nil {
		t.Fatalf("DeadmanRevertAction should succeed on 3rd attempt, got err=%v", err)
	}
	if dmRev.Status != core.ActionStatusAutoReverted || attempts.Load() != 3 {
		t.Fatalf("status=%q attempts=%d, want auto_reverted / 3", dmRev.Status, attempts.Load())
	}

	// 3. When all 3 UndoAction attempts fail, action stays retryable (ActionStatusApplied)
	//    and a subsequent manual UndoAction retry succeeds once lock clears!
	attempts.Store(0)
	failUntil.Store(10)
	rec3, err := j.RecordAndArm(ctx, "inc-3", "node-1", "firewall_action", "203.0.113.22", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, rec3.ID); err == nil {
		t.Fatal("expected UndoAction failure after 3 transient lock errors")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
	if got, _ := st.GetAction(ctx, rec3.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("failed UndoAction locked out status as %q, want applied", got.Status)
	}
	// Now lock clears: manual retry must succeed!
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec3.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction retry failed: rec=%+v err=%v", retried, err)
	}

	// 4. When DeadmanRevertAction fails all 3 attempts, status stays applied and manual UndoAction succeeds!
	attempts.Store(0)
	failUntil.Store(10)
	rec4, err := j.RecordAndArm(ctx, "inc-4", "node-1", "firewall_action", "203.0.113.23", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.DeadmanRevertAction(ctx, rec4.ID); err == nil {
		t.Fatal("expected DeadmanRevertAction error when all 3 retries fail")
	}
	if got, _ := st.GetAction(ctx, rec4.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("failed DeadmanRevertAction status = %q, want applied", got.Status)
	}
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec4.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction after failed DeadmanRevertAction failed: rec=%+v err=%v", retried, err)
	}

	// 5. RevertExpiredDeadman failing all 3 retries marks failed+undo_attempted so sweep stops spinning,
	//    while manual UndoAction retry STILL succeeds (unlike execution MarkFailed which remains rejected).
	attempts.Store(0)
	failUntil.Store(10)
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	j.SetNowFunc(func() time.Time { return curNow })
	rec5, err := j.RecordAndArm(ctx, "inc-5", "node-1", "firewall_action", "203.0.113.24", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	curNow = baseNow.Add(10 * time.Minute)
	if n, err := j.RevertExpiredDeadman(ctx); err != nil || n != 0 {
		t.Fatalf("RevertExpiredDeadman = (%d, %v), want (0, nil)", n, err)
	}
	if got, _ := st.GetAction(ctx, rec5.ID); got.Status != core.ActionStatusFailed {
		t.Fatalf("expected failed status after RevertExpiredDeadman exhausted retries, got %q", got.Status)
	}
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec5.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction after RevertExpiredDeadman failure should succeed via undo_attempted, got rec=%+v err=%v", retried, err)
	}

	// 6. ErrActionNotUndoable from reverter is NEVER retried (strictly 1 attempt).
	attempts.Store(0)
	returnNonUndoable.Store(true)
	rec6, err := j.RecordAndArm(ctx, "inc-6", "node-1", "firewall_action", "203.0.113.25", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, rec6.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("ErrActionNotUndoable was retried (%d attempts, want 1)", attempts.Load())
	}
}

func TestJournalActionLockSymlinkNoFollowFailClosed(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	var reverted atomic.Int32
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		reverted.Add(1)
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-lock", "node-1", "firewall_action", "203.0.113.30", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(t.TempDir(), "victim-file")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(j.SnapshotsDir(), "."+rec.ID+".lock")
	if err := os.Symlink(victim, lockPath); err != nil {
		t.Fatal(err)
	}

	if _, err := j.UndoAction(ctx, rec.ID); err == nil {
		t.Fatal("expected UndoAction to fail closed on symlink lock file")
	}
	if err := j.ConfirmAction(ctx, rec.ID); err == nil {
		t.Fatal("expected ConfirmAction to fail closed on symlink lock file")
	}
	if err := j.MarkFailed(ctx, rec.ID); err == nil {
		t.Fatal("expected MarkFailed to fail closed on symlink lock file")
	}
	if _, err := j.DeadmanRevertAction(ctx, rec.ID); err == nil {
		t.Fatal("expected DeadmanRevertAction to fail closed on symlink lock file")
	}
	if reverted.Load() != 0 {
		t.Fatalf("reverter executed %d times despite symlink lock failure", reverted.Load())
	}
	if got, _ := st.GetAction(ctx, rec.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("action status mutated to %q despite lock failure", got.Status)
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

func TestGuardNetworkParseSSHPortsDSNPortAndDockerFailClosed(t *testing.T) {
	// 1. ParseSSHPorts handles Port, ListenAddress host:port, and [ipv6]:port.
	sshdCfg := `
# Commented Port 9999
Port 2200
Port=2201
ListenAddress 0.0.0.0:2222
ListenAddress [::]:2223
ListenAddress [2001:db8::1]:2224
ListenAddress=10.0.0.5:2225
ListenAddress 0.0.0.0
ListenAddress ::
ListenAddress 2001:db8::2
`
	gotPorts := ParseSSHPorts(sshdCfg)
	wantPorts := map[int]bool{2200: true, 2201: true, 2222: true, 2223: true, 2224: true, 2225: true}
	if len(gotPorts) != len(wantPorts) {
		t.Fatalf("ParseSSHPorts = %v, want %v", gotPorts, wantPorts)
	}
	for _, p := range gotPorts {
		if !wantPorts[p] {
			t.Fatalf("unexpected SSH port %d in %v", p, gotPorts)
		}
	}

	// 2. parseDSNPort handles URL, URL query, and libpq key=value port=...
	dsnCases := []struct {
		dsn  string
		want int
	}{
		{"postgres://vigil:secret@127.0.0.1:5433/vigil", 5433},
		{"postgres://vigil:secret@127.0.0.1/vigil?port=5434", 5434},
		{"host=127.0.0.1 port=5435 user=vigil dbname=vigil sslmode=disable", 5435},
		{"password='my port=9999 pass' port='5436' host=localhost", 5436},
		{`host=localhost port="5437" dbname=vigil`, 5437},
		{"host=localhost dbname=vigil", 0},
	}
	for _, tc := range dsnCases {
		if got := parseDSNPort(tc.dsn); got != tc.want {
			t.Fatalf("parseDSNPort(%q) = %d, want %d", tc.dsn, got, tc.want)
		}
	}

	// 3. IsProtectedDockerTarget catches 1-5 char hex prefixes of selfCID, and checkDockerTarget fails closed on inspect errors!
	selfCID := "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff"
	for _, shortHex := range []string{"a", "a1", "a1b", "a1b2", "a1b2c"} {
		if !IsHexContainerID(shortHex) {
			t.Fatalf("IsHexContainerID(%q) = false, want true", shortHex)
		}
		if !IsProtectedDockerTarget(shortHex, selfCID) {
			t.Fatalf("IsProtectedDockerTarget(%q, selfCID) = false, want true", shortHex)
		}
	}

	g := NewGuard(config.DefaultConfig())
	g.SetSelfCgroupFunc(func() string { return "" })
	g.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		return "", "", "", errors.New("docker daemon timeout")
	})
	for _, target := range []string{"f3", "dead", "alias-for-vigil", "ordinary-name"} {
		if err := g.CheckAction("docker_action", target, map[string]any{"op": "stop", "container": target}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected fail-closed ErrAntiLockout on docker inspect error for %q, got %v", target, err)
		}
	}
}

func TestRedactorRedisTokenApiKeyCookieCSRFFlagAndLongQuoted(t *testing.T) {
	r := NewRedactor()

	// 1. Password-only redis://:pass@ DSN
	redisIn := "REDIS_URL=redis://:MyRedisPass99!@127.0.0.1:6379/0 rediss://:AnotherSecret88@cache.internal:6380"
	redisOut, _ := r.Redact(redisIn)
	if strings.Contains(redisOut, "MyRedisPass99!") || strings.Contains(redisOut, "AnotherSecret88") {
		t.Fatalf("redis password leaked: %s", redisOut)
	}
	if !strings.Contains(redisOut, "redis://:[REDACTED:dsn_password:"+SecretHash8("MyRedisPass99!")+"]@127.0.0.1:6379/0") {
		t.Fatalf("unexpected redis DSN redaction: %s", redisOut)
	}

	// 2. Authorization: Token / ApiKey and JSON Token / ApiKey
	authIn := strings.Join([]string{
		`Authorization: Token TokSecret9988`,
		`Authorization: ApiKey KeySecret7766`,
		`{"Authorization": "Token JsonAuthTok55"}`,
		`{"Authorization": "ApiKey JsonAuthKey44"}`,
		`{"Token": "JsonFieldTok1234", "ApiKey": "JsonFieldApiKey5678"}`,
	}, "\n")
	authOut, _ := r.Redact(authIn)
	for _, secret := range []string{"TokSecret9988", "KeySecret7766", "JsonAuthTok55", "JsonAuthKey44", "JsonFieldTok1234", "JsonFieldApiKey5678"} {
		if strings.Contains(authOut, secret) {
			t.Fatalf("auth secret %q leaked in:\n%s", secret, authOut)
		}
	}
	if authOut2, _ := r.Redact(authOut); authOut2 != authOut {
		t.Fatalf("auth redaction not idempotent:\n1: %s\n2: %s", authOut, authOut2)
	}

	// 3. Cookie / Set-Cookie / CSRF / CLI --password
	miscIn := strings.Join([]string{
		`Cookie: a=1; session=CookieSecret123456; theme=dark`,
		`Set-Cookie: sid=SetCookieSecret9876; HttpOnly; Secure`,
		`{"cookie": "sid=JsonCookieSecret555", "csrf": "CsrfSecretValue777"}`,
		`csrf=PlainCsrfSecret8888`,
		`mysql -u root --password CliPassword99 --host 127.0.0.1`,
		`app --password "spaced cli secret 42" --password --help`,
	}, "\n")
	miscOut, _ := r.Redact(miscIn)
	for _, secret := range []string{
		"CookieSecret123456",
		"SetCookieSecret9876",
		"JsonCookieSecret555",
		"CsrfSecretValue777",
		"PlainCsrfSecret8888",
		"CliPassword99",
		"spaced cli secret 42",
	} {
		if strings.Contains(miscOut, secret) {
			t.Fatalf("cookie/csrf/cli secret %q leaked in:\n%s", secret, miscOut)
		}
	}
	if !strings.Contains(miscOut, "--host 127.0.0.1") || !strings.Contains(miscOut, "--password --help") {
		t.Fatalf("benign CLI flags altered unexpectedly:\n%s", miscOut)
	}
	if miscOut2, _ := r.Redact(miscOut); miscOut2 != miscOut {
		t.Fatalf("cookie/csrf/cli redaction not idempotent:\n1: %s\n2: %s", miscOut, miscOut2)
	}

	// 4. Quoted values > 4096 bytes (closed, escaped JSON, and unclosed) must NOT leak trailing bytes!
	longVal := strings.Repeat("Ab9#", 1500) + "TAIL_SECRET_MARKER_6000"
	longClosed := fmt.Sprintf(`password="%s" status="preserved_ok"`, longVal)
	longClosedOut, _ := r.Redact(longClosed)
	if strings.Contains(longClosedOut, "TAIL_SECRET_MARKER_6000") || strings.Contains(longClosedOut, "Ab9#Ab9#") {
		t.Fatalf("closed >4096-byte quoted secret leaked tail:\n%.200s...%.200s", longClosedOut, longClosedOut[max(0, len(longClosedOut)-200):])
	}
	if !strings.Contains(longClosedOut, `status="preserved_ok"`) {
		t.Fatalf("neighbor field lost after >4096-byte quoted secret: %s", longClosedOut)
	}
	if out2, _ := r.Redact(longClosedOut); out2 != longClosedOut {
		t.Fatalf("closed >4096-byte redaction not idempotent")
	}

	longEsc := fmt.Sprintf(`{\"token\":\"%s\",\"ok\":\"yes\"}`, longVal)
	longEscOut, _ := r.Redact(longEsc)
	if strings.Contains(longEscOut, "TAIL_SECRET_MARKER_6000") {
		t.Fatalf("escaped JSON >4096-byte secret leaked tail")
	}
	if !strings.Contains(longEscOut, `\"ok\":\"yes\"`) {
		t.Fatalf("escaped JSON neighbor lost: %s", longEscOut)
	}

	longUnclosed := fmt.Sprintf("token=\"%s\nnext_line=safe", longVal)
	longUnclosedOut, _ := r.Redact(longUnclosed)
	if strings.Contains(longUnclosedOut, "TAIL_SECRET_MARKER_6000") {
		t.Fatalf("unclosed >4096-byte secret leaked tail")
	}
	if !strings.Contains(longUnclosedOut, "\nnext_line=safe") {
		t.Fatalf("next line lost after unclosed >4096-byte secret: %s", longUnclosedOut)
	}
}
