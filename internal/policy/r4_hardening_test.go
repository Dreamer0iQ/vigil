package policy

import (
	"context"
	"errors"
	"fmt"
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

func TestJournalRunReverterBoundedTimeout(t *testing.T) {
	ctx := context.Background() // Intentionally no deadline (matches daemon sweep ctx).
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetReverterTimeout(80 * time.Millisecond)
	defer j.Close()

	j.RegisterReverter("hung_action", func(rctx context.Context, _ core.ActionRecord) error {
		if _, hasDeadline := rctx.Deadline(); !hasDeadline {
			return errors.New("expected bounded deadline on reverter ctx")
		}
		<-rctx.Done()
		return rctx.Err()
	})

	// 1. UndoAction must cancel a hung reverter within reverterTimeout and release actionLock.
	rec1, err := j.RecordAndArm(ctx, "inc-1", "node-1", "hung_action", "t1", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, undoErr := j.UndoAction(ctx, rec1.ID)
	if !errors.Is(undoErr, context.DeadlineExceeded) {
		t.Fatalf("UndoAction err = %v, want context.DeadlineExceeded", undoErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("UndoAction did not respect bounded reverter timeout")
	}
	if mu := j.getActionLock(rec1.ID); !mu.TryLock() {
		t.Fatal("actionLock still held after UndoAction reverter timeout")
	} else {
		mu.Unlock()
	}

	// 2. RevertExpiredDeadman must also bound hung reverters and continue cleanly.
	expiredAt := time.Now().UTC().Add(-1 * time.Minute)
	rec2 := &core.ActionRecord{
		ID:               "act-hung-dm",
		NodeID:           "node-1",
		ActionType:       "hung_action",
		Target:           "t2",
		Status:           core.ActionStatusApplied,
		DeadmanExpiresAt: &expiredAt,
		CreatedAt:        time.Now().UTC().Add(-10 * time.Minute),
	}
	if err := st.SaveAction(ctx, rec2); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	reverted, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman: %v", err)
	}
	if reverted != 0 {
		t.Fatalf("reverted = %d, want 0 for timed-out reverter", reverted)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("RevertExpiredDeadman did not bound hung reverter")
	}
	updated, err := st.GetAction(ctx, rec2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != core.ActionStatusFailed {
		t.Fatalf("timed-out deadman action status = %q, want %q", updated.Status, core.ActionStatusFailed)
	}
}

func TestRedactorBasicAuthTruncatedPEMAndPaddedBase64(t *testing.T) {
	r := NewRedactor()

	// 1. Authorization: Basic <credentials> alongside Bearer.
	basicIn := "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ= and Authorization: Bearer eyTokValue123456"
	basicOut, basicFindings := r.Redact(basicIn)
	if strings.Contains(basicOut, "YWRtaW46c3VwZXJzZWNyZXQ=") {
		t.Fatalf("Authorization Basic credentials were NOT redacted: %q", basicOut)
	}
	if strings.Contains(basicOut, "eyTokValue123456") {
		t.Fatalf("Authorization Bearer token was NOT redacted: %q", basicOut)
	}
	if !strings.Contains(basicOut, "Authorization: Basic [REDACTED:basic_auth:") {
		t.Fatalf("expected basic_auth redaction placeholder, got %q", basicOut)
	}
	if len(basicFindings) < 2 {
		t.Fatalf("expected >= 2 findings, got %+v", basicFindings)
	}

	// 2. Truncated PEM private-key blocks without closing -----END marker.
	truncPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF\nMIIEowIBAAKCAQ\n2026-12-20 INFO safe trailing log line"
	pemOut, pemFindings := r.Redact(truncPEM)
	if strings.Contains(pemOut, "BEGIN RSA PRIVATE KEY") || strings.Contains(pemOut, "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn") {
		t.Fatalf("truncated PEM private key was NOT redacted: %q", pemOut)
	}
	if !strings.Contains(pemOut, "[REDACTED:pem_key:") {
		t.Fatalf("expected pem_key redaction placeholder, got %q", pemOut)
	}
	if !strings.Contains(pemOut, "2026-12-20 INFO safe trailing log line") {
		t.Fatalf("truncated PEM regex consumed unrelated trailing log line: %q", pemOut)
	}
	if len(pemFindings) == 0 {
		t.Fatalf("expected finding for truncated PEM block")
	}

	// JSON-embedded truncated PEM keeps JSON quote intact.
	jsonTrunc := `{"key":"-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI1234567890abcdef"}`
	jsonOut, _ := r.Redact(jsonTrunc)
	if strings.Contains(jsonOut, "BEGIN EC PRIVATE KEY") || strings.Contains(jsonOut, "MHcCAQEEI1234567890abcdef") {
		t.Fatalf("JSON-embedded truncated PEM was NOT redacted: %q", jsonOut)
	}
	if !strings.HasSuffix(jsonOut, `"}`) {
		t.Fatalf("JSON-embedded truncated PEM corrupted closing quote: %q", jsonOut)
	}

	// 3. Padded base64 secrets (24-char with ==, 24-char with =, and 44-char with =):
	//    must redact entire secret INCLUDING trailing '=' / '==' padding.
	b64Cases := []string{
		"Ab3dEf7gHi9jKlMnOpQrSt==",
		"Ab3dEf7gHi9jKlMnOpQrStu=",
		"K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=",
	}
	for _, secret := range b64Cases {
		in := fmt.Sprintf("leaked value %q in log", secret)
		out, findings := r.Redact(in)
		if strings.Contains(out, secret) {
			t.Fatalf("padded base64 secret %q was NOT redacted: %q", secret, out)
		}
		if strings.Contains(out, "]=\"") || strings.Contains(out, "]==\"") {
			t.Fatalf("trailing base64 '=' padding leaked outside redaction placeholder for %q: %q", secret, out)
		}
		if len(findings) == 0 {
			t.Fatalf("expected finding for padded base64 secret %q", secret)
		}
	}

	// Ensure assignment '=' after a long key name is not swallowed when followed by a value.
	assignIn := `SomeLongMixedCaseKey1234="plain-value"`
	assignOut, _ := r.Redact(assignIn)
	if !strings.Contains(assignOut, `="plain-value"`) {
		t.Fatalf("assignment delimiter '=' was erroneously swallowed: %q", assignOut)
	}
}
