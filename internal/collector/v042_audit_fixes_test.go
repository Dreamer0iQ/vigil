package collector

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

// --- High #2: Strict SSH failure regexes (anti-spoof) + stale auth.log (>1h) journald fallback ---

func TestV042High2SSHFailedStrictRegexAntiSpoofAndStaleAuthFallback(t *testing.T) {
	t.Run("extractSSHFailedIP_adversarial_anti_spoof", func(t *testing.T) {
		cases := []struct {
			name   string
			line   string
			wantIP string
			wantOK bool
		}{
			{
				name:   "pam_unix_user_contains_spoofed_from_and_rhost",
				line:   `Dec 25 10:00:01 vps sshd[1001]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5 user=admin from 8.8.8.8 rhost=1.1.1.1`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "pam_unix_sshd_session_user_contains_spoofed_rhost",
				line:   `2026-12-25T10:00:01+0000 vps sshd-session[1002]: pam_unix(sshd-session:auth): authentication failure; logname= uid=0 rhost=2001:db8::42  user=root rhost=1.1.1.1`,
				wantIP: "2001:db8::42",
				wantOK: true,
			},
			{
				name:   "pam_unix_empty_rhost_must_not_capture_from_user",
				line:   `Dec 25 10:00:01 vps sshd[1003]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=  user=admin rhost=1.1.1.1`,
				wantIP: "",
				wantOK: false,
			},
			{
				name:   "failed_password_quoted_from_in_invalid_user",
				line:   `Dec 25 10:00:02 vps sshd[1004]: Failed password for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_password_full_spoofed_from_port_ssh2_in_user",
				line:   `Dec 25 10:00:03 vps sshd[1005]: Failed password for invalid user foo from 8.8.8.8 port 9999 ssh2 from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_publickey_spoofed_user_and_key_tail",
				line:   `Dec 25 10:00:04 vps sshd-session[1006]: Failed publickey for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2: ED25519 SHA256:badkey`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_publickey_cert_id_with_from_must_not_hijack",
				line:   `Dec 25 10:00:05 vps sshd[1007]: Failed publickey for root from 203.0.113.5 port 44444 ssh2: RSA-CERT SHA256:abc ID from 8.8.8.8 port 1234`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "failed_keyboard_interactive_pam",
				line:   `Dec 25 10:00:06 vps sshd[1008]: Failed keyboard-interactive/pam for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "invalid_user_with_spoofed_from_and_port",
				line:   `Dec 25 10:00:07 vps sshd[1009]: Invalid user foo from 8.8.8.8 port 1111 from 203.0.113.5 port 44444`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "invalid_user_without_port",
				line:   `Dec 25 10:00:08 vps sshd[1010]: Invalid user bob from 203.0.113.5`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "connection_closed_authenticating_user_preauth",
				line:   `Dec 25 10:00:09 vps sshd[1011]: Connection closed by authenticating user root 203.0.113.5 port 44444 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "connection_closed_invalid_user_spoofed_preauth",
				line:   `Dec 25 10:00:10 vps sshd[1012]: Connection closed by invalid user "8.8.8.8 port 9999 [preauth]" 203.0.113.5 port 44444 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "max_auth_attempts_exceeded_spoofed_user",
				line:   `Dec 25 10:00:11 vps sshd[1013]: error: maximum authentication attempts exceeded for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2 [preauth]`,
				wantIP: "203.0.113.5",
				wantOK: true,
			},
			{
				name:   "trailing_garbage_after_ssh2_rejected_for_password",
				line:   `Dec 25 10:00:12 vps sshd[1014]: Failed password for root from 203.0.113.5 port 44444 ssh2 trailing from 8.8.8.8 port 9999`,
				wantIP: "",
				wantOK: false,
			},
			{
				name:   "unanchored_non_sshd_process_rejected",
				line:   `Dec 25 10:00:13 vps sudo[1015]: Failed password for root from 8.8.8.8 port 44444 ssh2`,
				wantIP: "",
				wantOK: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotIP, gotOK := extractSSHFailedIP(tc.line)
				if gotOK != tc.wantOK || gotIP != tc.wantIP {
					t.Fatalf("extractSSHFailedIP(%q) = (%q, %v), want (%q, %v)", tc.line, gotIP, gotOK, tc.wantIP, tc.wantOK)
				}
			})
		}

		// End-to-end AnalyzeSSHLogLines: 203.0.113.5 reaches threshold; 8.8.8.8 and 1.1.1.1 MUST NEVER be blamed.
		dc := NewDDOSLogsCollector("node-ssh-v042", time.Minute, nil, nil, nil)
		dc.sshFailThreshold = 4
		lines := []string{
			`Dec 25 10:00:01 vps sshd[1001]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5 user=admin from 8.8.8.8 rhost=1.1.1.1`,
			`Dec 25 10:00:02 vps sshd[1002]: Failed password for invalid user "from 8.8.8.8" from 203.0.113.5 port 44444 ssh2`,
			`Dec 25 10:00:03 vps sshd[1003]: Connection closed by invalid user "from 8.8.8.8" 203.0.113.5 port 44445 [preauth]`,
			`Dec 25 10:00:04 vps sshd[1004]: error: maximum authentication attempts exceeded for invalid user "from 8.8.8.8" from 203.0.113.5 port 44446 ssh2 [preauth]`,
		}
		sigs, _ := dc.AnalyzeSSHLogLines(lines, time.Date(2026, 12, 25, 10, 1, 0, 0, time.UTC))
		if len(sigs) != 1 || sigs[0].Fingerprint != "ssh_brute:node-ssh-v042:203.0.113.5" {
			t.Fatalf("expected single ssh_brute for 203.0.113.5 (never 8.8.8.8 or 1.1.1.1), got %+v", sigs)
		}
	})

	t.Run("authFileActive_stale_over_1h_allows_journald_fallback", func(t *testing.T) {
		dir := t.TempDir()
		stalePath := filepath.Join(dir, "auth.log")
		if err := os.WriteFile(stalePath, []byte("old entry\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 2 hours old (>1h stale threshold, <24h old threshold!) -> MUST trigger journald fallback.
		staleTS := time.Now().Add(-2 * time.Hour)
		if err := os.Chtimes(stalePath, staleTS, staleTS); err != nil {
			t.Fatal(err)
		}

		dc := NewDDOSLogsCollector("node-stale-1h", time.Minute, nil, []string{stalePath}, []string{filepath.Join(dir, "no-access.log")})
		dc.procRoot = t.TempDir()
		journalCalled := false
		dc.SetJournaldCommand(func(ctx context.Context) ([]byte, error) {
			journalCalled = true
			return []byte("2026-12-25T10:05:00+0000 vps sshd[222]: Accepted password for root from 203.0.113.77 port 50000 ssh2\n"), nil
		})

		sigs, err := dc.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !journalCalled {
			t.Fatalf("expected journald fallback when auth.log mtime is 2h old (>1h)")
		}
		if len(sigs) != 1 || !strings.Contains(sigs[0].Fingerprint, "203.0.113.77") {
			t.Fatalf("expected login signal from journald fallback, got %+v", sigs)
		}

		// Fresh auth.log (mtime 30m ago <= 1h) -> MUST NOT trigger duplicate journald fallback.
		freshPath := filepath.Join(dir, "fresh-auth.log")
		if err := os.WriteFile(freshPath, []byte("recent entry\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		freshTS := time.Now().Add(-30 * time.Minute)
		if err := os.Chtimes(freshPath, freshTS, freshTS); err != nil {
			t.Fatal(err)
		}
		dcFresh := NewDDOSLogsCollector("node-fresh-30m", time.Minute, nil, []string{freshPath}, []string{filepath.Join(dir, "no-access.log")})
		dcFresh.procRoot = t.TempDir()
		freshJournalCalled := false
		dcFresh.SetJournaldCommand(func(ctx context.Context) ([]byte, error) {
			freshJournalCalled = true
			return nil, nil
		})
		if _, err := dcFresh.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if freshJournalCalled {
			t.Fatalf("expected NO journald fallback when auth.log is fresh (30m <= 1h)")
		}
	})
}

// --- High #12: AuditPersistence symlink, deletion, >256 KiB full hash, new paths & schema v3 ---

func TestV042High12AuditPersistenceSymlinkDeletionFullHashAndSchemaV3(t *testing.T) {
	t.Run("default_paths_and_schema_v3", func(t *testing.T) {
		if currentPersistenceBaselineSchema != "v3" {
			t.Fatalf("currentPersistenceBaselineSchema = %q, want v3", currentPersistenceBaselineSchema)
		}
		_, globs := defaultPersistencePaths()
		for _, want := range []string{
			"/etc/init.d/*",
			"/etc/modules-load.d/*",
			"/etc/modprobe.d/*",
			"/etc/network/if-up.d/*",
			"/etc/apt/apt.conf.d/*",
		} {
			if !slices.Contains(globs, want) {
				t.Errorf("defaultPersistencePaths globs missing %q", want)
			}
		}
	})

	t.Run("symlink_swap_new_symlink_deletion_and_over_256k_full_hash", func(t *testing.T) {
		dir := t.TempDir()
		targetDir := t.TempDir()
		procEmpty := t.TempDir()
		noPasswd := filepath.Join(t.TempDir(), "no-passwd")

		cronFile := filepath.Join(dir, "job.cron")
		bigFile := filepath.Join(dir, "padded.conf")
		deleteMe := filepath.Join(dir, "delete_me.conf")

		if err := os.WriteFile(cronFile, []byte("0 * * * * root /bin/true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// 400 KiB file: payload at byte 350,000 is far beyond the old 256 KiB prefix cap!
		bigContent := bytes.Repeat([]byte("# benign padding line for persistence test\n"), 9500) // ~408 KiB
		if err := os.WriteFile(bigFile, bigContent, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(deleteMe, []byte("keep=1\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		evilTarget := filepath.Join(targetDir, "evil.sh")
		_ = os.WriteFile(evilTarget, []byte("#!/bin/sh\nid\n"), 0o755)
		evilTarget2 := filepath.Join(targetDir, "evil2.sh")
		_ = os.WriteFile(evilTarget2, []byte("#!/bin/sh\nwhoami\n"), 0o755)

		ic := NewIntrusionCollector("node-p12", time.Minute, nil, nil, nil)
		ic.procRoot = procEmpty
		ic.passwdPath = noPasswd
		ic.persistenceGlobs = []string{filepath.Join(dir, "*")}

		// Pass 1: initial baseline -> 0 findings.
		if fs := ic.AuditPersistence(); len(fs) != 0 {
			t.Fatalf("expected 0 findings on initial baseline, got %+v", fs)
		}

		// Attack 1: replace baselined regular file with symlink!
		if err := os.Remove(cronFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(evilTarget, cronFile); err != nil {
			t.Fatal(err)
		}
		// Attack 2: drop a brand-new symlink into watched persistence directory!
		newSym := filepath.Join(dir, "backdoor.service")
		if err := os.Symlink(evilTarget, newSym); err != nil {
			t.Fatal(err)
		}
		// Attack 3: delete a baselined persistence file!
		if err := os.Remove(deleteMe); err != nil {
			t.Fatal(err)
		}
		// Attack 4: modify ONLY bytes after 256 KiB (byte 350,000) in bigFile!
		tamperedBig := append([]byte(nil), bigContent...)
		copy(tamperedBig[350000:], []byte("EVIL_BACKDOOR_AFTER_256KIB"))
		if err := os.WriteFile(bigFile, tamperedBig, 0o644); err != nil {
			t.Fatal(err)
		}

		fs := ic.AuditPersistence()
		byKey := make(map[string]AuditFinding)
		for _, f := range fs {
			byKey[f.Rule+":"+f.File] = f
		}
		for _, want := range []string{
			"persistence_symlink:" + cronFile,
			"persistence_symlink:" + newSym,
			"persistence_deleted:" + deleteMe,
			"persistence_drift:" + bigFile,
		} {
			f, ok := byKey[want]
			if !ok {
				t.Errorf("missing expected finding %q; got %+v", want, fs)
				continue
			}
			if f.Severity != core.SeverityHigh {
				t.Errorf("finding %q severity = %s, want high", want, f.Severity)
			}
		}

		// Pass 3 (steady state): 0 findings once symlink/deletion/drift committed.
		if fsSteady := ic.AuditPersistence(); len(fsSteady) != 0 {
			t.Fatalf("expected 0 findings in steady state, got %+v", fsSteady)
		}

		// Attack 5: retarget existing symlink -> MUST alert persistence_symlink again!
		_ = os.Remove(newSym)
		if err := os.Symlink(evilTarget2, newSym); err != nil {
			t.Fatal(err)
		}
		fsRetarget := ic.AuditPersistence()
		if len(fsRetarget) != 1 || fsRetarget[0].Rule != "persistence_symlink" || fsRetarget[0].File != newSym {
			t.Fatalf("expected persistence_symlink on symlink retarget, got %+v", fsRetarget)
		}

		// Verify streaming hash reports truncation when file exceeds ceiling.
		_, truncated, err := hashRegularFileStreaming(bigFile, 1024)
		if err != nil || !truncated {
			t.Fatalf("expected truncated=true when file exceeds ceiling, got truncated=%v err=%v", truncated, err)
		}
	})

	t.Run("v2_to_v3_upgrade_silently_seeds_new_defaults_and_catches_deletion", func(t *testing.T) {
		dir := t.TempDir()
		procEmpty := t.TempDir()
		noPasswd := filepath.Join(t.TempDir(), "no-passwd")

		oldFile := filepath.Join(dir, "existing.conf")
		deletedOldFile := filepath.Join(dir, "vanished.conf")
		newOSDefault := filepath.Join(dir, "apt_99_default.conf")
		newOSSymlink := filepath.Join(dir, "modules.conf")

		_ = os.WriteFile(oldFile, []byte("ok\n"), 0o644)
		_ = os.WriteFile(newOSDefault, []byte("APT::Get::Automatic \"true\";\n"), 0o644)
		_ = os.Symlink("../modules", newOSSymlink)

		sum := sha256.Sum256([]byte("ok\n"))
		v2Map := map[string]string{
			persistenceBaselineSchemaKey: "v2",
			oldFile:                      hex.EncodeToString(sum[:])[:16],
			deletedOldFile:               "deadbeef12345678",
		}
		rawV2, _ := json.Marshal(v2Map)
		bs := &narrowMemBaselineStore{}
		_ = bs.SetBaseline(context.Background(), "persistence_hashes:node-v2-v3", string(rawV2))

		ic := NewIntrusionCollector("node-v2-v3", time.Minute, nil, nil, nil)
		ic.procRoot = procEmpty
		ic.passwdPath = noPasswd
		ic.persistenceGlobs = []string{filepath.Join(dir, "*")}
		ic.SetBaselineStore(bs)

		// Pass 1 (v2 -> v3 upgrade): silently seeds newOSDefault and newOSSymlink,
		// while STILL alerting persistence_deleted for vanished v2 file!
		f1 := ic.AuditPersistence()
		if len(f1) != 1 || f1[0].Rule != "persistence_deleted" || f1[0].File != deletedOldFile {
			t.Fatalf("expected ONLY persistence_deleted for vanished v2 path (0 false alarms for new v3 OS defaults), got %+v", f1)
		}

		// Verify persisted baseline upgraded to v3 and removed deletedOldFile.
		b, err := bs.GetBaseline(context.Background(), "persistence_hashes:node-v2-v3")
		if err != nil || b == nil {
			t.Fatalf("missing persisted v3 baseline: %v", err)
		}
		var saved map[string]string
		if err := json.Unmarshal([]byte(b.ValueJSON), &saved); err != nil {
			t.Fatal(err)
		}
		if saved[persistenceBaselineSchemaKey] != "v3" {
			t.Fatalf("expected schema v3 persisted, got %q", saved[persistenceBaselineSchemaKey])
		}
		if _, stillThere := saved[deletedOldFile]; stillThere {
			t.Fatalf("expected deleted path removed from persisted baseline")
		}
		if saved[newOSDefault] == "" || saved[newOSSymlink] == "" {
			t.Fatalf("expected new v3 paths seeded in baseline: %+v", saved)
		}
	})

	t.Run("delivery_confirmed_deletion_via_manager", func(t *testing.T) {
		dir := t.TempDir()
		fPath := filepath.Join(dir, "tracked.cron")
		_ = os.WriteFile(fPath, []byte("initial\n"), 0o644)

		ic := NewIntrusionCollector("node-del-mgr", time.Minute, nil, nil, nil)
		ic.procRoot = t.TempDir()
		ic.passwdPath = filepath.Join(dir, "no-passwd")
		ic.groupPath = filepath.Join(dir, "no-group")
		ic.envRoots = []string{filepath.Join(dir, "no-env")}
		ic.suidScanDirs = []string{filepath.Join(dir, "no-suid")}
		ic.watchLogPaths = nil
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		ic.persistenceGlobs = []string{filepath.Join(dir, "*")}

		filterPers := func(in []core.Signal) []core.Signal {
			var out []core.Signal
			for _, s := range in {
				if strings.HasPrefix(s.Fingerprint, "persistence:") {
					out = append(out, s)
				}
			}
			return out
		}

		mgr := NewManager(nil, nil, 10*time.Minute)
		mgr.Register(ic)
		if sigs := filterPers(mgr.CollectOnce(context.Background())); len(sigs) != 0 {
			t.Fatalf("expected 0 persistence signals on baseline pass, got %+v", sigs)
		}

		_ = os.Remove(fPath)
		allow := false
		mgr.SetSignalHandlerWithResult(func(_ context.Context, _ core.Signal) bool { return allow })
		if sigs := filterPers(mgr.CollectOnce(context.Background())); len(sigs) != 0 {
			t.Fatalf("expected 0 accepted when delivery rejected, got %+v", sigs)
		}

		// Once delivery succeeds, persistence_deleted MUST still fire with ForceImmediate=true!
		allow = true
		sigs := filterPers(mgr.CollectOnce(context.Background()))
		if len(sigs) != 1 || sigs[0].RawData["rule"] != "persistence_deleted" || !sigs[0].ForceImmediate {
			t.Fatalf("expected ForceImmediate persistence_deleted on retry, got %+v", sigs)
		}
		// Subsequent poll: committed deletion -> 0 alerts.
		if sigs2 := filterPers(mgr.CollectOnce(context.Background())); len(sigs2) != 0 {
			t.Fatalf("expected 0 persistence alerts after deletion committed, got %+v", sigs2)
		}
	})
}

// --- High #13: Log integrity fail-closed, full/middle-checkpoint scrub detection, and zstd/xz decompression ---

func TestV042High13LogIntegrityFailClosedMiddleScrubAndZstXzDecompress(t *testing.T) {
	ctx := context.Background()

	t.Run("verifyLogStateContinuity_fails_closed_on_open_error", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		data := []byte(strings.Repeat("Dec 25 10:00:00 host sshd[1]: Failed password\n", 100))
		if err := os.WriteFile(logPath, data, 0o644); err != nil {
			t.Fatal(err)
		}

		pH, pL, tOff, tH, tL, fH, fL, mids := snapshotLogHashes(logPath, int64(len(data)))
		prev := LogState{
			Path:           logPath,
			Size:           int64(len(data)),
			PrefixHash:     pH,
			PrefixLen:      pL,
			TailOffset:     tOff,
			TailHash:       tH,
			TailLen:        tL,
			FullHash:       fH,
			FullLen:        fL,
			MidCheckpoints: mids,
		}
		if !verifyLogStateContinuity(logPath, prev) {
			t.Fatal("expected valid regular log to pass verifyLogStateContinuity")
		}

		// Replace regular file with symlink -> openRegularReadOnly returns ELOOP -> MUST FAIL CLOSED (false)!
		realTarget := filepath.Join(dir, "real.log")
		if err := os.Rename(logPath, realTarget); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realTarget, logPath); err != nil {
			t.Fatal(err)
		}
		if verifyLogStateContinuity(logPath, prev) {
			t.Fatal("expected verifyLogStateContinuity to FAIL CLOSED (false) when openRegularReadOnly fails on symlink")
		}

		// Missing path -> MUST FAIL CLOSED (false)!
		if verifyLogStateContinuity(filepath.Join(dir, "nonexistent.log"), prev) {
			t.Fatal("expected verifyLogStateContinuity to FAIL CLOSED (false) on missing file")
		}
	})

	t.Run("middle_of_file_equal_size_scrub_caught_under_16MiB", func(t *testing.T) {
		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		// 32 KiB file: prefix=[0..4096), tail=[28672..32768), middle around 16000 is outside both!
		line := "Dec 25 10:10:00 vps sshd[777]: Failed password for root from 203.0.113.5 port 44444 ssh2\n"
		content := bytes.Repeat([]byte(line), 400) // ~35.6 KiB
		if err := os.WriteFile(logPath, content, 0o644); err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-log-mid", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings on initial baseline, got %+v", fs)
		}

		// Normal append must pass with 0 findings.
		f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte(line))
		_ = f.Close()
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings on normal append, got %+v", fs)
		}

		// Equal-size in-place scrub right in the exact middle (offset 16000), leaving first 4 KiB and last 4 KiB untouched!
		fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.WriteAt([]byte("SCRUBBED!!"), 16000); err != nil {
			_ = fw.Close()
			t.Fatal(err)
		}
		_ = fw.Close()

		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "in_place_tamper" || fs[0].Severity != core.SeverityCritical {
			t.Fatalf("expected CRITICAL in_place_tamper on equal-size middle scrub, got %+v", fs)
		}
	})

	t.Run("large_log_25_50_75_checkpoints_catch_middle_scrub", func(t *testing.T) {
		origLimit := logFullHashMaxBytes
		logFullHashMaxBytes = 32 * 1024
		t.Cleanup(func() { logFullHashMaxBytes = origLimit })

		dir := t.TempDir()
		logPath := filepath.Join(dir, "huge.log")
		// 64 KiB (> 32 KiB test threshold) -> uses 25% (16 KiB), 50% (32 KiB), 75% (48 KiB) checkpoints!
		content := bytes.Repeat([]byte("A"), 64*1024)
		if err := os.WriteFile(logPath, content, 0o644); err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-log-large", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings on baseline, got %+v", fs)
		}
		ic.mu.Lock()
		st := ic.logStates[logPath]
		ic.mu.Unlock()
		if st.FullHash != "" || len(st.MidCheckpoints) < 3 {
			t.Fatalf("expected dense stride middle checkpoints (>=3) and empty FullHash above threshold, got full=%q checkpoints=%+v", st.FullHash, st.MidCheckpoints)
		}

		// Test scrubbing each checkpoint offset (25%, 50%, 75%)!
		for _, off := range []int64{16 * 1024, 32 * 1024, 48 * 1024} {
			fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fw.WriteAt([]byte("TAMPERED"), off+100)
			_ = fw.Close()
			fs := ic.AuditLogIntegrity(ctx)
			if len(fs) != 1 || fs[0].Kind != "in_place_tamper" {
				t.Fatalf("offset %d: expected in_place_tamper on checkpoint scrub, got %+v", off, fs)
			}
		}
	})

	t.Run("zstd_cli_prefix_verification_and_fail_closed", func(t *testing.T) {
		dir := t.TempDir()
		binDir := t.TempDir()
		logPath := filepath.Join(dir, "syslog")
		plain := bytes.Repeat([]byte("Dec 25 10:20:00 host kernel: audit log line for zstd test\n"), 200) // ~11.6 KiB

		// Create a small mock zstd script in binDir that accepts `-dc`:
		// - If stdin starts with magic "ZSTOK:", strip that 6-byte tag and stream the rest.
		// - Otherwise exit 1 (corrupt stream / magic+random decoy).
		zstdBin := filepath.Join(binDir, "zstd")
		script := `#!/bin/sh
if [ "$1" != "-dc" ]; then exit 2; fi
head=$(dd bs=6 count=1 2>/dev/null)
if [ "$head" != "ZSTOK:" ]; then
  exit 1
fi
cat
`
		if err := os.WriteFile(zstdBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		ic := NewIntrusionCollector("node-zstd-cli", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		sibling := logPath + ".1.zst"

		// 1. Magic + high-entropy random bytes -> zstd -dc fails -> MUST reject!
		_ = os.WriteFile(logPath, plain, 0o644)
		_ = ic.AuditLogIntegrity(ctx)
		fake := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, deterministicHighEntropyBytes(4096)...)
		_ = os.WriteFile(sibling, fake, 0o644)
		_ = os.Truncate(logPath, 0)
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 1 || fs[0].Kind != "truncated" {
			t.Fatalf("expected CRITICAL truncated for magic+random .1.zst when zstd is installed, got %+v", fs)
		}

		// 2. Valid decompression with WRONG content -> prefix hash mismatch -> MUST reject!
		_ = os.WriteFile(logPath, plain, 0o644)
		_ = ic.AuditLogIntegrity(ctx)
		wrongPayload := append([]byte("ZSTOK:"), bytes.Repeat([]byte("wrong content\n"), 500)...)
		_ = os.WriteFile(sibling, wrongPayload, 0o644)
		_ = os.Truncate(logPath, 0)
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 1 || fs[0].Kind != "truncated" {
			t.Fatalf("expected CRITICAL truncated for mismatched .1.zst prefix, got %+v", fs)
		}

		// 3. Valid decompression with MATCHING 4 KiB prefix -> MUST accept!
		_ = os.WriteFile(logPath, plain, 0o644)
		_ = ic.AuditLogIntegrity(ctx)
		goodPayload := append([]byte("ZSTOK:"), plain...)
		_ = os.WriteFile(sibling, goodPayload, 0o644)
		_ = os.Truncate(logPath, 0)
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings for valid matching .1.zst archive, got %+v", fs)
		}
	})

	t.Run("xz_cli_prefix_verification_rejects_magic_random_and_accepts_matching", func(t *testing.T) {
		if _, err := exec.LookPath("xz"); err != nil {
			t.Skip("xz binary not installed")
		}
		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		realXZ := decodeBase64Fixture(t, fixtureRealXzB64)
		realPlain, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(decodeBase64Fixture(t, fixtureRealBz2B64))))
		if err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-xz-cli", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })

		// Magic + high-entropy random bytes MUST fail closed with real xz!
		_ = os.WriteFile(logPath, realPlain, 0o644)
		_ = ic.AuditLogIntegrity(ctx)
		fakeXZ := append([]byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}, deterministicHighEntropyBytes(4096)...)
		_ = os.WriteFile(logPath+".1.xz", fakeXZ, 0o644)
		_ = os.Truncate(logPath, 0)
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 1 || fs[0].Kind != "truncated" {
			t.Fatalf("expected CRITICAL truncated for fake .1.xz with real xz binary, got %+v", fs)
		}

		// Genuine matching .1.xz archive MUST pass!
		_ = os.WriteFile(logPath, realPlain, 0o644)
		_ = ic.AuditLogIntegrity(ctx)
		_ = os.WriteFile(logPath+".1.xz", realXZ, 0o644)
		_ = os.Truncate(logPath, 0)
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings for matching .1.xz archive, got %+v", fs)
		}
	})
}

// --- Medium 4a: ServicesCollector prefix mounts, NET_ADMIN/BPF, label=disable, UsernsMode=host, restarting, 200 cap, clean SubState ---

func TestV042MediumServicesDockerHardeningAndCleanSubState(t *testing.T) {
	// 1. Sensitive host mount prefix matching via pathWithinDir + benign allowlist & boundary checks.
	sensitivePaths := []string{
		"/etc/cron.d/evil",
		"/etc/pam.d/sshd",
		"/etc/shadow",
		"/var/run/dbus/system_bus_socket",
		"/run/systemd/private",
		"/dev/kmsg",
		"/dev/sda1",
		"/proc/sysrq-trigger",
		"/proc/sys/kernel/core_pattern",
		"/root/.ssh",
	}
	for _, p := range sensitivePaths {
		if !svcIsSensitiveHostMount(p) {
			t.Errorf("svcIsSensitiveHostMount(%q) = false, want true", p)
		}
	}
	benignPaths := []string{
		"/etc/localtime",
		"/etc/timezone",
		"/etc2/app",
		"/running/app",
		"/data/uploads",
		"/var/lib/app",
	}
	for _, p := range benignPaths {
		if svcIsSensitiveHostMount(p) {
			t.Errorf("svcIsSensitiveHostMount(%q) = true, want false", p)
		}
	}

	// 2. NET_ADMIN / BPF capability detection.
	for _, capName := range []string{"NET_ADMIN", "CAP_NET_ADMIN", "BPF", "CAP_BPF"} {
		if norm, ok := svcIsDangerousCap(capName); !ok || norm == "" {
			t.Errorf("svcIsDangerousCap(%q) = (%q, %v), want risky=true", capName, norm, ok)
		}
	}

	// 3. Container inspect limit raised from 50 to 200 + restarting state + UsernsMode=host + label=disable + clean SubState (no stale_age!).
	var psLines []string
	for i := 0; i < 180; i++ {
		row := fmt.Sprintf(`{"ID":"stop%08d","Names":"stopped-%d","Image":"alpine","State":"exited","Status":"Exited (0) 1d ago","Mounts":""}`, i, i)
		psLines = append(psLines, row)
	}
	psLines = append(psLines,
		`{"ID":"rest00000001","Names":"crash-escape","Image":"evil:latest","State":"restarting","Status":"Restarting (1) 2s ago","Mounts":""}`,
		`{"ID":"old000000002","Names":"old-benign","Image":"nginx:1.25","State":"running","Status":"Up 10 months","Mounts":""}`,
	)

	var inspectedIDs []string
	runCmd := func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "ps" {
			return []byte(strings.Join(psLines, "\n") + "\n"), nil
		}
		if len(args) > 0 && args[0] == "inspect" {
			inspectedIDs = append([]string(nil), args[1:]...)
			return []byte(`[
				{
					"Id": "rest00000001ffff",
					"Name": "/crash-escape",
					"Created": "2024-01-01T00:00:00Z",
					"HostConfig": {
						"Privileged": false,
						"CapAdd": ["CAP_NET_ADMIN", "BPF"],
						"UsernsMode": "host",
						"SecurityOpt": ["label=disable"]
					},
					"Mounts": [
						{"Type": "bind", "Source": "/etc/cron.d/implant"},
						{"Type": "bind", "Source": "/proc/sys/kernel"}
					]
				},
				{
					"Id": "old000000002ffff",
					"Name": "/old-benign",
					"Created": "2024-01-01T00:00:00Z",
					"HostConfig": {"Privileged": false},
					"Mounts": [{"Type": "bind", "Source": "/etc/localtime"}]
				}
			]`), nil
		}
		return nil, fmt.Errorf("unexpected cmd: %v", args)
	}

	svcs, err := svcListDockerWithRunner(context.Background(), runCmd)
	if err != nil {
		t.Fatal(err)
	}
	if len(inspectedIDs) != 182 {
		t.Fatalf("expected all 182 containers inspected (limit raised to 200), got %d", len(inspectedIDs))
	}

	// Verify old container SubState has NO noisy stale_age tag!
	for _, s := range svcs {
		if strings.Contains(s.SubState, "stale_age=") {
			t.Fatalf("expected clean SubState without stale_age drift for %s, got %q", s.Name, s.SubState)
		}
	}

	// Collect during Deploy Quiet Mode: restarting risky container MUST STILL emit docker_risk!
	sc := NewServicesCollector("node-svc-v042", time.Minute)
	sc.SetDeployWindow(10*time.Minute, "deploy")
	sc.listSystemdFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return nil, nil }
	sc.listDockerFn = func(ctx context.Context) ([]core.ServiceStatus, error) { return svcs, nil }

	sigs, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 1 || sigs[0].Fingerprint != "docker_risk:node-svc-v042:crash-escape" {
		t.Fatalf("expected docker_risk for restarting crash-escape during deploy quiet mode, got %+v", sigs)
	}
	for _, want := range []string{"NET_ADMIN", "BPF", "userns", "label=disable", "/etc/cron.d/implant", "/proc/sys/kernel"} {
		if !strings.Contains(sigs[0].Title, want) {
			t.Errorf("docker_risk title missing %q: %q", want, sigs[0].Title)
		}
	}
}

// --- Medium 4b: VulnsCollector netguard + no redirect + 24h KEV TTL + 15s timeouts + maxInventoryPackages warning ---

type slogCaptureHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *slogCaptureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *slogCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *slogCaptureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *slogCaptureHandler) WithGroup(string) slog.Handler      { return h }

func (h *slogCaptureHandler) hasWarnContaining(sub string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.records {
		if r.Level >= slog.LevelWarn && strings.Contains(r.Message, sub) {
			return true
		}
	}
	return false
}

func TestV042MediumVulnsNetguardNoRedirectKEVTTLAndCapWarn(t *testing.T) {
	t.Run("default_http_client_blocks_loopback_private_metadata_and_redirects", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))
		}))
		defer srv.Close()

		// 1. Default VulnsCollector client MUST block loopback (127.0.0.1) via netguard.DialContext!
		vc := NewVulnsCollector("node-ssrf", time.Hour, filepath.Join(t.TempDir(), "c.json"))
		vc.SetEndpoints(srv.URL+"/v1/querybatch", srv.URL+"/kev")
		if _, err := vc.FetchCISAKEV(context.Background()); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("expected netguard.ErrBlockedIP against loopback KEV URL, got %v", err)
		}

		// 2. Cloud metadata and RFC1918 private IPs MUST also be blocked by netguard!
		for _, blockedURL := range []string{
			"http://169.254.169.254/latest/meta-data/",
			"http://10.0.0.1/kev.json",
			"http://192.168.1.1/kev.json",
		} {
			vc.SetEndpoints("", blockedURL)
			if _, err := vc.FetchCISAKEV(context.Background()); !errors.Is(err, netguard.ErrBlockedIP) {
				t.Fatalf("URL %s: expected netguard.ErrBlockedIP, got %v", blockedURL, err)
			}
		}

		// 3. CheckRedirect MUST return http.ErrUseLastResponse (never follow 302 redirects!).
		var targetHits atomic.Int32
		targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-9999"}]}`))
		}))
		defer targetSrv.Close()

		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetSrv.URL+"/secret", http.StatusFound)
		}))
		defer redirSrv.Close()

		vcLoop := NewVulnsCollector("node-redir", time.Hour, filepath.Join(t.TempDir(), "c.json"))
		testAllowLoopbackVulnsClient(vcLoop)
		vcLoop.SetEndpoints("", redirSrv.URL)
		if _, err := vcLoop.FetchCISAKEV(context.Background()); err == nil {
			t.Fatal("expected error when KEV endpoint returns 302 redirect without following")
		}
		if targetHits.Load() != 0 {
			t.Fatalf("expected 0 hits on redirect target (CheckRedirect must block redirects), got %d", targetHits.Load())
		}
	})

	t.Run("kev_cache_24h_ttl_enforced", func(t *testing.T) {
		dir := t.TempDir()
		cachePath := filepath.Join(dir, "vulns-cache.json")
		kevPath := filepath.Join(dir, vulnKEVCacheFilename)

		now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

		// 1. Expired persisted cisa-kev.json (25h old > 24h TTL) -> MUST be ignored!
		expired, _ := json.Marshal(vulnKEVCacheFile{
			UpdatedAt: now.Add(-25 * time.Hour),
			CVEs:      []string{"CVE-2025-1111"},
		})
		if err := os.WriteFile(kevPath, expired, 0o600); err != nil {
			t.Fatal(err)
		}
		vcExpired := NewVulnsCollector("node-kev-exp", time.Hour, cachePath)
		vcExpired.nowFn = func() time.Time { return now }
		if got := vcExpired.getOrLoadKEVCache(); len(got) != 0 {
			t.Fatalf("expected expired (>24h) cisa-kev.json ignored, got %+v", got)
		}

		// 2. Fresh persisted cisa-kev.json (23h old <= 24h TTL) -> MUST load, then expire once clock advances +2h!
		fresh, _ := json.Marshal(vulnKEVCacheFile{
			UpdatedAt: now.Add(-23 * time.Hour),
			CVEs:      []string{"CVE-2025-2222"},
		})
		if err := os.WriteFile(kevPath, fresh, 0o600); err != nil {
			t.Fatal(err)
		}
		curNow := now
		vcFresh := NewVulnsCollector("node-kev-ok", time.Hour, cachePath)
		vcFresh.nowFn = func() time.Time { return curNow }
		if got := vcFresh.getOrLoadKEVCache(); len(got) != 1 {
			t.Fatalf("expected fresh (23h) cisa-kev.json loaded, got %+v", got)
		}
		// Advance clock by 2h (25h since UpdatedAt) -> in-memory + disk cache MUST now expire!
		curNow = now.Add(2 * time.Hour)
		if got := vcFresh.getOrLoadKEVCache(); len(got) != 0 {
			t.Fatalf("expected KEV cache to expire after advancing past 24h TTL, got %+v", got)
		}
	})

	t.Run("package_inventory_cap_emits_warning_log_and_15s_timeout_constant", func(t *testing.T) {
		if vulnPkgCmdTimeout != 15*time.Second {
			t.Fatalf("vulnPkgCmdTimeout = %v, want 15s", vulnPkgCmdTimeout)
		}

		capHandler := &slogCaptureHandler{}
		origLogger := slog.Default()
		slog.SetDefault(slog.New(capHandler))
		t.Cleanup(func() { slog.SetDefault(origLogger) })

		var dpkgBuf, apkBuf, rpmBuf strings.Builder
		for i := 0; i < maxInventoryPackages+5; i++ {
			fmt.Fprintf(&dpkgBuf, "ii\tpkg-%d\t1.0-1\tsrc-%d\t1.0-1\n", i, i)
			fmt.Fprintf(&apkBuf, "apkpkg-%d-1.0.0-r0\n", i)
			fmt.Fprintf(&rpmBuf, "0\trpmpkg-%d\t1.0-1.el9\trpmpkg-%d-1.0-1.el9.src.rpm\n", i, i)
		}

		var dpkgCount, apkCount, rpmCount int
		dpkgParseQueryWithOwners([]byte(dpkgBuf.String()), "Debian:12", nil, nil, func(PackageRef) { dpkgCount++ })
		apkParseInfoWithOwners([]byte(apkBuf.String()), "Alpine:v3.20", nil, nil, func(PackageRef) { apkCount++ })
		rpmParseQueryWithOwners([]byte(rpmBuf.String()), "Red Hat", nil, nil, func(PackageRef) { rpmCount++ })

		if dpkgCount != maxInventoryPackages || apkCount != maxInventoryPackages || rpmCount != maxInventoryPackages {
			t.Fatalf("expected counts capped at %d, got dpkg=%d apk=%d rpm=%d", maxInventoryPackages, dpkgCount, apkCount, rpmCount)
		}
		for _, want := range []string{
			"dpkg package inventory exceeded maxInventoryPackages",
			"apk package inventory exceeded maxInventoryPackages",
			"rpm package inventory exceeded maxInventoryPackages",
		} {
			if !capHandler.hasWarnContaining(want) {
				t.Errorf("expected slog.Warn containing %q", want)
			}
		}
	})
}

// --- Medium 4c: Manager Accept dedup serialization + deterministic oldest eviction ---

func TestV042MediumManagerConcurrentAcceptRaceAndOldestEviction(t *testing.T) {
	t.Run("concurrent_accept_same_fingerprint_serialized_no_duplicate_delivery", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		var deliveries atomic.Int32
		mgr.SetSignalHandlerWithResult(func(_ context.Context, sig core.Signal) bool {
			// Slow handler amplifies any check-then-commit TOCTOU race.
			time.Sleep(15 * time.Millisecond)
			deliveries.Add(1)
			return true
		})

		const workers = 40
		start := make(chan struct{})
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok := mgr.Accept(context.Background(), core.Signal{
					Source:      "ddos_logs",
					NodeID:      "n1",
					Fingerprint: "ssh_brute:n1:203.0.113.5",
					Title:       "SSH brute-force",
					Severity:    core.SeverityHigh,
				})
				if ok {
					accepted.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if accepted.Load() != 1 || deliveries.Load() != 1 {
			t.Fatalf("expected EXACTLY 1 accepted & 1 delivery across %d concurrent callers, got accepted=%d deliveries=%d",
				workers, accepted.Load(), deliveries.Load())
		}
	})

	t.Run("unrelated_fingerprint_not_blocked_and_clear_in_handler_no_deadlock", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		slowStarted := make(chan struct{})
		releaseSlow := make(chan struct{})
		mgr.SetSignalHandler(func(_ context.Context, sig core.Signal) {
			if sig.Fingerprint == "fp-slow" {
				close(slowStarted)
				<-releaseSlow
			}
			// Calling ClearFingerprint inside handler must NOT deadlock!
			if sig.Fingerprint == "fp-fast" {
				mgr.ClearFingerprint("fp-nonexistent")
			}
		})

		doneSlow := make(chan bool, 1)
		go func() {
			doneSlow <- mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-slow", Severity: core.SeverityWarn})
		}()
		<-slowStarted

		doneFast := make(chan bool, 1)
		go func() {
			doneFast <- mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-fast", Severity: core.SeverityHigh})
		}()
		select {
		case ok := <-doneFast:
			if !ok {
				t.Fatal("expected fp-fast accepted")
			}
		case <-time.After(1 * time.Second):
			t.Fatal("fp-fast was unexpectedly blocked by unrelated fp-slow")
		}
		close(releaseSlow)
		if !<-doneSlow {
			t.Fatal("expected fp-slow accepted")
		}
	})

	t.Run("oldest_entries_evicted_deterministically_at_cap", func(t *testing.T) {
		mgr := NewManager(nil, nil, 10*time.Minute)
		mgr.maxLastSeen = 6
		baseTS := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
		curTS := baseTS
		mgr.nowFn = func() time.Time { return curTS }

		// Insert fp-01..fp-06 with strictly increasing timestamps.
		for i := 1; i <= 6; i++ {
			curTS = baseTS.Add(time.Duration(i) * time.Second)
			fp := fmt.Sprintf("fp-%02d", i)
			if !mgr.Accept(context.Background(), core.Signal{Fingerprint: fp, Severity: core.SeverityWarn}) {
				t.Fatalf("expected %s accepted", fp)
			}
		}

		// Inserting fp-07 hits cap=6 -> target=3 -> evicts oldest 3 (fp-01, fp-02, fp-03),
		// retains newest 3 (fp-04, fp-05, fp-06) + adds fp-07!
		curTS = baseTS.Add(7 * time.Second)
		if !mgr.Accept(context.Background(), core.Signal{Fingerprint: "fp-07", Severity: core.SeverityWarn}) {
			t.Fatal("expected fp-07 accepted")
		}

		mgr.mu.RLock()
		for _, evicted := range []string{"fp-01", "fp-02", "fp-03"} {
			if _, stillPresent := mgr.lastSeen[evicted]; stillPresent {
				t.Errorf("expected oldest entry %s evicted, but still in lastSeen", evicted)
			}
		}
		for _, retained := range []string{"fp-04", "fp-05", "fp-06", "fp-07"} {
			if _, ok := mgr.lastSeen[retained]; !ok {
				t.Errorf("expected newest entry %s retained in lastSeen, but it was evicted", retained)
			}
		}
		mgr.mu.RUnlock()
	})
}

// --- Medium 4d: Narrow Auto-TLS SuppressSelfWrite + Raised AuditIsolation walk caps without silent starvation ---

func TestV042MediumIntrusionNarrowAutoTLSSelfWriteAndIsolationWalkCaps(t *testing.T) {
	t.Run("narrow_auto_tls_suppress_self_write", func(t *testing.T) {
		root := t.TempDir()
		tlsDir := filepath.Join(root, "tls")
		if err := os.MkdirAll(tlsDir, 0o700); err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-tls-narrow", time.Minute, nil, nil, nil)
		ic.SetDataDir(root)

		// SuppressSelfWrite(tlsDir, ...) MUST narrow ONLY to tls.crt and tls.key (and their temp siblings),
		// NEVER blanket-suppressing ca.key, arbitrary files, subdirectories, or tlsDir itself!
		ic.SuppressSelfWrite(tlsDir, 2*time.Second)
		now := time.Now()

		// Allowed during Auto-TLS leaf rotation:
		for _, allowed := range []string{
			filepath.Join(tlsDir, "tls.crt"),
			filepath.Join(tlsDir, "tls.key"),
			filepath.Join(tlsDir, ".vigil-key-12345.tmp"),
			filepath.Join(tlsDir, "tls.crt.tmp"),
		} {
			if !ic.shouldIgnoreInotifyEvent(allowed, syscall.IN_MOVED_TO|syscall.IN_CREATE, false, now) {
				t.Errorf("expected Auto-TLS target/temp %s suppressed during SuppressSelfWrite(tlsDir)", allowed)
			}
		}

		// MUST NOT be suppressed during SuppressSelfWrite(tlsDir):
		for _, mustAlert := range []string{
			filepath.Join(tlsDir, "ca.key"),
			filepath.Join(tlsDir, "ca.crt"),
			filepath.Join(tlsDir, "evil.key"),
			filepath.Join(tlsDir, "rogue.pem"),
			filepath.Join(tlsDir, "backdoor.sh"),
			filepath.Join(tlsDir, "sub", "tls.key"),
			tlsDir,
		} {
			if ic.shouldIgnoreInotifyEvent(mustAlert, syscall.IN_MODIFY|syscall.IN_CREATE|syscall.IN_ATTRIB, false, now) {
				t.Errorf("SECURITY REGRESSION: %s MUST NOT be suppressed by SuppressSelfWrite(tlsDir)", mustAlert)
			}
		}
	})

	t.Run("audit_isolation_raised_caps_no_single_dir_starvation_and_warns_on_cap", func(t *testing.T) {
		if maxEnvWalkEntries < 20000 || maxSUIDWalkEntries < 50000 {
			t.Fatalf("expected raised default walk caps, got env=%d suid=%d", maxEnvWalkEntries, maxSUIDWalkEntries)
		}
		if maxEnvWalkDepth < 6 || maxSUIDWalkDepth < 6 {
			t.Fatalf("expected raised default walk depths, got env=%d suid=%d", maxEnvWalkDepth, maxSUIDWalkDepth)
		}

		origEnvDirCap := maxEnvDirEntries
		origSUIDDirCap := maxSUIDDirEntries
		maxEnvDirEntries = 20
		maxSUIDDirEntries = 20
		t.Cleanup(func() {
			maxEnvDirEntries = origEnvDirCap
			maxSUIDDirEntries = origSUIDDirCap
		})

		capHandler := &slogCaptureHandler{}
		origLogger := slog.Default()
		slog.SetDefault(slog.New(capHandler))
		t.Cleanup(func() { slog.SetDefault(origLogger) })

		envRoot := t.TempDir()
		floodEnvDir := filepath.Join(envRoot, "aaa-flood")
		victimEnvDir := filepath.Join(envRoot, "zzz-app")
		_ = os.MkdirAll(floodEnvDir, 0o755)
		_ = os.MkdirAll(victimEnvDir, 0o755)
		for i := 0; i < 40; i++ {
			_ = os.WriteFile(filepath.Join(floodEnvDir, fmt.Sprintf("junk-%03d.txt", i)), []byte("x"), 0o644)
		}
		victimEnv := filepath.Join(victimEnvDir, ".env")
		_ = os.WriteFile(victimEnv, []byte("SECRET=1\n"), 0o644)

		suidRoot := t.TempDir()
		floodSuidDir := filepath.Join(suidRoot, "000-flood")
		victimSuidDir := filepath.Join(suidRoot, "zzz-implant")
		_ = os.MkdirAll(floodSuidDir, 0o755)
		_ = os.MkdirAll(victimSuidDir, 0o755)
		for i := 0; i < 40; i++ {
			_ = os.WriteFile(filepath.Join(floodSuidDir, fmt.Sprintf("pad-%03d", i)), []byte("x"), 0o644)
		}
		suidBin := filepath.Join(victimSuidDir, "rootshell")
		_ = os.WriteFile(suidBin, []byte("#!/bin/sh\n"), 0o755)
		if err := os.Chmod(suidBin, 0o755|os.ModeSetuid); err != nil {
			t.Fatalf("chmod setuid: %v", err)
		}

		ic := NewIntrusionCollector("node-iso-cap", time.Minute, nil, nil, nil)
		ic.groupPath = filepath.Join(t.TempDir(), "no-group")
		ic.envRoots = []string{envRoot}
		ic.suidScanDirs = []string{suidRoot}

		findings := ic.AuditIsolation()
		var sawEnv, sawSUID bool
		for _, f := range findings {
			if f.Rule == "world_readable_env" && f.File == victimEnv {
				sawEnv = true
			}
			if f.Rule == "unexpected_suid" && f.File == suidBin {
				sawSUID = true
			}
		}
		if !sawEnv {
			t.Fatalf("expected sibling %s caught despite flooded aaa-flood dir, got %+v", victimEnv, findings)
		}
		if !sawSUID {
			t.Fatalf("expected sibling SUID %s caught despite flooded 000-flood dir, got %+v", suidBin, findings)
		}
		if !capHandler.hasWarnContaining("AuditIsolation walk reached per-directory entry cap") {
			t.Fatalf("expected slog.Warn when AuditIsolation per-directory cap was hit")
		}
	})
}
