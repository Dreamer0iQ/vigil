package collector

import (
	"bytes"
	"compress/bzip2"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestAuditPostDeployDirsSystemdOpenRootRejectsExternalSymlinks(t *testing.T) {
	systemdDir := t.TempDir()
	outsideDir := t.TempDir()

	// Regular unit file inside systemdDir -> MUST be audited.
	regularUnit := filepath.Join(systemdDir, "custom-app.service")
	if err := os.WriteFile(regularUnit, []byte("[Service]\nUser=root\nWorkingDirectory=/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Regular drop-in inside systemdDir -> MUST be audited.
	dropDir := filepath.Join(systemdDir, "custom-app.service.d")
	if err := os.MkdirAll(dropDir, 0o755); err != nil {
		t.Fatal(err)
	}
	regularDropIn := filepath.Join(dropDir, "override.conf")
	if err := os.WriteFile(regularDropIn, []byte("[Service]\nUser=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// External files that must NOT be read through symlinks escaping systemdDir.
	outsideUnit := filepath.Join(outsideDir, "outside.service")
	if err := os.WriteFile(outsideUnit, []byte("[Service]\nUser=root\nWorkingDirectory=/root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDropConf := filepath.Join(outsideDir, "outside-drop.conf")
	if err := os.WriteFile(outsideDropConf, []byte("[Service]\nUser=root\nWorkingDirectory=/root\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked unit file pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideUnit, filepath.Join(systemdDir, "escape-unit.service")); err != nil {
		t.Fatal(err)
	}

	// 2. Symlinked drop-in .conf pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideDropConf, filepath.Join(dropDir, "escape-drop.conf")); err != nil {
		t.Fatal(err)
	}

	// 3. Symlinked *.service.d directory pointing outside systemdDir -> MUST be rejected.
	if err := os.Symlink(outsideDir, filepath.Join(systemdDir, "escape-dir.service.d")); err != nil {
		t.Fatal(err)
	}

	// 4. FIFO named *.service inside systemdDir -> MUST be rejected without blocking.
	if err := syscall.Mkfifo(filepath.Join(systemdDir, "hang.service"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. Oversized regular unit file (> 64 KiB) -> MUST be skipped.
	oversized := "[Service]\nUser=root\n#" + strings.Repeat("a", 70*1024) + "\n"
	if err := os.WriteFile(filepath.Join(systemdDir, "oversized.service"), []byte(oversized), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := AuditPostDeployDirs([]string{systemdDir}, nil)
	got := make(map[string]bool, len(findings))
	for _, f := range findings {
		got[f.Rule+":"+filepath.Base(f.File)] = true
	}

	for _, want := range []string{
		"systemd_user_root:custom-app.service",
		"systemd_bad_workdir:custom-app.service",
		"systemd_user_root:override.conf",
	} {
		if !got[want] {
			t.Errorf("expected regular unit finding %s, got %+v", want, findings)
		}
	}

	for _, forbidden := range []string{
		"systemd_user_root:escape-unit.service",
		"systemd_bad_workdir:escape-unit.service",
		"systemd_user_root:escape-drop.conf",
		"systemd_bad_workdir:escape-drop.conf",
		"systemd_user_root:outside-drop.conf",
		"systemd_bad_workdir:outside-drop.conf",
		"systemd_user_root:oversized.service",
	} {
		if got[forbidden] {
			t.Errorf("unexpected finding %s (external symlink or oversized file should be skipped): %+v", forbidden, findings)
		}
	}
}

func TestAuditPostDeployDirsWebDirsDepthAndFileCap(t *testing.T) {
	// 1. Depth cap: files at depth <= 4 are audited; files deeper than 4 are skipped.
	depthRoot := t.TempDir()

	// depth 0 (root/root.conf)
	if err := os.WriteFile(filepath.Join(depthRoot, "depth0.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// depth 4 (root/d1/d2/d3/d4/depth4.conf)
	dirDepth4 := filepath.Join(depthRoot, "d1", "d2", "d3", "d4")
	if err := os.MkdirAll(dirDepth4, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirDepth4, "depth4.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// depth 5 (root/d1/d2/d3/d4/d5/depth5.conf) — MUST be skipped.
	dirDepth5 := filepath.Join(dirDepth4, "d5")
	if err := os.MkdirAll(dirDepth5, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirDepth5, "depth5.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := AuditPostDeployDirs(nil, []string{depthRoot})
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		seen[filepath.Base(f.File)] = true
	}
	if !seen["depth0.conf"] {
		t.Errorf("expected depth0.conf to be audited, got %+v", findings)
	}
	if !seen["depth4.conf"] {
		t.Errorf("expected depth4.conf (depth 4) to be audited, got %+v", findings)
	}
	if seen["depth5.conf"] {
		t.Errorf("expected depth5.conf (depth 5) to be skipped, got %+v", findings)
	}

	// 2. Per-root file cap: 300 files in root1 must cap at 256 audited files,
	// while root2 still gets audited independently.
	root1 := t.TempDir()
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("site-%03d.conf", i)
		if err := os.WriteFile(filepath.Join(root1, name), []byte("autoindex on;\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, "second-root.conf"), []byte("autoindex on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	capFindings := AuditPostDeployDirs(nil, []string{root1, root2})
	root1Count := 0
	root2Count := 0
	for _, f := range capFindings {
		if filepath.Dir(f.File) == root1 {
			root1Count++
		} else if filepath.Dir(f.File) == root2 {
			root2Count++
		}
	}
	if root1Count != 256 {
		t.Fatalf("root1 audited findings = %d, want exact cap 256", root1Count)
	}
	if root2Count != 1 {
		t.Fatalf("root2 audited findings = %d, want 1 (cap must be per root)", root2Count)
	}
}

func TestAuditPersistenceSkipsSelfPIDAndSelfExe(t *testing.T) {
	procRoot := t.TempDir()
	selfPID := os.Getpid()
	selfExe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		if exe, eErr := os.Executable(); eErr == nil {
			selfExe = exe
		} else {
			t.Skip("cannot resolve self executable path")
		}
	}

	// Self PID pointing to /dev/shm/vigil -> skipped.
	selfDir := filepath.Join(procRoot, strconv.Itoa(selfPID))
	if err := os.MkdirAll(selfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/shm/vigil-run/vigil", filepath.Join(selfDir, "exe"))

	// Helper child PID pointing to exact same executable inode as /proc/self/exe -> skipped.
	sameExeDir := filepath.Join(procRoot, "88881")
	if err := os.MkdirAll(sameExeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(selfExe, filepath.Join(sameExeDir, "exe"))

	// Unrelated external binary in /dev/shm -> still flagged CRITICAL!
	evilDir := filepath.Join(procRoot, "88882")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/dev/shm/evil-implant", filepath.Join(evilDir, "exe"))

	ic := NewIntrusionCollector("msk-node-1", time.Minute, nil, nil, nil)
	ic.procRoot = procRoot
	ic.persistenceGlobs = []string{}

	findings := ic.AuditPersistence()
	var sawEvil, sawSelf bool
	for _, f := range findings {
		if f.Rule == "suspicious_exec_path" {
			if strings.Contains(f.File, "evil-implant") {
				sawEvil = true
			}
			if strings.Contains(f.File, "vigil-run/vigil") {
				sawSelf = true
			}
		}
	}
	if sawSelf {
		t.Fatalf("expected self PID /dev/shm/vigil-run/vigil skipped, got findings=%+v", findings)
	}
	if !sawEvil {
		t.Fatalf("expected external /dev/shm/evil-implant flagged, got findings=%+v", findings)
	}
}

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

// TestV050High13LogIntegrityFullHash256MiBWaitErrAndNoEntropyFallback covers:
//  1. >16 MiB logs stream full SHA-256 up to 256 MiB (eliminating the 25/50/75% blindspot).
//  2. Above logFullHashMaxBytes, dense stride hashing covers arbitrary off-quartile edits.
//  3. waitErr is checked fail-closed when prefixHash is empty.
//  4. Missing zstd/xz binaries fail closed against magic+random-byte decoys (both truncated and inode_swap).
func TestV050High13LogIntegrityFullHash256MiBWaitErrAndNoEntropyFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("over_16MiB_uses_full_streaming_sha256_catches_37pct_middle_edit", func(t *testing.T) {
		if maxFullHashLogBytes != 256<<20 {
			t.Fatalf("maxFullHashLogBytes = %d, want %d (256 MiB)", maxFullHashLogBytes, 256<<20)
		}
		dir := t.TempDir()
		logPath := filepath.Join(dir, "over16m.log")
		// 17 MiB (> old 16 MiB ceiling, well under 256 MiB ceiling).
		const size = 17 << 20
		chunk := bytes.Repeat([]byte("Dec 25 17:10:00 host sshd[1]: Failed password for root from 203.0.113.1 port 1234 ssh2\n"), 128)
		f, err := os.Create(logPath)
		if err != nil {
			t.Fatal(err)
		}
		written := 0
		for written < size {
			w := chunk
			if written+len(w) > size {
				w = w[:size-written]
			}
			n, werr := f.Write(w)
			if werr != nil {
				_ = f.Close()
				t.Fatal(werr)
			}
			written += n
		}
		_ = f.Close()

		ic := NewIntrusionCollector("node-17m", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("expected 0 findings on initial 17 MiB baseline, got %+v", fs)
		}

		ic.mu.Lock()
		st := ic.logStates[logPath]
		ic.mu.Unlock()
		if st.FullHash == "" || st.FullLen != size {
			t.Fatalf("expected full streaming SHA-256 for 17 MiB file, got fullHash=%q fullLen=%d", st.FullHash, st.FullLen)
		}

		// Equal-size in-place edit at 37% (~6.29 MiB) — previously in the blindspot between 25% and 50%!
		fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.WriteAt([]byte("SCRUBBED37"), (size*37)/100); err != nil {
			_ = fw.Close()
			t.Fatal(err)
		}
		_ = fw.Close()

		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "in_place_tamper" || fs[0].Severity != core.SeverityCritical {
			t.Fatalf("expected CRITICAL in_place_tamper on 37%% edit of 17 MiB file, got %+v", fs)
		}
	})

	t.Run("above_threshold_dense_stride_catches_non_quartile_edit", func(t *testing.T) {
		origLimit := logFullHashMaxBytes
		logFullHashMaxBytes = 32 * 1024
		t.Cleanup(func() { logFullHashMaxBytes = origLimit })

		dir := t.TempDir()
		logPath := filepath.Join(dir, "dense.log")
		content := bytes.Repeat([]byte("B"), 128*1024)
		if err := os.WriteFile(logPath, content, 0o644); err != nil {
			t.Fatal(err)
		}

		ic := NewIntrusionCollector("node-dense", time.Minute, nil, nil, []string{logPath})
		ic.SetJournaldChecker(func(context.Context) bool { return true })
		if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
			t.Fatalf("baseline findings: %+v", fs)
		}

		// Edit at 12.5% (16 KiB of 128 KiB) — outside 25%/50%/75%!
		fw, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.WriteAt([]byte("TAMPERED12"), 16*1024+128)
		_ = fw.Close()

		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "in_place_tamper" {
			t.Fatalf("expected in_place_tamper on 12.5%% edit under dense stride hashing, got %+v", fs)
		}
	})

	t.Run("waitErr_checked_fail_closed_when_prefixHash_empty", func(t *testing.T) {
		dir := t.TempDir()
		binDir := t.TempDir()
		archive := filepath.Join(dir, "syslog.1.zst")
		if err := os.WriteFile(archive, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Mock zstd that writes 1 KiB of data (> minReq=256) and then exits 1 (corrupt trailer/CRC).
		zstdFail := filepath.Join(binDir, "zstd")
		failScript := "#!/bin/sh\nhead -c 1024 /dev/zero\nexit 1\n"
		if err := os.WriteFile(zstdFail, []byte(failScript), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

		handled, valid := hasValidExternalCompressedSiblingContinuity(archive, "zstd", 4096, "", 0)
		if !handled || valid {
			t.Fatalf("expected (handled=true, valid=false) when decompressor exits non-zero with empty prefixHash, got (%v, %v)", handled, valid)
		}

		// Mock zstd that writes 1 KiB and exits 0 MUST pass.
		okScript := "#!/bin/sh\nhead -c 1024 /dev/zero\nexit 0\n"
		if err := os.WriteFile(zstdFail, []byte(okScript), 0o755); err != nil {
			t.Fatal(err)
		}
		handled, valid = hasValidExternalCompressedSiblingContinuity(archive, "zstd", 4096, "", 0)
		if !handled || !valid {
			t.Fatalf("expected (handled=true, valid=true) when decompressor exits 0 with empty prefixHash, got (%v, %v)", handled, valid)
		}
	})

	t.Run("missing_zstd_and_xz_binaries_fail_closed_against_random_byte_decoys", func(t *testing.T) {
		// Isolate PATH to an empty dir so NEITHER zstd NOR xz exists!
		emptyBin := t.TempDir()
		t.Setenv("PATH", emptyBin)

		dir := t.TempDir()
		logPath := filepath.Join(dir, "auth.log")
		plain := bytes.Repeat([]byte("Dec 25 17:20:00 host sshd[99]: Failed password for root from 203.0.113.9 port 5555 ssh2\n"), 200)

		cases := []struct {
			ext   string
			magic []byte
		}{
			{ext: ".1.zst", magic: []byte{0x28, 0xb5, 0x2f, 0xfd}},
			{ext: ".1.xz", magic: []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}},
		}

		for _, tc := range cases {
			ic := NewIntrusionCollector("node-nobin", time.Minute, nil, nil, []string{logPath})
			ic.SetJournaldChecker(func(context.Context) bool { return true })
			sibling := logPath + tc.ext

			// 1. Truncate + random-byte decoy MUST alert CRITICAL truncated.
			if err := os.WriteFile(logPath, plain, 0o644); err != nil {
				t.Fatal(err)
			}
			_ = ic.AuditLogIntegrity(ctx)
			decoy := append(append([]byte(nil), tc.magic...), deterministicHighEntropyBytes(8192)...)
			if err := os.WriteFile(sibling, decoy, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(logPath, 0); err != nil {
				t.Fatal(err)
			}
			fs := ic.AuditLogIntegrity(ctx)
			if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
				t.Fatalf("ext %s (no binary): expected CRITICAL truncated against random decoy, got %+v", tc.ext, fs)
			}
			_ = os.Remove(sibling)

			// 2. Inode swap + random-byte decoy MUST alert CRITICAL inode_swap.
			if err := os.WriteFile(logPath, plain, 0o644); err != nil {
				t.Fatal(err)
			}
			_ = ic.AuditLogIntegrity(ctx)
			if err := os.WriteFile(sibling, decoy, 0o644); err != nil {
				t.Fatal(err)
			}
			replacement := logPath + ".replacement"
			if err := os.WriteFile(replacement, []byte("new log\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(replacement, logPath); err != nil {
				t.Fatal(err)
			}
			fsSwap := ic.AuditLogIntegrity(ctx)
			if len(fsSwap) != 1 || fsSwap[0].Kind != "inode_swap" || fsSwap[0].Severity != core.SeverityCritical {
				t.Fatalf("ext %s (no binary): expected CRITICAL inode_swap against random decoy, got %+v", tc.ext, fsSwap)
			}
			_ = os.Remove(sibling)
		}
	})
}

func TestV050AuditPersistenceV2ToV3SymlinkMigration(t *testing.T) {
	systemdDir := filepath.Join(t.TempDir(), "etc", "systemd", "system")
	libSystemdDir := filepath.Join(t.TempDir(), "lib", "systemd", "system")
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(libSystemdDir, 0o755); err != nil {
		t.Fatal(err)
	}

	sshUnitContent := []byte("[Unit]\nDescription=OpenBSD Secure Shell server\n")
	sshRealUnit := filepath.Join(libSystemdDir, "ssh.service")
	if err := os.WriteFile(sshRealUnit, sshUnitContent, 0o644); err != nil {
		t.Fatal(err)
	}
	evilUnit := filepath.Join(libSystemdDir, "evil.service")
	if err := os.WriteFile(evilUnit, []byte("[Service]\nExecStart=/tmp/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Existing systemd alias and mask symlinks (the exact v0.4.2 upgrade false-alert trigger!).
	sshdAlias := filepath.Join(systemdDir, "sshd.service")
	maskedUnit := filepath.Join(systemdDir, "masked.service")
	regularUnit := filepath.Join(systemdDir, "app.service")
	if err := os.Symlink(sshRealUnit, sshdAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", maskedUnit); err != nil {
		t.Fatal(err)
	}
	appContent := []byte("[Service]\nExecStart=/usr/bin/app\n")
	if err := os.WriteFile(regularUnit, appContent, 0o644); err != nil {
		t.Fatal(err)
	}

	// Legacy v2 baseline stored raw sha256 content hashes (NOT "symlink:<hash>") for symlinks!
	hash16 := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])[:16]
	}
	v2Baseline := map[string]string{
		persistenceBaselineSchemaKey: "v2",
		sshdAlias:                    hash16(sshUnitContent),
		maskedUnit:                   hash16(nil),
		regularUnit:                  hash16(appContent),
	}
	rawV2, _ := json.Marshal(v2Baseline)
	bs := &narrowMemBaselineStore{}
	_ = bs.SetBaseline(context.Background(), "persistence_hashes:hub-de-1", string(rawV2))

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.procRoot = t.TempDir()
	ic.passwdPath = filepath.Join(t.TempDir(), "no-passwd")
	ic.persistenceGlobs = []string{filepath.Join(systemdDir, "*.service")}
	ic.SetBaselineStore(bs)

	// Pass 1 (v2 -> v3 upgrade): ZERO false persistence_symlink alerts!
	if fs := ic.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 findings on v2 -> v3 migration of existing systemd symlinks, got %+v", fs)
	}

	// Verify baseline migrated cleanly to v3 with "symlink:<hash>" format persisted.
	b, err := bs.GetBaseline(context.Background(), "persistence_hashes:hub-de-1")
	if err != nil || b == nil {
		t.Fatalf("missing persisted v3 baseline: %v", err)
	}
	var saved map[string]string
	if err := json.Unmarshal([]byte(b.ValueJSON), &saved); err != nil {
		t.Fatal(err)
	}
	if saved[persistenceBaselineSchemaKey] != "v3" {
		t.Fatalf("schema = %q, want v3", saved[persistenceBaselineSchemaKey])
	}
	if !strings.HasPrefix(saved[sshdAlias], "symlink:") || !strings.HasPrefix(saved[maskedUnit], "symlink:") {
		t.Fatalf("expected symlink entries migrated to symlink:<hash>, got sshd=%q masked=%q", saved[sshdAlias], saved[maskedUnit])
	}

	// Pass 2 (steady state on v3): ZERO findings.
	if fs := ic.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 findings in v3 steady state, got %+v", fs)
	}

	// Pass 3 (post-upgrade attack on v3): replacing a regular file with a symlink MUST fire SeverityHigh!
	if err := os.Remove(regularUnit); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilUnit, regularUnit); err != nil {
		t.Fatal(err)
	}
	fsSwap := ic.AuditPersistence()
	if len(fsSwap) != 1 || fsSwap[0].Rule != "persistence_symlink" || fsSwap[0].File != regularUnit || fsSwap[0].Severity != core.SeverityHigh {
		t.Fatalf("expected SeverityHigh persistence_symlink on post-upgrade regular->symlink swap, got %+v", fsSwap)
	}

	// Pass 4 (retarget migrated symlink on v3): MUST ALSO fire SeverityHigh!
	if err := os.Remove(sshdAlias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(evilUnit, sshdAlias); err != nil {
		t.Fatal(err)
	}
	fsRetarget := ic.AuditPersistence()
	if len(fsRetarget) != 1 || fsRetarget[0].Rule != "persistence_symlink" || fsRetarget[0].File != sshdAlias || fsRetarget[0].Severity != core.SeverityHigh {
		t.Fatalf("expected SeverityHigh persistence_symlink on symlink retarget, got %+v", fsRetarget)
	}

	// Adversarial check: during a schema upgrade, if a baseline entry ALREADY had "symlink:<old>"
	// and its target changed, it MUST NOT be silently suppressed.
	retargetV2 := map[string]string{
		persistenceBaselineSchemaKey: "v2",
		sshdAlias:                    "symlink:0000111122223333",
	}
	rawRetargetV2, _ := json.Marshal(retargetV2)
	bs2 := &narrowMemBaselineStore{}
	_ = bs2.SetBaseline(context.Background(), "persistence_hashes:hub-de-2", string(rawRetargetV2))
	ic2 := NewIntrusionCollector("hub-de-2", time.Minute, nil, nil, nil)
	ic2.procRoot = t.TempDir()
	ic2.passwdPath = filepath.Join(t.TempDir(), "no-passwd")
	ic2.persistenceGlobs = []string{sshdAlias}
	ic2.SetBaselineStore(bs2)
	fsExistingSymChanged := ic2.AuditPersistence()
	if len(fsExistingSymChanged) != 1 || fsExistingSymChanged[0].Rule != "persistence_symlink" {
		t.Fatalf("expected changed symlink:<old> entry to still alert during schema upgrade, got %+v", fsExistingSymChanged)
	}
}

func encodeV052ProcIPv4Port(ipStr string, port uint16) string {
	addr := netip.MustParseAddr(ipStr).As4()
	v := binary.NativeEndian.Uint32(addr[:])
	return fmt.Sprintf("%08X:%04X", v, port)
}

func TestV052FanotifyOwnerSSHConfigReadSuppressionAndInvariants(t *testing.T) {
	procRoot := t.TempDir()
	vigilDir := filepath.Join(t.TempDir(), "etc-vigil")
	dataDir := filepath.Join(t.TempDir(), "var-lib-vigil")
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(filepath.Join(vigilDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tls"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(vigilDir, "config.yaml")
	envPath := filepath.Join(vigilDir, "vigil.env")
	nodeKey := filepath.Join(dataDir, "keys", "node.key")
	tlsKey := filepath.Join(dataDir, "tls", "tls.key")
	ephTok := filepath.Join(dataDir, "ephemeral_web_token")
	customCanary := filepath.Join(t.TempDir(), "canary.txt")

	for _, f := range []struct {
		path string
		body string
	}{
		{cfgPath, "role: hub\ntelegram:\n  bot_token: '123456789:secretBotTokenValueABC'\n"},
		{envPath, "OPENAI_API_KEY=sk-secret-env-key\n"},
		{nodeKey, "-----BEGIN PRIVATE KEY-----\nsecret\n"},
		{tlsKey, "-----BEGIN PRIVATE KEY-----\ntls-secret\n"},
		{ephTok, "ephemeral-secret-token-value\n"},
		{customCanary, "canary-secret\n"},
	} {
		if err := os.WriteFile(f.path, []byte(f.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	selfBin := filepath.Join(binDir, "vigil")
	pyBin := filepath.Join(binDir, "python3")
	awkBin := filepath.Join(binDir, "awk")
	_ = os.WriteFile(selfBin, []byte("ELF-vigil-self-binary"), 0o755)
	_ = os.WriteFile(pyBin, []byte("ELF-python3-binary"), 0o755)
	_ = os.WriteFile(awkBin, []byte("ELF-awk-binary"), 0o755)

	selfID, err := computeExeIdentity(selfBin)
	if err != nil || !selfID.valid || selfID.size == 0 {
		t.Fatalf("computeExeIdentity failed: %+v err=%v", selfID, err)
	}

	mkProc := func(pid, ppid int, comm, exeTarget string, realUID, effUID int) {
		t.Helper()
		d := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, realUID, effUID, effUID, effUID)
		_ = os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644)
		_ = os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		if exeTarget != "" {
			_ = os.Symlink(exeTarget, filepath.Join(d, "exe"))
		}
	}

	// Owner non-interactive root SSH tree: sshd (9000) -> sudo (9001) -> python3 (9002),
	// plus non-root child (9003) from the same verified SSH session (UID 1000).
	mkProc(9000, 1, "sshd", "/usr/sbin/sshd", 0, 0)
	_ = os.Symlink("socket:[90001]", filepath.Join(procRoot, "9000", "fd", "3"))
	mkProc(9001, 9000, "sudo", "/usr/bin/sudo", 0, 0)
	mkProc(9002, 9001, "python3", pyBin, 0, 0)
	mkProc(9003, 9000, "python3", pyBin, 1000, 1000)

	// Non-owner / attacker SSH tree: sshd (9100) -> python3 (9101)
	mkProc(9100, 1, "sshd", "/usr/sbin/sshd", 0, 0)
	_ = os.Symlink("socket:[91001]", filepath.Join(procRoot, "9100", "fd", "3"))
	mkProc(9101, 9100, "python3", pyBin, 0, 0)

	// Local non-SSH awk process (9200) and verified self CLI binary (9300).
	mkProc(9200, 1, "awk", awkBin, 0, 0)
	mkProc(9300, 1, "vigil", selfBin, 0, 0)

	_ = os.MkdirAll(filepath.Join(procRoot, "net"), 0o755)
	tcpTable := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeV052ProcIPv4Port("10.0.0.1", 22) + " " + encodeV052ProcIPv4Port("203.0.113.88", 41111) + " 01 00000000:00000000 00:00000000 00000000     0        0 90001 1 0000000000000000\n" +
		"   1: " + encodeV052ProcIPv4Port("10.0.0.1", 22) + " " + encodeV052ProcIPv4Port("198.51.100.77", 42222) + " 01 00000000:00000000 00:00000000 00000000     0        0 91001 1 0000000000000000\n"
	_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(tcpTable), 0o644)

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyV052"}
	g := policy.NewGuard(cfg)
	g.SetProcRoot(procRoot)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.WhitelistOwnerIP("203.0.113.88", time.Hour, "owner test")

	ic := NewIntrusionCollector("hub-de-1", time.Minute, g, []string{customCanary}, nil)
	ic.procRoot = procRoot
	ic.SetConfigDir(vigilDir)
	ic.SetDataDir(dataDir)
	ic.SetSelfExeIdentityFunc(func() selfExeIdentity { return selfID })

	var maydays []core.Signal
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		maydays = append(maydays, sig)
	})
	now := time.Now().UTC()

	// 1. Owner non-interactive root SSH read-only access on config dir and config.yaml -> SUPPRESSED
	//    and MUST NOT trigger SuppressSelfWrite (must not blind inotify for other PIDs).
	for _, tc := range []struct {
		label string
		path  string
		mask  uint64
	}{
		{"owner read config dir", vigilDir, fanOpen},
		{"owner read config.yaml", cfgPath, fanOpen},
	} {
		maydays = nil
		_, suppressed := ic.handleFanotifyEvent(procRoot, "/proc/self/exe", tc.path, tc.mask, 9002, 1, now, nil)
		if !suppressed || len(maydays) != 0 {
			t.Fatalf("%s: expected verified root owner SSH read-only access suppressed without MAYDAY, suppressed=%v maydays=%d", tc.label, suppressed, len(maydays))
		}
	}
	if ic.isSelfWriteSuppressed(cfgPath, now.Add(time.Second)) {
		t.Fatal("fanotify read-only owner suppression MUST NOT arm SuppressSelfWrite / inotify blind window")
	}

	// 2. Owner SSH write/modify on config.yaml, ANY access to vigil.env / ephemeral_web_token / swap files,
	//    non-root UID reads, private keys, and custom canaries MUST ALWAYS fire CRITICAL MAYDAY!
	swapPath := filepath.Join(vigilDir, ".config.yaml.swp")
	for _, tc := range []struct {
		label string
		path  string
		mask  uint64
		pid   int
	}{
		{"owner write config.yaml", cfgPath, fanModify, 9002},
		{"owner read vigil.env", envPath, fanOpen, 9002},
		{"owner write vigil.env", envPath, fanModify, 9002},
		{"owner read ephemeral_web_token", ephTok, fanOpen, 9002},
		{"owner write editor swap", swapPath, fanModify, 9002},
		{"owner non-root read config.yaml", cfgPath, fanOpen, 9003},
		{"owner read node.key", nodeKey, fanOpen, 9002},
		{"owner write node.key", nodeKey, fanModify, 9002},
		{"owner read tls.key", tlsKey, fanOpen, 9002},
		{"owner read key swap", filepath.Join(dataDir, "keys", "node.key.swp"), fanModify, 9002},
		{"owner read custom canary", customCanary, fanOpen, 9002},
	} {
		maydays = nil
		sig, suppressed := ic.handleFanotifyEvent(procRoot, "/proc/self/exe", tc.path, tc.mask, tc.pid, 1, now, nil)
		if suppressed || len(maydays) != 1 || sig.Severity != core.SeverityCritical {
			t.Fatalf("%s: expected CRITICAL MAYDAY, got suppressed=%v maydays=%d sig=%+v", tc.label, suppressed, len(maydays), sig)
		}
	}

	// 3. Non-owner SSH (9101) or local awk (9200) reading/writing config/env/token -> ALWAYS CRITICAL MAYDAY!
	for _, pid := range []int{9101, 9200} {
		for _, p := range []string{cfgPath, envPath, ephTok} {
			maydays = nil
			sig, suppressed := ic.handleFanotifyEvent(procRoot, "/proc/self/exe", p, fanOpen, pid, 1, now, nil)
			if suppressed || len(maydays) != 1 || sig.Severity != core.SeverityCritical {
				t.Fatalf("untrusted pid %d reading %s: expected CRITICAL MAYDAY, suppressed=%v maydays=%d", pid, p, suppressed, len(maydays))
			}
		}
	}

	// 4. Fast cached metadata path in verifySelfBinaryPID works for self binary (9300) and fails when mutated!
	if !ic.isVerifiedSelfBinaryReadOnly(9300, cfgPath, true) {
		t.Fatal("expected verified self binary 9300 to pass fast metadata check")
	}
	if !ic.isVerifiedSelfBinaryReadOnly(9300, ephTok, true) {
		t.Fatal("expected verified self binary 9300 to read ephemeral_web_token")
	}
	_ = os.WriteFile(selfBin, []byte("ELF-tampered-different-size"), 0o755)
	if ic.isVerifiedSelfBinaryReadOnly(9300, cfgPath, true) {
		t.Fatal("expected modified binary to fail verifySelfBinaryPID")
	}
}
