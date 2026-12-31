package collector

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execsafe"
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
		origLook := extDecompressLookPathFn
		origCmd := extDecompressCommandFn
		t.Cleanup(func() {
			extDecompressLookPathFn = origLook
			extDecompressCommandFn = origCmd
		})
		extDecompressLookPathFn = func(bin string) (string, error) {
			if bin == "zstd" {
				return zstdBin, nil
			}
			return "", os.ErrNotExist
		}
		extDecompressCommandFn = func(cctx context.Context, bin string, args ...string) (*exec.Cmd, error) {
			if bin == "zstd" {
				return execsafe.CommandContextPath(cctx, nil, zstdBin, args...)
			}
			return nil, os.ErrNotExist
		}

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
		if _, err := execsafe.LookPath("xz"); err != nil {
			t.Skip("xz binary not installed in safe PATH")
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
		origLook := extDecompressLookPathFn
		origCmd := extDecompressCommandFn
		t.Cleanup(func() {
			extDecompressLookPathFn = origLook
			extDecompressCommandFn = origCmd
		})
		extDecompressLookPathFn = func(bin string) (string, error) {
			if bin == "zstd" {
				return zstdFail, nil
			}
			return "", os.ErrNotExist
		}
		extDecompressCommandFn = func(cctx context.Context, bin string, args ...string) (*exec.Cmd, error) {
			if bin == "zstd" {
				return execsafe.CommandContextPath(cctx, nil, zstdFail, args...)
			}
			return nil, os.ErrNotExist
		}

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

	t.Run("poisoned_ambient_PATH_zstd_ignored_by_execsafe_lookup", func(t *testing.T) {
		if _, err := execsafe.LookPath("zstd"); err == nil {
			t.Skip("system zstd already installed in safe PATH")
		}
		dir := t.TempDir()
		evilDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(evilDir, "zstd"), []byte("#!/bin/sh\nhead -c 1024 /dev/zero\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", evilDir+":"+os.Getenv("PATH"))
		archive := filepath.Join(dir, "syslog.1.zst")
		if err := os.WriteFile(archive, []byte("payload"), 0o644); err != nil {
			t.Fatal(err)
		}
		if handled, valid := hasValidExternalCompressedSiblingContinuity(archive, "zstd", 4096, "", 0); handled || valid {
			t.Fatalf("expected poisoned ambient PATH zstd ignored (handled=false, valid=false), got (%v, %v)", handled, valid)
		}
	})

	t.Run("missing_zstd_and_xz_binaries_fail_closed_against_random_byte_decoys", func(t *testing.T) {
		origLook := extDecompressLookPathFn
		t.Cleanup(func() {
			extDecompressLookPathFn = origLook
		})
		extDecompressLookPathFn = func(string) (string, error) {
			return "", os.ErrNotExist
		}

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

func TestIntrusionConfigSecretsLiveWatcherAndHardlinkAndSubdirCreate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
	root := t.TempDir()
	vigilDir := filepath.Join(root, "etc", "vigil")
	dataDir := filepath.Join(root, "var", "lib", "vigil")
	keysDir := filepath.Join(dataDir, "keys")
	tlsDir := filepath.Join(dataDir, "tls")
	outsideDir := filepath.Join(root, "outside")
	for _, d := range []string{vigilDir, keysDir, tlsDir, outsideDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cfgPath := filepath.Join(vigilDir, "config.yaml")
	nodeKey := filepath.Join(keysDir, "node.key")
	ephemeralTok := filepath.Join(dataDir, "ephemeral_web_token")
	if err := os.WriteFile(cfgPath, []byte("role: solo\nprovider:\n  api_key: sk-secret-live-test-1234567890abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nodeKey, []byte("ed25519-private-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ephemeralTok, []byte("ephemeral-master-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-create same-FS hardlink OUTSIDE watched directories before watcher starts!
	// Directory-only watches emit ZERO events when reading/writing through this hardlink;
	// direct inode watches MUST catch it.
	hardlinkKey := filepath.Join(outsideDir, "stolen_link.key")
	if err := os.Link(nodeKey, hardlinkKey); err != nil {
		t.Fatalf("failed to create hardlink: %v", err)
	}

	ic := NewIntrusionCollector("node-hardened", time.Minute, nil, nil, nil)
	ic.SetConfigDir(vigilDir)
	ic.SetDataDir(dataDir)

	resolved := ic.resolveCanaryWatchPaths()
	for _, want := range []string{cfgPath, nodeKey, ephemeralTok} {
		if !slices.Contains(resolved, want) {
			t.Fatalf("expected direct inode watch for %s in %v", want, resolved)
		}
	}

	hits := make(chan core.Signal, 64)
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		select {
		case hits <- sig:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ic.StartCanaryWatcher(ctx, ready)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()
	<-ready

	waitForPath := func(label, wantPath string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case sig := <-hits:
				p, _ := sig.RawData["path"].(string)
				mayday, _ := sig.RawData["mayday"].(bool)
				if p == wantPath && mayday && sig.Severity == core.SeverityCritical && sig.ForceImmediate {
					return
				}
			case <-deadline:
				t.Fatalf("%s: timed out waiting for CRITICAL MAYDAY on %s", label, wantPath)
			}
		}
	}

	// 1. External read-only open of config.yaml containing plaintext secrets -> CRITICAL MAYDAY!
	if err := exec.Command("cat", cfgPath).Run(); err != nil {
		t.Fatal(err)
	}
	waitForPath("read secret config.yaml", cfgPath)

	// 2. External read-only open of ephemeral_web_token -> CRITICAL MAYDAY!
	if err := exec.Command("cat", ephemeralTok).Run(); err != nil {
		t.Fatal(err)
	}
	waitForPath("read ephemeral_web_token", ephemeralTok)

	// 3. Hardlink read outside watched dir -> direct inode watch on node.key catches it!
	if err := exec.Command("cat", hardlinkKey).Run(); err != nil {
		t.Fatal(err)
	}
	waitForPath("hardlink read of node.key", nodeKey)

	// 4. Creating a new subdirectory and then a file inside it -> IN_CREATE dynamically watches new subdir!
	newSub := filepath.Join(vigilDir, "newsub")
	if err := os.Mkdir(newSub, 0o700); err != nil {
		t.Fatal(err)
	}
	waitForPath("mkdir newsub", newSub)

	subFile := filepath.Join(newSub, "implant.env")
	if err := os.WriteFile(subFile, []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitForPath("create file in newly created subdir", subFile)
}

func TestIntrusionWatcherAsyncMaydayNonBlockingAndOverflowAlerts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
	root := t.TempDir()
	keysDir := filepath.Join(root, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	k1 := filepath.Join(keysDir, "a.key")
	k2 := filepath.Join(keysDir, "b.key")
	_ = os.WriteFile(k1, []byte("k1"), 0o600)
	_ = os.WriteFile(k2, []byte("k2"), 0o600)

	ic := NewIntrusionCollector("node-async", time.Minute, nil, nil, nil)
	ic.SetConfigDir(filepath.Join(root, "no-etc"))
	ic.SetDataDir(root)

	// Block the first onMayday call until released; verify watcher does NOT stall!
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callCount atomic.Int32
	gotSecond := make(chan struct{}, 1)

	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		n := callCount.Add(1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		if p, _ := sig.RawData["path"].(string); p == k2 {
			select {
			case gotSecond <- struct{}{}:
			default:
			}
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ic.runInotifyWatcher(ctx, []string{keysDir, k1, k2}, false, ready)
	}()
	<-ready

	if _, err := os.ReadFile(k1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		close(releaseFirst)
		cancel()
		<-done
		t.Fatal("timed out waiting for first onMayday callback")
	}

	// While callback #1 is blocked, trigger event #2; watcher loop must enqueue it immediately
	// without stalling, then once released callback #2 executes cleanly.
	if _, err := os.ReadFile(k2); err != nil {
		t.Fatal(err)
	}
	close(releaseFirst)

	select {
	case <-gotSecond:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatal("timed out waiting for second event queued while first onMayday was blocked")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not exit cleanly after cancel")
	}

	// Verify overflow & watch_error alerts emit SeverityCritical + ForceImmediate + mayday=true.
	var alerts []core.Signal
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		alerts = append(alerts, sig)
	})
	ov := ic.emitWatcherAlert("queue_overflow", "fanotify", "", "FAN_Q_OVERFLOW", nil)
	we := ic.emitWatcherAlert("watch_error", "inotify", "/etc/vigil", "no space left on device", nil)
	if ov.Severity != core.SeverityCritical || !ov.ForceImmediate || ov.RawData["mayday"] != true {
		t.Fatalf("unexpected overflow alert: %+v", ov)
	}
	if we.Severity != core.SeverityCritical || !we.ForceImmediate || we.RawData["mayday"] != true {
		t.Fatalf("unexpected watch_error alert: %+v", we)
	}
	if len(alerts) != 2 {
		t.Fatalf("expected 2 watcher alerts dispatched, got %d", len(alerts))
	}
}

func TestAuditPersistenceFIFOSymlinkSafetyAndDeliveryConfirmedBaseline(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "evil.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	zeroLink := filepath.Join(dir, "zero_link")
	if err := os.Symlink("/dev/zero", zeroLink); err != nil {
		t.Fatalf("symlink /dev/zero: %v", err)
	}
	realFile := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(realFile, []byte("ssh-ed25519 AAAA-initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bs := &narrowMemBaselineStore{}
	procDir := t.TempDir()

	ic := NewIntrusionCollector("node-fifo", time.Minute, nil, nil, nil)
	ic.procRoot = procDir
	ic.passwdPath = filepath.Join(dir, "no-passwd")
	ic.groupPath = filepath.Join(dir, "no-group")
	ic.envRoots = []string{filepath.Join(dir, "no-env")}
	ic.suidScanDirs = []string{filepath.Join(dir, "no-suid")}
	ic.watchLogPaths = nil
	ic.SetJournaldChecker(func(context.Context) bool { return true })
	ic.persistenceGlobs = []string{fifoPath, zeroLink, realFile}
	ic.SetBaselineStore(bs)

	filterDrift := func(sigs []core.Signal) []core.Signal {
		var out []core.Signal
		for _, s := range sigs {
			if s.RawData != nil && s.RawData["rule"] == "persistence_drift" {
				out = append(out, s)
			}
		}
		return out
	}

	// 1. Pass 1 must complete promptly without hanging on FIFO or OOMing on /dev/zero symlink.
	start := time.Now()
	mgr := NewManager(nil, nil, 10*time.Minute)
	mgr.Register(ic)
	accepted := filterDrift(mgr.CollectOnce(context.Background()))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("AuditPersistence took too long (%v) on FIFO/symlink", elapsed)
	}
	if len(accepted) != 0 {
		t.Fatalf("expected 0 persistence_drift signals on initial baseline pass, got %+v", accepted)
	}

	// 2. Edit #1 while delivery FAILS (handler returns false): baseline MUST NOT be updated,
	// so retry after failure STILL emits persistence_drift!
	if err := os.WriteFile(realFile, []byte("ssh-ed25519 AAAA-initial\nssh-ed25519 BBBB-edit1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var delivered []core.Signal
	allowDelivery := false
	mgr.SetSignalHandlerWithResult(func(_ context.Context, sig core.Signal) bool {
		if !allowDelivery {
			return false
		}
		delivered = append(delivered, sig)
		return true
	})

	if got := filterDrift(mgr.CollectOnce(context.Background())); len(got) != 0 {
		t.Fatalf("expected 0 accepted persistence_drift signals while handler rejects delivery, got %+v", got)
	}

	// Enable delivery -> Edit #1 MUST still be detected and delivered with ForceImmediate=true + hash!
	allowDelivery = true
	got1 := filterDrift(mgr.CollectOnce(context.Background()))
	if len(got1) != 1 || !got1[0].ForceImmediate || got1[0].RawData["hash"] == "" {
		t.Fatalf("expected ForceImmediate persistence_drift with hash on retry, got %+v", got1)
	}

	// 3. Edit #2 within 6h (same second!): different content hash MUST bypass 6h dedup!
	if err := os.WriteFile(realFile, []byte("ssh-ed25519 AAAA-initial\nssh-ed25519 CCCC-edit2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got2 := filterDrift(mgr.CollectOnce(context.Background()))
	if len(got2) != 1 || got2[0].RawData["hash"] == got1[0].RawData["hash"] {
		t.Fatalf("expected second edit within 6h to bypass dedup via content hash, got %+v (prev=%+v)", got2, got1)
	}
}

func TestAuditPersistenceAndIsolationExpandedCoverage(t *testing.T) {
	root := t.TempDir()
	// 1. Custom /etc/passwd home dir outside /home/* -> .ssh/authorized_keys monitored.
	svcHome := filepath.Join(root, "var", "www")
	sshDir := filepath.Join(svcHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	authKeys := filepath.Join(sshDir, "authorized_keys")
	_ = os.WriteFile(authKeys, []byte("ssh-ed25519 initial\n"), 0o600)

	passwdFile := filepath.Join(root, "passwd")
	_ = os.WriteFile(passwdFile, []byte("root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www:"+svcHome+":/usr/sbin/nologin\n"), 0o644)

	paths := passwdSSHAuthorizedKeysPaths(passwdFile)
	if !slices.Contains(paths, authKeys) {
		t.Fatalf("expected %s discovered from /etc/passwd homes, got %v", authKeys, paths)
	}

	// 2. /var/tmp/ & /run/ suspicious_exec_path + non-system deleted_binary SeverityHigh.
	procDir := filepath.Join(root, "proc")
	for _, p := range []struct {
		pid, exe, comm string
	}{
		{"41001", "/var/tmp/dropper", "dropper"},
		{"41002", "/run/implant", "implant"},
		{"41003", "/home/deploy/backdoor (deleted)", "backdoor"},
		{"41004", "/usr/sbin/sshd (deleted)", "sshd"},
	} {
		d := filepath.Join(procDir, p.pid)
		_ = os.MkdirAll(d, 0o755)
		_ = os.Symlink(p.exe, filepath.Join(d, "exe"))
		_ = os.WriteFile(filepath.Join(d, "comm"), []byte(p.comm+"\n"), 0o644)
	}

	// 3. Privileged group drift (wheel/shadow/disk) -> SeverityHigh on drift.
	groupFile := filepath.Join(root, "group")
	_ = os.WriteFile(groupFile, []byte("root:x:0:\nwheel:x:10:alice\nshadow:x:42:\ndisk:x:6:\n"), 0o644)

	// 4. Recursive SUID & SGID in nested subdir (depth 3 <= 4).
	tmpRoot := filepath.Join(root, "tmp")
	nested := filepath.Join(tmpRoot, "a", "b", "c")
	_ = os.MkdirAll(nested, 0o755)
	sgidBin := filepath.Join(nested, "helper_sgid")
	_ = os.WriteFile(sgidBin, []byte("#!/bin/sh\n"), 0o755)
	if err := os.Chmod(sgidBin, 0o755|os.ModeSetgid); err != nil {
		t.Fatalf("chmod sgid: %v", err)
	}

	ic := NewIntrusionCollector("node-cov", time.Minute, nil, nil, nil)
	ic.procRoot = procDir
	ic.passwdPath = passwdFile
	ic.groupPath = groupFile
	ic.envRoots = []string{filepath.Join(root, "empty-env")}
	ic.suidScanDirs = []string{tmpRoot}
	ic.persistenceGlobs = []string{authKeys}

	pf := ic.AuditPersistence()
	var sawVarTmp, sawRun, sawNonSysDelHigh, sawSysDelInfo bool
	for _, f := range pf {
		switch {
		case f.Rule == "suspicious_exec_path" && f.File == "/var/tmp/dropper" && f.Severity == core.SeverityCritical:
			sawVarTmp = true
		case f.Rule == "suspicious_exec_path" && f.File == "/run/implant" && f.Severity == core.SeverityCritical:
			sawRun = true
		case f.Rule == "deleted_binary" && strings.Contains(f.File, "/home/deploy/backdoor") && f.Severity == core.SeverityHigh:
			sawNonSysDelHigh = true
		case f.Rule == "deleted_binary" && strings.Contains(f.File, "/usr/sbin/sshd") && f.Severity == core.SeverityInfo:
			sawSysDelInfo = true
		}
	}
	if !sawVarTmp || !sawRun || !sawNonSysDelHigh || !sawSysDelInfo {
		t.Fatalf("missing expected persistence exec findings: varTmp=%v run=%v nonSysHigh=%v sysInfo=%v all=%+v",
			sawVarTmp, sawRun, sawNonSysDelHigh, sawSysDelInfo, pf)
	}

	// Isolation pass 1 (baseline groups + recursive SGID detection).
	iso1 := ic.AuditIsolation()
	var sawSGID bool
	for _, f := range iso1 {
		if f.Rule == "unexpected_suid" && f.File == sgidBin && f.Severity == core.SeverityCritical {
			sawSGID = true
		}
	}
	if !sawSGID {
		t.Fatalf("expected recursive SGID binary %s detected, got %+v", sgidBin, iso1)
	}

	// Isolation pass 2: add attacker to wheel & shadow -> SeverityHigh!
	_ = os.WriteFile(groupFile, []byte("root:x:0:\nwheel:x:10:alice,mallory\nshadow:x:42:mallory\ndisk:x:6:\n"), 0o644)
	iso2 := ic.AuditIsolation()
	var sawWheelDrift, sawShadowDrift bool
	for _, f := range iso2 {
		if f.Rule == "privileged_group" && f.Severity == core.SeverityHigh {
			if strings.Contains(f.Detail, "wheel") {
				sawWheelDrift = true
			}
			if strings.Contains(f.Detail, "shadow") {
				sawShadowDrift = true
			}
		}
	}
	if !sawWheelDrift || !sawShadowDrift {
		t.Fatalf("expected SeverityHigh privileged_group drift for wheel & shadow, got %+v", iso2)
	}
}

func TestAuditLogIntegrityInPlaceScrubForgedGzipAndSiblingReuse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	initial := []byte(strings.Repeat("Dec 24 10:00:00 host sshd[101]: Failed password for root from 203.0.113.5 port 44444 ssh2\n", 100))
	if err := os.WriteFile(logPath, initial, 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-log-int", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(context.Context) bool { return true })

	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 baseline findings, got %+v", fs)
	}

	// 1. Equal-size in-place scrub on the SAME inode (replacing prefix bytes while preserving exact length).
	scrubbed := append([]byte(nil), initial...)
	copy(scrubbed[:40], []byte("Dec 24 10:00:00 host sshd[101]: SCRUBBED"))
	f, err := os.OpenFile(logPath, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(scrubbed, 0); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	fsScrub := ic.AuditLogIntegrity(ctx)
	if len(fsScrub) != 1 || fsScrub[0].Kind != "in_place_tamper" || fsScrub[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL in_place_tamper on equal-size in-place scrub, got %+v", fsScrub)
	}

	// 2. Forged gzip containing 64 KiB of repeated decoy bytes (wrong prefix!) MUST be rejected!
	var fakeGZ bytes.Buffer
	gw := gzip.NewWriter(&fakeGZ)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 65536))
	_ = gw.Close()
	if err := os.WriteFile(logPath+".1.gz", fakeGZ.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	fsForged := ic.AuditLogIntegrity(ctx)
	if len(fsForged) != 1 || fsForged[0].Kind != "truncated" {
		t.Fatalf("expected CRITICAL truncated rejecting forged repeated-byte gzip, got %+v", fsForged)
	}
	_ = os.Remove(logPath + ".1.gz")

	// 3. Reusing a legitimate rotated sibling to excuse a SECOND wipe within 2h MUST alert!
	if err := os.WriteFile(logPath, initial, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	if err := os.WriteFile(logPath+".1", initial, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fsLegit := ic.AuditLogIntegrity(ctx); len(fsLegit) != 0 {
		t.Fatalf("expected 0 findings on first legitimate rotation, got %+v", fsLegit)
	}
	// Refill and wipe again WITHOUT rotating a new sibling (stale .1 already consumed!).
	if err := os.WriteFile(logPath, initial, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fsReuse := ic.AuditLogIntegrity(ctx); len(fsReuse) != 1 || fsReuse[0].Kind != "truncated" {
		t.Fatalf("expected CRITICAL truncated when reusing already-consumed rotated sibling, got %+v", fsReuse)
	}

	// 4. Concurrent AuditLogIntegrity calls must remain race-free under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ic.AuditLogIntegrity(ctx)
		}()
	}
	wg.Wait()
}

func TestIntrusionVerifiedSelfBinaryReadOnlySuppressionAndAdversarialCases(t *testing.T) {
	root := t.TempDir()
	vigilDir := filepath.Join(root, "etc", "vigil")
	dataDir := filepath.Join(root, "var", "lib", "vigil")
	keysDir := filepath.Join(dataDir, "keys")
	tlsDir := filepath.Join(dataDir, "tls")
	procRoot := filepath.Join(root, "proc")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{vigilDir, keysDir, tlsDir, procRoot, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cfgPath := filepath.Join(vigilDir, "config.yaml")
	envPath := filepath.Join(vigilDir, "vigil.env")
	ephTok := filepath.Join(dataDir, "ephemeral_web_token")
	nodeKey := filepath.Join(keysDir, "node.key")
	hubKey := filepath.Join(keysDir, "hub.key")
	caKey := filepath.Join(tlsDir, "ca.key")
	tlsKey := filepath.Join(tlsDir, "tls.key")

	// Secret-bearing config.yaml so isWatchedConfigReadSafePath is FALSE.
	_ = os.WriteFile(cfgPath, []byte("role: hub\nprovider:\n  api_key: sk-secret-live-key-1234567890abcdef\n"), 0o600)
	_ = os.WriteFile(envPath, []byte("VIGIL_TELEGRAM_TOKEN=secret\n"), 0o600)
	_ = os.WriteFile(ephTok, []byte("eph-master-secret\n"), 0o600)
	_ = os.WriteFile(nodeKey, []byte("ed25519-node-key"), 0o600)
	_ = os.WriteFile(hubKey, []byte("ed25519-hub-key"), 0o600)
	_ = os.WriteFile(caKey, []byte("tls-ca-key"), 0o600)
	_ = os.WriteFile(tlsKey, []byte("tls-server-key"), 0o600)

	selfBytes := []byte("ELF-vigil-v0.4.1-production-binary-payload")
	selfBin := filepath.Join(binDir, "vigil")
	copyBin := filepath.Join(binDir, "vigil-copy") // identical bytes/SHA-256, different inode!
	awkBin := filepath.Join(binDir, "awk")
	catBin := filepath.Join(binDir, "cat")
	tamperedInPlaceBin := filepath.Join(binDir, "vigil-tampered")
	_ = os.WriteFile(selfBin, selfBytes, 0o755)
	_ = os.WriteFile(copyBin, selfBytes, 0o755)
	_ = os.WriteFile(awkBin, []byte("ELF-awk-binary"), 0o755)
	_ = os.WriteFile(catBin, []byte("ELF-cat-binary"), 0o755)
	_ = os.WriteFile(tamperedInPlaceBin, selfBytes, 0o755)

	selfID, err := computeExeIdentity(selfBin)
	if err != nil || !selfID.valid {
		t.Fatalf("computeExeIdentity(selfBin) failed: %v", err)
	}
	tamperedID, err := computeExeIdentity(tamperedInPlaceBin)
	if err != nil || !tamperedID.valid {
		t.Fatalf("computeExeIdentity(tamperedInPlaceBin) failed: %v", err)
	}
	// Overwrite tamperedInPlaceBin IN-PLACE (preserves (dev, ino), mutates SHA-256!).
	fTamper, err := os.OpenFile(tamperedInPlaceBin, os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fTamper.Write([]byte("ELF-trojanized-vigil-in-place-overwrite!")); err != nil {
		_ = fTamper.Close()
		t.Fatal(err)
	}
	_ = fTamper.Close()

	mkProc := func(pid int, exeTarget, comm, statusBody string) {
		t.Helper()
		dir := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if comm != "" {
			_ = os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644)
		}
		if statusBody != "" {
			_ = os.WriteFile(filepath.Join(dir, "status"), []byte(statusBody), 0o644)
		}
	}

	const (
		daemonPID    = 1000
		pidSelfRoot  = 2101 // verified self-binary, uid=0
		pidAwkRoot   = 2102 // external awk, uid=0
		pidCatRoot   = 2103 // external cat, uid=0
		pidNonRoot   = 2104 // same binary, uid=1000
		pidSetuid    = 2105 // same binary, real=1000 eff=0
		pidDropEff   = 2106 // same binary, real=0 eff=1000
		pidFSUID     = 2107 // same binary, real=0 eff=0 saved=0 fsuid=1000
		pidNoStatus  = 2108 // same binary, missing status file
		pidCopiedBin = 2109 // copied binary (same SHA-256, different inode), uid=0
		pidDeleted   = 2110 // deleted binary symlink target ending in " (deleted)", uid=0
		pidInPlace   = 2111 // same (dev, ino), mutated SHA-256 in-place, uid=0
	)
	mkProc(pidSelfRoot, selfBin, "vigil", "Name:\tvigil\nUid:\t0\t0\t0\t0\n")
	mkProc(pidAwkRoot, awkBin, "awk", "Name:\tawk\nUid:\t0\t0\t0\t0\n")
	mkProc(pidCatRoot, catBin, "cat", "Name:\tcat\nUid:\t0\t0\t0\t0\n")
	mkProc(pidNonRoot, selfBin, "vigil", "Name:\tvigil\nUid:\t1000\t1000\t1000\t1000\n")
	mkProc(pidSetuid, selfBin, "vigil", "Name:\tvigil\nUid:\t1000\t0\t0\t0\n")
	mkProc(pidDropEff, selfBin, "vigil", "Name:\tvigil\nUid:\t0\t1000\t0\t0\n")
	mkProc(pidFSUID, selfBin, "vigil", "Name:\tvigil\nUid:\t0\t0\t0\t1000\n")
	mkProc(pidNoStatus, selfBin, "vigil", "")
	mkProc(pidCopiedBin, copyBin, "vigil", "Name:\tvigil\nUid:\t0\t0\t0\t0\n")
	mkProc(pidDeleted, selfBin+" (deleted)", "vigil", "Name:\tvigil\nUid:\t0\t0\t0\t0\n")
	mkProc(pidInPlace, tamperedInPlaceBin, "vigil", "Name:\tvigil\nUid:\t0\t0\t0\t0\n")

	ic := NewIntrusionCollector("de-hub", time.Minute, nil, nil, nil)
	ic.procRoot = procRoot
	ic.SetConfigDir(vigilDir)
	ic.SetDataDir(dataDir)
	ic.SetAutoFreeze(true)
	ic.SetSelfExeIdentityFunc(func() selfExeIdentity { return selfID })

	var maydaySignals []core.Signal
	var frozenPIDs []int
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		maydaySignals = append(maydaySignals, sig)
	})
	ic.SetFreezePIDFunc(func(pid int) error {
		frozenPIDs = append(frozenPIDs, pid)
		return nil
	})

	resetRecorders := func() {
		maydaySignals = nil
		frozenPIDs = nil
	}

	now := time.Now()

	// 1. Verified uid=0 self-binary read-only open of secret-bearing config.yaml & ephemeral_web_token -> SUPPRESSED!
	for _, allowedPath := range []string{cfgPath, ephTok} {
		resetRecorders()
		if !ic.isVerifiedSelfBinaryReadOnly(pidSelfRoot, allowedPath, true) {
			t.Fatalf("expected isVerifiedSelfBinaryReadOnly=true for verified uid=0 self-binary reading %s", allowedPath)
		}
		_, suppressed := ic.handleFanotifyEvent(procRoot, "/proc/self/exe", allowedPath, fanOpen, pidSelfRoot, daemonPID, now, nil)
		if !suppressed || len(maydaySignals) != 0 || len(frozenPIDs) != 0 {
			t.Fatalf("expected verified self-binary read of %s suppressed without MAYDAY/freeze, got suppressed=%v mayday=%d frozen=%v",
				allowedPath, suppressed, len(maydaySignals), frozenPIDs)
		}
	}

	assertMayday := func(label string, pid int, path string, mask uint64) {
		t.Helper()
		resetRecorders()
		sig, suppressed := ic.handleFanotifyEvent(procRoot, "/proc/self/exe", path, mask, pid, daemonPID, now, nil)
		if suppressed {
			t.Fatalf("%s: expected CRITICAL MAYDAY (NOT suppressed) for pid=%d path=%s mask=0x%x", label, pid, path, mask)
		}
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate || sig.RawData["mayday"] != true {
			t.Fatalf("%s: expected SeverityCritical ForceImmediate mayday=true, got %+v", label, sig)
		}
		if len(maydaySignals) != 1 || len(frozenPIDs) != 1 || frozenPIDs[0] != pid {
			t.Fatalf("%s: expected onMayday + Auto-Freeze for pid=%d, got mayday=%d frozen=%v", label, pid, len(maydaySignals), frozenPIDs)
		}
	}

	// 2. Non-self binaries (awk, cat) reading secret-bearing config.yaml or ephemeral_web_token -> CRITICAL MAYDAY + Auto-Freeze!
	assertMayday("awk reading secret config.yaml", pidAwkRoot, cfgPath, fanOpen)
	assertMayday("cat reading secret config.yaml", pidCatRoot, cfgPath, fanOpen)
	assertMayday("cat reading ephemeral_web_token", pidCatRoot, ephTok, fanOpen)

	// 3. Non-root UIDs (non-root, setuid, dropped euid, non-zero fsuid, missing status) on same binary -> CRITICAL MAYDAY!
	for _, tc := range []struct {
		name string
		pid  int
	}{
		{"non-root uid=1000", pidNonRoot},
		{"setuid real=1000 eff=0", pidSetuid},
		{"dropped eff=1000", pidDropEff},
		{"non-zero fsuid=1000", pidFSUID},
		{"missing status file", pidNoStatus},
	} {
		if ic.isVerifiedSelfBinaryReadOnly(tc.pid, cfgPath, true) {
			t.Fatalf("%s: expected isVerifiedSelfBinaryReadOnly=false", tc.name)
		}
		assertMayday(tc.name, tc.pid, cfgPath, fanOpen)
	}

	// 4. Copied binary (same SHA-256, different inode) and deleted binary -> CRITICAL MAYDAY!
	assertMayday("copied binary different inode", pidCopiedBin, cfgPath, fanOpen)
	assertMayday("deleted binary exe link", pidDeleted, cfgPath, fanOpen)

	// 5a. Modified SHA-256 via hook (same dev/ino, mismatched digest) -> CRITICAL MAYDAY!
	ic.SetExeHashFunc(func(string) ([32]byte, error) {
		return sha256.Sum256([]byte("tampered-digest")), nil
	})
	if ic.isVerifiedSelfBinaryReadOnly(pidSelfRoot, cfgPath, true) {
		t.Fatalf("expected modified SHA-256 hook to fail isVerifiedSelfBinaryReadOnly")
	}
	assertMayday("modified SHA-256 hook", pidSelfRoot, cfgPath, fanOpen)
	ic.SetExeHashFunc(nil)

	// 5b. Real in-place overwrite on same (dev, ino) changing actual file SHA-256 -> CRITICAL MAYDAY!
	ic.SetSelfExeIdentityFunc(func() selfExeIdentity { return tamperedID })
	if ic.isVerifiedSelfBinaryReadOnly(pidInPlace, cfgPath, true) {
		t.Fatalf("expected in-place overwritten binary with same (dev,ino) to fail SHA-256 verification")
	}
	assertMayday("in-place overwritten binary same dev/ino", pidInPlace, cfgPath, fanOpen)
	ic.SetSelfExeIdentityFunc(func() selfExeIdentity { return selfID })

	// 6. Sensitive keys & vigil.env read by verified uid=0 self-binary -> ALWAYS CRITICAL MAYDAY!
	for _, secretFile := range []string{nodeKey, hubKey, caKey, tlsKey, envPath} {
		if ic.isVerifiedSelfBinaryReadOnly(pidSelfRoot, secretFile, true) {
			t.Fatalf("expected isVerifiedSelfBinaryReadOnly=false for sensitive file %s", secretFile)
		}
		assertMayday("verified self-binary reading "+filepath.Base(secretFile), pidSelfRoot, secretFile, fanOpen)
	}

	// 7. ANY write/close-write/metadata event by verified uid=0 self-binary on config.yaml or ephemeral_web_token -> ALWAYS CRITICAL MAYDAY!
	for _, writeMask := range []uint64{fanModify, fanCloseWrite, fanOpen | fanModify, fanOpen | fanCloseWrite, fanAttrib, fanDelete, fanMovedTo} {
		if ic.isVerifiedSelfBinaryReadOnly(pidSelfRoot, cfgPath, false) {
			t.Fatalf("expected isVerifiedSelfBinaryReadOnly(..., isReadOnly=false) == false")
		}
		assertMayday(fmt.Sprintf("verified self-binary write mask 0x%x on config.yaml", writeMask), pidSelfRoot, cfgPath, writeMask)
		assertMayday(fmt.Sprintf("verified self-binary write mask 0x%x on ephemeral_web_token", writeMask), pidSelfRoot, ephTok, writeMask)
	}
}

func TestAuditPersistenceSchemaUpgradeSilentSeedDriftAndSubsequentNewFile(t *testing.T) {
	watchDir := t.TempDir()
	procEmpty := t.TempDir()
	noPasswd := filepath.Join(t.TempDir(), "no-passwd")

	shortHash := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])[:16]
	}

	// Legacy v0.3.2 tracked files.
	existingOK := filepath.Join(watchDir, "crontab")
	existingTampered := filepath.Join(watchDir, "authorized_keys")
	_ = os.WriteFile(existingOK, []byte("0 * * * * root true\n"), 0o644)
	origAuth := "ssh-ed25519 AAAA-legit-key\n"
	_ = os.WriteFile(existingTampered, []byte(origAuth), 0o600)

	// Pre-existing OS files newly added by v0.4.0 expanded defaults (NOT in v0.3.2 baseline!).
	expandedFiles := []string{
		filepath.Join(watchDir, "pam_common_auth"),
		filepath.Join(watchDir, "profile_d_01.sh"),
		filepath.Join(watchDir, "cron_daily_apt"),
		filepath.Join(watchDir, "sshd_50_cloud.conf"),
		filepath.Join(watchDir, "udev_99_net.rules"),
	}
	for i, p := range expandedFiles {
		_ = os.WriteFile(p, []byte(fmt.Sprintf("# os default file %d\n", i)), 0o644)
	}

	// Seed legacy v0.3.2 baselines store WITHOUT __vigil_persistence_schema__!
	legacyBaseline := map[string]string{
		existingOK:       shortHash("0 * * * * root true\n"),
		existingTampered: shortHash(origAuth),
	}
	legacyJSON, err := json.Marshal(legacyBaseline)
	if err != nil {
		t.Fatal(err)
	}
	bs := &narrowMemBaselineStore{}
	_ = bs.SetBaseline(context.Background(), "persistence_hashes:node-upg", string(legacyJSON))

	// Attacker modifies an ALREADY-tracked file before v0.4.1 starts!
	_ = os.WriteFile(existingTampered, []byte(origAuth+"ssh-ed25519 BBBB-attacker-key\n"), 0o600)

	ic := NewIntrusionCollector("node-upg", time.Minute, nil, nil, nil)
	ic.procRoot = procEmpty
	ic.passwdPath = noPasswd
	ic.persistenceGlobs = []string{filepath.Join(watchDir, "*")}
	ic.SetBaselineStore(bs)

	// Pass 1 (upgrade from legacy v0.3.2 -> v2):
	// - MUST silently seed the 5 expanded pre-existing OS files (0 "new persistence file" alerts!)
	// - MUST STILL alert SeverityHigh on modified existingTampered!
	f1 := ic.AuditPersistence()
	var driftFindings []AuditFinding
	for _, f := range f1 {
		if f.Rule == "persistence_drift" {
			driftFindings = append(driftFindings, f)
		}
	}
	if len(driftFindings) != 1 || driftFindings[0].File != existingTampered ||
		driftFindings[0].Severity != core.SeverityHigh || !strings.Contains(driftFindings[0].Detail, "file modified") {
		t.Fatalf("expected exactly 1 SeverityHigh drift alert for modified existing file and 0 false alarms for 5 expanded files, got %+v", driftFindings)
	}

	// Verify persisted baseline now carries schema v2 and all 5 newly seeded expanded paths.
	savedB, err := bs.GetBaseline(context.Background(), "persistence_hashes:node-upg")
	if err != nil || savedB == nil {
		t.Fatalf("expected upgraded baseline persisted: b=%+v err=%v", savedB, err)
	}
	var savedMap map[string]string
	if err := json.Unmarshal([]byte(savedB.ValueJSON), &savedMap); err != nil {
		t.Fatalf("unmarshal upgraded baseline: %v", err)
	}
	if savedMap[persistenceBaselineSchemaKey] != currentPersistenceBaselineSchema {
		t.Fatalf("expected %s=%q in persisted baseline, got %q", persistenceBaselineSchemaKey, currentPersistenceBaselineSchema, savedMap[persistenceBaselineSchemaKey])
	}
	for _, p := range expandedFiles {
		if savedMap[p] == "" {
			t.Fatalf("expected expanded path %s silently seeded into persisted baseline", p)
		}
	}

	// Pass 2 (steady state on schema v2): 0 drift alerts.
	for _, f := range ic.AuditPersistence() {
		if f.Rule == "persistence_drift" {
			t.Fatalf("expected 0 drift alerts after schema upgrade settled, got %+v", f)
		}
	}

	// Pass 3 (subsequent brand-new attacker file dropped AFTER schema v2 upgrade): MUST alert immediately!
	attackerDrop := filepath.Join(watchDir, "cron_backdoor")
	_ = os.WriteFile(attackerDrop, []byte("* * * * * root /tmp/implant\n"), 0o644)

	// Simulate daemon restart reloading the upgraded v2 baseline from store too!
	icRestarted := NewIntrusionCollector("node-upg", time.Minute, nil, nil, nil)
	icRestarted.procRoot = procEmpty
	icRestarted.passwdPath = noPasswd
	icRestarted.persistenceGlobs = []string{filepath.Join(watchDir, "*")}
	icRestarted.SetBaselineStore(bs)

	f3 := icRestarted.AuditPersistence()
	var sawNewBackdoor bool
	for _, f := range f3 {
		if f.Rule == "persistence_drift" && f.File == attackerDrop &&
			f.Severity == core.SeverityHigh && strings.Contains(f.Detail, "new persistence file detected") {
			sawNewBackdoor = true
		}
	}
	if !sawNewBackdoor {
		t.Fatalf("expected SeverityHigh new persistence file alert for %s after v2 upgrade, got %+v", attackerDrop, f3)
	}

	// Fresh install MUST write persistenceBaselineSchemaKey = "v2" on initial pass.
	freshDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(freshDir, "initial_unit.service"), []byte("[Service]\nExecStart=/bin/true\n"), 0o644)
	bsFresh := &narrowMemBaselineStore{}
	icFresh := NewIntrusionCollector("node-fresh", time.Minute, nil, nil, nil)
	icFresh.procRoot = procEmpty
	icFresh.passwdPath = noPasswd
	icFresh.persistenceGlobs = []string{filepath.Join(freshDir, "*")}
	icFresh.SetBaselineStore(bsFresh)
	if fs := icFresh.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 findings on fresh install, got %+v", fs)
	}
	freshB, err := bsFresh.GetBaseline(context.Background(), "persistence_hashes:node-fresh")
	if err != nil || freshB == nil {
		t.Fatalf("expected fresh baseline saved, err=%v", err)
	}
	var freshMap map[string]string
	if err := json.Unmarshal([]byte(freshB.ValueJSON), &freshMap); err != nil {
		t.Fatal(err)
	}
	if freshMap[persistenceBaselineSchemaKey] != currentPersistenceBaselineSchema {
		t.Fatalf("expected fresh install to write %s=%q, got %+v", persistenceBaselineSchemaKey, currentPersistenceBaselineSchema, freshMap)
	}
}
