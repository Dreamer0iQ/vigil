package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestIntrusionConfigSecretsLiveWatcherAndHardlinkAndSubdirCreate(t *testing.T) {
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

func TestSurvivalMemAvailableZeroSnapshotRedactionROMountsAndNOHZ(t *testing.T) {
	procRoot := t.TempDir()
	// 1. MemAvailable: 0 kB with huge Shmem/Cached MUST stay 0 (never overwritten by MemFree+Buffers+Cached!).
	meminfo := strings.Join([]string{
		"MemTotal:        4194304 kB",
		"MemFree:           40960 kB",
		"MemAvailable:          0 kB",
		"Buffers:           10240 kB",
		"Cached:          3584000 kB",
		"Shmem:           3481600 kB",
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(procRoot, "meminfo"), []byte(meminfo), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "vmstat"), []byte("pswpin 100\npswpout 200\noom_kill 5\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "stat"), []byte("cpu  100 0 50 800 50 0 0 10 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "loadavg"), []byte("0.10 0.10 0.10 1/50 100\n"), 0o644)

	// Synthetic process with CLI secret + starttime.
	pidDir := filepath.Join(procRoot, "12345")
	_ = os.MkdirAll(pidDir, 0o755)
	_ = os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tcurl\nVmRSS:\t20480 kB\nUid:\t0\t0\t0\t0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("curl\x00-H\x00Authorization: Bearer sk-super-secret-token-1234567890abcdef\x00https://example.com\x00"), 0o644)
	// fields after ") ": state(0) .. utime(11)=500 stime(12)=100 .. starttime(19)=9000
	_ = os.WriteFile(filepath.Join(pidDir, "stat"), []byte("12345 (curl) S 1 1 1 0 -1 0 0 0 0 0 500 100 0 0 20 0 1 0 9000 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "io"), []byte("read_bytes: 1000\nwrite_bytes: 2000\n"), 0o644)

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	sc := NewSurvivalCollector("node-surv", 10*time.Second, nil)
	sc.SetProcRoot(procRoot)
	sc.SetNowFunc(func() time.Time { return now })
	sc.SetDiskPaths([]string{"/"})
	sc.SetStatDevFunc(func(string) (uint64, error) { return 1, nil })
	sc.SetStatfsFunc(func(string) (StatfsResult, error) {
		return StatfsResult{TotalBytes: 100 << 30, FreeBytes: 80 << 30, AvailBytes: 80 << 30, InodesTotal: 10000, InodesFree: 9000}, nil
	})

	// Pass 1: MemAvailable == 0 kB -> instant critical (bypasses hysteresis!) + redacted cmdline!
	sigs1, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m1 := sc.Latest()
	if m1.MemAvailBytes != 0 {
		t.Fatalf("CRITICAL BUG: MemAvailable: 0 kB was overwritten to %d bytes!", m1.MemAvailBytes)
	}
	if m1.Status != core.SurvivalCritical {
		t.Fatalf("expected SurvivalCritical on MemAvailable=0 kB, got %s", m1.Status)
	}
	if len(sigs1) == 0 || sigs1[0].Fingerprint != "survival:node-surv:mem" {
		t.Fatalf("expected instant critical survival:node-surv:mem signal bypassing hysteresis, got %+v", sigs1)
	}
	if len(m1.TopMem) == 0 || strings.Contains(m1.TopMem[0].Cmdline, "sk-super-secret-token") {
		t.Fatalf("expected ProcessUsage.Cmdline redacted, got %+v", m1.TopMem)
	}

	// 2. Snapshot(ctx) MUST NOT swallow /proc/vmstat OOM kill deltas before the next Collect!
	_ = os.WriteFile(filepath.Join(procRoot, "vmstat"), []byte("pswpin 100\npswpout 200\noom_kill 7\n"), 0o644)
	now = now.Add(5 * time.Second)
	snap, err := sc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.OOMKillsRecent != 2 {
		t.Fatalf("expected Snapshot to observe OOM delta=2, got %d", snap.OOMKillsRecent)
	}
	// Now Collect runs 5s later: it MUST STILL see OOM delta=2 and emit survival:node-surv:oom!
	now = now.Add(5 * time.Second)
	sigs2, err := sc.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sc.Latest().OOMKillsRecent != 2 {
		t.Fatalf("Snapshot swallowed OOM delta! Collect got OOMKillsRecent=%d, want 2", sc.Latest().OOMKillsRecent)
	}
	sawOOM := false
	for _, s := range sigs2 {
		if s.Fingerprint == "survival:node-surv:oom" && s.Severity == core.SeverityCritical && s.ForceImmediate {
			sawOOM = true
		}
	}
	if !sawOOM {
		t.Fatalf("expected survival:node-surv:oom signal after Snapshot, got %+v", sigs2)
	}

	// 3. NO_HZ /proc/stat counter regression (iowait regresses by 5 while steal advances 5 + user 1):
	// per-field delta clamping ensures dt = 1+5 = 6 (NOT 1), so StealPct <= 83.33% (NOT false 100%).
	prevCPU := cpuTotals{
		total: 1000, idle: 800, iowait: 50, steal: 10,
		fields: [8]uint64{100, 0, 40, 800, 50, 0, 0, 10}, hasFields: true,
	}
	curCPU := cpuTotals{
		total: 1001, idle: 800, iowait: 45, steal: 15, // iowait regressed -5, user +1, steal +5 -> raw total delta=1!
		fields: [8]uint64{101, 0, 40, 800, 45, 0, 0, 15}, hasFields: true,
	}
	cpuPct, ioPct, stealPct, ok := computeCPUPercentages(prevCPU, curCPU)
	if !ok || ioPct != 0 || stealPct >= 90 || cpuPct != 100 {
		t.Fatalf("unexpected NO_HZ CPU percentages: ok=%v cpu=%.2f io=%.2f steal=%.2f", ok, cpuPct, ioPct, stealPct)
	}

	// 4. parseProcMounts skips "ro" mounts and non-directory file bind mounts.
	roDir := t.TempDir()
	fileBind := filepath.Join(roDir, "resolv.conf")
	_ = os.WriteFile(fileBind, []byte("nameserver 1.1.1.1\n"), 0o644)
	mountsFile := filepath.Join(roDir, "mounts")
	mountsText := strings.Join([]string{
		"/dev/vda1 / ext4 rw,relatime 0 0",
		"/dev/loop1 /mnt/ro-img ext4 ro,relatime 0 0",
		"/dev/vda1 " + fileBind + " ext4 rw,relatime 0 0",
		"/dev/vdb1 /var/lib/postgresql xfs rw,noatime 0 0",
	}, "\n") + "\n"
	_ = os.WriteFile(mountsFile, []byte(mountsText), 0o644)
	gotMounts := parseProcMounts(mountsFile)
	if slices.Contains(gotMounts, "/mnt/ro-img") {
		t.Fatalf("expected read-only mount /mnt/ro-img skipped, got %v", gotMounts)
	}
	if slices.Contains(gotMounts, fileBind) {
		t.Fatalf("expected non-dir file bind mount %s skipped, got %v", fileBind, gotMounts)
	}
	if !slices.Contains(gotMounts, "/") || !slices.Contains(gotMounts, "/var/lib/postgresql") {
		t.Fatalf("expected writable / and /var/lib/postgresql kept, got %v", gotMounts)
	}

	// 5. PID reuse with different starttime must not produce bogus delta from old PID sample.
	_ = os.WriteFile(filepath.Join(pidDir, "stat"), []byte("12345 (curl) S 1 1 1 0 -1 0 0 0 0 0 90000 1000 0 0 20 0 1 0 99999 0 0\n"), 0o644)
	now = now.Add(10 * time.Second)
	_, _ = sc.Collect(context.Background())
	for _, p := range sc.Latest().TopCPU {
		if p.PID == 12345 && p.CPUPct != 0 {
			t.Fatalf("expected 0 CPU delta on PID reuse with new starttime, got %.2f%%", p.CPUPct)
		}
	}
}

type fakeBus struct {
	mu     sync.Mutex
	events []core.BusEvent
}

func (b *fakeBus) Publish(ev core.BusEvent) {
	b.mu.Lock()
	b.events = append(b.events, ev)
	b.mu.Unlock()
}

func (b *fakeBus) Subscribe(_ int) (<-chan core.BusEvent, func()) {
	ch := make(chan core.BusEvent)
	return ch, func() { close(ch) }
}

type panickingCollector struct{}

func (p panickingCollector) Name() string            { return "panicker" }
func (p panickingCollector) Interval() time.Duration { return time.Second }
func (p panickingCollector) Collect(context.Context) ([]core.Signal, error) {
	panic("boom-collector")
}

func TestManagerRedactionRecoveryClearFingerprintAndUrgentPrefixes(t *testing.T) {
	bus := &fakeBus{}
	mgr := NewManager(nil, bus, 10*time.Minute)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	mgr.nowFn = func() time.Time { return now }

	// 1. Redact Title and RawData before publishing to EventBus (SSE).
	sig := core.Signal{
		Source:      "survival",
		NodeID:      "n1",
		Fingerprint: "survival:n1:mem",
		Title:       "Alert token=sk-live-secret-1234567890abcdef1234567890",
		Severity:    core.SeverityHigh,
		RawData: map[string]any{
			"detail": "postgres://admin:supersecretpw@10.0.0.5:5432/vigil",
		},
	}
	if !mgr.Accept(context.Background(), sig) {
		t.Fatal("expected signal accepted")
	}
	if len(bus.events) != 1 {
		t.Fatalf("expected 1 bus event, got %d", len(bus.events))
	}
	pubSig := bus.events[0].Payload.(core.Signal)
	if strings.Contains(pubSig.Title, "sk-live-secret") {
		t.Fatalf("expected Title redacted before EventBus.Publish, got %q", pubSig.Title)
	}
	if strings.Contains(pubSig.RawData["detail"].(string), "supersecretpw") {
		t.Fatalf("expected RawData redacted before EventBus.Publish, got %+v", pubSig.RawData)
	}

	// 2. ClearFingerprintPrefix clears cached entries.
	mgr.ClearFingerprintPrefix("survival:n1:")
	if !mgr.Accept(context.Background(), sig) {
		t.Fatal("expected signal accepted after ClearFingerprintPrefix")
	}

	// 3. Urgent ForceImmediate prefixes include open_proxy:, unauth_redis:, unauth_docker:, persistence:, survival:...:oom.
	for _, fp := range []string{
		"open_proxy:n1:8080",
		"unauth_redis:n1:6379",
		"unauth_docker:n1:2375",
		"persistence:n1:persistence_drift:/etc/crontab",
		"survival:n1:oom",
	} {
		if !isUrgentForceImmediateSignal(core.Signal{Fingerprint: fp, ForceImmediate: true}) {
			t.Errorf("expected isUrgentForceImmediateSignal(%q) = true", fp)
		}
	}

	// 4. vuln: summary digest changes bypass 6h dedup!
	v1 := core.Signal{
		Source:      "vulns",
		NodeID:      "n1",
		Fingerprint: "vuln:n1:summary:critical",
		Severity:    core.SeverityCritical,
		RawData:     map[string]any{"count": 2, "digest": "aaaa1111bbbb2222"},
	}
	v2 := core.Signal{
		Source:      "vulns",
		NodeID:      "n1",
		Fingerprint: "vuln:n1:summary:critical",
		Severity:    core.SeverityCritical,
		RawData:     map[string]any{"count": 3, "digest": "cccc3333dddd4444"},
	}
	if !mgr.Accept(context.Background(), v1) {
		t.Fatal("expected initial vuln summary accepted")
	}
	if mgr.Accept(context.Background(), v1) {
		t.Fatal("expected identical vuln summary suppressed")
	}
	if !mgr.Accept(context.Background(), v2) {
		t.Fatal("expected changed vuln summary digest to bypass 6h dedup")
	}

	// 5. Collector panic recovery in CollectOnce.
	mgr.Register(panickingCollector{})
	_ = mgr.CollectOnce(context.Background())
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
