//go:build linux

package collector

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestIntrusionSetConfigDirCanaryReadWriteCertAndDedup(t *testing.T) {
	customDir := t.TempDir()
	cfgDir := filepath.Join(customDir, "etc")
	dataDir := filepath.Join(customDir, "data")
	tlsDir := filepath.Join(dataDir, "tls")
	keyDir := filepath.Join(dataDir, "keys")
	for _, d := range []string{cfgDir, tlsDir, keyDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.SetConfigDir(cfgDir)
	ic.SetDataDir(dataDir)
	ic.SetAutoFreeze(true)

	var frozenPID int
	ic.SetFreezePIDFunc(func(pid int) error {
		frozenPID = pid
		return nil
	})
	var maydayCalls int
	ic.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		maydayCalls++
	})

	// 1. Custom config dir must be in watched paths.
	paths := ic.candidateCanaryWatchPaths()
	foundCfgDir := false
	for _, p := range paths {
		if p == cfgDir {
			foundCfgDir = true
		}
	}
	if !foundCfgDir {
		t.Fatalf("expected custom config dir %s in watched paths: %v", cfgDir, paths)
	}

	// 2. Read-only open of public ca.crt is ignored by fanotify.
	caCert := filepath.Join(tlsDir, "ca.crt")
	now := time.Now()
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", caCert, fanOpen, 5555, 1, now); !ig {
		t.Fatalf("expected fanotify read-only open of public %s ignored", caCert)
	}
	// Modifying ca.crt is NOT ignored, and title says "TLS cert modified" (not "TLS key").
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", caCert, fanModify, 5555, 1, now); ig {
		t.Fatalf("expected fanotify modify of %s NOT ignored", caCert)
	}
	certSig := ic.CheckCanaryEventWithAccess(caCert, 5555, "evil", true)
	if !strings.Contains(certSig.Title, "TLS cert modified") || strings.Contains(certSig.Title, "TLS key") {
		t.Fatalf("unexpected title for public cert modify: %q", certSig.Title)
	}
	if maydayCalls != 1 {
		t.Fatalf("expected mayday callback on cert modify, calls=%d", maydayCalls)
	}

	// 3. Fanotify uses kernel PID attribution ONLY: SuppressSelfWrite MUST NOT suppress an external PID,
	// while evPID == selfPID IS suppressed.
	cfgFile := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("role: hub\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ic.SuppressSelfWrite(cfgFile, 5*time.Second)
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", cfgFile, fanModify, 5555, 1, time.Now()); ig {
		t.Fatalf("expected fanotify NOT to suppress external PID 5555 during SuppressSelfWrite window")
	}
	if ig, _ := ic.shouldIgnoreFanotify("/proc", "/proc/self/exe", cfgFile, fanModify, 1, 1, time.Now()); !ig {
		t.Fatalf("expected fanotify to suppress selfPID")
	}

	// 4a. Read-only open of secret-FREE config.yaml downgrades to SeverityInfo, ForceImmediate=false,
	// coalesced fingerprint without :pid, does NOT auto-freeze, and does NOT fire onMayday.
	frozenPID = 0
	maydayBefore := maydayCalls
	readSig1 := ic.CheckCanaryEventWithAccess(cfgFile, 2251196, "python3", false)
	readSig2 := ic.CheckCanaryEventWithAccess(cfgFile, 2251764, "python3", false)
	if readSig1.Severity != core.SeverityInfo || readSig1.ForceImmediate {
		t.Fatalf("expected SeverityInfo ForceImmediate=false on secret-free config.yaml read, got sev=%s force=%v", readSig1.Severity, readSig1.ForceImmediate)
	}
	if readSig1.Fingerprint != readSig2.Fingerprint || strings.Contains(readSig1.Fingerprint, "2251196") {
		t.Fatalf("expected coalesced config read fingerprint without PID, got %q vs %q", readSig1.Fingerprint, readSig2.Fingerprint)
	}
	if frozenPID != 0 || maydayCalls != maydayBefore {
		t.Fatalf("expected no auto-freeze and no critical onMayday for secret-free config.yaml read, frozen=%d calls=%d", frozenPID, maydayCalls-maydayBefore)
	}

	// 4b. Read-only open of config.yaml containing plaintext secrets MUST fire CRITICAL MAYDAY,
	// ForceImmediate=true, Auto-Freeze, and onMayday!
	if err := os.WriteFile(cfgFile, []byte("role: hub\nprovider:\n  api_key: sk-secret-live-key-12345678901234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	frozenPID = 0
	maydayBefore = maydayCalls
	secretCfgSig := ic.CheckCanaryEventWithAccess(cfgFile, 2251999, "cat", false)
	if secretCfgSig.Severity != core.SeverityCritical || !secretCfgSig.ForceImmediate {
		t.Fatalf("expected CRITICAL ForceImmediate MAYDAY on secret-bearing config.yaml read, got sev=%s force=%v", secretCfgSig.Severity, secretCfgSig.ForceImmediate)
	}
	if frozenPID != 2251999 || maydayCalls != maydayBefore+1 {
		t.Fatalf("expected auto-freeze + onMayday on secret-bearing config.yaml read, frozen=%d calls=%d", frozenPID, maydayCalls-maydayBefore)
	}

	// 5. Read-only open of vigil.env, ephemeral_web_token, and private keys MUST stay CRITICAL + ForceImmediate + onMayday!
	for _, secret := range []string{
		filepath.Join(cfgDir, "vigil.env"),
		filepath.Join(dataDir, "ephemeral_web_token"),
		filepath.Join(keyDir, "node.key"),
		filepath.Join(tlsDir, "hub.key"),
	} {
		before := maydayCalls
		sig := ic.CheckCanaryEventWithAccess(secret, 6666, "cat", false)
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate || maydayCalls != before+1 {
			t.Fatalf("expected CRITICAL ForceImmediate MAYDAY on read of %s, got sev=%s force=%v calls=%d", secret, sig.Severity, sig.ForceImmediate, maydayCalls-before)
		}
	}

	// 6. sedXXXXXX temp sibling is recognized as benign atomic temp in config dir (NEVER in keys dir),
	// and inotify suppresses it ONLY while an active SuppressSelfWrite covers that directory.
	sedCfg := filepath.Join(cfgDir, "sedL0vNb1")
	if !ic.isBenignAtomicTempPath(sedCfg) {
		t.Fatalf("expected sedL0vNb1 in config dir classified as atomic temp")
	}
	if ic.isBenignAtomicTempPath(filepath.Join(keyDir, "sedL0vNb1")) {
		t.Fatalf("expected sedL0vNb1 in keys dir NEVER classified as benign atomic temp")
	}
	// Active SuppressSelfWrite on cfgFile suppresses sedXXXXXX in cfgDir:
	if !ic.shouldIgnoreInotifyEvent(sedCfg, syscall.IN_CREATE|syscall.IN_MODIFY, false, time.Now()) {
		t.Fatalf("expected sedL0vNb1 suppressed during active SuppressSelfWrite")
	}
	// Expired/absent SuppressSelfWrite MUST NOT suppress sedXXXXXX:
	if ic.shouldIgnoreInotifyEvent(sedCfg, syscall.IN_CREATE|syscall.IN_MODIFY, false, time.Now().Add(10*time.Second)) {
		t.Fatalf("expected sedL0vNb1 NOT suppressed after SuppressSelfWrite expires")
	}

	// 7. Aux-inotify PID 0 event suppressed within 2s of fanotify alert on same path/dir,
	// while sensitive vigil.env is NOT suppressed by an unrelated config.yaml fanotify alert.
	t0 := time.Now().Add(10 * time.Second)
	ic.recordFanotifyEvent(cfgFile, t0)
	if !ic.shouldIgnoreInotifyEvent(cfgFile, syscall.IN_MOVED_TO, true, t0.Add(500*time.Millisecond)) {
		t.Fatalf("expected aux-inotify duplicate on config.yaml suppressed within 2s")
	}
	if ic.shouldIgnoreInotifyEvent(filepath.Join(cfgDir, "vigil.env"), syscall.IN_DELETE, true, t0.Add(500*time.Millisecond)) {
		t.Fatalf("expected aux-inotify DELETE on vigil.env NOT suppressed by config.yaml fanotify event")
	}
	if ic.shouldIgnoreInotifyEvent(cfgFile, syscall.IN_MOVED_TO, true, t0.Add(3*time.Second)) {
		t.Fatalf("expected aux-inotify event after 2s window NOT suppressed")
	}
}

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

func TestInotifyIgnoresBenignConfigAtomicTempRenameWhileDetectingKeyDeletion(t *testing.T) {
	// Nest deeper than AuditIsolation's maxSUIDWalkDepth (6) under /tmp so parallel
	// test packages running AuditIsolation("/tmp") cannot walk into keysDir and emit
	// spurious IN_OPEN events during the SuppressSelfWrite assertion window.
	root := filepath.Join(t.TempDir(), "iso", "d1", "d2", "d3", "d4", "d5")
	vigilDir := filepath.Join(root, "etc", "vigil")
	keysDir := filepath.Join(root, "var", "lib", "vigil", "keys")
	tlsDir := filepath.Join(root, "var", "lib", "vigil", "tls")
	for _, d := range []string{vigilDir, keysDir, tlsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	configPath := filepath.Join(vigilDir, "config.yaml")
	nodeKey := filepath.Join(keysDir, "node.key")
	tlsCert := filepath.Join(tlsDir, "tls.crt")
	tlsKey := filepath.Join(tlsDir, "tls.key")
	caKey := filepath.Join(tlsDir, "ca.key")
	for p, body := range map[string]string{
		configPath: "role: hub\n",
		nodeKey:    "ed25519-private-key",
		tlsCert:    "public-cert-pem",
		tlsKey:     "tls-private-key",
		caKey:      "ca-private-key",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ic := NewIntrusionCollector("node-inotify-r5", time.Minute, nil, nil, nil)
	ic.vigilConfigDir = vigilDir
	ic.defaultKeyDir = keysDir
	ic.defaultTLSDir = tlsDir

	// 1. Auxiliary inotify watch mask (fanotify active -> metadataOnly=true) MUST cover
	//    creations (new subdirs/files), deletions, renames/swaps, attribute changes, and evictions.
	wantAuxMask := uint32(syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB)
	if got := inotifyWatchMask(true); got != wantAuxMask {
		t.Fatalf("inotifyWatchMask(true) = 0x%x, want 0x%x", got, wantAuxMask)
	}

	// 2. Unit filter verification: WITHOUT active SuppressSelfWrite, config/cert temp files MUST ALERT;
	// WITH active SuppressSelfWrite, config/cert temp files are ignored while *.key and keys/* NEVER are.
	now := time.Now()
	if ic.shouldIgnoreInotifyEvent(filepath.Join(vigilDir, "config.yaml.tmp"), syscall.IN_DELETE, true, now) {
		t.Fatalf("expected config.yaml.tmp WITHOUT SuppressSelfWrite to ALERT")
	}
	if ic.shouldIgnoreInotifyEvent(filepath.Join(vigilDir, ".vigil-config-12345.tmp"), syscall.IN_CREATE|syscall.IN_MODIFY, false, now) {
		t.Fatalf("expected .vigil-config-*.tmp WITHOUT SuppressSelfWrite to ALERT")
	}
	if ic.shouldIgnoreInotifyEvent(filepath.Join(tlsDir, "tls.crt.tmp"), syscall.IN_CREATE|syscall.IN_MODIFY|syscall.IN_DELETE, false, now) {
		t.Fatalf("expected tls.crt.tmp WITHOUT SuppressSelfWrite to ALERT")
	}

	ic.SuppressSelfWrite(configPath, 2*time.Second)
	ic.SuppressSelfWrite(tlsCert, 2*time.Second)
	if !ic.shouldIgnoreInotifyEvent(filepath.Join(vigilDir, "config.yaml.tmp"), syscall.IN_DELETE, true, now) {
		t.Fatalf("expected config.yaml.tmp cleanup WITH active SuppressSelfWrite to be ignored")
	}
	if !ic.shouldIgnoreInotifyEvent(filepath.Join(vigilDir, ".vigil-config-12345.tmp"), syscall.IN_CREATE|syscall.IN_MODIFY, false, now) {
		t.Fatalf("expected .vigil-config-*.tmp write WITH active SuppressSelfWrite to be ignored")
	}
	if !ic.shouldIgnoreInotifyEvent(filepath.Join(tlsDir, "tls.crt.tmp"), syscall.IN_CREATE|syscall.IN_MODIFY|syscall.IN_DELETE, false, now) {
		t.Fatalf("expected tls.crt.tmp write/cleanup WITH active SuppressSelfWrite to be ignored")
	}

	// Clear suppression for must-alert checks below.
	ic.mu.Lock()
	ic.selfWriteUntil = make(map[string]time.Time)
	ic.mu.Unlock()

	for _, mustAlert := range []struct {
		path string
		mask uint32
		meta bool
	}{
		{nodeKey, syscall.IN_DELETE, true},
		{nodeKey, syscall.IN_MOVED_FROM, true},
		{nodeKey, syscall.IN_ATTRIB, true},
		{filepath.Join(keysDir, "node.key.tmp"), syscall.IN_DELETE, true},
		{filepath.Join(keysDir, "anything.tmp"), syscall.IN_MODIFY, false},
		{tlsKey, syscall.IN_DELETE, true},
		{tlsKey, syscall.IN_MOVED_FROM, true},
		{tlsKey, syscall.IN_MOVED_TO, true},
		{tlsKey, syscall.IN_ATTRIB, true},
		{filepath.Join(tlsDir, "tls.key.tmp"), syscall.IN_MODIFY, false},
		{caKey, syscall.IN_DELETE, true},
		{configPath, syscall.IN_DELETE, true},
		{configPath, syscall.IN_MOVED_FROM, true},
		{configPath, syscall.IN_MOVED_TO, true},
		{configPath, syscall.IN_ATTRIB, true},
	} {
		if ic.shouldIgnoreInotifyEvent(mustAlert.path, mustAlert.mask, mustAlert.meta, now) {
			t.Errorf("expected path=%s mask=0x%x metadataOnly=%v to ALERT (not be ignored)", mustAlert.path, mustAlert.mask, mustAlert.meta)
		}
	}

	// 3. Live auxiliary inotify (metadataOnly=true): SuppressSelfWrite-guarded atomic config.Save()
	//    and tls.crt temp-rename must NOT fire MAYDAY, while deleting keys/node.key MUST fire MAYDAY.
	hits := make(chan core.Signal, 32)
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		select {
		case hits <- sig:
		default:
		}
	})

	ctxAux, cancelAux := context.WithCancel(context.Background())
	readyAux := make(chan struct{})
	doneAux := make(chan error, 1)
	go func() {
		doneAux <- ic.runInotifyWatcher(ctxAux, []string{vigilDir, keysDir, tlsDir}, true, readyAux)
	}()

	<-readyAux

	// Simulate vigil's own SuppressSelfWrite-guarded atomic config.Save(): create .tmp, write,
	// rename over config.yaml, chmod, plus orphaned temp unlink.
	ic.SuppressSelfWrite(configPath, 2*time.Second)
	ic.SuppressSelfWrite(tlsCert, 2*time.Second)

	cfgTmp := filepath.Join(vigilDir, "config.yaml.tmp")
	if err := os.WriteFile(cfgTmp, []byte("role: hub\nupdated: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cfgTmp, configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configPath, 0o600); err != nil {
		t.Fatal(err)
	}
	orphanCfgTmp := filepath.Join(vigilDir, ".vigil-config-999.tmp")
	if err := os.WriteFile(orphanCfgTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(orphanCfgTmp); err != nil {
		t.Fatal(err)
	}

	// Simulate Auto-TLS cert atomic rename: tls.crt.tmp -> tls.crt.
	certTmp := filepath.Join(tlsDir, "tls.crt.tmp")
	if err := os.WriteFile(certTmp, []byte("rotated-cert-pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(certTmp, tlsCert); err != nil {
		t.Fatal(err)
	}

	// Allow inotify loop to drain; NO MAYDAY should fire from self-suppressed atomic config/cert saves.
	select {
	case sig := <-hits:
		cancelAux()
		<-doneAux
		t.Fatalf("unexpected false MAYDAY during self-suppressed atomic config/cert temp-rename: %+v", sig)
	case <-time.After(300 * time.Millisecond):
	}

	// Now delete keys/node.key — MUST immediately fire CRITICAL MAYDAY!
	if err := os.Remove(nodeKey); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-hits:
		gotPath, _ := sig.RawData["path"].(string)
		mayday, _ := sig.RawData["mayday"].(bool)
		if gotPath != nodeKey || !mayday || sig.Severity != core.SeverityCritical || !sig.ForceImmediate {
			t.Fatalf("expected CRITICAL MAYDAY for deleted %s, got %+v", nodeKey, sig)
		}
	case <-time.After(3 * time.Second):
		cancelAux()
		<-doneAux
		t.Fatalf("timed out waiting for MAYDAY on key deletion %s", nodeKey)
	}
	cancelAux()
	<-doneAux

	// 4. Fallback inotify (metadataOnly=false) with SuppressSelfWrite: concurrent-safe suppression
	//    silences self-initiated config/TLS atomic rotations while still catching ca.key deletion!
	if err := os.WriteFile(nodeKey, []byte("restored-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ic.SuppressSelfWrite(configPath, 2*time.Second)
			ic.SuppressSelfWrite(tlsCert, 2*time.Second)
		}()
	}
	wg.Wait()

	ctxFB, cancelFB := context.WithCancel(context.Background())
	readyFB := make(chan struct{})
	doneFB := make(chan error, 1)
	go func() {
		doneFB <- ic.runInotifyWatcher(ctxFB, []string{vigilDir, keysDir, tlsDir}, false, readyFB)
	}()
	defer func() {
		cancelFB()
		<-doneFB
	}()

	<-readyFB

	cfgTmp2 := filepath.Join(vigilDir, ".vigil-config-777.tmp")
	if err := os.WriteFile(cfgTmp2, []byte("role: hub\nrev: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(cfgTmp2, configPath); err != nil {
		t.Fatal(err)
	}
	certTmp2 := filepath.Join(tlsDir, ".vigil-key-888.tmp")
	if err := os.WriteFile(certTmp2, []byte("rotated-cert-2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(certTmp2, tlsCert); err != nil {
		t.Fatal(err)
	}

	select {
	case sig := <-hits:
		t.Fatalf("unexpected false MAYDAY during SuppressSelfWrite window: %+v", sig)
	case <-time.After(300 * time.Millisecond):
	}

	// Deleting an unsuppressed key (ca.key) during the same window MUST still fire MAYDAY!
	if err := os.Remove(caKey); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case sig := <-hits:
			gotPath, _ := sig.RawData["path"].(string)
			if gotPath == caKey && sig.Severity == core.SeverityCritical && sig.ForceImmediate {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for MAYDAY on ca.key deletion during SuppressSelfWrite window")
		}
	}
}

func TestAuxInotifyDetectsKeyMoveOutConfigOverwriteAndChmod(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	vigilDir := filepath.Join(root, "etc", "vigil")
	keysDir := filepath.Join(root, "var", "lib", "vigil", "keys")
	tlsDir := filepath.Join(root, "var", "lib", "vigil", "tls")
	for _, d := range []string{vigilDir, keysDir, tlsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	configPath := filepath.Join(vigilDir, "config.yaml")
	nodeKey := filepath.Join(keysDir, "node.key")
	tlsKey := filepath.Join(tlsDir, "tls.key")
	for p, body := range map[string]string{
		configPath: "role: node\n",
		nodeKey:    "ed25519-private-key",
		tlsKey:     "tls-private-key",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ic := NewIntrusionCollector("node-aux-redteam", time.Minute, nil, nil, nil)
	ic.vigilConfigDir = vigilDir
	ic.defaultKeyDir = keysDir
	ic.defaultTLSDir = tlsDir

	// Verify mask and filter policy before starting the live watcher.
	wantMask := uint32(syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB)
	if got := inotifyWatchMask(true); got != wantMask {
		t.Fatalf("inotifyWatchMask(true) = 0x%x, want 0x%x", got, wantMask)
	}

	now := time.Now()
	for _, tc := range []struct {
		name string
		path string
		mask uint32
	}{
		{"key IN_MOVED_FROM", nodeKey, syscall.IN_MOVED_FROM},
		{"key IN_ATTRIB", nodeKey, syscall.IN_ATTRIB},
		{"key IN_MOVED_TO", nodeKey, syscall.IN_MOVED_TO},
		{"tls key IN_MOVED_FROM", tlsKey, syscall.IN_MOVED_FROM},
		{"tls key IN_MOVED_TO", tlsKey, syscall.IN_MOVED_TO},
		{"tls key IN_ATTRIB", tlsKey, syscall.IN_ATTRIB},
		{"config IN_MOVED_FROM", configPath, syscall.IN_MOVED_FROM},
		{"config IN_MOVED_TO", configPath, syscall.IN_MOVED_TO},
		{"config IN_ATTRIB", configPath, syscall.IN_ATTRIB},
	} {
		if ic.shouldIgnoreInotifyEvent(tc.path, tc.mask, true, now) {
			t.Fatalf("%s: expected aux inotify to ALERT without SuppressSelfWrite", tc.name)
		}
	}

	hits := make(chan core.Signal, 32)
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
		done <- ic.runInotifyWatcher(ctx, []string{vigilDir, keysDir, tlsDir}, true, ready)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	<-ready

	waitForMayday := func(label, wantPath string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case sig := <-hits:
				gotPath, _ := sig.RawData["path"].(string)
				mayday, _ := sig.RawData["mayday"].(bool)
				if gotPath == wantPath && mayday &&
					sig.Severity == core.SeverityCritical &&
					sig.ForceImmediate &&
					strings.HasPrefix(sig.Title, "MAYDAY:") &&
					strings.HasPrefix(sig.Fingerprint, "mayday:") {
					return
				}
			case <-deadline:
				t.Fatalf("%s: timed out waiting for CRITICAL MAYDAY on %s", label, wantPath)
			}
		}
	}

	// 1. Red-team: chmod 644 /var/lib/vigil/keys/node.key -> IN_ATTRIB MUST trigger MAYDAY.
	if err := os.Chmod(nodeKey, 0o644); err != nil {
		t.Fatal(err)
	}
	waitForMayday("chmod node.key (IN_ATTRIB)", nodeKey)

	// 2. Red-team: mv /var/lib/vigil/keys/node.key /tmp/stolen.key -> IN_MOVED_FROM MUST trigger MAYDAY.
	if err := os.Rename(nodeKey, filepath.Join(outsideDir, "stolen.key")); err != nil {
		t.Fatal(err)
	}
	waitForMayday("mv node.key out (IN_MOVED_FROM)", nodeKey)

	// 3. Red-team: mv /tmp/evil.yaml /etc/vigil/config.yaml (without SuppressSelfWrite) -> IN_MOVED_TO MUST trigger MAYDAY.
	evilCfg := filepath.Join(outsideDir, "evil.yaml")
	if err := os.WriteFile(evilCfg, []byte("role: attacker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(evilCfg, configPath); err != nil {
		t.Fatal(err)
	}
	waitForMayday("mv evil.yaml over config.yaml (IN_MOVED_TO)", configPath)

	// 4. Red-team: chmod 644 /etc/vigil/config.yaml (without SuppressSelfWrite) -> IN_ATTRIB MUST trigger MAYDAY.
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	waitForMayday("chmod config.yaml (IN_ATTRIB)", configPath)

	// Drain any queued duplicate signals before testing self-suppressed atomic save.
drain:
	for {
		select {
		case <-hits:
		default:
			break drain
		}
	}

	// 5. Benign self-write: SuppressSelfWrite-guarded atomic save of config.yaml
	//    (CreateTemp .vigil-config-*.tmp -> Chmod -> Write -> Rename -> Chmod) MUST NOT trigger MAYDAY.
	ic.SuppressSelfWrite(configPath, 2*time.Second)

	tmp, err := os.CreateTemp(vigilDir, ".vigil-config-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		t.Fatal(err)
	}
	if _, err := tmp.Write([]byte("role: node\nupdated: true\n")); err != nil {
		_ = tmp.Close()
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configPath, 0o600); err != nil {
		t.Fatal(err)
	}

	select {
	case sig := <-hits:
		t.Fatalf("unexpected false MAYDAY during SuppressSelfWrite-guarded atomic config save: %+v", sig)
	case <-time.After(300 * time.Millisecond):
	}

	// 6. While configPath is suppressed, chmod on an unsuppressed key (tls/tls.key) MUST STILL trigger MAYDAY!
	if err := os.Chmod(tlsKey, 0o644); err != nil {
		t.Fatal(err)
	}
	waitForMayday("chmod tls.key during config suppression (IN_ATTRIB)", tlsKey)

	// 7. Directory-scoped SuppressSelfWrite(tlsDir, ...) (used during Auto-TLS startup/rotation)
	//    suppresses atomic writes inside tlsDir without suppressing unsuppressed keysDir files.
	ic.SuppressSelfWrite(tlsDir, 2*time.Second)
	tlsTmp, err := os.CreateTemp(tlsDir, ".vigil-key-*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	tlsTmpPath := tlsTmp.Name()
	if _, err := tlsTmp.Write([]byte("rotated-tls-key")); err != nil {
		_ = tlsTmp.Close()
		t.Fatal(err)
	}
	if err := tlsTmp.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tlsTmpPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tlsTmpPath, tlsKey); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-hits:
		t.Fatalf("unexpected false MAYDAY during directory-scoped SuppressSelfWrite(tlsDir): %+v", sig)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestV052OwnerSuppressSelfWriteIgnoresInotifyLinux(t *testing.T) {
	vigilDir := filepath.Join(t.TempDir(), "etc-vigil")
	cfgPath := filepath.Join(vigilDir, "config.yaml")
	swapPath := filepath.Join(vigilDir, ".config.yaml.swp")

	ic := NewIntrusionCollector("hub-de-1", time.Minute, nil, nil, nil)
	ic.SetConfigDir(vigilDir)
	ic.SuppressSelfWrite(cfgPath, 5*time.Second)

	now := time.Now()
	if !ic.shouldIgnoreInotifyEvent(cfgPath, syscall.IN_MODIFY, false, now.Add(time.Second)) {
		t.Fatal("expected inotify write on config.yaml suppressed during owner SuppressSelfWrite window")
	}
	if !ic.shouldIgnoreInotifyEvent(swapPath, syscall.IN_CREATE|syscall.IN_MODIFY, false, now.Add(time.Second)) {
		t.Fatal("expected inotify editor swap in config dir suppressed during owner SuppressSelfWrite window")
	}
}
