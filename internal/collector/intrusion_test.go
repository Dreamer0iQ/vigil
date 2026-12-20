package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestCanaryWatchPathsIncludeEd25519KeyDirAndVigilSubdirs(t *testing.T) {
	// 1. Default candidate list must always include /etc/vigil and /var/lib/vigil/keys.
	icDefault := NewIntrusionCollector("node-default", time.Minute, nil, nil, nil)
	defaultCandidates := icDefault.candidateCanaryWatchPaths()
	if !slices.Contains(defaultCandidates, "/etc/vigil") {
		t.Fatalf("expected /etc/vigil in default watch candidates, got %v", defaultCandidates)
	}
	if !slices.Contains(defaultCandidates, "/var/lib/vigil/keys") {
		t.Fatalf("expected /var/lib/vigil/keys in default watch candidates, got %v", defaultCandidates)
	}

	// 2. Resolved watch paths must include /etc/vigil, immediate subdirectories of /etc/vigil,
	// /var/lib/vigil/keys, and configured KeyPath parent directory (deduplicated).
	root := t.TempDir()
	vigilDir := filepath.Join(root, "etc", "vigil")
	vigilKeysSub := filepath.Join(vigilDir, "keys")
	vigilTLSSub := filepath.Join(vigilDir, "tls")
	defaultKeysDir := filepath.Join(root, "var", "lib", "vigil", "keys")
	customKeyDir := filepath.Join(root, "opt", "custom-keys")
	customKeyFile := filepath.Join(customKeyDir, "node.key")
	canaryFile := filepath.Join(root, "srv", "canary.env")

	for _, d := range []string{vigilKeysSub, vigilTLSSub, defaultKeysDir, customKeyDir, filepath.Dir(canaryFile)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(vigilDir, "config.yaml"), []byte("role: node\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultKeysDir, "node.key"), []byte("ed25519-privkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customKeyFile, []byte("custom-ed25519-privkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canaryFile, []byte("SECRET=1"), 0o600); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-paths", time.Minute, nil, []string{canaryFile}, nil)
	ic.vigilConfigDir = vigilDir
	ic.defaultKeyDir = defaultKeysDir
	ic.SetKeyPath(customKeyFile)

	resolved := ic.resolveCanaryWatchPaths()
	for _, want := range []string{canaryFile, vigilDir, vigilKeysSub, vigilTLSSub, defaultKeysDir, customKeyDir} {
		if !slices.Contains(resolved, want) {
			t.Errorf("expected resolved watch paths to include %q, got %v", want, resolved)
		}
	}
	// Regular config.yaml file inside vigilDir should not be redundantly added as a subdir watch.
	if slices.Contains(resolved, filepath.Join(vigilDir, "config.yaml")) {
		t.Errorf("did not expect regular file config.yaml to be listed separately in %v", resolved)
	}

	// 3. CheckCanaryEvent must classify /var/lib/vigil/keys/*, /etc/vigil/keys/*, and custom KeyPath as MAYDAY.
	for _, keyTarget := range []string{
		"/var/lib/vigil/keys/node.key",
		"/etc/vigil/keys/hub.key",
		filepath.Join(defaultKeysDir, "node.key"),
		customKeyFile,
	} {
		sig := ic.CheckCanaryEvent(keyTarget, 4242, "cat")
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate {
			t.Fatalf("expected CRITICAL ForceImmediate signal for %s, got %+v", keyTarget, sig)
		}
		if mayday, _ := sig.RawData["mayday"].(bool); !mayday {
			t.Fatalf("expected RawData[mayday]=true for %s, got %+v", keyTarget, sig.RawData)
		}
		if !strings.HasPrefix(sig.Fingerprint, "mayday:") || !strings.HasPrefix(sig.Title, "MAYDAY:") {
			t.Fatalf("expected MAYDAY fingerprint/title for %s, got fp=%q title=%q", keyTarget, sig.Fingerprint, sig.Title)
		}
	}

	// 4. Fanotify filtering: only daemon selfPID may access Ed25519 keys silently;
	// external PIDs, PID 0, and even same-binary CLI reads of keys MUST alert.
	procRoot := t.TempDir()
	selfBin := filepath.Join(t.TempDir(), "vigil")
	_ = os.WriteFile(selfBin, []byte("self"), 0o755)
	cliProc := filepath.Join(procRoot, "3001")
	_ = os.MkdirAll(cliProc, 0o755)
	_ = os.Symlink(selfBin, filepath.Join(cliProc, "exe"))
	_ = os.WriteFile(filepath.Join(cliProc, "comm"), []byte("vigil\n"), 0o644)

	for _, keyPath := range []string{"/var/lib/vigil/keys/node.key", "/etc/vigil/keys/node.key"} {
		if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, keyPath, fanOpen, 999, 999); !ig {
			t.Errorf("expected daemon selfPID read of %s to be ignored", keyPath)
		}
		for _, pid := range []int{0, 3001, 4040} {
			if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, keyPath, fanOpen, pid, 999); ig {
				t.Errorf("expected non-self PID %d read of %s to ALWAYS alert", pid, keyPath)
			}
			if ig, _ := shouldIgnoreFanotifyEvent(procRoot, selfBin, keyPath, fanModify, pid, 999); ig {
				t.Errorf("expected non-self PID %d modify of %s to ALWAYS alert", pid, keyPath)
			}
		}
	}
}

func TestStartCanaryWatcherDetectsEd25519KeyAccess(t *testing.T) {
	root := t.TempDir()
	vigilDir := filepath.Join(root, "etc", "vigil")
	vigilSub := filepath.Join(vigilDir, "certs")
	keysDir := filepath.Join(root, "var", "lib", "vigil", "keys")
	for _, d := range []string{vigilSub, keysDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	nodeKey := filepath.Join(keysDir, "node.key")
	if err := os.WriteFile(nodeKey, []byte("super-secret-ed25519-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	subCert := filepath.Join(vigilSub, "hub.key")
	if err := os.WriteFile(subCert, []byte("tls-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-watch-keys", time.Minute, nil, nil, nil)
	ic.vigilConfigDir = vigilDir
	ic.defaultKeyDir = keysDir

	hits := make(chan core.Signal, 16)
	ic.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		select {
		case hits <- sig:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ic.StartCanaryWatcher(ctx)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	time.Sleep(150 * time.Millisecond)

	// Trigger access from an external child process so both fanotify (root) and inotify (non-root) fire.
	if err := exec.Command("cat", nodeKey).Run(); err != nil {
		t.Fatalf("failed to read %s via external process: %v", nodeKey, err)
	}

	waitForPath := func(wantPath string) {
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
				t.Fatalf("timed out waiting for MAYDAY event on %s", wantPath)
			}
		}
	}
	waitForPath(nodeKey)

	// Also verify immediate subdirectory of /etc/vigil triggers MAYDAY when modified/replaced.
	if err := exec.Command("sh", "-c", `echo hacked > "$1"`, "_", subCert).Run(); err != nil {
		t.Fatalf("failed to modify %s: %v", subCert, err)
	}
	waitForPath(subCert)
}

func TestAuditLogIntegrityRejects20ByteGzipStub(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	initialLog := []byte(strings.Repeat("Dec 20 18:00:01 vps sshd[123]: Failed password for root from 198.51.100.7 port 44444 ssh2\n", 40))
	if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-stub", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 baseline findings, got %+v", fs)
	}

	// Attacker drops a 20-byte fake .1.gz starting with \x1f\x8b and truncates auth.log.
	fakeStub := append([]byte{0x1f, 0x8b, 0x08, 0x00}, bytes.Repeat([]byte{0x00}, 16)...)
	if len(fakeStub) != 20 {
		t.Fatalf("expected 20-byte stub, got %d", len(fakeStub))
	}
	if err := os.WriteFile(logPath+".1.gz", fakeStub, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}

	fs := ic.AuditLogIntegrity(ctx)
	if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL truncated (LOG_TAMPER) finding against 20-byte gzip stub, got %+v", fs)
	}

	// Also verify inode swap + 20-byte gzip stub still fires CRITICAL inode_swap!
	if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	replaced := logPath + ".new"
	if err := os.WriteFile(replaced, []byte("clean\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replaced, logPath); err != nil {
		t.Fatal(err)
	}
	fsSwap := ic.AuditLogIntegrity(ctx)
	if len(fsSwap) != 1 || fsSwap[0].Kind != "inode_swap" || fsSwap[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL inode_swap (LOG_TAMPER) finding against 20-byte gzip stub, got %+v", fsSwap)
	}
}

func TestAuditLogIntegrityRejectsEmptyValidGzip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	initialLog := []byte(strings.Repeat("Dec 20 18:00:02 vps sudo: attacker : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh\n", 50))
	if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-empty-gz", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 baseline findings, got %+v", fs)
	}

	// Attacker drops a structurally valid empty gzip archive (0 uncompressed bytes).
	var emptyGZ bytes.Buffer
	gw := gzip.NewWriter(&emptyGZ)
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath+".1.gz", emptyGZ.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}

	fs := ic.AuditLogIntegrity(ctx)
	if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL truncated (LOG_TAMPER) finding against empty valid gzip, got %+v", fs)
	}

	// Also reject a valid gzip containing only a tiny 12-byte decoy when prevSize is ~4 KiB.
	if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	var tinyGZ bytes.Buffer
	gw2 := gzip.NewWriter(&tinyGZ)
	_, _ = gw2.Write([]byte("tiny decoy!\n"))
	_ = gw2.Close()
	if err := os.WriteFile(logPath+".1.gz", tinyGZ.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	fsTiny := ic.AuditLogIntegrity(ctx)
	if len(fsTiny) != 1 || fsTiny[0].Kind != "truncated" || fsTiny[0].Severity != core.SeverityCritical {
		t.Fatalf("expected CRITICAL truncated (LOG_TAMPER) finding against undersized valid gzip, got %+v", fsTiny)
	}
}

func TestAuditLogIntegrityAcceptsRealGzipRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	realLines := []byte(strings.Repeat("Dec 20 18:05:00 vps sshd[999]: Accepted publickey for ops from 203.0.113.10 port 51234 ssh2\n", 80))
	if err := os.WriteFile(logPath, realLines, 0o644); err != nil {
		t.Fatal(err)
	}

	ic := NewIntrusionCollector("node-real-gz", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 baseline findings, got %+v", fs)
	}

	// Real logrotate compresses the rotated log into auth.log.1.gz and truncates auth.log.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	if _, err := gw.Write(realLines); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath+".1.gz", gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}

	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 findings for real gzip log rotation, got %+v", fs)
	}

	// Also test large log (> 300 KiB) so the 64 KiB read cap handles big rotated logs cleanly.
	bigLog := []byte(strings.Repeat("Dec 20 18:06:00 vps nginx: 198.51.100.20 GET /healthz 200 123\n", 6000))
	if err := os.WriteFile(logPath, bigLog, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	var bigGZ bytes.Buffer
	gwBig := gzip.NewWriter(&bigGZ)
	_, _ = gwBig.Write(bigLog)
	_ = gwBig.Close()
	if err := os.WriteFile(logPath+".1.gz", bigGZ.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fs := ic.AuditLogIntegrity(ctx); len(fs) != 0 {
		t.Fatalf("expected 0 findings for large real gzip log rotation, got %+v", fs)
	}
}

func TestAuditLogIntegrityCompressedNonGzipSizeFloors(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "syslog")
	largeLog := []byte(strings.Repeat("Dec 20 18:10:00 vps kernel: audit log line payload here\n", 1200)) // ~67 KiB -> floor min(67200/64, 4096)=1050 bytes

	ic := NewIntrusionCollector("node-zst", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	cases := []struct {
		ext   string
		magic []byte
	}{
		{ext: ".1.zst", magic: []byte{0x28, 0xb5, 0x2f, 0xfd}},
		{ext: ".1.xz", magic: []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}},
		{ext: ".1.bz2", magic: []byte{'B', 'Z', 'h'}},
	}

	for _, tc := range cases {
		// 1. 20-byte stub with valid magic MUST be rejected.
		if err := os.WriteFile(logPath, largeLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		stub := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0xaa}, 20-len(tc.magic))...)
		sibling := logPath + tc.ext
		if err := os.WriteFile(sibling, stub, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against 20-byte stub, got %+v", tc.ext, fs)
		}

		// 2. Undersized 200-byte stub against ~67 KiB log (< prevSize/64) MUST also be rejected.
		if err := os.WriteFile(logPath, largeLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		undersized := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0xbb}, 200-len(tc.magic))...)
		if err := os.WriteFile(sibling, undersized, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fsUnder := ic.AuditLogIntegrity(ctx)
		if len(fsUnder) != 1 || fsUnder[0].Kind != "truncated" || fsUnder[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against undersized 200-byte stub, got %+v", tc.ext, fsUnder)
		}

		// 3. Realistic compressed sibling (>= minCompressedSiblingSize) with valid magic -> accepted.
		if err := os.WriteFile(logPath, largeLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		realistic := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0xcc}, 2048)...)
		if err := os.WriteFile(sibling, realistic, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		if fsOK := ic.AuditLogIntegrity(ctx); len(fsOK) != 0 {
			t.Fatalf("ext %s: expected 0 findings for realistic compressed sibling, got %+v", tc.ext, fsOK)
		}
		_ = os.Remove(sibling)
	}
}
