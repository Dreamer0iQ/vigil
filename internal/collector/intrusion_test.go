package collector

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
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

	if err := os.WriteFile(filepath.Join(vigilDir, "README.txt"), []byte("benign notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved := ic.resolveCanaryWatchPaths()
	for _, want := range []string{
		canaryFile,
		vigilDir,
		filepath.Join(vigilDir, "config.yaml"),
		vigilKeysSub,
		vigilTLSSub,
		defaultKeysDir,
		filepath.Join(defaultKeysDir, "node.key"),
		customKeyDir,
		customKeyFile,
	} {
		if !slices.Contains(resolved, want) {
			t.Errorf("expected resolved watch paths to include %q, got %v", want, resolved)
		}
	}
	// Non-sensitive regular files inside vigilDir should not be redundantly added as direct watches.
	if slices.Contains(resolved, filepath.Join(vigilDir, "README.txt")) {
		t.Errorf("did not expect non-sensitive file README.txt to be listed separately in %v", resolved)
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
	_ = os.WriteFile(filepath.Join(cliProc, "status"), []byte("Name:\tvigil\nUid:\t0\t0\t0\t0\n"), 0o644)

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
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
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
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ic.StartCanaryWatcher(ctx, ready)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	<-ready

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

// deterministicHighEntropyBytes returns n pseudo-random high-entropy (~7.9 bits/byte) bytes
// for testing .zst/.xz compressed payload validation without non-deterministic randomness.
func deterministicHighEntropyBytes(n int) []byte {
	out := make([]byte, 0, n)
	var block [32]byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(append(block[:], byte(i), byte(i>>8)))
		block = h
		need := n - len(out)
		if need > len(h) {
			need = len(h)
		}
		out = append(out, h[:need]...)
	}
	return out
}

func decodeBase64Fixture(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decode base64 fixture: %v", err)
	}
	return b
}

// Real compressed fixtures of 120 realistic sshd log lines (11,172 bytes uncompressed).
const (
	fixtureEmptyBz2B64 = "QlpoORdyRThQkAAAAAA="
	fixtureTinyBz2B64  = "QlpoOTFBWSZTWcAlIsUAAATRgAAQYAAOIYQgIAAxANNNBAGmmkphYRJ5eLuSKcKEhgEpFig="
	fixtureRealBz2B64  = "QlpoOTFBWSZTWVdBy58AC0dfgEAQQAF/8CQAAAofbt8gYAY/YA8+DYe3VdapUeyAQKaD9JNAAAAENVE/1Jv/VJUUaZAAGgYZGBNMCZDE0YCRpUSjQ0MIDIaYDU/1KlTfpN6qagBoGgAFKVGSj9RP1EYCbRMCaa8hVwFXcKvQVfAq/gq+xV/Wqq7v61VXdn2fb8vu+f0+/5AAAAAAAAAAAAAAAAAAH61VXd+PnznOc5zjgAAAAAAAAAAAAAAAAAHxVVd2ANAAAAAAAAAAAAAAAAAAOrqrqqVVXdy7uqud1VXdp5AEgAkDM5555+wEk6dD6jyQykFSCpBUgqQVIKkFSCpBwSTJajiGUhaAAOJNa0ostAAAgWcyTWtccAAAQOJaAABAstAAAgWWgAAQLLQAAIFloAAECy0AAAS7u5Xn1nrnOc75ADUgASBmZmc/DnpfibfkhxtiG2xDbYhtsQ22IbbENtiG2xDbYhmmreDbghwbYguWgSRqqqqqq1W8GcrcWBJHLcVy3FctxXLcVy3H3AkixOUlcSqRmZogAEIQhuREZnO9mZmZmeEQAACQMzMzPiqq7vnXr4r2qqu78e081PE8VPEsVYqxVirFWKsT0Tte3bt379+/jmddA1IAEgZmZmZVVd3lVV3e+OVKsVYqxVirFWKsVYqxOJzz59euc5zm7oGpAAkDMzMzeuV71RJHXFalalalalalalalalruu++/bv39/f35u7oNSABIGZmZm9eMVYqxVirFWKsVYqxVic169evWc5znN3d0NSABIGZmZm9VEIQhCEIa3N73vN5mZmZmZ111nSABIGZmZm9VJUlSVJUlSVJUlSX1XXXXW763d3d3d01IAEgZmZmZuEIQhCEITck1rRN73vMztmbu7u7rVSACgZmZmb1UlSVJUlEIQhrlzOeeeczPrJNa111xJrWrbJrWrQAAAAAAAAAAAAAAABmZmZmZmZmZuKvIVdoq03Zrvvvvvv+vztPoA3e++++++++98AOh5AwPYHsDA8gdDwA9EAO1Btttttt9Cr1FXMVcxV7CriKvAVeoq9BVqKvcVeAVcwq+BVoKvcVfIq9hVyFXyKvoVcBVoKvsVdQq4iriKtRVgq1CroCrQKvwKuIVcBVyFX/F3JFOFCQV0HLnwA=="
	fixtureRealXzB64   = "/Td6WFoAAATm1rRGAgAhARYAAAB0L+Wj4CujAj9dACIZSGIBHOytloGfIRnjBJBh1oW/4+nQDF7tiRPdMeds9rYPpz7PBxotxpWQQFwnP5wFMAAmE1wJinp3Btli9FK3WjAq78OUQr8arINYz5+8JIEZFH88NA5eqhqB3v8GrGT7dD8Y4bPrNhcSLu7WE/m23CMwSnjtbtdvuuR88iOfG8gtt7+em2pZUNrG1i4Xp7SSNqTgMBZsUafkBI0bCdzhF5k1U3/9FKkEp6JP+O2kARX+U9yvVgkN4bl88DCICuecSPiwx/U5tNY/JEND9lzkVHqzFS+5w5c88TFenBMGfvZJNNqyK5IDtmWVlGttTH9RHgmFSmC3BSYrtFtBInh0oMMTfkTI6tw3q/UzQe8nKz0Hbh0vituMxQKdTvScwnyK6A5YkwRpnwoiBOq+jtVdR9HMiscnkRS3jEE6PCvJd4os6BR2zWlkY1jG4TouHDqM7a/G6gV9vOb8k3fRaLKxvttBdWleueMB254WlsfERYeycnnOe29CqOs9G0qQtn2u1fYHbo4WtC0DMsa2E1jB0Of0m6KTTT8wwmeL7BBTVY6eoZO5s4/TVT0eZQzI/8ltzm/TGqF+pq8oBn2rvlmx++/xzq/5coD61QURn1MkpHkOH6pXzWmYdoeFbGc8rvnbmKHhrmt0C+CnWSjZB4Q4zK3VwaPsL/KVJQfg3sCBN8nqlyiDGscV3zRyvGgH0RpkqbmZm3gnxQtXaWvXwxZa8Iuk/KtPwaBS+dqGTIP50rEsMwOYMkT6l52hicsAAACgeSPb06hAQwAB2wSkVwAAlijW5bHEZ/sCAAAAAARZWg=="
)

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
	}

	for _, tc := range cases {
		// 1. 20-byte stub with valid magic MUST be rejected.
		if err := os.WriteFile(logPath, largeLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		stub := append(append([]byte(nil), tc.magic...), deterministicHighEntropyBytes(20-len(tc.magic))...)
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
		undersized := append(append([]byte(nil), tc.magic...), deterministicHighEntropyBytes(200-len(tc.magic))...)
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

		// 3. Magic + high-entropy random bytes MUST ALWAYS fail closed (rejected as CRITICAL truncated)
		//    whether or not the external decompressor (zstd/xz) is installed — never accept unverified
		//    random-byte decoys via an entropy fallback.
		if err := os.WriteFile(logPath, largeLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		realistic := append(append([]byte(nil), tc.magic...), deterministicHighEntropyBytes(2048)...)
		if err := os.WriteFile(sibling, realistic, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fsFake := ic.AuditLogIntegrity(ctx)
		if len(fsFake) != 1 || fsFake[0].Kind != "truncated" || fsFake[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against magic+random decoy, got %+v", tc.ext, fsFake)
		}
		_ = os.Remove(sibling)
	}
}

func TestAuditLogIntegrityRejectsMagicPlusZerosZstAndXzStubs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	initialLog := []byte(strings.Repeat("Dec 20 18:15:00 vps sshd[444]: Failed password for root from 198.51.100.9 port 44444 ssh2\n", 130)) // ~11.6 KiB

	ic := NewIntrusionCollector("node-zst-xz-redteam", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })

	cases := []struct {
		ext   string
		magic []byte
	}{
		{ext: ".1.zst", magic: []byte{0x28, 0xb5, 0x2f, 0xfd}},
		{ext: ".1.xz", magic: []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}},
	}

	for _, tc := range cases {
		sibling := logPath + tc.ext

		// 1. 4 KiB magic + zeros attacker stub (~0.0 bits/byte, 100% zero bytes) MUST be rejected.
		if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		zeroStub := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0x00}, 4096)...)
		if err := os.WriteFile(sibling, zeroStub, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fsZero := ic.AuditLogIntegrity(ctx)
		if len(fsZero) != 1 || fsZero[0].Kind != "truncated" || fsZero[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against 4 KiB magic+zeros stub, got %+v", tc.ext, fsZero)
		}

		// 2. 4 KiB magic + repeated non-zero byte (0xCC, ~0.0 bits/byte) MUST be rejected.
		if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		repeatStub := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0xcc}, 4096)...)
		if err := os.WriteFile(sibling, repeatStub, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fsRep := ic.AuditLogIntegrity(ctx)
		if len(fsRep) != 1 || fsRep[0].Kind != "truncated" || fsRep[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against 4 KiB low-entropy repeated stub, got %+v", tc.ext, fsRep)
		}

		// 3. 4 KiB 60% zeros + 40% high-entropy payload (> 50% zero ratio) MUST be rejected.
		if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		paddedStub := append(append([]byte(nil), tc.magic...), bytes.Repeat([]byte{0x00}, 2500)...)
		paddedStub = append(paddedStub, deterministicHighEntropyBytes(1600)...)
		if err := os.WriteFile(sibling, paddedStub, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fsPadded := ic.AuditLogIntegrity(ctx)
		if len(fsPadded) != 1 || fsPadded[0].Kind != "truncated" || fsPadded[0].Severity != core.SeverityCritical {
			t.Fatalf("ext %s: expected CRITICAL truncated against >50%% zero-padded stub, got %+v", tc.ext, fsPadded)
		}

		_ = os.Remove(sibling)
	}

	// 4. Genuine compressed .1.xz rotated log archive:
	//    When xz is available, mismatched content MUST be rejected by prefix continuity,
	//    and matching decompressed content MUST be accepted!
	realXZ := decodeBase64Fixture(t, fixtureRealXzB64)
	realPlain, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(decodeBase64Fixture(t, fixtureRealBz2B64))))
	if err != nil || len(realPlain) == 0 {
		t.Fatalf("failed to decompress fixture plaintext: %v", err)
	}
	if _, lookErr := execsafe.LookPath("xz"); lookErr == nil {
		// Mismatched content .1.xz decoy MUST be rejected.
		if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		if err := os.WriteFile(logPath+".1.xz", realXZ, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		if fsMismatch := ic.AuditLogIntegrity(ctx); len(fsMismatch) != 1 || fsMismatch[0].Kind != "truncated" {
			t.Fatalf("expected CRITICAL truncated when .1.xz content mismatches log prefix, got %+v", fsMismatch)
		}
		_ = os.Remove(logPath + ".1.xz")

		// Matching content .1.xz rotated archive MUST be accepted when xz is installed.
		if err := os.WriteFile(logPath, realPlain, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		if err := os.WriteFile(logPath+".1.xz", realXZ, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		if fsOK := ic.AuditLogIntegrity(ctx); len(fsOK) != 0 {
			t.Fatalf("expected 0 findings for genuine matching .1.xz rotated archive, got %+v", fsOK)
		}
	}
}

func TestAuditLogIntegrityValidatesBz2Decompression(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	initialLog := []byte(strings.Repeat("Dec 20 18:20:00 vps sshd[555]: Accepted publickey for ops from 203.0.113.10 port 41000 ssh2\n", 120))

	ic := NewIntrusionCollector("node-bz2-redteam", time.Minute, nil, nil, []string{logPath})
	ic.SetJournaldChecker(func(ctx context.Context) bool { return true })
	sibling := logPath + ".1.bz2"

	rejectCases := []struct {
		name string
		data []byte
	}{
		{
			name: "4KiB magic+zeros stub",
			data: append([]byte("BZh9"), bytes.Repeat([]byte{0x00}, 4096)...),
		},
		{
			name: "4KiB magic+high-entropy corrupt bz2 stream",
			data: append([]byte("BZh9"), deterministicHighEntropyBytes(4096)...),
		},
		{
			name: "valid empty bz2 archive",
			data: decodeBase64Fixture(t, fixtureEmptyBz2B64),
		},
		{
			name: "undersized valid bz2 decoy",
			data: decodeBase64Fixture(t, fixtureTinyBz2B64),
		},
	}

	for _, tc := range rejectCases {
		if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
			t.Fatal(err)
		}
		_ = ic.AuditLogIntegrity(ctx)
		if err := os.WriteFile(sibling, tc.data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(logPath, 0); err != nil {
			t.Fatal(err)
		}
		fs := ic.AuditLogIntegrity(ctx)
		if len(fs) != 1 || fs[0].Kind != "truncated" || fs[0].Severity != core.SeverityCritical {
			t.Fatalf("%s: expected CRITICAL truncated finding, got %+v", tc.name, fs)
		}
	}

	// Genuine compressed .1.bz2 archive decompressing to the exact rotated log content MUST be accepted,
	// while a genuine bz2 archive containing DIFFERENT content MUST be rejected by prefix continuity!
	realBz2Bytes := decodeBase64Fixture(t, fixtureRealBz2B64)
	realBz2Plain, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(realBz2Bytes)))
	if err != nil || len(realBz2Plain) == 0 {
		t.Fatalf("failed to decompress fixtureRealBz2B64: %v", err)
	}

	// Mismatched content bz2 decoy (initialLog != realBz2Plain) -> MUST alert CRITICAL!
	if err := os.WriteFile(logPath, initialLog, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	if err := os.WriteFile(sibling, realBz2Bytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fsMismatch := ic.AuditLogIntegrity(ctx); len(fsMismatch) != 1 || fsMismatch[0].Kind != "truncated" {
		t.Fatalf("expected CRITICAL truncated when .1.bz2 content mismatches log prefix, got %+v", fsMismatch)
	}

	// Matching content bz2 rotated archive -> MUST be accepted!
	if err := os.WriteFile(logPath, realBz2Plain, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = ic.AuditLogIntegrity(ctx)
	if err := os.WriteFile(sibling, realBz2Bytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(logPath, 0); err != nil {
		t.Fatal(err)
	}
	if fsOK := ic.AuditLogIntegrity(ctx); len(fsOK) != 0 {
		t.Fatalf("expected 0 findings for genuine matching .1.bz2 rotated archive, got %+v", fsOK)
	}
}

type narrowMemBaselineStore struct {
	data map[string]string
}

var _ core.BaselineStore = (*narrowMemBaselineStore)(nil)

func (m *narrowMemBaselineStore) SetBaseline(_ context.Context, key, valueJSON string) error {
	if m.data == nil {
		m.data = make(map[string]string)
	}
	m.data[key] = valueJSON
	return nil
}

func (m *narrowMemBaselineStore) GetBaseline(_ context.Context, key string) (*core.Baseline, error) {
	v, ok := m.data[key]
	if !ok {
		return nil, nil
	}
	return &core.Baseline{Key: key, ValueJSON: v}, nil
}

func (m *narrowMemBaselineStore) ListBaselines(_ context.Context, prefix string) ([]core.Baseline, error) {
	var out []core.Baseline
	for k, v := range m.data {
		if strings.HasPrefix(k, prefix) {
			out = append(out, core.Baseline{Key: k, ValueJSON: v})
		}
	}
	return out, nil
}

func (m *narrowMemBaselineStore) DeleteBaseline(_ context.Context, key string) error {
	delete(m.data, key)
	return nil
}

func TestIntrusionSetBaselineStoreAcceptsNarrowBaselineStore(t *testing.T) {
	dir := t.TempDir()
	watched := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(watched, []byte("ssh-ed25519 AAAA-initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bs := &narrowMemBaselineStore{}

	procDir := t.TempDir()
	ic1 := NewIntrusionCollector("node-narrow-bs", time.Minute, nil, nil, nil)
	ic1.procRoot = procDir
	ic1.persistenceGlobs = []string{watched}
	ic1.SetBaselineStore(bs)
	if fs := ic1.AuditPersistence(); len(fs) != 0 {
		t.Fatalf("expected 0 baseline findings on initial pass, got %+v", fs)
	}

	// Modify file while daemon is restarted; new IntrusionCollector using only core.BaselineStore must detect drift.
	if err := os.WriteFile(watched, []byte("ssh-ed25519 AAAA-initial\nssh-ed25519 BBBB-attacker\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ic2 := NewIntrusionCollector("node-narrow-bs", time.Minute, nil, nil, nil)
	ic2.procRoot = procDir
	ic2.persistenceGlobs = []string{watched}
	ic2.SetBaselineStore(bs)
	fs := ic2.AuditPersistence()
	found := false
	for _, f := range fs {
		if f.Rule == "persistence_drift" && f.File == watched {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected persistence_drift after restart using narrow core.BaselineStore, got %+v", fs)
	}
}

func TestIntrusionAddKeyPathsAndSetDataDirWatchesKeysAndTLS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
	// 1. Default candidates include both /var/lib/vigil/keys and /var/lib/vigil/tls.
	icDef := NewIntrusionCollector("node-def-tls", time.Minute, nil, nil, nil)
	defCands := icDef.candidateCanaryWatchPaths()
	for _, want := range []string{"/etc/vigil", "/var/lib/vigil/keys", "/var/lib/vigil/tls"} {
		if !slices.Contains(defCands, want) {
			t.Fatalf("expected default watch candidates to include %q, got %v", want, defCands)
		}
	}

	// 2. AddKeyPaths(<DataDir>/keys, <DataDir>/tls) watches those dirs (and NOT parent <DataDir>).
	dataDir := t.TempDir()
	keysDir := filepath.Join(dataDir, "keys")
	tlsDir := filepath.Join(dataDir, "tls")
	for _, d := range []string{keysDir, tlsDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	nodeKey := filepath.Join(keysDir, "node.key")
	caKey := filepath.Join(tlsDir, "ca.key")
	tlsKey := filepath.Join(tlsDir, "tls.key")
	caCert := filepath.Join(tlsDir, "ca.crt")
	baselinesFile := filepath.Join(dataDir, "baselines.json")
	for p, body := range map[string]string{
		nodeKey:       "ed25519-privkey",
		caKey:         "hub-ca-privkey",
		tlsKey:        "hub-tls-privkey",
		caCert:        "hub-ca-public-cert",
		baselinesFile: "{}",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ic := NewIntrusionCollector("hub-datadir", time.Minute, nil, nil, nil)
	ic.vigilConfigDir = filepath.Join(dataDir, "nonexistent-etc")
	ic.defaultKeyDir = filepath.Join(dataDir, "nonexistent-default-keys")
	ic.defaultTLSDir = filepath.Join(dataDir, "nonexistent-default-tls")
	ic.AddKeyPaths(keysDir, tlsDir)

	resolved := ic.resolveCanaryWatchPaths()
	if !slices.Contains(resolved, keysDir) || !slices.Contains(resolved, tlsDir) {
		t.Fatalf("expected resolved watch paths to include %q and %q, got %v", keysDir, tlsDir, resolved)
	}
	if slices.Contains(resolved, dataDir) {
		t.Fatalf("did not expect parent DataDir %q in resolved watch paths %v", dataDir, resolved)
	}

	// CheckCanaryEvent marks tls/*.key and keys/* as critical MAYDAY, while DataDir/baselines.json is NOT a key path.
	for _, secretPath := range []string{nodeKey, caKey, tlsKey, "/var/lib/vigil/tls/ca.key", "/var/lib/vigil/tls/tls.key"} {
		sig := ic.CheckCanaryEvent(secretPath, 4321, "cat")
		if sig.Severity != core.SeverityCritical || !sig.ForceImmediate {
			t.Fatalf("expected CRITICAL ForceImmediate for %s, got %+v", secretPath, sig)
		}
		if mayday, _ := sig.RawData["mayday"].(bool); !mayday || !strings.HasPrefix(sig.Title, "MAYDAY:") || !strings.HasPrefix(sig.Fingerprint, "mayday:") {
			t.Fatalf("expected MAYDAY signal for %s, got title=%q fp=%q raw=%+v", secretPath, sig.Title, sig.Fingerprint, sig.RawData)
		}
	}
	if ic.isProtectedKeyPath(baselinesFile) {
		t.Fatalf("expected sibling DataDir file %s NOT to be treated as protected key path", baselinesFile)
	}

	// 3. SetDataDir configures both <DataDir>/keys and <DataDir>/tls directly.
	ic2 := NewIntrusionCollector("hub-setdatadir", time.Minute, nil, nil, nil)
	ic2.vigilConfigDir = filepath.Join(dataDir, "nonexistent-etc")
	ic2.SetDataDir(dataDir)
	resolved2 := ic2.resolveCanaryWatchPaths()
	if !slices.Contains(resolved2, keysDir) || !slices.Contains(resolved2, tlsDir) {
		t.Fatalf("SetDataDir: expected %q and %q in resolved watch paths, got %v", keysDir, tlsDir, resolved2)
	}

	// 4. Live watcher catches external reads of tls/ca.key, tls/tls.key, and keys/node.key as MAYDAY.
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
		done <- ic.StartCanaryWatcher(ctx, ready)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}()

	<-ready

	waitForMayday := func(wantPath string) {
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

	for _, target := range []string{caKey, tlsKey, nodeKey} {
		if err := exec.Command("cat", target).Run(); err != nil {
			t.Fatalf("failed to read %s: %v", target, err)
		}
		waitForMayday(target)
	}
}
