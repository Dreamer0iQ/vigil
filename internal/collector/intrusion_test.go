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
	"slices"
	"strings"
	"sync"
	"syscall"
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

		// 3. Magic + high-entropy random bytes: when the external decompressor (zstd/xz) is installed,
		//    it MUST fail closed (rejected as truncated); when the binary is absent, size-floor +
		//    entropy fallback applies.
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
		bin := "xz"
		if tc.ext == ".1.zst" {
			bin = "zstd"
		}
		if _, lookErr := exec.LookPath(bin); lookErr == nil {
			fsFake := ic.AuditLogIntegrity(ctx)
			if len(fsFake) != 1 || fsFake[0].Kind != "truncated" || fsFake[0].Severity != core.SeverityCritical {
				t.Fatalf("ext %s: expected CRITICAL truncated when %s rejects magic+random decoy, got %+v", tc.ext, bin, fsFake)
			}
		} else {
			if fsOK := ic.AuditLogIntegrity(ctx); len(fsOK) != 0 {
				t.Fatalf("ext %s: expected 0 findings for high-entropy fallback when %s is absent, got %+v", tc.ext, bin, fsOK)
			}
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
	if _, lookErr := exec.LookPath("xz"); lookErr == nil {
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
	}

	// Matching content .1.xz rotated archive MUST be accepted.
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
