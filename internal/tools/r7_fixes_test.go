package tools

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadTailLinesRejectsSymlinkFIFOAndDir(t *testing.T) {
	tmp := t.TempDir()

	regPath := filepath.Join(tmp, "app.log")
	if err := os.WriteFile(regPath, []byte("line1\nline2\nline3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(tmp, "link.log")
	if err := os.Symlink(regPath, symPath); err != nil {
		t.Fatal(err)
	}
	fifoPath := filepath.Join(tmp, "pipe.log")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	dirPath := filepath.Join(tmp, "dir.log")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := readTailLines(regPath, 2)
	if err != nil || got != "line2\nline3" {
		t.Fatalf("readTailLines(regular) = (%q, %v), want (line2\\nline3, nil)", got, err)
	}
	if _, err := readTailLines(symPath, 2); err == nil || !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("expected ELOOP on symlink in readTailLines, got %v", err)
	}
	if _, err := readTailLines(fifoPath, 2); err == nil {
		t.Fatal("expected readTailLines to reject FIFO without blocking")
	}
	if _, err := readTailLines(dirPath, 2); err == nil {
		t.Fatal("expected readTailLines to reject directory")
	}
}

func TestOpenRegularNoFollowInRootBlocksIntermediateSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	outsideSecret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rootDir := t.TempDir()
	subDir := filepath.Join(rootDir, "sub")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodFile := filepath.Join(subDir, "good.txt")
	if err := os.WriteFile(goodFile, []byte("safe-evidence\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Intermediate directory symlink escaping rootDir (simulates /tmp or /dev/shm dir swap TOCTOU).
	escapeDir := filepath.Join(rootDir, "swapdir")
	if err := os.Symlink(outside, escapeDir); err != nil {
		t.Fatal(err)
	}
	// Final-component symlink pointing to another file inside rootDir.
	inRootLink := filepath.Join(subDir, "link.txt")
	if err := os.Symlink("good.txt", inRootLink); err != nil {
		t.Fatal(err)
	}
	fifoFile := filepath.Join(subDir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoFile, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular file inside root opens cleanly.
	f, err := openRegularNoFollowInRoot(rootDir, filepath.Join("sub", "good.txt"))
	if err != nil {
		t.Fatalf("openRegularNoFollowInRoot(valid): %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "safe-evidence\n" {
		t.Fatalf("valid read = (%q, %v), want safe-evidence", string(data), err)
	}

	// 2. Intermediate symlink escaping rootDir MUST be rejected by os.OpenRoot.
	if ef, err := openRegularNoFollowInRoot(rootDir, filepath.Join("swapdir", "secret.txt")); err == nil {
		_ = ef.Close()
		t.Fatal("expected os.OpenRoot to block intermediate symlink escape")
	}

	// 3. Final-component symlink inside rootDir MUST be rejected by O_NOFOLLOW.
	if lf, err := openRegularNoFollowInRoot(rootDir, filepath.Join("sub", "link.txt")); err == nil {
		_ = lf.Close()
		t.Fatal("expected O_NOFOLLOW to reject final-component symlink inside root")
	}

	// 4. FIFO inside rootDir MUST be rejected without hanging.
	if ff, err := openRegularNoFollowInRoot(rootDir, filepath.Join("sub", "pipe.fifo")); err == nil {
		_ = ff.Close()
		t.Fatal("expected openRegularNoFollowInRoot to reject FIFO")
	}

	// 5. Directory inside rootDir MUST be rejected.
	if df, err := openRegularNoFollowInRoot(rootDir, "sub"); err == nil {
		_ = df.Close()
		t.Fatal("expected openRegularNoFollowInRoot to reject directory")
	}
}

func TestReadSafeEvidenceSampleUsesOpenRoot(t *testing.T) {
	sub, err := os.MkdirTemp("/tmp", "vigil-r7-evidence-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sub)

	samplePath := filepath.Join(sub, "artifact.txt")
	if err := os.WriteFile(samplePath, []byte("forensic-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, data, err := readSafeEvidenceSample(samplePath, 1024)
	if err != nil {
		t.Fatalf("readSafeEvidenceSample(valid): %v", err)
	}
	if resolved != samplePath || string(data) != "forensic-payload" {
		t.Fatalf("got (%q, %q), want (%q, forensic-payload)", resolved, string(data), samplePath)
	}

	fifoPath := filepath.Join(sub, "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSafeEvidenceSample(fifoPath, 1024); err == nil {
		t.Fatal("expected readSafeEvidenceSample to reject FIFO")
	}

	escapeLink := filepath.Join(sub, "escape.txt")
	if err := os.Symlink("/etc/passwd", escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSafeEvidenceSample(escapeLink, 1024); err == nil || !strings.Contains(err.Error(), "outside forensic allowlist") {
		t.Fatalf("expected allowlist rejection for symlink to /etc/passwd, got %v", err)
	}
}
