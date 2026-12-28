//go:build unix

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDirSafeForOwner(t *testing.T) {
	uid := uint32(os.Geteuid())
	parent := t.TempDir()

	// 1. Safe 0700 directory passes.
	safeDir := filepath.Join(parent, "safe")
	if err := os.Mkdir(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkDirSafeForOwner(safeDir, uid); err != nil {
		t.Fatalf("expected clean 0700 dir to pass checkDirSafeForOwner: %v", err)
	}

	// 2. Group-writable (0775) or world-writable (0777) directories fail closed.
	grpWritable := filepath.Join(parent, "grp-writable")
	if err := os.Mkdir(grpWritable, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(grpWritable, 0o775)
	if err := checkDirSafeForOwner(grpWritable, uid); err == nil {
		t.Fatal("expected group-writable directory rejected by checkDirSafeForOwner")
	}

	// 3. Symlinked directory fails closed.
	symDir := filepath.Join(parent, "sym")
	if err := os.Symlink(safeDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := checkDirSafeForOwner(symDir, uid); err == nil {
		t.Fatal("expected symlinked directory rejected by checkDirSafeForOwner")
	}

	// 4. Non-directory file fails closed.
	regFile := filepath.Join(parent, "not-a-dir")
	_ = os.WriteFile(regFile, []byte("x"), 0o600)
	if err := checkDirSafeForOwner(regFile, uid); err == nil {
		t.Fatal("expected non-directory path rejected by checkDirSafeForOwner")
	}

	// 5. Wrong owner UID fails closed.
	if err := checkDirSafeForOwner(safeDir, uid+1); err == nil {
		t.Fatal("expected UID mismatch rejected by checkDirSafeForOwner")
	}
}
