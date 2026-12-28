//go:build unix

package updater

import (
	"fmt"
	"os"
	"syscall"
)

func openExclusiveExecutable(path string) (*os.File, error) {
	// #nosec G302 -- staged/extracted/backup executable intentionally requires 0755 permissions
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o755)
}

func checkTargetDirSafeForRoot(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return checkDirSafeForOwner(dir, 0)
}

func checkDirSafeForOwner(dir string, expectedUID uint32) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat target directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlinked target directory %s", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("target parent %s is not a directory", dir)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot verify ownership of %s", dir)
	}
	if st.Uid != expectedUID {
		return fmt.Errorf("target directory %s owned by uid %d (want %d)", dir, st.Uid, expectedUID)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("target directory %s has unsafe group/world write permissions (%#o)", dir, info.Mode().Perm())
	}
	return nil
}
