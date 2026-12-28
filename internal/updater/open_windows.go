//go:build windows

package updater

import "os"

func openExclusiveExecutable(path string) (*os.File, error) {
	// #nosec G302 -- staged/extracted/backup executable intentionally requires 0755 permissions
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
}

func checkTargetDirSafeForRoot(string) error {
	return nil
}
