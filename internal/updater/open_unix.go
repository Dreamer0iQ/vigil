//go:build unix

package updater

import (
	"os"
	"syscall"
)

func openExclusiveExecutable(path string) (*os.File, error) {
	// #nosec G302 -- staged/extracted/backup executable intentionally requires 0755 permissions
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o755)
}
