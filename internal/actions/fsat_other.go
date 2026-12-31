//go:build !linux && !darwin

package actions

import (
	"errors"
	"syscall"
	"time"
)

var errDiskHygieneLinuxOnly = errors.New("disk hygiene fd-pinned operations require Linux")

func statDevUint64(_ *syscall.Stat_t) uint64 {
	return 0
}

func statMaxTime(_ *syscall.Stat_t) time.Time {
	return time.Time{}
}

func openatNoFollowReadOnly(_ int, _ string) (int, error) {
	return -1, errDiskHygieneLinuxOnly
}

func openatNoFollowDir(_ int, _ string) (int, error) {
	return -1, errDiskHygieneLinuxOnly
}

func unlinkatWithFlags(_ int, _ string, _ int) error {
	return errDiskHygieneLinuxOnly
}

func openNoFollowDirFD(_ string, _ []string) (int, error) {
	return -1, errDiskHygieneLinuxOnly
}

func readdirnamesAtFD(_ int) ([]string, error) {
	return nil, errDiskHygieneLinuxOnly
}

func removeDirContentsAtFD(_ int, _ uint64, _ int) (int, error) {
	return 0, errDiskHygieneLinuxOnly
}

func fstatatNoFollow(_ int, _ string, _ *syscall.Stat_t) error {
	return errDiskHygieneLinuxOnly
}
