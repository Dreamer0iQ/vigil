//go:build darwin

package tools

import (
	"errors"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var errDiskHygieneLinuxOnly = errors.New("disk hygiene fd-pinned operations require Linux")

func statDevUint64(st *syscall.Stat_t) uint64 {
	if st == nil || st.Dev < 0 {
		return 0
	}
	return uint64(st.Dev)
}

func statMaxTime(st *syscall.Stat_t) time.Time {
	m := time.Unix(st.Mtimespec.Sec, st.Mtimespec.Nsec)
	a := time.Unix(st.Atimespec.Sec, st.Atimespec.Nsec)
	c := time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
	maxT := m
	if a.After(maxT) {
		maxT = a
	}
	if c.After(maxT) {
		maxT = c
	}
	return maxT
}

func openatNoFollowReadOnly(dirfd int, name string) (int, error) {
	return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
}

func openatNoFollowDir(dirfd int, name string) (int, error) {
	return unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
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
