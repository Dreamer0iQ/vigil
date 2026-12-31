//go:build unix

package config

import (
	"os"
	"syscall"
)

func preserveFileGroup(path string) (int, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

func restoreFileGroup(path string, gid int) error {
	if gid < 0 || os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(path, 0, gid)
}
