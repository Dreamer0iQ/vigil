//go:build linux && !amd64 && !arm64

package actions

import (
	"fmt"
	"syscall"
)

func fstatatNoFollow(dirfd int, name string, st *syscall.Stat_t) error {
	fd, err := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Fstat(fd, st); err != nil {
		return fmt.Errorf("fstat(%s): %w", name, err)
	}
	return nil
}
