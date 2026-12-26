//go:build !linux && !darwin

package collector

import "syscall"

func statCtimeNano(_ *syscall.Stat_t) int64 {
	return 0
}
