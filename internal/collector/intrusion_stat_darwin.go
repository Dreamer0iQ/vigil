//go:build darwin

package collector

import "syscall"

func statCtimeNano(st *syscall.Stat_t) int64 {
	if st == nil {
		return 0
	}
	return st.Ctimespec.Nano()
}
