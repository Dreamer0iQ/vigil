//go:build unix

package execd

import "syscall"

func defaultSignalPID(pid int, sig int) error {
	return syscall.Kill(pid, syscall.Signal(sig))
}

const (
	sigStopNum = int(syscall.SIGSTOP)
	sigContNum = int(syscall.SIGCONT)
	sigKillNum = int(syscall.SIGKILL)
)
