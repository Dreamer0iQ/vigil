//go:build linux

package actions

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var (
	pidfdOpenFn       = func(pid int) (int, error) { return unix.PidfdOpen(pid, 0) }
	pidfdSendSignalFn = func(fd int, sig syscall.Signal) error { return unix.PidfdSendSignal(fd, sig, nil, 0) }
	pidfdCloseFn      = unix.Close
)

// openVerifiedPIDFD opens a Linux pidfd for pid and, while holding the kernel
// reference to that exact struct pid, verifies /proc/<pid>/stat starttime
// matches expectedStartTime. When pidfd_open returns ENOSYS, EPERM, or EACCES
// (older kernels or restrictive seccomp/LSM profiles), it falls back to
// verifying starttime via /proc and returns usedPIDFD=false.
func openVerifiedPIDFD(pid int, expectedStartTime uint64) (fd int, usedPIDFD bool, err error) {
	if pid <= 0 || expectedStartTime == 0 {
		return -1, false, fmt.Errorf("%w: invalid pid=%d or starttime=%d", errPIDVerificationFailed, pid, expectedStartTime)
	}
	fd, openErr := pidfdOpenFn(pid)
	if openErr != nil {
		if errors.Is(openErr, unix.ENOSYS) || errors.Is(openErr, unix.EPERM) || errors.Is(openErr, unix.EACCES) {
			curST, stErr := readProcStartTime("/proc", pid)
			if stErr != nil {
				return -1, false, fmt.Errorf("%w: cannot verify pid %d starttime (pidfd_open=%v): %v", errPIDVerificationFailed, pid, openErr, stErr)
			}
			if curST != expectedStartTime {
				return -1, false, fmt.Errorf("%w: pid %d was reused (expected starttime=%d, current=%d)", errPIDReused, pid, expectedStartTime, curST)
			}
			return -1, false, nil
		}
		if errors.Is(openErr, unix.ESRCH) {
			return -1, false, fmt.Errorf("%w: pid %d exited before pidfd_open: %v", errPIDVerificationFailed, pid, openErr)
		}
		return -1, false, fmt.Errorf("pidfd_open(%d): %w", pid, openErr)
	}

	// Verify /proc/<pid>/stat starttime AFTER pidfd_open pins the kernel struct pid
	// so a PID-reuse race between verification and signal delivery is impossible.
	curST, stErr := readProcStartTime("/proc", pid)
	if stErr != nil {
		_ = pidfdCloseFn(fd)
		return -1, false, fmt.Errorf("%w: cannot verify pid %d starttime after pidfd_open: %v", errPIDVerificationFailed, pid, stErr)
	}
	if curST != expectedStartTime {
		_ = pidfdCloseFn(fd)
		return -1, false, fmt.Errorf("%w: pid %d was reused (expected starttime=%d, current=%d)", errPIDReused, pid, expectedStartTime, curST)
	}
	return fd, true, nil
}

// sendVerifiedSignal atomically signals pid iff its /proc/<pid>/stat starttime
// matches expectedStartTime, using Linux pidfd_open + pidfd_send_signal when
// available and falling back to starttime verification + killFn only when the
// kernel/seccomp does not allow pidfd syscalls.
func sendVerifiedSignal(pid int, expectedStartTime uint64, sig syscall.Signal) error {
	fd, usedPIDFD, err := openVerifiedPIDFD(pid, expectedStartTime)
	if err != nil {
		return err
	}
	if usedPIDFD {
		defer func() { _ = pidfdCloseFn(fd) }()
		if sendErr := pidfdSendSignalFn(fd, sig); sendErr != nil {
			if !errors.Is(sendErr, unix.ENOSYS) {
				return sendErr
			}
		} else {
			return nil
		}
	}
	curST, stErr := readProcStartTime("/proc", pid)
	if stErr != nil {
		return fmt.Errorf("%w: cannot verify pid %d starttime before signal: %v", errPIDVerificationFailed, pid, stErr)
	}
	if curST != expectedStartTime {
		return fmt.Errorf("%w: pid %d was reused before signal (expected starttime=%d, current=%d)", errPIDReused, pid, expectedStartTime, curST)
	}
	return killFn(pid, sig)
}

func sendVerifiedSignalWithProcRoot(procRoot string, pid int, expectedStartTime uint64, sig syscall.Signal) error {
	trimmed := strings.TrimSpace(procRoot)
	if trimmed == "" || filepath.Clean(trimmed) == "/proc" {
		return sendVerifiedSignal(pid, expectedStartTime, sig)
	}
	// Synthetic /proc roots (unit tests) cannot be resolved via kernel pidfd_open.
	if pid <= 0 || expectedStartTime == 0 {
		return fmt.Errorf("%w: invalid pid=%d or starttime=%d", errPIDVerificationFailed, pid, expectedStartTime)
	}
	curST, stErr := readProcStartTime(procRoot, pid)
	if stErr != nil {
		return fmt.Errorf("%w: cannot verify pid %d starttime before signal: %v", errPIDVerificationFailed, pid, stErr)
	}
	if curST != expectedStartTime {
		return fmt.Errorf("%w: pid %d was reused before signal (expected starttime=%d, current=%d)", errPIDReused, pid, expectedStartTime, curST)
	}
	return killFn(pid, sig)
}
