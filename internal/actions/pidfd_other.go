//go:build !linux

package actions

import (
	"fmt"
	"syscall"
)

func openVerifiedPIDFD(pid int, expectedStartTime uint64) (fd int, usedPIDFD bool, err error) {
	if pid <= 0 || expectedStartTime == 0 {
		return -1, false, fmt.Errorf("%w: invalid pid=%d or starttime=%d", errPIDVerificationFailed, pid, expectedStartTime)
	}
	curST, stErr := readProcStartTime("/proc", pid)
	if stErr != nil {
		return -1, false, fmt.Errorf("%w: cannot verify pid %d starttime: %v", errPIDVerificationFailed, pid, stErr)
	}
	if curST != expectedStartTime {
		return -1, false, fmt.Errorf("%w: pid %d was reused (expected starttime=%d, current=%d)", errPIDReused, pid, expectedStartTime, curST)
	}
	return -1, false, nil
}

func sendVerifiedSignal(pid int, expectedStartTime uint64, sig syscall.Signal) error {
	return sendVerifiedSignalWithProcRoot("/proc", pid, expectedStartTime, sig)
}

func sendVerifiedSignalWithProcRoot(procRoot string, pid int, expectedStartTime uint64, sig syscall.Signal) error {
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
