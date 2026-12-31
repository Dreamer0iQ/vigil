//go:build linux

package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func readProcStateChar(pid int) (byte, error) {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	line := strings.TrimSpace(string(data))
	idx := strings.LastIndexByte(line, ')')
	if idx < 0 || idx+2 >= len(line) {
		return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(line[idx+1:])
	if len(fields) == 0 || len(fields[0]) == 0 {
		return 0, fmt.Errorf("missing state in /proc/%d/stat", pid)
	}
	return fields[0][0], nil
}

func waitForProcState(t *testing.T, pid int, wantStopped bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, err := readProcStateChar(pid)
		if err == nil {
			stopped := st == 'T' || st == 't'
			if stopped == wantStopped {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	st, err := readProcStateChar(pid)
	t.Fatalf("timed out waiting for pid %d stopped=%v (last state=%q err=%v)", pid, wantStopped, string(st), err)
}

func startHarmlessChild(t *testing.T) (*exec.Cmd, int, uint64) {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep child: %v", err)
	}
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGCONT)
		_ = syscall.Kill(pid, syscall.SIGKILL)
		_ = cmd.Wait()
	})
	st, err := readProcStartTime("/proc", pid)
	if err != nil {
		t.Fatalf("readProcStartTime(%d): %v", pid, err)
	}
	return cmd, pid, st
}

func TestV050Medium42PIDFDOpenSendSignalAndReuseRejection(t *testing.T) {
	cmd, pid, realST := startHarmlessChild(t)

	// Check whether the host kernel/seccomp permits pidfd_open on self.
	kernelSupportsPIDFD := false
	if probeFD, probeErr := unix.PidfdOpen(os.Getpid(), 0); probeErr == nil {
		kernelSupportsPIDFD = true
		_ = unix.Close(probeFD)
	}

	// 1. openVerifiedPIDFD succeeds with real Linux pidfd on matching starttime.
	fd, usedPIDFD, err := openVerifiedPIDFD(pid, realST)
	if err != nil {
		t.Fatalf("openVerifiedPIDFD(%d, %d): %v", pid, realST, err)
	}
	if kernelSupportsPIDFD && !usedPIDFD {
		t.Fatalf("expected usedPIDFD=true on pidfd-capable Linux kernel, got false")
	}
	if usedPIDFD {
		if fd < 0 {
			t.Fatalf("expected valid fd when usedPIDFD=true, got %d", fd)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatalf("Close pidfd %d: %v", fd, err)
		}
	}

	// 2. Mismatched starttime (simulated PID reuse) MUST be rejected and close pidfd cleanly.
	badFD, badUsed, err := openVerifiedPIDFD(pid, realST+12345)
	if !errors.Is(err, errPIDReused) {
		t.Fatalf("openVerifiedPIDFD(wrong starttime) = (fd=%d used=%v err=%v), want errPIDReused", badFD, badUsed, err)
	}
	if badFD != -1 || badUsed {
		t.Fatalf("expected (-1, false) on starttime mismatch, got (%d, %v)", badFD, badUsed)
	}

	// 3. sendVerifiedSignal with mismatched starttime MUST refuse to stop/kill the live child.
	if err := sendVerifiedSignal(pid, realST+999, syscall.SIGSTOP); !errors.Is(err, errPIDReused) {
		t.Fatalf("sendVerifiedSignal(wrong starttime) = %v, want errPIDReused", err)
	}
	waitForProcState(t, pid, false)

	// 4. sendVerifiedSignal delivers SIGSTOP -> SIGCONT -> SIGTERM via pidfd cleanly.
	if err := sendVerifiedSignal(pid, realST, syscall.SIGSTOP); err != nil {
		t.Fatalf("sendVerifiedSignal(SIGSTOP): %v", err)
	}
	waitForProcState(t, pid, true)

	if err := sendVerifiedSignal(pid, realST, syscall.SIGCONT); err != nil {
		t.Fatalf("sendVerifiedSignal(SIGCONT): %v", err)
	}
	waitForProcState(t, pid, false)

	if err := sendVerifiedSignal(pid, realST, syscall.SIGTERM); err != nil {
		t.Fatalf("sendVerifiedSignal(SIGTERM): %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("child pid %d did not exit after verified SIGTERM", pid)
	}

	// 5. Already-exited PID fails closed with errPIDVerificationFailed.
	if err := sendVerifiedSignal(pid, realST, syscall.SIGSTOP); !errors.Is(err, errPIDVerificationFailed) {
		t.Fatalf("sendVerifiedSignal(exited pid) = %v, want errPIDVerificationFailed", err)
	}
}

func TestV050Medium42PIDFDENOSYSFallback(t *testing.T) {
	_, pid, realST := startHarmlessChild(t)

	origOpen := pidfdOpenFn
	origKill := killFn
	t.Cleanup(func() {
		pidfdOpenFn = origOpen
		killFn = origKill
	})

	pidfdOpenFn = func(_ int) (int, error) {
		return -1, unix.ENOSYS
	}
	var gotPID int
	var gotSig syscall.Signal
	killFn = func(p int, s syscall.Signal) error {
		gotPID = p
		gotSig = s
		return nil
	}

	// Matching starttime falls back to killFn when pidfd_open returns ENOSYS.
	if err := sendVerifiedSignal(pid, realST, syscall.SIGSTOP); err != nil {
		t.Fatalf("ENOSYS fallback with matching starttime failed: %v", err)
	}
	if gotPID != pid || gotSig != syscall.SIGSTOP {
		t.Fatalf("ENOSYS fallback called killFn(%d, %v), want (%d, SIGSTOP)", gotPID, gotSig, pid)
	}

	// Mismatched starttime still rejects without calling killFn!
	gotPID = 0
	gotSig = 0
	if err := sendVerifiedSignal(pid, realST+777, syscall.SIGKILL); !errors.Is(err, errPIDReused) {
		t.Fatalf("ENOSYS fallback with wrong starttime = %v, want errPIDReused", err)
	}
	if gotPID != 0 {
		t.Fatalf("ENOSYS fallback called killFn despite starttime mismatch: pid=%d sig=%v", gotPID, gotSig)
	}
}

func TestV050Medium42FreezeUndoAndKillEndToEndWithPIDFD(t *testing.T) {
	ctx := context.Background()
	cmd, pid, realST := startHarmlessChild(t)

	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetActiveSSHIPsFunc(func() []string { return nil })
	reg := newTestRegistry(Deps{NodeID: "linux-pidfd", DataDir: tmp, Store: st, Guard: guard, Journal: j})

	// 1. freeze_process uses real pidfd to send SIGSTOP.
	frRes := reg.Execute(ctx, core.ToolCall{
		ID:        "fr-pidfd",
		Name:      "freeze_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"op":"freeze","name":"sleep"}`, pid),
	}, true)
	if frRes.IsError {
		t.Fatalf("freeze_process failed: %+v", frRes)
	}
	waitForProcState(t, pid, true)

	var frOut struct {
		ActionID  string `json:"action_id"`
		StartTime uint64 `json:"starttime"`
	}
	if err := json.Unmarshal([]byte(frRes.Content), &frOut); err != nil {
		t.Fatalf("unmarshal freeze_process response: %v", err)
	}
	if frOut.StartTime != realST || frOut.ActionID == "" {
		t.Fatalf("unexpected freeze_process output: %+v (want starttime=%d)", frOut, realST)
	}

	// 2. UndoAction uses freeze_process reverter -> real pidfd SIGCONT.
	if _, err := j.UndoAction(ctx, frOut.ActionID); err != nil {
		t.Fatalf("UndoAction(freeze_process): %v", err)
	}
	waitForProcState(t, pid, false)

	// 3. kill_process uses real pidfd to send SIGTERM and terminate child.
	killRes := reg.Execute(ctx, core.ToolCall{
		ID:        "kill-pidfd",
		Name:      "kill_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"force":false,"name":"sleep"}`, pid),
	}, true)
	if killRes.IsError {
		t.Fatalf("kill_process failed: %+v", killRes)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("child pid %d did not terminate after kill_process", pid)
	}
}
