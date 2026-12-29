package actions

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ProcessExecutor abstracts PID-starttime verified signal delivery and state
// inspection so process actions are unit-testable without real PIDs/signals.
type ProcessExecutor interface {
	ReadStartTime(ctx context.Context, pid int) (uint64, error)
	ReadState(ctx context.Context, pid int) (string, error)
	Signal(ctx context.Context, pid int, startTime uint64, sig string) error
}

// ProcessFreezeAction implements the unified Action lifecycle for process_freeze
// (SIGSTOP / SIGCONT with PID-starttime reuse protection).
type ProcessFreezeAction struct {
	exec        ProcessExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*ProcessFreezeAction)(nil)

// NewProcessFreezeAction constructs a ProcessFreezeAction with pluggable executor and policy hooks.
func NewProcessFreezeAction(exec ProcessExecutor, policyCheck PolicyCheckFunc) *ProcessFreezeAction {
	return &ProcessFreezeAction{exec: exec, policyCheck: policyCheck}
}

func (a *ProcessFreezeAction) Name() string     { return "process_freeze" }
func (a *ProcessFreezeAction) Reversible() bool { return true }

func parseFreezeArgs(params Params) (pid int, op string, err error) {
	pid, ok := params.Int("pid")
	if !ok || pid <= 1 {
		return 0, "", fmt.Errorf("%w: valid pid > 1 required", ErrInvalidParams)
	}
	op = strings.ToLower(params.String("op"))
	if op == "" {
		op = "freeze"
	}
	if op != "freeze" && op != "resume" {
		return 0, "", fmt.Errorf("%w: op must be freeze or resume, got %q", ErrInvalidParams, op)
	}
	return pid, op, nil
}

func (a *ProcessFreezeAction) Validate(params Params) error {
	pid, op, err := parseFreezeArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["pid"] = pid
		checkParams["op"] = op
		if err := a.policyCheck(a.Name(), strconv.Itoa(pid), checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *ProcessFreezeAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	pid, op, _ := parseFreezeArgs(params)
	sig := "SIGSTOP"
	if op == "resume" {
		sig = "SIGCONT"
	}
	var startTime uint64
	if a.exec != nil {
		st, err := a.exec.ReadStartTime(ctx, pid)
		if err != nil {
			return Plan{}, fmt.Errorf("inspect pid %d starttime: %w", pid, err)
		}
		startTime = st
	}
	var risks []string
	if op == "freeze" {
		risks = append(risks, fmt.Sprintf("Pausing PID %d with SIGSTOP stalls any service or lock held by the process until resumed.", pid))
	}
	return Plan{
		Summary:       fmt.Sprintf("%s process pid=%d (%s)", op, pid, sig),
		Reversible:    true,
		BreakingRisks: risks,
		Details: map[string]any{
			"pid":       pid,
			"op":        op,
			"signal":    sig,
			"starttime": startTime,
		},
	}, nil
}

func (a *ProcessFreezeAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: process executor", ErrExecutorUnavailable)
	}
	pid, op, _ := parseFreezeArgs(params)
	startTime, err := a.exec.ReadStartTime(ctx, pid)
	if err != nil || startTime == 0 {
		return Snapshot{}, fmt.Errorf("cannot verify process %d starttime: %w", pid, err)
	}
	sig := "SIGSTOP"
	if op == "resume" {
		sig = "SIGCONT"
	}
	if err := a.exec.Signal(ctx, pid, startTime, sig); err != nil {
		return Snapshot{}, fmt.Errorf("send %s to pid %d failed: %w", sig, pid, err)
	}
	data := map[string]any{
		"pid":        pid,
		"op":         op,
		"signal":     sig,
		"starttime":  startTime,
		"reversible": true,
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     strconv.Itoa(pid),
		Reversible: true,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *ProcessFreezeAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: process executor", ErrExecutorUnavailable)
	}
	pid, op, _ := parseFreezeArgs(params)
	state, err := a.exec.ReadState(ctx, pid)
	if err != nil {
		return fmt.Errorf("%w: read state for pid %d: %v", ErrVerificationFailed, pid, err)
	}
	norm := strings.ToUpper(strings.TrimSpace(state))
	isStopped := norm == "T" || norm == "STOPPED"
	if op == "freeze" && !isStopped {
		return fmt.Errorf("%w: pid %d state is %q, expected stopped (T)", ErrVerificationFailed, pid, state)
	}
	if op == "resume" && isStopped {
		return fmt.Errorf("%w: pid %d is still stopped after resume", ErrVerificationFailed, pid)
	}
	return nil
}

func (a *ProcessFreezeAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: process_freeze snapshot marked non-reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: process executor", ErrExecutorUnavailable)
	}
	var data struct {
		PID       int    `json:"pid"`
		Op        string `json:"op"`
		StartTime uint64 `json:"starttime"`
	}
	if err := snap.DecodeData(&data); err != nil {
		return fmt.Errorf("%w: decode process_freeze snapshot: %v", ErrInvalidParams, err)
	}
	if data.PID <= 1 {
		return fmt.Errorf("%w: invalid pid %d in snapshot", ErrInvalidParams, data.PID)
	}
	if data.StartTime == 0 {
		return fmt.Errorf("%w: freeze snapshot for pid %d missing starttime; refusing blind signal", ErrNotReversible, data.PID)
	}
	switch strings.ToLower(strings.TrimSpace(data.Op)) {
	case "", "freeze":
		return a.exec.Signal(ctx, data.PID, data.StartTime, "SIGCONT")
	case "resume":
		return a.exec.Signal(ctx, data.PID, data.StartTime, "SIGSTOP")
	default:
		return fmt.Errorf("%w: unsupported process_freeze snapshot op %q", ErrInvalidParams, data.Op)
	}
}

// KillProcessAction implements the unified Action lifecycle for kill_process
// (SIGTERM / SIGKILL with PID-starttime verification; irreversible).
type KillProcessAction struct {
	exec        ProcessExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*KillProcessAction)(nil)

// NewKillProcessAction constructs a KillProcessAction with pluggable executor and policy hooks.
func NewKillProcessAction(exec ProcessExecutor, policyCheck PolicyCheckFunc) *KillProcessAction {
	return &KillProcessAction{exec: exec, policyCheck: policyCheck}
}

func (a *KillProcessAction) Name() string     { return "kill_process" }
func (a *KillProcessAction) Reversible() bool { return false }

func (a *KillProcessAction) Validate(params Params) error {
	pid, ok := params.Int("pid")
	if !ok || pid <= 1 {
		return fmt.Errorf("%w: valid pid > 1 required", ErrInvalidParams)
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["pid"] = pid
		if err := a.policyCheck(a.Name(), strconv.Itoa(pid), checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *KillProcessAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	pid, _ := params.Int("pid")
	force, _ := params.Bool("force")
	sig := "SIGTERM"
	if force {
		sig = "SIGKILL"
	}
	var startTime uint64
	if a.exec != nil {
		st, err := a.exec.ReadStartTime(ctx, pid)
		if err != nil {
			return Plan{}, fmt.Errorf("inspect pid %d starttime: %w", pid, err)
		}
		startTime = st
	}
	return Plan{
		Summary:       fmt.Sprintf("kill process pid=%d (%s)", pid, sig),
		Reversible:    false,
		BreakingRisks: []string{fmt.Sprintf("Terminating PID %d with %s cannot be undone and may drop in-flight work.", pid, sig)},
		Details: map[string]any{
			"pid":       pid,
			"force":     force,
			"signal":    sig,
			"starttime": startTime,
		},
	}, nil
}

func (a *KillProcessAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: process executor", ErrExecutorUnavailable)
	}
	pid, _ := params.Int("pid")
	force, _ := params.Bool("force")
	sig := "SIGTERM"
	if force {
		sig = "SIGKILL"
	}
	startTime, err := a.exec.ReadStartTime(ctx, pid)
	if err != nil || startTime == 0 {
		return Snapshot{}, fmt.Errorf("cannot verify process %d starttime: %w", pid, err)
	}
	if err := a.exec.Signal(ctx, pid, startTime, sig); err != nil {
		return Snapshot{}, fmt.Errorf("send %s to pid %d failed: %w", sig, pid, err)
	}
	data := map[string]any{
		"pid":            pid,
		"force":          force,
		"signal":         sig,
		"starttime":      startTime,
		"reversible":     false,
		"non_reversible": true,
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     strconv.Itoa(pid),
		Reversible: false,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *KillProcessAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: process executor", ErrExecutorUnavailable)
	}
	pid, _ := params.Int("pid")
	st, err := a.exec.ReadStartTime(ctx, pid)
	if err != nil {
		// Process no longer exists.
		return nil
	}
	if expectedST, ok := params.Int("starttime"); ok && expectedST > 0 && st != uint64(expectedST) {
		// PID was recycled by a newer process; original target exited.
		return nil
	}
	return fmt.Errorf("%w: pid %d is still alive (starttime=%d)", ErrVerificationFailed, pid, st)
}

func (a *KillProcessAction) Undo(_ context.Context, _ Snapshot) error {
	return fmt.Errorf("%w: kill_process cannot be undone", ErrNotReversible)
}
