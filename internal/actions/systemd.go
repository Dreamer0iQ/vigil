package actions

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var reValidSystemdUnit = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,200}\.(service|socket|timer)$`)

// SystemdExecutor abstracts systemctl inspection and mutation calls.
type SystemdExecutor interface {
	ResolveUnit(ctx context.Context, unit string) (id string, names []string, err error)
	IsActive(ctx context.Context, unit string) (string, error)
	IsEnabled(ctx context.Context, unit string) (string, error)
	Run(ctx context.Context, op, unit string) (string, error)
}

// SystemdAction implements the unified Action lifecycle for systemd_action.
type SystemdAction struct {
	exec        SystemdExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*SystemdAction)(nil)

// NewSystemdAction constructs a SystemdAction with pluggable executor and policy hooks.
func NewSystemdAction(exec SystemdExecutor, policyCheck PolicyCheckFunc) *SystemdAction {
	return &SystemdAction{exec: exec, policyCheck: policyCheck}
}

func (a *SystemdAction) Name() string     { return "systemd_action" }
func (a *SystemdAction) Reversible() bool { return true }

func parseSystemdArgs(params Params) (op, unit string, err error) {
	op = strings.ToLower(params.String("op"))
	switch op {
	case "restart", "stop", "start", "disable", "enable":
	default:
		return "", "", fmt.Errorf("%w: unsupported systemd op %q", ErrInvalidParams, op)
	}
	unit = params.String("unit")
	if unit == "" {
		unit = params.String("target")
	}
	if !isAllowedSystemdUnit(unit) {
		return "", "", fmt.Errorf("%w: invalid systemd unit %q (only .service, .socket, .timer allowed)", ErrInvalidParams, unit)
	}
	return op, unit, nil
}

func isAllowedSystemdUnit(unit string) bool {
	if unit == "" || strings.HasPrefix(unit, "-") || strings.Contains(unit, "..") || strings.ContainsAny(unit, "/\\\x00\r\n ") {
		return false
	}
	return reValidSystemdUnit.MatchString(unit)
}

func (a *SystemdAction) Validate(params Params) error {
	op, unit, err := parseSystemdArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["op"] = op
		checkParams["unit"] = unit
		if err := a.policyCheck(a.Name(), unit, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *SystemdAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	op, unit, _ := parseSystemdArgs(params)

	prevState := "unknown"
	prevEnabled := "unknown"
	resolvedID := unit
	if a.exec != nil {
		id, _, err := a.exec.ResolveUnit(ctx, unit)
		if err != nil {
			return Plan{}, fmt.Errorf("resolve systemd unit %q: %w", unit, err)
		}
		if strings.TrimSpace(id) != "" {
			resolvedID = strings.TrimSpace(id)
		}
		if st, err := a.exec.IsActive(ctx, unit); err == nil && strings.TrimSpace(st) != "" {
			prevState = strings.ToLower(strings.TrimSpace(st))
		}
		if en, err := a.exec.IsEnabled(ctx, unit); err == nil && strings.TrimSpace(en) != "" {
			prevEnabled = strings.ToLower(strings.TrimSpace(en))
		}
	}

	reversible := op != "restart"
	var risks []string
	switch op {
	case "restart":
		risks = append(risks, fmt.Sprintf("Restarting %s interrupts active requests and cannot be undone.", resolvedID))
	case "stop":
		risks = append(risks, fmt.Sprintf("Stopping %s terminates service availability until started again.", resolvedID))
	case "disable":
		risks = append(risks, fmt.Sprintf("Disabling %s prevents it from starting automatically on reboot.", resolvedID))
	}

	return Plan{
		Summary:       fmt.Sprintf("systemctl %s %s (state=%s enabled=%s)", op, resolvedID, prevState, prevEnabled),
		Reversible:    reversible,
		BreakingRisks: risks,
		Details: map[string]any{
			"op":           op,
			"unit":         unit,
			"resolved_id":  resolvedID,
			"prev_state":   prevState,
			"prev_enabled": prevEnabled,
		},
	}, nil
}

func (a *SystemdAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: systemd executor", ErrExecutorUnavailable)
	}
	op, unit, _ := parseSystemdArgs(params)

	resolvedID, resolvedNames, err := a.exec.ResolveUnit(ctx, unit)
	if err != nil {
		return Snapshot{}, fmt.Errorf("resolve systemd unit %q (fail-closed): %w", unit, err)
	}
	if a.policyCheck != nil && strings.TrimSpace(resolvedID) != "" && resolvedID != unit {
		checkParams := params.Clone()
		checkParams["op"] = op
		checkParams["unit"] = resolvedID
		checkParams["resolved_names"] = resolvedNames
		if err := a.policyCheck(a.Name(), resolvedID, checkParams); err != nil {
			return Snapshot{}, err
		}
	}

	prevState := "unknown"
	if st, err := a.exec.IsActive(ctx, unit); err == nil && strings.TrimSpace(st) != "" {
		prevState = strings.ToLower(strings.TrimSpace(st))
	}
	prevEnabled := "unknown"
	if en, err := a.exec.IsEnabled(ctx, unit); err == nil && strings.TrimSpace(en) != "" {
		prevEnabled = strings.ToLower(strings.TrimSpace(en))
	}

	out, err := a.exec.Run(ctx, op, unit)
	if err != nil {
		return Snapshot{}, fmt.Errorf("systemctl %s %s failed: %w", op, unit, err)
	}

	reversible := op != "restart"
	data := map[string]any{
		"op":           op,
		"unit":         unit,
		"resolved_id":  resolvedID,
		"prev_state":   prevState,
		"prev_enabled": prevEnabled,
		"reversible":   reversible,
		"output":       strings.TrimSpace(out),
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     unit,
		Reversible: reversible,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *SystemdAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: systemd executor", ErrExecutorUnavailable)
	}
	op, unit, _ := parseSystemdArgs(params)
	switch op {
	case "start", "restart":
		st, err := a.exec.IsActive(ctx, unit)
		if err != nil {
			return fmt.Errorf("%w: systemctl is-active %s: %v", ErrVerificationFailed, unit, err)
		}
		if strings.ToLower(strings.TrimSpace(st)) != "active" {
			return fmt.Errorf("%w: unit %s state is %q, expected active", ErrVerificationFailed, unit, st)
		}
	case "stop":
		st, err := a.exec.IsActive(ctx, unit)
		if err != nil {
			return fmt.Errorf("%w: systemctl is-active %s: %v", ErrVerificationFailed, unit, err)
		}
		got := strings.ToLower(strings.TrimSpace(st))
		if got != "inactive" && got != "dead" && got != "failed" {
			return fmt.Errorf("%w: unit %s state is %q, expected inactive/dead", ErrVerificationFailed, unit, st)
		}
	case "enable":
		en, err := a.exec.IsEnabled(ctx, unit)
		if err != nil {
			return fmt.Errorf("%w: systemctl is-enabled %s: %v", ErrVerificationFailed, unit, err)
		}
		got := strings.ToLower(strings.TrimSpace(en))
		if got != "enabled" && got != "enabled-runtime" {
			return fmt.Errorf("%w: unit %s enabled state is %q, expected enabled", ErrVerificationFailed, unit, en)
		}
	case "disable":
		en, err := a.exec.IsEnabled(ctx, unit)
		if err != nil {
			return fmt.Errorf("%w: systemctl is-enabled %s: %v", ErrVerificationFailed, unit, err)
		}
		if strings.ToLower(strings.TrimSpace(en)) != "disabled" {
			return fmt.Errorf("%w: unit %s enabled state is %q, expected disabled", ErrVerificationFailed, unit, en)
		}
	}
	return nil
}

func (a *SystemdAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: systemd action is not reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: systemd executor", ErrExecutorUnavailable)
	}
	var data struct {
		Op          string `json:"op"`
		Unit        string `json:"unit"`
		PrevState   string `json:"prev_state"`
		PrevEnabled string `json:"prev_enabled"`
	}
	if err := snap.DecodeData(&data); err != nil {
		return fmt.Errorf("%w: decode systemd snapshot: %v", ErrInvalidParams, err)
	}
	unit := strings.TrimSpace(data.Unit)
	if !isAllowedSystemdUnit(unit) {
		return fmt.Errorf("%w: invalid systemd unit %q in snapshot", ErrInvalidParams, data.Unit)
	}
	switch strings.ToLower(strings.TrimSpace(data.Op)) {
	case "restart":
		return fmt.Errorf("%w: systemd restart is not reversible", ErrNotReversible)
	case "stop":
		if data.PrevState == "active" {
			_, err := a.exec.Run(ctx, "start", unit)
			return err
		}
		return nil
	case "start":
		if data.PrevState == "inactive" || data.PrevState == "failed" || data.PrevState == "dead" {
			_, err := a.exec.Run(ctx, "stop", unit)
			return err
		}
		return nil
	case "disable":
		if data.PrevEnabled == "enabled" || data.PrevEnabled == "enabled-runtime" {
			_, err := a.exec.Run(ctx, "enable", unit)
			return err
		}
		return nil
	case "enable":
		if data.PrevEnabled == "disabled" {
			_, err := a.exec.Run(ctx, "disable", unit)
			return err
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported systemd snapshot op %q", ErrInvalidParams, data.Op)
	}
}
