package actions

import (
	"context"
	"fmt"
	"strings"
)

// DockerContainerMeta describes a container resolved via docker inspect.
type DockerContainerMeta struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	State string `json:"state"`
}

// DockerExecutor abstracts docker inspect and container lifecycle commands.
type DockerExecutor interface {
	Inspect(ctx context.Context, container string) (DockerContainerMeta, error)
	Run(ctx context.Context, op, container string) (string, error)
}

// DockerAction implements the unified Action lifecycle for docker_action.
type DockerAction struct {
	exec        DockerExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*DockerAction)(nil)

// NewDockerAction constructs a DockerAction with pluggable executor and policy hooks.
func NewDockerAction(exec DockerExecutor, policyCheck PolicyCheckFunc) *DockerAction {
	return &DockerAction{exec: exec, policyCheck: policyCheck}
}

func (a *DockerAction) Name() string     { return "docker_action" }
func (a *DockerAction) Reversible() bool { return true }

func parseDockerArgs(params Params) (op, container string, err error) {
	op = strings.ToLower(params.String("op"))
	switch op {
	case "restart", "stop", "start", "pause", "unpause":
	default:
		return "", "", fmt.Errorf("%w: unsupported docker op %q", ErrInvalidParams, op)
	}
	container = params.String("container")
	if container == "" {
		container = params.String("target")
	}
	if !isValidDockerTarget(container) {
		return "", "", fmt.Errorf("%w: invalid docker container %q", ErrInvalidParams, container)
	}
	return op, container, nil
}

func isValidDockerTarget(container string) bool {
	if container == "" || strings.HasPrefix(container, "-") || strings.ContainsAny(container, " \t\r\n\x00/\\") {
		return false
	}
	return true
}

func (a *DockerAction) Validate(params Params) error {
	op, container, err := parseDockerArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["op"] = op
		checkParams["container"] = container
		if err := a.policyCheck(a.Name(), container, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *DockerAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	op, container, _ := parseDockerArgs(params)

	var meta DockerContainerMeta
	if a.exec != nil {
		var err error
		meta, err = a.exec.Inspect(ctx, container)
		if err != nil && op != "start" {
			return Plan{}, fmt.Errorf("inspect docker container %q (fail-closed): %w", container, err)
		}
	}

	reversible := op != "restart"
	var risks []string
	switch op {
	case "restart":
		risks = append(risks, fmt.Sprintf("Restarting container %s interrupts active workloads and cannot be undone.", container))
	case "stop":
		risks = append(risks, fmt.Sprintf("Stopping container %s terminates container processes until started.", container))
	case "pause":
		risks = append(risks, fmt.Sprintf("Pausing container %s freezes all processes in its cgroup until unpaused.", container))
	}

	return Plan{
		Summary:       fmt.Sprintf("docker %s %s (prev_state=%s)", op, container, meta.State),
		Reversible:    reversible,
		BreakingRisks: risks,
		Details: map[string]any{
			"op":            op,
			"container":     container,
			"resolved_id":   meta.ID,
			"resolved_name": meta.Name,
			"image":         meta.Image,
			"prev_state":    strings.ToLower(strings.TrimSpace(meta.State)),
		},
	}, nil
}

func (a *DockerAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: docker executor", ErrExecutorUnavailable)
	}
	op, container, _ := parseDockerArgs(params)

	meta, err := a.exec.Inspect(ctx, container)
	if err != nil && op != "start" {
		return Snapshot{}, fmt.Errorf("inspect docker container %q (fail-closed): %w", container, err)
	}
	if err == nil && a.policyCheck != nil && meta.Name != "" {
		checkParams := params.Clone()
		checkParams["op"] = op
		checkParams["container"] = container
		checkParams["resolved_id"] = meta.ID
		checkParams["resolved_name"] = meta.Name
		checkParams["image"] = meta.Image
		if pErr := a.policyCheck(a.Name(), meta.Name, checkParams); pErr != nil {
			return Snapshot{}, pErr
		}
	}

	out, err := a.exec.Run(ctx, op, container)
	if err != nil {
		return Snapshot{}, fmt.Errorf("docker %s %s failed: %w", op, container, err)
	}

	reversible := op != "restart"
	data := map[string]any{
		"op":            op,
		"container":     container,
		"prev_state":    strings.ToLower(strings.TrimSpace(meta.State)),
		"resolved_id":   meta.ID,
		"resolved_name": meta.Name,
		"reversible":    reversible,
		"output":        strings.TrimSpace(out),
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     container,
		Reversible: reversible,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *DockerAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: docker executor", ErrExecutorUnavailable)
	}
	op, container, _ := parseDockerArgs(params)
	meta, err := a.exec.Inspect(ctx, container)
	if err != nil {
		return fmt.Errorf("%w: docker inspect %s: %v", ErrVerificationFailed, container, err)
	}
	state := strings.ToLower(strings.TrimSpace(meta.State))
	switch op {
	case "start", "restart", "unpause":
		if state != "running" {
			return fmt.Errorf("%w: container %s state is %q, expected running", ErrVerificationFailed, container, state)
		}
	case "stop":
		if state != "exited" && state != "created" && state != "dead" {
			return fmt.Errorf("%w: container %s state is %q, expected exited/dead", ErrVerificationFailed, container, state)
		}
	case "pause":
		if state != "paused" {
			return fmt.Errorf("%w: container %s state is %q, expected paused", ErrVerificationFailed, container, state)
		}
	}
	return nil
}

func (a *DockerAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: docker action is not reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: docker executor", ErrExecutorUnavailable)
	}
	var data struct {
		Op        string `json:"op"`
		Container string `json:"container"`
		PrevState string `json:"prev_state"`
	}
	if err := snap.DecodeData(&data); err != nil {
		return fmt.Errorf("%w: decode docker snapshot: %v", ErrInvalidParams, err)
	}
	container := strings.TrimSpace(data.Container)
	if !isValidDockerTarget(container) {
		return fmt.Errorf("%w: invalid docker container %q in snapshot", ErrInvalidParams, data.Container)
	}
	prev := strings.ToLower(strings.TrimSpace(data.PrevState))
	switch strings.ToLower(strings.TrimSpace(data.Op)) {
	case "restart":
		return fmt.Errorf("%w: docker restart is not reversible", ErrNotReversible)
	case "stop":
		if prev == "" || prev == "running" || prev == "restarting" {
			_, err := a.exec.Run(ctx, "start", container)
			return err
		}
		return nil
	case "start":
		if prev != "running" {
			_, err := a.exec.Run(ctx, "stop", container)
			return err
		}
		return nil
	case "pause":
		if prev != "paused" {
			_, err := a.exec.Run(ctx, "unpause", container)
			return err
		}
		return nil
	case "unpause":
		if prev == "paused" {
			_, err := a.exec.Run(ctx, "pause", container)
			return err
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported docker snapshot op %q", ErrInvalidParams, data.Op)
	}
}
