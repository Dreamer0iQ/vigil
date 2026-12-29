package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// CloudLockExecutor abstracts out-of-band cloud provider firewall isolation
// and optional rollback (unlock) using a captured rule snapshot.
type CloudLockExecutor interface {
	ProviderName() string
	SupportsUnlock() bool
	Lock(ctx context.Context, nodeID, instanceID string) (snapshotJSON string, err error)
	Unlock(ctx context.Context, instanceID, snapshotJSON string) error
	IsLocked(ctx context.Context, instanceID string) (bool, error)
}

// CloudLockAction implements the unified Action lifecycle for cloud_firewall_lock.
// It is reversible when the backing cloud provider supports snapshot-based unlock
// and the captured snapshot does not mark reversible=false / non_reversible=true.
type CloudLockAction struct {
	exec        CloudLockExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*CloudLockAction)(nil)

// NewCloudLockAction constructs a CloudLockAction with pluggable executor and policy hooks.
func NewCloudLockAction(exec CloudLockExecutor, policyCheck PolicyCheckFunc) *CloudLockAction {
	return &CloudLockAction{exec: exec, policyCheck: policyCheck}
}

func (a *CloudLockAction) Name() string     { return "cloud_firewall_lock" }
func (a *CloudLockAction) Reversible() bool { return true }

func parseCloudLockArgs(params Params) (nodeID, instanceID string, err error) {
	nodeID = params.String("node_id")
	instanceID = params.String("instance_id")
	if instanceID == "" {
		instanceID = params.String("target")
	}
	if instanceID == "" && nodeID == "" {
		return "", "", fmt.Errorf("%w: instance_id or node_id is required", ErrInvalidParams)
	}
	if strings.ContainsAny(instanceID, "\r\n\x00") || strings.Contains(instanceID, "..") {
		return "", "", fmt.Errorf("%w: invalid instance_id %q", ErrInvalidParams, instanceID)
	}
	if instanceID == "" {
		instanceID = nodeID
	}
	return nodeID, instanceID, nil
}

func (a *CloudLockAction) Validate(params Params) error {
	nodeID, instanceID, err := parseCloudLockArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["node_id"] = nodeID
		checkParams["instance_id"] = instanceID
		if err := a.policyCheck(a.Name(), instanceID, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *CloudLockAction) DryRun(_ context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	nodeID, instanceID, _ := parseCloudLockArgs(params)
	provider := "unconfigured"
	canUnlock := true
	if a.exec != nil {
		provider = a.exec.ProviderName()
		canUnlock = a.exec.SupportsUnlock()
	}
	risks := []string{
		fmt.Sprintf("Out-of-band cloud firewall lock on %s isolates all network ingress/egress.", instanceID),
	}
	if !canUnlock {
		risks = append(risks, fmt.Sprintf("Provider %q does not support automated firewall unlock; lock will be non-reversible via 24h Undo.", provider))
	}
	return Plan{
		Summary:       fmt.Sprintf("cloud_firewall_lock instance=%s provider=%s", instanceID, provider),
		Reversible:    canUnlock,
		BreakingRisks: risks,
		Details: map[string]any{
			"node_id":         nodeID,
			"instance_id":     instanceID,
			"provider":        provider,
			"supports_unlock": canUnlock,
		},
	}, nil
}

func (a *CloudLockAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: cloud lock executor", ErrExecutorUnavailable)
	}
	nodeID, instanceID, _ := parseCloudLockArgs(params)

	rawSnap, err := a.exec.Lock(ctx, nodeID, instanceID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("cloud_firewall_lock %s failed: %w", instanceID, err)
	}

	canUnlock := a.exec.SupportsUnlock()
	rawSnap = strings.TrimSpace(rawSnap)
	if rawSnap != "" && IsSnapshotMarkedNonReversible(rawSnap) {
		canUnlock = false
	}

	data := map[string]any{
		"node_id":     nodeID,
		"instance_id": instanceID,
		"provider":    a.exec.ProviderName(),
		"reversible":  canUnlock,
	}
	if !canUnlock {
		data["non_reversible"] = true
	}

	if rawSnap != "" {
		// Preserve provider-specific lock snapshot JSON fields alongside instance metadata.
		var parsed map[string]any
		if json.Unmarshal([]byte(rawSnap), &parsed) == nil && parsed != nil {
			for k, v := range parsed {
				data[k] = v
			}
		}
	} else {
		rawSnap = marshalSnapshotData(data)
	}

	return Snapshot{
		ActionType: a.Name(),
		Target:     instanceID,
		Reversible: canUnlock,
		Data:       data,
		RawJSON:    rawSnap,
	}, nil
}

func (a *CloudLockAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: cloud lock executor", ErrExecutorUnavailable)
	}
	_, instanceID, _ := parseCloudLockArgs(params)
	locked, err := a.exec.IsLocked(ctx, instanceID)
	if err != nil {
		return fmt.Errorf("%w: check cloud lock state for %s: %v", ErrVerificationFailed, instanceID, err)
	}
	if !locked {
		return fmt.Errorf("%w: instance %s is not locked", ErrVerificationFailed, instanceID)
	}
	return nil
}

func (a *CloudLockAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: cloud_firewall_lock snapshot is non-reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: cloud lock executor", ErrExecutorUnavailable)
	}
	if !a.exec.SupportsUnlock() {
		return fmt.Errorf("%w: cloud provider %q does not support firewall unlock", ErrNotReversible, a.exec.ProviderName())
	}
	instanceID := strings.TrimSpace(snap.Target)
	if instanceID == "" {
		var data struct {
			InstanceID string `json:"instance_id"`
		}
		if err := snap.DecodeData(&data); err == nil {
			instanceID = strings.TrimSpace(data.InstanceID)
		}
	}
	if instanceID == "" {
		return fmt.Errorf("%w: cloud_firewall_lock snapshot missing instance_id", ErrInvalidParams)
	}
	rawJSON := strings.TrimSpace(snap.RawJSON)
	if rawJSON == "" {
		rawJSON = marshalSnapshotData(snap.Data)
	}
	return a.exec.Unlock(ctx, instanceID, rawJSON)
}
