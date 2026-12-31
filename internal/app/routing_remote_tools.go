package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/tools"
)

// extractRemoteActionRecord extracts a mirrored ActionRecord either from the
// structured CommandResponse.ActionRecord field or from the "action_record"
// JSON object in CommandResponse.Output.
func extractRemoteActionRecord(resp *core.CommandResponse) *core.ActionRecord {
	if resp == nil || !resp.OK {
		return nil
	}
	if resp.ActionRecord != nil && strings.TrimSpace(resp.ActionRecord.ID) != "" {
		cp := *resp.ActionRecord
		return &cp
	}
	raw := strings.TrimSpace(resp.Output)
	if raw == "" || !strings.HasPrefix(raw, "{") {
		return nil
	}
	var env struct {
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err == nil && env.ActionRecord != nil && strings.TrimSpace(env.ActionRecord.ID) != "" {
		return env.ActionRecord
	}
	return nil
}

var reSafeRemoteActionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

var allowedRemoteActionTypes = map[string]struct{}{
	"firewall_action": {},
	"crowdsec_ban":    {},
	"systemd_action":  {},
	"docker_action":   {},
	"freeze_process":  {},
	"kill_process":    {},
	"clean_cache":     {},
	"patch_package":   {},
	"undo_action":     {},
	"confirm_action":  {},
	"save_evidence":   {},
	"firewall_block":  {},
	"block_ip":        {},
	"nft_ban":         {},
	"ban_ip":          {},
	"disable_service": {},
}

func isDeadmanEligibleRemoteOp(actionType, op string) bool {
	act := strings.ToLower(strings.TrimSpace(actionType))
	normOp := strings.ToLower(strings.TrimSpace(op))
	switch act {
	case "firewall_action", "firewall_block", "block_ip", "nft_ban", "ban_ip":
		return normOp == "" || normOp == "block_ip" || normOp == "close_port"
	case "crowdsec_ban":
		return normOp == "" || normOp == "ban"
	case "systemd_action":
		return normOp == "stop" || normOp == "disable" || normOp == "restart"
	case "docker_action":
		return normOp == "stop" || normOp == "restart"
	default:
		return false
	}
}

func extractExpectedTargetAndOp(tool string, args map[string]any) (expectedOp, expectedTarget string) {
	if args == nil {
		return "", ""
	}
	strArg := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := args[k]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	expectedOp = strings.ToLower(strArg("op"))
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "firewall_action", "firewall_block", "block_ip", "nft_ban", "ban_ip", "crowdsec_ban":
		if ip := strArg("ip", "source_ip", "remote_ip", "target"); ip != "" {
			return expectedOp, ip
		}
		if port := parseValidPort(args["port"]); port > 0 {
			proto := normalizePortProto(strArg("proto", "protocol"))
			if proto != "" {
				return expectedOp, fmt.Sprintf("%d/%s", port, proto)
			}
			return expectedOp, fmt.Sprintf("%d", port)
		}
	case "systemd_action":
		return expectedOp, strArg("unit", "service", "systemd_unit", "target", "name")
	case "docker_action":
		return expectedOp, strArg("container", "container_name", "target", "name")
	case "freeze_process", "kill_process":
		if pid := parsePositivePID(args["pid"]); pid > 1 {
			return expectedOp, fmt.Sprintf("%d", pid)
		}
		return expectedOp, strArg("pid", "target")
	case "patch_package":
		return expectedOp, strArg("package", "pkg", "target")
	case "clean_cache":
		return expectedOp, strArg("target", "op")
	default:
		return expectedOp, strArg("target", "ip", "unit", "container", "package")
	}
	return expectedOp, ""
}

func remoteTargetMatches(tool, expected, actual string) bool {
	exp := strings.TrimSpace(expected)
	act := strings.TrimSpace(actual)
	if exp == "" {
		return true
	}
	if act == "" {
		return false
	}
	if strings.EqualFold(exp, act) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "firewall_action", "firewall_block", "block_ip", "nft_ban", "ban_ip", "crowdsec_ban":
		expCanon, _, _, expOK := policy.NormalizeBlockTarget(exp)
		actCanon, _, _, actOK := policy.NormalizeBlockTarget(act)
		if expOK && actOK {
			return expCanon == actCanon
		}
		if pfx, err := netip.ParsePrefix(strings.Trim(exp, "[]")); err == nil {
			if aPfx, err2 := netip.ParsePrefix(strings.Trim(act, "[]")); err2 == nil {
				return pfx.Masked() == aPfx.Masked()
			}
		}
		expPort, expProto := parsePortTargetWithProto(exp, nil)
		actPort, actProto := parsePortTargetWithProto(act, nil)
		if expPort > 0 && expPort == actPort {
			if expProto == "" || actProto == "" || expProto == actProto {
				return true
			}
		}
	case "systemd_action":
		return strings.EqualFold(strings.TrimSuffix(exp, ".service"), strings.TrimSuffix(act, ".service"))
	}
	return false
}

func extractOpFromParamsJSON(paramsJSON string) string {
	trimmed := strings.TrimSpace(paramsJSON)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || m == nil {
		return ""
	}
	if op, ok := m["op"].(string); ok {
		return strings.ToLower(strings.TrimSpace(op))
	}
	return ""
}

func isValidRemoteActionStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.ActionStatusApplied,
		core.ActionStatusFailed,
		core.ActionStatusUndone,
		core.ActionStatusAutoReverted,
		core.ActionStatusConfirmed:
		return true
	default:
		return false
	}
}

// mirrorRemoteActionRecord persists a remote node's validated ActionRecord into
// Hub storage without dispatched args (for callers without explicit params).
func mirrorRemoteActionRecord(ctx context.Context, st core.Store, nodeID, expectedTool string, resp *core.CommandResponse) {
	mirrorRemoteActionRecordWithArgs(ctx, st, nodeID, expectedTool, nil, resp)
}

// mirrorRemoteActionRecordWithArgs persists a remote node's validated ActionRecord
// into Hub storage, cross-checking Target, op, and IncidentID against the exact
// request dispatched by Hub so a compromised node cannot poison foreign incidents
// or forge Dead-Man/Undo cards on non-blocking operations.
func mirrorRemoteActionRecordWithArgs(ctx context.Context, st core.Store, nodeID, expectedTool string, dispatchedArgs map[string]any, resp *core.CommandResponse) {
	if st == nil {
		return
	}
	rec := extractRemoteActionRecord(resp)
	if rec == nil {
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	rec.NodeID = nodeID

	rec.ActionType = strings.ToLower(strings.TrimSpace(rec.ActionType))
	if _, ok := allowedRemoteActionTypes[rec.ActionType]; !ok {
		slog.Warn("mirror remote action rejected: unsupported action_type", "action", rec.ID, "node", nodeID, "action_type", rec.ActionType)
		return
	}
	exp := strings.ToLower(strings.TrimSpace(expectedTool))
	if exp != "" && exp != "run_tool" && exp != "undo_action" && rec.ActionType != exp {
		slog.Warn("mirror remote action rejected: action_type mismatch", "action", rec.ID, "node", nodeID, "expected", exp, "got", rec.ActionType)
		return
	}

	var expectedOp, expectedTarget, expectedIncID string
	if dispatchedArgs != nil {
		expectedOp, expectedTarget = extractExpectedTargetAndOp(firstNonEmpty(exp, rec.ActionType), dispatchedArgs)
		if expectedTarget != "" && !remoteTargetMatches(rec.ActionType, expectedTarget, rec.Target) {
			slog.Warn("mirror remote action rejected: target mismatch against dispatched command",
				"action", rec.ID, "node", nodeID, "action_type", rec.ActionType, "expected_target", expectedTarget, "got_target", rec.Target)
			return
		}
		if s, ok := dispatchedArgs["incident_id"].(string); ok {
			expectedIncID = strings.TrimSpace(s)
		}
	}

	if !reSafeRemoteActionID.MatchString(strings.TrimSpace(rec.ID)) {
		rec.ID = newActionID()
	}

	status := strings.ToLower(strings.TrimSpace(rec.Status))
	if status == "" {
		status = core.ActionStatusApplied
	}
	if !isValidRemoteActionStatus(status) {
		slog.Warn("mirror remote action rejected: invalid status", "action", rec.ID, "node", nodeID, "status", status)
		return
	}
	rec.Status = status

	// Verify rec.IncidentID actually exists on the Hub and belongs to nodeID
	// (and matches dispatched incident_id when present).
	rec.IncidentID = strings.TrimSpace(rec.IncidentID)
	if expectedIncID != "" && rec.IncidentID != "" && rec.IncidentID != expectedIncID {
		slog.Warn("mirror remote action pinned mismatched incident_id to dispatched incident",
			"action", rec.ID, "node", nodeID, "expected_incident_id", expectedIncID, "got_incident_id", rec.IncidentID)
		rec.IncidentID = expectedIncID
	}
	if rec.IncidentID != "" {
		inc, err := st.GetIncident(ctx, rec.IncidentID)
		if err != nil || inc == nil || strings.TrimSpace(inc.NodeID) != nodeID {
			slog.Warn("mirror remote action cleared unowned/unknown incident_id", "action", rec.ID, "node", nodeID, "incident_id", rec.IncidentID)
			rec.IncidentID = ""
		}
	}

	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() || rec.CreatedAt.After(now.Add(1*time.Minute)) {
		rec.CreatedAt = now
	}
	recOp := extractOpFromParamsJSON(rec.ParamsJSON)
	if rec.DeadmanExpiresAt != nil {
		effectiveOp := recOp
		if effectiveOp == "" {
			effectiveOp = expectedOp
		}
		opAllowed := isDeadmanEligibleRemoteOp(rec.ActionType, effectiveOp)
		if dispatchedArgs != nil && expectedOp != "" && !isDeadmanEligibleRemoteOp(rec.ActionType, expectedOp) {
			opAllowed = false
		}
		if recOp != "" && !isDeadmanEligibleRemoteOp(rec.ActionType, recOp) {
			opAllowed = false
		}
		if rec.Status != core.ActionStatusApplied || !opAllowed || !rec.DeadmanExpiresAt.After(now) {
			slog.Warn("mirror remote action stripped ineligible deadman_expires_at",
				"action", rec.ID, "node", nodeID, "action_type", rec.ActionType, "expected_op", expectedOp, "rec_op", recOp)
			rec.DeadmanExpiresAt = nil
		} else if maxDM := now.Add(15 * time.Minute); rec.DeadmanExpiresAt.After(maxDM) {
			clamped := maxDM
			rec.DeadmanExpiresAt = &clamped
		}
	}
	if rec.UndoExpiresAt != nil {
		if policy.IsNonReversibleActionType(rec.ActionType) {
			rec.UndoExpiresAt = nil
		} else if maxUndo := now.Add(24 * time.Hour); rec.UndoExpiresAt.After(maxUndo) {
			clamped := maxUndo
			rec.UndoExpiresAt = &clamped
		}
	}
	const maxMirrorJSONLen = 16 * 1024
	if len(rec.ParamsJSON) > maxMirrorJSONLen {
		rec.ParamsJSON = rec.ParamsJSON[:maxMirrorJSONLen]
	}
	if len(rec.SnapshotJSON) > maxMirrorJSONLen {
		rec.SnapshotJSON = rec.SnapshotJSON[:maxMirrorJSONLen]
	}

	if err := st.SaveAction(ctx, rec); err != nil {
		slog.Warn("mirror remote action record failed", "action", rec.ID, "node", rec.NodeID, "err", err)
	}
}

// mirrorRemoteEvidenceItem parses the JSON output returned by a remote node's
// save_evidence tool and mirrors the forensic EvidenceItem into Hub storage.
// It fails closed if incident_id is missing from Hub storage or owned by another node.
func mirrorRemoteEvidenceItem(ctx context.Context, st core.Store, nodeID string, args map[string]any, resp *core.CommandResponse) {
	if st == nil || resp == nil || !resp.OK {
		return
	}
	raw := strings.TrimSpace(resp.Output)
	if raw == "" || !strings.HasPrefix(raw, "{") {
		return
	}
	var out struct {
		EvidenceID string `json:"evidence_id"`
		ID         string `json:"id"`
		IncidentID string `json:"incident_id"`
		Kind       string `json:"kind"`
		Path       string `json:"path"`
		Summary    string `json:"summary"`
		Sockets    int    `json:"sockets"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		slog.Warn("mirror remote evidence: parse response failed", "node", nodeID, "err", err)
		return
	}
	evID := firstNonEmpty(out.EvidenceID, out.ID)
	evPath := strings.TrimSpace(out.Path)
	if evID == "" && evPath == "" {
		return
	}
	if evID == "" {
		evID = "ev-" + strings.TrimPrefix(newIncidentID(), "inc-")
	}
	outIncidentID := strings.TrimSpace(out.IncidentID)
	var argIncidentID string
	var pid int
	var pathArg string
	if args != nil {
		if s, ok := args["incident_id"].(string); ok {
			argIncidentID = strings.TrimSpace(s)
		}
		switch v := args["pid"].(type) {
		case float64:
			pid = int(v)
		case int:
			pid = v
		case int64:
			pid = int(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				pid = int(n)
			}
		}
		if s, ok := args["path"].(string); ok {
			pathArg = strings.TrimSpace(s)
		}
	}
	if argIncidentID != "" && outIncidentID != "" && outIncidentID != argIncidentID {
		slog.Warn("mirror remote evidence rejected: node returned mismatched incident_id",
			"node", nodeID, "expected_incident", argIncidentID, "reported_incident", outIncidentID)
		return
	}
	incidentID := firstNonEmpty(argIncidentID, outIncidentID)
	trimmedNode := strings.TrimSpace(nodeID)
	if incidentID != "" {
		inc, err := st.GetIncident(ctx, incidentID)
		if err != nil || inc == nil {
			slog.Warn("mirror remote evidence rejected: incident not found in hub store",
				"node", trimmedNode, "incident_id", incidentID, "err", err)
			return
		}
		if strings.TrimSpace(inc.NodeID) != trimmedNode {
			slog.Warn("mirror remote evidence rejected: cross-node incident ownership mismatch",
				"node", trimmedNode, "incident_id", incidentID, "owner_node", inc.NodeID)
			return
		}
	}
	kind := firstNonEmpty(out.Kind, "forensic_bundle")
	summary := strings.TrimSpace(out.Summary)
	if summary == "" {
		summary = fmt.Sprintf("captured pid=%d path=%s sockets=%d", pid, pathArg, out.Sockets)
	}
	item := &core.EvidenceItem{
		ID:         evID,
		IncidentID: incidentID,
		NodeID:     trimmedNode,
		Kind:       kind,
		Path:       evPath,
		Summary:    summary,
		CreatedAt:  time.Now().UTC(),
	}
	if err := st.SaveEvidence(ctx, item); err != nil {
		slog.Warn("mirror remote evidence failed", "evidence_id", evID, "node", nodeID, "err", err)
	}
}

// remoteDispatcher abstracts Hub->Node signed command dispatch (satisfied by *hub.Server).
type remoteDispatcher interface {
	DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error)
}

// remoteNodeRegistry implements core.ToolRegistry for a remote node by exposing
// the same tool catalog as base while dispatching every tool execution to nodeID
// via signed Hub->Node CommandRequest{Action: "run_tool"}.
type remoteNodeRegistry struct {
	base        core.ToolRegistry
	nodeID      string
	dispatcher  remoteDispatcher
	actionStore core.Store
}

var _ core.ToolRegistry = (*remoteNodeRegistry)(nil)

func newRemoteNodeRegistry(base core.ToolRegistry, nodeID string, dispatcher remoteDispatcher, actionStore core.Store) *remoteNodeRegistry {
	return &remoteNodeRegistry{
		base:        base,
		nodeID:      nodeID,
		dispatcher:  dispatcher,
		actionStore: actionStore,
	}
}

func (r *remoteNodeRegistry) Register(core.Tool) {}

func (r *remoteNodeRegistry) Get(name string) (core.Tool, bool) {
	if r.base == nil {
		return nil, false
	}
	t, ok := r.base.Get(name)
	if !ok {
		return nil, false
	}
	return &remoteProxyTool{spec: t.Spec(), reg: r}, true
}

func (r *remoteNodeRegistry) List(mode core.ToolMode) []core.ToolSpec {
	if r.base == nil {
		return nil
	}
	return r.base.List(mode)
}

func (r *remoteNodeRegistry) ListAll() []core.ToolSpec {
	if r.base == nil {
		return nil
	}
	return r.base.ListAll()
}

func (r *remoteNodeRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	if r.base == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: tool registry unavailable for remote node %q", r.nodeID),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	t, ok := r.base.Get(call.Name)
	if !ok {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: unknown tool %q", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	spec := t.Spec()
	if spec.Mode == core.ToolModeAction && !allowAction {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: action tool %q denied in read-only mode", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if r.dispatcher == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: hub dispatcher unavailable for remote node %q", r.nodeID),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	argsMap := map[string]any{}
	rawArgs := strings.TrimSpace(call.Arguments)
	if rawArgs != "" && rawArgs != "null" {
		decoded, _, err := policy.DecodeStrictLowerArgs(json.RawMessage(rawArgs))
		if err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: invalid JSON arguments: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		argsMap = decoded
	}

	cmdID := newIncidentID()
	req := core.CommandRequest{
		ID:     cmdID,
		NodeID: r.nodeID,
		Action: "run_tool",
		Params: map[string]any{
			"tool":          call.Name,
			"args":          argsMap,
			"allow_action":  allowAction && spec.Mode == core.ToolModeAction,
			"scrub_cmdline": allowAction,
			"fresh_collect": tools.IsFreshCollect(ctx),
		},
	}
	if call.Name == "patch_package" || call.Name == "clean_cache" {
		req.TimeoutSec = 180
	}
	resp, err := r.dispatcher.DispatchCommand(ctx, r.nodeID, req)
	if err != nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: remote tool %s on node %s failed: %v", call.Name, r.nodeID, err),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if resp == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: empty response for remote tool %s on node %s", call.Name, r.nodeID),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if !resp.OK {
		msg := firstNonEmpty(resp.Error, resp.Output)
		if msg == "" {
			msg = "remote execution failed"
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    msg,
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if allowAction && spec.Mode == core.ToolModeAction {
		mirrorRemoteActionRecordWithArgs(ctx, r.actionStore, r.nodeID, call.Name, argsMap, resp)
		if call.Name == "save_evidence" {
			mirrorRemoteEvidenceItem(ctx, r.actionStore, r.nodeID, argsMap, resp)
		}
	}
	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    resp.Output,
		IsError:    false,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

type remoteProxyTool struct {
	spec core.ToolSpec
	reg  *remoteNodeRegistry
}

func (p *remoteProxyTool) Spec() core.ToolSpec { return p.spec }

func (p *remoteProxyTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	res := p.reg.Execute(ctx, core.ToolCall{
		ID:        newIncidentID(),
		Name:      p.spec.Name,
		Arguments: string(args),
	}, p.spec.Mode == core.ToolModeAction)
	if res.IsError {
		return res.Content, errors.New(res.Content)
	}
	return res.Content, nil
}

// nodeCommandRegistry wraps a node's ToolRegistry for hub.NodeClient so signed Hub
// commands support "run_tool" (routing through inner.Execute with PolicyGuard+Redactor),
// "work" (remote deploy/quiet window control), "confirm_action" (Dead-Man's Switch confirm),
// "undo_action" (action rollback), "scan" (immediate scan), and "vuln_scan" alongside
// legacy direct tool names.
type nodeCommandRegistry struct {
	inner      core.ToolRegistry
	services   *collector.ServicesCollector
	journal    *policy.Journal
	onScan     func(context.Context) (int, error)
	onVulnScan func(context.Context) ([]core.VulnFinding, bool, error)
}

var _ core.ToolRegistry = (*nodeCommandRegistry)(nil)

func newNodeCommandRegistry(inner core.ToolRegistry, services *collector.ServicesCollector, journal *policy.Journal) *nodeCommandRegistry {
	return &nodeCommandRegistry{
		inner:    inner,
		services: services,
		journal:  journal,
	}
}

func (r *nodeCommandRegistry) SetScanHandlers(
	onScan func(context.Context) (int, error),
	onVulnScan func(context.Context) ([]core.VulnFinding, bool, error),
) {
	if r == nil {
		return
	}
	r.onScan = onScan
	r.onVulnScan = onVulnScan
}

func (r *nodeCommandRegistry) Register(t core.Tool) {
	if r.inner != nil {
		r.inner.Register(t)
	}
}

func (r *nodeCommandRegistry) Get(name string) (core.Tool, bool) {
	switch name {
	case "run_tool":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "run_tool",
			Description: "Hub-dispatched typed tool execution wrapper",
			Mode:        core.ToolModeAction,
		}}, true
	case "work":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "work",
			Description: "Hub-dispatched deploy/work quiet window control",
			Mode:        core.ToolModeAction,
		}}, true
	case "confirm_action":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "confirm_action",
			Description: "Hub-dispatched Dead-Man's Switch confirmation",
			Mode:        core.ToolModeAction,
		}}, true
	case "undo_action":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "undo_action",
			Description: "Hub-dispatched action rollback/undo",
			Mode:        core.ToolModeAction,
		}}, true
	case "scan":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "scan",
			Description: "Hub-dispatched immediate signal scan",
			Mode:        core.ToolModeReadOnly,
		}}, true
	case "vuln_scan":
		return &nodeControlTool{spec: core.ToolSpec{
			Name:        "vuln_scan",
			Description: "Hub-dispatched immediate vulnerability scan",
			Mode:        core.ToolModeReadOnly,
		}}, true
	}
	if r.inner == nil {
		return nil, false
	}
	return r.inner.Get(name)
}

func (r *nodeCommandRegistry) List(mode core.ToolMode) []core.ToolSpec {
	if r.inner == nil {
		return nil
	}
	return r.inner.List(mode)
}

func (r *nodeCommandRegistry) ListAll() []core.ToolSpec {
	if r.inner == nil {
		return nil
	}
	return r.inner.ListAll()
}

type runToolRequest struct {
	Tool         string          `json:"tool"`
	Args         json.RawMessage `json:"args"`
	AllowAction  bool            `json:"allow_action"`
	ScrubCmdline bool            `json:"scrub_cmdline"`
	FreshCollect bool            `json:"fresh_collect"`
}

// normalizeUndoActionResult guarantees that successful undo_action executions
// always return the canonical {"action_id", "status", "reverted", "action_record"}
// envelope so extractRemoteActionRecord mirrors status updates into Hub storage.
func normalizeUndoActionResult(res core.ToolResult) core.ToolResult {
	if res.IsError {
		return res
	}
	raw := strings.TrimSpace(res.Content)
	if raw == "" || !strings.HasPrefix(raw, "{") {
		return res
	}
	var env struct {
		ActionID     string             `json:"action_id"`
		Status       string             `json:"status"`
		Reverted     *bool              `json:"reverted"`
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err == nil && env.ActionRecord != nil && strings.TrimSpace(env.ActionRecord.ID) != "" {
		actionID := strings.TrimSpace(firstNonEmpty(env.ActionID, env.ActionRecord.ID))
		status := strings.TrimSpace(firstNonEmpty(env.Status, env.ActionRecord.Status))
		reverted := true
		if env.Reverted != nil {
			reverted = *env.Reverted
		}
		res.Content = mustMarshalJSON(map[string]any{
			"action_id":     actionID,
			"status":        status,
			"reverted":      reverted,
			"action_record": env.ActionRecord,
		})
		return res
	}
	var flat core.ActionRecord
	if err := json.Unmarshal([]byte(raw), &flat); err == nil && strings.TrimSpace(flat.ID) != "" {
		res.Content = mustMarshalJSON(map[string]any{
			"action_id":     flat.ID,
			"status":        flat.Status,
			"reverted":      true,
			"action_record": &flat,
		})
	}
	return res
}

type workCommandRequest struct {
	Mode        string `json:"mode"`
	DurationSec int    `json:"duration_sec"`
	Minutes     int    `json:"minutes"`
}

type actionIDCommandRequest struct {
	ActionID string `json:"action_id"`
	ID       string `json:"id"`
}

func (r *nodeCommandRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	switch call.Name {
	case "run_tool":
		if r.inner == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: node tool registry not configured",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		var req runToolRequest
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: invalid run_tool arguments: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		toolName := strings.TrimSpace(req.Tool)
		if toolName == "" || toolName == "run_tool" || toolName == "work" || toolName == "confirm_action" {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: invalid run_tool target %q", toolName),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		argsStr := strings.TrimSpace(string(req.Args))
		if argsStr == "" || argsStr == "null" {
			argsStr = "{}"
		}
		// Fail closed: action mode requires BOTH outer hub allowance and explicit inner allow_action=true.
		effectiveAllow := allowAction && req.AllowAction
		execCtx := ctx
		if req.ScrubCmdline {
			execCtx = tools.WithScrubCmdline(execCtx)
		}
		if req.FreshCollect {
			execCtx = tools.WithFreshCollect(execCtx)
		}
		if toolName == "undo_action" {
			if !effectiveAllow {
				return core.ToolResult{
					CallID:     call.ID,
					Name:       call.Name,
					Content:    `error: action "undo_action" denied in read-only mode`,
					IsError:    true,
					DurationMS: time.Since(start).Milliseconds(),
				}
			}
			if _, ok := r.inner.Get("undo_action"); ok {
				return normalizeUndoActionResult(r.inner.Execute(execCtx, core.ToolCall{
					ID:        call.ID,
					Name:      "undo_action",
					Arguments: argsStr,
				}, true))
			}
			return r.Execute(execCtx, core.ToolCall{
				ID:        call.ID,
				Name:      "undo_action",
				Arguments: argsStr,
			}, true)
		}
		return r.inner.Execute(execCtx, core.ToolCall{
			ID:        call.ID,
			Name:      toolName,
			Arguments: argsStr,
		}, effectiveAllow)

	case "work":
		var req workCommandRequest
		if strings.TrimSpace(call.Arguments) != "" {
			if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
				return core.ToolResult{
					CallID:     call.ID,
					Name:       call.Name,
					Content:    fmt.Sprintf("error: invalid work arguments: %v", err),
					IsError:    true,
					DurationMS: time.Since(start).Milliseconds(),
				}
			}
		}
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if r.services == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: services collector unavailable on node",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		if mode == "clear" || mode == "normal" {
			r.services.ClearDeployWindow()
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    mustMarshalJSON(map[string]any{"phase": string(r.services.Phase()), "cleared": true}),
				IsError:    false,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		dur := time.Duration(req.DurationSec) * time.Second
		if dur <= 0 && req.Minutes > 0 {
			dur = time.Duration(req.Minutes) * time.Minute
		}
		dur = clampWorkWindowDuration(dur)
		r.services.SetDeployWindow(dur, "hub remote work window")
		return core.ToolResult{
			CallID: call.ID,
			Name:   call.Name,
			Content: mustMarshalJSON(map[string]any{
				"phase":        string(r.services.Phase()),
				"duration_sec": int(dur.Seconds()),
			}),
			IsError:    false,
			DurationMS: time.Since(start).Milliseconds(),
		}

	case "confirm_action":
		if !allowAction {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    `error: action "confirm_action" denied in read-only mode`,
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		if r.inner != nil {
			if _, ok := r.inner.Get("confirm_action"); ok {
				return r.inner.Execute(ctx, call, true)
			}
		}
		if r.journal == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: action journal unavailable on node",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		var req actionIDCommandRequest
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: invalid confirm_action arguments: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		id := strings.TrimSpace(firstNonEmpty(req.ActionID, req.ID))
		if id == "" {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: action_id is required",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		if err := r.journal.ConfirmAction(ctx, id); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: confirm action %s: %v", id, err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		return core.ToolResult{
			CallID: call.ID,
			Name:   call.Name,
			Content: mustMarshalJSON(map[string]any{
				"action_id": id,
				"status":    core.ActionStatusConfirmed,
				"confirmed": true,
			}),
			IsError:    false,
			DurationMS: time.Since(start).Milliseconds(),
		}

	case "undo_action":
		if !allowAction {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    `error: action "undo_action" denied in read-only mode`,
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		if r.inner != nil {
			if _, ok := r.inner.Get("undo_action"); ok {
				return normalizeUndoActionResult(r.inner.Execute(ctx, call, true))
			}
		}
		if r.journal == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: action journal unavailable on node",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		var req actionIDCommandRequest
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: invalid undo_action arguments: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		id := strings.TrimSpace(firstNonEmpty(req.ActionID, req.ID))
		if id == "" {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: action_id is required",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		rec, err := r.journal.UndoAction(ctx, id)
		if err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: undo action %s: %v", id, err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		return core.ToolResult{
			CallID: call.ID,
			Name:   call.Name,
			Content: mustMarshalJSON(map[string]any{
				"action_id":     id,
				"status":        rec.Status,
				"reverted":      true,
				"action_record": rec,
			}),
			IsError:    false,
			DurationMS: time.Since(start).Milliseconds(),
		}

	case "scan":
		if r.onScan == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: scan handler unavailable on node",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		count, err := r.onScan(ctx)
		if err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: scan failed: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    mustMarshalJSON(map[string]any{"ok": true, "signals": count}),
			IsError:    false,
			DurationMS: time.Since(start).Milliseconds(),
		}

	case "vuln_scan":
		if r.onVulnScan == nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    "error: vuln_scan handler unavailable on node",
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		findings, complete, err := r.onVulnScan(ctx)
		if err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: vuln_scan failed: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    mustMarshalJSON(map[string]any{"ok": true, "complete": complete, "findings": findings}),
			IsError:    false,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	if r.inner == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: unknown tool %q", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return r.inner.Execute(tools.WithScrubCmdline(ctx), call, allowAction)
}

type nodeControlTool struct {
	spec core.ToolSpec
}

func (t *nodeControlTool) Spec() core.ToolSpec { return t.spec }
func (t *nodeControlTool) Execute(context.Context, json.RawMessage) (string, error) {
	return "", errors.New("control tool must be invoked through nodeCommandRegistry.Execute")
}

// execdMirroringRegistry wraps localReg for agent.Engine when vigil-execd is active
// so direct local LLM action calls (e.g. Mode-A ExecuteResolve) mirror their
// ActionRecord and Dead-Man metadata into the Hub store.
type execdMirroringRegistry struct {
	inner         core.ToolRegistry
	nodeID        string
	actionStoreFn func() core.Store
}

var _ core.ToolRegistry = (*execdMirroringRegistry)(nil)

func (r *execdMirroringRegistry) Register(t core.Tool) {
	if r != nil && r.inner != nil {
		r.inner.Register(t)
	}
}

func (r *execdMirroringRegistry) Get(name string) (core.Tool, bool) {
	if r == nil || r.inner == nil {
		return nil, false
	}
	return r.inner.Get(name)
}

func (r *execdMirroringRegistry) List(mode core.ToolMode) []core.ToolSpec {
	if r == nil || r.inner == nil {
		return nil
	}
	return r.inner.List(mode)
}

func (r *execdMirroringRegistry) ListAll() []core.ToolSpec {
	if r == nil || r.inner == nil {
		return nil
	}
	return r.inner.ListAll()
}

func (r *execdMirroringRegistry) effectiveStore() core.Store {
	if r == nil || r.actionStoreFn == nil {
		return nil
	}
	return r.actionStoreFn()
}

func (r *execdMirroringRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	if r == nil || r.inner == nil {
		return core.ToolResult{
			CallID:  call.ID,
			Name:    call.Name,
			Content: fmt.Sprintf("error: unknown tool %q", call.Name),
			IsError: true,
		}
	}
	res := r.inner.Execute(ctx, call, allowAction)
	lowerName := strings.ToLower(strings.TrimSpace(call.Name))
	if !allowAction || res.IsError || lowerName == "confirm_action" || lowerName == "undo_action" {
		return res
	}
	if t, ok := r.inner.Get(call.Name); !ok || t.Spec().Mode != core.ToolModeAction {
		return res
	}
	if st := r.effectiveStore(); st != nil {
		var argsMap map[string]any
		if raw := strings.TrimSpace(call.Arguments); raw != "" {
			_ = json.Unmarshal([]byte(raw), &argsMap)
		}
		resp := &core.CommandResponse{
			OK:     true,
			Output: res.Content,
		}
		nodeID := firstNonEmpty(r.nodeID, "local")
		mirrorRemoteActionRecordWithArgs(ctx, st, nodeID, call.Name, argsMap, resp)
		if lowerName == "save_evidence" {
			mirrorRemoteEvidenceItem(ctx, st, nodeID, argsMap, resp)
		}
	}
	return res
}
