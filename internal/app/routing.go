package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/cloud"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/telegram"
	"vigil/internal/tools"
)

// deadmanNotifyStore wraps core.Store solely for policy.Journal so newly armed
// Dead-Man's Switch actions trigger a Telegram confirmation card.
type deadmanNotifyStore struct {
	core.Store
	mu     sync.RWMutex
	notify func(ctx context.Context, rec *core.ActionRecord)
}

var _ core.Store = (*deadmanNotifyStore)(nil)

func (d *deadmanNotifyStore) setNotifier(fn func(ctx context.Context, rec *core.ActionRecord)) {
	d.mu.Lock()
	d.notify = fn
	d.mu.Unlock()
}

func (d *deadmanNotifyStore) hasNotifier() bool {
	d.mu.RLock()
	ok := d.notify != nil
	d.mu.RUnlock()
	return ok
}

func (d *deadmanNotifyStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if err := d.Store.SaveAction(ctx, rec); err != nil {
		return err
	}
	if rec != nil && rec.DeadmanExpiresAt != nil && rec.Status == core.ActionStatusApplied {
		d.mu.RLock()
		fn := d.notify
		d.mu.RUnlock()
		if fn != nil {
			cp := *rec
			notifyCtx := context.WithoutCancel(ctx)
			go func() {
				dCtx, cancel := context.WithTimeout(notifyCtx, 15*time.Second)
				defer cancel()
				fn(dCtx, &cp)
			}()
		}
	}
	return nil
}

// deadmanActionNotifier is an optional capability implemented by notifiers that
// deliver structured Dead-Man's Switch armed alerts (Telegram interactive cards
// and AlertWebhookNotifier).
type deadmanActionNotifier interface {
	NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error
}

// lazyNotifier breaks the circular dependency between hub.Server (needs Notifier)
// and telegram.Bot (needs HubDispatcher + HubFingerprint) without typed-nil traps.
type lazyNotifier struct {
	mu  sync.RWMutex
	bot *telegram.Bot
}

func (n *lazyNotifier) set(b *telegram.Bot) {
	n.mu.Lock()
	n.bot = b
	n.mu.Unlock()
}

func (n *lazyNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyIncident(ctx, inc)
}

func (n *lazyNotifier) NotifyText(ctx context.Context, text string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyText(ctx, text)
}

func (n *lazyNotifier) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyDeadmanAction(ctx, rec)
}

func (n *lazyNotifier) notifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyTamperAlert(ctx, nodeID, title, summary)
}

func (n *lazyNotifier) notifyOwnerSSHLogin(ctx context.Context, nodeID, user, ip, fingerprint string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyOwnerSSHLogin(ctx, nodeID, user, ip, fingerprint)
}

// multiNotifier fans out hub alerts (such as NODE_HEARTBEAT_TIMEOUT, deadman, and text alerts)
// across multiple core.Notifier backends (e.g. Telegram and AlertWebhookNotifier).
type multiNotifier struct {
	notifiers []core.Notifier
}

var _ core.Notifier = (*multiNotifier)(nil)

func newMultiNotifier(notifiers ...core.Notifier) core.Notifier {
	out := make([]core.Notifier, 0, len(notifiers))
	for _, n := range notifiers {
		if n != nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) == 1 {
		return out[0]
	}
	return &multiNotifier{notifiers: out}
}

func (m *multiNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.NotifyIncident(ctx, inc); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *multiNotifier) NotifyText(ctx context.Context, text string) error {
	var errs []error
	for _, n := range m.notifiers {
		if err := n.NotifyText(ctx, text); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *multiNotifier) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec == nil {
		return nil
	}
	var errs []error
	for _, n := range m.notifiers {
		if dn, ok := n.(deadmanActionNotifier); ok {
			if err := dn.NotifyDeadmanAction(ctx, rec); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := n.NotifyText(ctx, fmt.Sprintf("Dead-Man's Switch armed: %s %s on %s (action=%s)", rec.ActionType, rec.Target, rec.NodeID, rec.ID)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// isHubTamperOrMaydayIncident reports whether inc is a hub-generated tamper or
// MAYDAY incident that is already delivered via dedicated OnTamper / OnMayday
// callbacks, preventing duplicate "incident" + "tamper"/"mayday" delivery.
func isHubTamperOrMaydayIncident(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.HasPrefix(fp, "mayday:") ||
		strings.HasPrefix(fp, "log_tampering:") ||
		strings.HasPrefix(fp, "binary_sha256:") ||
		strings.HasPrefix(fp, "node_identity_tampered:") {
		return true
	}
	title := strings.ToUpper(strings.TrimSpace(inc.Title))
	if strings.HasPrefix(title, "MAYDAY:") ||
		strings.Contains(title, "LOG_TAMPERING") ||
		title == "BINARY_SHA256_CHANGED" ||
		title == "NODE_IDENTITY_TAMPERED" {
		return true
	}
	return false
}

// dedupHubNotifier wraps any core.Notifier (Telegram or AlertWebhookNotifier) for
// hub.Server.Notifier so non-tamper/non-MAYDAY hub incidents (e.g. NODE_HEARTBEAT_TIMEOUT)
// deliver normally while tamper/MAYDAY events are emitted exclusively by OnTamper/OnMayday.
type dedupHubNotifier struct {
	inner core.Notifier
}

// dedupHubWebhookNotifier is kept as an alias for dedupHubNotifier.
type dedupHubWebhookNotifier = dedupHubNotifier

var _ core.Notifier = (*dedupHubNotifier)(nil)

func (d *dedupHubNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if d == nil || d.inner == nil || isHubTamperOrMaydayIncident(inc) {
		return nil
	}
	return d.inner.NotifyIncident(ctx, inc)
}

func (d *dedupHubNotifier) NotifyText(ctx context.Context, text string) error {
	if d == nil || d.inner == nil {
		return nil
	}
	return d.inner.NotifyText(ctx, text)
}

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

func isDeadmanEligibleRemoteAction(actionType string) bool {
	switch strings.ToLower(strings.TrimSpace(actionType)) {
	case "firewall_action", "crowdsec_ban", "systemd_action", "docker_action", "firewall_block", "block_ip", "nft_ban", "ban_ip":
		return true
	default:
		return false
	}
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
// Hub storage (using deadmanNotifyStore when wired so legitimate Confirm/Undo
// cards fire without allowing compromised nodes to poison foreign incidents or
// forge arbitrary Dead-Man/Undo timelines).
func mirrorRemoteActionRecord(ctx context.Context, st core.Store, nodeID, expectedTool string, resp *core.CommandResponse) {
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

	// Verify rec.IncidentID actually exists on the Hub and belongs to nodeID.
	rec.IncidentID = strings.TrimSpace(rec.IncidentID)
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
	if rec.DeadmanExpiresAt != nil {
		if rec.Status != core.ActionStatusApplied || !isDeadmanEligibleRemoteAction(rec.ActionType) || !rec.DeadmanExpiresAt.After(now) {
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
		mirrorRemoteActionRecord(ctx, r.actionStore, r.nodeID, call.Name, resp)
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

const maxRemoteEngines = 128

type cachedRemoteEngine struct {
	engine   *agent.Engine
	lastUsed time.Time
}

// hubRoutingEngine routes AI workflows (TriageIncident, RunThreatHunt, AssessVulns,
// AskChat, and ExecuteResolve) targeting remote nodes through a per-node agent.Engine
// backed by remoteNodeRegistry so all inspection and remediation tools run on the
// target node rather than on the hub host.
type hubRoutingEngine struct {
	inner              core.AgentEngine
	router             *llm.Router
	baseTools          core.ToolRegistry
	localNode          string
	hub                remoteDispatcher
	store              core.Store
	actionStore        core.Store
	bus                core.EventBus
	hasLLMKey          func() bool
	onIncidentResolved func(inc *core.Incident)

	mu            sync.Mutex
	remoteEngines map[string]*cachedRemoteEngine
}

// Router exposes the underlying *llm.Router for live budget status queries.
func (e *hubRoutingEngine) Router() *llm.Router {
	if e == nil {
		return nil
	}
	return e.router
}

func (e *hubRoutingEngine) effectiveActionStore() core.Store {
	if e.actionStore != nil {
		return e.actionStore
	}
	return e.store
}

func (e *hubRoutingEngine) isRemote(nodeID string) bool {
	return e.hub != nil && nodeID != "" && nodeID != e.localNode
}

func (e *hubRoutingEngine) llmConfigured(ctx context.Context) bool {
	if e.hasLLMKey != nil {
		return e.hasLLMKey()
	}
	if e.router == nil {
		return false
	}
	st := e.router.Status(ctx)
	return st.HasAPIKey || isKeylessLocalLLM(st.Preset, st.BaseURL)
}

func (e *hubRoutingEngine) isNodeEnrolled(ctx context.Context, nodeID string) bool {
	if nodeID == "" {
		return false
	}
	canVerify := false
	if lister, ok := e.hub.(interface{ ListNodes() []core.NodeInfo }); ok {
		canVerify = true
		for _, n := range lister.ListNodes() {
			if n.ID == nodeID {
				return true
			}
		}
	}
	if e.store != nil {
		canVerify = true
		if _, err := e.store.GetNode(ctx, nodeID); err == nil {
			return true
		}
	}
	return !canVerify
}

func (e *hubRoutingEngine) enrolledNodeSet(ctx context.Context) (map[string]struct{}, bool) {
	canVerify := false
	known := make(map[string]struct{})
	if lister, ok := e.hub.(interface{ ListNodes() []core.NodeInfo }); ok {
		canVerify = true
		for _, n := range lister.ListNodes() {
			if n.ID != "" {
				known[n.ID] = struct{}{}
			}
		}
	}
	if e.store != nil {
		canVerify = true
		if nodes, err := e.store.ListNodes(ctx); err == nil {
			for _, n := range nodes {
				if n.ID != "" {
					known[n.ID] = struct{}{}
				}
			}
		}
	}
	return known, canVerify
}

func (e *hubRoutingEngine) engineForNode(ctx context.Context, nodeID string) (core.AgentEngine, error) {
	if !e.isRemote(nodeID) || e.router == nil || e.baseTools == nil {
		return e.inner, nil
	}
	if !e.isNodeEnrolled(ctx, nodeID) {
		e.mu.Lock()
		delete(e.remoteEngines, nodeID)
		e.mu.Unlock()
		return nil, fmt.Errorf("unknown or unenrolled node %q", nodeID)
	}

	now := time.Now().UTC()
	e.mu.Lock()
	if entry, ok := e.remoteEngines[nodeID]; ok {
		entry.lastUsed = now
		eng := entry.engine
		e.mu.Unlock()
		return eng, nil
	}
	needsEvict := len(e.remoteEngines) >= maxRemoteEngines
	e.mu.Unlock()

	var enrolled map[string]struct{}
	var hasEnrolledSet bool
	if needsEvict {
		enrolled, hasEnrolledSet = e.enrolledNodeSet(ctx)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.remoteEngines == nil {
		e.remoteEngines = make(map[string]*cachedRemoteEngine)
	}
	if entry, ok := e.remoteEngines[nodeID]; ok {
		entry.lastUsed = now
		return entry.engine, nil
	}
	if len(e.remoteEngines) >= maxRemoteEngines {
		// First evict any cached engines for nodes that are no longer enrolled.
		if hasEnrolledSet {
			for id := range e.remoteEngines {
				if _, ok := enrolled[id]; !ok {
					delete(e.remoteEngines, id)
				}
			}
		}
		// If still at capacity, evict the least-recently-used cached engine.
		for len(e.remoteEngines) >= maxRemoteEngines {
			var oldestID string
			var oldestTS time.Time
			for id, entry := range e.remoteEngines {
				if oldestID == "" || entry.lastUsed.Before(oldestTS) {
					oldestID = id
					oldestTS = entry.lastUsed
				}
			}
			if oldestID == "" {
				break
			}
			delete(e.remoteEngines, oldestID)
		}
	}

	remReg := newRemoteNodeRegistry(e.baseTools, nodeID, e.hub, e.effectiveActionStore())
	eng := agent.New(e.router, remReg, e.store, e.bus)
	if e.inner != nil && e.inner.IsPaused() {
		eng.SetPaused(true)
	}
	e.remoteEngines[nodeID] = &cachedRemoteEngine{
		engine:   eng,
		lastUsed: now,
	}
	return eng, nil
}

func (e *hubRoutingEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if inc != nil && e.isRemote(inc.NodeID) {
		eng, err := e.engineForNode(ctx, inc.NodeID)
		if err != nil {
			return inc, err
		}
		return eng.TriageIncident(ctx, inc)
	}
	return e.inner.TriageIncident(ctx, inc)
}

func (e *hubRoutingEngine) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	eng, err := e.engineForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return eng.RunThreatHunt(ctx, nodeID)
}

func (e *hubRoutingEngine) AnalyzeDiskHygiene(ctx context.Context, nodeID string) (*core.Incident, error) {
	eng, err := e.engineForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return eng.AnalyzeDiskHygiene(ctx, nodeID)
}

func (e *hubRoutingEngine) AssessVulns(ctx context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	eng, err := e.engineForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return eng.AssessVulns(ctx, nodeID, vulns)
}

func (e *hubRoutingEngine) AskChat(ctx context.Context, nodeID, prompt string) (string, error) {
	eng, err := e.engineForNode(ctx, nodeID)
	if err != nil {
		return "", err
	}
	return eng.AskChat(ctx, nodeID, prompt)
}

func (e *hubRoutingEngine) CancelAll() {
	if e.inner != nil {
		e.inner.CancelAll()
	}
	e.mu.Lock()
	engines := make([]*agent.Engine, 0, len(e.remoteEngines))
	for _, entry := range e.remoteEngines {
		engines = append(engines, entry.engine)
	}
	e.mu.Unlock()
	for _, eng := range engines {
		eng.CancelAll()
	}
}

func (e *hubRoutingEngine) SetPaused(paused bool) {
	if e.inner != nil {
		e.inner.SetPaused(paused)
	}
	e.mu.Lock()
	engines := make([]*agent.Engine, 0, len(e.remoteEngines))
	for _, entry := range e.remoteEngines {
		engines = append(engines, entry.engine)
	}
	e.mu.Unlock()
	for _, eng := range engines {
		eng.SetPaused(paused)
	}
}

func (e *hubRoutingEngine) IsPaused() bool {
	if e.inner == nil {
		return false
	}
	return e.inner.IsPaused()
}

// ExecTool executes toolName on nodeID (locally via baseTools or remotely via
// signed Hub->Node dispatch through remoteNodeRegistry, mirroring ActionRecords
// so Dead-Man's Switch and 24h Undo audit records remain intact).
func (e *hubRoutingEngine) ExecTool(ctx context.Context, nodeID, toolName string, args map[string]any, allowAction bool) (string, error) {
	if e == nil {
		return "", errors.New("routing engine unavailable")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	call := core.ToolCall{
		ID:        newActionID(),
		Name:      toolName,
		Arguments: string(raw),
	}
	if e.isRemote(nodeID) {
		if e.baseTools != nil {
			remReg := newRemoteNodeRegistry(e.baseTools, nodeID, e.hub, e.effectiveActionStore())
			res := remReg.Execute(tools.WithScrubCmdline(ctx), call, allowAction)
			if res.IsError {
				return res.Content, errors.New(res.Content)
			}
			return res.Content, nil
		}
		if e.hub == nil {
			return "", fmt.Errorf("hub dispatcher unavailable for remote node %q", nodeID)
		}
		resp, dErr := e.hub.DispatchCommand(ctx, nodeID, core.CommandRequest{
			ID:     call.ID,
			NodeID: nodeID,
			Action: toolName,
			Params: args,
		})
		if dErr != nil {
			return "", fmt.Errorf("remote %s on %s: %w", toolName, nodeID, dErr)
		}
		if resp == nil {
			return "", fmt.Errorf("empty response for remote %s on %s", toolName, nodeID)
		}
		if !resp.OK {
			msg := firstNonEmpty(resp.Error, resp.Output)
			if msg == "" {
				msg = "remote execution failed"
			}
			return resp.Output, fmt.Errorf("remote %s on %s failed: %s", toolName, nodeID, msg)
		}
		if allowAction && toolName != "confirm_action" && toolName != "undo_action" {
			mirrorRemoteActionRecord(ctx, e.effectiveActionStore(), nodeID, toolName, resp)
		}
		return resp.Output, nil
	}
	if e.baseTools == nil {
		return "", errors.New("tool registry unavailable")
	}
	res := e.baseTools.Execute(tools.WithScrubCmdline(ctx), call, allowAction)
	if res.IsError {
		return res.Content, errors.New(res.Content)
	}
	return res.Content, nil
}

func (e *hubRoutingEngine) notifyResolved(inc *core.Incident) {
	if e.onIncidentResolved == nil || inc == nil {
		return
	}
	switch inc.Status {
	case core.IncidentStatusResolved, core.IncidentStatusContained:
		e.onIncidentResolved(inc)
	}
}

func (e *hubRoutingEngine) claimTier0Resolve(ctx context.Context, inc *core.Incident) (revert func(), err error) {
	if e.store == nil || inc == nil || strings.TrimSpace(inc.ID) == "" {
		return func() {}, nil
	}
	atomicStore, ok := e.store.(core.IncidentAtomicStore)
	if !ok {
		return func() {}, nil
	}
	claimed, err := atomicStore.ClaimIncidentForResolve(ctx, inc.ID)
	if err != nil {
		return nil, fmt.Errorf("claim incident %s for resolve: %w", inc.ID, err)
	}
	if !claimed {
		return nil, fmt.Errorf("incident %s is already resolving or closed", inc.ID)
	}
	inc.Status = core.IncidentStatusResolving
	return func() {
		inc.Status = core.IncidentStatusOpen
		inc.UpdatedAt = time.Now().UTC()
		rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = e.store.UpdateIncidentStatus(rCtx, inc.ID, core.IncidentStatusOpen)
	}, nil
}

func canUseEcoDirectResolve(inc *core.Incident, approvedAction core.RecommendedAction) bool {
	if inc == nil || len(inc.PlannedActions) > 1 {
		return false
	}
	req, _, err := BuildRemoteActionRequest(inc, approvedAction)
	if err != nil {
		return false
	}
	switch req.Action {
	case "systemd_action", "docker_action", "firewall_action", "crowdsec_ban", "clean_cache":
		return true
	default:
		return false
	}
}

func (e *hubRoutingEngine) ExecuteResolve(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	if inc == nil {
		if e.inner != nil {
			return e.inner.ExecuteResolve(ctx, inc, approvedAction)
		}
		return nil, errors.New("incident is required")
	}
	if e.IsPaused() {
		return inc, agent.ErrPaused
	}
	ecoDirect := e.router != nil && e.router.Config().EffectiveAIMode() == core.AIModeEco && canUseEcoDirectResolve(inc, approvedAction)
	if !e.isRemote(inc.NodeID) {
		if ecoDirect && e.baseTools != nil {
			return e.executeLocalDeterministicResolve(ctx, inc, approvedAction)
		}
		if e.llmConfigured(ctx) || e.baseTools == nil {
			if e.inner != nil {
				res, err := e.inner.ExecuteResolve(ctx, inc, approvedAction)
				if err == nil {
					e.notifyResolved(res)
					return res, nil
				}
				if e.baseTools != nil && shouldFallbackToDeterministicResolve(ctx, err) {
					slog.Warn("local llm resolve unavailable; falling back to Tier-0 deterministic resolve",
						"incident", inc.ID, "node", inc.NodeID, "action", approvedAction, "err", err)
					return e.executeLocalDeterministicResolve(ctx, inc, approvedAction)
				}
				return res, err
			}
			if e.baseTools != nil {
				return e.executeLocalDeterministicResolve(ctx, inc, approvedAction)
			}
			return inc, errors.New("agent engine unavailable")
		}
		return e.executeLocalDeterministicResolve(ctx, inc, approvedAction)
	}

	// Route through the full agent.Engine PhaseResolve + PhaseVerify loop with remoteNodeRegistry
	// whenever an LLM provider is configured (except eco-mode clean 1-step template plans, which run at $0).
	if !ecoDirect && e.router != nil && e.baseTools != nil && e.llmConfigured(ctx) {
		eng, err := e.engineForNode(ctx, inc.NodeID)
		if err != nil {
			return inc, err
		}
		res, err := eng.ExecuteResolve(ctx, inc, approvedAction)
		if err == nil {
			e.notifyResolved(res)
			return res, nil
		}
		if !shouldFallbackToDeterministicResolve(ctx, err) {
			return res, err
		}
		slog.Warn("remote llm resolve unavailable; falling back to Tier-0 remote action dispatch",
			"incident", inc.ID, "node", inc.NodeID, "action", approvedAction, "err", err)
	}

	req, nextStatus, err := BuildRemoteActionRequest(inc, approvedAction)
	if err != nil {
		return inc, err
	}
	revertOpen, claimErr := e.claimTier0Resolve(ctx, inc)
	if claimErr != nil {
		return inc, claimErr
	}
	resp, err := e.hub.DispatchCommand(ctx, inc.NodeID, req)
	if err != nil {
		revertOpen()
		return inc, fmt.Errorf("dispatch %s to node %s: %w", req.Action, inc.NodeID, err)
	}
	now := time.Now().UTC()
	if e.store != nil {
		_ = e.store.SaveAgentStep(ctx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   req.Action,
			ToolArgs:   mustMarshalJSON(req.Params),
			ToolOutput: truncateStr(firstNonEmpty(resp.Output, resp.Error), 2048),
			Reasoning:  fmt.Sprintf("dispatched remotely to node %s (ok=%v)", inc.NodeID, resp.OK),
			CreatedAt:  now,
		})
	}
	if !resp.OK {
		revertOpen()
		return inc, fmt.Errorf("remote %s on %s failed: %s", req.Action, inc.NodeID, resp.Error)
	}
	mirrorRemoteActionRecord(ctx, e.effectiveActionStore(), inc.NodeID, req.Action, resp)
	inc.Status = nextStatus
	inc.UpdatedAt = now
	if e.store != nil {
		_ = e.store.UpdateIncidentStatus(ctx, inc.ID, nextStatus)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	e.notifyResolved(inc)
	return inc, nil
}

// executeLocalDeterministicResolve runs Tier-0 deterministic remediation directly
// against the local tool registry when no LLM provider is configured, matching the
// remote-node Tier-0 fallback instead of failing inside an unconfigured LLM loop.
func (e *hubRoutingEngine) executeLocalDeterministicResolve(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	req, nextStatus, err := BuildRemoteActionRequest(inc, approvedAction)
	if err != nil {
		return inc, err
	}
	revertOpen, claimErr := e.claimTier0Resolve(ctx, inc)
	if claimErr != nil {
		return inc, claimErr
	}
	argsJSON := mustMarshalJSON(req.Params)
	res := e.baseTools.Execute(tools.WithScrubCmdline(ctx), core.ToolCall{
		ID:        req.ID,
		Name:      req.Action,
		Arguments: argsJSON,
	}, true)
	now := time.Now().UTC()
	if e.store != nil {
		_ = e.store.SaveAgentStep(ctx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   req.Action,
			ToolArgs:   argsJSON,
			ToolOutput: truncateStr(res.Content, 2048),
			Reasoning:  fmt.Sprintf("executed locally in Tier-0 deterministic mode (ok=%v)", !res.IsError),
			CreatedAt:  now,
		})
	}
	if res.IsError {
		revertOpen()
		msg := strings.TrimSpace(res.Content)
		if msg == "" {
			msg = "local execution failed"
		}
		return inc, fmt.Errorf("local %s on %s failed: %s", req.Action, firstNonEmpty(inc.NodeID, e.localNode), msg)
	}
	inc.Status = nextStatus
	inc.UpdatedAt = now
	if e.store != nil {
		_ = e.store.UpdateIncidentStatus(ctx, inc.ID, nextStatus)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	e.notifyResolved(inc)
	return inc, nil
}

func (a *App) isRemoteNode(nodeID string) bool {
	return a.hubSrv != nil && nodeID != "" && nodeID != a.localNodeName()
}

func (a *App) actionStore() core.Store {
	if a.sub == nil {
		return nil
	}
	if a.sub.deadmanWrapper != nil {
		return a.sub.deadmanWrapper
	}
	return a.sub.Store
}

func (a *App) execActionTool(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error) {
	if a.isRemoteNode(nodeID) {
		resp, err := a.hubSrv.DispatchCommand(ctx, nodeID, core.CommandRequest{
			ID:     newIncidentID(),
			NodeID: nodeID,
			Action: toolName,
			Params: args,
		})
		if err != nil {
			return "", fmt.Errorf("remote %s on %s: %w", toolName, nodeID, err)
		}
		if !resp.OK {
			return resp.Output, fmt.Errorf("remote %s on %s failed: %s", toolName, nodeID, resp.Error)
		}
		if toolName != "confirm_action" && toolName != "undo_action" {
			mirrorRemoteActionRecord(ctx, a.actionStore(), nodeID, toolName, resp)
			if toolName == "save_evidence" {
				mirrorRemoteEvidenceItem(ctx, a.actionStore(), nodeID, args, resp)
			}
		}
		return resp.Output, nil
	}
	if a.sub == nil || a.sub.Registry == nil {
		return "", errors.New("tool registry unavailable")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	res := a.sub.Registry.Execute(tools.WithScrubCmdline(ctx), core.ToolCall{
		ID:        newIncidentID(),
		Name:      toolName,
		Arguments: string(raw),
	}, true)
	if res.IsError {
		return res.Content, errors.New(res.Content)
	}
	return res.Content, nil
}

func (a *App) confirmActionByID(ctx context.Context, actionID string) error {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return errors.New("action_id is required")
	}
	if a.sub != nil && a.sub.Store != nil && a.hubSrv != nil {
		if rec, err := a.sub.Store.GetAction(ctx, actionID); err == nil && rec != nil && a.isRemoteNode(rec.NodeID) {
			if _, err := a.execActionTool(ctx, rec.NodeID, "confirm_action", map[string]any{"action_id": actionID}); err != nil {
				return err
			}
			if err := a.sub.Store.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil {
				slog.Warn("confirmed remote action but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
				return err
			}
			return nil
		}
	}
	if a.sub == nil || a.sub.Journal == nil {
		return errors.New("action journal unavailable")
	}
	return a.sub.Journal.ConfirmAction(ctx, actionID)
}

func (a *App) undoActionByID(ctx context.Context, actionID string) (string, error) {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return "", errors.New("action_id is required")
	}
	if a.sub != nil && a.sub.Store != nil && a.hubSrv != nil {
		if rec, err := a.sub.Store.GetAction(ctx, actionID); err == nil && rec != nil && a.isRemoteNode(rec.NodeID) {
			out, err := a.execActionTool(ctx, rec.NodeID, "undo_action", map[string]any{"action_id": actionID})
			if err != nil {
				return out, err
			}
			if err := a.sub.Store.UpdateActionStatus(ctx, actionID, core.ActionStatusUndone); err != nil {
				slog.Warn("reverted remote action but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
				return out, err
			}
			return fmt.Sprintf("Reverted %s on remote node %s (%s %s)", rec.ID, rec.NodeID, rec.ActionType, rec.Target), nil
		}
	}
	if a.sub == nil || a.sub.Journal == nil {
		return "", errors.New("action journal unavailable")
	}
	rec, err := a.sub.Journal.UndoAction(ctx, actionID)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target), nil
}

type cloudLockSnapshotter interface {
	FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error)
}

func lookupNodeCloudBinding(bindings map[string]config.CloudBindingConfig, nodeID string) (config.CloudBindingConfig, bool) {
	if len(bindings) == 0 {
		return config.CloudBindingConfig{}, false
	}
	if id := strings.TrimSpace(nodeID); id != "" {
		if b, ok := bindings[id]; ok {
			return b, true
		}
	}
	return config.CloudBindingConfig{}, false
}

// boundCloudController fills missing CloudProvider / CloudInstanceID on a NodeInfo
// from Hub-operator-assigned config.yaml bindings (hub.node_cloud_bindings) without
// overriding an explicit Hub-DB binding or ever trusting node-self-reported values.
type boundCloudController struct {
	core.CloudController
	provider   string
	instanceID string
}

func (b *boundCloudController) apply(node core.NodeInfo) core.NodeInfo {
	if strings.TrimSpace(node.CloudProvider) == "" && b.provider != "" {
		node.CloudProvider = b.provider
	}
	if strings.TrimSpace(node.CloudInstanceID) == "" && b.instanceID != "" {
		node.CloudInstanceID = b.instanceID
	}
	return node
}

func (b *boundCloudController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	return b.CloudController.FirewallLock(ctx, b.apply(node))
}

func (b *boundCloudController) FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	applied := b.apply(node)
	if snapCtrl, ok := b.CloudController.(cloudLockSnapshotter); ok {
		return snapCtrl.FirewallLockWithSnapshot(ctx, applied)
	}
	return "", b.CloudController.FirewallLock(ctx, applied)
}

func (b *boundCloudController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	return b.CloudController.Snapshot(ctx, b.apply(node))
}

func (b *boundCloudController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	return b.CloudController.PowerOff(ctx, b.apply(node))
}

func (b *boundCloudController) Suspend(ctx context.Context, node core.NodeInfo) error {
	return b.CloudController.Suspend(ctx, b.apply(node))
}

func (a *App) resolveNodeInfoScoped(ctx context.Context, nodeID string) (core.NodeInfo, bool) {
	a.cfgMu.RLock()
	var c config.Config
	if a.cfg != nil {
		c = *a.cfg
	}
	a.cfgMu.RUnlock()

	trimmedID := strings.TrimSpace(nodeID)
	localName := strings.TrimSpace(c.NodeName)
	matchesLocal := trimmedID == "" || trimmedID == "local" || (localName != "" && trimmedID == localName)

	if trimmedID != "" && a.sub != nil && a.sub.Store != nil {
		if n, err := a.sub.Store.GetNode(ctx, trimmedID); err == nil && n != nil {
			out := *n
			// An enrolled remote node carries a pinned Ed25519 PubKeyFP and must NEVER
			// be treated as the local Hub host even if its ID matches localName.
			isLocal := matchesLocal && strings.TrimSpace(out.PubKeyFP) == ""
			if b, ok := lookupNodeCloudBinding(c.Hub.NodeCloudBindings, out.ID); ok {
				if strings.TrimSpace(out.CloudProvider) == "" && strings.TrimSpace(b.Provider) != "" {
					out.CloudProvider = strings.ToLower(strings.TrimSpace(b.Provider))
				}
				if strings.TrimSpace(out.CloudInstanceID) == "" && strings.TrimSpace(b.InstanceID) != "" {
					out.CloudInstanceID = strings.TrimSpace(b.InstanceID)
				}
			}
			return out, isLocal
		}
	}
	if !matchesLocal {
		out := core.NodeInfo{ID: trimmedID, Name: trimmedID}
		if b, ok := lookupNodeCloudBinding(c.Hub.NodeCloudBindings, trimmedID); ok {
			out.CloudProvider = strings.ToLower(strings.TrimSpace(b.Provider))
			out.CloudInstanceID = strings.TrimSpace(b.InstanceID)
		}
		return out, false
	}
	return core.NodeInfo{
		ID:              trimmedID,
		Name:            c.NodeName,
		CloudProvider:   c.Cloud.Provider,
		CloudInstanceID: c.Cloud.InstanceID,
	}, true
}

func (a *App) resolveNodeInfo(ctx context.Context, nodeID string) core.NodeInfo {
	n, _ := a.resolveNodeInfoScoped(ctx, nodeID)
	return n
}

func (a *App) cloudForNode(node core.NodeInfo) core.CloudController {
	a.cfgMu.RLock()
	var localName string
	if a.cfg != nil {
		localName = strings.TrimSpace(a.cfg.NodeName)
	}
	a.cfgMu.RUnlock()

	trimmedID := strings.TrimSpace(node.ID)
	// Enrolled remote nodes carry PubKeyFP and must NEVER inherit local Hub identity.
	isLocal := strings.TrimSpace(node.PubKeyFP) == "" &&
		(trimmedID == "" || trimmedID == "local" || (localName != "" && trimmedID == localName))
	return a.cloudForNodeScoped(node, isLocal)
}

func (a *App) cloudForNodeScoped(node core.NodeInfo, isLocal bool) core.CloudController {
	a.cfgMu.RLock()
	var nodeCloudCfg config.CloudConfig
	var hubProv string
	var binding config.CloudBindingConfig
	var hasBinding bool
	if a.cfg != nil {
		nodeCloudCfg = a.cfg.Cloud
		hubProv = strings.ToLower(strings.TrimSpace(a.cfg.Cloud.Provider))
		if !isLocal {
			binding, hasBinding = lookupNodeCloudBinding(a.cfg.Hub.NodeCloudBindings, node.ID)
		}
	}
	a.cfgMu.RUnlock()

	isRemote := !isLocal
	prov := strings.ToLower(strings.TrimSpace(node.CloudProvider))
	dbID := strings.TrimSpace(node.CloudInstanceID)
	boundProv := strings.ToLower(strings.TrimSpace(binding.Provider))
	boundID := strings.TrimSpace(binding.InstanceID)

	if isRemote {
		// Security invariants for remote nodes:
		// 1. Clear Hub host's InstanceID, FirewallID, and FirewallScopedOverride so a remote
		//    lockout can NEVER target the Hub host itself or lock out the Hub's firewall.
		// 2. Key hub.node_cloud_bindings strictly by immutable node.ID (no node.Name fallback).
		// 3. Return noopController for unbound remote nodes (never fire real webhooks or show
		//    dead Telegram buttons for unbound nodes).
		// 4. Clear APIToken/Endpoint/Webhook credentials whenever provider differs from Hub's.
		nodeCloudCfg.InstanceID = ""
		nodeCloudCfg.FirewallID = ""
		nodeCloudCfg.FirewallScopedOverride = false

		if prov == "" && hasBinding {
			prov = boundProv
			if prov == "" && boundID != "" {
				prov = hubProv
			}
		}
		effID := dbID
		if effID == "" && hasBinding {
			effID = boundID
		}
		if prov == "" || prov == "none" || prov == "noop" {
			return cloud.New(config.CloudConfig{Provider: "none"})
		}
		if prov != "webhook" && effID == "" {
			return cloud.New(config.CloudConfig{Provider: "none"})
		}
		if prov != hubProv {
			nodeCloudCfg.APIToken = ""
			nodeCloudCfg.Endpoint = ""
			nodeCloudCfg.WebhookURL = ""
			nodeCloudCfg.WebhookSecret = ""
			nodeCloudCfg.WebhookHeaders = nil
		}
		nodeCloudCfg.Provider = prov
		ctrl := cloud.New(nodeCloudCfg)
		if hasBinding && (boundProv != "" || boundID != "") {
			return &boundCloudController{
				CloudController: ctrl,
				provider:        prov,
				instanceID:      boundID,
			}
		}
		return ctrl
	}

	if prov != "" && prov != "none" && prov != "noop" {
		if prov != hubProv {
			nodeCloudCfg.APIToken = ""
			nodeCloudCfg.Endpoint = ""
			nodeCloudCfg.WebhookURL = ""
			nodeCloudCfg.WebhookSecret = ""
			nodeCloudCfg.WebhookHeaders = nil
		}
		nodeCloudCfg.Provider = prov
		return cloud.New(nodeCloudCfg)
	}
	return a.cloudCtrl
}

func shouldFallbackToDeterministicResolve(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	// NEVER run Tier-0 fallback if ANY host mutation already occurred!
	if errors.Is(err, agent.ErrMutatedThenFailed) {
		return false
	}
	if errors.Is(err, agent.ErrPaused) || errors.Is(err, context.Canceled) {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	// Agent loop hitting max turns indicates model reasoning exhaustion after executing turns,
	// not provider outage; never blindly fire Tier-0 fallback.
	if strings.Contains(lower, "max turns") {
		return false
	}
	if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
		return true
	}
	var statusErr *llm.HTTPStatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == 401 || statusErr.StatusCode == 403 || statusErr.StatusCode == 408 || statusErr.StatusCode == 429:
			return true
		case statusErr.StatusCode >= 500 && statusErr.StatusCode <= 599:
			return true
		default:
			// Do NOT fall back on HTTP 400 / 422 / client validation errors.
			return false
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	// Explicitly reject non-typed 400/422 request errors.
	if strings.Contains(lower, "http 400") || strings.Contains(lower, "http 422") ||
		strings.Contains(lower, "status 400") || strings.Contains(lower, "status 422") {
		return false
	}
	for _, needle := range []string{
		"budget",
		"circuit open",
		"timeout",
		"timed out",
		"connection refused",
		"no such host",
		"eof",
		"unavailable",
		"unreachable",
		"rate limit",
		"429",
		"500",
		"502",
		"503",
		"504",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func closePortParams(port int, proto, incidentID string) map[string]any {
	params := map[string]any{"op": "close_port", "port": port, "incident_id": incidentID}
	if proto != "" {
		params["proto"] = proto
	}
	return params
}

var (
	reValidLinuxUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reValidPackageName   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)

	allowedCleanCacheSubdirs = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"npm":         {},
		"yarn":        {},
		"pnpm":        {},
		"go-build":    {},
		"huggingface": {},
		"torch":       {},
		"node-gyp":    {},
	}
)

func isValidSafePkgCacheTarget(target string) bool {
	if target == "" || strings.Contains(target, "..") || strings.ContainsAny(target, "\x00\r\n") {
		return false
	}
	if strings.HasPrefix(target, "/root/.cache/") {
		rest := strings.TrimPrefix(target, "/root/.cache/")
		if strings.Contains(rest, "/") {
			return false
		}
		_, ok := allowedCleanCacheSubdirs[rest]
		return ok
	}
	if strings.HasPrefix(target, "/home/") {
		rest := strings.TrimPrefix(target, "/home/")
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[1] != ".cache" {
			return false
		}
		if !reValidLinuxUsername.MatchString(parts[0]) {
			return false
		}
		_, ok := allowedCleanCacheSubdirs[parts[2]]
		return ok
	}
	return false
}

func validateCleanCacheOpTarget(op, target string) (string, string, bool) {
	op = strings.ToLower(strings.TrimSpace(op))
	target = strings.TrimSpace(target)
	switch op {
	case "journal_vacuum":
		if target != "" && target != "/var/log/journal" {
			return "", "", false
		}
		return op, target, true
	case "apt_clean":
		if target != "" && target != "/var/cache/apt/archives" {
			return "", "", false
		}
		return op, target, true
	case "docker_builder_prune":
		if target != "" && target != "docker:build_cache" {
			return "", "", false
		}
		return op, target, true
	case "docker_image_prune":
		if target != "" && target != "docker:unused_images" {
			return "", "", false
		}
		return op, target, true
	case "tmp_stale_clean":
		if target != "" && target != "/tmp" && target != "/var/tmp" {
			return "", "", false
		}
		return op, target, true
	case "pkg_cache_clean":
		if !isValidSafePkgCacheTarget(target) {
			return "", "", false
		}
		return op, target, true
	default:
		return "", "", false
	}
}

func buildDiskHygieneActionRequest(inc *core.Incident, req core.CommandRequest, action core.RecommendedAction) (core.CommandRequest, string, error) {
	if action != core.ActionResolve {
		return req, "", fmt.Errorf("cannot apply %q to disk_hygiene incident %s in Tier-0 (fail-closed)", action, inc.ID)
	}
	type cacheTarget struct {
		op     string
		target string
	}
	var targets []cacheTarget
	seen := make(map[string]struct{})
	addTarget := func(op, target string) bool {
		vOp, vTarget, ok := validateCleanCacheOpTarget(op, target)
		if !ok {
			return false
		}
		key := vOp + "|" + vTarget
		if _, dup := seen[key]; !dup {
			seen[key] = struct{}{}
			targets = append(targets, cacheTarget{op: vOp, target: vTarget})
		}
		return true
	}

	if len(inc.PlannedActions) > 0 {
		for _, pa := range inc.PlannedActions {
			if strings.ToLower(strings.TrimSpace(pa.Tool)) != "clean_cache" {
				return req, "", fmt.Errorf("cannot resolve disk_hygiene incident %s in Tier-0: unexpected planned tool %q", inc.ID, pa.Tool)
			}
			op := pa.Op
			target := pa.Target
			if op == "" && pa.Params != nil {
				if s, ok := pa.Params["op"].(string); ok {
					op = s
				}
			}
			if target == "" && pa.Params != nil {
				if s, ok := pa.Params["target"].(string); ok {
					target = s
				}
			}
			if !addTarget(op, target) {
				return req, "", fmt.Errorf("cannot resolve disk_hygiene incident %s in Tier-0: unsafe clean_cache target (%q, %q)", inc.ID, op, target)
			}
		}
	} else {
		var raw map[string]any
		if json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil {
			if cands, ok := raw["candidates"].([]any); ok {
				for _, item := range cands {
					m, ok := item.(map[string]any)
					if !ok {
						continue
					}
					if safety, ok := m["safety"].(string); ok && strings.TrimSpace(safety) != "" &&
						!strings.HasPrefix(strings.ToLower(strings.TrimSpace(safety)), "safe_") {
						continue
					}
					op, _ := m["op"].(string)
					target, _ := m["target"].(string)
					addTarget(op, target)
				}
			}
		}
	}

	if len(targets) != 1 {
		return req, "", fmt.Errorf("cannot resolve disk_hygiene incident %s in Tier-0: expected exactly 1 validated safe clean_cache target, found %d", inc.ID, len(targets))
	}
	params := map[string]any{
		"op":          targets[0].op,
		"incident_id": inc.ID,
	}
	if targets[0].target != "" {
		params["target"] = targets[0].target
	}
	req.Action = "clean_cache"
	req.Params = params
	req.TimeoutSec = 180
	return req, core.IncidentStatusResolved, nil
}

func buildVulnActionRequest(inc *core.Incident, req core.CommandRequest, action core.RecommendedAction) (core.CommandRequest, string, error) {
	if action == core.ActionDisableService {
		if container := extractTargetContainer(inc); container != "" {
			req.Action = "docker_action"
			req.Params = map[string]any{"op": "stop", "container": container, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		unit, err := ExtractServiceUnit(inc)
		if err != nil {
			return req, "", err
		}
		req.Action = "systemd_action"
		req.Params = map[string]any{"op": "disable", "unit": unit, "incident_id": inc.ID}
		return req, core.IncidentStatusContained, nil
	}
	if action != core.ActionResolve {
		return req, "", fmt.Errorf("cannot apply %q to %s incident %s in Tier-0 (fail-closed)", action, inc.Source, inc.ID)
	}

	var pkgs []string
	seen := make(map[string]struct{})
	addPkg := func(rawPkg string) bool {
		pkg := strings.ToLower(strings.TrimSpace(rawPkg))
		if !reValidPackageName.MatchString(pkg) {
			return false
		}
		if _, dup := seen[pkg]; !dup {
			seen[pkg] = struct{}{}
			pkgs = append(pkgs, pkg)
		}
		return true
	}

	if len(inc.PlannedActions) > 0 {
		for _, pa := range inc.PlannedActions {
			if strings.ToLower(strings.TrimSpace(pa.Tool)) != "patch_package" {
				return req, "", fmt.Errorf("cannot resolve %s incident %s in Tier-0: non-patch planned tool %q", inc.Source, inc.ID, pa.Tool)
			}
			pkg := pa.Target
			if pkg == "" && pa.Params != nil {
				if s, ok := pa.Params["package"].(string); ok {
					pkg = s
				}
			}
			if !addPkg(pkg) {
				return req, "", fmt.Errorf("cannot resolve %s incident %s in Tier-0: invalid package %q", inc.Source, inc.ID, pkg)
			}
		}
	} else {
		var raw map[string]any
		if json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil {
			if list, ok := raw["packages"].([]any); ok {
				for _, item := range list {
					if s, ok := item.(string); ok {
						addPkg(s)
					}
				}
			}
			for _, k := range []string{"package", "pkg"} {
				if s, ok := raw[k].(string); ok {
					addPkg(s)
				}
			}
		}
	}

	if len(pkgs) != 1 {
		return req, "", fmt.Errorf("cannot resolve %s incident %s in Tier-0: expected exactly 1 validated patch_package target, found %d", inc.Source, inc.ID, len(pkgs))
	}
	req.Action = "patch_package"
	req.Params = map[string]any{"package": pkgs[0], "incident_id": inc.ID}
	req.TimeoutSec = 180
	return req, core.IncidentStatusResolved, nil
}

// BuildRemoteActionRequest maps a recommended incident action into a typed
// Hub->Node CommandRequest (using the "op" parameter key) and resulting status.
func BuildRemoteActionRequest(inc *core.Incident, action core.RecommendedAction) (core.CommandRequest, string, error) {
	req := core.CommandRequest{
		ID:         newIncidentID(),
		NodeID:     inc.NodeID,
		IncidentID: inc.ID,
	}
	// Guard specialized sources so vuln_scan/vulns and disk_hygiene NEVER fall through
	// to unrelated systemd_action restart or firewall_action close_port fallbacks.
	switch strings.ToLower(strings.TrimSpace(inc.Source)) {
	case "disk_hygiene":
		return buildDiskHygieneActionRequest(inc, req, action)
	case "vuln_scan", "vulns":
		return buildVulnActionRequest(inc, req, action)
	}

	switch action {
	case core.ActionDisableService:
		if container := extractTargetContainer(inc); container != "" {
			req.Action = "docker_action"
			req.Params = map[string]any{"op": "stop", "container": container, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		unit, err := ExtractServiceUnit(inc)
		if err != nil {
			return req, "", err
		}
		req.Action = "systemd_action"
		req.Params = map[string]any{"op": "disable", "unit": unit, "incident_id": inc.ID}
		return req, core.IncidentStatusContained, nil
	case core.ActionFreeze:
		pid := extractTargetPID(inc)
		if pid <= 1 {
			return req, "", fmt.Errorf("cannot freeze on node %s: no valid PID found in incident %s", inc.NodeID, inc.ID)
		}
		req.Action = "freeze_process"
		req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
		return req, core.IncidentStatusContained, nil
	case core.ActionContain:
		if isGlobalHTTPFloodFingerprint(inc.Fingerprint) {
			return req, "", fmt.Errorf("refusing to block a single IP for distributed global HTTP flood on node %s (enable CDN Under Attack Mode or nginx limit_req)", inc.NodeID)
		}
		if isSYNFloodFingerprint(inc.Fingerprint) {
			return req, "", fmt.Errorf("refusing blind single-IP containment for TCP SYN flood on node %s (verify tcp_syncookies=1 and upstream L3/L4 filtering)", inc.NodeID)
		}
		if ip := extractBlockableTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if rawIP := extractTargetIP(inc); rawIP != "" && policy.IsKnownCDNIP(rawIP) && (strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") || isPerIPAttackFingerprint(inc.Fingerprint)) {
			return req, "", fmt.Errorf("refusing to block known CDN/proxy IP %s on node %s (configure real-IP headers instead)", rawIP, inc.NodeID)
		}
		if isPerIPAttackFingerprint(inc.Fingerprint) {
			return req, "", fmt.Errorf("cannot contain %s on node %s: no valid non-CDN attacker IP found in incident %s", inc.Fingerprint, inc.NodeID, inc.ID)
		}
		if port, proto := extractTargetPort(inc); port > 0 && isExposureOrPortIncident(inc) {
			req.Action = "firewall_action"
			req.Params = closePortParams(port, proto, inc.ID)
			return req, core.IncidentStatusContained, nil
		}
		if pid := extractTargetPID(inc); pid > 1 {
			req.Action = "freeze_process"
			req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if container := extractTargetContainer(inc); container != "" {
			req.Action = "docker_action"
			req.Params = map[string]any{"op": "stop", "container": container, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "stop", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if rawIP := extractTargetIP(inc); rawIP != "" && policy.IsKnownCDNIP(rawIP) {
			return req, "", fmt.Errorf("refusing to block known CDN/proxy IP %s on node %s (configure real-IP headers instead)", rawIP, inc.NodeID)
		}
		if port, proto := extractTargetPort(inc); port > 0 {
			req.Action = "firewall_action"
			req.Params = closePortParams(port, proto, inc.ID)
			return req, core.IncidentStatusContained, nil
		}
		return req, "", fmt.Errorf("cannot contain on node %s: no target IP, port, PID, container, or systemd unit found in incident %s", inc.NodeID, inc.ID)
	case core.ActionResolve:
		if isGlobalHTTPFloodFingerprint(inc.Fingerprint) {
			return req, "", fmt.Errorf("refusing blind single-IP resolve for distributed global HTTP flood on node %s (enable CDN Under Attack Mode or nginx limit_req)", inc.NodeID)
		}
		if isSYNFloodFingerprint(inc.Fingerprint) {
			return req, "", fmt.Errorf("refusing blind resolve for TCP SYN flood on node %s (verify tcp_syncookies=1 and upstream L3/L4 filtering)", inc.NodeID)
		}
		if container := extractTargetContainer(inc); container != "" {
			req.Action = "docker_action"
			req.Params = map[string]any{"op": "restart", "container": container, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if port, proto := extractTargetPort(inc); port > 0 && isExposureOrPortIncident(inc) {
			req.Action = "firewall_action"
			req.Params = closePortParams(port, proto, inc.ID)
			return req, core.IncidentStatusResolved, nil
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "restart", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if ip := extractBlockableTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if rawIP := extractTargetIP(inc); rawIP != "" && policy.IsKnownCDNIP(rawIP) {
			return req, "", fmt.Errorf("refusing to block known CDN/proxy IP %s on node %s (configure real-IP headers instead)", rawIP, inc.NodeID)
		}
		if port, proto := extractTargetPort(inc); port > 0 {
			req.Action = "firewall_action"
			req.Params = closePortParams(port, proto, inc.ID)
			return req, core.IncidentStatusResolved, nil
		}
		if pid := extractTargetPID(inc); pid > 1 {
			req.Action = "freeze_process"
			req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		return req, "", fmt.Errorf("cannot resolve remotely on node %s: no actionable target found in incident %s", inc.NodeID, inc.ID)
	default:
		return req, "", fmt.Errorf("unsupported remote action %q for node %s", action, inc.NodeID)
	}
}

var (
	reUnitToken            = regexp.MustCompile(`(?i)\b([a-zA-Z0-9@_.-]+\.(?:service|socket|timer))\b`)
	reSafeUnit             = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]+$`)
	reSafeContainer        = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	reDockerContainerToken = regexp.MustCompile(`(?i)\bdocker\s+container\s+([a-zA-Z0-9][a-zA-Z0-9_.-]*)\b`)
	rePIDToken             = regexp.MustCompile(`(?i)\bpid[:=\s]+(\d+)\b`)
	rePortToken            = regexp.MustCompile(`(?i)\bport[:=\s]+(\d{1,5})(?:/(tcp|udp))?\b`)
	rePortProtoToken       = regexp.MustCompile(`(?i)\b(\d{1,5})/(tcp|udp)\b`)
)

func isSafeUnitName(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.HasPrefix(s, "-") && len(s) <= 128 && reSafeUnit.MatchString(s)
}

func isSafeContainerName(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.HasPrefix(s, "-") && len(s) <= 128 && reSafeContainer.MatchString(s)
}

func normalizePortProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "tcp4", "tcp6":
		return "tcp"
	case "udp", "udp4", "udp6":
		return "udp"
	case "both":
		return "both"
	default:
		return ""
	}
}

func parseValidPort(v any) int {
	switch n := v.(type) {
	case float64:
		p := int(n)
		if float64(p) == n && p > 0 && p <= 65535 {
			return p
		}
	case int:
		if n > 0 && n <= 65535 {
			return n
		}
	case int64:
		if n > 0 && n <= 65535 {
			return int(n)
		}
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

func isExposureOrPortIncident(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(inc.Source), "exposure") {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, prefix := range []string{"open_proxy:", "unauth_redis:", "unauth_docker:", "http_exposure:", "proxy_fanout:", "open_port:", "exposed_port:"} {
		if strings.HasPrefix(fp, prefix) {
			return true
		}
	}
	title := strings.ToLower(inc.Title)
	for _, needle := range []string{"open proxy", "open port", "exposed on port", "http exposure", "unauthenticated"} {
		if strings.Contains(title, needle) {
			return true
		}
	}
	return false
}

func extractTargetContainer(inc *core.Incident) string {
	if inc == nil {
		return ""
	}
	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	isDockerContext := strings.EqualFold(strings.TrimSpace(inc.Source), "docker") ||
		strings.HasPrefix(fpLower, "docker_risk:") ||
		strings.Contains(fpLower, ":docker:")

	var raw map[string]any
	isStructuredJSON := json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil
	if isStructuredJSON {
		for _, k := range []string{"container", "container_name", "docker_container"} {
			if v, ok := raw[k].(string); ok && isSafeContainerName(v) {
				return strings.TrimSpace(v)
			}
		}
		if list, ok := raw["containers"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if isSafeContainerName(v) {
						return strings.TrimSpace(v)
					}
				case map[string]any:
					for _, k := range []string{"container", "container_name", "name"} {
						if s, ok := v[k].(string); ok && isSafeContainerName(s) {
							return strings.TrimSpace(s)
						}
					}
				}
			}
		}
		kindStr, _ := raw["kind"].(string)
		hasDockerRiskKey := false
		for _, rk := range []string{"docker_sock_mounted", "host_root_mounted", "privileged"} {
			if _, exists := raw[rk]; exists {
				hasDockerRiskKey = true
				break
			}
		}
		if strings.EqualFold(strings.TrimSpace(kindStr), "docker") ||
			(hasDockerRiskKey && !strings.EqualFold(strings.TrimSpace(kindStr), "systemd") && raw["unit"] == nil && raw["systemd_unit"] == nil) ||
			isDockerContext {
			for _, k := range []string{"name", "service"} {
				if v, ok := raw[k].(string); ok && isSafeContainerName(v) {
					return strings.TrimSpace(v)
				}
			}
		}
		if list, ok := raw["services"].([]any); ok {
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					kStr, _ := m["kind"].(string)
					if strings.EqualFold(strings.TrimSpace(kStr), "docker") {
						for _, k := range []string{"container", "name", "service"} {
							if s, ok := m[k].(string); ok && isSafeContainerName(s) {
								return strings.TrimSpace(s)
							}
						}
					}
				}
			}
		}
	}

	// Immutable collector fingerprints: service_down:<node>:docker:<name> or docker_risk:<node>:<name>
	if idx := strings.Index(fpLower, ":docker:"); idx >= 0 {
		cand := strings.TrimSpace(fp[idx+len(":docker:"):])
		if isSafeContainerName(cand) {
			return cand
		}
	}
	if strings.HasPrefix(fpLower, "docker_risk:") {
		if parts := strings.SplitN(fp, ":", 3); len(parts) == 3 && isSafeContainerName(parts[2]) {
			return strings.TrimSpace(parts[2])
		}
	}

	if !isStructuredJSON {
		for _, field := range []string{inc.Evidence, inc.Title} {
			if m := reDockerContainerToken.FindStringSubmatch(field); len(m) > 1 && isSafeContainerName(m[1]) {
				return m[1]
			}
		}
	}
	return ""
}

func extractTargetPort(inc *core.Incident) (int, string) {
	if inc == nil {
		return 0, ""
	}
	var raw map[string]any
	isStructuredJSON := json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil
	if isStructuredJSON {
		proto := ""
		for _, pk := range []string{"proto", "protocol"} {
			if s, ok := raw[pk].(string); ok {
				if p := normalizePortProto(s); p != "" {
					proto = p
					break
				}
			}
		}
		for _, k := range []string{"port", "local_port", "exposed_port"} {
			if port := parseValidPort(raw[k]); port > 0 {
				return port, proto
			}
		}
		if list, ok := raw["ports"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case map[string]any:
					pProto := proto
					for _, pk := range []string{"proto", "protocol"} {
						if s, ok := v[pk].(string); ok {
							if np := normalizePortProto(s); np != "" {
								pProto = np
								break
							}
						}
					}
					for _, k := range []string{"port", "local_port", "exposed_port"} {
						if port := parseValidPort(v[k]); port > 0 {
							return port, pProto
						}
					}
				default:
					if port := parseValidPort(v); port > 0 {
						return port, proto
					}
				}
			}
		}
	}

	// Immutable exposure collector fingerprints end in :<port>
	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	for _, prefix := range []string{"open_proxy:", "unauth_redis:", "unauth_docker:", "http_exposure:", "proxy_fanout:", "open_port:", "exposed_port:"} {
		if strings.HasPrefix(fpLower, prefix) {
			if idx := strings.LastIndexByte(fp, ':'); idx >= 0 {
				if port := parseValidPort(fp[idx+1:]); port > 0 {
					return port, ""
				}
			}
		}
	}

	if !isStructuredJSON {
		for _, field := range []string{inc.Evidence, inc.Title} {
			if m := rePortToken.FindStringSubmatch(field); len(m) > 1 {
				if port := parseValidPort(m[1]); port > 0 {
					return port, normalizePortProto(m[2])
				}
			}
			if m := rePortProtoToken.FindStringSubmatch(field); len(m) > 1 {
				if port := parseValidPort(m[1]); port > 0 {
					return port, normalizePortProto(m[2])
				}
			}
		}
	}
	return 0, ""
}

func isSystemdOrServiceEvidence(inc *core.Incident, raw map[string]any) bool {
	if raw != nil {
		if kStr, ok := raw["kind"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(kStr)) {
			case "systemd", "service":
				return true
			case "docker":
				return false
			}
		}
	}
	if inc == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(inc.Source)) {
	case "services", "systemd":
		return true
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	return strings.HasPrefix(fpLower, "service_down:") && !strings.Contains(fpLower, ":docker:")
}

// ExtractServiceUnit extracts and validates a systemd unit name strictly from
// collector-authored incident Evidence JSON, immutable Fingerprint, or non-JSON
// collector evidence/title. Untrusted LLM-authored ProposedPlan is never scanned.
func ExtractServiceUnit(inc *core.Incident) (string, error) {
	if inc == nil {
		return "", errors.New("incident required")
	}
	var raw map[string]any
	isStructuredJSON := json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil
	if isStructuredJSON {
		keys := []string{"unit", "service", "systemd_unit"}
		if isSystemdOrServiceEvidence(inc, raw) {
			keys = append(keys, "name")
		}
		for _, k := range keys {
			if v, ok := raw[k].(string); ok && isSafeUnitName(v) {
				return strings.TrimSpace(v), nil
			}
		}
		if list, ok := raw["services"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if isSafeUnitName(v) {
						return strings.TrimSpace(v), nil
					}
				case map[string]any:
					if kStr, ok := v["kind"].(string); ok && strings.EqualFold(strings.TrimSpace(kStr), "docker") {
						continue
					}
					for _, k := range []string{"unit", "service", "systemd_unit", "name"} {
						if s, ok := v[k].(string); ok && isSafeUnitName(s) {
							return strings.TrimSpace(s), nil
						}
					}
				}
			}
		}
	}

	// Immutable collector fingerprint: service_down:<node>:systemd:<unit>
	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	if idx := strings.Index(fpLower, ":systemd:"); idx >= 0 {
		cand := strings.TrimSpace(fp[idx+len(":systemd:"):])
		if isSafeUnitName(cand) {
			return cand, nil
		}
	}

	if !isStructuredJSON {
		for _, field := range []string{inc.Evidence, inc.Title} {
			if m := reUnitToken.FindStringSubmatch(field); len(m) > 1 && isSafeUnitName(m[1]) {
				return m[1], nil
			}
		}
		title := strings.TrimSpace(inc.Title)
		if isSafeUnitName(title) {
			return title, nil
		}
	}
	return "", fmt.Errorf("no valid systemd unit found in incident %s", inc.ID)
}

func parsePositivePID(v any) int {
	switch n := v.(type) {
	case float64:
		i := int(n)
		if float64(i) == n && i > 1 {
			return i
		}
	case int:
		if n > 1 {
			return n
		}
	case int64:
		if n > 1 {
			return int(n)
		}
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && p > 1 {
			return p
		}
	}
	return 0
}

func extractTargetPID(inc *core.Incident) int {
	if inc == nil {
		return 0
	}
	var raw map[string]any
	isStructuredJSON := json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil
	if isStructuredJSON {
		if pid := parsePositivePID(raw["pid"]); pid > 1 {
			return pid
		}
		if list, ok := raw["pids"].([]any); ok {
			for _, item := range list {
				if pid := parsePositivePID(item); pid > 1 {
					return pid
				}
			}
		}
	}

	// Immutable collector fingerprint: proxy_fanout:<node>:<pid>:<port>
	fp := strings.TrimSpace(inc.Fingerprint)
	if strings.HasPrefix(strings.ToLower(fp), "proxy_fanout:") {
		if parts := strings.SplitN(fp, ":", 4); len(parts) == 4 {
			if p := parsePositivePID(parts[2]); p > 1 {
				return p
			}
		}
	}

	if !isStructuredJSON {
		for _, field := range []string{inc.Evidence, inc.Title} {
			if m := rePIDToken.FindStringSubmatch(field); len(m) > 1 {
				if p, err := strconv.Atoi(m[1]); err == nil && p > 1 {
					return p
				}
			}
		}
	}
	return 0
}

func parseIPCandidate(raw string) string {
	if canonical, _, _, ok := policy.NormalizeBlockTarget(raw); ok {
		return canonical
	}
	return ""
}

func isGlobalHTTPFloodFingerprint(fp string) bool {
	fpLower := strings.ToLower(strings.TrimSpace(fp))
	return strings.HasPrefix(fpLower, "http_flood:") && strings.HasSuffix(fpLower, ":global")
}

func isPerIPHTTPFloodFingerprint(fp string) bool {
	fpLower := strings.ToLower(strings.TrimSpace(fp))
	return strings.HasPrefix(fpLower, "http_flood:") && !strings.HasSuffix(fpLower, ":global")
}

func isSYNFloodFingerprint(fp string) bool {
	fpLower := strings.ToLower(strings.TrimSpace(fp))
	return strings.HasSuffix(fpLower, ":syn_flood") || strings.HasPrefix(fpLower, "syn_flood:")
}

func isListenDropsFingerprint(fp string) bool {
	fpLower := strings.ToLower(strings.TrimSpace(fp))
	return strings.HasSuffix(fpLower, ":listen_drops") || strings.HasPrefix(fpLower, "listen_drops:")
}

func isPerIPAttackFingerprint(fp string) bool {
	fpLower := strings.ToLower(strings.TrimSpace(fp))
	if isGlobalHTTPFloodFingerprint(fpLower) {
		return false
	}
	for _, pfx := range []string{"ssh_brute:", "path_traversal:", "http_brute:", "http_flood:"} {
		if strings.HasPrefix(fpLower, pfx) {
			return true
		}
	}
	return false
}

func extractTargetIP(inc *core.Incident) string {
	return extractTargetIPFiltered(inc, false)
}

func extractBlockableTargetIP(inc *core.Incident) string {
	return extractTargetIPFiltered(inc, true)
}

func extractTargetIPFiltered(inc *core.Incident, skipCDN bool) string {
	if inc == nil {
		return ""
	}
	if isGlobalHTTPFloodFingerprint(inc.Fingerprint) {
		return ""
	}
	accept := func(raw string) string {
		ip := parseIPCandidate(raw)
		if ip == "" {
			return ""
		}
		if skipCDN && policy.IsKnownCDNIP(ip) {
			return ""
		}
		return ip
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		for _, k := range []string{"ip", "source_ip", "remote_ip", "src_ip", "attacker_ip"} {
			if v, ok := raw[k].(string); ok {
				if ip := accept(v); ip != "" {
					return ip
				}
			}
		}
		if list, ok := raw["ips"].([]any); ok {
			for _, item := range list {
				if v, ok := item.(string); ok {
					if ip := accept(v); ip != "" {
						return ip
					}
				}
			}
		}
		if list, ok := raw["top_sources"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if ip := accept(v); ip != "" {
						return ip
					}
				case map[string]any:
					for _, k := range []string{"ip", "source_ip", "remote_ip"} {
						if s, ok := v[k].(string); ok {
							if ip := accept(s); ip != "" {
								return ip
							}
						}
					}
				}
			}
		}
	}

	// Immutable collector fingerprints: <kind>:<node>:<ip>
	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	for _, pfx := range []string{"ssh_brute:", "path_traversal:", "http_brute:", "http_flood:", "id_enum:"} {
		if strings.HasPrefix(fpLower, pfx) {
			if parts := strings.SplitN(fp, ":", 3); len(parts) == 3 {
				if ip := accept(parts[2]); ip != "" {
					return ip
				}
			}
			break
		}
	}
	return ""
}

func mustMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func truncateStr(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if max <= 3 || len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
