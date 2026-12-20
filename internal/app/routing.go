package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/cloud"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/telegram"
)

// deadmanNotifyStore wraps core.Store solely for policy.Journal so newly armed
// Dead-Man's Switch actions trigger a Telegram confirmation card.
type deadmanNotifyStore struct {
	core.Store
	mu     sync.RWMutex
	notify func(ctx context.Context, rec *core.ActionRecord)
}

func (d *deadmanNotifyStore) setNotifier(fn func(ctx context.Context, rec *core.ActionRecord)) {
	d.mu.Lock()
	d.notify = fn
	d.mu.Unlock()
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
			go fn(context.Background(), &cp)
		}
	}
	return nil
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

func (n *lazyNotifier) notifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyTamperAlert(ctx, nodeID, title, summary)
}

// hubRoutingEngine ensures ExecuteResolve targeting a remote node on the hub
// dispatches signed commands to that node via hub.Server.DispatchCommand rather
// than mutating the hub host locally.
type hubRoutingEngine struct {
	inner     core.AgentEngine
	localNode string
	hub       *hub.Server
	store     core.Store
	bus       core.EventBus
}

func (e *hubRoutingEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	return e.inner.TriageIncident(ctx, inc)
}
func (e *hubRoutingEngine) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	return e.inner.RunThreatHunt(ctx, nodeID)
}
func (e *hubRoutingEngine) AssessVulns(ctx context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	return e.inner.AssessVulns(ctx, nodeID, vulns)
}
func (e *hubRoutingEngine) AskChat(ctx context.Context, nodeID, prompt string) (string, error) {
	return e.inner.AskChat(ctx, nodeID, prompt)
}
func (e *hubRoutingEngine) CancelAll()            { e.inner.CancelAll() }
func (e *hubRoutingEngine) SetPaused(paused bool) { e.inner.SetPaused(paused) }
func (e *hubRoutingEngine) IsPaused() bool        { return e.inner.IsPaused() }

func (e *hubRoutingEngine) ExecuteResolve(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	if e.hub == nil || inc == nil || inc.NodeID == "" || inc.NodeID == e.localNode {
		return e.inner.ExecuteResolve(ctx, inc, approvedAction)
	}
	if e.IsPaused() {
		return inc, agent.ErrPaused
	}

	req, nextStatus, err := BuildRemoteActionRequest(inc, approvedAction)
	if err != nil {
		return inc, err
	}
	resp, err := e.hub.DispatchCommand(ctx, inc.NodeID, req)
	if err != nil {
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
		return inc, fmt.Errorf("remote %s on %s failed: %s", req.Action, inc.NodeID, resp.Error)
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
	return inc, nil
}

func (a *App) isRemoteNode(nodeID string) bool {
	return a.hubSrv != nil && nodeID != "" && nodeID != a.localNodeName()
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
		return resp.Output, nil
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	res := a.sub.Registry.Execute(ctx, core.ToolCall{
		ID:        newIncidentID(),
		Name:      toolName,
		Arguments: string(raw),
	}, true)
	if res.IsError {
		return res.Content, errors.New(res.Content)
	}
	return res.Content, nil
}

func (a *App) undoActionByID(ctx context.Context, actionID string) (string, error) {
	if a.sub.Store != nil && a.hubSrv != nil {
		if rec, err := a.sub.Store.GetAction(ctx, actionID); err == nil && rec != nil && a.isRemoteNode(rec.NodeID) {
			out, err := a.execActionTool(ctx, rec.NodeID, "undo_action", map[string]any{"action_id": actionID})
			if err != nil {
				return out, err
			}
			return fmt.Sprintf("Reverted %s on remote node %s (%s %s)", rec.ID, rec.NodeID, rec.ActionType, rec.Target), nil
		}
	}
	rec, err := a.sub.Journal.UndoAction(ctx, actionID)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target), nil
}

func (a *App) resolveNodeInfo(ctx context.Context, nodeID string) core.NodeInfo {
	if nodeID != "" && a.sub.Store != nil {
		if n, err := a.sub.Store.GetNode(ctx, nodeID); err == nil && n != nil {
			return *n
		}
	}
	a.cfgMu.RLock()
	c := *a.cfg
	a.cfgMu.RUnlock()
	return core.NodeInfo{
		ID:              nodeID,
		Name:            c.NodeName,
		CloudProvider:   c.Cloud.Provider,
		CloudInstanceID: c.Cloud.InstanceID,
	}
}

func (a *App) cloudForNode(node core.NodeInfo) core.CloudController {
	prov := strings.ToLower(strings.TrimSpace(node.CloudProvider))
	if prov != "" && prov != "none" && prov != "noop" {
		a.cfgMu.RLock()
		nodeCloudCfg := a.cfg.Cloud
		a.cfgMu.RUnlock()
		nodeCloudCfg.Provider = prov
		if strings.TrimSpace(node.CloudInstanceID) != "" {
			nodeCloudCfg.InstanceID = strings.TrimSpace(node.CloudInstanceID)
		}
		return cloud.New(nodeCloudCfg)
	}
	return a.cloudCtrl
}

// BuildRemoteActionRequest maps a recommended incident action into a typed
// Hub->Node CommandRequest (using the "op" parameter key) and resulting status.
func BuildRemoteActionRequest(inc *core.Incident, action core.RecommendedAction) (core.CommandRequest, string, error) {
	req := core.CommandRequest{
		ID:         newIncidentID(),
		NodeID:     inc.NodeID,
		IncidentID: inc.ID,
	}
	switch action {
	case core.ActionDisableService:
		unit, err := ExtractServiceUnit(inc)
		if err != nil {
			return req, "", err
		}
		req.Action = "systemd_action"
		req.Params = map[string]any{"op": "disable", "unit": unit, "incident_id": inc.ID}
		return req, core.IncidentStatusResolved, nil
	case core.ActionFreeze:
		pid := extractTargetPID(inc)
		if pid <= 1 {
			return req, "", fmt.Errorf("cannot freeze on node %s: no valid PID found in incident %s", inc.NodeID, inc.ID)
		}
		req.Action = "freeze_process"
		req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
		return req, core.IncidentStatusContained, nil
	case core.ActionContain:
		if ip := extractTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if pid := extractTargetPID(inc); pid > 1 {
			req.Action = "freeze_process"
			req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "stop", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		return req, "", fmt.Errorf("cannot contain on node %s: no target IP, PID, or systemd unit found in incident %s", inc.NodeID, inc.ID)
	case core.ActionResolve:
		if unit, err := ExtractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "restart", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if ip := extractTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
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
	reUnitToken = regexp.MustCompile(`(?i)\b([a-zA-Z0-9@_.-]+\.(?:service|socket|timer))\b`)
	reSafeUnit  = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]+$`)
	rePIDToken  = regexp.MustCompile(`(?i)\bpid[:=\s]+(\d+)\b`)
)

func isSafeUnitName(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.HasPrefix(s, "-") && len(s) <= 128 && reSafeUnit.MatchString(s)
}

// ExtractServiceUnit extracts and validates a systemd unit name from incident
// JSON evidence, proposed plan, or title.
func ExtractServiceUnit(inc *core.Incident) (string, error) {
	if inc == nil {
		return "", errors.New("incident required")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		for _, k := range []string{"unit", "service", "systemd_unit", "name"} {
			if v, ok := raw[k].(string); ok && isSafeUnitName(v) {
				return strings.TrimSpace(v), nil
			}
		}
	}
	for _, field := range []string{inc.ProposedPlan, inc.Evidence, inc.Title} {
		if m := reUnitToken.FindStringSubmatch(field); len(m) > 1 && isSafeUnitName(m[1]) {
			return m[1], nil
		}
	}
	title := strings.TrimSpace(inc.Title)
	if isSafeUnitName(title) {
		return title, nil
	}
	return "", fmt.Errorf("no valid systemd unit found in incident %s", inc.ID)
}

func extractTargetPID(inc *core.Incident) int {
	if inc == nil {
		return 0
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		switch v := raw["pid"].(type) {
		case float64:
			if v > 1 {
				return int(v)
			}
		case string:
			if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p > 1 {
				return p
			}
		}
	}
	for _, field := range []string{inc.Evidence, inc.ProposedPlan, inc.Title} {
		if m := rePIDToken.FindStringSubmatch(field); len(m) > 1 {
			if p, err := strconv.Atoi(m[1]); err == nil && p > 1 {
				return p
			}
		}
	}
	return 0
}

func extractTargetIP(inc *core.Incident) string {
	if inc == nil {
		return ""
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		for _, k := range []string{"ip", "remote_ip", "src_ip", "attacker_ip"} {
			if v, ok := raw[k].(string); ok {
				if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
					return addr.String()
				}
			}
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
