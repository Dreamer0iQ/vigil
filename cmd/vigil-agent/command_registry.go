package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/tools"
)

// agentCommandRegistry wraps the node's ToolRegistry (either local or backed by
// execd.DelegatingRegistry) to handle signed Hub control commands: run_tool,
// work, confirm_action, undo_action, scan, and vuln_scan.
type agentCommandRegistry struct {
	inner      core.ToolRegistry
	services   *collector.ServicesCollector
	journal    *policy.Journal
	onScan     func(context.Context) (int, error)
	onVulnScan func(context.Context) ([]core.VulnFinding, bool, error)
}

var _ core.ToolRegistry = (*agentCommandRegistry)(nil)

func newAgentCommandRegistry(inner core.ToolRegistry, services *collector.ServicesCollector, journal *policy.Journal) *agentCommandRegistry {
	return &agentCommandRegistry{
		inner:    inner,
		services: services,
		journal:  journal,
	}
}

func (r *agentCommandRegistry) SetScanHandlers(
	onScan func(context.Context) (int, error),
	onVulnScan func(context.Context) ([]core.VulnFinding, bool, error),
) {
	if r == nil {
		return
	}
	r.onScan = onScan
	r.onVulnScan = onVulnScan
}

func (r *agentCommandRegistry) Register(t core.Tool) {
	if r.inner != nil {
		r.inner.Register(t)
	}
}

type agentControlTool struct {
	spec core.ToolSpec
}

func (t *agentControlTool) Spec() core.ToolSpec { return t.spec }
func (t *agentControlTool) Execute(_ context.Context, _ json.RawMessage) (string, error) {
	return "", fmt.Errorf("control command %q must be invoked via agentCommandRegistry.Execute", t.spec.Name)
}

func (r *agentCommandRegistry) Get(name string) (core.Tool, bool) {
	switch name {
	case "run_tool":
		return &agentControlTool{spec: core.ToolSpec{Name: "run_tool", Mode: core.ToolModeAction}}, true
	case "work":
		return &agentControlTool{spec: core.ToolSpec{Name: "work", Mode: core.ToolModeAction}}, true
	case "confirm_action":
		return &agentControlTool{spec: core.ToolSpec{Name: "confirm_action", Mode: core.ToolModeAction}}, true
	case "undo_action":
		return &agentControlTool{spec: core.ToolSpec{Name: "undo_action", Mode: core.ToolModeAction}}, true
	case "scan":
		return &agentControlTool{spec: core.ToolSpec{Name: "scan", Mode: core.ToolModeReadOnly}}, true
	case "vuln_scan":
		return &agentControlTool{spec: core.ToolSpec{Name: "vuln_scan", Mode: core.ToolModeReadOnly}}, true
	}
	if r.inner == nil {
		return nil, false
	}
	return r.inner.Get(name)
}

func (r *agentCommandRegistry) List(mode core.ToolMode) []core.ToolSpec {
	if r.inner == nil {
		return nil
	}
	return r.inner.List(mode)
}

func (r *agentCommandRegistry) ListAll() []core.ToolSpec {
	if r.inner == nil {
		return nil
	}
	return r.inner.ListAll()
}

type runToolReq struct {
	Tool         string          `json:"tool"`
	Args         json.RawMessage `json:"args"`
	AllowAction  bool            `json:"allow_action"`
	ScrubCmdline bool            `json:"scrub_cmdline"`
	FreshCollect bool            `json:"fresh_collect"`
}

type workReq struct {
	Mode        string `json:"mode"`
	DurationSec int    `json:"duration_sec"`
	Minutes     int    `json:"minutes"`
}

type actionIDReq struct {
	ActionID string `json:"action_id"`
	ID       string `json:"id"`
}

func (r *agentCommandRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	switch call.Name {
	case "run_tool":
		if r.inner == nil {
			return errResult(call, start, "error: agent tool registry not configured")
		}
		var req runToolReq
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return errResult(call, start, fmt.Sprintf("error: invalid run_tool arguments: %v", err))
		}
		toolName := strings.TrimSpace(req.Tool)
		if toolName == "" || toolName == "run_tool" || toolName == "work" || toolName == "confirm_action" {
			return errResult(call, start, fmt.Sprintf("error: invalid run_tool target %q", toolName))
		}
		argsStr := strings.TrimSpace(string(req.Args))
		if argsStr == "" || argsStr == "null" {
			argsStr = "{}"
		}
		effectiveAllow := allowAction && req.AllowAction
		execCtx := ctx
		if req.ScrubCmdline {
			execCtx = tools.WithScrubCmdline(execCtx)
		}
		if req.FreshCollect {
			execCtx = tools.WithFreshCollect(execCtx)
		}
		if toolName == "undo_action" && !effectiveAllow {
			return errResult(call, start, `error: action "undo_action" denied in read-only mode`)
		}
		return r.inner.Execute(execCtx, core.ToolCall{
			ID:        call.ID,
			Name:      toolName,
			Arguments: argsStr,
		}, effectiveAllow)

	case "work":
		var req workReq
		if strings.TrimSpace(call.Arguments) != "" {
			if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
				return errResult(call, start, fmt.Sprintf("error: invalid work arguments: %v", err))
			}
		}
		if r.services == nil {
			return errResult(call, start, "error: services collector unavailable")
		}
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		if mode == "clear" || mode == "done" || mode == "off" || mode == "end" || mode == "normal" {
			r.services.ClearDeployWindow()
			return okResult(call, start, map[string]any{"phase": string(r.services.Phase()), "cleared": true})
		}
		dur := 30 * time.Minute
		if req.DurationSec > 0 {
			dur = time.Duration(req.DurationSec) * time.Second
		} else if req.Minutes > 0 {
			dur = time.Duration(req.Minutes) * time.Minute
		}
		if dur > 4*time.Hour {
			dur = 4 * time.Hour
		}
		r.services.SetDeployWindow(dur, "hub remote work window")
		return okResult(call, start, map[string]any{"phase": string(r.services.Phase()), "duration_sec": int(dur.Seconds())})

	case "confirm_action":
		if !allowAction {
			return errResult(call, start, `error: action "confirm_action" denied in read-only mode`)
		}
		if r.inner != nil {
			if _, ok := r.inner.Get("confirm_action"); ok {
				return r.inner.Execute(ctx, call, true)
			}
		}
		var req actionIDReq
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return errResult(call, start, fmt.Sprintf("error: invalid confirm_action arguments: %v", err))
		}
		id := strings.TrimSpace(req.ActionID)
		if id == "" {
			id = strings.TrimSpace(req.ID)
		}
		if id == "" {
			return errResult(call, start, "error: action_id required")
		}
		if r.journal == nil {
			return errResult(call, start, "error: action journal unavailable")
		}
		if err := r.journal.ConfirmAction(ctx, id); err != nil {
			return errResult(call, start, fmt.Sprintf("error: confirm action %s: %v", id, err))
		}
		return okResult(call, start, map[string]any{"action_id": id, "status": "confirmed"})

	case "undo_action":
		if !allowAction {
			return errResult(call, start, `error: action "undo_action" denied in read-only mode`)
		}
		if r.inner != nil {
			if _, ok := r.inner.Get("undo_action"); ok {
				return r.inner.Execute(ctx, call, true)
			}
		}
		var req actionIDReq
		if err := json.Unmarshal([]byte(call.Arguments), &req); err != nil {
			return errResult(call, start, fmt.Sprintf("error: invalid undo_action arguments: %v", err))
		}
		id := strings.TrimSpace(req.ActionID)
		if id == "" {
			id = strings.TrimSpace(req.ID)
		}
		if id == "" || r.journal == nil {
			return errResult(call, start, "error: action_id and journal required")
		}
		rec, err := r.journal.UndoAction(ctx, id)
		if err != nil {
			return errResult(call, start, fmt.Sprintf("error: undo action %s: %v", id, err))
		}
		return okResult(call, start, map[string]any{
			"action_id":     rec.ID,
			"status":        rec.Status,
			"reverted":      true,
			"action_record": rec,
		})

	case "scan":
		if r.onScan == nil {
			return errResult(call, start, "error: scan handler not configured")
		}
		count, err := r.onScan(ctx)
		if err != nil {
			return errResult(call, start, fmt.Sprintf("error: scan failed: %v", err))
		}
		return okResult(call, start, map[string]any{"signals": count})

	case "vuln_scan":
		if r.onVulnScan == nil {
			return errResult(call, start, "error: vuln_scan handler not configured")
		}
		vulns, complete, err := r.onVulnScan(ctx)
		if err != nil {
			return errResult(call, start, fmt.Sprintf("error: vuln_scan failed: %v", err))
		}
		return okResult(call, start, map[string]any{"vulns": vulns, "complete": complete, "count": len(vulns)})
	}

	if r.inner == nil {
		return errResult(call, start, fmt.Sprintf("error: unknown tool %q", call.Name))
	}
	return r.inner.Execute(ctx, call, allowAction)
}

func errResult(call core.ToolCall, start time.Time, msg string) core.ToolResult {
	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    msg,
		IsError:    true,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func okResult(call core.ToolCall, start time.Time, payload any) core.ToolResult {
	b, _ := json.Marshal(payload)
	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    string(b),
		IsError:    false,
		DurationMS: time.Since(start).Milliseconds(),
	}
}
