package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/core"
	"vigil/internal/execd"
	"vigil/internal/llm"
	"vigil/internal/tools"
)

const maxRemoteEngines = 128

func isExecdDelegatingRegistry(reg core.ToolRegistry) bool {
	_, ok := reg.(*execd.DelegatingRegistry)
	return ok
}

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

func (e *hubRoutingEngine) AssessVulnPatch(ctx context.Context, v core.VulnFinding, affectedCVEs []string, sim *core.VulnPatchSimulation) (*core.VulnPatchPlan, error) {
	eng, err := e.engineForNode(ctx, v.NodeID)
	if err != nil {
		return agent.BuildDeterministicVulnPatchPlan(v, nil, affectedCVEs, sim), nil
	}
	if assessor, ok := eng.(core.VulnPatchAssessor); ok {
		return assessor.AssessVulnPatch(ctx, v, affectedCVEs, sim)
	}
	return agent.BuildDeterministicVulnPatchPlan(v, nil, affectedCVEs, sim), nil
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
			mirrorRemoteActionRecordWithArgs(ctx, e.effectiveActionStore(), nodeID, toolName, args, resp)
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
	if allowAction && isExecdDelegatingRegistry(e.baseTools) && toolName != "confirm_action" && toolName != "undo_action" {
		mirrorRemoteActionRecordWithArgs(ctx, e.effectiveActionStore(), firstNonEmpty(nodeID, firstNonEmpty(e.localNode, "local")), toolName, args, &core.CommandResponse{
			OK:     true,
			Output: res.Content,
		})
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
	if strings.EqualFold(strings.TrimSpace(inc.Source), "threat_hunt") && len(inc.PlannedActions) == 0 {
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

func (e *hubRoutingEngine) verifyDeterministicResolve(ctx context.Context, inc *core.Incident, req core.CommandRequest) (bool, string) {
	if e == nil || inc == nil || e.baseTools == nil {
		return true, ""
	}
	params := req.Params
	strParam := func(key string) string {
		if params == nil {
			return ""
		}
		if s, ok := params[key].(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	op := strings.ToLower(strParam("op"))

	var verifyTool string
	var verifyArgs map[string]any

	switch req.Action {
	case "systemd_action":
		unit := strParam("unit")
		if unit == "" {
			return true, ""
		}
		verifyTool = "list_services"
		verifyArgs = map[string]any{"include_inactive": true, "filter": unit}
	case "docker_action":
		ctr := strParam("container")
		if ctr == "" {
			return true, ""
		}
		verifyTool = "list_services"
		verifyArgs = map[string]any{"include_inactive": true, "filter": ctr}
	case "firewall_action":
		verifyTool = "firewall_status"
		verifyArgs = map[string]any{}
	case "crowdsec_ban":
		if _, ok := e.baseTools.Get("crowdsec_status"); ok {
			verifyTool = "crowdsec_status"
			verifyArgs = map[string]any{}
		} else {
			verifyTool = "firewall_status"
			verifyArgs = map[string]any{}
		}
	case "clean_cache":
		verifyTool = "get_survival"
		verifyArgs = map[string]any{}
	default:
		return true, ""
	}

	if _, exists := e.baseTools.Get(verifyTool); !exists {
		return true, ""
	}

	vCtx, cancel := context.WithTimeout(tools.WithFreshCollect(ctx), 20*time.Second)
	defer cancel()
	out, vErr := e.ExecTool(vCtx, inc.NodeID, verifyTool, verifyArgs, false)

	now := time.Now().UTC()
	saveVerifyStep := func(ok bool, detail string) {
		if e.store == nil {
			return
		}
		reasoning := fmt.Sprintf("deterministic PhaseVerify via %s (ok=%v)", verifyTool, ok)
		if detail != "" {
			reasoning += ": " + detail
		}
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = e.store.SaveAgentStep(sCtx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    2,
			Phase:      core.PhaseVerify,
			ToolName:   verifyTool,
			ToolArgs:   mustMarshalJSON(verifyArgs),
			ToolOutput: truncateStr(firstNonEmpty(out, errString(vErr)), 2048),
			Reasoning:  reasoning,
			CreatedAt:  now,
		})
		sCancel()
	}

	if vErr != nil {
		errLower := strings.ToLower(vErr.Error())
		if strings.Contains(errLower, "collector unavailable") || strings.Contains(errLower, "no firewall tool") {
			return true, ""
		}
		saveVerifyStep(false, vErr.Error())
		return false, fmt.Sprintf("%s error: %v", verifyTool, vErr)
	}

	switch req.Action {
	case "systemd_action", "docker_action":
		targetName := strParam("unit")
		if req.Action == "docker_action" {
			targetName = strParam("container")
		}
		normTarget := strings.ToLower(strings.TrimSuffix(targetName, ".service"))
		var svcs []core.ServiceStatus
		var env struct {
			Services []core.ServiceStatus `json:"services"`
		}
		if json.Unmarshal([]byte(out), &env) == nil && env.Services != nil {
			svcs = env.Services
		} else {
			_ = json.Unmarshal([]byte(out), &svcs)
		}
		found := false
		for _, sv := range svcs {
			normName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sv.Name), ".service"))
			if normName != normTarget && !strings.EqualFold(strings.TrimSpace(sv.Name), targetName) {
				continue
			}
			found = true
			wantActive := op == "restart" || op == "start" || op == ""
			wantStopped := op == "stop" || op == "disable"
			if wantActive && !sv.Active {
				reason := fmt.Sprintf("%s is not active after %s (state=%s)", sv.Name, op, firstNonEmpty(sv.State, "inactive"))
				saveVerifyStep(false, reason)
				return false, reason
			}
			if wantStopped && sv.Active {
				reason := fmt.Sprintf("%s is still active after %s (state=%s)", sv.Name, op, firstNonEmpty(sv.State, "active"))
				saveVerifyStep(false, reason)
				return false, reason
			}
			break
		}
		if len(svcs) == 0 || !found {
			reason := fmt.Sprintf("target %s missing from %s verification snapshot", targetName, verifyTool)
			saveVerifyStep(false, reason)
			return false, reason
		}
		saveVerifyStep(true, "service state confirmed")
		return true, ""

	case "firewall_action":
		if strings.Contains(strings.ToLower(out), "no firewall tool") {
			saveVerifyStep(true, "firewall CLI unavailable; verification skipped")
			return true, ""
		}
		trimmed := strings.TrimSpace(out)
		if op == "block_ip" || op == "close_port" {
			if trimmed == "" {
				reason := fmt.Sprintf("empty %s output; cannot confirm %s", verifyTool, op)
				saveVerifyStep(false, reason)
				return false, reason
			}
			if op == "block_ip" {
				ip := strParam("ip")
				bareIP := strings.TrimSuffix(strings.TrimSuffix(ip, "/32"), "/128")
				if ip != "" && !strings.Contains(out, ip) && !strings.Contains(out, bareIP) {
					reason := fmt.Sprintf("blocked target %s missing from %s output", ip, verifyTool)
					saveVerifyStep(false, reason)
					return false, reason
				}
			} else if op == "close_port" {
				port := parseValidPort(params["port"])
				if port > 0 && !strings.Contains(out, fmt.Sprintf("%d", port)) {
					reason := fmt.Sprintf("closed port %d missing from %s output", port, verifyTool)
					saveVerifyStep(false, reason)
					return false, reason
				}
			}
		}
		saveVerifyStep(true, "firewall rule confirmed")
		return true, ""

	case "crowdsec_ban":
		ip := strParam("ip")
		bareIP := strings.TrimSuffix(strings.TrimSuffix(ip, "/32"), "/128")
		if verifyTool == "firewall_status" && strings.Contains(strings.ToLower(out), "no firewall tool") {
			saveVerifyStep(true, "firewall CLI unavailable; verification skipped")
			return true, ""
		}
		if strings.TrimSpace(out) == "" {
			reason := fmt.Sprintf("empty %s output; cannot verify ban", verifyTool)
			saveVerifyStep(false, reason)
			return false, reason
		}
		if ip != "" && !strings.Contains(out, ip) && !strings.Contains(out, bareIP) {
			reason := fmt.Sprintf("banned target %s missing from %s output", ip, verifyTool)
			saveVerifyStep(false, reason)
			return false, reason
		}
		saveVerifyStep(true, "ban verified")
		return true, ""

	default:
		saveVerifyStep(true, "post-action health snapshot recorded")
		return true, ""
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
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
	mirrorRemoteActionRecordWithArgs(ctx, e.effectiveActionStore(), inc.NodeID, req.Action, req.Params, resp)
	if ok, verifyReason := e.verifyDeterministicResolve(ctx, inc, req); !ok {
		revertOpen()
		inc.Summary = appendSummaryTag(inc.Summary, fmt.Sprintf("[verification failed: %s]", verifyReason))
		inc.UpdatedAt = time.Now().UTC()
		if e.store != nil {
			vCtx, vCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = saveIncidentTriage(vCtx, e.store, inc)
			vCancel()
		}
		if e.bus != nil {
			e.bus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
		return inc, fmt.Errorf("verification failed on %s: %s", inc.NodeID, verifyReason)
	}
	inc.Status = nextStatus
	inc.UpdatedAt = time.Now().UTC()
	if e.store != nil {
		_ = e.store.UpdateIncidentStatus(ctx, inc.ID, nextStatus)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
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
	if isExecdDelegatingRegistry(e.baseTools) && req.Action != "confirm_action" && req.Action != "undo_action" {
		mirrorRemoteActionRecordWithArgs(ctx, e.effectiveActionStore(), firstNonEmpty(inc.NodeID, firstNonEmpty(e.localNode, "local")), req.Action, req.Params, &core.CommandResponse{
			OK:     true,
			Output: res.Content,
		})
	}
	if ok, verifyReason := e.verifyDeterministicResolve(ctx, inc, req); !ok {
		revertOpen()
		inc.Summary = appendSummaryTag(inc.Summary, fmt.Sprintf("[verification failed: %s]", verifyReason))
		inc.UpdatedAt = time.Now().UTC()
		if e.store != nil {
			vCtx, vCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = saveIncidentTriage(vCtx, e.store, inc)
			vCancel()
		}
		if e.bus != nil {
			e.bus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
		return inc, fmt.Errorf("verification failed on %s: %s", firstNonEmpty(inc.NodeID, e.localNode), verifyReason)
	}
	inc.Status = nextStatus
	inc.UpdatedAt = time.Now().UTC()
	if e.store != nil {
		_ = e.store.UpdateIncidentStatus(ctx, inc.ID, nextStatus)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	e.notifyResolved(inc)
	return inc, nil
}
