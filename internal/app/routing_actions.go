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
	"time"

	"vigil/internal/agent"
	"vigil/internal/cloud"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/tools"
)

func (a *App) remoteHub() core.HubDispatcher {
	if a == nil {
		return nil
	}
	if a.remoteDisp != nil {
		return a.remoteDisp
	}
	if a.hubSrv != nil {
		return a.hubSrv
	}
	return nil
}

func (a *App) isRemoteNode(nodeID string) bool {
	return a.remoteHub() != nil && nodeID != "" && nodeID != a.localNodeName()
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
		disp := a.remoteHub()
		req := core.CommandRequest{
			ID:     newIncidentID(),
			NodeID: nodeID,
			Action: toolName,
			Params: args,
		}
		if toolName == "patch_package" || toolName == "clean_cache" {
			req.TimeoutSec = 180
		}
		resp, err := disp.DispatchCommand(ctx, nodeID, req)
		if err != nil {
			return "", fmt.Errorf("remote %s on %s: %w", toolName, nodeID, err)
		}
		if !resp.OK {
			return resp.Output, fmt.Errorf("remote %s on %s failed: %s", toolName, nodeID, resp.Error)
		}
		if toolName != "confirm_action" && toolName != "undo_action" {
			mirrorRemoteActionRecordWithArgs(ctx, a.actionStore(), nodeID, toolName, args, resp)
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
	if a.sub != nil && a.sub.Store != nil {
		if rec, err := a.sub.Store.GetAction(ctx, actionID); err == nil && rec != nil {
			if rec.ActionType == "autonomous_cloud_lock" || rec.ActionType == "cloud_firewall_lock" {
				if rec.Status != core.ActionStatusApplied {
					return fmt.Errorf("cannot confirm cloud lock %s with status %q", rec.ID, rec.Status)
				}
				return a.sub.Store.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed)
			}
			if a.hubSrv != nil && a.isRemoteNode(rec.NodeID) {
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
	if a.sub != nil && a.sub.Store != nil {
		if rec, err := a.sub.Store.GetAction(ctx, actionID); err == nil && rec != nil {
			if rec.ActionType == "autonomous_cloud_lock" || rec.ActionType == "cloud_firewall_lock" {
				if rec.Status != core.ActionStatusApplied {
					return "", fmt.Errorf("cannot undo %s action %s with status %q", rec.ActionType, rec.ID, rec.Status)
				}
				if rec.UndoExpiresAt != nil && time.Now().UTC().After(*rec.UndoExpiresAt) {
					return "", fmt.Errorf("undo window expired at %s", rec.UndoExpiresAt.Format(time.RFC3339))
				}
				n, isLocal := a.resolveNodeInfoScoped(ctx, rec.NodeID)
				ctrl := a.cloudForNodeScoped(n, isLocal)
				unlocker, ok := ctrl.(cloudLockUnlocker)
				if !ok {
					return "", fmt.Errorf("cloud lock %s on %s is not reversible for provider %q", rec.ID, rec.NodeID, ctrl.ProviderName())
				}
				instID := firstNonEmpty(n.CloudInstanceID, rec.Target)
				if err := unlocker.FirewallUnlock(ctx, instID, rec.SnapshotJSON); err != nil {
					return "", fmt.Errorf("cloud firewall unlock on %s: %w", rec.NodeID, err)
				}
				if err := a.sub.Store.UpdateActionStatus(ctx, actionID, core.ActionStatusUndone); err != nil {
					slog.Warn("unlocked cloud firewall but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
					return "", err
				}
				return fmt.Sprintf("Unlocked cloud firewall on node %s (instance %s)", firstNonEmpty(n.Name, rec.NodeID), instID), nil
			}
			if a.hubSrv != nil && a.isRemoteNode(rec.NodeID) {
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

type cloudLockUnlocker interface {
	FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error
}

type boundUnlockableCloudController struct {
	*boundCloudController
	unlocker cloudLockUnlocker
}

func (b *boundUnlockableCloudController) FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error {
	return b.unlocker.FirewallUnlock(ctx, firstNonEmpty(strings.TrimSpace(instanceID), b.instanceID), snapshotJSON)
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
			bc := &boundCloudController{
				CloudController: ctrl,
				provider:        prov,
				instanceID:      boundID,
			}
			if u, ok := ctrl.(cloudLockUnlocker); ok {
				return &boundUnlockableCloudController{
					boundCloudController: bc,
					unlocker:             u,
				}
			}
			return bc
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

func parsePortTargetWithProto(raw string, params map[string]any) (int, string) {
	proto := ""
	port := 0
	if params != nil {
		for _, pk := range []string{"proto", "protocol"} {
			if s, ok := params[pk].(string); ok {
				if np := normalizePortProto(s); np != "" {
					proto = np
					break
				}
			}
		}
		for _, k := range []string{"port", "local_port", "exposed_port"} {
			if p := parseValidPort(params[k]); p > 0 {
				port = p
				break
			}
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		if m := rePortProtoToken.FindStringSubmatch(trimmed); len(m) > 2 {
			if port == 0 {
				port = parseValidPort(m[1])
			}
			if proto == "" {
				proto = normalizePortProto(m[2])
			}
		} else if strings.HasSuffix(strings.ToLower(trimmed), "/both") {
			base := strings.TrimSpace(trimmed[:len(trimmed)-5])
			if port == 0 {
				port = parseValidPort(base)
			}
			if proto == "" {
				proto = "both"
			}
		} else if port == 0 {
			port = parseValidPort(trimmed)
		}
	}
	return port, proto
}

func buildPlannedActionCommandRequest(inc *core.Incident, req core.CommandRequest, approvedAction core.RecommendedAction) (core.CommandRequest, string, bool, error) {
	if inc == nil || len(inc.PlannedActions) == 0 {
		return req, "", false, nil
	}
	if len(inc.PlannedActions) > 1 {
		return req, "", true, fmt.Errorf("cannot execute multi-step plan (%d planned actions) for incident %s without full LLM orchestration", len(inc.PlannedActions), inc.ID)
	}
	if approvedAction == core.ActionManual || approvedAction == core.ActionNone || approvedAction == core.ActionCloudKill {
		return req, "", true, fmt.Errorf("cannot execute approved action %q for incident %s via PlannedActions", approvedAction, inc.ID)
	}

	pa := inc.PlannedActions[0]
	tool := strings.ToLower(strings.TrimSpace(pa.Tool))
	op := strings.ToLower(strings.TrimSpace(pa.Op))
	if op == "" && pa.Params != nil {
		if s, ok := pa.Params["op"].(string); ok {
			op = strings.ToLower(strings.TrimSpace(s))
		}
	}
	paramStr := func(keys ...string) string {
		if pa.Params == nil {
			return ""
		}
		for _, k := range keys {
			if v, ok := pa.Params[k]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}

	switch tool {
	case "systemd_action":
		unit := strings.TrimSpace(firstNonEmpty(pa.Target, paramStr("unit", "service", "systemd_unit", "name")))
		if !isSafeUnitName(unit) {
			return req, "", true, fmt.Errorf("invalid systemd unit %q in PlannedActions[0] for incident %s", unit, inc.ID)
		}
		if op == "" {
			switch approvedAction {
			case core.ActionDisableService:
				op = "disable"
			case core.ActionContain:
				op = "stop"
			default:
				op = "restart"
			}
		}
		allowed := false
		switch approvedAction {
		case core.ActionDisableService:
			allowed = op == "disable" || op == "stop"
		case core.ActionContain:
			allowed = op == "stop" || op == "disable"
		case core.ActionResolve:
			allowed = op == "restart" || op == "start" || op == "stop" || op == "disable"
		}
		if !allowed {
			return req, "", true, fmt.Errorf("systemd_action op %q not permitted for approved action %q in incident %s", op, approvedAction, inc.ID)
		}
		nextStatus := core.IncidentStatusResolved
		if op == "stop" || op == "disable" || approvedAction == core.ActionContain || approvedAction == core.ActionDisableService {
			nextStatus = core.IncidentStatusContained
		}
		req.Action = "systemd_action"
		req.Params = map[string]any{"op": op, "unit": unit, "incident_id": inc.ID}
		return req, nextStatus, true, nil

	case "docker_action":
		ctr := strings.TrimSpace(firstNonEmpty(pa.Target, paramStr("container", "container_name", "name")))
		if !isSafeContainerName(ctr) {
			return req, "", true, fmt.Errorf("invalid docker container %q in PlannedActions[0] for incident %s", ctr, inc.ID)
		}
		if op == "" {
			if approvedAction == core.ActionDisableService || approvedAction == core.ActionContain {
				op = "stop"
			} else {
				op = "restart"
			}
		}
		allowed := false
		switch approvedAction {
		case core.ActionDisableService, core.ActionContain:
			allowed = op == "stop"
		case core.ActionResolve:
			allowed = op == "restart" || op == "start" || op == "stop"
		}
		if !allowed {
			return req, "", true, fmt.Errorf("docker_action op %q not permitted for approved action %q in incident %s", op, approvedAction, inc.ID)
		}
		nextStatus := core.IncidentStatusResolved
		if op == "stop" || approvedAction == core.ActionContain || approvedAction == core.ActionDisableService {
			nextStatus = core.IncidentStatusContained
		}
		req.Action = "docker_action"
		req.Params = map[string]any{"op": op, "container": ctr, "incident_id": inc.ID}
		return req, nextStatus, true, nil

	case "firewall_action":
		if approvedAction != core.ActionContain && approvedAction != core.ActionResolve {
			return req, "", true, fmt.Errorf("firewall_action not permitted for approved action %q in incident %s", approvedAction, inc.ID)
		}
		nextStatus := core.IncidentStatusContained
		if approvedAction == core.ActionResolve {
			nextStatus = core.IncidentStatusResolved
		}
		if op == "" {
			ipRaw := firstNonEmpty(pa.Target, paramStr("ip", "source_ip", "remote_ip"))
			if parseIPCandidate(ipRaw) != "" {
				op = "block_ip"
			} else if port, _ := parsePortTargetWithProto(pa.Target, pa.Params); port > 0 {
				op = "close_port"
			}
		}
		switch op {
		case "block_ip":
			rawIP := firstNonEmpty(pa.Target, paramStr("ip", "source_ip", "remote_ip"))
			ip := parseIPCandidate(rawIP)
			if ip == "" || policy.IsKnownCDNIP(ip) {
				return req, "", true, fmt.Errorf("invalid or protected IP %q in PlannedActions[0] for incident %s", rawIP, inc.ID)
			}
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, nextStatus, true, nil
		case "close_port":
			port, proto := parsePortTargetWithProto(pa.Target, pa.Params)
			if port <= 0 || port > 65535 {
				return req, "", true, fmt.Errorf("invalid port target %q in PlannedActions[0] for incident %s", pa.Target, inc.ID)
			}
			req.Action = "firewall_action"
			req.Params = closePortParams(port, proto, inc.ID)
			return req, nextStatus, true, nil
		default:
			return req, "", true, fmt.Errorf("unsupported firewall_action op %q in PlannedActions[0] for incident %s", op, inc.ID)
		}

	case "crowdsec_ban":
		if approvedAction != core.ActionContain && approvedAction != core.ActionResolve {
			return req, "", true, fmt.Errorf("crowdsec_ban not permitted for approved action %q in incident %s", approvedAction, inc.ID)
		}
		if op != "" && op != "ban" {
			return req, "", true, fmt.Errorf("unsupported crowdsec_ban op %q in PlannedActions[0] for incident %s", op, inc.ID)
		}
		rawIP := firstNonEmpty(pa.Target, paramStr("ip", "source_ip", "remote_ip"))
		ip := parseIPCandidate(rawIP)
		if ip == "" || policy.IsKnownCDNIP(ip) {
			return req, "", true, fmt.Errorf("invalid or protected IP %q in PlannedActions[0] crowdsec_ban for incident %s", rawIP, inc.ID)
		}
		nextStatus := core.IncidentStatusContained
		if approvedAction == core.ActionResolve {
			nextStatus = core.IncidentStatusResolved
		}
		params := map[string]any{"op": "ban", "ip": ip, "incident_id": inc.ID}
		if dur := paramStr("duration"); dur != "" && len(dur) <= 16 && !strings.ContainsAny(dur, " \t\r\n;") {
			params["duration"] = dur
		}
		req.Action = "crowdsec_ban"
		req.Params = params
		return req, nextStatus, true, nil

	case "freeze_process":
		if approvedAction != core.ActionFreeze && approvedAction != core.ActionContain && approvedAction != core.ActionResolve {
			return req, "", true, fmt.Errorf("freeze_process not permitted for approved action %q in incident %s", approvedAction, inc.ID)
		}
		if op != "" && op != "freeze" {
			return req, "", true, fmt.Errorf("unsupported freeze_process op %q in PlannedActions[0] for incident %s", op, inc.ID)
		}
		pid := parsePositivePID(pa.Target)
		if pid <= 1 && pa.Params != nil {
			pid = parsePositivePID(pa.Params["pid"])
		}
		if pid <= 1 {
			return req, "", true, fmt.Errorf("invalid PID %q in PlannedActions[0] for incident %s", pa.Target, inc.ID)
		}
		nextStatus := core.IncidentStatusContained
		if approvedAction == core.ActionResolve {
			nextStatus = core.IncidentStatusResolved
		}
		req.Action = "freeze_process"
		req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
		return req, nextStatus, true, nil

	case "clean_cache":
		r, ns, err := buildDiskHygieneActionRequest(inc, req, approvedAction)
		return r, ns, true, err

	case "patch_package":
		r, ns, err := buildVulnActionRequest(inc, req, approvedAction)
		return r, ns, true, err

	default:
		return req, "", true, fmt.Errorf("unsupported planned action tool %q for incident %s", pa.Tool, inc.ID)
	}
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

	if plannedReq, plannedStatus, handled, err := buildPlannedActionCommandRequest(inc, req, action); handled {
		return plannedReq, plannedStatus, err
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
	if strings.TrimSpace(inc.Source) == "" && strings.TrimSpace(inc.Fingerprint) == "" && strings.TrimSpace(string(inc.Verdict)) == "" {
		title := strings.ToLower(inc.Title)
		for _, needle := range []string{"open proxy", "open port", "exposed on port", "http exposure", "unauthenticated"} {
			if strings.Contains(title, needle) {
				return true
			}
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
		fields := []string{inc.Evidence}
		if strings.TrimSpace(string(inc.Verdict)) == "" {
			fields = append(fields, inc.Title)
		}
		for _, field := range fields {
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
		fields := []string{inc.Evidence}
		if strings.TrimSpace(string(inc.Verdict)) == "" {
			fields = append(fields, inc.Title)
		}
		for _, field := range fields {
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
		fields := []string{inc.Evidence}
		if strings.TrimSpace(string(inc.Verdict)) == "" {
			fields = append(fields, inc.Title)
		}
		for _, field := range fields {
			if m := reUnitToken.FindStringSubmatch(field); len(m) > 1 && isSafeUnitName(m[1]) {
				return m[1], nil
			}
		}
		if strings.TrimSpace(string(inc.Verdict)) == "" {
			title := strings.TrimSpace(inc.Title)
			if isSafeUnitName(title) {
				return title, nil
			}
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
		fields := []string{inc.Evidence}
		if strings.TrimSpace(string(inc.Verdict)) == "" {
			fields = append(fields, inc.Title)
		}
		for _, field := range fields {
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
