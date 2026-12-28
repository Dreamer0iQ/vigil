package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

const (
	defaultAutonomyGlobalLimit  = 6
	defaultAutonomyGlobalWindow = 10 * time.Minute
	defaultAutonomyNodeLimit    = 3
	defaultAutonomyNodeWindow   = 10 * time.Minute
	defaultAutonomyFPLimit      = 2
	defaultAutonomyFPWindow     = 1 * time.Hour
	maxAutonomyFPKeys           = 4096
)

func (a *App) autonomousModeEnabled() bool {
	if a == nil {
		return false
	}
	a.cfgMu.RLock()
	enabled := a.cfg != nil && a.cfg.Policy.AutonomousModeEnabled()
	a.cfgMu.RUnlock()
	return enabled
}

func (a *App) autonomyNowTime() time.Time {
	if a != nil && a.autonomyNow != nil {
		return a.autonomyNow().UTC()
	}
	return time.Now().UTC()
}

// SetAutonomousMode toggles opt-in Autonomous Sentinel Mode, persists the
// updated policy to config.yaml (with self-write suppression so no MAYDAY
// fires), records an audit trail entry, and broadcasts autonomy_updated on
// the EventBus for real-time Web UI and TUI synchronization.
func (a *App) SetAutonomousMode(ctx context.Context, enabled bool) error {
	if a == nil {
		return errors.New("app is not initialized")
	}
	a.cfgMu.RLock()
	cfgNil := a.cfg == nil
	a.cfgMu.RUnlock()
	if cfgNil {
		return errors.New("config is not loaded")
	}

	if _, err := a.updateConfig(func(cur config.Config) (config.Config, error) {
		cur.Policy.AutonomousMode = enabled
		return cur, nil
	}); err != nil {
		return fmt.Errorf("persist autonomous_mode: %w", err)
	}

	now := time.Now().UTC()
	nodeID := firstNonEmpty(a.localNodeName(), "local")
	if a.sub != nil && a.sub.Store != nil {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = a.sub.Store.SaveAction(sCtx, &core.ActionRecord{
			ID:         newActionID(),
			NodeID:     nodeID,
			ActionType: "autonomy_toggle",
			Target:     "policy",
			ParamsJSON: mustMarshalJSON(map[string]any{"autonomous_mode": enabled}),
			Status:     core.ActionStatusApplied,
			CreatedAt:  now,
		})
		cancel()
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "autonomy_updated",
			NodeID: nodeID,
			Payload: map[string]any{
				"autonomous_mode": enabled,
			},
			TS: now,
		})
	}
	slog.Info("autonomous sentinel mode updated", "enabled", enabled, "node", nodeID)
	return nil
}

func (a *App) aiMode() string {
	if a == nil {
		return core.AIModeBalanced
	}
	a.cfgMu.RLock()
	var mode string
	if a.cfg != nil {
		mode = a.cfg.Provider.EffectiveAIMode()
	} else {
		mode = core.AIModeBalanced
	}
	a.cfgMu.RUnlock()
	return mode
}

// SetAIMode validates and persists the operator's AI coverage & depth mode
// ("eco", "balanced", or "deep"), updates the live LLM router, records an
// audit action, and broadcasts ai_mode_updated on the EventBus.
func (a *App) SetAIMode(ctx context.Context, rawMode string) (string, error) {
	if a == nil {
		return "", errors.New("app is not initialized")
	}
	mode, ok := config.NormalizeAIMode(rawMode)
	if !ok {
		return "", fmt.Errorf("invalid AI mode %q (expected eco, balanced, or deep)", rawMode)
	}
	a.cfgMu.RLock()
	cfgNil := a.cfg == nil
	a.cfgMu.RUnlock()
	if cfgNil {
		return "", errors.New("config is not loaded")
	}

	if _, err := a.updateConfig(func(cur config.Config) (config.Config, error) {
		cur.Provider.AIMode = mode
		return cur, nil
	}); err != nil {
		return "", fmt.Errorf("persist ai_mode: %w", err)
	}

	now := time.Now().UTC()
	nodeID := firstNonEmpty(a.localNodeName(), "local")
	if a.sub != nil && a.sub.Store != nil {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = a.sub.Store.SaveAction(sCtx, &core.ActionRecord{
			ID:         newActionID(),
			NodeID:     nodeID,
			ActionType: "ai_mode_change",
			Target:     "provider",
			ParamsJSON: mustMarshalJSON(map[string]any{"ai_mode": mode}),
			Status:     core.ActionStatusApplied,
			CreatedAt:  now,
		})
		cancel()
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "ai_mode_updated",
			NodeID: nodeID,
			Payload: map[string]any{
				"ai_mode": mode,
			},
			TS: now,
		})
	}
	slog.Info("AI coverage mode updated", "ai_mode", mode, "node", nodeID)
	return mode, nil
}

func hasInjectionWarning(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	lower := strings.ToLower(inc.Summary)
	return strings.Contains(lower, "prompt injection") || strings.Contains(lower, "injection_signals")
}

// isHardProtectedFromAutonomousDismiss enforces a hard security floor that even
// Autonomous Mode never auto-closes as benign_noise: active tamper, persistence,
// cron drift, rootkit/suid/UID0/deleted_exe, non-owner SSH logins, key/secret/env
// access, canary trips, and write/modification MAYDAYs.
func isHardProtectedFromAutonomousDismiss(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "persistence" || src == "rootkit" {
		return true
	}
	if src == "cron" && (inc.Severity == core.SeverityHigh || inc.Severity == core.SeverityCritical) {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, pfx := range []string{
		"canary:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
		"node_identity_spoof:",
		"log_tampering:",
		"log_integrity:",
		"binary_tamper:",
		"chain_tamper:",
		"persistence:",
		"cron_suspicious:",
		"rootkit:",
		"suid:",
		"extra_uid0:",
		"deleted_exe:",
		"ssh_non_owner_login:",
	} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	titleUpper := strings.ToUpper(strings.TrimSpace(inc.Title))
	for _, needle := range []string{"NODE_TAMPERED", "BINARY_SHA256_CHANGED", "NODE_IDENTITY_TAMPERED", "LOG_TAMPERING", "CANARY", "ROOTKIT"} {
		if strings.Contains(titleUpper, needle) {
			return true
		}
	}
	if strings.Contains(fp, "canary") {
		return true
	}

	isMaydayAlert := strings.HasPrefix(fp, "mayday:") || strings.Contains(fp, "mayday") || strings.HasPrefix(titleUpper, "MAYDAY:")
	if inc.Severity == core.SeverityCritical && !isMaydayAlert {
		return true
	}
	if isMaydayAlert {
		if strings.Contains(fp, "watcher_") {
			return true
		}
		var ev map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &ev) == nil && ev != nil {
			if acc, ok := ev["access"].(string); ok {
				accLower := strings.ToLower(strings.TrimSpace(acc))
				if accLower == "write" || accLower == "modify" || accLower == "delete" || accLower == "unlink" {
					return true
				}
			}
			if rawPath, ok := ev["path"].(string); ok && isSensitiveAutonomousMaydayPath(rawPath) {
				return true
			}
		}
		if isSensitiveAutonomousMaydayPath(fp) || isSensitiveAutonomousMaydayPath(strings.ToLower(inc.Title)) {
			return true
		}
	}
	return false
}

func isSensitiveAutonomousMaydayPath(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	for _, tok := range []string{
		".key",
		".pem",
		"vigil.env",
		"/.env",
		"ephemeral_web_token",
		"/keys/",
		"/tls/",
		"canary",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func shouldAutoDismissBenignNoiseForMode(inc *core.Incident, autonomous bool) bool {
	if inc == nil {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if inc.Verdict != core.VerdictBenignNoise {
		return false
	}
	if inc.RecommendedAction != core.ActionNone {
		return false
	}
	if !autonomous {
		return !isProtectedFromAutoDismiss(inc)
	}
	if hasInjectionWarning(inc) {
		return false
	}
	return !isHardProtectedFromAutonomousDismiss(inc)
}

func (a *App) allowAutonomousExecution(nodeID, fp, fallbackID string) bool {
	if a == nil {
		return false
	}
	now := a.autonomyNowTime()
	cutoffGlobal := now.Add(-defaultAutonomyGlobalWindow)
	cutoffNode := now.Add(-defaultAutonomyNodeWindow)
	cutoffFP := now.Add(-defaultAutonomyFPWindow)

	normNode := firstNonEmpty(strings.TrimSpace(nodeID), "local")
	key := normNode + "\x00" + firstNonEmpty(strings.TrimSpace(fp), strings.TrimSpace(fallbackID))

	a.autonomyMu.Lock()
	defer a.autonomyMu.Unlock()

	a.autonomyGlobalExecs = pruneTimestamps(a.autonomyGlobalExecs, cutoffGlobal)
	if len(a.autonomyGlobalExecs) >= defaultAutonomyGlobalLimit {
		return false
	}

	if a.autonomyNodeExecs == nil {
		a.autonomyNodeExecs = make(map[string][]time.Time)
	}
	if len(a.autonomyNodeExecs) >= maxAutonomyFPKeys {
		for k, v := range a.autonomyNodeExecs {
			pruned := pruneTimestamps(v, cutoffNode)
			if len(pruned) == 0 {
				delete(a.autonomyNodeExecs, k)
			} else {
				a.autonomyNodeExecs[k] = pruned
			}
		}
		if len(a.autonomyNodeExecs) >= maxAutonomyFPKeys {
			if _, exists := a.autonomyNodeExecs[normNode]; !exists {
				return false
			}
		}
	}
	nodeHist := pruneTimestamps(a.autonomyNodeExecs[normNode], cutoffNode)
	if len(nodeHist) >= defaultAutonomyNodeLimit {
		a.autonomyNodeExecs[normNode] = nodeHist
		return false
	}

	if a.autonomyFPExecs == nil {
		a.autonomyFPExecs = make(map[string][]time.Time)
	}
	if len(a.autonomyFPExecs) >= maxAutonomyFPKeys {
		for k, v := range a.autonomyFPExecs {
			pruned := pruneTimestamps(v, cutoffFP)
			if len(pruned) == 0 {
				delete(a.autonomyFPExecs, k)
			} else {
				a.autonomyFPExecs[k] = pruned
			}
		}
		if len(a.autonomyFPExecs) >= maxAutonomyFPKeys {
			if _, exists := a.autonomyFPExecs[key]; !exists {
				return false
			}
		}
	}

	fpHist := pruneTimestamps(a.autonomyFPExecs[key], cutoffFP)
	if len(fpHist) >= defaultAutonomyFPLimit {
		a.autonomyFPExecs[key] = fpHist
		return false
	}

	a.autonomyGlobalExecs = append(a.autonomyGlobalExecs, now)
	a.autonomyNodeExecs[normNode] = append(nodeHist, now)
	a.autonomyFPExecs[key] = append(fpHist, now)
	return true
}

func isConfiguredCloudController(ctrl core.CloudController) bool {
	if ctrl == nil {
		return false
	}
	prov := strings.ToLower(strings.TrimSpace(ctrl.ProviderName()))
	return prov != "" && prov != "none" && prov != "noop" && prov != "unconfigured"
}

func appendSummaryTag(summary, tag string) string {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return tag
	}
	if strings.Contains(trimmed, tag) {
		return trimmed
	}
	return trimmed + "\n" + tag
}

func isCollectorConfirmedMaydayOrTamper(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.Contains(fp, "watcher_") {
		return false
	}
	for _, pfx := range []string{
		"mayday:",
		"canary:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
		"node_identity_spoof:",
		"log_tampering:",
		"binary_tamper:",
		"chain_tamper:",
		"rootkit:",
		"extra_uid0:",
	} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	return false
}

func isCollectorConfirmedEmergency(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if isCollectorConfirmedMaydayOrTamper(inc) {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	titleUpper := strings.ToUpper(strings.TrimSpace(inc.Title))
	if src == "intrusion" && (strings.Contains(fp, "mayday") || strings.Contains(fp, "canary") || strings.HasPrefix(titleUpper, "MAYDAY:")) {
		return true
	}
	return false
}

// tryAutonomousRemediate executes LLM-triaged remediation or MAYDAY containment
// / cloud firewall lock when opt-in Autonomous Sentinel Mode is enabled, subject
// to Kill-Switch, prompt-injection exclusion, Deploy/Work window rules, sliding-
// window circuit breakers, PolicyGuard anti-lockout, and 24h Undo/Dead-Man safety.
func (a *App) tryAutonomousRemediate(ctx context.Context, inc *core.Incident, usedLLM bool) bool {
	if a == nil || inc == nil || !usedLLM {
		return false
	}
	if !a.autonomousModeEnabled() || a.isPaused() {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if hasInjectionWarning(inc) {
		slog.Warn("autonomous remediation skipped: prompt injection warning detected", "incident", inc.ID, "node", inc.NodeID)
		return false
	}

	act := inc.RecommendedAction
	isEmergency := isCollectorConfirmedEmergency(inc)

	isCloudKillCase := act == core.ActionCloudKill &&
		inc.Verdict == core.VerdictCompromise &&
		inc.Severity == core.SeverityCritical &&
		isCollectorConfirmedMaydayOrTamper(inc)

	isContainCase := (act == core.ActionContain || act == core.ActionFreeze || act == core.ActionDisableService) &&
		(inc.Verdict == core.VerdictCompromise || inc.Verdict == core.VerdictAttack || inc.Severity == core.SeverityCritical)

	isResolveCase := act == core.ActionResolve && inc.CanResolve

	if !isCloudKillCase && !isContainCase && !isResolveCase {
		return false
	}
	if !isEmergency && a.deployPhaseForNode(inc.NodeID) != core.DeployNormal {
		slog.Info("autonomous remediation deferred during work/deploy window", "incident", inc.ID, "node", inc.NodeID, "action", act)
		return false
	}

	if isCloudKillCase {
		return a.executeAutonomousCloudLock(ctx, inc)
	}
	eng := a.activeEngine()
	if eng == nil {
		return false
	}
	if !a.allowAutonomousExecution(inc.NodeID, inc.Fingerprint, inc.ID) {
		slog.Warn("autonomous circuit breaker limit reached; leaving incident open",
			"incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint, "action", act)
		return false
	}

	execCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()

	res, err := eng.ExecuteResolve(execCtx, inc, act)
	if res != nil {
		*inc = *res
	}
	if err != nil {
		slog.Warn("autonomous remediation failed; leaving incident open",
			"incident", inc.ID, "node", inc.NodeID, "action", act, "err", err)
		return false
	}
	if inc.Status != core.IncidentStatusResolved && inc.Status != core.IncidentStatusContained {
		return false
	}

	note := fmt.Sprintf("[autonomous: contained via %s]", act)
	if isResolveCase && inc.Status == core.IncidentStatusResolved {
		note = "[autonomous: resolved]"
	}
	now := time.Now().UTC()
	inc.Summary = appendSummaryTag(inc.Summary, note)
	inc.UpdatedAt = now

	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = a.sub.Store.SaveIncident(sCtx, inc)
		_ = a.sub.Store.SaveAgentStep(sCtx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   "autonomous_mode",
			ToolArgs:   mustMarshalJSON(map[string]any{"action": act, "status": inc.Status}),
			ToolOutput: note,
			Reasoning:  "autonomous sentinel mode executed " + string(act),
			CreatedAt:  now,
		})
		sCancel()
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("autonomous remediation completed", "incident", inc.ID, "node", inc.NodeID, "action", act, "status", inc.Status)
	return true
}

func (a *App) executeAutonomousCloudLock(ctx context.Context, inc *core.Incident) bool {
	if a == nil || inc == nil {
		return false
	}
	if !isCollectorConfirmedMaydayOrTamper(inc) || hasInjectionWarning(inc) {
		slog.Warn("autonomous MAYDAY cloud_kill refused: requires collector-confirmed MAYDAY/tamper without injection",
			"incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint)
		return false
	}
	execCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	n, isLocal := a.resolveNodeInfoScoped(execCtx, inc.NodeID)
	if isLocal {
		slog.Warn("autonomous MAYDAY cloud_kill refused on local Hub/solo host; operator confirmation required",
			"incident", inc.ID, "node", inc.NodeID)
		return false
	}
	ctrl := a.cloudForNodeScoped(n, isLocal)
	if !isConfiguredCloudController(ctrl) {
		slog.Warn("autonomous MAYDAY cloud_kill skipped: no cloud controller configured for node",
			"incident", inc.ID, "node", inc.NodeID)
		return false
	}
	if strings.TrimSpace(n.CloudInstanceID) == "" && !strings.EqualFold(strings.TrimSpace(ctrl.ProviderName()), "webhook") {
		slog.Warn("autonomous MAYDAY cloud_kill skipped: remote node has no explicit cloud_instance_id binding",
			"incident", inc.ID, "node", inc.NodeID, "provider", ctrl.ProviderName())
		return false
	}
	if !a.allowAutonomousExecution(inc.NodeID, inc.Fingerprint, inc.ID) {
		slog.Warn("autonomous circuit breaker limit reached for MAYDAY cloud lock",
			"incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint)
		return false
	}

	st := a.actionStore()
	claimed := false
	if st != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
			var claimErr error
			claimed, claimErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if claimErr != nil || !claimed {
				sCancel()
				if claimErr != nil {
					slog.Warn("autonomous MAYDAY cloud lock claim failed", "incident", inc.ID, "err", claimErr)
				}
				return false
			}
		}
		sCancel()
	}

	revertClaim := func() {
		if !claimed || st == nil {
			return
		}
		rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = st.UpdateIncidentStatus(rCtx, inc.ID, core.IncidentStatusOpen)
		rCancel()
	}

	var lockSnapJSON string
	var lockErr error
	if snapCtrl, ok := ctrl.(cloudLockSnapshotter); ok {
		lockSnapJSON, lockErr = snapCtrl.FirewallLockWithSnapshot(execCtx, n)
	} else {
		lockErr = ctrl.FirewallLock(execCtx, n)
	}

	now := time.Now().UTC()
	targetLabel := firstNonEmpty(n.CloudInstanceID, firstNonEmpty(n.Name, inc.NodeID))
	_, supportsUnlock := ctrl.(cloudLockUnlocker)
	snapJSON := strings.TrimSpace(lockSnapJSON)
	if snapJSON == "" {
		snapMap := map[string]any{"instance_id": n.CloudInstanceID}
		if !supportsUnlock {
			snapMap["non_reversible"] = true
		}
		snapJSON = mustMarshalJSON(snapMap)
	}
	actStatus := core.ActionStatusApplied
	var undoExpPtr *time.Time
	if lockErr != nil {
		actStatus = core.ActionStatusFailed
	} else if supportsUnlock {
		undoExp := now.Add(24 * time.Hour)
		undoExpPtr = &undoExp
	}

	if st != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = st.SaveAction(sCtx, &core.ActionRecord{
			ID:            newActionID(),
			NodeID:        firstNonEmpty(n.ID, a.localNodeName()),
			IncidentID:    inc.ID,
			ActionType:    "autonomous_cloud_lock",
			Target:        targetLabel,
			ParamsJSON:    mustMarshalJSON(map[string]any{"provider": ctrl.ProviderName(), "action": "firewall_lock", "via": "autonomous_mayday"}),
			SnapshotJSON:  snapJSON,
			Status:        actStatus,
			UndoExpiresAt: undoExpPtr,
			CreatedAt:     now,
		})
		sCancel()
	}

	if lockErr != nil {
		slog.Warn("autonomous MAYDAY cloud firewall_lock failed; leaving incident open",
			"incident", inc.ID, "node", inc.NodeID, "target", targetLabel, "err", lockErr)
		revertClaim()
		return false
	}

	note := fmt.Sprintf("[autonomous: MAYDAY cloud firewall_lock applied on %s]", targetLabel)
	inc.Summary = appendSummaryTag(inc.Summary, note)
	inc.Status = core.IncidentStatusContained
	inc.UpdatedAt = now

	if st != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if casStore, ok := st.(core.IncidentTriageCASStore); ok {
			_, _ = casStore.SaveResolvingSummary(sCtx, inc.ID, inc.Summary, now)
		}
		if err := st.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusContained); err != nil {
			slog.Warn("autonomous MAYDAY status update failed", "incident", inc.ID, "err", err)
			_ = st.SaveIncident(sCtx, inc)
		} else if _, ok := st.(core.IncidentTriageCASStore); !ok {
			_ = st.SaveIncident(sCtx, inc)
		}
		_ = st.SaveAgentStep(sCtx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   "cloud_firewall_lock",
			ToolArgs:   mustMarshalJSON(map[string]any{"provider": ctrl.ProviderName(), "target": targetLabel}),
			ToolOutput: note,
			Reasoning:  "autonomous sentinel mode executed MAYDAY Layer-4 firewall lock",
			CreatedAt:  now,
		})
		sCancel()
	}

	if a.sub != nil && a.sub.Manager != nil && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
		a.sub.Manager.ClearFingerprint(inc.Fingerprint)
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "cloud_action",
			NodeID: n.ID,
			Payload: map[string]any{
				"ok":       true,
				"node_id":  n.ID,
				"action":   "firewall_lock",
				"provider": ctrl.ProviderName(),
				"via":      "autonomous_mayday",
			},
			TS: now,
		})
	}
	slog.Warn("autonomous MAYDAY cloud firewall_lock applied", "incident", inc.ID, "node", inc.NodeID, "target", targetLabel)
	return true
}
