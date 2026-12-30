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

	"vigil/internal/config"
	"vigil/internal/core"
)

// AutonomyDeps wires external dependencies required by AutonomyService.
type AutonomyDeps struct {
	GetConfig        func() *config.Config
	UpdateConfig     func(mut func(cur config.Config) (config.Config, error)) (config.Config, error)
	Store            func() core.Store
	ActionStore      func() core.Store
	Bus              func() core.EventBus
	ActiveEngine     func() core.AgentEngine
	IsPaused         func() bool
	LocalNodeName    func() string
	IsRemoteNode     func(nodeID string) bool
	DeployPhase      func(nodeID string) core.DeployPhase
	ResolveNode      func(ctx context.Context, nodeID string) (core.NodeInfo, bool)
	CloudForNode     func(node core.NodeInfo, isLocal bool) core.CloudController
	ClearFingerprint func(nodeID, fp string)
	Now              func() time.Time
}

// AutonomyService owns Autonomous Sentinel Mode policy state, AI mode state,
// sliding-window circuit breakers, the collector-deterministic eligibility gate,
// and bounded autonomous remediation / remote MAYDAY cloud firewall lock.
type AutonomyService struct {
	deps AutonomyDeps

	mu          sync.Mutex
	globalExecs []time.Time
	nodeExecs   map[string][]time.Time
	fpExecs     map[string][]time.Time
}

// NewAutonomyService constructs an AutonomyService with the supplied dependencies.
func NewAutonomyService(deps AutonomyDeps) *AutonomyService {
	return &AutonomyService{deps: deps}
}

func (s *AutonomyService) nowTime() time.Time {
	if s != nil && s.deps.Now != nil {
		return s.deps.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *AutonomyService) localNodeName() string {
	if s != nil && s.deps.LocalNodeName != nil {
		return s.deps.LocalNodeName()
	}
	return ""
}

// Enabled reports whether opt-in Autonomous Sentinel Mode is currently active.
func (s *AutonomyService) Enabled() bool {
	if s == nil || s.deps.GetConfig == nil {
		return false
	}
	cfg := s.deps.GetConfig()
	return cfg != nil && cfg.Policy.AutonomousModeEnabled()
}

// SetAutonomousMode toggles opt-in Autonomous Sentinel Mode, persists the
// updated policy to config.yaml (with self-write suppression so no MAYDAY
// fires), records an audit trail entry, and broadcasts autonomy_updated on
// the EventBus for real-time Web UI and TUI synchronization.
func (s *AutonomyService) SetAutonomousMode(ctx context.Context, enabled bool) error {
	if s == nil || s.deps.UpdateConfig == nil {
		return errors.New("app is not initialized")
	}
	if s.deps.GetConfig == nil || s.deps.GetConfig() == nil {
		return errors.New("config is not loaded")
	}

	if _, err := s.deps.UpdateConfig(func(cur config.Config) (config.Config, error) {
		cur.Policy.AutonomousMode = enabled
		return cur, nil
	}); err != nil {
		return fmt.Errorf("persist autonomous_mode: %w", err)
	}

	now := time.Now().UTC()
	nodeID := firstNonEmpty(s.localNodeName(), "local")
	if s.deps.Store != nil {
		if st := s.deps.Store(); st != nil {
			sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = st.SaveAction(sCtx, &core.ActionRecord{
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
	}
	if s.deps.Bus != nil {
		if evBus := s.deps.Bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:   "autonomy_updated",
				NodeID: nodeID,
				Payload: map[string]any{
					"autonomous_mode": enabled,
				},
				TS: now,
			})
		}
	}
	slog.Info("autonomous sentinel mode updated", "enabled", enabled, "node", nodeID)
	return nil
}

// AIMode returns the effective AI coverage & depth mode ("eco", "balanced", or "deep").
func (s *AutonomyService) AIMode() string {
	if s == nil || s.deps.GetConfig == nil {
		return core.AIModeBalanced
	}
	if cfg := s.deps.GetConfig(); cfg != nil {
		return cfg.Provider.EffectiveAIMode()
	}
	return core.AIModeBalanced
}

// SetAIMode validates and persists the operator's AI coverage & depth mode
// ("eco", "balanced", or "deep"), updates the live LLM router, records an
// audit action, and broadcasts ai_mode_updated on the EventBus.
func (s *AutonomyService) SetAIMode(ctx context.Context, rawMode string) (string, error) {
	if s == nil || s.deps.UpdateConfig == nil {
		return "", errors.New("app is not initialized")
	}
	mode, ok := config.NormalizeAIMode(rawMode)
	if !ok {
		return "", fmt.Errorf("invalid AI mode %q (expected eco, balanced, or deep)", rawMode)
	}
	if s.deps.GetConfig == nil || s.deps.GetConfig() == nil {
		return "", errors.New("config is not loaded")
	}

	if _, err := s.deps.UpdateConfig(func(cur config.Config) (config.Config, error) {
		cur.Provider.AIMode = mode
		return cur, nil
	}); err != nil {
		return "", fmt.Errorf("persist ai_mode: %w", err)
	}

	now := time.Now().UTC()
	nodeID := firstNonEmpty(s.localNodeName(), "local")
	if s.deps.Store != nil {
		if st := s.deps.Store(); st != nil {
			sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = st.SaveAction(sCtx, &core.ActionRecord{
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
	}
	if s.deps.Bus != nil {
		if evBus := s.deps.Bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:   "ai_mode_updated",
				NodeID: nodeID,
				Payload: map[string]any{
					"ai_mode": mode,
				},
				TS: now,
			})
		}
	}
	slog.Info("AI coverage mode updated", "ai_mode", mode, "node", nodeID)
	return mode, nil
}

// IsDeterministicallyEligible reports whether inc is backed strictly by
// deterministic collector facts and therefore eligible for Autonomous Mode.
func (s *AutonomyService) IsDeterministicallyEligible(inc *core.Incident) bool {
	return isDeterministicallyAutonomousEligible(inc)
}

// ShouldAutoDismissBenignNoise evaluates benign-noise auto-dismissal for the current mode.
func (s *AutonomyService) ShouldAutoDismissBenignNoise(inc *core.Incident) bool {
	return shouldAutoDismissBenignNoiseForMode(inc, s.Enabled())
}

// AllowExecution enforces global, per-node, and per-fingerprint sliding-window circuit breakers.
func (s *AutonomyService) AllowExecution(nodeID, fp, fallbackID string) bool {
	if s == nil {
		return false
	}
	now := s.nowTime()
	cutoffGlobal := now.Add(-defaultAutonomyGlobalWindow)
	cutoffNode := now.Add(-defaultAutonomyNodeWindow)
	cutoffFP := now.Add(-defaultAutonomyFPWindow)

	normNode := firstNonEmpty(strings.TrimSpace(nodeID), "local")
	key := normNode + "\x00" + firstNonEmpty(strings.TrimSpace(fp), strings.TrimSpace(fallbackID))

	s.mu.Lock()
	defer s.mu.Unlock()

	s.globalExecs = pruneTimestamps(s.globalExecs, cutoffGlobal)
	if len(s.globalExecs) >= defaultAutonomyGlobalLimit {
		return false
	}

	if s.nodeExecs == nil {
		s.nodeExecs = make(map[string][]time.Time)
	}
	if len(s.nodeExecs) >= maxAutonomyFPKeys {
		for k, v := range s.nodeExecs {
			pruned := pruneTimestamps(v, cutoffNode)
			if len(pruned) == 0 {
				delete(s.nodeExecs, k)
			} else {
				s.nodeExecs[k] = pruned
			}
		}
		if len(s.nodeExecs) >= maxAutonomyFPKeys {
			if _, exists := s.nodeExecs[normNode]; !exists {
				return false
			}
		}
	}
	nodeHist := pruneTimestamps(s.nodeExecs[normNode], cutoffNode)
	if len(nodeHist) >= defaultAutonomyNodeLimit {
		s.nodeExecs[normNode] = nodeHist
		return false
	}

	if s.fpExecs == nil {
		s.fpExecs = make(map[string][]time.Time)
	}
	if len(s.fpExecs) >= maxAutonomyFPKeys {
		for k, v := range s.fpExecs {
			pruned := pruneTimestamps(v, cutoffFP)
			if len(pruned) == 0 {
				delete(s.fpExecs, k)
			} else {
				s.fpExecs[k] = pruned
			}
		}
		if len(s.fpExecs) >= maxAutonomyFPKeys {
			if _, exists := s.fpExecs[key]; !exists {
				return false
			}
		}
	}

	fpHist := pruneTimestamps(s.fpExecs[key], cutoffFP)
	if len(fpHist) >= defaultAutonomyFPLimit {
		s.fpExecs[key] = fpHist
		return false
	}

	s.globalExecs = append(s.globalExecs, now)
	s.nodeExecs[normNode] = append(nodeHist, now)
	s.fpExecs[key] = append(fpHist, now)
	return true
}

// TryRemediate executes collector-deterministic autonomous remediation or remote
// MAYDAY cloud firewall lock when opt-in Autonomous Sentinel Mode is enabled.
//
// Security boundary:
//  1. Hard architectural gate: isDeterministicallyAutonomousEligible(inc) ensures
//     only collector-backed deterministic actions execute autonomously. Free-text
//     LLM selections, LLM-escalated severities/verdicts, non-deterministic sources
//     (threat_hunt, vuln_scan, persistence, cron, rootkit), or LLM-invented targets
//     ALWAYS remain open for operator confirmation.
//  2. Defense-in-depth taint check: hasInjectionWarning(inc) fails closed whenever
//     Pass-1 or Pass-2 prompt-injection taint was flagged.
//  3. Kill-Switch, Deploy/Work window rules, sliding-window circuit breakers,
//     PolicyGuard anti-lockout, and 24h Undo/Dead-Man safety.
func (s *AutonomyService) TryRemediate(ctx context.Context, inc *core.Incident, usedLLM bool) bool {
	if s == nil || inc == nil || !usedLLM {
		return false
	}
	if !s.Enabled() {
		return false
	}
	if s.deps.IsPaused != nil && s.deps.IsPaused() {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}

	// Primary architectural boundary: strictly require collector-deterministic eligibility.
	if !isDeterministicallyAutonomousEligible(inc) {
		slog.Info("autonomous remediation skipped: incident is outside collector-deterministic autonomy boundary",
			"incident", inc.ID, "node", inc.NodeID, "source", inc.Source, "fingerprint", inc.Fingerprint, "action", inc.RecommendedAction)
		return false
	}

	// Defense-in-depth taint check: never autonomously act on tainted runs.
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
	if !isEmergency && s.deps.DeployPhase != nil && s.deps.DeployPhase(inc.NodeID) != core.DeployNormal {
		slog.Info("autonomous remediation deferred during work/deploy window", "incident", inc.ID, "node", inc.NodeID, "action", act)
		return false
	}

	if isCloudKillCase {
		return s.ExecuteCloudLock(ctx, inc)
	}
	var eng core.AgentEngine
	if s.deps.ActiveEngine != nil {
		eng = s.deps.ActiveEngine()
	}
	if eng == nil {
		return false
	}
	if !s.AllowExecution(inc.NodeID, inc.Fingerprint, inc.ID) {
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

	if s.deps.Store != nil {
		if st := s.deps.Store(); st != nil {
			sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			_ = st.SaveIncident(sCtx, inc)
			_ = st.SaveAgentStep(sCtx, &core.AgentStep{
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
	}
	if s.deps.Bus != nil {
		if evBus := s.deps.Bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         now,
			})
		}
	}
	slog.Info("autonomous remediation completed", "incident", inc.ID, "node", inc.NodeID, "action", act, "status", inc.Status)
	return true
}

// ExecuteCloudLock performs an out-of-band cloud Layer-4 firewall lock for a
// collector-confirmed remote MAYDAY/tamper incident, refusing local hosts and
// unbound remote nodes.
func (s *AutonomyService) ExecuteCloudLock(ctx context.Context, inc *core.Incident) bool {
	if s == nil || inc == nil {
		return false
	}
	if inc.Severity != core.SeverityCritical || !isCollectorConfirmedMaydayOrTamper(inc) || hasInjectionWarning(inc) {
		slog.Warn("autonomous MAYDAY cloud_kill refused: requires critical collector-confirmed MAYDAY/tamper without injection",
			"incident", inc.ID, "node", inc.NodeID, "severity", inc.Severity, "fingerprint", inc.Fingerprint)
		return false
	}
	if s.deps.ResolveNode == nil || s.deps.CloudForNode == nil {
		return false
	}
	execCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	n, isLocal := s.deps.ResolveNode(execCtx, inc.NodeID)
	if isLocal {
		slog.Warn("autonomous MAYDAY cloud_kill refused on local Hub/solo host; operator confirmation required",
			"incident", inc.ID, "node", inc.NodeID)
		return false
	}
	ctrl := s.deps.CloudForNode(n, isLocal)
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
	if !s.AllowExecution(inc.NodeID, inc.Fingerprint, inc.ID) {
		slog.Warn("autonomous circuit breaker limit reached for MAYDAY cloud lock",
			"incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint)
		return false
	}

	var st core.Store
	if s.deps.ActionStore != nil {
		st = s.deps.ActionStore()
	}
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
			snapMap["reversible"] = false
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
			NodeID:        firstNonEmpty(n.ID, s.localNodeName()),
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

	if s.deps.ClearFingerprint != nil && inc.Fingerprint != "" {
		s.deps.ClearFingerprint(inc.NodeID, inc.Fingerprint)
	}
	if s.deps.Bus != nil {
		if evBus := s.deps.Bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         now,
			})
			evBus.Publish(core.BusEvent{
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
	}
	slog.Warn("autonomous MAYDAY cloud firewall_lock applied", "incident", inc.ID, "node", inc.NodeID, "target", targetLabel)
	return true
}

// isEvidenceProtectedProcess reports whether structured collector evidence
// explicitly flags the target process as protected from automated freezing.
func isEvidenceProtectedProcess(evidence string) bool {
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(evidence)), &raw); err != nil || raw == nil {
		return false
	}
	if b, ok := raw["protected"].(bool); ok && b {
		return true
	}
	if b, ok := raw["protected_process"].(bool); ok && b {
		return true
	}
	return false
}
