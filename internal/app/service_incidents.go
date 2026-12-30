package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/web"
)

// IncidentDeps wires dependencies required by IncidentService.
type IncidentDeps struct {
	Store                func() core.Store
	Bus                  func() core.EventBus
	Redactor             func() *policy.Redactor
	Manager              func() *collector.Manager
	Vulns                func() *collector.VulnsCollector
	Journal              func() *policy.Journal
	UsesExecd            func() bool
	HubServer            func() *hub.Server
	ActiveEngine         func() core.AgentEngine
	TriagePool           func() *triagePool
	TriageTimeout        func() time.Duration
	HasLLMKey            func() bool
	IsPaused             func() bool
	DailyBudgetUSD       func() float64
	AIMode               func() string
	AutonomousEnabled    func() bool
	AutoBanEnabled       func() bool
	LocalNodeName        func() string
	IsRemoteNode         func(nodeID string) bool
	DeployPhaseForNode   func(nodeID string) core.DeployPhase
	RemoteWorkPhase      func(nodeID string) core.DeployPhase
	ResolveNode          func(ctx context.Context, nodeID string) (core.NodeInfo, bool)
	CloudForNode         func(node core.NodeInfo, isLocal bool) core.CloudController
	ExecActionTool       func(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error)
	MaybeAssessVulns     func(ctx context.Context, nodeID string, findings []core.VulnFinding) bool
	TryAutoBanSSHBrute   func(ctx context.Context, inc *core.Incident, usedTier0 bool) bool
	TryAutonomous        func(ctx context.Context, inc *core.Incident, usedLLM bool) bool
	NotifyLLMLimitOnce   func(ctx context.Context, kind, detail string)
	NotifyLLMLimitRouter func(ctx context.Context)
	NotifyIncident       func(ctx context.Context, inc *core.Incident)
}

// IncidentService owns incident lifecycle operations (triage dispatch, on-demand
// analysis, resolve, mute, trust rules, benign-noise auto-dismissal, and action
// confirmation/undo).
type IncidentService struct {
	deps IncidentDeps

	benignDismissMu sync.Mutex
	benignDismissed map[string]benignDismissEntry
}

// NewIncidentService constructs an IncidentService with the supplied dependencies.
func NewIncidentService(deps IncidentDeps) *IncidentService {
	return &IncidentService{deps: deps}
}

func (s *IncidentService) store() core.Store {
	if s != nil && s.deps.Store != nil {
		return s.deps.Store()
	}
	return nil
}

func (s *IncidentService) bus() core.EventBus {
	if s != nil && s.deps.Bus != nil {
		return s.deps.Bus()
	}
	return nil
}

func (s *IncidentService) localNodeName() string {
	if s != nil && s.deps.LocalNodeName != nil {
		return s.deps.LocalNodeName()
	}
	return ""
}

func (s *IncidentService) isRemoteNode(nodeID string) bool {
	if s != nil && s.deps.IsRemoteNode != nil {
		return s.deps.IsRemoteNode(nodeID)
	}
	return false
}

// AnalyzeIncident runs on-demand read-only LLM triage and remediation planning
// on an open incident, persists the updated triage via CAS/SaveTriageResult,
// and publishes incident_updated on the EventBus.
func (s *IncidentService) AnalyzeIncident(ctx context.Context, incidentID string) (*core.Incident, error) {
	id := strings.TrimSpace(incidentID)
	if id == "" {
		return nil, core.ErrNotFound
	}
	st := s.store()
	if st == nil {
		return nil, errors.New("incident store unavailable")
	}
	inc, err := st.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	if inc == nil {
		return nil, core.ErrNotFound
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return nil, fmt.Errorf("%w: incident %s has status %q", web.ErrIncidentNotAnalyzable, inc.ID, inc.Status)
	}
	if s.deps.IsPaused != nil && s.deps.IsPaused() {
		return nil, fmt.Errorf("%w: agent is paused; resume kill-switch to analyze incidents", web.ErrAnalysisUnavailable)
	}
	if s.deps.HasLLMKey == nil || !s.deps.HasLLMKey() {
		return nil, fmt.Errorf("%w: LLM provider not configured; set an API key or local provider first", web.ErrAnalysisUnavailable)
	}
	var eng core.AgentEngine
	if s.deps.ActiveEngine != nil {
		eng = s.deps.ActiveEngine()
	}
	if eng == nil {
		return nil, fmt.Errorf("%w: agent engine unavailable", web.ErrAnalysisUnavailable)
	}

	updated, err := eng.TriageIncident(ctx, inc)
	if err != nil {
		if errors.Is(err, agent.ErrPaused) {
			return nil, fmt.Errorf("%w: agent is paused; resume kill-switch to analyze incidents", web.ErrAnalysisUnavailable)
		}
		return nil, err
	}
	if updated == nil {
		updated = inc
	}

	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if casStore, ok := st.(core.IncidentTriageCASStore); ok {
		saved, sErr := casStore.SaveTriageResultIfOpen(saveCtx, *updated)
		if sErr != nil {
			return nil, fmt.Errorf("persist analyzed incident %s: %w", inc.ID, sErr)
		}
		if !saved {
			return nil, fmt.Errorf("%w: incident %s was modified or closed during analysis", web.ErrIncidentNotAnalyzable, inc.ID)
		}
	} else if err := saveIncidentTriage(saveCtx, st, updated); err != nil {
		return nil, fmt.Errorf("persist analyzed incident %s: %w", inc.ID, err)
	}
	if fresh, getErr := st.GetIncident(saveCtx, id); getErr == nil && fresh != nil {
		updated = fresh
	}
	if evBus := s.bus(); evBus != nil {
		ts := updated.UpdatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		evBus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     updated.NodeID,
			IncidentID: updated.ID,
			Payload:    *updated,
			TS:         ts,
		})
	}
	return updated, nil
}

// ResolveIncident dispatches an operator-approved resolution action through the active AgentEngine.
func (s *IncidentService) ResolveIncident(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	if s == nil || s.deps.ActiveEngine == nil {
		return inc, errors.New("agent engine unavailable")
	}
	eng := s.deps.ActiveEngine()
	if eng == nil {
		return inc, errors.New("agent engine unavailable")
	}
	return eng.ExecuteResolve(ctx, inc, approvedAction)
}

// MuteIncident transitions an open incident to muted/ignored and publishes incident_updated.
func (s *IncidentService) MuteIncident(ctx context.Context, incidentID string) (*core.Incident, error) {
	id := strings.TrimSpace(incidentID)
	if id == "" {
		return nil, core.ErrNotFound
	}
	st := s.store()
	if st == nil {
		return nil, errors.New("incident store unavailable")
	}
	inc, err := st.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	if inc == nil {
		return nil, core.ErrNotFound
	}
	if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusIgnored); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	inc.Status = core.IncidentStatusIgnored
	inc.UpdatedAt = now
	if s.deps.Manager != nil && inc.Fingerprint != "" && !s.isRemoteNode(inc.NodeID) {
		if mgr := s.deps.Manager(); mgr != nil {
			mgr.ClearFingerprint(inc.Fingerprint)
		}
	}
	if evBus := s.bus(); evBus != nil {
		evBus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	return inc, nil
}

// TrustIncident creates a bounded fingerprint trust rule for inc and marks inc ignored.
func (s *IncidentService) TrustIncident(ctx context.Context, inc *core.Incident, days int, note string) error {
	if inc == nil {
		return errors.New("incident required")
	}
	st := s.store()
	if st == nil {
		return errors.New("incident store unavailable")
	}
	matchExpr := strings.TrimSpace(inc.Fingerprint)
	if matchExpr == "" {
		matchExpr = strings.TrimSpace(inc.ID)
	}
	if matchExpr == "" {
		return errors.New("incident fingerprint or id required")
	}
	if err := core.ValidateTrustRuleMatchExpr(matchExpr); err != nil {
		return err
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(days) * 24 * time.Hour)
	if strings.TrimSpace(note) == "" {
		note = fmt.Sprintf("Trusted for %dd", days)
	}
	rule := &core.TrustRule{
		ID:        newIncidentID(),
		Scope:     "fingerprint",
		MatchExpr: matchExpr,
		Note:      note,
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	if atomicStore, ok := st.(core.TrustRuleAtomicStore); ok {
		if err := atomicStore.SaveTrustRuleAndUpdateIncident(ctx, rule, inc.ID, core.IncidentStatusIgnored); err != nil {
			return err
		}
	} else {
		if err := st.SaveTrustRule(ctx, rule); err != nil {
			return err
		}
		if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusIgnored); err != nil {
			return err
		}
	}
	inc.Status = core.IncidentStatusIgnored
	inc.UpdatedAt = now
	if s.deps.Manager != nil && inc.Fingerprint != "" {
		if mgr := s.deps.Manager(); mgr != nil {
			mgr.ClearFingerprint(inc.Fingerprint)
		}
	}
	if evBus := s.bus(); evBus != nil {
		evBus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	return nil
}

// ConfirmAction disarms the Dead-Man's Switch timer on a local, remote, or cloud lock action.
func (s *IncidentService) ConfirmAction(ctx context.Context, actionID string) error {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return errors.New("action_id is required")
	}
	st := s.store()
	if st != nil {
		if rec, err := st.GetAction(ctx, actionID); err == nil && rec != nil {
			if rec.ActionType == "autonomous_cloud_lock" || rec.ActionType == "cloud_firewall_lock" {
				if rec.Status != core.ActionStatusApplied {
					return fmt.Errorf("cannot confirm cloud lock %s with status %q", rec.ID, rec.Status)
				}
				return st.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed)
			}
			var hubSrv *hub.Server
			if s.deps.HubServer != nil {
				hubSrv = s.deps.HubServer()
			}
			if hubSrv != nil && s.isRemoteNode(rec.NodeID) {
				if s.deps.ExecActionTool == nil {
					return errors.New("action executor unavailable")
				}
				if _, err := s.deps.ExecActionTool(ctx, rec.NodeID, "confirm_action", map[string]any{"action_id": actionID}); err != nil {
					return err
				}
				if err := st.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil {
					slog.Warn("confirmed remote action but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
					return err
				}
				return nil
			}
		}
	}
	if s.deps.UsesExecd != nil && s.deps.UsesExecd() {
		if s.deps.ExecActionTool == nil {
			return errors.New("action executor unavailable")
		}
		if _, err := s.deps.ExecActionTool(ctx, s.localNodeName(), "confirm_action", map[string]any{"action_id": actionID}); err != nil {
			return err
		}
		if st != nil {
			if err := st.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil && !errors.Is(err, core.ErrNotFound) {
				slog.Warn("confirmed execd action but failed to update hub store status", "action", actionID, "err", err)
			}
		}
		return nil
	}
	if s.deps.Journal == nil || s.deps.Journal() == nil {
		return errors.New("action journal unavailable")
	}
	return s.deps.Journal().ConfirmAction(ctx, actionID)
}

// UndoAction reverts a local, remote, or reversible cloud-lock action by ID.
func (s *IncidentService) UndoAction(ctx context.Context, actionID string) (string, error) {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return "", errors.New("action_id is required")
	}
	st := s.store()
	var rec *core.ActionRecord
	if st != nil {
		if loaded, err := st.GetAction(ctx, actionID); err == nil && loaded != nil {
			rec = loaded
			if rec.ActionType == "autonomous_cloud_lock" || rec.ActionType == "cloud_firewall_lock" {
				if rec.Status != core.ActionStatusApplied {
					return "", fmt.Errorf("cannot undo %s action %s with status %q", rec.ActionType, rec.ID, rec.Status)
				}
				if rec.UndoExpiresAt != nil && time.Now().UTC().After(*rec.UndoExpiresAt) {
					return "", fmt.Errorf("undo window expired at %s", rec.UndoExpiresAt.Format(time.RFC3339))
				}
				if s.deps.ResolveNode == nil || s.deps.CloudForNode == nil {
					return "", errors.New("cloud controller unavailable")
				}
				n, isLocal := s.deps.ResolveNode(ctx, rec.NodeID)
				ctrl := s.deps.CloudForNode(n, isLocal)
				unlocker, ok := ctrl.(cloudLockUnlocker)
				if !ok {
					return "", fmt.Errorf("cloud lock %s on %s is not reversible for provider %q", rec.ID, rec.NodeID, ctrl.ProviderName())
				}
				instID := firstNonEmpty(n.CloudInstanceID, rec.Target)
				if err := unlocker.FirewallUnlock(ctx, instID, rec.SnapshotJSON); err != nil {
					return "", fmt.Errorf("cloud firewall unlock on %s: %w", rec.NodeID, err)
				}
				if err := st.UpdateActionStatus(ctx, actionID, core.ActionStatusUndone); err != nil {
					slog.Warn("unlocked cloud firewall but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
					return "", err
				}
				return fmt.Sprintf("Unlocked cloud firewall on node %s (instance %s)", firstNonEmpty(n.Name, rec.NodeID), instID), nil
			}
			var hubSrv *hub.Server
			if s.deps.HubServer != nil {
				hubSrv = s.deps.HubServer()
			}
			if hubSrv != nil && s.isRemoteNode(rec.NodeID) {
				if s.deps.ExecActionTool == nil {
					return "", errors.New("action executor unavailable")
				}
				out, err := s.deps.ExecActionTool(ctx, rec.NodeID, "undo_action", map[string]any{"action_id": actionID})
				if err != nil {
					return out, err
				}
				if err := st.UpdateActionStatus(ctx, actionID, core.ActionStatusUndone); err != nil {
					slog.Warn("reverted remote action but failed to update hub store status", "action", actionID, "node", rec.NodeID, "err", err)
					return out, err
				}
				return fmt.Sprintf("Reverted %s on remote node %s (%s %s)", rec.ID, rec.NodeID, rec.ActionType, rec.Target), nil
			}
		}
	}
	if s.deps.UsesExecd != nil && s.deps.UsesExecd() {
		if s.deps.ExecActionTool == nil {
			return "", errors.New("action executor unavailable")
		}
		out, err := s.deps.ExecActionTool(ctx, s.localNodeName(), "undo_action", map[string]any{"action_id": actionID})
		if err != nil {
			return out, err
		}
		if st != nil {
			if err := st.UpdateActionStatus(ctx, actionID, core.ActionStatusUndone); err != nil && !errors.Is(err, core.ErrNotFound) {
				slog.Warn("reverted execd action but failed to update hub store status", "action", actionID, "err", err)
			}
		}
		if rec != nil {
			return fmt.Sprintf("Reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target), nil
		}
		return fmt.Sprintf("Reverted %s via execd", actionID), nil
	}
	if s.deps.Journal == nil || s.deps.Journal() == nil {
		return "", errors.New("action journal unavailable")
	}
	revertedRec, err := s.deps.Journal().UndoAction(ctx, actionID)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Reverted %s (%s %s)", revertedRec.ID, revertedRec.ActionType, revertedRec.Target), nil
}

// RecordBenignDismiss records a temporary suppression window for a dismissed benign_noise fingerprint.
func (s *IncidentService) RecordBenignDismiss(nodeID, fp string, sev core.Severity, now time.Time) {
	if s == nil {
		return
	}
	key := benignDismissKey(nodeID, fp)
	if key == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.benignDismissMu.Lock()
	defer s.benignDismissMu.Unlock()
	if s.benignDismissed == nil {
		s.benignDismissed = make(map[string]benignDismissEntry)
	}
	if _, exists := s.benignDismissed[key]; !exists && len(s.benignDismissed) >= maxBenignDismissEntries {
		for k, entry := range s.benignDismissed {
			if !now.Before(entry.expiresAt) {
				delete(s.benignDismissed, k)
			}
		}
		if len(s.benignDismissed) >= maxBenignDismissEntries {
			type kv struct {
				k string
				t time.Time
			}
			items := make([]kv, 0, len(s.benignDismissed))
			for k, entry := range s.benignDismissed {
				items = append(items, kv{k: k, t: entry.expiresAt})
			}
			sort.Slice(items, func(i, j int) bool {
				if !items[i].t.Equal(items[j].t) {
					return items[i].t.Before(items[j].t)
				}
				return items[i].k < items[j].k
			})
			target := maxBenignDismissEntries - max(1, maxBenignDismissEntries/8)
			for i := 0; i < len(items) && len(s.benignDismissed) > target; i++ {
				delete(s.benignDismissed, items[i].k)
			}
		}
	}
	s.benignDismissed[key] = benignDismissEntry{
		severity:  sev,
		expiresAt: now.Add(defaultBenignDismissCooldown),
	}
}

// IsBenignDismissSuppressed reports whether a signal matching (nodeID, fp, sev)
// is currently suppressed by a recent benign_noise auto-dismissal.
func (s *IncidentService) IsBenignDismissSuppressed(nodeID, fp string, sev core.Severity, now time.Time) bool {
	if s == nil {
		return false
	}
	key := benignDismissKey(nodeID, fp)
	if key == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.benignDismissMu.Lock()
	defer s.benignDismissMu.Unlock()
	entry, ok := s.benignDismissed[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.benignDismissed, key)
		return false
	}
	if severityLevel(sev) > severityLevel(entry.severity) {
		delete(s.benignDismissed, key)
		return false
	}
	return true
}

// TryAutoDismissBenignNoise transitions LLM-confirmed benign_noise incidents
// (with ActionNone) to IncidentStatusIgnored while strictly enforcing the hard
// protection floor and taint checks.
func (s *IncidentService) TryAutoDismissBenignNoise(ctx context.Context, inc *core.Incident) bool {
	if s == nil {
		return false
	}
	autonomous := s.deps.AutonomousEnabled != nil && s.deps.AutonomousEnabled()
	if !shouldAutoDismissBenignNoiseForMode(inc, autonomous) {
		return false
	}
	now := time.Now().UTC()
	if autonomous {
		inc.Summary = appendSummaryTag(inc.Summary, "[autonomous: closed benign_noise]")
	}
	inc.UpdatedAt = now

	if st := s.store(); st != nil {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		if cur, err := st.GetIncident(sCtx, inc.ID); err == nil && cur != nil {
			if strings.ToLower(strings.TrimSpace(cur.Status)) != core.IncidentStatusOpen {
				return false
			}
			if hasInjectionWarning(cur) {
				return false
			}
			if autonomous {
				if isHardProtectedFromAutonomousDismiss(cur) {
					return false
				}
			} else if isProtectedFromAutoDismiss(cur) {
				return false
			}
		}
		if err := saveIncidentTriage(sCtx, st, inc); err != nil {
			slog.Warn("save benign_noise triage before auto-dismiss failed", "incident", inc.ID, "err", err)
		}
		claimed := false
		if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
			var cErr error
			claimed, cErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if cErr != nil {
				slog.Warn("claim benign_noise incident for auto-dismiss failed", "incident", inc.ID, "err", cErr)
				return false
			}
			if !claimed {
				return false
			}
		}
		if err := st.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusIgnored); err != nil {
			slog.Warn("auto-dismiss benign_noise UpdateIncidentStatus failed", "incident", inc.ID, "err", err)
			if claimed {
				_ = st.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusOpen)
			}
			return false
		}
	}

	inc.Status = core.IncidentStatusIgnored
	s.RecordBenignDismiss(inc.NodeID, inc.Fingerprint, inc.Severity, now)
	if evBus := s.bus(); evBus != nil {
		evBus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("auto-dismissed benign_noise incident", "incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint, "autonomous", autonomous)
	return true
}

// TriageIncident orchestrates LLM triage with deterministic Tier-0 fallback,
// benign-noise auto-dismissal, SSH brute-force auto-ban, collector-deterministic
// autonomous remediation, and operator notification.
func (s *IncidentService) TriageIncident(ctx context.Context, inc *core.Incident) {
	if s == nil {
		return
	}
	var timeout time.Duration
	if s.deps.TriageTimeout != nil {
		timeout = s.deps.TriageTimeout()
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runDeterministic := false
	usedLLM := false
	notifyLimitKind := ""
	notifyLimitDetail := ""
	checkRouterLimit := false
	var eng core.AgentEngine
	if s.deps.ActiveEngine != nil {
		eng = s.deps.ActiveEngine()
	}
	var initialSeverity core.Severity
	if inc != nil {
		initialSeverity = inc.Severity
	}
	hasKey := s.deps.HasLLMKey != nil && s.deps.HasLLMKey()
	if eng != nil && hasKey && !eng.IsPaused() {
		callCtx := tCtx
		if inc != nil && inc.NodeID != "" {
			callCtx = llm.WithNodeID(tCtx, inc.NodeID)
		}
		if triaged, err := eng.TriageIncident(callCtx, inc); err == nil && triaged != nil {
			inc = triaged
			if inc.RecommendedAction == core.ActionCloudKill && initialSeverity != core.SeverityCritical {
				inc.RecommendedAction = core.ActionManual
				inc.CanResolve = false
				if st := s.store(); st != nil {
					sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
					_ = saveIncidentTriage(sCtx, st, inc)
					sCancel()
				}
			}
			if isTier0BudgetFallback(inc) {
				checkRouterLimit = true
				prevAction, prevCanResolve := inc.RecommendedAction, inc.CanResolve
				if inc.RecommendedAction == "" || inc.RecommendedAction == core.ActionNone || inc.RecommendedAction == core.ActionManual {
					applyDeterministicAction(inc)
				}
				if inc.RecommendedAction != prevAction || inc.CanResolve != prevCanResolve {
					runDeterministic = true
				}
			} else {
				usedLLM = true
			}
		} else if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				slog.Debug("agent triage canceled during shutdown", "incident", inc.ID, "err", err)
				return
			}
			if errors.Is(err, agent.ErrPaused) {
				slog.Info("agent paused; falling back to tier-0 deterministic triage", "incident", inc.ID)
			} else {
				if errors.Is(err, llm.ErrBudgetExceeded) {
					notifyLimitKind, notifyLimitDetail = "budget", err.Error()
				} else if errors.Is(err, llm.ErrCircuitOpen) {
					notifyLimitKind, notifyLimitDetail = "circuit", err.Error()
				} else {
					checkRouterLimit = true
				}
				slog.Warn("agent triage failed; falling back to tier-0 deterministic triage", "incident", inc.ID, "err", err)
			}
			if inc != nil {
				runDeterministic = true
			}
		}
	} else if inc != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		// Cover no-LLM-key, nil engine, AND eng.IsPaused() so incidents never stay
		// untriaged with inc.Verdict == "" in a notification loop.
		runDeterministic = true
	}

	if runDeterministic && inc != nil {
		applyDeterministicTriage(inc)
		if st := s.store(); st != nil {
			sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := saveIncidentTriage(sCtx, st, inc); err != nil {
				slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
			}
			sCancel()
		}
	}

	if usedLLM && inc != nil {
		if s.TryAutoDismissBenignNoise(ctx, inc) {
			return
		}
	}

	autoBanned := false
	if inc != nil && s.deps.TryAutoBanSSHBrute != nil {
		autoBanned = s.deps.TryAutoBanSSHBrute(ctx, inc, !usedLLM)
	}
	// In autonomous mode, LLM contributes human-readable summary/explanation while
	// TryAutonomous enforces the strict collector-deterministic eligibility gate
	// (isDeterministicallyAutonomousEligible) so arbitrary LLM targets never auto-execute.
	if !autoBanned && inc != nil && s.deps.TryAutonomous != nil {
		_ = s.deps.TryAutonomous(ctx, inc, usedLLM)
	}

	if runDeterministic && inc != nil && !autoBanned {
		if evBus := s.bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
	}
	if notifyLimitKind != "" && s.deps.NotifyLLMLimitOnce != nil {
		s.deps.NotifyLLMLimitOnce(tCtx, notifyLimitKind, notifyLimitDetail)
	} else if checkRouterLimit && s.deps.NotifyLLMLimitRouter != nil {
		s.deps.NotifyLLMLimitRouter(tCtx)
	}
	if s.deps.NotifyIncident != nil {
		// OnMayday already notifies immediately for open remote tamper/MAYDAY alerts;
		// only emit follow-up triage notification if the incident was contained/resolved
		// or is not an open remote hub-mayday card.
		skipDuplicateRemoteMayday := inc != nil && s.isRemoteNode(inc.NodeID) && isHubTamperOrMaydayIncident(inc) && inc.Status == core.IncidentStatusOpen
		if !skipDuplicateRemoteMayday {
			nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer nCancel()
			s.deps.NotifyIncident(nCtx, inc)
		}
	}
}

// IngestSignal persists signals as incidents and dispatches eligible items to the bounded triage pool.
func (s *IncidentService) IngestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) bool {
	if s == nil {
		return false
	}
	st := s.store()
	evBus := s.bus()

	if checkLocalDeploy {
		if s.deps.DeployPhaseForNode != nil && ShouldSuppressInDeployPhase(s.deps.DeployPhaseForNode(sig.NodeID), sig) {
			return false
		}
	} else {
		if s.deps.RemoteWorkPhase != nil && ShouldSuppressInDeployPhase(s.deps.RemoteWorkPhase(sig.NodeID), sig) {
			return false
		}
		if isSignalTrusted(sCtx, st, sig) {
			return true
		}
	}
	if sig.Source == "vulns" {
		handledByAssess := false
		var vulnsCol *collector.VulnsCollector
		if s.deps.Vulns != nil {
			vulnsCol = s.deps.Vulns()
		}
		localName := s.localNodeName()
		if st != nil && vulnsCol != nil && (sig.NodeID == "" || sig.NodeID == localName) {
			localNode := firstNonEmpty(sig.NodeID, localName)
			findings := vulnsCol.LatestVulns()
			complete := vulnsCol.LastScanComplete()
			if err := syncLocalNodeVulns(sCtx, st, localNode, findings, complete); err != nil {
				slog.Warn("sync local vulns failed", "node", localNode, "count", len(findings), "complete", complete, "err", err)
			}
			if s.deps.MaybeAssessVulns != nil {
				handledByAssess = s.deps.MaybeAssessVulns(sCtx, localNode, findings)
			}
		} else if sig.NodeID != "" && sig.NodeID != localName && st != nil {
			if findings, err := st.ListVulns(sCtx, sig.NodeID, core.VulnStatusOpen); err == nil && len(findings) > 0 {
				if s.deps.MaybeAssessVulns != nil {
					handledByAssess = s.deps.MaybeAssessVulns(sCtx, sig.NodeID, findings)
				}
			}
		}
		hasKey := s.deps.HasLLMKey != nil && s.deps.HasLLMKey()
		if handledByAssess || hasKey {
			return true
		}
	}

	// Do not persist open incidents for SeverityInfo signals (publish on bus + debug log only).
	if sig.Severity == core.SeverityInfo {
		if evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:    "signal_info",
				NodeID:  sig.NodeID,
				Payload: sig,
				TS:      time.Now().UTC(),
			})
		}
		slog.Debug("info signal observed (not persisted as open incident)",
			"node", sig.NodeID, "source", sig.Source, "fingerprint", sig.Fingerprint, "title", sig.Title)
		return true
	}

	if sig.Fingerprint != "" && s.IsBenignDismissSuppressed(sig.NodeID, sig.Fingerprint, sig.Severity, time.Now().UTC()) {
		return true
	}

	var prevSeverity core.Severity
	if sig.Fingerprint != "" && st != nil {
		if existing, err := st.GetIncidentByFingerprint(sCtx, sig.NodeID, sig.Fingerprint); err == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			prevSeverity = existing.Severity
		}
	}

	var red *policy.Redactor
	if s.deps.Redactor != nil {
		red = s.deps.Redactor()
	}
	inc, isNew := upsertSignalIncident(sCtx, st, red, sig)
	if inc == nil {
		return false
	}
	escalated := !isNew && prevSeverity != "" && severityLevel(inc.Severity) > severityLevel(prevSeverity)
	needsRetry := !isNew && inc.Verdict == ""
	shouldTriage := isNew || sig.ForceImmediate || escalated || needsRetry
	aiMode := core.AIModeBalanced
	if s.deps.AIMode != nil {
		aiMode = s.deps.AIMode()
	}
	var pool *triagePool
	if s.deps.TriagePool != nil {
		pool = s.deps.TriagePool()
	}
	protectedCore := isProtectedAIModeSignal(sig, inc)
	isDDOSWarn := sig.Source == "ddos_logs" && inc.Severity == core.SeverityWarn
	routeToTier0 := isDDOSWarn
	if !routeToTier0 && shouldTriage && !protectedCore {
		fpLower := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
		autoBanOn := s.deps.AutoBanEnabled != nil && s.deps.AutoBanEnabled()
		switch aiMode {
		case core.AIModeEco:
			if isPerIPDDOSSignal(sig) || isRoutineServicesOrSurvivalSignal(sig, inc) {
				routeToTier0 = true
			}
		case core.AIModeBalanced:
			if strings.HasPrefix(fpLower, "id_enum:") {
				routeToTier0 = true
			} else if strings.HasPrefix(fpLower, "path_traversal:") && isDDOSPathTraversalWithoutSuccess(inc) {
				routeToTier0 = true
			} else if strings.HasPrefix(fpLower, "ssh_brute:") && autoBanOn && sshBruteFailures(inc) >= 10 {
				if ip := extractBlockableTargetIP(inc); isAutoBannablePublicIP(ip) && !policy.IsKnownCDNIP(ip) {
					routeToTier0 = true
				}
			} else if isPerIPDDOSSignal(sig) && pool != nil && !pool.allowPerIPDDOSLLM(inc.NodeID) {
				routeToTier0 = true
			}
		default: // core.AIModeDeep
			if isPerIPDDOSSignal(sig) {
				if strings.HasPrefix(fpLower, "id_enum:") {
					routeToTier0 = true
				} else if pool != nil && !pool.allowPerIPDDOSLLM(inc.NodeID) {
					routeToTier0 = true
				}
			}
		}
	}
	var dailyBudget float64
	if s.deps.DailyBudgetUSD != nil {
		dailyBudget = s.deps.DailyBudgetUSD()
	}
	if !routeToTier0 && shouldTriage && s.isRemoteNode(sig.NodeID) && pool != nil && !pool.allowRemoteNodeLLMWithBudget(inc.NodeID, inc.Severity, dailyBudget) {
		slog.Warn("remote node LLM triage quota exceeded; degrading to Tier-0 deterministic triage",
			"node", sig.NodeID, "source", sig.Source, "severity", inc.Severity, "fingerprint", inc.Fingerprint)
		routeToTier0 = true
	}

	if !(routeToTier0 && shouldTriage) && evBus != nil {
		evBus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	if !shouldTriage {
		return true
	}
	if routeToTier0 {
		tier0Ctx := context.WithoutCancel(sCtx)
		if pool != nil {
			pool.dispatchTier0(inc, func(cp *core.Incident) {
				s.TriageDeterministic(tier0Ctx, cp)
			})
		} else {
			s.TriageDeterministic(tier0Ctx, inc)
		}
		return true
	}

	if pool == nil {
		s.TriageDeterministic(context.WithoutCancel(sCtx), inc)
		return true
	}
	res := pool.enqueueWithCooldownResult(inc, isNew || escalated)
	if res == enqueueQueueFull && (sig.ForceImmediate || sig.Severity == core.SeverityCritical || inc.Severity == core.SeverityCritical) {
		emergCtx := context.WithoutCancel(sCtx)
		slog.Warn("triage queue full for critical/immediate incident; dispatching on emergency fast-path",
			"incident", inc.ID, "node", inc.NodeID, "source", inc.Source, "severity", inc.Severity)
		pool.dispatchEmergency(inc, func(cp *core.Incident) {
			s.TriageDeterministic(emergCtx, cp)
		})
	} else if res == enqueueQueueFull && s.isRemoteNode(sig.NodeID) {
		tier0Ctx := context.WithoutCancel(sCtx)
		pool.dispatchTier0(inc, func(cp *core.Incident) {
			s.TriageDeterministic(tier0Ctx, cp)
		})
	}
	return true
}

// TriageDeterministic executes $0 deterministic Tier-0 triage, persists, runs
// SSH brute-force auto-ban if applicable, and emits UI/operator notifications.
func (s *IncidentService) TriageDeterministic(ctx context.Context, inc *core.Incident) {
	if s == nil || inc == nil {
		return
	}
	applyDeterministicTriage(inc)
	if st := s.store(); st != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := saveIncidentTriage(sCtx, st, inc); err != nil {
			slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
		}
		sCancel()
	}
	autoBanned := false
	if s.deps.TryAutoBanSSHBrute != nil {
		autoBanned = s.deps.TryAutoBanSSHBrute(ctx, inc, true)
	}
	if !autoBanned {
		if evBus := s.bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
		}
	}
	if s.deps.NotifyIncident != nil {
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		skipDuplicateRemoteMayday := s.isRemoteNode(inc.NodeID) && isHubTamperOrMaydayIncident(inc) && inc.Status == core.IncidentStatusOpen
		if !skipDuplicateRemoteMayday {
			s.deps.NotifyIncident(nCtx, inc)
		}
	}
}

// EnqueueRemoteMayday subjects incoming remote MAYDAY events to per-node LLM
// quota/USD budget and falls back to bounded deterministic Tier-0 triage instead
// of spawning parallel LLM calls on an emergency storm.
func (s *IncidentService) EnqueueRemoteMayday(ctx context.Context, nodeID string, inc *core.Incident) {
	if s == nil || inc == nil || s.deps.TriagePool == nil {
		return
	}
	pool := s.deps.TriagePool()
	if pool == nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(inc.Status), core.IncidentStatusOpen) {
		return
	}
	var dailyBudget float64
	if s.deps.DailyBudgetUSD != nil {
		dailyBudget = s.deps.DailyBudgetUSD()
	}
	detCtx := context.WithoutCancel(ctx)
	if !pool.allowRemoteNodeLLMWithBudget(nodeID, core.SeverityCritical, dailyBudget) {
		slog.Warn("remote node MAYDAY LLM triage quota exceeded; degrading to Tier-0 deterministic triage",
			"node", nodeID, "incident", inc.ID, "fingerprint", inc.Fingerprint)
		pool.dispatchTier0(inc, func(cp *core.Incident) {
			s.TriageDeterministic(detCtx, cp)
		})
		return
	}
	res := pool.enqueueWithCooldownResult(inc, true)
	if res == enqueueQueueFull {
		slog.Warn("triage queue full for remote MAYDAY; dispatching bounded deterministic triage without LLM",
			"node", nodeID, "incident", inc.ID, "fingerprint", inc.Fingerprint)
		pool.dispatchEmergency(inc, func(cp *core.Incident) {
			s.TriageDeterministic(detCtx, cp)
		})
	}
}
