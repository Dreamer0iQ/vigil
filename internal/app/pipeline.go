package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/web"
)

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

type vulnGenerationProvider interface {
	Generation() uint64
}

type vulnScanCompletenessProvider interface {
	LastScanComplete() bool
}

func severityLevel(s core.Severity) int {
	switch s {
	case core.SeverityInfo:
		return 1
	case core.SeverityWarn:
		return 2
	case core.SeverityHigh:
		return 3
	case core.SeverityCritical:
		return 4
	default:
		return 0
	}
}

// ShouldSuppressInDeployPhase reports whether a signal should be muted while
// inside a deploy/settling window. Critical, compromise, canary, tamper, and
// persistence signals are never suppressed.
func ShouldSuppressInDeployPhase(phase core.DeployPhase, sig core.Signal) bool {
	if phase == core.DeployNormal {
		return false
	}
	if sig.ForceImmediate || sig.Severity == core.SeverityCritical {
		return false
	}
	src := strings.ToLower(sig.Source)
	fp := strings.ToLower(sig.Fingerprint)
	title := strings.ToLower(sig.Title)
	for _, needle := range []string{"canary", "tamper", "compromise", "log_truncat", "log_integrity", "identity", "persistence"} {
		if strings.Contains(src, needle) || strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return false
		}
	}
	return true
}
func (a *App) activeEngine() core.AgentEngine {
	if a.routedEngine != nil {
		return a.routedEngine
	}
	if a.engine != nil {
		return a.engine
	}
	return nil
}

// isKeylessLocalLLM reports whether preset or baseURL targets a local OpenAI-compatible
// inference server (Ollama, vLLM, LM Studio, or loopback base_url) that runs without an API key.
func isKeylessLocalLLM(preset, baseURL string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	}
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.Trim(strings.ToLower(strings.TrimSpace(u.Hostname())), "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isLLMProviderConfigured(cfg config.ProviderConfig) bool {
	if strings.TrimSpace(cfg.APIKey) != "" {
		return true
	}
	return isKeylessLocalLLM(cfg.Preset, cfg.BaseURL)
}

func (a *App) dailyBudgetUSD() float64 {
	if a == nil {
		return 0
	}
	a.cfgMu.RLock()
	var b float64
	if a.cfg != nil {
		b = a.cfg.Provider.DailyBudgetUSD
	}
	a.cfgMu.RUnlock()
	return b
}

func (a *App) hasLLMKey() bool {
	a.cfgMu.RLock()
	configured := a.cfg != nil && isLLMProviderConfigured(a.cfg.Provider)
	a.cfgMu.RUnlock()
	return configured
}

func (a *App) isPaused() bool {
	if a == nil {
		return false
	}
	if eng := a.activeEngine(); eng != nil {
		return eng.IsPaused()
	}
	return false
}

// AnalyzeIncident runs on-demand read-only LLM triage and remediation planning
// on an open incident (routing through hubRoutingEngine for local or remote
// nodes), persists the updated triage via SaveTriageResult, and publishes
// incident_updated on the EventBus.
func (a *App) AnalyzeIncident(ctx context.Context, incidentID string) (*core.Incident, error) {
	id := strings.TrimSpace(incidentID)
	if id == "" {
		return nil, core.ErrNotFound
	}
	if a == nil || a.sub == nil || a.sub.Store == nil {
		return nil, errors.New("incident store unavailable")
	}
	inc, err := a.sub.Store.GetIncident(ctx, id)
	if err != nil {
		return nil, err
	}
	if inc == nil {
		return nil, core.ErrNotFound
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return nil, fmt.Errorf("%w: incident %s has status %q", web.ErrIncidentNotAnalyzable, inc.ID, inc.Status)
	}
	if a.isPaused() {
		return nil, fmt.Errorf("%w: agent is paused; resume kill-switch to analyze incidents", web.ErrAnalysisUnavailable)
	}
	if !a.hasLLMKey() {
		return nil, fmt.Errorf("%w: LLM provider not configured; set an API key or local provider first", web.ErrAnalysisUnavailable)
	}
	eng := a.activeEngine()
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
	if casStore, ok := a.sub.Store.(core.IncidentTriageCASStore); ok {
		saved, sErr := casStore.SaveTriageResultIfOpen(saveCtx, *updated)
		if sErr != nil {
			return nil, fmt.Errorf("persist analyzed incident %s: %w", inc.ID, sErr)
		}
		if !saved {
			return nil, fmt.Errorf("%w: incident %s was modified or closed during analysis", web.ErrIncidentNotAnalyzable, inc.ID)
		}
	} else if err := saveIncidentTriage(saveCtx, a.sub.Store, updated); err != nil {
		return nil, fmt.Errorf("persist analyzed incident %s: %w", inc.ID, err)
	}
	if fresh, getErr := a.sub.Store.GetIncident(saveCtx, id); getErr == nil && fresh != nil {
		updated = fresh
	}
	if a.sub.Bus != nil {
		ts := updated.UpdatedAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     updated.NodeID,
			IncidentID: updated.ID,
			Payload:    *updated,
			TS:         ts,
		})
	}
	return updated, nil
}

func saveIncidentTriage(ctx context.Context, st core.Store, inc *core.Incident) error {
	if st == nil || inc == nil {
		return nil
	}
	if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
		return atomicStore.SaveTriageResult(ctx, *inc)
	}
	return st.SaveIncident(ctx, inc)
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	timeout := a.triageTimeout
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
	eng := a.activeEngine()
	if eng != nil && a.hasLLMKey() && !eng.IsPaused() {
		callCtx := tCtx
		if inc != nil && inc.NodeID != "" {
			callCtx = llm.WithNodeID(tCtx, inc.NodeID)
		}
		if triaged, err := eng.TriageIncident(callCtx, inc); err == nil && triaged != nil {
			inc = triaged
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
		if a.sub != nil && a.sub.Store != nil {
			sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
				slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
			}
			sCancel()
		}
	}

	if usedLLM && inc != nil {
		if a.tryAutoDismissBenignNoise(ctx, inc) {
			return
		}
	}

	autoBanned := false
	if inc != nil {
		autoBanned = a.tryAutoBanSSHBrute(ctx, inc, !usedLLM)
	}
	if !autoBanned && inc != nil {
		_ = a.tryAutonomousRemediate(ctx, inc, usedLLM)
	}

	if runDeterministic && inc != nil && !autoBanned && a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	if notifyLimitKind != "" {
		a.notifyLLMLimitOnce(tCtx, notifyLimitKind, notifyLimitDetail)
	} else if checkRouterLimit {
		a.notifyLLMLimitFromRouter(tCtx)
	}
	if a.notifierFn != nil {
		// OnMayday already notifies immediately for open remote tamper/MAYDAY alerts;
		// only emit follow-up triage notification if the incident was contained/resolved
		// or is not an open remote hub-mayday card.
		skipDuplicateRemoteMayday := inc != nil && a.isRemoteNode(inc.NodeID) && isHubTamperOrMaydayIncident(inc) && inc.Status == core.IncidentStatusOpen
		if !skipDuplicateRemoteMayday {
			// Detach from expired triage context so operator alerts are never dropped on timeout.
			nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer nCancel()
			a.notifierFn(nCtx, inc)
		}
	}
}

// ingestSignal persists signals as incidents and dispatches eligible items to the bounded triage pool.
// Returns true when the signal was accepted/handled and false when suppressed in Deploy Quiet Mode
// or failed to persist so Manager.SetSignalHandlerWithResult avoids suppressing unaccepted signals.
func (a *App) ingestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) bool {
	if checkLocalDeploy {
		if ShouldSuppressInDeployPhase(a.deployPhaseForNode(sig.NodeID), sig) {
			return false
		}
	} else {
		if ShouldSuppressInDeployPhase(a.remoteWorkPhase(sig.NodeID), sig) {
			return false
		}
		if isSignalTrusted(sCtx, a.sub.Store, sig) {
			return true
		}
	}
	if sig.Source == "vulns" {
		handledByAssess := false
		if a.sub.Store != nil && a.sub.Vulns != nil && (sig.NodeID == "" || sig.NodeID == a.localNodeName()) {
			localNode := firstNonEmpty(sig.NodeID, a.localNodeName())
			findings := a.sub.Vulns.LatestVulns()
			complete := a.sub.Vulns.LastScanComplete()
			if err := syncLocalNodeVulns(sCtx, a.sub.Store, localNode, findings, complete); err != nil {
				slog.Warn("sync local vulns failed", "node", localNode, "count", len(findings), "complete", complete, "err", err)
			}
			handledByAssess = a.maybeAssessVulns(sCtx, localNode, findings)
		} else if sig.NodeID != "" && sig.NodeID != a.localNodeName() && a.sub.Store != nil {
			if findings, err := a.sub.Store.ListVulns(sCtx, sig.NodeID, core.VulnStatusOpen); err == nil && len(findings) > 0 {
				handledByAssess = a.maybeAssessVulns(sCtx, sig.NodeID, findings)
			}
		}
		// Never fall through to generic TriageIncident for source=="vulns" when AssessVulns
		// handled it or when an LLM provider is configured.
		if handledByAssess || a.hasLLMKey() {
			return true
		}
	}

	// Do not persist open incidents for SeverityInfo signals (publish on bus + debug log only).
	if sig.Severity == core.SeverityInfo {
		if a.sub != nil && a.sub.Bus != nil {
			a.sub.Bus.Publish(core.BusEvent{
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

	if sig.Fingerprint != "" && a.isBenignDismissSuppressed(sig.NodeID, sig.Fingerprint, sig.Severity, time.Now().UTC()) {
		return true
	}

	var prevSeverity core.Severity
	if sig.Fingerprint != "" && a.sub != nil && a.sub.Store != nil {
		if existing, err := a.sub.Store.GetIncidentByFingerprint(sCtx, sig.NodeID, sig.Fingerprint); err == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			prevSeverity = existing.Severity
		}
	}

	inc, isNew := upsertSignalIncident(sCtx, a.sub.Store, a.sub.Redactor, sig)
	if inc == nil {
		return false
	}
	escalated := !isNew && prevSeverity != "" && severityLevel(inc.Severity) > severityLevel(prevSeverity)
	needsRetry := !isNew && inc.Verdict == ""
	shouldTriage := isNew || sig.ForceImmediate || escalated || needsRetry
	aiMode := a.aiMode()
	protectedCore := isProtectedAIModeSignal(sig, inc)
	isDDOSWarn := sig.Source == "ddos_logs" && inc.Severity == core.SeverityWarn
	routeToTier0 := isDDOSWarn
	if !routeToTier0 && shouldTriage && !protectedCore {
		fpLower := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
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
			} else if strings.HasPrefix(fpLower, "ssh_brute:") && a.autoBanSSHBruteEnabled() && sshBruteFailures(inc) >= 10 {
				if ip := extractBlockableTargetIP(inc); isAutoBannablePublicIP(ip) && !policy.IsKnownCDNIP(ip) {
					routeToTier0 = true
				}
			} else if isPerIPDDOSSignal(sig) && a.triage != nil && !a.triage.allowPerIPDDOSLLM(inc.NodeID) {
				routeToTier0 = true
			}
		default: // core.AIModeDeep
			if isPerIPDDOSSignal(sig) {
				if strings.HasPrefix(fpLower, "id_enum:") {
					routeToTier0 = true
				} else if a.triage != nil && !a.triage.allowPerIPDDOSLLM(inc.NodeID) {
					routeToTier0 = true
				}
			}
		}
	}
	if !routeToTier0 && shouldTriage && a.isRemoteNode(sig.NodeID) && a.triage != nil && !a.triage.allowRemoteNodeLLMWithBudget(inc.NodeID, inc.Severity, a.dailyBudgetUSD()) {
		slog.Warn("remote node LLM triage quota exceeded; degrading to Tier-0 deterministic triage",
			"node", sig.NodeID, "source", sig.Source, "severity", inc.Severity, "fingerprint", inc.Fingerprint)
		routeToTier0 = true
	}

	if !(routeToTier0 && shouldTriage) && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         time.Now().UTC(),
		})
	}
	if !shouldTriage {
		return true
	}
	if routeToTier0 {
		tier0Ctx := context.WithoutCancel(sCtx)
		if a.triage != nil {
			a.triage.dispatchTier0(inc, func(cp *core.Incident) {
				a.triageDeterministic(tier0Ctx, cp)
			})
		} else {
			a.triageDeterministic(tier0Ctx, inc)
		}
		return true
	}

	if a.triage == nil {
		a.triageDeterministic(context.WithoutCancel(sCtx), inc)
		return true
	}
	res := a.triage.enqueueWithCooldownResult(inc, isNew || escalated)
	// Priority fast-path: if the normal triage queue is flooded/full, NEVER drop
	// Critical or ForceImmediate signals (MAYDAY, canary, tamper, OOM) — immediately
	// run deterministic triage + persist + notify in the dedicated bounded emergency lane.
	if res == enqueueQueueFull && (sig.ForceImmediate || sig.Severity == core.SeverityCritical || inc.Severity == core.SeverityCritical) {
		emergCtx := context.WithoutCancel(sCtx)
		slog.Warn("triage queue full for critical/immediate incident; dispatching on emergency fast-path",
			"incident", inc.ID, "node", inc.NodeID, "source", inc.Source, "severity", inc.Severity)
		a.triage.dispatchEmergency(inc, func(cp *core.Incident) {
			a.triageDeterministic(emergCtx, cp)
		})
	} else if res == enqueueQueueFull && a.isRemoteNode(sig.NodeID) {
		tier0Ctx := context.WithoutCancel(sCtx)
		a.triage.dispatchTier0(inc, func(cp *core.Incident) {
			a.triageDeterministic(tier0Ctx, cp)
		})
	}
	return true
}

func (a *App) triageDeterministic(ctx context.Context, inc *core.Incident) {
	if inc == nil {
		return
	}
	applyDeterministicTriage(inc)
	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save tier-0 triaged incident failed", "incident", inc.ID, "err", err)
		}
		sCancel()
	}
	autoBanned := a.tryAutoBanSSHBrute(ctx, inc, true)
	if !autoBanned && a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	if a.notifierFn != nil {
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		skipDuplicateRemoteMayday := inc != nil && a.isRemoteNode(inc.NodeID) && isHubTamperOrMaydayIncident(inc) && inc.Status == core.IncidentStatusOpen
		if !skipDuplicateRemoteMayday {
			a.notifierFn(nCtx, inc)
		}
	}
}

// enqueueRemoteMaydayForTriage subjects incoming remote MAYDAY events to the per-node
// LLM quota/USD budget and falls back to bounded deterministic Tier-0 triage instead
// of spawning parallel LLM calls on an emergency storm.
func (a *App) enqueueRemoteMaydayForTriage(ctx context.Context, nodeID string, inc *core.Incident) {
	if a == nil || inc == nil || a.triage == nil {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(inc.Status), core.IncidentStatusOpen) {
		return
	}
	detCtx := context.WithoutCancel(ctx)
	if !a.triage.allowRemoteNodeLLMWithBudget(nodeID, core.SeverityCritical, a.dailyBudgetUSD()) {
		slog.Warn("remote node MAYDAY LLM triage quota exceeded; degrading to Tier-0 deterministic triage",
			"node", nodeID, "incident", inc.ID, "fingerprint", inc.Fingerprint)
		a.triage.dispatchTier0(inc, func(cp *core.Incident) {
			a.triageDeterministic(detCtx, cp)
		})
		return
	}
	res := a.triage.enqueueWithCooldownResult(inc, true)
	if res == enqueueQueueFull {
		slog.Warn("triage queue full for remote MAYDAY; dispatching bounded deterministic triage without LLM",
			"node", nodeID, "incident", inc.ID, "fingerprint", inc.Fingerprint)
		a.triage.dispatchEmergency(inc, func(cp *core.Incident) {
			a.triageDeterministic(detCtx, cp)
		})
	}
}

func upsertSignalIncident(ctx context.Context, st core.Store, red *policy.Redactor, sig core.Signal) (*core.Incident, bool) {
	if st == nil {
		return nil, false
	}
	// Always stamp incidents.created_at / updated_at with Hub clock and clamp
	// any future remote sig.TS so compromised nodes cannot poison time windows.
	now := time.Now().UTC()
	if !sig.TS.IsZero() && sig.TS.UTC().After(now) {
		sig.TS = now
	}

	rawBytes, _ := json.MarshalIndent(sig.RawData, "", "  ")
	evidence := string(rawBytes)
	if red != nil {
		evidence, _ = red.Redact(evidence)
	}

	inc := &core.Incident{
		ID:          newIncidentID(),
		NodeID:      sig.NodeID,
		Source:      sig.Source,
		Title:       sig.Title,
		Severity:    sig.Severity,
		Evidence:    evidence,
		Status:      core.IncidentStatusOpen,
		Fingerprint: sig.Fingerprint,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	saved, isNew, err := st.UpsertSignalIncident(ctx, inc)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			slog.Debug("upsert signal incident canceled during shutdown", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		} else {
			slog.Warn("upsert signal incident failed", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		}
		return nil, false
	}
	return saved, isNew
}
