package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
)

// --- Core workflows ---

// TriageIncident performs dual-pass sanitization and read-only parallel investigation
// on inc, escalating to Tier 2 when Tier 1 returns VerdictCompromise and Tier 2 is configured.
func (e *Engine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if inc == nil {
		return nil, errors.New("incident is nil")
	}
	router := e.Router()
	if router == nil {
		return nil, errors.New("LLM router is not configured")
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return inc, err
	}
	defer cleanup()

	e.ensureIncidentDefaults(inc)
	initialSeverity := inc.Severity
	collectorCriticalIntrusion := initialSeverity == core.SeverityCritical && isCollectorConfirmedCriticalIntrusion(inc)
	stepNum := 0
	aiMode := e.effectiveAIMode(router)
	protected := isProtectedSecurityIncident(inc)

	// Pass 1: skip LLM sanitize for strictly typed/numeric internal survival and
	// service_down collector signals; all other sources go through the tool-free
	// prompt-injection sanitizer with compact JSON evidence.
	var (
		sanitized       SanitizedEvidence
		injectionBanner string
	)
	if detSan, ok := buildDeterministicStructuredSanitized(inc); ok {
		sanitized = detSan
	} else {
		var sanErr error
		sanitized, sanErr = e.runSanitizePass(runCtx, router, inc.ID, inc.NodeID, "title: "+inc.Title+"\nsource: "+inc.Source+"\nevidence:\n"+compactJSONString(inc.Evidence), &stepNum)
		if sanErr != nil {
			if errors.Is(sanErr, llm.ErrBudgetExceeded) || errors.Is(sanErr, llm.ErrCircuitOpen) {
				applyDeterministicTriage(inc)
				e.saveTriageAndPublishIncident(ctx, inc)
				return inc, nil
			}
			return inc, sanErr
		}
		injectionBanner = e.handleInjectionSignals(ctx, inc, core.PhaseTriage, sanitized, &stepNum)
	}

	// Pass 2: privileged read-only loop using ONLY typed sanitized facts.
	// When Pass-1 detected prompt injection, withhold Pass-1 LLM-authored prose completely
	// and pass only immutable collector metadata + hashed fingerprint.
	hostPrefix := e.buildHostContextPrefix(runCtx, inc.NodeID)
	var sanitizedJSON string
	if len(sanitized.InjectionSignals) > 0 {
		sanitizedJSON = buildLockedResolveContextJSON(inc, buildCollectorTargetScope(inc, core.ActionNone))
	} else {
		b, _ := json.Marshal(sanitized)
		sanitizedJSON = string(b)
	}
	userMsg := fmt.Sprintf("Incident ID: %s\nSource: %s\nInitial Severity: %s\nSanitized Evidence JSON:\n%s",
		inc.ID, inc.Source, inc.Severity, sanitizedJSON)

	var survivalEvidenceAcc *collectorEvidenceAccumulator
	if strings.EqualFold(strings.TrimSpace(inc.Source), "survival") {
		survivalEvidenceAcc = newDiskOnlyEvidenceAccumulator()
	}

	triageDT, triageMT, triageTurns, triageToolBytes := aiModePolicyFor(aiMode, core.PhaseTriage, protected)
	if aiMode == core.AIModeEco && protected && !isCriticalOrIntrusionIncident(inc) {
		triageDT = true
	}

	loopRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:         inc.ID,
		nodeID:             inc.NodeID,
		phase:              core.PhaseTriage,
		systemPrompt:       sysTriage,
		hostPrefix:         hostPrefix,
		userPrompt:         userMsg,
		evidenceCollector:  survivalEvidenceAcc,
		disableThinking:    triageDT,
		maxTokens:          triageMT,
		maxTurns:           triageTurns,
		maxToolOutputBytes: triageToolBytes,
	}, &stepNum)
	pass2Tainted := loopRes.Tainted
	pass2Signals := append([]string(nil), loopRes.Signals...)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			applyDeterministicTriage(inc)
			if pass2Tainted {
				injectionBanner = appendWarningBanner(injectionBanner, formatPass2InjectionBanner(pass2Signals))
				inc.CanResolve = false
			}
			inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
			e.saveTriageAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	evidenceChanged := false
	if survivalEvidenceAcc != nil {
		merged := mergeSafeCacheTargetsIntoEvidence(inc.Evidence, survivalEvidenceAcc)
		if merged != inc.Evidence {
			inc.Evidence = merged
			evidenceChanged = true
		}
	}
	verdict := parseVerdictForSource(loopRes.Text, inc.Severity, inc.Source)

	// Escalate to Tier 2 when compromise is detected and Tier 2 is available.
	// Wrap Tier-1's untrusted verdict JSON inside escaped <untrusted_tool_output> delimiters.
	if verdict.Verdict == core.VerdictCompromise && router.HasTier2() {
		escPrompt := fmt.Sprintf("Incident ID: %s\nSource: %s\nSanitized Evidence JSON:\n%s\nTier-1 Compromise Finding:\n%s",
			inc.ID, inc.Source, sanitizedJSON, wrapUntrustedToolOutput("tier1_verdict", mustMarshalJSON(verdict)))
		escRes, escErr := e.runLoop(runCtx, router, loopParams{
			incidentID:   inc.ID,
			nodeID:       inc.NodeID,
			phase:        core.PhaseTriage,
			systemPrompt: sysEscalate,
			hostPrefix:   hostPrefix,
			userPrompt:   escPrompt,
			escalate:     true,
		}, &stepNum)
		if escRes.Tainted {
			pass2Tainted = true
			pass2Signals = append(pass2Signals, escRes.Signals...)
		}
		if escErr == nil {
			if escVerdict, ok := parseVerdictStrict(escRes.Text, verdict.Severity); ok {
				verdict = enforceVerdictActionInvariants(inc.Source, escVerdict)
			} else {
				e.recordStep(ctx, inc.NodeID, &core.AgentStep{
					IncidentID: inc.ID,
					StepNum:    nextStep(&stepNum),
					Phase:      core.PhaseTriage,
					Reasoning:  "tier2 escalation returned invalid verdict JSON; retaining tier1 compromise verdict",
				})
			}
		} else if errors.Is(escErr, context.Canceled) {
			return inc, escErr
		} else {
			// Keep confirmed Tier-1 compromise verdict on timeout, budget cap, or provider error
			// so compromise alerting is never silently dropped.
			slog.Warn("agent: tier2 escalation failed; retaining confirmed tier1 compromise verdict",
				"incident_id", inc.ID,
				"node_id", inc.NodeID,
				"phase", core.PhaseTriage,
				"err", escErr,
			)
			stepCtx := ctx
			if stepCtx.Err() != nil {
				var cancelStep context.CancelFunc
				stepCtx, cancelStep = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancelStep()
			}
			e.recordStep(stepCtx, inc.NodeID, &core.AgentStep{
				IncidentID: inc.ID,
				StepNum:    nextStep(&stepNum),
				Phase:      core.PhaseTriage,
				Reasoning:  fmt.Sprintf("tier2 escalation failed (%v); retaining tier1 compromise verdict", escErr),
			})
			verdict.Summary = appendWarningBanner(verdict.Summary, "[tier-2 escalation failed; retained confirmed tier-1 compromise verdict]")
		}
	}

	if pass2Tainted {
		injectionBanner = appendWarningBanner(injectionBanner, formatPass2InjectionBanner(pass2Signals))
	}
	tainted := len(sanitized.InjectionSignals) > 0 || pass2Tainted
	if tainted {
		verdict.Headline = ""
		verdict.CanResolve = false
		if verdict.RecommendedAction == core.ActionCloudKill || verdict.RecommendedAction == core.ActionResolve {
			verdict.RecommendedAction = core.ActionManual
		}
	}
	if verdict.RecommendedAction == core.ActionCloudKill && !collectorCriticalIntrusion {
		verdict.RecommendedAction = core.ActionManual
		verdict.CanResolve = false
	}
	collectorScope := buildCollectorTargetScope(inc, verdict.RecommendedAction)
	planned := extractAndValidatePlannedActions(inc, verdict, collectorScope, nil)
	verdict.PlannedActions = planned
	verdict.ProposedPlan = renderPlannedActionsPlan(planned, verdict.ProposedPlan)
	verdict.Headline = sanitizeVerdictHeadline(e.redactText(verdict.Headline))
	verdict.Summary = e.redactText(verdict.Summary)
	verdict.ProposedPlan = e.redactText(verdict.ProposedPlan)

	prevTitle := inc.Title
	applyVerdictToIncident(inc, verdict)
	inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
	saveCtx := ctx
	if saveCtx.Err() != nil {
		var cancelSave context.CancelFunc
		saveCtx, cancelSave = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancelSave()
	}
	// Never call full-row SaveIncident on an existing incident row when evidenceChanged;
	// use optional narrow evidence updater if supported and always persist triage via
	// narrow SaveTriageResult so concurrent Resolve/Mute/TGMessageID/Severity writes are preserved.
	if evidenceChanged && e.store != nil {
		if evUpdater, ok := e.store.(interface {
			UpdateActiveIncidentEvidence(ctx context.Context, id, evidence string) error
		}); ok {
			if err := evUpdater.UpdateActiveIncidentEvidence(saveCtx, inc.ID, inc.Evidence); err != nil {
				slog.Warn("agent: narrow incident evidence update failed", "incident_id", inc.ID, "err", err)
			}
		}
	}
	if inc.Title != prevTitle && strings.TrimSpace(inc.Title) != "" && e.store != nil {
		if titleUpdater, ok := e.store.(core.IncidentTitleUpdater); ok {
			if err := titleUpdater.UpdateActiveIncidentTitle(saveCtx, inc.ID, inc.Title); err != nil {
				slog.Warn("agent: narrow incident title update failed", "incident_id", inc.ID, "err", err)
			}
		}
	}
	e.saveTriageAndPublishIncident(saveCtx, inc)
	return inc, nil
}

// RunThreatHunt executes a full read-only server cleanliness hunt on nodeID.
func (e *Engine) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	router := e.Router()
	if router == nil {
		return nil, errors.New("LLM router is not configured")
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	now := time.Now().UTC()
	inc := &core.Incident{
		ID:          newID("inc"),
		NodeID:      nodeID,
		Source:      "threat_hunt",
		Title:       "Threat Hunt: " + nodeID,
		Severity:    core.SeverityInfo,
		Verdict:     core.VerdictBenignNoise,
		Status:      core.IncidentStatusOpen,
		Fingerprint: fmt.Sprintf("hunt:%s:%d", nodeID, now.Unix()),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	stepNum := 0
	evidenceAcc := newCollectorEvidenceAccumulator()

	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	userMsg := fmt.Sprintf("Execute a full read-only threat hunt on node %q and return the JSON verdict.", nodeID)
	huntDT, huntMT, huntTurns, huntToolBytes := aiModePolicyFor(e.effectiveAIMode(router), core.PhaseHunt, true)
	huntRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:         inc.ID,
		nodeID:             nodeID,
		phase:              core.PhaseHunt,
		systemPrompt:       sysThreatHunt,
		hostPrefix:         hostPrefix,
		userPrompt:         userMsg,
		evidenceCollector:  evidenceAcc,
		disableThinking:    huntDT,
		maxTokens:          huntMT,
		maxTurns:           huntTurns,
		maxToolOutputBytes: huntToolBytes,
	}, &stepNum)
	huntTainted := huntRes.Tainted
	huntSignals := append([]string(nil), huntRes.Signals...)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			if ev := evidenceAcc.EncodeFilteredJSON("threat_hunt", nil); ev != "" {
				inc.Evidence = ev
			}
			applyDeterministicBudgetFallback(inc, "threat hunt skipped")
			if huntTainted {
				inc.CanResolve = false
				inc.Summary = appendWarningBanner(inc.Summary, formatPass2InjectionBanner(huntSignals))
			}
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	verdict := parseVerdictForSource(huntRes.Text, core.SeverityInfo, "threat_hunt")

	// Escalate to Tier 2 when threat hunt identifies compromise and Tier 2 is available.
	if verdict.Verdict == core.VerdictCompromise && router.HasTier2() {
		escPrompt := fmt.Sprintf("Node: %s\nSource: threat_hunt\nTier-1 Compromise Finding:\n%s",
			nodeID, wrapUntrustedToolOutput("tier1_verdict", mustMarshalJSON(verdict)))
		escRes, escErr := e.runLoop(runCtx, router, loopParams{
			incidentID:        inc.ID,
			nodeID:            nodeID,
			phase:             core.PhaseHunt,
			systemPrompt:      sysEscalate,
			hostPrefix:        hostPrefix,
			userPrompt:        escPrompt,
			evidenceCollector: evidenceAcc,
			escalate:          true,
		}, &stepNum)
		if escRes.Tainted {
			huntTainted = true
			huntSignals = append(huntSignals, escRes.Signals...)
		}
		if escErr == nil {
			if escVerdict, ok := parseVerdictStrict(escRes.Text, verdict.Severity); ok {
				verdict = enforceVerdictActionInvariants("threat_hunt", escVerdict)
			} else {
				e.recordStep(ctx, nodeID, &core.AgentStep{
					IncidentID: inc.ID,
					StepNum:    nextStep(&stepNum),
					Phase:      core.PhaseHunt,
					Reasoning:  "tier2 escalation returned invalid verdict JSON; retaining tier1 compromise verdict",
				})
			}
		} else if errors.Is(escErr, context.Canceled) {
			return inc, escErr
		} else {
			slog.Warn("agent: tier2 escalation failed; retaining confirmed tier1 compromise verdict",
				"incident_id", inc.ID,
				"node_id", nodeID,
				"phase", core.PhaseHunt,
				"err", escErr,
			)
			stepCtx := ctx
			if stepCtx.Err() != nil {
				var cancelStep context.CancelFunc
				stepCtx, cancelStep = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancelStep()
			}
			e.recordStep(stepCtx, nodeID, &core.AgentStep{
				IncidentID: inc.ID,
				StepNum:    nextStep(&stepNum),
				Phase:      core.PhaseHunt,
				Reasoning:  fmt.Sprintf("tier2 escalation failed (%v); retaining tier1 compromise verdict", escErr),
			})
			verdict.Summary = appendWarningBanner(verdict.Summary, "[tier-2 escalation failed; retained confirmed tier-1 compromise verdict]")
		}
	}

	var huntInjectionBanner string
	if huntTainted {
		huntInjectionBanner = formatPass2InjectionBanner(huntSignals)
		verdict.Headline = ""
		verdict.CanResolve = false
		if verdict.RecommendedAction == core.ActionCloudKill || verdict.RecommendedAction == core.ActionResolve {
			verdict.RecommendedAction = core.ActionManual
		}
	}

	// Validate ONLY LLM-proposed actions against collector observations; NEVER bulk-vacuum
	// list_services/list_ports/net_connections/get_survival inventory into inc.Evidence.
	validationScope := evidenceAcc.ToValidationScope("threat_hunt", verdict.RecommendedAction)
	planned := extractAndValidatePlannedActions(inc, verdict, validationScope, nil)
	verdict.PlannedActions = planned
	if len(planned) == 0 && (verdict.CanResolve || verdict.RecommendedAction == core.ActionResolve) {
		verdict.CanResolve = false
		verdict.RecommendedAction = core.ActionManual
	}
	verdict.ProposedPlan = renderPlannedActionsPlan(planned, verdict.ProposedPlan)
	verdict.Headline = sanitizeVerdictHeadline(e.redactText(verdict.Headline))
	verdict.Summary = e.redactText(verdict.Summary)
	verdict.ProposedPlan = e.redactText(verdict.ProposedPlan)
	if ev := evidenceAcc.EncodeFilteredJSON("threat_hunt", planned); ev != "" {
		inc.Evidence = ev
	}
	applyVerdictToIncident(inc, verdict)
	inc.Summary = appendWarningBanner(inc.Summary, huntInjectionBanner)
	saveCtx := ctx
	if saveCtx.Err() != nil {
		var cancelSave context.CancelFunc
		saveCtx, cancelSave = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancelSave()
	}
	e.saveAndPublishIncident(saveCtx, inc)
	return inc, nil
}

// AnalyzeDiskHygiene executes a read-only smart disk & cache hygiene analysis on nodeID,
// separating safe reclaimable caches from protected live data directories.
// When no LLM router is configured (or the LLM call fails), it falls back cleanly to a
// deterministic Tier-0 report built directly from inspect_disk_usage.
func (e *Engine) AnalyzeDiskHygiene(ctx context.Context, nodeID string) (*core.Incident, error) {
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	now := time.Now().UTC()
	inc := &core.Incident{
		ID:          newID("inc"),
		NodeID:      nodeID,
		Source:      "disk_hygiene",
		Title:       "Disk & Cache Hygiene: " + nodeID,
		Severity:    core.SeverityInfo,
		Verdict:     core.VerdictBenignNoise,
		Status:      core.IncidentStatusOpen,
		Fingerprint: fmt.Sprintf("disk_hygiene:%s:%d", nodeID, now.Unix()),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	saveCtx := ctx
	if saveCtx.Err() != nil {
		var cancelSave context.CancelFunc
		saveCtx, cancelSave = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancelSave()
	}

	// Disk-only accumulator: capture ONLY inspect_disk_usage safe_* cache targets,
	// never bulk-vacuuming host services/ports/PIDs into inc.Evidence.
	evidenceAcc := newDiskOnlyEvidenceAccumulator()
	router := e.Router()
	if router == nil {
		if fErr := e.applyDeterministicDiskHygieneFallback(runCtx, inc, evidenceAcc); fErr != nil {
			return nil, fErr
		}
		e.saveAndPublishIncident(saveCtx, inc)
		return inc, nil
	}

	stepNum := 0
	aiMode := e.effectiveAIMode(router)
	diskDT := aiMode != core.AIModeDeep
	var diskMT, diskTurns, diskToolBytes int
	switch aiMode {
	case core.AIModeEco:
		diskMT, diskTurns, diskToolBytes = 1536, 4, 8192
	case core.AIModeDeep:
		diskMT, diskTurns, diskToolBytes = 0, defaultMaxTurns, defaultMaxToolOutputBytes
	default:
		diskMT, diskTurns, diskToolBytes = 2048, 5, 12288
	}
	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	userMsg := fmt.Sprintf("Inspect disk usage and caches on node %q using inspect_disk_usage and get_survival, distinguish safe reclaimable junk from protected live data, and return the JSON verdict with exact proposed clean_cache planned_actions.", nodeID)
	diskRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:         inc.ID,
		nodeID:             nodeID,
		phase:              core.PhaseHunt,
		systemPrompt:       sysDiskHygiene,
		hostPrefix:         hostPrefix,
		userPrompt:         userMsg,
		evidenceCollector:  evidenceAcc,
		disableThinking:    diskDT,
		maxTokens:          diskMT,
		maxTurns:           diskTurns,
		maxToolOutputBytes: diskToolBytes,
	}, &stepNum)
	if err != nil {
		if fErr := e.applyDeterministicDiskHygieneFallback(runCtx, inc, evidenceAcc); fErr == nil {
			if errors.Is(err, llm.ErrBudgetExceeded) {
				inc.Summary = appendWarningBanner(inc.Summary, "LLM budget reached — generated deterministic Tier-0 disk report.")
			} else {
				inc.Summary = appendWarningBanner(inc.Summary, "LLM unavailable — generated deterministic Tier-0 disk report.")
			}
			if diskRes.Tainted {
				inc.CanResolve = false
				inc.Summary = appendWarningBanner(inc.Summary, formatPass2InjectionBanner(diskRes.Signals))
			}
			e.saveAndPublishIncident(saveCtx, inc)
			return inc, nil
		}
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			applyDeterministicBudgetFallback(inc, "disk hygiene analysis skipped")
			if diskRes.Tainted {
				inc.CanResolve = false
				inc.Summary = appendWarningBanner(inc.Summary, formatPass2InjectionBanner(diskRes.Signals))
			}
			e.saveAndPublishIncident(saveCtx, inc)
			return inc, nil
		}
		return inc, err
	}

	verdict := parseVerdictForSource(diskRes.Text, core.SeverityInfo, "disk_hygiene")
	var diskInjectionBanner string
	if diskRes.Tainted {
		diskInjectionBanner = formatPass2InjectionBanner(diskRes.Signals)
		verdict.Headline = ""
		verdict.CanResolve = false
		if verdict.RecommendedAction == core.ActionCloudKill || verdict.RecommendedAction == core.ActionResolve {
			verdict.RecommendedAction = core.ActionManual
		}
	}
	validationScope := evidenceAcc.ToValidationScope("disk_hygiene", verdict.RecommendedAction)
	planned := extractAndValidatePlannedActions(inc, verdict, validationScope, nil)
	verdict.PlannedActions = planned
	verdict.ProposedPlan = renderPlannedActionsPlan(planned, verdict.ProposedPlan)
	verdict.Headline = sanitizeVerdictHeadline(e.redactText(verdict.Headline))
	verdict.Summary = e.redactText(verdict.Summary)
	verdict.ProposedPlan = e.redactText(verdict.ProposedPlan)
	if ev := evidenceAcc.EncodeFilteredJSON("disk_hygiene", planned); ev != "" {
		inc.Evidence = ev
	}
	applyVerdictToIncident(inc, verdict)
	inc.Summary = appendWarningBanner(inc.Summary, diskInjectionBanner)
	e.saveAndPublishIncident(saveCtx, inc)
	return inc, nil
}

func (e *Engine) applyDeterministicDiskHygieneFallback(ctx context.Context, inc *core.Incident, acc *collectorEvidenceAccumulator) error {
	if e.tools == nil {
		return errors.New("tool registry is not configured")
	}
	res := e.tools.Execute(ctx, core.ToolCall{
		ID:        "tier0-disk-hygiene",
		Name:      "inspect_disk_usage",
		Arguments: "{}",
	}, false)
	if res.IsError {
		return fmt.Errorf("inspect_disk_usage failed: %s", res.Content)
	}
	if acc != nil {
		acc.ObserveToolOutput("inspect_disk_usage", res.Content)
	}
	var rep struct {
		Filesystem struct {
			Mount   string  `json:"mount"`
			UsedPct float64 `json:"used_pct"`
		} `json:"filesystem"`
		Candidates []struct {
			Op          string `json:"op"`
			Target      string `json:"target"`
			SizeBytes   int64  `json:"size_bytes"`
			Safety      string `json:"safety"`
			Description string `json:"description"`
		} `json:"candidates"`
		ProtectedDataDirs []struct {
			Path      string `json:"path"`
			SizeBytes int64  `json:"size_bytes"`
		} `json:"protected_data_dirs"`
		ReclaimableTotalBytes int64 `json:"reclaimable_total_bytes"`
		OpenFDScanTruncated   bool  `json:"open_fd_scan_truncated"`
	}
	if err := json.Unmarshal([]byte(res.Content), &rep); err != nil {
		return fmt.Errorf("parse inspect_disk_usage output: %w", err)
	}
	inc.Verdict = core.VerdictBenignNoise
	inc.Severity = core.SeverityInfo
	if rep.Filesystem.UsedPct >= 85 {
		inc.Severity = core.SeverityWarn
	}
	mount := rep.Filesystem.Mount
	if mount == "" {
		mount = "/"
	}

	var safeCandidates []struct {
		Op        string
		Target    string
		SizeBytes int64
	}
	var planned []core.PlannedAction
	var safeTotalBytes int64
	for _, c := range rep.Candidates {
		if c.Safety != "" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Safety)), "safe_") {
			continue
		}
		op := strings.ToLower(strings.TrimSpace(c.Op))
		if !isValidCollectorTargetIdent(op) {
			continue
		}
		if op == "pkg_cache_clean" && !isAllowedAgentCachePath(strings.TrimSpace(c.Target)) {
			continue
		}
		_, canonTarget, _ := strings.Cut(canonicalCacheTargetKey(op, c.Target), "|")
		safeCandidates = append(safeCandidates, struct {
			Op        string
			Target    string
			SizeBytes int64
		}{Op: op, Target: canonTarget, SizeBytes: c.SizeBytes})
		planned = append(planned, core.PlannedAction{
			Tool:   "clean_cache",
			Op:     op,
			Target: canonTarget,
		})
		safeTotalBytes += c.SizeBytes
	}

	if acc != nil {
		if ev := acc.EncodeFilteredJSON("disk_hygiene", planned); ev != "" {
			inc.Evidence = ev
		}
	}

	if len(safeCandidates) == 0 {
		inc.RecommendedAction = core.ActionNone
		inc.CanResolve = false
		inc.PlannedActions = nil
		inc.Summary = fmt.Sprintf("Root disk (%s) is at %.1f%% used. No safe reclaimable caches >= 1 MiB found.", mount, rep.Filesystem.UsedPct)
		if rep.OpenFDScanTruncated {
			inc.Summary += " (/tmp scan skipped because open-FD scan was incomplete.)"
		}
		inc.ProposedPlan = ""
		return nil
	}
	if safeTotalBytes == 0 {
		safeTotalBytes = rep.ReclaimableTotalBytes
	}
	reclaimMiB := float64(safeTotalBytes) / (1024 * 1024)
	inc.RecommendedAction = core.ActionResolve
	inc.CanResolve = true
	inc.PlannedActions = planned
	inc.Summary = fmt.Sprintf("Disk (%s) %.1f%% used. Found %.1f MiB across %d safe reclaimable cache target(s); %d live data dir(s) marked protected.",
		mount, rep.Filesystem.UsedPct, reclaimMiB, len(safeCandidates), len(rep.ProtectedDataDirs))
	var plan strings.Builder
	for _, c := range safeCandidates {
		fmt.Fprintf(&plan, "- clean_cache op=%s target=%s (%.1f MiB)\n", c.Op, c.Target, float64(c.SizeBytes)/(1024*1024))
	}
	if len(rep.ProtectedDataDirs) > 0 {
		plan.WriteString("Protected (DO NOT DELETE):\n")
		for _, p := range rep.ProtectedDataDirs {
			fmt.Fprintf(&plan, "- %s (%.1f MiB)\n", p.Path, float64(p.SizeBytes)/(1024*1024))
		}
	}
	inc.ProposedPlan = strings.TrimSpace(plan.String())
	return nil
}

// AssessVulns builds a strictly token-validated, prose-free package-grouped vulnerability
// digest and evaluates reachability, applicability, and patch vs quarantine remediation on nodeID.
func (e *Engine) AssessVulns(ctx context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	router := e.Router()
	if router == nil {
		return nil, errors.New("LLM router is not configured")
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	now := time.Now().UTC()
	fp := vulnAssessFingerprint(nodeID, vulns)
	inc := &core.Incident{
		ID:          newID("inc"),
		NodeID:      nodeID,
		Source:      "vuln_scan",
		Title:       fmt.Sprintf("Vulnerability Assessment (%d findings)", len(vulns)),
		Severity:    core.SeverityWarn,
		Verdict:     core.VerdictVulnRisk,
		Evidence:    buildVulnCollectorEvidence(vulns, nil),
		Status:      core.IncidentStatusOpen,
		Fingerprint: fp,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if e.store != nil {
		if existing, getErr := e.store.GetIncidentByFingerprint(runCtx, nodeID, fp); getErr == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			inc.ID = existing.ID
			inc.CreatedAt = existing.CreatedAt
			inc.TGMessageID = existing.TGMessageID
		}
	}
	stepNum := 0

	// Build a compact, prose-free, strictly token-validated package-grouped digest directly
	// so OSV advisory prose never enters PhaseVuln and we skip an uncached Pass-1 sanitize LLM call.
	digestJSON := buildProseFreeVulnDigest(nodeID, vulns, 10*1024)
	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	userMsg := fmt.Sprintf("Node: %s\nFinding Count: %d\nPackage-Grouped Vulnerability Digest JSON (prose-free, token-validated):\n%s",
		nodeID, len(vulns), digestJSON)

	hasUrgentVuln := false
	for _, v := range vulns {
		if v.KEV || v.CVSS >= 9.0 {
			hasUrgentVuln = true
			break
		}
	}
	vulnDT, vulnMT, vulnTurns, vulnToolBytes := aiModePolicyFor(e.effectiveAIMode(router), core.PhaseVuln, hasUrgentVuln)

	vulnEvidenceAcc := newCollectorEvidenceAccumulator()
	vulnRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:         inc.ID,
		nodeID:             nodeID,
		phase:              core.PhaseVuln,
		systemPrompt:       sysVulnAssess,
		hostPrefix:         hostPrefix,
		userPrompt:         userMsg,
		evidenceCollector:  vulnEvidenceAcc,
		disableThinking:    vulnDT,
		maxTokens:          vulnMT,
		maxTurns:           vulnTurns,
		maxToolOutputBytes: vulnToolBytes,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			if extraPorts := vulnEvidenceAcc.PortsForVulns(vulns); len(extraPorts) > 0 {
				inc.Evidence = buildVulnCollectorEvidence(vulns, extraPorts)
			}
			applyDeterministicVulnFallback(inc, vulns)
			if vulnRes.Tainted {
				inc.CanResolve = false
				inc.Summary = appendWarningBanner(inc.Summary, formatPass2InjectionBanner(vulnRes.Signals))
			}
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	if extraPorts := vulnEvidenceAcc.PortsForVulns(vulns); len(extraPorts) > 0 {
		inc.Evidence = buildVulnCollectorEvidence(vulns, extraPorts)
	}
	verdict := parseVerdictForSource(vulnRes.Text, core.SeverityWarn, "vuln_scan")
	if verdict.Verdict == "" {
		verdict.Verdict = core.VerdictVulnRisk
	}
	var vulnInjectionBanner string
	if vulnRes.Tainted {
		vulnInjectionBanner = formatPass2InjectionBanner(vulnRes.Signals)
		verdict.Headline = ""
		verdict.CanResolve = false
		if verdict.RecommendedAction == core.ActionCloudKill || verdict.RecommendedAction == core.ActionResolve {
			verdict.RecommendedAction = core.ActionManual
		}
	}
	collectorScope := buildCollectorTargetScope(inc, verdict.RecommendedAction)
	planned := extractAndValidatePlannedActions(inc, verdict, collectorScope, vulns)
	verdict.PlannedActions = planned
	verdict.ProposedPlan = renderPlannedActionsPlan(planned, verdict.ProposedPlan)
	verdict.Headline = sanitizeVerdictHeadline(e.redactText(verdict.Headline))
	verdict.Summary = e.redactText(verdict.Summary)
	verdict.ProposedPlan = e.redactText(verdict.ProposedPlan)

	applyVerdictToIncident(inc, verdict)
	inc.Summary = appendWarningBanner(inc.Summary, vulnInjectionBanner)
	e.saveAndPublishIncident(ctx, inc)
	return inc, nil
}

// ExecuteResolve executes the user-approved action using action tools scoped to approvedAction
// and bound strictly to approved PlannedActions (or a single verified collector target),
// then runs a mandatory read-only verification pass confirming recovery or containment.
func (e *Engine) ExecuteResolve(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	if inc == nil {
		return nil, errors.New("incident is nil")
	}
	router := e.Router()
	if router == nil {
		return nil, errors.New("LLM router is not configured")
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return inc, err
	}
	defer cleanup()

	e.ensureIncidentDefaults(inc)
	inc.Status = core.IncidentStatusResolving
	inc.UpdatedAt = time.Now().UTC()
	e.saveAndPublishIncident(ctx, inc)

	revertOpen := func() {
		inc.Status = core.IncidentStatusOpen
		inc.UpdatedAt = time.Now().UTC()
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		e.saveAndPublishIncident(saveCtx, inc)
	}

	stepNum := 0
	aiMode := e.effectiveAIMode(router)
	protected := isProtectedSecurityIncident(inc)

	// Skip redundant Pass-1 sanitize LLM call ONLY when collector evidence passes strict
	// deterministic structured validation; untrusted or empty evidence runs Pass-1 normally.
	var sanitized SanitizedEvidence
	if detSan, ok := buildDeterministicStructuredSanitized(inc); ok {
		sanitized = detSan
	} else {
		var sanErr error
		sanitized, sanErr = e.runSanitizePass(runCtx, router, inc.ID, inc.NodeID,
			"title: "+inc.Title+"\nsource: "+inc.Source+"\nevidence:\n"+compactJSONString(inc.Evidence), &stepNum)
		if sanErr != nil {
			revertOpen()
			return inc, sanErr
		}
		if injectionBanner := e.handleInjectionSignals(ctx, inc, core.PhaseResolve, sanitized, &stepNum); injectionBanner != "" {
			inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
		}
	}

	allowedActionTools := allowedActionToolsFor(approvedAction)
	targetScope := buildActionTargetScope(inc, sanitized, approvedAction)
	// When a survival incident has approved clean_cache PlannedActions persisted via narrow
	// SaveTriageResult (which preserves the original DB evidence row), refresh collector-verified
	// safe_cache_targets directly from read-only inspect_disk_usage before rebuilding targetScope.
	if strings.EqualFold(strings.TrimSpace(inc.Source), "survival") &&
		approvedAction == core.ActionResolve &&
		len(targetScope.cacheTargets) == 0 &&
		e.tools != nil {
		wantsCleanCache := false
		for _, pa := range inc.PlannedActions {
			if strings.EqualFold(strings.TrimSpace(pa.Tool), "clean_cache") {
				wantsCleanCache = true
				break
			}
		}
		if wantsCleanCache {
			if _, hasDiskTool := e.tools.Get("inspect_disk_usage"); hasDiskTool {
				if diskRes := e.tools.Execute(runCtx, core.ToolCall{
					ID:        "resolve-disk-verify",
					Name:      "inspect_disk_usage",
					Arguments: "{}",
				}, false); !diskRes.IsError {
					diskAcc := newDiskOnlyEvidenceAccumulator()
					diskAcc.ObserveToolOutput("inspect_disk_usage", diskRes.Content)
					if merged := mergeSafeCacheTargetsIntoEvidence(inc.Evidence, diskAcc); merged != inc.Evidence {
						inc.Evidence = merged
						targetScope = buildActionTargetScope(inc, sanitized, approvedAction)
					}
				}
			}
		}
	}
	hostPrefix := e.buildHostContextPrefix(runCtx, inc.NodeID)
	var resolveContextJSON string
	if len(sanitized.InjectionSignals) > 0 {
		// Withhold all Pass-1 LLM-authored prose when prompt injection was detected;
		// pass only immutable collector metadata, hashed fingerprint, and allowlisted targets/plan.
		resolveContextJSON = buildLockedResolveContextJSON(inc, targetScope)
	} else {
		b, _ := json.Marshal(sanitized)
		resolveContextJSON = string(b)
	}
	plannedSection := ""
	if len(targetScope.planned) > 0 {
		plannedSection = "\nApproved Planned Actions JSON (EXECUTE ONLY THESE):\n" + mustMarshalJSON(targetScope.planned)
	}
	resolvePrompt := fmt.Sprintf("Incident ID: %s\nApproved Action: %s\nVerdict: %s\nSanitized Context JSON:\n%s%s\nExecute ONLY the approved action against verified incident targets.",
		inc.ID, approvedAction, inc.Verdict, resolveContextJSON, plannedSection)

	resDT, resMT, resTurns, resToolBytes := aiModePolicyFor(aiMode, core.PhaseResolve, protected)
	var mutatingActions atomic.Int32
	resolveRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:               inc.ID,
		nodeID:                   inc.NodeID,
		phase:                    core.PhaseResolve,
		systemPrompt:             sysResolve,
		hostPrefix:               hostPrefix,
		userPrompt:               resolvePrompt,
		allowAction:              len(allowedActionTools) > 0,
		allowedActions:           allowedActionTools,
		targetScope:              targetScope,
		mutatingActionsSucceeded: &mutatingActions,
		disableThinking:          resDT,
		maxTokens:                resMT,
		maxTurns:                 resTurns,
		maxToolOutputBytes:       resToolBytes,
	}, &stepNum)
	if resolveRes.Tainted {
		banner := formatPass2InjectionBanner(resolveRes.Signals)
		inc.Summary = appendWarningBanner(inc.Summary, banner)
		e.recordStep(ctx, inc.NodeID, &core.AgentStep{
			IncidentID: inc.ID,
			StepNum:    nextStep(&stepNum),
			Phase:      core.PhaseResolve,
			Reasoning:  banner,
		})
	}
	if err != nil {
		if mutatingActions.Load() > 0 {
			if errors.Is(err, llm.ErrBudgetExceeded) {
				inc.Status = core.IncidentStatusOpen
				inc.Summary = strings.TrimSpace(inc.Summary + "\n[action applied; LLM resolve halted due to budget cap]")
				inc.UpdatedAt = time.Now().UTC()
				saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				e.saveAndPublishIncident(saveCtx, inc)
				return inc, nil
			}
			inc.Summary = strings.TrimSpace(inc.Summary + "\n[action applied; resolve interrupted before verify: " + err.Error() + "]")
			revertOpen()
			return inc, fmt.Errorf("%w: %w", ErrMutatedThenFailed, err)
		}
		revertOpen()
		return inc, err
	}
	resolveText := e.redactText(resolveRes.Text)

	// Never mark an incident resolved/contained if zero mutating action tools actually succeeded.
	if mutatingActions.Load() == 0 {
		inc.Status = core.IncidentStatusOpen
		note := "[resolve incomplete: no mutating action tool succeeded; keeping incident open]"
		if detail := strings.TrimSpace(resolveText); detail != "" {
			note = fmt.Sprintf("[resolve incomplete: no mutating action tool succeeded; %s]", truncateString(detail, 512))
		}
		inc.Summary = strings.TrimSpace(inc.Summary + "\n" + note)
		inc.UpdatedAt = time.Now().UTC()
		e.saveAndPublishIncident(ctx, inc)
		return inc, nil
	}

	// Mandatory post-action verification pass (strictly read-only; must execute >= 1 read-only tool call).
	verifyPrompt := fmt.Sprintf("Incident ID: %s\nExecuted Approved Action: %s\nSanitized Context JSON:\n%s%s\nRemediation Output Summary:\n%s\nVerify independently with read-only tools against the targets in Sanitized Context JSON that the issue is resolved or contained.",
		inc.ID, approvedAction, resolveContextJSON, plannedSection, wrapUntrustedToolOutput("phase_resolve_summary", truncateString(resolveText, 4096)))

	verDT, verMT, verTurns, verToolBytes := aiModePolicyFor(aiMode, core.PhaseVerify, protected)
	var verifyReadOnlyTools atomic.Int32
	verifyRes, verifyErr := e.runLoop(runCtx, router, loopParams{
		incidentID:              inc.ID,
		nodeID:                  inc.NodeID,
		phase:                   core.PhaseVerify,
		systemPrompt:            sysVerify,
		hostPrefix:              hostPrefix,
		userPrompt:              verifyPrompt,
		readOnlyToolsExecuted:   &verifyReadOnlyTools,
		requireReadOnlyToolCall: true,
		disableThinking:         verDT,
		maxTokens:               verMT,
		maxTurns:                verTurns,
		maxToolOutputBytes:      verToolBytes,
	}, &stepNum)
	if verifyRes.Tainted {
		banner := formatPass2InjectionBanner(verifyRes.Signals)
		inc.Summary = appendWarningBanner(inc.Summary, banner)
		e.recordStep(ctx, inc.NodeID, &core.AgentStep{
			IncidentID: inc.ID,
			StepNum:    nextStep(&stepNum),
			Phase:      core.PhaseVerify,
			Reasoning:  banner,
		})
	}
	if verifyErr != nil {
		if errors.Is(verifyErr, context.Canceled) || errors.Is(verifyErr, context.DeadlineExceeded) {
			inc.Summary = strings.TrimSpace(inc.Summary + "\n[action applied; verification interrupted: " + verifyErr.Error() + "]")
			revertOpen()
			return inc, fmt.Errorf("%w: %w", ErrMutatedThenFailed, verifyErr)
		}
		if errors.Is(verifyErr, llm.ErrBudgetExceeded) {
			inc.Status = core.IncidentStatusOpen
			inc.Summary = strings.TrimSpace(inc.Summary + "\n[action applied; LLM post-verify skipped due to budget cap]")
			inc.UpdatedAt = time.Now().UTC()
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		inc.Status = core.IncidentStatusOpen
		inc.Summary = strings.TrimSpace(inc.Summary + "\n[verify failed: " + verifyErr.Error() + "]")
		inc.UpdatedAt = time.Now().UTC()
		e.saveAndPublishIncident(ctx, inc)
		return inc, nil
	}

	vr := parseVerifyResult(verifyRes.Text)
	vr.Summary = e.redactText(vr.Summary)
	if verifyRes.Tainted {
		vr.Verified = false
		vr.Summary = "verification rejected: prompt injection signals detected during PhaseVerify"
	} else if vr.Verified && verifyReadOnlyTools.Load() == 0 {
		vr.Verified = false
		vr.Summary = "verification skipped: no read-only tool call executed"
	}
	if vr.Verified {
		switch approvedAction {
		case core.ActionContain, core.ActionDisableService, core.ActionFreeze, core.ActionCloudKill:
			inc.Status = core.IncidentStatusContained
		default:
			inc.Status = core.IncidentStatusResolved
		}
		inc.Summary = strings.TrimSpace(inc.Summary + "\n[verified: " + vr.Summary + "]")
	} else {
		inc.Status = core.IncidentStatusOpen
		inc.Summary = strings.TrimSpace(inc.Summary + "\n[verification unconfirmed: " + vr.Summary + "]")
	}
	inc.UpdatedAt = time.Now().UTC()
	e.saveAndPublishIncident(ctx, inc)
	return inc, nil
}

// AskChat answers an operator question using read-only server tools while maintaining
// a bounded rolling per-node, per-operator conversation history (last 6 exchanges, 30m TTL).
// Replies that invoked untrustedContentTools or partialUntrustedTools are NOT replayed as trusted assistant history.
func (e *Engine) AskChat(ctx context.Context, nodeID, prompt string) (string, error) {
	router := e.Router()
	if router == nil {
		return "", errors.New("LLM router is not configured")
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		return "", err
	}
	defer cleanup()

	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	promptBudget := maxAskChatPromptBytes
	if pLen := len(strings.TrimSpace(hostPrefix)); pLen > 0 && pLen+64 < promptBudget {
		promptBudget -= pLen + 2
	}
	redactedPrompt := truncateString(e.redactText(prompt), promptBudget)

	stepNum := 0
	historyKey := chatHistoryKey(nodeID, chatScopeFromContext(ctx))
	prior := e.chatHistoryMessages(historyKey)
	incidentID := "chat:" + nodeID
	chatDT, chatMT, chatTurns, chatToolBytes := aiModePolicyFor(e.effectiveAIMode(router), core.PhaseChat, false)
	chatRes, err := e.runLoop(runCtx, router, loopParams{
		incidentID:         incidentID,
		nodeID:             nodeID,
		phase:              core.PhaseChat,
		systemPrompt:       sysChat,
		hostPrefix:         hostPrefix,
		priorMessages:      prior,
		userPrompt:         redactedPrompt,
		disableThinking:    chatDT,
		maxTokens:          chatMT,
		maxTurns:           chatTurns,
		maxToolOutputBytes: chatToolBytes,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) {
			return "[tier-0 fallback] Daily LLM budget exceeded; AI chat is paused until reset (UTC midnight).", nil
		}
		return "", err
	}
	redactedResp := e.redactText(chatRes.Text)
	// Do NOT replay assistant replies derived from untrustedContentTools, partialUntrustedTools,
	// or tainted runs as trusted role="assistant" turns in chatHistory.
	if !(chatRes.UsedUntrustedTool || chatRes.Tainted) {
		e.appendChatExchange(historyKey, redactedPrompt, redactedResp)
	}
	return redactedResp, nil
}

func allowedActionToolsFor(approved core.RecommendedAction) map[string]struct{} {
	var names []string
	switch approved {
	case core.ActionDisableService:
		names = []string{"systemd_action", "docker_action"}
	case core.ActionFreeze:
		names = []string{"freeze_process"}
	case core.ActionContain:
		names = []string{"freeze_process", "firewall_action", "systemd_action", "docker_action", "save_evidence", "crowdsec_ban"}
	case core.ActionResolve:
		names = []string{"systemd_action", "docker_action", "firewall_action", "undo_action", "clean_cache", "patch_package"}
	default:
		return nil
	}
	set := make(map[string]struct{}, len(names))
	for _, n := range names {
		set[n] = struct{}{}
	}
	return set
}

// --- Deterministic Tier-0 fallbacks & verdict application ---

func isReadOnlyConfigMaydayEvent(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fp, "mayday:") {
		return false
	}
	if strings.HasSuffix(fp, ":read") {
		return true
	}
	var ev map[string]any
	if json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &ev) == nil && ev != nil {
		if isMayday, ok := ev["mayday"].(bool); ok && !isMayday {
			return true
		}
		if sigMap, ok := ev["signal"].(map[string]any); ok && sigMap != nil {
			if rawData, ok := sigMap["raw_data"].(map[string]any); ok && rawData != nil {
				if isMayday, ok := rawData["mayday"].(bool); ok && !isMayday {
					return true
				}
			}
		}
	}
	return false
}

func isCollectorConfirmedCriticalIntrusion(inc *core.Incident) bool {
	if inc == nil || inc.Severity != core.SeverityCritical {
		return false
	}
	if isReadOnlyConfigMaydayEvent(inc) {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "intrusion" || src == "mayday" || src == "tamper" {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, prefix := range []string{
		"canary:", "mayday:", "tamper:", "rootkit:", "extra_uid0:",
		"log_integrity:", "log_tampering:", "persistence:", "binary_tamper:",
		"binary_sha256:", "binary_sha256_changed:",
		"node_identity_tampered:", "node_identity_spoof:",
		"chain_tamper:", "config_read:", "secret_read:",
	} {
		if strings.HasPrefix(fp, prefix) {
			return true
		}
	}
	return false
}

func applyVerdictToIncident(inc *core.Incident, v VerdictResult) {
	initialSeverity := inc.Severity
	criticalFloor := initialSeverity == core.SeverityCritical && isCollectorConfirmedCriticalIntrusion(inc)
	if v.RecommendedAction == core.ActionCloudKill && !criticalFloor {
		v.RecommendedAction = core.ActionManual
		v.CanResolve = false
	}
	if v.Severity != "" {
		if criticalFloor && v.Severity != core.SeverityCritical {
			inc.Severity = core.SeverityCritical
		} else {
			inc.Severity = v.Severity
		}
	}
	if v.Verdict != "" {
		if criticalFloor && v.Verdict == core.VerdictBenignNoise {
			if inc.Verdict == "" || inc.Verdict == core.VerdictBenignNoise {
				inc.Verdict = core.VerdictCompromise
			}
		} else {
			inc.Verdict = v.Verdict
		}
	}
	if hl := sanitizeVerdictHeadline(v.Headline); hl != "" {
		// Preserve Hub tamper/heartbeat titles and non-JSON legacy collector titles
		// so LLM headlines never suppress alerts or pollute text-based extractors.
		isHubSrc := strings.EqualFold(strings.TrimSpace(inc.Source), "hub")
		trimmedEv := strings.TrimSpace(inc.Evidence)
		hasPlainTextEv := trimmedEv != "" && !json.Valid([]byte(trimmedEv))
		if !isHubSrc && !hasPlainTextEv {
			inc.Title = hl
		}
	}
	inc.Summary = v.Summary
	inc.CanResolve = v.CanResolve
	inc.RecommendedAction = v.RecommendedAction
	inc.ProposedPlan = v.ProposedPlan
	inc.PlannedActions = v.PlannedActions
	inc.RiskLevel = v.RiskLevel
	if criticalFloor && (inc.RiskLevel == "" || inc.RiskLevel == "low") {
		inc.RiskLevel = "high"
	}
	if criticalFloor && inc.RecommendedAction == core.ActionNone {
		inc.RecommendedAction = core.ActionManual
		inc.CanResolve = false
	}
	inc.UpdatedAt = time.Now().UTC()
}

func hasStructuredCompromiseSignal(inc *core.Incident) bool {
	if inc == nil || isReadOnlyConfigMaydayEvent(inc) {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "mayday" || src == "tamper" {
		return true
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, prefix := range []string{
		"canary:", "mayday:", "tamper:", "rootkit:", "log_integrity:",
		"extra_uid0:", "persistence:", "binary_tamper:", "chain_tamper:",
	} {
		if strings.HasPrefix(fpLower, prefix) {
			return true
		}
	}
	if src == "intrusion" {
		if inc.Severity == core.SeverityCritical {
			return true
		}
		titleLower := strings.ToLower(strings.TrimSpace(inc.Title))
		if strings.Contains(titleLower, "canary") || strings.Contains(titleLower, "rootkit") || strings.Contains(titleLower, "tamper") {
			return true
		}
	}
	return false
}

func parseSurvivalEvidenceMetrics(evidence string) (oomKills int, status string, parsed bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(evidence)), &obj); err != nil || len(obj) == 0 {
		return 0, "", false
	}
	if v, ok := jsonIntValue(obj["oom_kills_recent"]); ok {
		oomKills = v
	}
	if s, ok := obj["status"].(string); ok {
		status = strings.ToLower(strings.TrimSpace(s))
	}
	return oomKills, status, true
}

func isDDOSPathTraversalWithoutSuccess(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fp, "path_traversal:") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil {
		for _, k := range []string{"success_hits", "success_count", "ok_count", "status_2xx"} {
			if n, ok := jsonIntValue(obj[k]); ok && n > 0 {
				return false
			}
		}
	}
	return inc.Severity == core.SeverityWarn || inc.Severity == core.SeverityInfo
}

func applyDeterministicTriage(inc *core.Incident) {
	if inc == nil {
		return
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	titleLower := strings.ToLower(strings.TrimSpace(inc.Title))
	ips, _, _, _ := extractDeterministicCollectorTargets(inc)
	isCDN := false
	for _, ip := range ips {
		if policy.IsKnownCDNIP(ip) {
			isCDN = true
			break
		}
	}

	switch {
	case hasStructuredCompromiseSignal(inc):
		inc.Severity = core.SeverityCritical
		inc.Verdict = core.VerdictCompromise
	case src == "ddos_logs" && (isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:")):
		inc.Verdict = core.VerdictMisconfig
	case src == "ddos_logs" && isDDOSPathTraversalWithoutSuccess(inc):
		inc.Verdict = core.VerdictBenignNoise
	case src == "ddos_logs" || src == "intrusion" ||
		strings.HasPrefix(fpLower, "ssh_brute:") || strings.HasPrefix(fpLower, "http_brute:") ||
		strings.HasPrefix(fpLower, "id_enum:") || strings.HasPrefix(fpLower, "syn_recv:") ||
		strings.HasPrefix(fpLower, "ddos:") || strings.HasPrefix(fpLower, "flood:"):
		if inc.Severity == "" || inc.Severity == core.SeverityInfo {
			inc.Severity = core.SeverityHigh
		}
		inc.Verdict = core.VerdictAttack
	case src == "survival":
		oomKills, survStatus, parsed := parseSurvivalEvidenceMetrics(inc.Evidence)
		if (parsed && (oomKills > 0 || survStatus == "critical")) || strings.Contains(fpLower, ":oom") {
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictOutage
		} else {
			inc.Verdict = core.VerdictMisconfig
		}
	case src == "services" || strings.HasPrefix(fpLower, "service_down:") ||
		strings.Contains(titleLower, "down") || strings.Contains(titleLower, "crash") || strings.Contains(titleLower, "restarting"):
		if inc.Severity == "" || inc.Severity == core.SeverityInfo {
			inc.Severity = core.SeverityHigh
		}
		inc.Verdict = core.VerdictOutage
	case src == "vulns" || src == "vuln_scan" || strings.HasPrefix(fpLower, "vuln:"):
		inc.Verdict = core.VerdictVulnRisk
	default:
		if inc.Verdict == "" {
			inc.Verdict = core.VerdictMisconfig
		}
	}
	applyDeterministicTriageAction(inc)
	applyDeterministicBudgetFallback(inc, "deterministic tier-0 triage")
}

func applyDeterministicTriageAction(inc *core.Incident) {
	if inc == nil {
		return
	}
	ips, pids, services, ports := extractDeterministicCollectorTargets(inc)
	var nonCDNIPs []string
	hasCDN := false
	for _, ip := range ips {
		if policy.IsKnownCDNIP(ip) {
			hasCDN = true
			continue
		}
		nonCDNIPs = append(nonCDNIPs, ip)
	}
	hasIP := len(nonCDNIPs) > 0
	hasPID := len(pids) > 0
	hasService := len(services) > 0
	hasPort := len(ports) > 0

	inc.CanResolve = false
	inc.PlannedActions = nil

	if strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") {
		fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
		switch {
		case hasCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:"):
			inc.RecommendedAction = core.ActionManual
			return
		case isDDOSPathTraversalWithoutSuccess(inc):
			inc.RecommendedAction = core.ActionNone
			return
		}
	}

	switch inc.Verdict {
	case core.VerdictBenignNoise:
		inc.RecommendedAction = core.ActionNone
	case core.VerdictCompromise, core.VerdictAttack:
		if hasIP || hasPID || hasService || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	case core.VerdictOutage:
		if hasService {
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		} else if hasIP || hasPID || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	default:
		switch {
		case strings.EqualFold(strings.TrimSpace(inc.Source), "services") && hasService:
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		case hasIP || (hasPort && isExposureOrPortIncident(inc)):
			inc.RecommendedAction = core.ActionContain
		default:
			inc.RecommendedAction = core.ActionManual
		}
	}

	// Populate deterministic validated PlannedActions when recommending an automated action.
	if len(allowedActionToolsFor(inc.RecommendedAction)) > 0 {
		collectorScope := buildCollectorTargetScope(inc, inc.RecommendedAction)
		// Strip CDN IPs from collectorScope so deterministic plans never target CDN edges.
		for ip := range collectorScope.ips {
			if policy.IsKnownCDNIP(ip) {
				delete(collectorScope.ips, ip)
			}
		}
		v := VerdictResult{
			RecommendedAction: inc.RecommendedAction,
			CanResolve:        inc.CanResolve,
		}
		inc.PlannedActions = extractAndValidatePlannedActions(inc, v, collectorScope, nil)
		if len(inc.PlannedActions) > 0 {
			inc.ProposedPlan = renderPlannedActionsPlan(inc.PlannedActions, "")
		}
	}
}

func extractDeterministicCollectorTargets(inc *core.Incident) (ips []string, pids []int, services []string, ports []int) {
	if inc == nil {
		return nil, nil, nil, nil
	}
	scope := newEmptyActionTargetScope(inc.Source, core.ActionNone)
	scope.extractFingerprintTargets(inc.Fingerprint)
	scope.extractCollectorJSONTargets(inc.Source, inc.Evidence)

	// Cover additional collector fingerprint and JSON field aliases used by Tier-0 routing.
	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	for _, prefix := range []string{"open_port:", "exposed_port:"} {
		if strings.HasPrefix(fpLower, prefix) {
			if idx := strings.LastIndexByte(fp, ':'); idx >= 0 {
				var p int
				if _, err := fmt.Sscanf(strings.TrimSpace(fp[idx+1:]), "%d", &p); err == nil && p >= 1 && p <= 65535 {
					scope.ports[p] = struct{}{}
				}
			}
		}
	}
	if idx := strings.Index(fpLower, ":docker:"); idx >= 0 {
		cand := strings.TrimSpace(fp[idx+len(":docker:"):])
		if isValidCollectorTargetIdent(cand) {
			if norm := normalizeServiceToken(cand); norm != "" {
				scope.services[norm] = struct{}{}
			}
		}
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil && len(obj) > 0 {
		for _, k := range []string{"src_ip", "attacker_ip"} {
			if raw, ok := obj[k].(string); ok {
				if norm, ok := normalizeIPToken(raw); ok {
					scope.ips[norm] = struct{}{}
				}
			}
		}
		for _, k := range []string{"local_port", "exposed_port"} {
			if p, ok := jsonIntValue(obj[k]); ok && p >= 1 && p <= 65535 {
				scope.ports[p] = struct{}{}
			}
		}
		if list, ok := obj["ports"].([]any); ok {
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					for _, k := range []string{"port", "local_port", "exposed_port"} {
						if p, ok := jsonIntValue(m[k]); ok && p >= 1 && p <= 65535 {
							scope.ports[p] = struct{}{}
						}
					}
				}
			}
		}
		for _, k := range []string{"systemd_unit", "container_name", "docker_container"} {
			if raw, ok := obj[k].(string); ok && isValidCollectorTargetIdent(raw) {
				if norm := normalizeServiceToken(raw); norm != "" {
					scope.services[norm] = struct{}{}
				}
			}
		}
		if kindStr, _ := obj["kind"].(string); strings.EqualFold(strings.TrimSpace(kindStr), "docker") ||
			strings.EqualFold(strings.TrimSpace(kindStr), "systemd") ||
			strings.EqualFold(strings.TrimSpace(inc.Source), "docker") {
			if raw, ok := obj["name"].(string); ok && isValidCollectorTargetIdent(raw) {
				if norm := normalizeServiceToken(raw); norm != "" {
					scope.services[norm] = struct{}{}
				}
			}
		}
		if list, ok := obj["services"].([]any); ok {
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					for _, k := range []string{"unit", "service", "systemd_unit", "container", "name"} {
						if raw, ok := m[k].(string); ok && isValidCollectorTargetIdent(raw) {
							if norm := normalizeServiceToken(raw); norm != "" {
								scope.services[norm] = struct{}{}
							}
						}
					}
				}
			}
		}
		if list, ok := obj["containers"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if isValidCollectorTargetIdent(v) {
						if norm := normalizeServiceToken(v); norm != "" {
							scope.services[norm] = struct{}{}
						}
					}
				case map[string]any:
					for _, k := range []string{"container", "container_name", "name"} {
						if raw, ok := v[k].(string); ok && isValidCollectorTargetIdent(raw) {
							if norm := normalizeServiceToken(raw); norm != "" {
								scope.services[norm] = struct{}{}
							}
						}
					}
				}
			}
		}
	}

	return sortedMapKeys(scope.ips), sortedIntKeys(scope.pids), sortedMapKeys(scope.services), sortedIntKeys(scope.ports)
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

func applyDeterministicVulnFallback(inc *core.Incident, vulns []core.VulnFinding) {
	hasKEV := false
	hasCriticalExposed := false
	exposedCriticalSvcs := make(map[string]struct{})
	for _, v := range vulns {
		if v.KEV {
			hasKEV = true
		}
		if v.Exposed && v.CVSS >= 9.0 {
			hasCriticalExposed = true
		}
		if v.KEV || (v.Exposed && v.CVSS >= 9.0) {
			svcs, _ := extractVulnServiceTokens(v.Service)
			for _, svc := range svcs {
				exposedCriticalSvcs[svc] = struct{}{}
			}
		}
	}
	inc.Verdict = core.VerdictVulnRisk
	inc.PlannedActions = nil
	if hasKEV || hasCriticalExposed {
		inc.Severity = core.SeverityCritical
		inc.RecommendedAction = core.ActionDisableService
		inc.RiskLevel = "high"
		for _, svc := range sortedMapKeys(exposedCriticalSvcs) {
			inc.PlannedActions = append(inc.PlannedActions, core.PlannedAction{
				Tool:   "systemd_action",
				Op:     "disable",
				Target: svc,
			})
		}
		if len(inc.PlannedActions) > 0 {
			inc.ProposedPlan = renderPlannedActionsPlan(inc.PlannedActions, "")
		}
	} else {
		inc.Severity = core.SeverityHigh
		inc.RecommendedAction = core.ActionManual
		inc.RiskLevel = "medium"
	}
	inc.CanResolve = false
	inc.Summary = fmt.Sprintf("[tier-0 fallback: daily LLM budget exceeded] %d vulnerability findings require review (kev=%v, exposed_critical=%v).", len(vulns), hasKEV, hasCriticalExposed)
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicBudgetFallback(inc *core.Incident, note string) {
	if inc.Severity == "" {
		inc.Severity = core.SeverityWarn
	}
	if inc.RecommendedAction == "" {
		inc.RecommendedAction = core.ActionManual
		inc.CanResolve = false
	} else if inc.RecommendedAction != core.ActionResolve {
		inc.CanResolve = false
	}
	inc.RiskLevel = riskFromSeverity(inc.Severity)
	prefix := "[tier-0 fallback: daily LLM budget exceeded]"
	if note != "" {
		prefix = "[tier-0 fallback: daily LLM budget exceeded — " + note + "]"
	}
	base := strings.TrimSpace(inc.Title)
	if base != "" {
		inc.Summary = prefix + " " + base
	} else {
		inc.Summary = prefix
	}
	inc.UpdatedAt = time.Now().UTC()
}

func riskFromSeverity(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical, core.SeverityHigh:
		return "high"
	case core.SeverityWarn:
		return "medium"
	default:
		return "low"
	}
}
