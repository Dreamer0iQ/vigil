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
	stepNum := 0

	// Pass 1: skip LLM sanitize for strictly numeric internal survival collector signals;
	// all other sources go through the tool-free prompt-injection sanitizer.
	var (
		sanitized       SanitizedEvidence
		injectionBanner string
	)
	if detSan, ok := buildDeterministicSurvivalSanitized(inc); ok {
		sanitized = detSan
	} else {
		var sanErr error
		sanitized, sanErr = e.runSanitizePass(runCtx, router, inc.ID, inc.NodeID, "title: "+inc.Title+"\nsource: "+inc.Source+"\nevidence:\n"+inc.Evidence, &stepNum)
		if sanErr != nil {
			if errors.Is(sanErr, llm.ErrBudgetExceeded) || errors.Is(sanErr, llm.ErrCircuitOpen) {
				applyDeterministicTriage(inc)
				e.saveAndPublishIncident(ctx, inc)
				return inc, nil
			}
			return inc, sanErr
		}
		injectionBanner = e.handleInjectionSignals(ctx, inc, core.PhaseTriage, sanitized, &stepNum)
	}

	// Pass 2: privileged read-only loop using ONLY typed sanitized facts.
	hostPrefix := e.buildHostContextPrefix(runCtx, inc.NodeID)
	sanitizedJSON, _ := json.Marshal(sanitized)
	userMsg := fmt.Sprintf("Incident ID: %s\nSource: %s\nInitial Severity: %s\nSanitized Evidence JSON:\n%s",
		inc.ID, inc.Source, inc.Severity, string(sanitizedJSON))

	var survivalEvidenceAcc *collectorEvidenceAccumulator
	if strings.EqualFold(strings.TrimSpace(inc.Source), "survival") {
		survivalEvidenceAcc = newCollectorEvidenceAccumulator()
	}

	respText, err := e.runLoop(runCtx, router, loopParams{
		incidentID:        inc.ID,
		nodeID:            inc.NodeID,
		phase:             core.PhaseTriage,
		systemPrompt:      sysTriage,
		hostPrefix:        hostPrefix,
		userPrompt:        userMsg,
		evidenceCollector: survivalEvidenceAcc,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			applyDeterministicTriage(inc)
			inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	if survivalEvidenceAcc != nil {
		inc.Evidence = mergeSafeCacheTargetsIntoEvidence(inc.Evidence, survivalEvidenceAcc)
	}
	verdict := parseVerdictForSource(respText, inc.Severity, inc.Source)

	// Escalate to Tier 2 when compromise is detected and Tier 2 is available.
	if verdict.Verdict == core.VerdictCompromise && router.HasTier2() {
		escPrompt := fmt.Sprintf("Incident ID: %s\nSource: %s\nSanitized Evidence JSON:\n%s\nTier-1 Compromise Finding:\n%s",
			inc.ID, inc.Source, string(sanitizedJSON), mustMarshalJSON(verdict))
		escText, escErr := e.runLoop(runCtx, router, loopParams{
			incidentID:   inc.ID,
			nodeID:       inc.NodeID,
			phase:        core.PhaseTriage,
			systemPrompt: sysEscalate,
			hostPrefix:   hostPrefix,
			userPrompt:   escPrompt,
			escalate:     true,
		}, &stepNum)
		if escErr == nil {
			if escVerdict, ok := parseVerdictStrict(escText, verdict.Severity); ok {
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

	applyVerdictToIncident(inc, verdict)
	inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
	saveCtx := ctx
	if saveCtx.Err() != nil {
		var cancelSave context.CancelFunc
		saveCtx, cancelSave = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancelSave()
	}
	e.saveAndPublishIncident(saveCtx, inc)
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
	respText, err := e.runLoop(runCtx, router, loopParams{
		incidentID:        inc.ID,
		nodeID:            nodeID,
		phase:             core.PhaseHunt,
		systemPrompt:      sysThreatHunt,
		hostPrefix:        hostPrefix,
		userPrompt:        userMsg,
		evidenceCollector: evidenceAcc,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			if evidenceAcc.HasTargets() {
				inc.Evidence = evidenceAcc.EncodeJSON("threat_hunt")
			}
			applyDeterministicBudgetFallback(inc, "threat hunt skipped")
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	verdict := parseVerdictForSource(respText, core.SeverityInfo, "threat_hunt")

	// Escalate to Tier 2 when threat hunt identifies compromise and Tier 2 is available.
	if verdict.Verdict == core.VerdictCompromise && router.HasTier2() {
		escPrompt := fmt.Sprintf("Node: %s\nSource: threat_hunt\nTier-1 Compromise Finding:\n%s",
			nodeID, mustMarshalJSON(verdict))
		escText, escErr := e.runLoop(runCtx, router, loopParams{
			incidentID:        inc.ID,
			nodeID:            nodeID,
			phase:             core.PhaseHunt,
			systemPrompt:      sysEscalate,
			hostPrefix:        hostPrefix,
			userPrompt:        escPrompt,
			evidenceCollector: evidenceAcc,
			escalate:          true,
		}, &stepNum)
		if escErr == nil {
			if escVerdict, ok := parseVerdictStrict(escText, verdict.Severity); ok {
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

	if evidenceAcc.HasTargets() {
		inc.Evidence = evidenceAcc.EncodeJSON("threat_hunt")
	}
	applyVerdictToIncident(inc, verdict)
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

	evidenceAcc := newCollectorEvidenceAccumulator()
	router := e.Router()
	if router == nil {
		if fErr := e.applyDeterministicDiskHygieneFallback(runCtx, inc, evidenceAcc); fErr != nil {
			return nil, fErr
		}
		e.saveAndPublishIncident(saveCtx, inc)
		return inc, nil
	}

	stepNum := 0
	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	userMsg := fmt.Sprintf("Inspect disk usage and caches on node %q using inspect_disk_usage, get_survival, and list_services, distinguish safe reclaimable junk from protected live data, and return the JSON verdict with exact proposed clean_cache actions.", nodeID)
	respText, err := e.runLoop(runCtx, router, loopParams{
		incidentID:        inc.ID,
		nodeID:            nodeID,
		phase:             core.PhaseHunt,
		systemPrompt:      sysDiskHygiene,
		hostPrefix:        hostPrefix,
		userPrompt:        userMsg,
		evidenceCollector: evidenceAcc,
	}, &stepNum)
	if err != nil {
		if fErr := e.applyDeterministicDiskHygieneFallback(runCtx, inc, evidenceAcc); fErr == nil {
			if errors.Is(err, llm.ErrBudgetExceeded) {
				inc.Summary = appendWarningBanner(inc.Summary, "LLM budget reached — generated deterministic Tier-0 disk report.")
			} else {
				inc.Summary = appendWarningBanner(inc.Summary, "LLM unavailable — generated deterministic Tier-0 disk report.")
			}
			e.saveAndPublishIncident(saveCtx, inc)
			return inc, nil
		}
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			applyDeterministicBudgetFallback(inc, "disk hygiene analysis skipped")
			e.saveAndPublishIncident(saveCtx, inc)
			return inc, nil
		}
		return inc, err
	}

	verdict := parseVerdictForSource(respText, core.SeverityInfo, "disk_hygiene")
	if evidenceAcc.HasTargets() {
		inc.Evidence = evidenceAcc.EncodeJSON("disk_hygiene")
	}
	applyVerdictToIncident(inc, verdict)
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
		if acc.HasTargets() {
			inc.Evidence = acc.EncodeJSON("disk_hygiene")
		}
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
	if len(rep.Candidates) == 0 {
		inc.RecommendedAction = core.ActionNone
		inc.CanResolve = false
		inc.Summary = fmt.Sprintf("Root disk (%s) is at %.1f%% used. No safe reclaimable caches >= 1 MiB found.", mount, rep.Filesystem.UsedPct)
		if rep.OpenFDScanTruncated {
			inc.Summary += " (/tmp scan skipped because open-FD scan was incomplete.)"
		}
		inc.ProposedPlan = ""
		return nil
	}
	reclaimMiB := float64(rep.ReclaimableTotalBytes) / (1024 * 1024)
	inc.RecommendedAction = core.ActionResolve
	inc.CanResolve = true
	inc.Summary = fmt.Sprintf("Disk (%s) %.1f%% used. Found %.1f MiB across %d safe reclaimable cache target(s); %d live data dir(s) marked protected.",
		mount, rep.Filesystem.UsedPct, reclaimMiB, len(rep.Candidates), len(rep.ProtectedDataDirs))
	var plan strings.Builder
	for _, c := range rep.Candidates {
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

	vulnEvidenceAcc := newCollectorEvidenceAccumulator()
	respText, err := e.runLoop(runCtx, router, loopParams{
		incidentID:        inc.ID,
		nodeID:            nodeID,
		phase:             core.PhaseVuln,
		systemPrompt:      sysVulnAssess,
		hostPrefix:        hostPrefix,
		userPrompt:        userMsg,
		evidenceCollector: vulnEvidenceAcc,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			if extraPorts := vulnEvidenceAcc.PortsForVulns(vulns); len(extraPorts) > 0 {
				inc.Evidence = buildVulnCollectorEvidence(vulns, extraPorts)
			}
			applyDeterministicVulnFallback(inc, vulns)
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		return inc, err
	}

	if extraPorts := vulnEvidenceAcc.PortsForVulns(vulns); len(extraPorts) > 0 {
		inc.Evidence = buildVulnCollectorEvidence(vulns, extraPorts)
	}
	verdict := parseVerdictForSource(respText, core.SeverityWarn, "vuln_scan")
	if verdict.Verdict == "" {
		verdict.Verdict = core.VerdictVulnRisk
	}
	applyVerdictToIncident(inc, verdict)
	e.saveAndPublishIncident(ctx, inc)
	return inc, nil
}

// ExecuteResolve executes the user-approved action using action tools scoped to approvedAction
// and bound to incident entities, then runs a mandatory read-only verification pass confirming
// recovery or containment.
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

	// Sanitize raw incident title/source/evidence before entering the action-capable loop.
	// Deliberately exclude Pass-2-authored Summary/ProposedPlan to prevent second-order taint.
	sanitized, err := e.runSanitizePass(runCtx, router, inc.ID, inc.NodeID,
		"title: "+inc.Title+"\nsource: "+inc.Source+"\nevidence:\n"+inc.Evidence, &stepNum)
	if err != nil {
		revertOpen()
		return inc, err
	}
	if injectionBanner := e.handleInjectionSignals(ctx, inc, core.PhaseResolve, sanitized, &stepNum); injectionBanner != "" {
		inc.Summary = appendWarningBanner(inc.Summary, injectionBanner)
	}

	allowedActionTools := allowedActionToolsFor(approvedAction)
	targetScope := buildActionTargetScope(inc, sanitized, approvedAction)
	hostPrefix := e.buildHostContextPrefix(runCtx, inc.NodeID)
	var resolveContextJSON string
	if len(sanitized.InjectionSignals) > 0 {
		// Withhold all Pass-1 LLM-authored prose when prompt injection was detected;
		// pass only immutable collector metadata and allowlisted targets.
		resolveContextJSON = buildLockedResolveContextJSON(inc, targetScope)
	} else {
		b, _ := json.Marshal(sanitized)
		resolveContextJSON = string(b)
	}
	resolvePrompt := fmt.Sprintf("Incident ID: %s\nApproved Action: %s\nVerdict: %s\nSanitized Context JSON:\n%s\nExecute ONLY the approved action against verified incident targets.",
		inc.ID, approvedAction, inc.Verdict, resolveContextJSON)

	var mutatingActions atomic.Int32
	resolveText, err := e.runLoop(runCtx, router, loopParams{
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
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) {
			if mutatingActions.Load() == 0 {
				revertOpen()
				return inc, err
			}
			inc.Status = core.IncidentStatusOpen
			inc.Summary = strings.TrimSpace(inc.Summary + "\n[action applied; LLM resolve halted due to budget cap]")
			inc.UpdatedAt = time.Now().UTC()
			e.saveAndPublishIncident(ctx, inc)
			return inc, nil
		}
		revertOpen()
		return inc, err
	}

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
	verifyPrompt := fmt.Sprintf("Incident ID: %s\nExecuted Approved Action: %s\nSanitized Context JSON:\n%s\nRemediation Output Summary:\n%s\nVerify independently with read-only tools against the targets in Sanitized Context JSON that the issue is resolved or contained.",
		inc.ID, approvedAction, resolveContextJSON, wrapUntrustedToolOutput("phase_resolve_summary", truncateString(resolveText, 4096)))

	var verifyReadOnlyTools atomic.Int32
	verifyText, verifyErr := e.runLoop(runCtx, router, loopParams{
		incidentID:              inc.ID,
		nodeID:                  inc.NodeID,
		phase:                   core.PhaseVerify,
		systemPrompt:            sysVerify,
		hostPrefix:              hostPrefix,
		userPrompt:              verifyPrompt,
		readOnlyToolsExecuted:   &verifyReadOnlyTools,
		requireReadOnlyToolCall: true,
	}, &stepNum)
	if verifyErr != nil {
		if errors.Is(verifyErr, context.Canceled) || errors.Is(verifyErr, context.DeadlineExceeded) {
			revertOpen()
			return inc, verifyErr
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

	vr := parseVerifyResult(verifyText)
	if vr.Verified && verifyReadOnlyTools.Load() == 0 {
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

	redactedPrompt := prompt
	if e.redactor != nil {
		redactedPrompt, _ = e.redactor.Redact(prompt)
	} else {
		redactedPrompt, _ = policy.Redact(prompt)
	}

	stepNum := 0
	hostPrefix := e.buildHostContextPrefix(runCtx, nodeID)
	historyKey := chatHistoryKey(nodeID, chatScopeFromContext(ctx))
	prior := e.chatHistoryMessages(historyKey)
	incidentID := "chat:" + nodeID
	respText, err := e.runLoop(runCtx, router, loopParams{
		incidentID:    incidentID,
		nodeID:        nodeID,
		phase:         core.PhaseChat,
		systemPrompt:  sysChat,
		hostPrefix:    hostPrefix,
		priorMessages: prior,
		userPrompt:    redactedPrompt,
		maxTokens:     chatMaxTokens,
	}, &stepNum)
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) {
			return "[tier-0 fallback] Daily LLM budget exceeded; AI chat is paused until reset (UTC midnight).", nil
		}
		return "", err
	}
	e.appendChatExchange(historyKey, redactedPrompt, respText)
	return respText, nil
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

func applyVerdictToIncident(inc *core.Incident, v VerdictResult) {
	if v.Severity != "" {
		inc.Severity = v.Severity
	}
	if v.Verdict != "" {
		inc.Verdict = v.Verdict
	}
	inc.Summary = v.Summary
	inc.CanResolve = v.CanResolve
	inc.RecommendedAction = v.RecommendedAction
	inc.ProposedPlan = v.ProposedPlan
	inc.RiskLevel = v.RiskLevel
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicTriage(inc *core.Incident) {
	lower := strings.ToLower(inc.Title + " " + inc.Source + " " + inc.Evidence)
	switch {
	case strings.Contains(lower, "rootkit") || strings.Contains(lower, "canary") || strings.Contains(lower, "tamper"):
		inc.Severity = core.SeverityCritical
		inc.Verdict = core.VerdictCompromise
	case strings.Contains(lower, "ddos") || strings.Contains(lower, "brute") || strings.Contains(lower, "intrusion") || strings.Contains(lower, "syn_recv") || strings.Contains(lower, "flood"):
		if inc.Severity == "" || inc.Severity == core.SeverityInfo {
			inc.Severity = core.SeverityHigh
		}
		inc.Verdict = core.VerdictAttack
	case strings.Contains(lower, "oom") || strings.Contains(lower, "down") || strings.Contains(lower, "crash") || strings.Contains(lower, "failed") || strings.Contains(lower, "restarting") || strings.HasPrefix(strings.ToLower(inc.Fingerprint), "service_down:"):
		if inc.Severity == "" || inc.Severity == core.SeverityInfo {
			inc.Severity = core.SeverityHigh
		}
		inc.Verdict = core.VerdictOutage
	case strings.Contains(lower, "cve-") || strings.Contains(lower, "vuln"):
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
	hasIP, hasPID, hasService, hasPort := extractDeterministicCollectorTargets(inc)
	inc.CanResolve = false
	switch inc.Verdict {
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
}

func extractDeterministicCollectorTargets(inc *core.Incident) (hasIP, hasPID, hasService, hasPort bool) {
	if inc == nil {
		return false, false, false, false
	}
	scope := &actionTargetScope{
		ips:      make(map[string]struct{}),
		services: make(map[string]struct{}),
		ports:    make(map[int]struct{}),
		pids:     make(map[int]struct{}),
		entities: make(map[string]struct{}),
	}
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

	return len(scope.ips) > 0, len(scope.pids) > 0, len(scope.services) > 0, len(scope.ports) > 0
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
	for _, v := range vulns {
		if v.KEV {
			hasKEV = true
		}
		if v.Exposed && v.CVSS >= 9.0 {
			hasCriticalExposed = true
		}
	}
	inc.Verdict = core.VerdictVulnRisk
	if hasKEV || hasCriticalExposed {
		inc.Severity = core.SeverityCritical
		inc.RecommendedAction = core.ActionDisableService
		inc.RiskLevel = "high"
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
