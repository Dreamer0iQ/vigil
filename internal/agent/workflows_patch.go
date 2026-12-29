package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"vigil/internal/core"
	"vigil/internal/llm"
)

const (
	maxPatchSummaryChars   = 500
	maxPatchRiskItems      = 8
	maxPatchPostCheckItems = 6
)

type patchAssessLLMResponse struct {
	SafeToApply     bool     `json:"safe_to_apply"`
	RiskLevel       string   `json:"risk_level"`
	Verdict         string   `json:"verdict"`
	RequiresRestart bool     `json:"requires_restart"`
	Summary         string   `json:"summary"`
	BreakingRisks   []string `json:"breaking_risks"`
	PostCheckSteps  []string `json:"post_check_steps"`
}

// BuildDeterministicVulnPatchPlan constructs a safe, structured pre-flight patch
// plan directly from the read-only simulate_package_patch report (no LLM required).
func BuildDeterministicVulnPatchPlan(v core.VulnFinding, affectedIDs, affectedCVEs []string, sim *core.VulnPatchSimulation) *core.VulnPatchPlan {
	if sim == nil {
		sim = &core.VulnPatchSimulation{Package: strings.TrimSpace(v.Pkg)}
	}
	curVer := strings.TrimSpace(v.Version)
	if curVer == "" && len(sim.InstalledVersions) > 0 {
		for _, pkg := range sim.ResolvedPackages {
			if iv := strings.TrimSpace(sim.InstalledVersions[pkg]); iv != "" {
				curVer = iv
				break
			}
		}
	}
	candVer := strings.TrimSpace(v.PatchVersion)
	if len(sim.CandidateVersions) > 0 {
		for _, pkg := range sim.ResolvedPackages {
			if cv := strings.TrimSpace(sim.CandidateVersions[pkg]); cv != "" && cv != "(none)" {
				candVer = cv
				break
			}
		}
	}

	plan := &core.VulnPatchPlan{
		VulnID:           v.ID,
		NodeID:           v.NodeID,
		CVE:              v.CVE,
		Package:          strings.TrimSpace(v.Pkg),
		CurrentVersion:   curVer,
		TargetVersion:    candVer,
		Ecosystem:        v.Ecosystem,
		Service:          v.Service,
		AffectedVulnIDs:  append([]string(nil), affectedIDs...),
		AffectedCVEs:     append([]string(nil), affectedCVEs...),
		CanPatch:         sim.CanPatch,
		AnalyzedBy:       "deterministic",
		PackageManager:   sim.PackageManager,
		ResolvedPackages: append([]string(nil), sim.ResolvedPackages...),
		UpgradedPackages: append([]string(nil), sim.UpgradedPackages...),
		RemovedPackages:  append([]string(nil), sim.RemovedPackages...),
		ReverseDeps:      append([]string(nil), sim.ReverseDeps...),
		AffectedServices: append([]string(nil), sim.AffectedServices...),
		RequiresRestart:  sim.RequiresRestart,
		RequiresReboot:   sim.RequiresReboot,
		MajorVersionJump: sim.MajorVersionJump,
		BreakingRisks:    append([]string(nil), sim.BreakingRisks...),
		DryRunExcerpt:    sim.DryRunExcerpt,
	}

	switch {
	case sim.IsKernel || sim.RequiresReboot:
		plan.CanPatch = false
		plan.SafeToApply = false
		plan.RiskLevel = "blocked"
		plan.Verdict = "reboot_required"
		plan.Summary = firstNonEmptyStr(sim.BlockReason, "Kernel upgrades require a scheduled host reboot and are blocked from one-click patching.")
		plan.PostCheckSteps = []string{"Schedule a maintenance kernel upgrade and host reboot."}
	case sim.AlreadyLatest:
		plan.CanPatch = false
		plan.SafeToApply = false
		plan.RiskLevel = "low"
		plan.Verdict = "already_patched"
		plan.Summary = firstNonEmptyStr(sim.BlockReason, "Installed OS packages are already at the latest available version; trigger a vuln rescan to refresh inventory.")
		plan.PostCheckSteps = []string{"Run a vulnerability rescan to confirm fixed CVEs."}
	case !sim.CanPatch:
		plan.CanPatch = false
		plan.SafeToApply = false
		plan.RiskLevel = "blocked"
		plan.Verdict = "not_patchable"
		plan.Summary = firstNonEmptyStr(sim.BlockReason, "Automated OS package upgrade cannot proceed safely for this finding.")
		if len(sim.RemovedPackages) > 0 {
			plan.PostCheckSteps = []string{"Review apt dependency conflicts manually before upgrading."}
		}
	case sim.MajorVersionJump:
		plan.SafeToApply = true
		plan.RiskLevel = "high"
		plan.Verdict = "high_risk"
		plan.Summary = fmt.Sprintf("Dry-run proposes upgrading %d binary package(s) with a major version jump; verify config compatibility before applying.", len(maxSliceOrFallback(sim.UpgradedPackages, sim.ResolvedPackages)))
	case sim.RequiresRestart && len(sim.AffectedServices) > 0:
		plan.SafeToApply = true
		plan.RiskLevel = "medium"
		plan.Verdict = "caution_restart"
		plan.Summary = fmt.Sprintf("Dry-run is clean (0 removals); %s will upgrade cleanly and affects running service(s): %s.",
			firstNonEmptyStr(sim.PackageManager, "package manager"), strings.Join(sim.AffectedServices, ", "))
	default:
		plan.SafeToApply = true
		plan.RiskLevel = "low"
		plan.Verdict = "safe_patch"
		cnt := len(sim.UpgradedPackages)
		if cnt == 0 {
			cnt = len(sim.ResolvedPackages)
		}
		if sim.CacheMayBeStale {
			plan.Summary = fmt.Sprintf("Package cache will refresh via %s update, then upgrade %d package(s) with --no-remove (0 removals simulated).",
				firstNonEmptyStr(sim.PackageManager, "apt-get"), cnt)
		} else {
			plan.Summary = fmt.Sprintf("Dry-run clean: %s upgrades %d package(s) with zero removals.",
				firstNonEmptyStr(sim.PackageManager, "package manager"), cnt)
		}
	}

	if len(plan.PostCheckSteps) == 0 && plan.CanPatch {
		steps := []string{"Verify no previously healthy services degraded after upgrade."}
		if len(sim.AffectedServices) > 0 {
			steps = append(steps, fmt.Sprintf("Consider scheduling a reload/restart of %s if security fix requires in-memory reload.", strings.Join(sim.AffectedServices, ", ")))
		}
		steps = append(steps, "Re-run OSV + KEV scan to mark fixed CVEs as resolved.")
		plan.PostCheckSteps = steps
	}
	return plan
}

// AssessVulnPatch combines a deterministic read-only dry-run simulation with optional
// read-only LLM break-risk review. Deterministically blocked/kernel/non-OS upgrades fail
// closed with zero LLM calls, and LLM failures degrade cleanly to the deterministic plan.
func (e *Engine) AssessVulnPatch(ctx context.Context, v core.VulnFinding, affectedCVEs []string, sim *core.VulnPatchSimulation) (*core.VulnPatchPlan, error) {
	base := BuildDeterministicVulnPatchPlan(v, nil, affectedCVEs, sim)
	if sim == nil || !base.CanPatch {
		return base, nil
	}
	router := e.Router()
	if router == nil || e.IsPaused() {
		return base, nil
	}
	runCtx, cleanup, err := e.beginRun(ctx)
	if err != nil {
		if errors.Is(err, ErrPaused) {
			return base, nil
		}
		return base, nil
	}
	defer cleanup()

	simPayload := map[string]any{
		"package":            v.Pkg,
		"patch_version_hint": v.PatchVersion,
		"cve":                v.CVE,
		"affected_cves":      affectedCVEs,
		"ecosystem":          v.Ecosystem,
		"service":            v.Service,
		"exposed":            v.Exposed,
		"kev":                v.KEV,
		"cvss":               v.CVSS,
		"simulation":         sim,
	}
	simJSONBytes, _ := json.Marshal(simPayload)
	if inj := detectUntrustedToolInjection(string(simJSONBytes)); inj != "" {
		base.BreakingRisks = append([]string{"Prompt injection signals detected in package metadata/dry-run output (" + inj + "); fell back to deterministic safety check."}, base.BreakingRisks...)
		return base, nil
	}
	hostPrefix := e.buildHostContextPrefix(runCtx, v.NodeID)
	userMsg := fmt.Sprintf("Node ID: %s\nReview the untrusted package dry-run simulation JSON below and return ONLY the strict JSON verdict.\n%s",
		truncateStrClean(v.NodeID, 128), wrapUntrustedToolOutput("simulate_package_patch", string(simJSONBytes)))

	aiMode := e.effectiveAIMode(router)
	dt, mt, _, toolBytes := aiModePolicyFor(aiMode, core.PhaseVuln, v.KEV || v.CVSS >= 9.0)
	if mt > 1536 {
		mt = 1536
	}
	stepNum := 0
	loopRes, err := e.runLoop(runCtx, router, loopParams{
		nodeID:             v.NodeID,
		phase:              core.PhaseVuln,
		systemPrompt:       sysPatchAssess,
		hostPrefix:         hostPrefix,
		userPrompt:         userMsg,
		disableThinking:    dt,
		maxTokens:          mt,
		maxTurns:           3,
		maxToolOutputBytes: toolBytes,
	}, &stepNum)
	if loopRes.Tainted {
		riskMsg := "Prompt injection signals detected during Pass-2 tool inspection; fell back to deterministic safety check."
		if cleaned := clampStringSlice(loopRes.Signals, 4, 96); len(cleaned) > 0 {
			riskMsg = fmt.Sprintf("Prompt injection signals detected during Pass-2 tool inspection (%s); fell back to deterministic safety check.", strings.Join(cleaned, "; "))
		}
		base.BreakingRisks = append([]string{riskMsg}, base.BreakingRisks...)
		return base, nil
	}
	if err != nil {
		if errors.Is(err, llm.ErrBudgetExceeded) || errors.Is(err, llm.ErrCircuitOpen) {
			return base, nil
		}
		return base, nil
	}

	parsed, ok := parsePatchAssessJSON(loopRes.Text)
	if !ok {
		return base, nil
	}

	merged := *base
	merged.AnalyzedBy = "llm"
	merged.SafeToApply = parsed.SafeToApply
	if rl := normalizePatchRiskLevel(parsed.RiskLevel); rl != "" {
		merged.RiskLevel = rl
	}
	if vd := normalizePatchVerdict(parsed.Verdict); vd != "" {
		merged.Verdict = vd
	}
	if sum := truncateStrClean(e.redactText(parsed.Summary), maxPatchSummaryChars); sum != "" {
		merged.Summary = sum
	}
	if parsed.RequiresRestart {
		merged.RequiresRestart = true
	}

	// Merge deterministic breaking risks FIRST so critical safety facts never vanish,
	// then append sanitized LLM risks and post-check steps.
	mergedRisks := append([]string(nil), sim.BreakingRisks...)
	for _, r := range parsed.BreakingRisks {
		cleaned := truncateStrClean(e.redactText(r), 240)
		if cleaned != "" && !containsCaseInsensitiveStr(mergedRisks, cleaned) {
			mergedRisks = append(mergedRisks, cleaned)
			if len(mergedRisks) >= maxPatchRiskItems {
				break
			}
		}
	}
	merged.BreakingRisks = mergedRisks

	if len(parsed.PostCheckSteps) > 0 {
		var steps []string
		for _, st := range parsed.PostCheckSteps {
			cleaned := truncateStrClean(e.redactText(st), 200)
			if cleaned != "" && !containsCaseInsensitiveStr(steps, cleaned) {
				steps = append(steps, cleaned)
				if len(steps) >= maxPatchPostCheckItems {
					break
				}
			}
		}
		if len(steps) > 0 {
			merged.PostCheckSteps = steps
		}
	}

	// Fail-closed invariant floors: LLM can downgrade safety/increase caution,
	// NEVER bypass deterministic blocks or kernel/major-version/restart flags.
	merged.CanPatch = sim.CanPatch
	if sim.RequiresRestart {
		merged.RequiresRestart = true
	}
	if sim.RequiresReboot || sim.IsKernel {
		merged.CanPatch = false
		merged.SafeToApply = false
		merged.RequiresReboot = true
		merged.RiskLevel = "blocked"
		merged.Verdict = "reboot_required"
	}
	if sim.MajorVersionJump && merged.RiskLevel == "low" {
		merged.RiskLevel = "medium"
	}
	if merged.RiskLevel == "blocked" || merged.Verdict == "not_patchable" || merged.Verdict == "reboot_required" {
		merged.SafeToApply = false
	}
	return &merged, nil
}

func parsePatchAssessJSON(content string) (patchAssessLLMResponse, bool) {
	raw := strings.TrimSpace(content)
	if raw == "" {
		return patchAssessLLMResponse{}, false
	}
	if strings.HasPrefix(raw, "```") && strings.HasSuffix(raw, "```") && strings.Count(raw, "```") == 2 {
		inner := raw[3 : len(raw)-3]
		if nl := strings.IndexByte(inner, '\n'); nl >= 0 {
			inner = inner[nl+1:]
		}
		raw = strings.TrimSpace(inner)
	}
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return patchAssessLLMResponse{}, false
	}
	var out patchAssessLLMResponse
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&out); err != nil {
		return patchAssessLLMResponse{}, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return patchAssessLLMResponse{}, false
	}
	return out, true
}

func normalizePatchRiskLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "medium", "high", "blocked":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func normalizePatchVerdict(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "safe_patch", "caution_restart", "high_risk", "reboot_required", "not_patchable", "already_patched":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func truncateStrClean(s string, maxChars int) string {
	cleaned := strings.Join(strings.Fields(sanitizeControlChars(s)), " ")
	if maxChars > 0 && len(cleaned) > maxChars {
		cleaned = strings.TrimSpace(cleaned[:maxChars])
	}
	return cleaned
}

func containsCaseInsensitiveStr(slice []string, target string) bool {
	lt := strings.ToLower(strings.TrimSpace(target))
	for _, s := range slice {
		if strings.ToLower(strings.TrimSpace(s)) == lt {
			return true
		}
	}
	return false
}

func maxSliceOrFallback(primary, fallback []string) []string {
	if len(primary) > 0 {
		return primary
	}
	return fallback
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
