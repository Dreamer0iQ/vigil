package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/core"
	"vigil/internal/tools"
)

var errInvalidPatchTarget = errors.New("invalid patch target")

var reSafePkgName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)

func (a *App) execReadOnlyTool(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error) {
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	if a.isRemoteNode(nodeID) {
		disp := a.remoteHub()
		if a.sub == nil || a.sub.Registry == nil || disp == nil {
			return "", fmt.Errorf("remote registry unavailable for node %q", nodeID)
		}
		remReg := newRemoteNodeRegistry(a.sub.Registry, nodeID, disp, a.actionStore())
		res := remReg.Execute(ctx, core.ToolCall{
			ID:        newIncidentID(),
			Name:      toolName,
			Arguments: string(raw),
		}, false)
		if res.IsError {
			return res.Content, errors.New(res.Content)
		}
		return res.Content, nil
	}
	if a.sub == nil || a.sub.Registry == nil {
		return "", errors.New("tool registry unavailable")
	}
	res := a.sub.Registry.Execute(ctx, core.ToolCall{
		ID:        newIncidentID(),
		Name:      toolName,
		Arguments: string(raw),
	}, false)
	if res.IsError {
		return res.Content, errors.New(res.Content)
	}
	return res.Content, nil
}

func (a *App) runNodeVulnScan(ctx context.Context, nodeID string) ([]core.VulnFinding, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "local" || nodeID == a.localNodeName() {
		if a.sub == nil || a.sub.Vulns == nil {
			return nil, errors.New("vulnerability collector unavailable")
		}
		if _, err := a.sub.Vulns.Collect(ctx); err != nil {
			return nil, err
		}
		findings := a.sub.Vulns.LatestVulns()
		complete := a.sub.Vulns.LastScanComplete()
		var syncErr error
		if a.sub.Store != nil {
			syncErr = syncLocalNodeVulns(ctx, a.sub.Store, a.localNodeName(), findings, complete)
			if syncErr != nil {
				slog.Warn("sync local vulns failed", "node", a.localNodeName(), "count", len(findings), "complete", complete, "err", syncErr)
			}
		}
		a.maybeAssessVulns(ctx, a.localNodeName(), findings)
		if syncErr != nil {
			return findings, syncErr
		}
		return findings, nil
	}
	disp := a.remoteHub()
	if disp == nil {
		return nil, fmt.Errorf("hub dispatcher unavailable for remote vuln scan on %q", nodeID)
	}
	resp, err := disp.DispatchCommand(ctx, nodeID, core.CommandRequest{
		ID:         newIncidentID(),
		NodeID:     nodeID,
		Action:     "vuln_scan",
		Params:     map[string]any{},
		TimeoutSec: 120,
	})
	if err != nil {
		return nil, fmt.Errorf("remote vuln scan on %s: %w", nodeID, err)
	}
	if resp == nil || !resp.OK {
		errMsg := "remote vuln scan failed"
		if resp != nil {
			errMsg = firstNonEmpty(resp.Error, firstNonEmpty(resp.Output, errMsg))
		}
		return nil, fmt.Errorf("remote vuln scan on %s: %s", nodeID, errMsg)
	}
	var out struct {
		Complete bool               `json:"complete"`
		Findings []core.VulnFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(resp.Output), &out); err != nil {
		return nil, fmt.Errorf("parse remote vuln scan output from %s: %w", nodeID, err)
	}
	for i := range out.Findings {
		out.Findings[i].NodeID = nodeID
	}
	if a.sub != nil && a.sub.Store != nil {
		if err := syncLocalNodeVulns(ctx, a.sub.Store, nodeID, out.Findings, out.Complete); err != nil {
			slog.Warn("sync remote vulns failed", "node", nodeID, "count", len(out.Findings), "complete", out.Complete, "err", err)
		}
	}
	a.maybeAssessVulns(ctx, nodeID, out.Findings)
	return out.Findings, nil
}

func collectSiblingOpenVulns(ctx context.Context, st core.Store, v *core.VulnFinding) (ids []string, cves []string) {
	ids = []string{v.ID}
	if strings.TrimSpace(v.CVE) != "" {
		cves = []string{v.CVE}
	}
	if st == nil {
		return ids, cves
	}
	list, err := st.ListVulns(ctx, v.NodeID, core.VulnStatusOpen)
	if err != nil {
		return ids, cves
	}
	seenID := map[string]struct{}{v.ID: {}}
	seenCVE := map[string]struct{}{}
	if strings.TrimSpace(v.CVE) != "" {
		seenCVE[strings.ToUpper(strings.TrimSpace(v.CVE))] = struct{}{}
	}
	for _, item := range list {
		if !strings.EqualFold(strings.TrimSpace(item.Pkg), strings.TrimSpace(v.Pkg)) {
			continue
		}
		if _, ok := seenID[item.ID]; !ok {
			seenID[item.ID] = struct{}{}
			ids = append(ids, item.ID)
		}
		cveUpper := strings.ToUpper(strings.TrimSpace(item.CVE))
		if cveUpper != "" {
			if _, ok := seenCVE[cveUpper]; !ok {
				seenCVE[cveUpper] = struct{}{}
				cves = append(cves, item.CVE)
			}
		}
	}
	return ids, cves
}

// PlanVulnPatch runs a read-only dry-run simulation on the target node and evaluates
// break risk via LLM (degrading cleanly to deterministic analysis when AI is paused,
// unconfigured, or out of quota).
func (a *App) PlanVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchPlan, error) {
	if a.sub == nil || a.sub.Store == nil {
		return nil, errors.New("store unavailable")
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, fmt.Errorf("%w: vulnerability id is required", errInvalidPatchTarget)
	}
	v, err := a.sub.Store.GetVuln(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	pkg := strings.TrimSpace(v.Pkg)
	if !reSafePkgName.MatchString(pkg) {
		return nil, fmt.Errorf("%w: invalid package name %q", errInvalidPatchTarget, v.Pkg)
	}

	affectedIDs, affectedCVEs := collectSiblingOpenVulns(ctx, a.sub.Store, v)

	var sim *core.VulnPatchSimulation
	if tools.IsKernelPackageName(pkg) {
		sim = &core.VulnPatchSimulation{
			Package:        pkg,
			IsKernel:       true,
			RequiresReboot: true,
			CanPatch:       false,
			BlockReason:    "Kernel upgrade installs a new kernel image and requires a planned host reboot; vigil refuses blind live kernel upgrades.",
			BreakingRisks:  []string{"Kernel security fixes do not take effect until the host reboots into the new kernel image."},
		}
	} else {
		simCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		out, simErr := a.execReadOnlyTool(simCtx, v.NodeID, "simulate_package_patch", map[string]any{
			"package":        pkg,
			"service":        v.Service,
			"target_version": v.PatchVersion,
		})
		cancel()
		if simErr == nil {
			var parsed core.VulnPatchSimulation
			if uErr := json.Unmarshal([]byte(out), &parsed); uErr == nil {
				sim = &parsed
			}
		} else if strings.Contains(strings.ToLower(simErr.Error()), "unknown tool") {
			// Backward compatibility when node agent predates simulate_package_patch.
			chkCtx, chkCancel := context.WithTimeout(ctx, 20*time.Second)
			chkOut, _ := a.execReadOnlyTool(chkCtx, v.NodeID, "check_package_patch", map[string]any{"package": pkg})
			chkCancel()
			sim = &core.VulnPatchSimulation{
				Package:       pkg,
				CanPatch:      v.PatchAvailable,
				DryRunExcerpt: strings.TrimSpace(chkOut),
				BreakingRisks: []string{
					"Remote node runs an older agent without apt --simulate dry-run; update the node agent when convenient.",
				},
			}
			if !v.PatchAvailable {
				sim.BlockReason = "No upstream OS patch version recorded and remote node lacks dry-run simulation."
			}
		} else {
			return nil, simErr
		}
	}

	var plan *core.VulnPatchPlan
	eng := a.activeEngine()
	if eng != nil && a.hasLLMKey() && !eng.IsPaused() {
		if assessor, ok := eng.(core.VulnPatchAssessor); ok {
			plan, err = assessor.AssessVulnPatch(ctx, *v, affectedCVEs, sim)
			if err != nil {
				plan = nil
			}
		}
	}
	if plan == nil {
		plan = agent.BuildDeterministicVulnPatchPlan(*v, affectedIDs, affectedCVEs, sim)
	}
	plan.VulnID = v.ID
	plan.NodeID = v.NodeID
	plan.AffectedVulnIDs = affectedIDs
	plan.AffectedCVEs = affectedCVEs
	return plan, nil
}

type compactSvcRow struct {
	Name    string `json:"name"`
	Active  bool   `json:"active"`
	Healthy bool   `json:"healthy"`
	State   string `json:"state"`
}

func snapshotHealthyServices(out string) map[string]bool {
	res := make(map[string]bool)
	if strings.TrimSpace(out) == "" {
		return res
	}
	var env struct {
		Services []compactSvcRow `json:"services"`
	}
	if err := json.Unmarshal([]byte(out), &env); err == nil && len(env.Services) > 0 {
		for _, s := range env.Services {
			if s.Active && s.Healthy {
				res[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Name)), ".service")] = true
			}
		}
		return res
	}
	var arr []compactSvcRow
	if err := json.Unmarshal([]byte(out), &arr); err == nil {
		for _, s := range arr {
			if s.Active && s.Healthy {
				res[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Name)), ".service")] = true
			}
		}
	}
	return res
}

func snapshotAllServices(out string) map[string]compactSvcRow {
	res := make(map[string]compactSvcRow)
	if strings.TrimSpace(out) == "" {
		return res
	}
	var env struct {
		Services []compactSvcRow `json:"services"`
	}
	if err := json.Unmarshal([]byte(out), &env); err == nil && len(env.Services) > 0 {
		for _, s := range env.Services {
			res[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Name)), ".service")] = s
		}
		return res
	}
	var arr []compactSvcRow
	if err := json.Unmarshal([]byte(out), &arr); err == nil {
		for _, s := range arr {
			res[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Name)), ".service")] = s
		}
	}
	return res
}

// ApplyVulnPatch executes a confirmed targeted OS package upgrade for v.Pkg on v.NodeID,
// verifies previously healthy services stayed healthy, and refreshes the vulnerability inventory.
func (a *App) ApplyVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchResult, error) {
	if a.sub == nil || a.sub.Store == nil {
		return nil, errors.New("store unavailable")
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, fmt.Errorf("%w: vulnerability id is required", errInvalidPatchTarget)
	}
	v, err := a.sub.Store.GetVuln(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	unlockNode := a.lockNodePatch(v.NodeID)
	defer unlockNode()

	// Re-read after acquiring the per-node patch lock to avoid TOCTOU races.
	if freshV, gErr := a.sub.Store.GetVuln(ctx, vulnID); gErr == nil && freshV != nil {
		v = freshV
	} else if gErr != nil {
		return nil, gErr
	}
	if !strings.EqualFold(strings.TrimSpace(v.Status), core.VulnStatusOpen) {
		return nil, fmt.Errorf("vulnerability %s has status %q (not open)", v.ID, v.Status)
	}
	pkg := strings.TrimSpace(v.Pkg)
	if !reSafePkgName.MatchString(pkg) {
		return nil, fmt.Errorf("%w: invalid package name %q", errInvalidPatchTarget, v.Pkg)
	}
	if tools.IsKernelPackageName(pkg) {
		return nil, fmt.Errorf("%w: kernel package %q requires a manual maintenance upgrade & host reboot", errInvalidPatchTarget, pkg)
	}

	if a.isRemoteNode(v.NodeID) {
		if nodeInfo, nErr := a.sub.Store.GetNode(ctx, v.NodeID); nErr == nil && nodeInfo != nil {
			if strings.EqualFold(string(nodeInfo.Status), string(core.NodeStatusTampered)) ||
				strings.EqualFold(string(nodeInfo.Status), "quarantined") {
				return nil, fmt.Errorf("node %s is quarantined (%s); unquarantine before patching", v.NodeID, nodeInfo.Status)
			}
		}
		if disp := a.remoteHub(); disp != nil {
			for _, ln := range disp.ListNodes() {
				if ln.ID == v.NodeID &&
					(strings.EqualFold(string(ln.Status), string(core.NodeStatusTampered)) ||
						strings.EqualFold(string(ln.Status), "quarantined")) {
					return nil, fmt.Errorf("node %s is quarantined (%s); unquarantine before patching", v.NodeID, ln.Status)
				}
			}
		}
	}

	// Mandatory dry-run verification right before mutating host packages.
	simCtx, simCancel := context.WithTimeout(ctx, 45*time.Second)
	simOut, simErr := a.execReadOnlyTool(simCtx, v.NodeID, "simulate_package_patch", map[string]any{
		"package":        pkg,
		"service":        v.Service,
		"target_version": v.PatchVersion,
	})
	simCancel()
	if simErr == nil {
		var sim core.VulnPatchSimulation
		if uErr := json.Unmarshal([]byte(simOut), &sim); uErr != nil {
			return nil, fmt.Errorf("dry-run simulation returned invalid JSON for %s: %w", pkg, uErr)
		}
		if sim.IsKernel || sim.RequiresReboot {
			return nil, fmt.Errorf("%w: kernel package %q requires a manual maintenance upgrade & host reboot", errInvalidPatchTarget, pkg)
		}
		if !sim.CanPatch || len(sim.RemovedPackages) > 0 {
			reason := strings.TrimSpace(sim.BlockReason)
			if reason == "" && len(sim.RemovedPackages) > 0 {
				reason = fmt.Sprintf("would remove packages: %s", strings.Join(sim.RemovedPackages, ", "))
			}
			if reason == "" {
				reason = "package is not safely patchable"
			}
			return nil, fmt.Errorf("dry-run refused patch for %s: %s", pkg, reason)
		}
	} else if strings.Contains(strings.ToLower(simErr.Error()), "unknown tool") {
		if !v.PatchAvailable {
			return nil, fmt.Errorf("dry-run unavailable on older node agent and vulnerability %s is not marked patch_available", v.ID)
		}
	} else {
		return nil, fmt.Errorf("dry-run pre-check failed for %s: %w", pkg, simErr)
	}

	preOpenIDs, _ := collectSiblingOpenVulns(ctx, a.sub.Store, v)

	// Capture best-effort pre-patch healthy services before mutating packages.
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	preSvcOut, _ := a.execReadOnlyTool(preCtx, v.NodeID, "list_services", map[string]any{})
	preCancel()
	preHealthy := snapshotHealthyServices(preSvcOut)

	patchCtx, patchCancel := context.WithTimeout(ctx, 5*time.Minute)
	defer patchCancel()
	out, execErr := a.execActionTool(patchCtx, v.NodeID, "patch_package", map[string]any{"package": pkg})
	if execErr != nil {
		return nil, execErr
	}

	var patchResp struct {
		ActionID         string   `json:"action_id"`
		PackageManager   string   `json:"package_manager"`
		ResolvedPackages []string `json:"resolved_packages"`
		Upgraded         bool     `json:"upgraded"`
		Output           string   `json:"output"`
	}
	_ = json.Unmarshal([]byte(out), &patchResp)

	// Post-patch service health check (detached from patchCtx deadline margin).
	postOK := true
	var postNotes []string
	chkCtx, chkCancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	postSvcOut, postSvcErr := a.execReadOnlyTool(chkCtx, v.NodeID, "list_services", map[string]any{})
	chkCancel()
	if postSvcErr == nil && len(preHealthy) > 0 {
		postMap := snapshotAllServices(postSvcOut)
		var degraded []string
		for svcName := range preHealthy {
			if cur, ok := postMap[svcName]; ok && (!cur.Healthy || !cur.Active) {
				degraded = append(degraded, svcName)
			}
		}
		if len(degraded) > 0 {
			postOK = false
			postNotes = append(postNotes, "Service health degradation detected after patch: "+strings.Join(degraded, ", "))
		} else {
			postNotes = append(postNotes, fmt.Sprintf("All %d active service(s) remained healthy", len(preHealthy)))
		}
	}

	// Trigger post-patch vulnerability scan so OSV + package manager state reconciles fixed CVEs.
	var fixedIDs []string
	scanCtx, scanCancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	_, scanErr := a.runNodeVulnScan(scanCtx, v.NodeID)
	scanCancel()
	if scanErr == nil {
		for _, id := range preOpenIDs {
			if updated, gErr := a.sub.Store.GetVuln(ctx, id); gErr == nil && updated != nil && updated.Status == core.VulnStatusFixed {
				fixedIDs = append(fixedIDs, id)
			}
		}
		postNotes = append(postNotes, fmt.Sprintf("rescan verified %d fixed CVE(s)", len(fixedIDs)))
	} else {
		postNotes = append(postNotes, fmt.Sprintf("rescan skipped (%v); refresh Vulns shortly", scanErr))
	}

	if a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "vuln_scan",
			NodeID: v.NodeID,
			Payload: map[string]any{
				"node_id":   v.NodeID,
				"patched":   pkg,
				"action_id": patchResp.ActionID,
			},
			TS: time.Now().UTC(),
		})
	}

	return &core.VulnPatchResult{
		OK:               true,
		VulnID:           v.ID,
		NodeID:           v.NodeID,
		Package:          pkg,
		PackageManager:   patchResp.PackageManager,
		ResolvedPackages: patchResp.ResolvedPackages,
		Upgraded:         patchResp.Upgraded,
		ActionID:         patchResp.ActionID,
		FixedVulnIDs:     fixedIDs,
		FixedCount:       len(fixedIDs),
		PostCheckOK:      postOK,
		PostCheckSummary: strings.Join(postNotes, " · "),
		Output:           patchResp.Output,
	}, nil
}
