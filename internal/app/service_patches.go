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
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/tools"
)

// PatchDeps wires dependencies required by PatchService.
type PatchDeps struct {
	Store            func() core.Store
	Bus              func() core.EventBus
	LocalVulns       func() *collector.VulnsCollector
	RemoteHub        func() core.HubDispatcher
	ActiveEngine     func() core.AgentEngine
	HasLLMKey        func() bool
	LocalNodeName    func() string
	IsRemoteNode     func(nodeID string) bool
	ExecReadOnlyTool func(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error)
	ExecActionTool   func(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error)
	MaybeAssessVulns func(ctx context.Context, nodeID string, findings []core.VulnFinding) bool
}

// PatchService manages per-node patch serialization, on-demand vulnerability scans,
// pre-flight dry-run patch planning, and guarded OS package patch application.
type PatchService struct {
	deps PatchDeps

	mu     sync.Mutex
	nodeMu map[string]*nodePatchMutexEntry
}

// NewPatchService constructs a PatchService with the given dependencies.
func NewPatchService(deps PatchDeps) *PatchService {
	return &PatchService{deps: deps}
}

func (s *PatchService) localNodeName() string {
	if s != nil && s.deps.LocalNodeName != nil {
		return s.deps.LocalNodeName()
	}
	return ""
}

func (s *PatchService) isRemoteNode(nodeID string) bool {
	if s != nil && s.deps.IsRemoteNode != nil {
		return s.deps.IsRemoteNode(nodeID)
	}
	return false
}

// LockNode serializes concurrent package patch operations targeting the same nodeID.
func (s *PatchService) LockNode(nodeID string) func() {
	if s == nil {
		return func() {}
	}
	key := strings.ToLower(strings.TrimSpace(nodeID))
	if key == "" {
		key = "local"
	}
	s.mu.Lock()
	if s.nodeMu == nil {
		s.nodeMu = make(map[string]*nodePatchMutexEntry)
	}
	entry, ok := s.nodeMu[key]
	if !ok {
		entry = &nodePatchMutexEntry{}
		s.nodeMu[key] = entry
	}
	entry.refs++
	s.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(s.nodeMu, key)
		}
		s.mu.Unlock()
	}
}

// RunNodeVulnScan triggers a vulnerability scan on a local or remote node,
// syncs the findings into Store, and triggers background vulnerability assessment.
func (s *PatchService) RunNodeVulnScan(ctx context.Context, nodeID string) ([]core.VulnFinding, error) {
	if s == nil {
		return nil, errors.New("patch service unavailable")
	}
	nodeID = strings.TrimSpace(nodeID)
	localName := s.localNodeName()
	var st core.Store
	if s.deps.Store != nil {
		st = s.deps.Store()
	}
	if nodeID == "" || nodeID == "local" || nodeID == localName {
		var vulnsCol *collector.VulnsCollector
		if s.deps.LocalVulns != nil {
			vulnsCol = s.deps.LocalVulns()
		}
		if vulnsCol == nil {
			return nil, errors.New("vulnerability collector unavailable")
		}
		if _, err := vulnsCol.Collect(ctx); err != nil {
			return nil, err
		}
		findings := vulnsCol.LatestVulns()
		complete := vulnsCol.LastScanComplete()
		var syncErr error
		if st != nil {
			syncErr = syncLocalNodeVulns(ctx, st, localName, findings, complete)
			if syncErr != nil {
				slog.Warn("sync local vulns failed", "node", localName, "count", len(findings), "complete", complete, "err", syncErr)
			}
		}
		if s.deps.MaybeAssessVulns != nil {
			s.deps.MaybeAssessVulns(ctx, localName, findings)
		}
		if syncErr != nil {
			return findings, syncErr
		}
		return findings, nil
	}
	var disp core.HubDispatcher
	if s.deps.RemoteHub != nil {
		disp = s.deps.RemoteHub()
	}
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
	if st != nil {
		if err := syncLocalNodeVulns(ctx, st, nodeID, out.Findings, out.Complete); err != nil {
			slog.Warn("sync remote vulns failed", "node", nodeID, "count", len(out.Findings), "complete", out.Complete, "err", err)
		}
	}
	if s.deps.MaybeAssessVulns != nil {
		s.deps.MaybeAssessVulns(ctx, nodeID, out.Findings)
	}
	return out.Findings, nil
}

// PlanVulnPatch runs a read-only dry-run simulation on the target node and evaluates
// break risk via LLM (degrading cleanly to deterministic analysis when AI is paused,
// unconfigured, or out of quota).
func (s *PatchService) PlanVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchPlan, error) {
	if s == nil || s.deps.Store == nil {
		return nil, errors.New("store unavailable")
	}
	st := s.deps.Store()
	if st == nil {
		return nil, errors.New("store unavailable")
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, fmt.Errorf("%w: vulnerability id is required", errInvalidPatchTarget)
	}
	v, err := st.GetVuln(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	pkg := strings.TrimSpace(v.Pkg)
	if !reSafePkgName.MatchString(pkg) {
		return nil, fmt.Errorf("%w: invalid package name %q", errInvalidPatchTarget, v.Pkg)
	}

	affectedIDs, affectedCVEs := collectSiblingOpenVulns(ctx, st, v)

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
		if s.deps.ExecReadOnlyTool == nil {
			return nil, errors.New("tool registry unavailable")
		}
		simCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		out, simErr := s.deps.ExecReadOnlyTool(simCtx, v.NodeID, "simulate_package_patch", map[string]any{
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
			chkOut, _ := s.deps.ExecReadOnlyTool(chkCtx, v.NodeID, "check_package_patch", map[string]any{"package": pkg})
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
	var eng core.AgentEngine
	if s.deps.ActiveEngine != nil {
		eng = s.deps.ActiveEngine()
	}
	hasKey := s.deps.HasLLMKey != nil && s.deps.HasLLMKey()
	if eng != nil && hasKey && !eng.IsPaused() {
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

// ApplyVulnPatch executes a confirmed targeted OS package upgrade for v.Pkg on v.NodeID,
// verifies previously healthy services stayed healthy, and refreshes the vulnerability inventory.
func (s *PatchService) ApplyVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchResult, error) {
	if s == nil || s.deps.Store == nil {
		return nil, errors.New("store unavailable")
	}
	st := s.deps.Store()
	if st == nil {
		return nil, errors.New("store unavailable")
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, fmt.Errorf("%w: vulnerability id is required", errInvalidPatchTarget)
	}
	v, err := st.GetVuln(ctx, vulnID)
	if err != nil {
		return nil, err
	}
	unlockNode := s.LockNode(v.NodeID)
	defer unlockNode()

	// Re-read after acquiring the per-node patch lock to avoid TOCTOU races.
	if freshV, gErr := st.GetVuln(ctx, vulnID); gErr == nil && freshV != nil {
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

	if s.isRemoteNode(v.NodeID) {
		if nodeInfo, nErr := st.GetNode(ctx, v.NodeID); nErr == nil && nodeInfo != nil {
			if strings.EqualFold(string(nodeInfo.Status), string(core.NodeStatusTampered)) ||
				strings.EqualFold(string(nodeInfo.Status), "quarantined") {
				return nil, fmt.Errorf("node %s is quarantined (%s); unquarantine before patching", v.NodeID, nodeInfo.Status)
			}
		}
		if s.deps.RemoteHub != nil {
			if disp := s.deps.RemoteHub(); disp != nil {
				for _, ln := range disp.ListNodes() {
					if ln.ID == v.NodeID &&
						(strings.EqualFold(string(ln.Status), string(core.NodeStatusTampered)) ||
							strings.EqualFold(string(ln.Status), "quarantined")) {
						return nil, fmt.Errorf("node %s is quarantined (%s); unquarantine before patching", v.NodeID, ln.Status)
					}
				}
			}
		}
	}

	if s.deps.ExecReadOnlyTool == nil || s.deps.ExecActionTool == nil {
		return nil, errors.New("tool registry unavailable")
	}

	// Mandatory dry-run verification right before mutating host packages.
	simCtx, simCancel := context.WithTimeout(ctx, 45*time.Second)
	simOut, simErr := s.deps.ExecReadOnlyTool(simCtx, v.NodeID, "simulate_package_patch", map[string]any{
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

	preOpenIDs, _ := collectSiblingOpenVulns(ctx, st, v)

	// Capture best-effort pre-patch healthy services before mutating packages.
	preCtx, preCancel := context.WithTimeout(ctx, 10*time.Second)
	preSvcOut, _ := s.deps.ExecReadOnlyTool(preCtx, v.NodeID, "list_services", map[string]any{})
	preCancel()
	preHealthy := snapshotHealthyServices(preSvcOut)

	patchCtx, patchCancel := context.WithTimeout(ctx, 5*time.Minute)
	defer patchCancel()
	out, execErr := s.deps.ExecActionTool(patchCtx, v.NodeID, "patch_package", map[string]any{"package": pkg})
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
	postSvcOut, postSvcErr := s.deps.ExecReadOnlyTool(chkCtx, v.NodeID, "list_services", map[string]any{})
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
	_, scanErr := s.RunNodeVulnScan(scanCtx, v.NodeID)
	scanCancel()
	if scanErr == nil {
		for _, id := range preOpenIDs {
			if updated, gErr := st.GetVuln(ctx, id); gErr == nil && updated != nil && updated.Status == core.VulnStatusFixed {
				fixedIDs = append(fixedIDs, id)
			}
		}
		postNotes = append(postNotes, fmt.Sprintf("rescan verified %d fixed CVE(s)", len(fixedIDs)))
	} else {
		postNotes = append(postNotes, fmt.Sprintf("rescan skipped (%v); refresh Vulns shortly", scanErr))
	}

	if s.deps.Bus != nil {
		if evBus := s.deps.Bus(); evBus != nil {
			evBus.Publish(core.BusEvent{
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
