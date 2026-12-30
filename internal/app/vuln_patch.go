package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"vigil/internal/core"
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
		baseReg := a.localToolRegistry()
		if baseReg == nil || disp == nil {
			return "", fmt.Errorf("remote registry unavailable for node %q", nodeID)
		}
		remReg := newRemoteNodeRegistry(baseReg, nodeID, disp, a.actionStore())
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
	localReg := a.localToolRegistry()
	if localReg == nil {
		return "", errors.New("tool registry unavailable")
	}
	res := localReg.Execute(ctx, core.ToolCall{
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
	if a == nil {
		return nil, errors.New("app unavailable")
	}
	return a.patches().RunNodeVulnScan(ctx, nodeID)
}

// PlanVulnPatch delegates pre-flight vulnerability patch planning to PatchService.
func (a *App) PlanVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchPlan, error) {
	if a == nil {
		return nil, errors.New("store unavailable")
	}
	return a.patches().PlanVulnPatch(ctx, vulnID)
}

// ApplyVulnPatch delegates guarded vulnerability patch execution to PatchService.
func (a *App) ApplyVulnPatch(ctx context.Context, vulnID string) (*core.VulnPatchResult, error) {
	if a == nil {
		return nil, errors.New("store unavailable")
	}
	return a.patches().ApplyVulnPatch(ctx, vulnID)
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
