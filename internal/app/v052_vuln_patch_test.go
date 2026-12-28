package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
	"vigil/internal/tools"
)

type stubRemoteDispatcherPatch struct {
	handler func(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error)
}

func (s *stubRemoteDispatcherPatch) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	return s.handler(ctx, nodeID, req)
}
func (s *stubRemoteDispatcherPatch) ListNodes() []core.NodeInfo             { return nil }
func (s *stubRemoteDispatcherPatch) CreateJoinToken(string) (string, error) { return "", nil }

func TestAppPlanAndApplyVulnPatchRemoteAndKernelRefusal(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	now := time.Now().UTC()

	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "msk-node-1", Name: "msk-node-1", Status: core.NodeStatusOnline})
	_ = st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{
			ID: "v-b1", NodeID: "msk-node-1", CVE: "CVE-2026-111497", KEV: true, CVSS: 9.8,
			Pkg: "brotli", Version: "1.0.9-2build6", PatchAvailable: true, PatchVersion: "1.0.9-2ubuntu0.1",
			Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		},
		{
			ID: "v-b2", NodeID: "msk-node-1", CVE: "CVE-2026-999999", CVSS: 7.5,
			Pkg: "brotli", Version: "1.0.9-2build6", PatchAvailable: true, PatchVersion: "1.0.9-2ubuntu0.1",
			Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		},
		{
			ID: "v-kern", NodeID: "msk-node-1", CVE: "CVE-2026-53266", KEV: true, CVSS: 8.8,
			Pkg: "linux", Version: "5.15.0-164.174", PatchAvailable: true, PatchVersion: "5.15.0-198.208",
			Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		},
	})

	var patchedDone bool
	var patchTimeout int
	disp := &stubRemoteDispatcherPatch{
		handler: func(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
			if nodeID != "msk-node-1" {
				t.Fatalf("unexpected node %q", nodeID)
			}
			switch req.Action {
			case "run_tool":
				toolName, _ := req.Params["tool"].(string)
				switch toolName {
				case "simulate_package_patch":
					raw, _ := json.Marshal(core.VulnPatchSimulation{
						Package:          "brotli",
						PackageManager:   "apt-get",
						ResolvedPackages: []string{"libbrotli1", "brotli"},
						UpgradedPackages: []string{"libbrotli1", "brotli"},
						ReverseDeps:      []string{"nginx-core"},
						CanPatch:         true,
						DryRunExcerpt:    "Inst libbrotli1 [1.0.9-2build6] (1.0.9-2ubuntu0.1)",
					})
					return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
				case "list_services":
					return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"services":[{"name":"nginx.service","active":true,"healthy":true,"state":"active"}]}`}, nil
				}
			case "patch_package":
				patchTimeout = req.TimeoutSec
				patchedDone = true
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"action_id":"act-rem-patch-1","package":"brotli","package_manager":"apt-get","resolved_packages":["libbrotli1","brotli"],"upgraded":true,"output":"2 upgraded"}`}, nil
			case "vuln_scan":
				var remFindings []core.VulnFinding
				if patchedDone {
					remFindings = []core.VulnFinding{{
						ID: "v-kern", NodeID: "msk-node-1", CVE: "CVE-2026-53266", KEV: true, CVSS: 8.8,
						Pkg: "linux", Version: "5.15.0-164.174", Status: core.VulnStatusOpen,
					}}
				}
				raw, _ := json.Marshal(map[string]any{"complete": true, "findings": remFindings})
				return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
			}
			return &core.CommandResponse{ID: req.ID, OK: false, Error: "unexpected action " + req.Action}, nil
		},
	}

	baseReg := tools.NewRegistry(tools.Deps{NodeID: "hub-de-1"})
	a := &App{
		cfg:        &config.Config{NodeName: "hub-de-1", Role: core.RoleHub},
		sub:        &Subsystems{Store: st, Bus: evBus, Registry: baseReg},
		remoteDisp: disp,
	}

	// 1. Kernel plan fails closed (CanPatch=false, RequiresReboot=true); ApplyVulnPatch refuses kernel.
	kernPlan, err := a.PlanVulnPatch(ctx, "v-kern")
	if err != nil {
		t.Fatalf("PlanVulnPatch(linux): %v", err)
	}
	if kernPlan.CanPatch || !kernPlan.RequiresReboot || kernPlan.Verdict != "reboot_required" {
		t.Fatalf("expected kernel plan blocked/reboot_required, got %+v", kernPlan)
	}
	if _, err := a.ApplyVulnPatch(ctx, "v-kern"); err == nil || !strings.Contains(err.Error(), "kernel package") {
		t.Fatalf("expected ApplyVulnPatch(linux) refusal, got %v", err)
	}

	// 2. Plan for brotli aggregates both open brotli CVEs cleanly.
	plan, err := a.PlanVulnPatch(ctx, "v-b1")
	if err != nil {
		t.Fatalf("PlanVulnPatch(brotli): %v", err)
	}
	if !plan.CanPatch || !plan.SafeToApply || len(plan.AffectedCVEs) != 2 || !slices.Contains(plan.ResolvedPackages, "libbrotli1") {
		t.Fatalf("unexpected brotli patch plan: %+v", plan)
	}

	// 3. ApplyVulnPatch runs patch_package (TimeoutSec=180), post-check list_services, and rescan fixing BOTH CVEs!
	res, err := a.ApplyVulnPatch(ctx, "v-b1")
	if err != nil {
		t.Fatalf("ApplyVulnPatch(brotli): %v", err)
	}
	if !res.OK || !res.Upgraded || !res.PostCheckOK || patchTimeout != 180 || res.FixedCount != 2 {
		t.Fatalf("unexpected patch result: %+v (timeout=%d)", res, patchTimeout)
	}
	b2, _ := st.GetVuln(ctx, "v-b2")
	if b2 == nil || b2.Status != core.VulnStatusFixed {
		t.Fatalf("expected sibling brotli CVE v-b2 reconciled to fixed, got %+v", b2)
	}
}
