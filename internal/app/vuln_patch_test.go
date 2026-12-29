package app

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

func (s *stubRemoteDispatcherPatch) ListNodes() []core.NodeInfo { return nil }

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

func TestV053AuditVulnPatchGuards_OpenStatusQuarantineDryRunAndNodeSerialization(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	now := time.Now().UTC()

	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-quar", Name: "node-quar", Status: core.NodeStatusTampered})
	_ = st.UpsertNode(ctx, &core.NodeInfo{ID: "node-ok", Name: "node-ok", Status: core.NodeStatusOnline})
	_ = st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "v-fixed", NodeID: "node-ok", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusFixed, DetectedAt: now, UpdatedAt: now},
		{ID: "v-quar", NodeID: "node-quar", Pkg: "openssl", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-blocked", NodeID: "node-ok", Pkg: "brotli", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-p1", NodeID: "node-ok", Pkg: "pkg-one", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "v-p2", NodeID: "node-ok", Pkg: "pkg-two", PatchAvailable: true, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
	})

	var (
		patchActive   atomic.Int32
		maxConcurrent atomic.Int32
		firstStarted  = make(chan struct{}, 1)
		releaseFirst  = make(chan struct{})
	)
	disp := &stubRemoteDispatcherPatch{
		handler: func(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
			switch req.Action {
			case "run_tool":
				toolName, _ := req.Params["tool"].(string)
				if toolName == "simulate_package_patch" {
					argsMap, _ := req.Params["args"].(map[string]any)
					pkg, _ := argsMap["package"].(string)
					if pkg == "brotli" {
						raw, _ := json.Marshal(core.VulnPatchSimulation{
							Package:         "brotli",
							CanPatch:        false,
							RemovedPackages: []string{"openssh-server"},
							BlockReason:     "apt --simulate proposes removing openssh-server",
						})
						return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
					}
					raw, _ := json.Marshal(core.VulnPatchSimulation{Package: pkg, CanPatch: true})
					return &core.CommandResponse{ID: req.ID, OK: true, Output: string(raw)}, nil
				}
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"services":[]}`}, nil
			case "patch_package":
				cur := patchActive.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				pkg, _ := req.Params["package"].(string)
				if pkg == "pkg-one" {
					select {
					case firstStarted <- struct{}{}:
					default:
					}
					<-releaseFirst
				}
				patchActive.Add(-1)
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"action_id":"a1","upgraded":true}`}, nil
			case "vuln_scan":
				return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"complete":false,"findings":[]}`}, nil
			}
			return &core.CommandResponse{ID: req.ID, OK: false, Error: "unexpected"}, nil
		},
	}

	reg := tools.NewRegistry(tools.Deps{NodeID: "hub-v053"})
	a := &App{
		cfg:        &config.Config{NodeName: "hub-v053", Role: core.RoleHub},
		sub:        &Subsystems{Store: st, Bus: evBus, Registry: reg},
		remoteDisp: disp,
	}

	// 1. Non-open status rejected.
	if _, err := a.ApplyVulnPatch(ctx, "v-fixed"); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Fatalf("expected non-open vuln refused, got %v", err)
	}
	// 2. Quarantined node rejected.
	if _, err := a.ApplyVulnPatch(ctx, "v-quar"); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("expected quarantined node refused, got %v", err)
	}
	// 3. Dry-run failure in ApplyVulnPatch refuses execution.
	if _, err := a.ApplyVulnPatch(ctx, "v-blocked"); err == nil || !strings.Contains(err.Error(), "dry-run refused") {
		t.Fatalf("expected failed dry-run refused in ApplyVulnPatch, got %v", err)
	}

	// 4. Different packages on the SAME node serialize via App.lockNodePatch.
	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err1 = a.ApplyVulnPatch(ctx, "v-p1")
	}()
	<-firstStarted
	go func() {
		defer wg.Done()
		_, err2 = a.ApplyVulnPatch(ctx, "v-p2")
	}()
	time.Sleep(40 * time.Millisecond)
	if maxConcurrent.Load() > 1 {
		close(releaseFirst)
		wg.Wait()
		t.Fatalf("expected same-node different-package patches serialized (maxConcurrent=1), got %d", maxConcurrent.Load())
	}
	close(releaseFirst)
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent serialized patches failed: err1=%v err2=%v", err1, err2)
	}
}

func TestPatchServiceStandaloneKernelBlockAndLock(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{{
		ID: "v-kern", NodeID: "local-node", CVE: "CVE-2026-9999",
		Pkg: "linux-image-6.8.0-generic", Version: "6.8.0", Ecosystem: "Ubuntu",
		Status: core.VulnStatusOpen, PatchAvailable: true,
	}}); err != nil {
		t.Fatal(err)
	}

	svc := NewPatchService(PatchDeps{
		Store:         func() core.Store { return st },
		LocalNodeName: func() string { return "local-node" },
	})
	plan, err := svc.PlanVulnPatch(ctx, "v-kern")
	if err != nil {
		t.Fatalf("PlanVulnPatch(kernel): %v", err)
	}
	if plan.CanPatch || !plan.RequiresReboot || plan.Verdict != "reboot_required" {
		t.Fatalf("expected kernel patch blocked with reboot_required, got %+v", plan)
	}

	unlock := svc.LockNode("local-node")
	unlock()
}
