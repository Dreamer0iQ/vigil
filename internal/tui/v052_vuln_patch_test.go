package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"vigil/internal/core"
)

type fakePatchBackend struct {
	*fakeBackend
	planFn      func(ctx context.Context, id string) (*core.VulnPatchPlan, error)
	applyCalls  []string
	applyResult *core.VulnPatchResult
}

func (f *fakePatchBackend) PlanVulnPatch(ctx context.Context, id string) (*core.VulnPatchPlan, error) {
	return f.planFn(ctx, id)
}

func (f *fakePatchBackend) ApplyVulnPatch(_ context.Context, id string) (*core.VulnPatchResult, error) {
	f.applyCalls = append(f.applyCalls, id)
	return f.applyResult, nil
}

func TestV052VulnsFixKeyPreFlightConfirmAndBlockedKernelModal(t *testing.T) {
	fb := newFakeBackend("de-hub")
	now := time.Now().UTC()
	fb.vulns = []core.VulnFinding{
		{
			ID: "v-brotli", NodeID: "msk-node-1", CVE: "CVE-2026-111497", KEV: true, CVSS: 9.8,
			Pkg: "brotli", Version: "1.0.9-2build6", PatchAvailable: true, PatchVersion: "1.0.9-2ubuntu0.1",
			Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		},
		{
			ID: "v-kern", NodeID: "msk-node-1", CVE: "CVE-2026-53266", KEV: true, CVSS: 8.8,
			Pkg: "linux", Version: "5.15.0-164.174", PatchAvailable: true, PatchVersion: "5.15.0-198.208",
			Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now,
		},
	}

	patchFB := &fakePatchBackend{
		fakeBackend: fb,
		planFn: func(_ context.Context, id string) (*core.VulnPatchPlan, error) {
			if id == "v-kern" {
				return &core.VulnPatchPlan{
					VulnID: id, NodeID: "msk-node-1", CVE: "CVE-2026-53266", Package: "linux",
					CanPatch: false, SafeToApply: false, RequiresReboot: true,
					RiskLevel: "blocked", Verdict: "reboot_required", AnalyzedBy: "deterministic",
					Summary: "Kernel upgrade requires a host reboot.",
				}, nil
			}
			return &core.VulnPatchPlan{
				VulnID: id, NodeID: "msk-node-1", CVE: "CVE-2026-111497", Package: "brotli",
				CurrentVersion: "1.0.9-2build6", TargetVersion: "1.0.9-2ubuntu0.1",
				AffectedCVEs:     []string{"CVE-2026-111497"},
				ResolvedPackages: []string{"libbrotli1", "brotli"},
				CanPatch:         true, SafeToApply: true, RiskLevel: "low", Verdict: "safe_patch",
				AnalyzedBy: "llm", Summary: "Safe decoder bounds patch.",
			}, nil
		},
		applyResult: &core.VulnPatchResult{
			OK: true, VulnID: "v-brotli", NodeID: "msk-node-1", Package: "brotli",
			Upgraded: true, FixedCount: 1, PostCheckOK: true,
			PostCheckSummary: "All services healthy · rescan verified 1 fixed CVE(s)",
		},
	}

	m := NewModel(Options{Backend: patchFB, InitialTab: TabVulns})
	nextM, cmd := m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m = drainCmd(nextM.(Model), cmd, 10)
	m = drainCmd(m, m.Init(), 10)
	// Trigger initial fetch on Vulns tab.
	m, cmd = pressKey(m, "r")
	m = drainCmd(m, cmd, 10)

	// 1. Selected first item (v-brotli): press 'f' -> runs PlanVulnPatch & opens confirmPatchVuln modal!
	m, cmd = pressKey(m, "f")
	m = drainCmd(m, cmd, 10)
	if m.overlay != overlayConfirm || m.confirm.kind != confirmPatchVuln || m.confirm.blocked {
		t.Fatalf("expected non-blocked confirmPatchVuln modal, got overlay=%v confirm=%+v", m.overlay, m.confirm)
	}
	if !strings.Contains(m.confirm.summary, "[AI]") || !strings.Contains(m.confirm.plan, "libbrotli1") {
		t.Fatalf("expected AI summary and resolved pkgs in modal, confirm=%+v", m.confirm)
	}
	// Confirm with 'y' -> executes ApplyVulnPatch!
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(patchFB.applyCalls) != 1 || patchFB.applyCalls[0] != "v-brotli" {
		t.Fatalf("expected ApplyVulnPatch(v-brotli), got %v", patchFB.applyCalls)
	}

	// 2. Move down to v-kern (kernel): press 'f' -> blocked modal where 'y' is ignored!
	m, _ = pressKey(m, "j")
	m, cmd = pressKey(m, "f")
	m = drainCmd(m, cmd, 10)
	if m.overlay != overlayConfirm || m.confirm.kind != confirmPatchVuln || !m.confirm.blocked {
		t.Fatalf("expected blocked confirmPatchVuln modal for kernel, got overlay=%v confirm=%+v", m.overlay, m.confirm)
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(patchFB.applyCalls) != 1 {
		t.Fatalf("blocked modal MUST ignore 'y' and not apply kernel patch, got %v", patchFB.applyCalls)
	}
	m, _ = pressKey(m, "esc")
	if m.overlay != overlayNone {
		t.Fatalf("expected Esc to close blocked modal, got %v", m.overlay)
	}
}
