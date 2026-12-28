package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestAssessVulnPatchLLMAndDeterministicSafeguards(t *testing.T) {
	st := store.NewMemoryStore()

	var llmCalls atomic.Int32
	var mode atomic.Value
	mode.Store("safe")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load().(string) {
		case "safe":
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"safe_to_apply\":true,\"risk_level\":\"low\",\"verdict\":\"safe_patch\",\"requires_restart\":false,\"summary\":\"Security patch for libbrotli1 modifies only decoder bounds with no config break.\",\"breaking_risks\":[\"None expected\"],\"post_check_steps\":[\"Run OSV rescan\"]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		case "high_risk":
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"safe_to_apply\":false,\"risk_level\":\"high\",\"verdict\":\"high_risk\",\"requires_restart\":true,\"summary\":\"Major OpenSSL/nginx library bump risks config mismatch.\",\"breaking_risks\":[\"Restart nginx gracefully\"],\"post_check_steps\":[\"nginx -t\"]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		case "budget":
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(`{"error":{"message":"Insufficient Balance"}}`))
		}
	}))
	defer srv.Close()

	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: srv.URL, APIKey: "k", Model: "m"}, st, llm.WithMaxRetries(0))
	eng := New(router, newMockRegistry(), st, bus.New())
	ctx := context.Background()

	// 1. Safe upgrade assessed by LLM.
	finding := core.VulnFinding{
		ID:           "v-brotli",
		NodeID:       "msk-node-1",
		CVE:          "CVE-2026-111497",
		KEV:          true,
		CVSS:         9.8,
		Pkg:          "brotli",
		Version:      "1.0.9-2build6",
		PatchVersion: "1.0.9-2ubuntu0.1",
	}
	simSafe := &core.VulnPatchSimulation{
		Package:          "brotli",
		PackageManager:   "apt-get",
		ResolvedPackages: []string{"libbrotli1", "brotli"},
		UpgradedPackages: []string{"libbrotli1", "brotli"},
		CanPatch:         true,
	}
	planSafe, err := eng.AssessVulnPatch(ctx, finding, []string{"CVE-2026-111497"}, simSafe)
	if err != nil {
		t.Fatalf("AssessVulnPatch(safe): %v", err)
	}
	if planSafe.AnalyzedBy != "llm" || !planSafe.SafeToApply || planSafe.RiskLevel != "low" {
		t.Fatalf("unexpected safe LLM plan: %+v", planSafe)
	}

	// 2. High-risk assessment retains deterministic restart/breaking flags + flags SafeToApply=false.
	mode.Store("high_risk")
	simMajor := &core.VulnPatchSimulation{
		Package:          "openssl",
		PackageManager:   "apt-get",
		ResolvedPackages: []string{"libssl3"},
		UpgradedPackages: []string{"libssl3"},
		AffectedServices: []string{"nginx"},
		RequiresRestart:  true,
		MajorVersionJump: true,
		BreakingRisks:    []string{"Running TLS daemons keep old libssl until restarted."},
		CanPatch:         true,
	}
	planRisk, err := eng.AssessVulnPatch(ctx, finding, nil, simMajor)
	if err != nil {
		t.Fatalf("AssessVulnPatch(high_risk): %v", err)
	}
	if planRisk.AnalyzedBy != "llm" || planRisk.SafeToApply || planRisk.RiskLevel != "high" || !planRisk.RequiresRestart {
		t.Fatalf("unexpected high_risk plan: %+v", planRisk)
	}
	if len(planRisk.BreakingRisks) < 2 {
		t.Fatalf("expected deterministic + LLM BreakingRisks merged, got %v", planRisk.BreakingRisks)
	}

	// 3. Blocked kernel simulation skips LLM completely (0 extra LLM calls).
	callsBeforeKernel := llmCalls.Load()
	simKernel := &core.VulnPatchSimulation{
		Package:        "linux",
		IsKernel:       true,
		RequiresReboot: true,
		CanPatch:       false,
		BlockReason:    "Kernel upgrades require reboot",
	}
	planKernel, err := eng.AssessVulnPatch(ctx, core.VulnFinding{ID: "v-kern", Pkg: "linux"}, nil, simKernel)
	if err != nil || planKernel.CanPatch || planKernel.Verdict != "reboot_required" || llmCalls.Load() != callsBeforeKernel {
		t.Fatalf("expected kernel blocked deterministically with 0 LLM calls: plan=%+v err=%v", planKernel, err)
	}

	// 4. Quota / LLM failure degrades cleanly to deterministic Tier-0 plan instead of erroring.
	mode.Store("budget")
	planFallback, err := eng.AssessVulnPatch(ctx, finding, nil, simSafe)
	if err != nil || planFallback.AnalyzedBy != "deterministic" || !planFallback.CanPatch {
		t.Fatalf("expected clean deterministic fallback on LLM 402, got plan=%+v err=%v", planFallback, err)
	}
	if !strings.Contains(planFallback.Summary, "Dry-run") {
		t.Fatalf("expected deterministic summary on fallback, got %q", planFallback.Summary)
	}
}
