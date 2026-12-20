package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/telegram"
	"vigil/internal/tools"
)

// TestBudgetExhaustedTriageTelegramButtonParity verifies that when daily LLM budget
// is exhausted in a real agent.Engine + llm.Router, App.triageIncident produces the
// exact same actionable Verdict, RecommendedAction, CanResolve, and Telegram inline
// buttons ([Resolve] / [Contain]) as no-LLM Tier-0 deterministic triage for both
// outage (systemd service & docker container) and exposure (exposed port) incidents.
func TestBudgetExhaustedTriageTelegramButtonParity(t *testing.T) {
	ctx := context.Background()
	stBudget := store.NewMemoryStore()
	evBusBudget := bus.New()

	now := time.Now().UTC()
	if err := stBudget.RecordLLMUsage(ctx, &core.LLMUsage{
		ID:        "r9-budget-spent",
		Date:      now.Format("2006-01-02"),
		Provider:  "openrouter",
		Model:     "deepseek/deepseek-v4.1-flash-1214",
		Tier:      "tier1",
		CostUSD:   5.0,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("RecordLLMUsage: %v", err)
	}

	budgetCfg := config.DefaultConfig()
	budgetCfg.NodeName = "node-r9"
	budgetCfg.Provider.Preset = "openrouter"
	budgetCfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	budgetCfg.Provider.APIKey = "sk-paid-key"
	budgetCfg.Provider.Model = "deepseek/deepseek-v4.1-flash-1214"
	budgetCfg.Provider.InputCostPerM = 0.15
	budgetCfg.Provider.OutputCostPerM = 0.60
	budgetCfg.Provider.DailyBudgetUSD = 1.0

	router := llm.NewRouter(budgetCfg.Provider, stBudget)
	reg := tools.NewRegistry(tools.Deps{NodeID: "node-r9", DataDir: t.TempDir()})
	realEng := agent.New(router, reg, stBudget, evBusBudget)

	tier0Cfg := config.DefaultConfig()
	tier0Cfg.NodeName = "node-r9"
	tier0Cfg.Provider.Preset = "openrouter"
	tier0Cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	tier0Cfg.Provider.APIKey = ""

	hasButtonPrefix := func(kb *telegram.InlineKeyboardMarkup, prefix string) bool {
		if kb == nil {
			return false
		}
		for _, row := range kb.InlineKeyboard {
			for _, btn := range row {
				if strings.HasPrefix(btn.CallbackData, prefix) {
					return true
				}
			}
		}
		return false
	}

	cases := []struct {
		name           string
		mkIncident     func(id string) *core.Incident
		wantVerdict    core.VerdictType
		wantAction     core.RecommendedAction
		wantCanResolve bool
		wantBtnPrefix  string
	}{
		{
			name: "outage_systemd_service_down",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "services",
					Fingerprint: "service_down:node-r9:systemd:nginx.service",
					Title:       "nginx.service failed",
					Severity:    core.SeverityHigh,
					Evidence:    `{"service":"nginx.service","kind":"systemd","state":"failed"}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictOutage,
			wantAction:     core.ActionResolve,
			wantCanResolve: true,
			wantBtnPrefix:  "act:resolve:",
		},
		{
			name: "outage_docker_container_restarting",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "services",
					Fingerprint: "service_down:node-r9:docker:api-ctr",
					Title:       "docker api-ctr is restarting",
					Severity:    core.SeverityHigh,
					Evidence:    `{"kind":"docker","name":"api-ctr","state":"restarting"}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictOutage,
			wantAction:     core.ActionResolve,
			wantCanResolve: true,
			wantBtnPrefix:  "act:resolve:",
		},
		{
			name: "exposure_exposed_port_misconfig",
			mkIncident: func(id string) *core.Incident {
				return &core.Incident{
					ID:          id,
					NodeID:      "node-r9",
					Source:      "exposure",
					Fingerprint: "unauth_redis:node-r9:6379",
					Title:       "Unauthenticated Redis exposed on port 6379 (0.0.0.0)",
					Severity:    core.SeverityHigh,
					Evidence:    `{"port":6379,"proto":"tcp","local_addr":"0.0.0.0","public":true}`,
					Status:      core.IncidentStatusOpen,
				}
			},
			wantVerdict:    core.VerdictMisconfig,
			wantAction:     core.ActionContain,
			wantCanResolve: false,
			wantBtnPrefix:  "act:contain:",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Run budget-exhausted path through real agent.Engine -> App.triageIncident.
			incBudget := tc.mkIncident("inc-r9-budget-" + tc.name)
			if err := stBudget.SaveIncident(ctx, incBudget); err != nil {
				t.Fatalf("SaveIncident budget: %v", err)
			}
			var notifiedBudget *core.Incident
			appBudget := &App{
				cfg:    budgetCfg,
				sub:    &Subsystems{Config: budgetCfg, Store: stBudget, Bus: evBusBudget},
				engine: realEng,
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notifiedBudget = &cp
				},
			}
			appBudget.triageIncident(ctx, incBudget)

			if notifiedBudget == nil {
				t.Fatal("expected notifierFn to be called for budget-exhausted incident")
			}
			if !strings.Contains(notifiedBudget.Summary, "tier-0 fallback") {
				t.Fatalf("expected tier-0 fallback summary, got %q", notifiedBudget.Summary)
			}

			// Run baseline no-LLM Tier-0 path for exact parity comparison.
			stTier0 := store.NewMemoryStore()
			incTier0 := tc.mkIncident("inc-r9-tier0-" + tc.name)
			if err := stTier0.SaveIncident(ctx, incTier0); err != nil {
				t.Fatalf("SaveIncident tier0: %v", err)
			}
			var notifiedTier0 *core.Incident
			appTier0 := &App{
				cfg: tier0Cfg,
				sub: &Subsystems{Config: tier0Cfg, Store: stTier0, Bus: bus.New()},
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notifiedTier0 = &cp
				},
			}
			appTier0.triageIncident(ctx, incTier0)
			if notifiedTier0 == nil {
				t.Fatal("expected notifierFn to be called for no-LLM tier-0 incident")
			}

			// Check exact parity with no-LLM Tier-0 triage and expected values.
			if notifiedBudget.Verdict != tc.wantVerdict ||
				notifiedBudget.RecommendedAction != tc.wantAction ||
				notifiedBudget.CanResolve != tc.wantCanResolve {
				t.Fatalf("budget-exhausted triage = verdict:%q action:%q canResolve:%v, want %q/%q/%v",
					notifiedBudget.Verdict, notifiedBudget.RecommendedAction, notifiedBudget.CanResolve,
					tc.wantVerdict, tc.wantAction, tc.wantCanResolve)
			}
			if notifiedBudget.Verdict != notifiedTier0.Verdict ||
				notifiedBudget.RecommendedAction != notifiedTier0.RecommendedAction ||
				notifiedBudget.CanResolve != notifiedTier0.CanResolve {
				t.Fatalf("parity mismatch: budget=(%q,%q,%v) vs no-LLM tier0=(%q,%q,%v)",
					notifiedBudget.Verdict, notifiedBudget.RecommendedAction, notifiedBudget.CanResolve,
					notifiedTier0.Verdict, notifiedTier0.RecommendedAction, notifiedTier0.CanResolve)
			}

			// Persisted store incident must match notified incident.
			savedBudget, err := stBudget.GetIncident(ctx, incBudget.ID)
			if err != nil {
				t.Fatalf("GetIncident budget: %v", err)
			}
			if savedBudget.Verdict != tc.wantVerdict ||
				savedBudget.RecommendedAction != tc.wantAction ||
				savedBudget.CanResolve != tc.wantCanResolve {
				t.Fatalf("persisted budget incident = verdict:%q action:%q canResolve:%v, want %q/%q/%v",
					savedBudget.Verdict, savedBudget.RecommendedAction, savedBudget.CanResolve,
					tc.wantVerdict, tc.wantAction, tc.wantCanResolve)
			}

			// Telegram keyboard must render the expected actionable button.
			kb := telegram.BuildIncidentKeyboard(savedBudget)
			if !hasButtonPrefix(kb, tc.wantBtnPrefix) {
				t.Fatalf("expected Telegram button %q for budget-exhausted %s, keyboard=%+v",
					tc.wantBtnPrefix, tc.name, kb)
			}
		})
	}
}

// TestTargetExtractorsIgnoreUntrustedProposedPlan verifies that extractTargetPort,
// ExtractServiceUnit, and extractTargetPID enforce the collector-only trust boundary
// and never extract injected targets from untrusted Pass-2 LLM inc.ProposedPlan prose
// (nor regex-scan untrusted prose keys inside structured JSON Evidence).
func TestTargetExtractorsIgnoreUntrustedProposedPlan(t *testing.T) {
	t.Run("proposed_plan_only_is_ignored", func(t *testing.T) {
		inc := &core.Incident{
			ID:           "inc-r9-plan-inject",
			NodeID:       "edge-1",
			Source:       "exposure",
			Title:        "Suspicious host alert",
			ProposedPlan: "Close port 22/tcp (port: 443) and disable sshd.service and freeze pid=9999 immediately",
		}
		if port, proto := extractTargetPort(inc); port != 0 || proto != "" {
			t.Fatalf("extractTargetPort leaked from ProposedPlan: port=%d proto=%q", port, proto)
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			t.Fatalf("ExtractServiceUnit leaked from ProposedPlan: unit=%q", unit)
		}
		if pid := extractTargetPID(inc); pid != 0 {
			t.Fatalf("extractTargetPID leaked from ProposedPlan: pid=%d", pid)
		}
		for _, act := range []core.RecommendedAction{core.ActionContain, core.ActionResolve, core.ActionDisableService, core.ActionFreeze} {
			if req, _, err := BuildRemoteActionRequest(inc, act); err == nil {
				t.Fatalf("BuildRemoteActionRequest(%s) built action from ProposedPlan: %+v", act, req)
			}
		}
	})

	t.Run("structured_json_prose_and_proposed_plan_ignored", func(t *testing.T) {
		inc := &core.Incident{
			ID:           "inc-r9-json-prose",
			NodeID:       "edge-1",
			Source:       "ddos_logs",
			Title:        "Suspicious HTTP request to /?cmd=sshd.service&port=22&pid=8888",
			Evidence:     `{"detail":"attacker sent sshd.service port 22/tcp pid=8888","cmdline":"curl http://x/port:22"}`,
			ProposedPlan: "Stop sshd.service, close port 22/tcp, freeze pid=9999",
		}
		if port, proto := extractTargetPort(inc); port != 0 || proto != "" {
			t.Fatalf("extractTargetPort leaked from structured JSON prose/ProposedPlan: port=%d proto=%q", port, proto)
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			t.Fatalf("ExtractServiceUnit leaked from structured JSON prose/ProposedPlan: unit=%q", unit)
		}
		if pid := extractTargetPID(inc); pid != 0 {
			t.Fatalf("extractTargetPID leaked from structured JSON prose/ProposedPlan: pid=%d", pid)
		}
	})

	t.Run("immutable_collector_fingerprints_still_extract", func(t *testing.T) {
		incUnitFP := &core.Incident{
			ID:           "inc-r9-fp-unit",
			Fingerprint:  "service_down:edge-1:systemd:nginx.service",
			Evidence:     `{"state":"failed"}`,
			ProposedPlan: "restart sshd.service",
		}
		if unit, err := ExtractServiceUnit(incUnitFP); err != nil || unit != "nginx.service" {
			t.Fatalf("ExtractServiceUnit(fingerprint) = (%q, %v), want nginx.service", unit, err)
		}

		incFanoutFP := &core.Incident{
			ID:           "inc-r9-fp-fanout",
			Fingerprint:  "proxy_fanout:edge-1:4321:8080",
			Evidence:     `{"outbound_peers":200}`,
			ProposedPlan: "close port 22/tcp and freeze pid=9999",
		}
		if pid := extractTargetPID(incFanoutFP); pid != 4321 {
			t.Fatalf("extractTargetPID(fingerprint) = %d, want 4321", pid)
		}
		if port, _ := extractTargetPort(incFanoutFP); port != 8080 {
			t.Fatalf("extractTargetPort(fingerprint) = %d, want 8080", port)
		}
	})
}
