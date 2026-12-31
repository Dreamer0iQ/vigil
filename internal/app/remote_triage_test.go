package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

type stubTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (s *stubTool) Spec() core.ToolSpec { return s.spec }
func (s *stubTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return s.fn(ctx, args)
}

type mockRemoteDispatcher struct {
	mu       sync.Mutex
	requests []core.CommandRequest
	handler  func(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error)
}

func (m *mockRemoteDispatcher) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	m.mu.Lock()
	m.requests = append(m.requests, req)
	h := m.handler
	m.mu.Unlock()
	if h != nil {
		return h(ctx, nodeID, req)
	}
	return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"ok":true}`}, nil
}

func (m *mockRemoteDispatcher) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func (m *mockRemoteDispatcher) snapshot() []core.CommandRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.CommandRequest, len(m.requests))
	copy(out, m.requests)
	return out
}

func TestRemoteNodeRegistryDispatchesRunToolAndEnforcesReadOnly(t *testing.T) {
	var localCalled atomic.Bool
	base := tools.NewEmptyRegistry(nil, nil)
	base.Register(&stubTool{
		spec: core.ToolSpec{
			Name:           "get_survival",
			Description:    "read host health",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object"}`),
		},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localCalled.Store(true)
			return `{"host":"hub-local"}`, nil
		},
	})
	base.Register(&stubTool{
		spec: core.ToolSpec{
			Name:           "systemd_action",
			Description:    "manage systemd",
			Mode:           core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{"type":"object"}`),
		},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localCalled.Store(true)
			return `{"host":"hub-local"}`, nil
		},
	})

	disp := &mockRemoteDispatcher{
		handler: func(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
			if nodeID != "edge-1" {
				t.Errorf("unexpected nodeID %q", nodeID)
			}
			if req.Action != "run_tool" {
				t.Errorf("expected action run_tool, got %q", req.Action)
			}
			return &core.CommandResponse{
				ID:     req.ID,
				OK:     true,
				Output: `{"host":"edge-1-remote","tool":"` + req.Params["tool"].(string) + `"}`,
			}, nil
		},
	}

	rem := newRemoteNodeRegistry(base, "edge-1", disp, nil)
	if len(rem.List(core.ToolModeReadOnly)) != 1 || len(rem.List(core.ToolModeAction)) != 1 || len(rem.ListAll()) != 2 {
		t.Fatalf("unexpected remote tool catalog counts")
	}

	// Read-only execution dispatches remotely with allow_action=false.
	res := rem.Execute(context.Background(), core.ToolCall{
		ID:        "c1",
		Name:      "get_survival",
		Arguments: `{"detail":true}`,
	}, false)
	if res.IsError || !strings.Contains(res.Content, "edge-1-remote") {
		t.Fatalf("expected remote output, got %+v", res)
	}
	if localCalled.Load() {
		t.Fatal("local hub tool must NEVER execute through remoteNodeRegistry")
	}
	reqs := disp.snapshot()
	if len(reqs) != 1 || reqs[0].Params["allow_action"] != false {
		t.Fatalf("expected allow_action=false on readonly dispatch, got %+v", reqs)
	}

	// Action tool denied in read-only mode BEFORE network dispatch.
	denied := rem.Execute(context.Background(), core.ToolCall{
		ID:        "c2",
		Name:      "systemd_action",
		Arguments: `{"op":"restart","unit":"nginx.service"}`,
	}, false)
	if !denied.IsError || !strings.Contains(denied.Content, "denied in read-only mode") {
		t.Fatalf("expected read-only denial, got %+v", denied)
	}
	if disp.count() != 1 {
		t.Fatalf("denied action must not dispatch over network; count=%d", disp.count())
	}

	// Approved action tool dispatches remotely with allow_action=true.
	allowed := rem.Execute(context.Background(), core.ToolCall{
		ID:        "c3",
		Name:      "systemd_action",
		Arguments: `{"op":"restart","unit":"nginx.service"}`,
	}, true)
	if allowed.IsError || !strings.Contains(allowed.Content, "systemd_action") {
		t.Fatalf("expected approved remote action to succeed, got %+v", allowed)
	}
	reqs = disp.snapshot()
	if len(reqs) != 2 || reqs[1].Params["allow_action"] != true {
		t.Fatalf("expected allow_action=true on action dispatch, got %+v", reqs)
	}

	// Get() returns a proxy tool whose Execute also dispatches remotely.
	proxyTool, ok := rem.Get("get_survival")
	if !ok {
		t.Fatal("expected Get(get_survival) to succeed")
	}
	out, err := proxyTool.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil || !strings.Contains(out, "edge-1-remote") || localCalled.Load() {
		t.Fatalf("proxy tool Execute unexpected: out=%q err=%v local=%v", out, err, localCalled.Load())
	}

	// Error edge cases.
	if bad := rem.Execute(context.Background(), core.ToolCall{ID: "c4", Name: "unknown_tool"}, false); !bad.IsError {
		t.Fatal("expected error for unknown tool")
	}
	if bad := rem.Execute(context.Background(), core.ToolCall{ID: "c5", Name: "get_survival", Arguments: "{not-json"}, false); !bad.IsError {
		t.Fatal("expected error for malformed JSON args")
	}
	remNilDisp := newRemoteNodeRegistry(base, "edge-1", nil, nil)
	if bad := remNilDisp.Execute(context.Background(), core.ToolCall{ID: "c6", Name: "get_survival"}, false); !bad.IsError {
		t.Fatal("expected error for nil dispatcher")
	}
	errDisp := &mockRemoteDispatcher{
		handler: func(context.Context, string, core.CommandRequest) (*core.CommandResponse, error) {
			return &core.CommandResponse{OK: false, Error: "policy denied"}, nil
		},
	}
	remFail := newRemoteNodeRegistry(base, "edge-1", errDisp, nil)
	if bad := remFail.Execute(context.Background(), core.ToolCall{ID: "c7", Name: "get_survival"}, false); !bad.IsError || !strings.Contains(bad.Content, "policy denied") {
		t.Fatalf("expected remote error propagated, got %+v", bad)
	}
}

func TestNodeCommandRegistryHandlesRunToolAndWork(t *testing.T) {
	cfg := config.DefaultConfig()
	guard := policy.NewGuard(cfg)
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	redactor := policy.NewRedactor()
	inner := tools.NewEmptyRegistry(guard, redactor)

	inner.Register(&stubTool{
		spec: core.ToolSpec{Name: "get_survival", Mode: core.ToolModeReadOnly},
		fn: func(context.Context, json.RawMessage) (string, error) {
			// Include a fake secret token to verify Redactor runs through inner.Execute.
			return `{"status":"ok","leak":"sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789"}`, nil
		},
	})
	inner.Register(&stubTool{
		spec: core.ToolSpec{Name: "systemd_action", Mode: core.ToolModeAction},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			return `{"restarted":` + string(args) + `}`, nil
		},
	})

	svc := collector.NewServicesCollector("edge-1", time.Hour)
	cmdReg := newNodeCommandRegistry(inner, svc, nil)

	// Virtual control tools must NOT appear in List/ListAll.
	for _, sp := range cmdReg.ListAll() {
		if sp.Name == "run_tool" || sp.Name == "work" {
			t.Fatalf("control tool %q must not leak into ListAll", sp.Name)
		}
	}
	if _, ok := cmdReg.Get("run_tool"); !ok {
		t.Fatal("expected Get(run_tool) to return control tool")
	}
	if _, ok := cmdReg.Get("work"); !ok {
		t.Fatal("expected Get(work) to return control tool")
	}

	// Read-only run_tool succeeds and redacts secrets.
	roRes := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-1",
		Name:      "run_tool",
		Arguments: `{"tool":"get_survival","args":{},"allow_action":false}`,
	}, false)
	if roRes.IsError {
		t.Fatalf("readonly run_tool failed: %+v", roRes)
	}
	if strings.Contains(roRes.Content, "sk-ant-api03") {
		t.Fatalf("expected secret to be redacted by inner Registry: %s", roRes.Content)
	}

	// Action tool via run_tool fails closed when inner allow_action is false.
	fcRes := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-2",
		Name:      "run_tool",
		Arguments: `{"tool":"systemd_action","args":{"op":"restart","unit":"nginx.service"},"allow_action":false}`,
	}, true)
	if !fcRes.IsError || !strings.Contains(fcRes.Content, "denied in read-only mode") {
		t.Fatalf("expected fail-closed denial, got %+v", fcRes)
	}

	// Action tool via run_tool enforces PolicyGuard (blocking sshd.service!).
	pgRes := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-3",
		Name:      "run_tool",
		Arguments: `{"tool":"systemd_action","args":{"op":"stop","unit":"sshd.service"},"allow_action":true}`,
	}, true)
	if !pgRes.IsError || !strings.Contains(pgRes.Content, "policy denied") {
		t.Fatalf("expected PolicyGuard denial on sshd.service, got %+v", pgRes)
	}

	// Allowed non-protected service action succeeds when both outer and inner allow_action=true.
	okRes := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-4",
		Name:      "run_tool",
		Arguments: `{"tool":"systemd_action","args":{"op":"restart","unit":"nginx.service"},"allow_action":true}`,
	}, true)
	if okRes.IsError || !strings.Contains(okRes.Content, "nginx.service") {
		t.Fatalf("expected allowed action to succeed, got %+v", okRes)
	}

	// Recursive run_tool is rejected.
	recRes := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "rt-5",
		Name:      "run_tool",
		Arguments: `{"tool":"run_tool","args":{}}`,
	}, true)
	if !recRes.IsError {
		t.Fatal("expected recursive run_tool to be rejected")
	}

	// Remote "work" command sets and clears deploy phase on ServicesCollector.
	workSet := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "wk-1",
		Name:      "work",
		Arguments: `{"mode":"deploy","duration_sec":600}`,
	}, true)
	if workSet.IsError || svc.Phase() != core.DeployDeploying {
		t.Fatalf("expected DeployDeploying after work command, phase=%s res=%+v", svc.Phase(), workSet)
	}
	workClr := cmdReg.Execute(context.Background(), core.ToolCall{
		ID:        "wk-2",
		Name:      "work",
		Arguments: `{"mode":"clear"}`,
	}, true)
	if workClr.IsError || svc.Phase() != core.DeployNormal {
		t.Fatalf("expected DeployNormal after work clear, phase=%s res=%+v", svc.Phase(), workClr)
	}
}

func TestHubRoutingEngineRemoteAITriageHuntAssessChatAndVerifiedResolve(t *testing.T) {
	// Scripted OpenAI-compatible mock server that drives:
	// - Sanitize pass -> JSON summary
	// - Triage / Hunt / Vuln / Chat -> calls get_survival tool, then returns verdict/answer
	// - Resolve -> calls systemd_action tool, then returns summary
	// - Verify -> calls get_survival tool, then returns {"verified":true,"summary":"recovered"}
	var llmCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []struct {
				Role       string `json:"role"`
				Content    string `json:"content"`
				ToolCallID string `json:"tool_call_id"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.Unmarshal(body, &req)
		callNum := llmCalls.Add(1)

		hasToolResult := false
		for _, m := range req.Messages {
			if m.Role == "tool" {
				hasToolResult = true
				break
			}
		}
		sysPrompt := ""
		if len(req.Messages) > 0 {
			sysPrompt = strings.ToLower(req.Messages[0].Content)
		}
		hasActionTool := false
		for _, tl := range req.Tools {
			if tl.Function.Name == "systemd_action" {
				hasActionTool = true
			}
		}

		writeResp := func(content string, toolCalls []map[string]any) {
			msg := map[string]any{"role": "assistant", "content": content}
			if len(toolCalls) > 0 {
				msg["tool_calls"] = toolCalls
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-test",
				"choices": []map[string]any{
					{"index": 0, "message": msg, "finish_reason": "stop"},
				},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 20},
			})
		}

		// Pass 1 (tool-free sanitizer).
		if len(req.Tools) == 0 {
			writeResp(`{"summary":"sanitized remote evidence","observed_services":["nginx.service"]}`, nil)
			return
		}

		// PhaseResolve: call remote systemd_action on first turn, finish on second.
		if hasActionTool {
			if !hasToolResult {
				writeResp("", []map[string]any{{
					"id":   "tc-resolve",
					"type": "function",
					"function": map[string]any{
						"name":      "systemd_action",
						"arguments": `{"op":"restart","unit":"nginx.service"}`,
					},
				}})
				return
			}
			writeResp(`restarted nginx.service remotely`, nil)
			return
		}

		// PhaseVerify: inspect remote node via get_survival, then confirm verified=true.
		if strings.Contains(sysPrompt, "verify") {
			if !hasToolResult {
				writeResp("", []map[string]any{{
					"id":   "tc-verify",
					"type": "function",
					"function": map[string]any{
						"name":      "get_survival",
						"arguments": `{}`,
					},
				}})
				return
			}
			writeResp(`{"verified":true,"summary":"remote nginx active on edge-1"}`, nil)
			return
		}

		// PhaseTriage / PhaseHunt / PhaseVuln / PhaseChat: call get_survival first!
		if !hasToolResult {
			writeResp("", []map[string]any{{
				"id":   "tc-ro-" + string(rune('a'+callNum%20)),
				"type": "function",
				"function": map[string]any{
					"name":      "get_survival",
					"arguments": `{}`,
				},
			}})
			return
		}
		if strings.Contains(sysPrompt, "chat") || strings.Contains(sysPrompt, "operator") && !strings.Contains(sysPrompt, "verdict") {
			writeResp("Remote host edge-1 is healthy.", nil)
			return
		}
		writeResp(`{"severity":"high","verdict":"outage","summary":"remote nginx down on edge-1","can_resolve":true,"recommended_action":"resolve","proposed_plan":"restart nginx.service","risk_level":"low"}`, nil)
	}))
	defer srv.Close()

	st := store.NewMemoryStore()
	evBus := bus.New()
	router := llm.NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		APIKey:         "test-key",
		Model:          "mock-model",
		DailyBudgetUSD: 5.0,
	}, st)

	var localToolHits atomic.Int32
	hubReg := tools.NewEmptyRegistry(nil, nil)
	hubReg.Register(&stubTool{
		spec: core.ToolSpec{Name: "get_survival", Description: "health", Mode: core.ToolModeReadOnly, ParametersJSON: json.RawMessage(`{"type":"object"}`)},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localToolHits.Add(1)
			return `{"host":"hub-local"}`, nil
		},
	})
	hubReg.Register(&stubTool{
		spec: core.ToolSpec{Name: "systemd_action", Description: "systemd", Mode: core.ToolModeAction, ParametersJSON: json.RawMessage(`{"type":"object"}`)},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localToolHits.Add(1)
			return `{"host":"hub-local"}`, nil
		},
	})

	// Simulate remote node's own registry wrapped by nodeCommandRegistry!
	var remoteReadHits atomic.Int32
	var remoteActionHits atomic.Int32
	remoteNodeTools := tools.NewEmptyRegistry(nil, nil)
	remoteNodeTools.Register(&stubTool{
		spec: core.ToolSpec{Name: "get_survival", Description: "health", Mode: core.ToolModeReadOnly},
		fn: func(context.Context, json.RawMessage) (string, error) {
			remoteReadHits.Add(1)
			return `{"host":"edge-1","status":"ok"}`, nil
		},
	})
	remoteNodeTools.Register(&stubTool{
		spec: core.ToolSpec{Name: "systemd_action", Description: "systemd", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			remoteActionHits.Add(1)
			return `{"host":"edge-1","action":"restarted"}`, nil
		},
	})
	nodeHandler := newNodeCommandRegistry(remoteNodeTools, collector.NewServicesCollector("edge-1", time.Hour), nil)

	disp := &mockRemoteDispatcher{
		handler: func(ctx context.Context, _ string, req core.CommandRequest) (*core.CommandResponse, error) {
			raw, _ := json.Marshal(req.Params)
			allowAction := false
			if v, ok := req.Params["allow_action"].(bool); ok {
				allowAction = v
			} else if req.Action != "run_tool" {
				allowAction = true
			}
			res := nodeHandler.Execute(ctx, core.ToolCall{
				ID:        req.ID,
				Name:      req.Action,
				Arguments: string(raw),
			}, allowAction)
			return &core.CommandResponse{ID: req.ID, OK: !res.IsError, Output: res.Content, Error: func() string {
				if res.IsError {
					return res.Content
				}
				return ""
			}()}, nil
		},
	}

	localEngine := agent.New(router, hubReg, st, evBus)
	ctx := context.Background()
	if err := st.UpsertNode(ctx, &core.NodeInfo{ID: "edge-1", Name: "edge-1", Status: core.NodeStatusOnline}); err != nil {
		t.Fatalf("UpsertNode edge-1: %v", err)
	}
	routed := &hubRoutingEngine{
		inner:     localEngine,
		router:    router,
		baseTools: hubReg,
		localNode: "hub-1",
		hub:       disp,
		store:     st,
		bus:       evBus,
	}

	// 1. Remote TriageIncident must inspect edge-1, NEVER hub-1.
	inc := &core.Incident{
		ID:       "inc-remote-1",
		NodeID:   "edge-1",
		Source:   "services",
		Title:    "nginx failed on edge-1",
		Severity: core.SeverityHigh,
		Evidence: `{"unit":"nginx.service"}`,
		Status:   core.IncidentStatusOpen,
	}
	triaged, err := routed.TriageIncident(ctx, inc)
	if err != nil {
		t.Fatalf("remote TriageIncident: %v", err)
	}
	if triaged.Summary == "" || remoteReadHits.Load() < 1 || localToolHits.Load() != 0 {
		t.Fatalf("triage did not route remotely: remoteRead=%d localHits=%d summary=%q", remoteReadHits.Load(), localToolHits.Load(), triaged.Summary)
	}

	// 2. Remote RunThreatHunt routes remotely.
	beforeRead := remoteReadHits.Load()
	if _, err := routed.RunThreatHunt(ctx, "edge-1"); err != nil {
		t.Fatalf("remote RunThreatHunt: %v", err)
	}
	if remoteReadHits.Load() <= beforeRead || localToolHits.Load() != 0 {
		t.Fatalf("hunt did not route remotely: remoteRead=%d localHits=%d", remoteReadHits.Load(), localToolHits.Load())
	}

	// 3. Remote AssessVulns routes remotely.
	beforeRead = remoteReadHits.Load()
	if _, err := routed.AssessVulns(ctx, "edge-1", []core.VulnFinding{{ID: "v1", NodeID: "edge-1", CVE: "CVE-2026-0001", KEV: true, CVSS: 9.8, Pkg: "openssl", Exposed: true}}); err != nil {
		t.Fatalf("remote AssessVulns: %v", err)
	}
	if remoteReadHits.Load() <= beforeRead || localToolHits.Load() != 0 {
		t.Fatalf("AssessVulns did not route remotely: remoteRead=%d localHits=%d", remoteReadHits.Load(), localToolHits.Load())
	}

	// 4. Remote AskChat routes remotely.
	beforeRead = remoteReadHits.Load()
	reply, err := routed.AskChat(ctx, "edge-1", "Check edge-1 status")
	if err != nil || reply == "" {
		t.Fatalf("remote AskChat: reply=%q err=%v", reply, err)
	}
	if remoteReadHits.Load() <= beforeRead || localToolHits.Load() != 0 {
		t.Fatalf("AskChat did not route remotely: remoteRead=%d localHits=%d", remoteReadHits.Load(), localToolHits.Load())
	}

	// 5. Remote ExecuteResolve with LLM configured runs PhaseResolve + PhaseVerify via remoteNodeRegistry!
	beforeRead = remoteReadHits.Load()
	resolved, err := routed.ExecuteResolve(ctx, triaged, core.ActionResolve)
	if err != nil {
		t.Fatalf("remote ExecuteResolve: %v", err)
	}
	if resolved.Status != core.IncidentStatusResolved {
		t.Fatalf("expected resolved status after verified remote resolve, got %q (summary=%q)", resolved.Status, resolved.Summary)
	}
	if remoteActionHits.Load() != 1 {
		t.Fatalf("expected 1 remote action tool call, got %d", remoteActionHits.Load())
	}
	if remoteReadHits.Load() <= beforeRead {
		t.Fatalf("expected PhaseVerify to execute remote read-only tool, remoteRead=%d before=%d", remoteReadHits.Load(), beforeRead)
	}
	if localToolHits.Load() != 0 {
		t.Fatalf("expected 0 local hub tool hits during remote workflows, got %d", localToolHits.Load())
	}

	// 6. Pause propagates to cached remote engines.
	routed.SetPaused(true)
	if !routed.IsPaused() {
		t.Fatal("expected IsPaused() == true")
	}
	if _, err := routed.AskChat(ctx, "edge-1", "hi"); !errors.Is(err, agent.ErrPaused) {
		t.Fatalf("expected ErrPaused on paused remote engine, got %v", err)
	}
	routed.CancelAll()
	routed.SetPaused(false)

	// 7. Tier-0 fallback: when LLM API key is empty, ExecuteResolve falls back cleanly to BuildRemoteActionRequest.
	routedNoLLM := &hubRoutingEngine{
		inner:     localEngine,
		router:    llm.NewRouter(config.ProviderConfig{Preset: "custom"}, st),
		baseTools: hubReg,
		localNode: "hub-1",
		hub:       disp,
		store:     st,
		bus:       evBus,
	}
	incTier0 := &core.Incident{
		ID:       "inc-tier0",
		NodeID:   "edge-1",
		Title:    "nginx down",
		Evidence: `{"unit":"nginx.service"}`,
		Status:   core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(ctx, incTier0)
	resTier0, err := routedNoLLM.ExecuteResolve(ctx, incTier0, core.ActionResolve)
	if err != nil {
		t.Fatalf("Tier-0 fallback ExecuteResolve: %v", err)
	}
	if resTier0.Status != core.IncidentStatusResolved || remoteActionHits.Load() != 2 {
		t.Fatalf("unexpected Tier-0 resolve result: status=%s actionHits=%d", resTier0.Status, remoteActionHits.Load())
	}

	// 8. Local node AskChat runs on local hub registry.
	if _, err := routed.AskChat(ctx, "hub-1", "check local"); err != nil {
		t.Fatalf("local AskChat: %v", err)
	}
	if localToolHits.Load() == 0 {
		t.Fatal("expected local AskChat to call local hub registry")
	}
}

func TestCloudForNodeNeverBypassesHetznerSharedFirewallScoping(t *testing.T) {
	var getFWCalls, detachFWCalls, setRulesCalls, createFWCalls atomic.Int32
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/servers/99999":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server": map[string]any{
					"id": 99999,
					"public_net": map[string]any{
						"firewalls": []map[string]any{
							{"id": 77, "status": "applied"},
						},
					},
					"private_net": []any{},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls/77":
			getFWCalls.Add(1)
			// Firewall is shared across two servers (hub 11111 + edge 99999).
			_ = json.NewEncoder(w).Encode(map[string]any{
				"firewall": map[string]any{
					"id":   77,
					"name": "shared-prod-fw",
					"apply_to": []map[string]any{
						{"type": "server", "server": map[string]any{"id": 11111}},
						{"type": "server", "server": map[string]any{"id": 99999}},
					},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls/77/actions/remove_from_resources":
			detachFWCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"actions": []map[string]any{{"id": 2001, "status": "success"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls":
			_ = json.NewEncoder(w).Encode(map[string]any{"firewalls": []any{}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/set_rules"):
			setRulesCalls.Add(1)
			http.Error(w, "must not wipe shared firewall", http.StatusInternalServerError)
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			createFWCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"firewall": map[string]any{"id": 88},
				"actions":  []map[string]any{{"id": 2002, "status": "success"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hetznerSrv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Cloud = config.CloudConfig{
		Provider:               "hetzner",
		APIToken:               "hetzner-secret",
		Endpoint:               hetznerSrv.URL,
		InstanceID:             "11111",
		FirewallID:             "77",
		FirewallScopedOverride: false,
	}
	a := &App{cfg: cfg}

	// Remote node reports its CloudInstanceID="99999".
	// cloudForNode MUST clear Hub FirewallID & InstanceID, detach shared FW 77 ONLY from 99999,
	// never wipe shared FW 77 via set_rules, and apply a dedicated vigil-lock-99999 firewall.
	remoteNode := core.NodeInfo{
		ID:              "edge-1",
		Name:            "edge-1",
		CloudProvider:   "hetzner",
		CloudInstanceID: "99999",
	}
	ctrl := a.cloudForNode(remoteNode)
	if err := ctrl.FirewallLock(context.Background(), remoteNode); err != nil {
		t.Fatalf("FirewallLock on remote node with shared firewall: %v", err)
	}
	if getFWCalls.Load() != 1 {
		t.Fatalf("expected Hetzner GET /firewalls/77 scoping check, got %d", getFWCalls.Load())
	}
	if detachFWCalls.Load() != 1 {
		t.Fatalf("expected shared firewall 77 detached from server 99999, got %d", detachFWCalls.Load())
	}
	if setRulesCalls.Load() != 0 {
		t.Fatalf("shared firewall MUST NOT be wiped via set_rules; got %d calls", setRulesCalls.Load())
	}
	if createFWCalls.Load() != 1 {
		t.Fatalf("expected dedicated per-server lockdown firewall creation, got %d", createFWCalls.Load())
	}

	// Remote node with empty CloudInstanceID must fail rather than targeting hub's own InstanceID "11111".
	noIDNode := core.NodeInfo{
		ID:            "edge-2",
		Name:          "edge-2",
		CloudProvider: "hetzner",
	}
	ctrl2 := a.cloudForNode(noIDNode)
	if err := ctrl2.FirewallLock(context.Background(), noIDNode); err == nil {
		t.Fatal("expected error when remote node has empty CloudInstanceID instead of falling back to hub InstanceID")
	}
}

type slowTriageEngine struct {
	core.AgentEngine
	blocked chan struct{}
}

func (s *slowTriageEngine) IsPaused() bool { return false }
func (s *slowTriageEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if s.blocked != nil {
		close(s.blocked)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestTriageIncidentDeliversAlertAfterTimeout(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Provider.APIKey = "test-key"

	var notified atomic.Bool
	var notifyCtxErr atomic.Value
	a := &App{
		cfg: cfg,
		routedEngine: &hubRoutingEngine{
			inner: &slowTriageEngine{blocked: make(chan struct{})},
		},
		triageTimeout: 30 * time.Millisecond,
		notifierFn: func(nCtx context.Context, inc *core.Incident) {
			notified.Store(true)
			if nCtx.Err() != nil {
				notifyCtxErr.Store(nCtx.Err())
			}
		},
	}

	a.triageIncident(context.Background(), &core.Incident{
		ID:     "inc-timeout",
		NodeID: "hub-1",
		Title:  "slow triage alert",
	})
	if !notified.Load() {
		t.Fatal("expected notifierFn to be called even after triage timeout")
	}
	if errVal := notifyCtxErr.Load(); errVal != nil {
		t.Fatalf("notifierFn received canceled/expired context: %v", errVal)
	}
}

func TestAutoSelfSignedTLSGeneratesAndReusesCert(t *testing.T) {
	tlsDir := filepath.Join(t.TempDir(), "tls")
	certPath, keyPath, _, err := hub.EnsureSelfSignedTLS(tlsDir, cleanAutoTLSHosts([]string{"hub.example.com:8443", "10.0.0.5", "0.0.0.0:8443"}))
	if err != nil {
		t.Fatalf("hub.EnsureSelfSignedTLS: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !strings.Contains(strings.Join(leaf.DNSNames, ","), "hub.example.com") {
		t.Fatalf("expected hub.example.com in DNSNames, got %v", leaf.DNSNames)
	}
	foundIP := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "10.0.0.5" {
			foundIP = true
		}
	}
	if !foundIP {
		t.Fatalf("expected 10.0.0.5 in IPAddresses, got %v", leaf.IPAddresses)
	}

	// Second call must reuse the existing valid cert without regenerating.
	certPath2, keyPath2, _, err := hub.EnsureSelfSignedTLS(tlsDir, cleanAutoTLSHosts([]string{"hub.example.com"}))
	if err != nil || certPath2 != certPath || keyPath2 != keyPath {
		t.Fatalf("expected reuse of cert paths, got (%q, %q, %v)", certPath2, keyPath2, err)
	}
	pair2, err := tls.LoadX509KeyPair(certPath2, keyPath2)
	if err != nil {
		t.Fatalf("LoadX509KeyPair 2: %v", err)
	}
	leaf2, _ := x509.ParseCertificate(pair2.Certificate[0])
	if leaf.SerialNumber.Cmp(leaf2.SerialNumber) != 0 {
		t.Fatal("expected existing valid auto-TLS certificate to be reused")
	}

	// Verify initHub wires AutoTLS automatically.
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-autotls"
	cfg.DataDir = t.TempDir()
	cfg.Hub.AutoTLS = true
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.URL = "https://hub.example.com:8443"
	st := store.NewMemoryStore()
	a := &App{
		cfg:       cfg,
		sub:       &Subsystems{Store: st, Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub with AutoTLS: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()
	if a.hubTLSCert == "" || a.hubTLSKey == "" {
		t.Fatalf("expected hubTLSCert and hubTLSKey to be populated by AutoTLS")
	}
	if _, err := os.Stat(a.hubTLSCert); err != nil {
		t.Fatalf("expected generated cert on disk: %v", err)
	}
}

func TestWorkWindowFleetWideAndPerNodeSuppression(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Store:    mem,
			Bus:      bus.New(),
			Services: collector.NewServicesCollector("hub-1", time.Hour),
		},
		triage: newTriagePool(1, 8),
	}

	// Per-node work window on edge-1 suppresses edge-1 warn signals, not edge-2.
	a.setNodeWorkWindow("edge-1", 10*time.Minute)
	a.ingestSignal(ctx, core.Signal{
		Source: "services", NodeID: "edge-1", Fingerprint: "fp-e1-warn",
		Title: "nginx restart", Severity: core.SeverityWarn,
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source: "services", NodeID: "edge-2", Fingerprint: "fp-e2-warn",
		Title: "nginx restart", Severity: core.SeverityWarn,
	}, false)
	// Critical signals are NEVER suppressed even inside a work window.
	a.ingestSignal(ctx, core.Signal{
		Source: "intrusion", NodeID: "edge-1", Fingerprint: "canary:e1",
		Title: "canary modified", Severity: core.SeverityCritical,
	}, false)

	incs, _ := mem.ListIncidents(ctx, core.IncidentFilter{})
	if len(incs) != 2 {
		t.Fatalf("expected 2 incidents (edge-2 warn + edge-1 critical), got %d: %+v", len(incs), incs)
	}

	// Clear per-node window; edge-1 warn is now ingested.
	a.clearNodeWorkWindow("edge-1")
	a.ingestSignal(ctx, core.Signal{
		Source: "services", NodeID: "edge-1", Fingerprint: "fp-e1-warn-after",
		Title: "nginx restart after clear", Severity: core.SeverityWarn,
	}, false)
	incs, _ = mem.ListIncidents(ctx, core.IncidentFilter{})
	if len(incs) != 3 {
		t.Fatalf("expected 3 incidents after clearing edge-1 work window, got %d", len(incs))
	}

	// Fleet-wide work window suppresses both local and remote non-critical signals.
	phase, until := a.setWorkWindow(10 * time.Minute)
	if phase != core.DeployDeploying || until.IsZero() {
		t.Fatalf("unexpected fleet work phase=%s until=%v", phase, until)
	}
	a.ingestSignal(ctx, core.Signal{
		Source: "services", NodeID: "edge-2", Fingerprint: "fp-e2-fleet-muted",
		Title: "deploy restart", Severity: core.SeverityWarn,
	}, false)
	a.ingestSignal(ctx, core.Signal{
		Source: "services", NodeID: "hub-1", Fingerprint: "fp-hub-fleet-muted",
		Title: "local deploy restart", Severity: core.SeverityWarn,
	}, true)
	incs, _ = mem.ListIncidents(ctx, core.IncidentFilter{})
	if len(incs) != 3 {
		t.Fatalf("expected fleet-wide work window to mute warn signals, got %d incidents", len(incs))
	}
	a.clearWorkWindow()
	if gotPhase, _ := a.getDeployPhase(); gotPhase != core.DeployNormal {
		t.Fatalf("expected DeployNormal after clearWorkWindow, got %s", gotPhase)
	}
}

type mockAssessEngine struct {
	core.AgentEngine
	paused bool
	mu     sync.Mutex
	calls  int
	nodeID string
	vulns  []core.VulnFinding
}

func (m *mockAssessEngine) IsPaused() bool { return m.paused }
func (m *mockAssessEngine) AssessVulns(_ context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	m.mu.Lock()
	m.calls++
	m.nodeID = nodeID
	m.vulns = vulns
	m.mu.Unlock()
	return &core.Incident{ID: "inc-vuln-1", NodeID: nodeID, Title: "Assessed vulns", Severity: core.SeverityHigh}, nil
}

func TestAssessVulnsTriggerAndBudgetRespect(t *testing.T) {
	findings := []core.VulnFinding{
		{ID: "v-low", CVE: "CVE-2026-0001", CVSS: 3.1, Status: core.VulnStatusOpen},
		{ID: "v-fixed", CVE: "CVE-2026-0002", CVSS: 9.8, KEV: true, Status: core.VulnStatusFixed},
		{ID: "v-kev", CVE: "CVE-2026-0003", CVSS: 6.5, KEV: true, Status: core.VulnStatusOpen},
		{ID: "v-high", CVE: "CVE-2026-0004", CVSS: 7.5, Status: core.VulnStatusOpen},
		{ID: "v-exp", CVE: "CVE-2026-0005", CVSS: 5.0, Exposed: true, Status: core.VulnStatusOpen},
	}
	q := qualifyingVulnsForAssess(findings)
	if len(q) != 3 {
		t.Fatalf("expected 3 qualifying vulns (KEV, CVSS>=7, Exposed), got %d: %+v", len(q), q)
	}

	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Provider.APIKey = "test-key"
	cfg.Provider.DailyBudgetUSD = 1.0
	router := llm.NewRouter(cfg.Provider, st)

	mockEng := &mockAssessEngine{}
	var notified atomic.Int32
	a := &App{
		cfg:    cfg,
		router: router,
		routedEngine: &hubRoutingEngine{
			inner: mockEng,
		},
		notifierFn: func(context.Context, *core.Incident) { notified.Add(1) },
	}

	a.maybeAssessVulns(context.Background(), "edge-1", findings)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 1 || mockEng.nodeID != "edge-1" || len(mockEng.vulns) != 3 || notified.Load() != 1 {
		t.Fatalf("unexpected AssessVulns trigger: calls=%d node=%q vulns=%d notified=%d", mockEng.calls, mockEng.nodeID, len(mockEng.vulns), notified.Load())
	}

	// Duplicate finding set for same node is deduplicated.
	a.maybeAssessVulns(context.Background(), "edge-1", findings)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 1 {
		t.Fatalf("expected duplicate vuln set to be deduplicated, got calls=%d", mockEng.calls)
	}

	// Even when daily budget is exhausted, AssessVulns MUST still run so its
	// KEV/reachability-aware deterministic fallback executes instead of generic triage.
	_ = st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID:      "u-cap",
		CostUSD: 1.5,
	})
	handled := a.maybeAssessVulns(context.Background(), "edge-2", findings)
	a.vulnAssessWG.Wait()
	if !handled || mockEng.calls != 2 || mockEng.nodeID != "edge-2" {
		t.Fatalf("expected budget-exhausted AssessVulns to still dispatch for deterministic fallback, got handled=%v calls=%d node=%q", handled, mockEng.calls, mockEng.nodeID)
	}
}

type mockTelemetrySender struct {
	mu    sync.Mutex
	calls int
	snap  *core.NodeSnapshot
	met   *core.SurvivalMetrics
	vulns []core.VulnFinding
	ch    chan struct{}
}

func (m *mockTelemetrySender) SendTelemetry(_ context.Context, snap *core.NodeSnapshot, met *core.SurvivalMetrics, vulns []core.VulnFinding) error {
	m.mu.Lock()
	m.calls++
	m.snap = snap
	m.met = met
	m.vulns = vulns
	m.mu.Unlock()
	select {
	case m.ch <- struct{}{}:
	default:
	}
	return nil
}

func TestRetentionLoopTelemetrySyncAndHandleNodeTelemetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. retentionLoop prunes old data after initialDelay.
	st := store.NewMemoryStore()
	oldTS := time.Now().UTC().AddDate(0, 0, -45)
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{NodeID: "hub-1", Timestamp: oldTS, Status: core.SurvivalOK})
	_ = st.SaveMetrics(ctx, &core.SurvivalMetrics{NodeID: "hub-1", Timestamp: time.Now().UTC(), Status: core.SurvivalOK})

	retDone := make(chan struct{})
	retCtx, retCancel := context.WithCancel(ctx)
	go func() {
		defer close(retDone)
		retentionLoop(retCtx, st, core.RetentionPolicy{MetricsDays: 14}, 10*time.Millisecond, time.Hour)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m, _ := st.ListMetrics(ctx, "hub-1", time.Time{}, 10)
		if len(m) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	retCancel()
	<-retDone
	if m, _ := st.ListMetrics(ctx, "hub-1", time.Time{}, 10); len(m) != 1 {
		t.Fatalf("expected retentionLoop to prune old metric leaving 1, got %d", len(m))
	}

	// 2. telemetrySyncLoop pushes snapshot via telemetrySender.
	sub := &Subsystems{
		Services: collector.NewServicesCollector("edge-1", time.Hour),
		Exposure: collector.NewExposureCollector("edge-1", time.Hour),
		Survival: collector.NewSurvivalCollector("edge-1", time.Hour, nil),
		Vulns:    collector.NewVulnsCollector("edge-1", time.Hour, filepath.Join(t.TempDir(), "vulns.json")),
	}
	sender := &mockTelemetrySender{ch: make(chan struct{}, 4)}
	syncCtx, syncCancel := context.WithCancel(ctx)
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		telemetrySyncLoop(syncCtx, "edge-1", sender, sub, 10*time.Millisecond, time.Hour)
	}()
	select {
	case <-sender.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for telemetrySyncLoop push")
	}
	syncCancel()
	<-syncDone
	sender.mu.Lock()
	if sender.calls < 1 || sender.snap == nil || sender.snap.NodeID != "edge-1" {
		t.Fatalf("unexpected telemetrySyncLoop payload: calls=%d snap=%+v", sender.calls, sender.snap)
	}
	sender.mu.Unlock()

	// 3. Batch vuln persistence helper + maybeAssessVulns live path.
	if err := upsertVulns(ctx, st, []core.VulnFinding{
		{ID: "v-r1", NodeID: "edge-1", CVE: "CVE-2026-9999", CVSS: 8.1, Pkg: "openssl", Status: core.VulnStatusOpen},
	}); err != nil {
		t.Fatalf("upsertVulns: %v", err)
	}
	gotVulns, err := st.ListVulns(ctx, "edge-1", core.VulnStatusOpen)
	if err != nil || len(gotVulns) != 1 || gotVulns[0].CVE != "CVE-2026-9999" {
		t.Fatalf("expected persisted remote vuln, got %+v err=%v", gotVulns, err)
	}
}

func TestAppHelpersAndWiringCoverage(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	if got := ResolveConfigPath(" " + cfgPath + " "); got != cfgPath {
		t.Fatalf("ResolveConfigPath explicit = %q, want %q", got, cfgPath)
	}
	if got := ResolveConfigPath(""); got == "" {
		t.Fatal("ResolveConfigPath default should be non-empty")
	}
	if got := DefaultDataDirForConfig(cfgPath); got == "" {
		t.Fatal("DefaultDataDirForConfig should be non-empty")
	}

	cfg, exists, err := LoadConfigOrDefault(cfgPath)
	if err != nil || exists || cfg == nil {
		t.Fatalf("LoadConfigOrDefault missing: exists=%v err=%v cfg=%v", exists, err, cfg)
	}
	cfg.NodeName = "helper-node"
	cfg.DataDir = dir
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("cfg.Save: %v", err)
	}
	cfg2, exists2, err := LoadConfigOrDefault(cfgPath)
	if err != nil || !exists2 || cfg2.NodeName != "helper-node" {
		t.Fatalf("LoadConfigOrDefault existing: exists=%v err=%v node=%q", exists2, err, cfg2.NodeName)
	}

	if got := NodeKeyPath(cfg2); !strings.HasSuffix(got, filepath.Join("keys", "node.key")) {
		t.Fatalf("unexpected NodeKeyPath: %q", got)
	}
	if got := HubKeyPath(cfg2); !strings.HasSuffix(got, filepath.Join("keys", "hub.key")) {
		t.Fatalf("unexpected HubKeyPath: %q", got)
	}
	if got := JoinTokenPath(cfg2); !strings.HasSuffix(got, filepath.Join("keys", "join.token")) {
		t.Fatalf("unexpected JoinTokenPath: %q", got)
	}
	cfg2.Hub.KeyPath = filepath.Join(dir, "custom.key")
	if NodeKeyPath(cfg2) != cfg2.Hub.KeyPath || HubKeyPath(cfg2) != cfg2.Hub.KeyPath {
		t.Fatal("explicit Hub.KeyPath should override default key paths")
	}

	tok, err := GenerateHexToken(16)
	if err != nil || len(tok) != 32 {
		t.Fatalf("GenerateHexToken: len=%d err=%v", len(tok), err)
	}
	if len(DefaultWatchLogs(cfg2)) == 0 || len(DefaultAccessLogs()) == 0 {
		t.Fatal("expected non-empty default log paths")
	}
	cfg2.Security.WatchLogPaths = []string{"/tmp/custom.log"}
	if got := DefaultWatchLogs(cfg2); len(got) != 1 || got[0] != "/tmp/custom.log" {
		t.Fatalf("unexpected custom WatchLogPaths: %v", got)
	}

	// Run validation error paths.
	if err := Run(context.Background(), nil, cfgPath); err == nil {
		t.Fatal("expected error for nil config")
	}
	badRole := config.DefaultConfig()
	badRole.Role = "invalid-role"
	if err := Run(context.Background(), badRole, cfgPath); err == nil {
		t.Fatal("expected error for unsupported role")
	}
	nodeNoURL := config.DefaultConfig()
	nodeNoURL.Role = core.RoleNode
	if err := Run(context.Background(), nodeNoURL, cfgPath); err == nil {
		t.Fatal("expected error when node role lacks hub.url")
	}

	// deadmanNotifyStore fires notifier on applied action with DeadmanExpiresAt.
	st := store.NewMemoryStore()
	dm := &deadmanNotifyStore{Store: st}
	dmCh := make(chan string, 1)
	dm.setNotifier(func(_ context.Context, rec *core.ActionRecord) {
		dmCh <- rec.ID
	})
	exp := time.Now().UTC().Add(5 * time.Minute)
	if err := dm.SaveAction(context.Background(), &core.ActionRecord{
		ID: "act-dm-1", NodeID: "helper-node", ActionType: "firewall_action",
		Target: "203.0.113.1", Status: core.ActionStatusApplied, DeadmanExpiresAt: &exp,
	}); err != nil {
		t.Fatalf("deadmanNotifyStore.SaveAction: %v", err)
	}
	select {
	case id := <-dmCh:
		if id != "act-dm-1" {
			t.Fatalf("unexpected deadman action ID %q", id)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for deadman notification")
	}

	// Telegram callbacks & Web deps construction and basic invocation.
	sub, err := BuildSubsystems(context.Background(), cfg2, cfgPath, false)
	if err != nil {
		t.Fatalf("BuildSubsystems: %v", err)
	}
	defer sub.Close()
	sub.Store = st
	router := llm.NewRouter(cfg2.Provider, st)
	a := &App{
		cfg:       cfg2,
		cfgPath:   cfgPath,
		sub:       sub,
		router:    router,
		engine:    agent.New(router, sub.Registry, st, sub.Bus),
		lazyNotif: &lazyNotifier{},
		triage:    newTriagePool(1, 4),
	}
	a.routedEngine = &hubRoutingEngine{inner: a.engine, router: router, baseTools: sub.Registry, localNode: cfg2.NodeName, store: st, bus: sub.Bus}

	cbs := a.buildTelegramCallbacks()
	if err := cbs.OnDeployWindow(context.Background(), "node:edge-1", 5*time.Minute); err != nil {
		t.Fatalf("OnDeployWindow node: %v", err)
	}
	if err := cbs.OnDeployWindow(context.Background(), "clear:edge-1", 0); err != nil {
		t.Fatalf("OnDeployWindow clear node: %v", err)
	}
	if err := cbs.OnDeployWindow(context.Background(), "deploy", 5*time.Minute); err != nil {
		t.Fatalf("OnDeployWindow fleet: %v", err)
	}
	if err := cbs.OnDeployWindow(context.Background(), "clear", 0); err != nil {
		t.Fatalf("OnDeployWindow clear: %v", err)
	}
	if _, err := cbs.OnGetSurvival(context.Background()); err != nil {
		t.Fatalf("OnGetSurvival: %v", err)
	}
	if _, err := cbs.OnGetPorts(context.Background()); err != nil {
		t.Fatalf("OnGetPorts: %v", err)
	}
	if _, err := cbs.OnGetServices(context.Background()); err != nil {
		t.Fatalf("OnGetServices: %v", err)
	}
	incTrust := &core.Incident{ID: "inc-trust-1", NodeID: cfg2.NodeName, Fingerprint: "fp-trust-me", Status: core.IncidentStatusOpen}
	_ = st.SaveIncident(context.Background(), incTrust)
	if err := cbs.OnTrust(context.Background(), incTrust, 7); err != nil {
		t.Fatalf("OnTrust: %v", err)
	}
	if got, _ := st.GetIncident(context.Background(), "inc-trust-1"); got.Status != core.IncidentStatusIgnored {
		t.Fatalf("expected ignored status after OnTrust, got %q", got.Status)
	}

	wdeps := a.buildWebDeps()
	if wdeps.LLMStatusFn(context.Background()).Preset == "" {
		t.Fatal("expected non-empty LLM status preset")
	}
	if red := wdeps.RedactorFn("token=sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789"); strings.Contains(red, "sk-ant-api03") {
		t.Fatalf("expected RedactorFn to redact token: %s", red)
	}
	if got := a.initTelegram(context.Background()); got != nil {
		t.Fatal("expected nil bot when bot_token empty")
	}

	// Helper coverage for truncateStr and firstNonEmpty.
	if got := truncateStr("hello\nworld", 8); got != "hello..." {
		t.Fatalf("truncateStr = %q, want %q", got, "hello...")
	}
	if got := firstNonEmpty("  ", "fallback"); got != "fallback" {
		t.Fatalf("firstNonEmpty = %q, want fallback", got)
	}
}

func TestEndToEndHubNodeRemoteToolWorkAndTelemetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	st := store.NewMemoryStore()
	evBus := bus.New()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-e2e"
	cfg.DataDir = dir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = false
	cfg.Hub.AllowInsecureWS = true
	cfg.Provider.APIKey = "test-key"

	mockAssess := &mockAssessEngine{}
	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Store: st, Bus: evBus},
		lazyNotif:    &lazyNotifier{},
		routedEngine: &hubRoutingEngine{inner: mockAssess},
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	wsSrv := httptest.NewServer(a.hubSrv.Handler())
	defer wsSrv.Close()

	joinTok, err := a.hubSrv.CreateJoinToken("node-e2e")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}

	_, nodePriv, err := hub.LoadOrCreateKeyPair(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}

	remoteSvc := collector.NewServicesCollector("node-e2e", time.Hour)
	remoteReg := tools.NewEmptyRegistry(policy.NewGuard(cfg), policy.NewRedactor())
	remoteReg.Register(&stubTool{
		spec: core.ToolSpec{Name: "get_survival", Mode: core.ToolModeReadOnly},
		fn: func(context.Context, json.RawMessage) (string, error) {
			return `{"node":"node-e2e","cpu_pct":17.5}`, nil
		},
	})

	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:            wsSrv.URL,
		NodeID:            "node-e2e",
		NodeName:          "node-e2e",
		JoinToken:         joinTok,
		PrivateKey:        nodePriv,
		PinnedHubFP:       a.hubFP,
		AllowInsecureWS:   true,
		Tools:             newNodeCommandRegistry(remoteReg, remoteSvc, nil),
		HeartbeatInterval: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_ = client.Run(ctx)
	}()

	// Wait until node-e2e is online on hubSrv.
	deadline := time.Now().Add(5 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		for _, n := range a.hubSrv.ListNodes() {
			if n.ID == "node-e2e" && n.Status == core.NodeStatusOnline {
				connected = true
				break
			}
		}
		if connected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !connected {
		t.Fatal("timed out waiting for node-e2e to connect to hubSrv")
	}

	// 1. Remote tool execution via remoteNodeRegistry -> Hub -> signed WS -> nodeCommandRegistry -> remoteReg.
	remReg := newRemoteNodeRegistry(remoteReg, "node-e2e", a.hubSrv, st)
	res := remReg.Execute(ctx, core.ToolCall{ID: "e2e-1", Name: "get_survival", Arguments: `{}`}, false)
	if res.IsError || !strings.Contains(res.Content, `"node":"node-e2e"`) {
		t.Fatalf("end-to-end remote run_tool failed: %+v", res)
	}

	// 2. Remote work window broadcast via Hub -> signed WS -> nodeCommandRegistry -> remoteSvc.
	a.setNodeWorkWindow("node-e2e", 5*time.Minute)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && remoteSvc.Phase() != core.DeployDeploying {
		time.Sleep(20 * time.Millisecond)
	}
	if remoteSvc.Phase() != core.DeployDeploying {
		t.Fatalf("expected remote node ServicesCollector to enter DeployDeploying, got %s", remoteSvc.Phase())
	}

	// 3. NodeClient.SendTelemetry -> Hub -> Store (snapshot/metrics/vulns) + OnNodeTelemetry -> AssessVulns.
	if err := client.SendTelemetry(ctx,
		&core.NodeSnapshot{
			NodeID:   "node-e2e",
			Services: []core.ServiceStatus{{Name: "nginx.service", Kind: core.ServiceKindSystemd, State: "active", Active: true}},
			Ports:    []core.PortExposure{{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, ProcessName: "nginx", Public: true}},
		},
		&core.SurvivalMetrics{NodeID: "node-e2e", Status: core.SurvivalOK, CPUPct: 17.5, Timestamp: time.Now().UTC()},
		[]core.VulnFinding{{ID: "v-e2e", NodeID: "node-e2e", CVE: "CVE-2026-4242", KEV: true, CVSS: 9.8, Pkg: "openssl", Exposed: true, Status: core.VulnStatusOpen}},
	); err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}

	// Poll deterministically until BOTH the snapshot is persisted AND OnNodeTelemetry has
	// invoked AssessVulns (hub persists snapshot before calling OnNodeTelemetry, so waiting
	// only on GetNodeSnapshot + vulnAssessWG.Wait() races with vulnAssessWG.Add(1)).
	var assessCalls int
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap, snapErr := st.GetNodeSnapshot(ctx, "node-e2e")
		mockAssess.mu.Lock()
		assessCalls = mockAssess.calls
		mockAssess.mu.Unlock()
		if snapErr == nil && len(snap.Services) == 1 && assessCalls >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	a.vulnAssessWG.Wait()
	snap, err := st.GetNodeSnapshot(ctx, "node-e2e")
	if err != nil || len(snap.Services) != 1 || len(snap.Ports) != 1 {
		t.Fatalf("expected persisted e2e node snapshot, got %+v err=%v", snap, err)
	}
	mockAssess.mu.Lock()
	assessCalls = mockAssess.calls
	assessNode := mockAssess.nodeID
	mockAssess.mu.Unlock()
	if assessCalls != 1 || assessNode != "node-e2e" {
		t.Fatalf("expected OnNodeTelemetry to trigger AssessVulns for node-e2e, got calls=%d node=%q", assessCalls, assessNode)
	}

	cancel()
	<-clientDone
}

func TestAssessVulnsNoFlapOnSubsetAndUrgentBypass(t *testing.T) {
	if pool := newTriagePool(1, 4); pool.survivalReTriageCooldown != 24*time.Hour {
		t.Fatalf("expected default survivalReTriageCooldown=24h, got %v", pool.survivalReTriageCooldown)
	}

	baseTime := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	curTime := baseTime
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Provider.APIKey = "test-key"
	mockEng := &mockAssessEngine{}
	a := &App{
		cfg:                   cfg,
		routedEngine:          &hubRoutingEngine{inner: mockEng},
		vulnAssessMinInterval: 6 * time.Hour,
		vulnAssessNow:         nowFn,
	}

	setABC := []core.VulnFinding{
		{ID: "v-a", CVE: "CVE-2026-1001", Pkg: "openssl", CVSS: 7.5, Exposed: true, Status: core.VulnStatusOpen},
		{ID: "v-b", CVE: "CVE-2026-1002", Pkg: "nginx", CVSS: 7.2, Exposed: true, Status: core.VulnStatusOpen},
		{ID: "v-c", CVE: "CVE-2026-1003", Pkg: "glibc", CVSS: 5.5, Exposed: true, Status: core.VulnStatusOpen},
	}
	a.maybeAssessVulns(context.Background(), "msk-node-1", setABC)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 1 {
		t.Fatalf("expected initial AssessVulns call=1, got %d", mockEng.calls)
	}

	// Subset (simulating OSV oscillation 339 -> 254) MUST NOT re-trigger even after cooldown.
	advance(12 * time.Hour)
	a.maybeAssessVulns(context.Background(), "msk-node-1", setABC[:2])
	a.vulnAssessWG.Wait()
	if mockEng.calls != 1 {
		t.Fatalf("expected subset of seen vulns to be suppressed, got calls=%d", mockEng.calls)
	}

	// Adding a non-urgent exposed CVE within minInterval is deferred until cooldown elapses.
	setWithNonUrgent := append(append([]core.VulnFinding(nil), setABC...), core.VulnFinding{
		ID: "v-d", CVE: "CVE-2026-1004", Pkg: "libxml2", CVSS: 5.5, Exposed: true, Status: core.VulnStatusOpen,
	})
	// Reset reference time to 1h after initial assessment.
	mu.Lock()
	curTime = baseTime.Add(1 * time.Hour)
	mu.Unlock()
	a.maybeAssessVulns(context.Background(), "msk-node-1", setWithNonUrgent)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 1 {
		t.Fatalf("expected non-urgent new vuln within cooldown to be suppressed, got calls=%d", mockEng.calls)
	}

	// After minInterval passes, the previously deferred non-urgent CVE triggers AssessVulns.
	advance(6 * time.Hour)
	a.maybeAssessVulns(context.Background(), "msk-node-1", setWithNonUrgent)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 2 {
		t.Fatalf("expected non-urgent new vuln after cooldown to trigger call=2, got %d", mockEng.calls)
	}

	// Urgent new finding (KEV or CVSS>=9.0) bypasses cooldown immediately.
	advance(10 * time.Minute)
	setWithKEV := append(append([]core.VulnFinding(nil), setWithNonUrgent...), core.VulnFinding{
		ID: "v-kev", CVE: "CVE-2026-9999", Pkg: "openssh", CVSS: 8.1, KEV: true, Exposed: true, Status: core.VulnStatusOpen,
	})
	a.maybeAssessVulns(context.Background(), "msk-node-1", setWithKEV)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 3 {
		t.Fatalf("expected new KEV vuln to bypass cooldown (call=3), got %d", mockEng.calls)
	}

	advance(10 * time.Minute)
	setWithCrit := append(append([]core.VulnFinding(nil), setWithKEV...), core.VulnFinding{
		ID: "v-crit", CVE: "CVE-2026-9998", Pkg: "curl", CVSS: 9.8, Exposed: true, Status: core.VulnStatusOpen,
	})
	a.maybeAssessVulns(context.Background(), "msk-node-1", setWithCrit)
	a.vulnAssessWG.Wait()
	if mockEng.calls != 4 {
		t.Fatalf("expected new CVSS>=9.0 vuln to bypass cooldown (call=4), got %d", mockEng.calls)
	}
}

func TestIngestSignalDDOSWarnUsesTier0WithoutLLM(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mem := store.NewMemoryStore()
	defer mem.Close()

	var llmTriages atomic.Int32
	pool := newTriagePool(1, 8)
	pool.start(ctx, func(_ context.Context, _ *core.Incident) {
		llmTriages.Add(1)
	})

	var notified atomic.Int32
	a := &App{
		cfg: config.DefaultConfig(),
		sub: &Subsystems{
			Store: mem,
			Bus:   bus.New(),
		},
		triage:     pool,
		notifierFn: func(context.Context, *core.Incident) { notified.Add(1) },
	}

	// Routine ddos_logs warn must be handled deterministically on Tier-0 without invoking LLM triage.
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-node-1",
		Fingerprint: "ssh_brute:msk-node-1:203.0.113.10",
		Title:       "SSH brute-force from 203.0.113.10 (12 failed attempts)",
		Severity:    core.SeverityWarn,
		RawData:     map[string]any{"ip": "203.0.113.10", "failures": 12},
	}, false)

	// High severity ddos_logs must still go to LLM triagePool.
	a.ingestSignal(ctx, core.Signal{
		Source:      "ddos_logs",
		NodeID:      "msk-node-1",
		Fingerprint: "path_traversal:msk-node-1:203.0.113.20",
		Title:       "Path traversal attempts from 203.0.113.20 (1 hits)",
		Severity:    core.SeverityHigh,
		RawData:     map[string]any{"ip": "203.0.113.20", "hits": 1, "success_hits": 1},
	}, false)

	close(pool.ch)
	pool.wait()

	if llmTriages.Load() != 1 {
		t.Fatalf("expected exactly 1 LLM triage (high only, warn handled on Tier-0), got %d", llmTriages.Load())
	}
	if notified.Load() != 1 {
		t.Fatalf("expected Tier-0 ddos_logs warn notification=1, got %d", notified.Load())
	}
	incs, err := mem.ListIncidents(context.Background(), core.IncidentFilter{NodeID: "msk-node-1"})
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	var foundWarn bool
	for _, inc := range incs {
		if inc.Fingerprint == "ssh_brute:msk-node-1:203.0.113.10" {
			foundWarn = true
			if inc.Verdict != core.VerdictAttack || inc.RecommendedAction != core.ActionContain {
				t.Fatalf("expected deterministic VerdictAttack + ActionContain for warn, got verdict=%q action=%q", inc.Verdict, inc.RecommendedAction)
			}
		}
	}
	if !foundWarn {
		t.Fatalf("expected persisted ddos_logs warn incident, got %+v", incs)
	}
}
