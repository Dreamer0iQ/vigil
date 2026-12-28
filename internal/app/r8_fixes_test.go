package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/store"
	"vigil/internal/tools"
)

type r8StubRemoteDispatcher struct {
	mu       sync.Mutex
	requests []core.CommandRequest
	respFn   func(nodeID string, req core.CommandRequest) (*core.CommandResponse, error)
}

func (d *r8StubRemoteDispatcher) DispatchCommand(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	d.mu.Lock()
	d.requests = append(d.requests, req)
	d.mu.Unlock()
	if d.respFn != nil {
		return d.respFn(nodeID, req)
	}
	return &core.CommandResponse{
		ID:     req.ID,
		OK:     true,
		Output: `{"status":"applied"}`,
	}, nil
}

type r8FailingTriageEngine struct {
	err    error
	paused atomic.Bool
	hits   atomic.Int32
}

func (e *r8FailingTriageEngine) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	e.hits.Add(1)
	return inc, e.err
}
func (e *r8FailingTriageEngine) RunThreatHunt(context.Context, string) (*core.Incident, error) {
	return nil, nil
}
func (e *r8FailingTriageEngine) AssessVulns(context.Context, string, []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (e *r8FailingTriageEngine) AnalyzeDiskHygiene(context.Context, string) (*core.Incident, error) {
	return nil, nil
}
func (e *r8FailingTriageEngine) AskChat(context.Context, string, string) (string, error) {
	return "", nil
}
func (e *r8FailingTriageEngine) ExecuteResolve(_ context.Context, inc *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
	return inc, e.err
}
func (e *r8FailingTriageEngine) CancelAll()            {}
func (e *r8FailingTriageEngine) SetPaused(paused bool) { e.paused.Store(paused) }
func (e *r8FailingTriageEngine) IsPaused() bool        { return e.paused.Load() }

// TestExecuteResolveBudgetExhaustedAndProviderErrorFallbackLocalAndRemote verifies that
// hubRoutingEngine.ExecuteResolve falls back cleanly to deterministic Tier-0 remediation
// (executeLocalDeterministicResolve for local incidents and BuildRemoteActionRequest for
// remote incidents) when LLM resolve fails with ErrBudgetExceeded or provider errors,
// instead of returning "resolve skipped".
func TestExecuteResolveBudgetExhaustedAndProviderErrorFallbackLocalAndRemote(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()

	// Enroll remote node so engineForNode allows remote routing.
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:     "edge-r8",
		Name:   "edge-r8",
		Status: core.NodeStatusOnline,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	// Exhaust paid daily budget.
	today := time.Now().UTC().Format("2006-01-02")
	if err := st.RecordLLMUsage(ctx, &core.LLMUsage{
		ID:        "r8-budget-cap",
		Date:      today,
		Provider:  "openrouter",
		Model:     "deepseek/deepseek-v4.1-flash-1214",
		Tier:      "tier1",
		CostUSD:   5.0,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordLLMUsage: %v", err)
	}

	// Provider server that returns 503 when called (used for provider-unavailable cases).
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream unavailable"}}`))
	}))
	defer errSrv.Close()

	var localMu sync.Mutex
	var localCalls []string
	localReg := tools.NewRegistry(tools.Deps{NodeID: "hub-r8", DataDir: t.TempDir()})
	localReg.Register(&funcTestTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "stub systemd action",
			Mode:        core.ToolModeAction,
		},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			localMu.Lock()
			localCalls = append(localCalls, string(args))
			localMu.Unlock()
			return `{"status":"applied"}`, nil
		},
	})

	dispatcher := &r8StubRemoteDispatcher{
		respFn: func(_ string, req core.CommandRequest) (*core.CommandResponse, error) {
			if req.Action == "run_tool" {
				toolName, _ := req.Params["tool"].(string)
				switch toolName {
				case "list_services":
					return &core.CommandResponse{
						ID:     req.ID,
						OK:     true,
						Output: `{"services":[{"name":"caddy.service","active":true,"state":"active"}]}`,
					}, nil
				case "firewall_status":
					return &core.CommandResponse{
						ID:     req.ID,
						OK:     true,
						Output: "6379/tcp DENY IN Anywhere",
					}, nil
				}
			}
			return &core.CommandResponse{
				ID:     req.ID,
				OK:     true,
				Output: `{"status":"applied"}`,
			}, nil
		},
	}

	// 1. Budget-exhausted LLM router (paid OpenRouter model with DailyBudgetUSD=1.0, spent=5.0).
	budgetRouter := llm.NewRouter(config.ProviderConfig{
		Preset:         "openrouter",
		BaseURL:        errSrv.URL,
		APIKey:         "sk-paid",
		Model:          "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:  0.15,
		OutputCostPerM: 0.60,
		DailyBudgetUSD: 1.0,
	}, st, llm.WithMaxRetries(0))
	localBudgetEng := agent.New(budgetRouter, localReg, st, evBus)
	routedBudget := &hubRoutingEngine{
		inner:     localBudgetEng,
		router:    budgetRouter,
		baseTools: localReg,
		localNode: "hub-r8",
		hub:       dispatcher,
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return true },
	}

	// 1a. Local incident with budget exhausted -> falls back to executeLocalDeterministicResolve.
	incLocalBudget := &core.Incident{
		ID:       "inc-r8-local-budget",
		NodeID:   "hub-r8",
		Source:   "services",
		Title:    "nginx.service failed",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"unit":"nginx.service"}`,
	}
	if err := st.SaveIncident(ctx, incLocalBudget); err != nil {
		t.Fatalf("SaveIncident local budget: %v", err)
	}
	resLocal, err := routedBudget.ExecuteResolve(ctx, incLocalBudget, core.ActionResolve)
	if err != nil {
		t.Fatalf("local budget-exhausted ExecuteResolve failed: %v", err)
	}
	if resLocal.Status != core.IncidentStatusResolved {
		t.Fatalf("local budget-exhausted status = %q, want %q (summary=%q)", resLocal.Status, core.IncidentStatusResolved, resLocal.Summary)
	}
	if strings.Contains(strings.ToLower(resLocal.Summary), "resolve skipped") {
		t.Fatalf("local budget-exhausted summary should not say resolve skipped: %q", resLocal.Summary)
	}
	localMu.Lock()
	gotLocalCalls := append([]string(nil), localCalls...)
	localMu.Unlock()
	if len(gotLocalCalls) != 1 || !strings.Contains(gotLocalCalls[0], `"op":"restart"`) || !strings.Contains(gotLocalCalls[0], `"unit":"nginx.service"`) {
		t.Fatalf("expected 1 local systemd_action restart call, got %v", gotLocalCalls)
	}

	// 1b. Remote incident with budget exhausted -> falls back to BuildRemoteActionRequest + DispatchCommand.
	incRemoteBudget := &core.Incident{
		ID:       "inc-r8-remote-budget",
		NodeID:   "edge-r8",
		Source:   "services",
		Title:    "caddy.service failed",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"unit":"caddy.service"}`,
	}
	if err := st.SaveIncident(ctx, incRemoteBudget); err != nil {
		t.Fatalf("SaveIncident remote budget: %v", err)
	}
	resRemote, err := routedBudget.ExecuteResolve(ctx, incRemoteBudget, core.ActionResolve)
	if err != nil {
		t.Fatalf("remote budget-exhausted ExecuteResolve failed: %v", err)
	}
	if resRemote.Status != core.IncidentStatusResolved {
		t.Fatalf("remote budget-exhausted status = %q, want %q", resRemote.Status, core.IncidentStatusResolved)
	}
	dispatcher.mu.Lock()
	if len(dispatcher.requests) != 2 ||
		dispatcher.requests[0].Action != "systemd_action" || dispatcher.requests[0].Params["unit"] != "caddy.service" ||
		dispatcher.requests[1].Action != "run_tool" || dispatcher.requests[1].Params["tool"] != "list_services" {
		t.Fatalf("unexpected remote budget fallback dispatch: %+v", dispatcher.requests)
	}
	dispatcher.mu.Unlock()

	// 2. Provider-error (HTTP 503) LLM router (under budget, DailyBudgetUSD=0): both local and remote fall back cleanly.
	errRouter := llm.NewRouter(config.ProviderConfig{
		Preset:         "openrouter",
		BaseURL:        errSrv.URL,
		APIKey:         "sk-paid",
		Model:          "deepseek/deepseek-v4.1-flash-1214",
		DailyBudgetUSD: 0,
	}, st, llm.WithMaxRetries(0))
	localErrEng := agent.New(errRouter, localReg, st, evBus)
	routedErr := &hubRoutingEngine{
		inner:     localErrEng,
		router:    errRouter,
		baseTools: localReg,
		localNode: "hub-r8",
		hub:       dispatcher,
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return true },
	}

	incLocalErr := &core.Incident{
		ID:       "inc-r8-local-503",
		NodeID:   "hub-r8",
		Source:   "services",
		Title:    "redis.service failed",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"unit":"redis.service"}`,
	}
	_ = st.SaveIncident(ctx, incLocalErr)
	resLocalErr, err := routedErr.ExecuteResolve(ctx, incLocalErr, core.ActionDisableService)
	if err != nil {
		t.Fatalf("local 503 ExecuteResolve fallback failed: %v", err)
	}
	if resLocalErr.Status != core.IncidentStatusContained {
		t.Fatalf("local 503 disable_service status = %q, want %q", resLocalErr.Status, core.IncidentStatusContained)
	}

	incRemoteErr := &core.Incident{
		ID:       "inc-r8-remote-503",
		NodeID:   "edge-r8",
		Source:   "exposure",
		Title:    "Unauthenticated Redis exposed on port 6379",
		Severity: core.SeverityCritical,
		Status:   core.IncidentStatusOpen,
		Evidence: `{"port":6379,"pid":8888}`,
	}
	_ = st.SaveIncident(ctx, incRemoteErr)
	resRemoteErr, err := routedErr.ExecuteResolve(ctx, incRemoteErr, core.ActionContain)
	if err != nil {
		t.Fatalf("remote 503 ExecuteResolve fallback failed: %v", err)
	}
	if resRemoteErr.Status != core.IncidentStatusContained {
		t.Fatalf("remote 503 contain status = %q, want %q", resRemoteErr.Status, core.IncidentStatusContained)
	}
	dispatcher.mu.Lock()
	if len(dispatcher.requests) != 4 ||
		dispatcher.requests[2].Action != "firewall_action" ||
		dispatcher.requests[2].Params["op"] != "close_port" || dispatcher.requests[2].Params["port"] != 6379 ||
		dispatcher.requests[3].Action != "run_tool" || dispatcher.requests[3].Params["tool"] != "firewall_status" {
		t.Fatalf("unexpected remote 503 fallback dispatch: %+v", dispatcher.requests)
	}
	dispatcher.mu.Unlock()

	// 3. Paused engine must still reject without falling back to Tier-0.
	routedErr.SetPaused(true)
	if _, err := routedErr.ExecuteResolve(ctx, incLocalErr, core.ActionResolve); !errors.Is(err, agent.ErrPaused) {
		t.Fatalf("paused ExecuteResolve err = %v, want agent.ErrPaused", err)
	}
}

// TestTriageIncidentProviderErrorAndBudgetFallback verifies that triageIncident runs
// deterministic Tier-0 applyDeterministicTriage (and persists/publishes) before notifying
// whenever LLM triage fails with a transient provider error or ErrBudgetExceeded.
func TestTriageIncidentProviderErrorAndBudgetFallback(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	cfg := config.DefaultConfig()
	cfg.NodeName = "solo-r8"
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.APIKey = "sk-live"

	cases := []struct {
		name       string
		engineErr  error
		inc        *core.Incident
		wantVerd   core.VerdictType
		wantAction core.RecommendedAction
	}{
		{
			name:      "provider_http_503",
			engineErr: &llm.HTTPStatusError{StatusCode: http.StatusServiceUnavailable, Message: "service unavailable"},
			inc: &core.Incident{
				ID:       "inc-r8-triage-503",
				NodeID:   "solo-r8",
				Source:   "ddos_logs",
				Title:    "SSH brute force attack",
				Severity: core.SeverityHigh,
				Evidence: `{"source_ip":"198.51.100.77"}`,
				Status:   core.IncidentStatusOpen,
			},
			wantVerd:   core.VerdictAttack,
			wantAction: core.ActionContain,
		},
		{
			name:      "budget_exceeded",
			engineErr: llm.ErrBudgetExceeded,
			inc: &core.Incident{
				ID:       "inc-r8-triage-budget",
				NodeID:   "solo-r8",
				Source:   "services",
				Title:    "docker api-ctr is restarting",
				Severity: core.SeverityHigh,
				Evidence: `{"kind":"docker","name":"api-ctr","state":"restarting"}`,
				Status:   core.IncidentStatusOpen,
			},
			wantVerd:   core.VerdictOutage,
			wantAction: core.ActionResolve,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := st.SaveIncident(ctx, tc.inc); err != nil {
				t.Fatalf("SaveIncident: %v", err)
			}
			failEng := &r8FailingTriageEngine{err: tc.engineErr}
			var notified *core.Incident
			a := &App{
				cfg:          cfg,
				sub:          &Subsystems{Config: cfg, Store: st, Bus: evBus},
				routedEngine: &hubRoutingEngine{inner: failEng},
				notifierFn: func(_ context.Context, inc *core.Incident) {
					cp := *inc
					notified = &cp
				},
			}

			a.triageIncident(ctx, tc.inc)

			if failEng.hits.Load() != 1 {
				t.Fatalf("expected 1 LLM triage attempt, got %d", failEng.hits.Load())
			}
			if notified == nil {
				t.Fatal("expected notifierFn to be called")
			}
			if notified.Verdict != tc.wantVerd || notified.RecommendedAction != tc.wantAction {
				t.Fatalf("notified incident = verdict:%q action:%q summary:%q, want %q/%q",
					notified.Verdict, notified.RecommendedAction, notified.Summary, tc.wantVerd, tc.wantAction)
			}
			if !strings.Contains(notified.Summary, "tier-0 deterministic triage") || notified.RiskLevel == "" {
				t.Fatalf("expected deterministic summary & risk_level, got summary=%q risk=%q", notified.Summary, notified.RiskLevel)
			}

			saved, err := st.GetIncident(ctx, tc.inc.ID)
			if err != nil {
				t.Fatalf("GetIncident: %v", err)
			}
			if saved.Verdict != tc.wantVerd || saved.RecommendedAction != tc.wantAction {
				t.Fatalf("persisted incident = verdict:%q action:%q, want %q/%q",
					saved.Verdict, saved.RecommendedAction, tc.wantVerd, tc.wantAction)
			}

			select {
			case ev := <-subCh:
				if ev.Type != "incident_updated" || ev.IncidentID != tc.inc.ID {
					t.Fatalf("unexpected bus event: %+v", ev)
				}
			case <-time.After(time.Second):
				t.Fatal("expected incident_updated bus event after deterministic fallback triage")
			}
		})
	}
}

// TestBuildRemoteActionRequestDockerAndClosePortAndDisableStatus verifies Tier-0
// remediation parity for docker_action, firewall_action close_port, and
// ActionDisableService returning core.IncidentStatusContained.
func TestBuildRemoteActionRequestDockerAndClosePortAndDisableStatus(t *testing.T) {
	t.Run("docker_resolve_restart_from_services_collector", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:          "inc-dock-res",
			NodeID:      "edge-1",
			Source:      "services",
			Fingerprint: "service_down:edge-1:docker:web-api",
			Title:       "docker web-api is restarting",
			Evidence:    `{"name":"web-api","kind":"docker","state":"restarting"}`,
		}, core.ActionResolve)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest docker resolve: %v", err)
		}
		if req.Action != "docker_action" || req.Params["op"] != "restart" || req.Params["container"] != "web-api" ||
			req.Params["incident_id"] != "inc-dock-res" || status != core.IncidentStatusResolved {
			t.Fatalf("unexpected docker resolve req=%+v status=%q", req, status)
		}
	})

	t.Run("docker_contain_stop_from_docker_risk", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:          "inc-dock-risk",
			NodeID:      "edge-1",
			Source:      "services",
			Fingerprint: "docker_risk:edge-1:privbox",
			Title:       "Docker container privbox: privileged container",
			Evidence:    `{"name":"privbox","privileged":true,"docker_sock_mounted":false}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest docker contain: %v", err)
		}
		if req.Action != "docker_action" || req.Params["op"] != "stop" || req.Params["container"] != "privbox" ||
			status != core.IncidentStatusContained {
			t.Fatalf("unexpected docker contain req=%+v status=%q", req, status)
		}
	})

	t.Run("docker_disable_service_stop_contained", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-dock-dis",
			NodeID:   "edge-1",
			Evidence: `{"container":"bad-worker"}`,
		}, core.ActionDisableService)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest docker disable: %v", err)
		}
		if req.Action != "docker_action" || req.Params["op"] != "stop" || req.Params["container"] != "bad-worker" ||
			status != core.IncidentStatusContained {
			t.Fatalf("unexpected docker disable req=%+v status=%q", req, status)
		}
	})

	t.Run("exposure_close_port_contain_precedes_pid", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:          "inc-exp-redis",
			NodeID:      "edge-1",
			Source:      "exposure",
			Fingerprint: "unauth_redis:edge-1:6379",
			Title:       "Unauthenticated Redis exposed on port 6379 (0.0.0.0)",
			Evidence:    `{"port":6379,"local_addr":"0.0.0.0","pid":4123,"process":"redis-server","public":true}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest exposure contain: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["op"] != "close_port" || req.Params["port"] != 6379 ||
			req.Params["incident_id"] != "inc-exp-redis" || status != core.IncidentStatusContained {
			t.Fatalf("unexpected exposure contain req=%+v status=%q", req, status)
		}
	})

	t.Run("exposure_close_port_resolve_with_udp_proto", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-exp-udp",
			NodeID:   "edge-1",
			Source:   "exposure",
			Title:    "Exposed UDP service on port 5353",
			Evidence: `{"port":5353,"proto":"udp"}`,
		}, core.ActionResolve)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest exposure resolve: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["op"] != "close_port" ||
			req.Params["port"] != 5353 || req.Params["proto"] != "udp" || status != core.IncidentStatusResolved {
			t.Fatalf("unexpected exposure resolve req=%+v status=%q", req, status)
		}
	})

	t.Run("systemd_disable_service_returns_contained", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-sys-dis",
			NodeID:   "edge-1",
			Evidence: `{"unit":"vulnerable.service"}`,
		}, core.ActionDisableService)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest systemd disable: %v", err)
		}
		if req.Action != "systemd_action" || req.Params["op"] != "disable" || req.Params["unit"] != "vulnerable.service" ||
			status != core.IncidentStatusContained {
			t.Fatalf("unexpected systemd disable req=%+v status=%q", req, status)
		}
	})
}

type r8CacheProbeStore struct {
	core.Store
	failList atomic.Bool
}

func (s *r8CacheProbeStore) ListNodes(ctx context.Context) ([]core.NodeInfo, error) {
	if s.failList.Load() {
		return nil, errors.New("force hub in-memory cache read")
	}
	return s.Store.ListNodes(ctx)
}

func TestBuildWebDepsWiresOnNodeCloudBinding(t *testing.T) {
	ctx := context.Background()
	st := &r8CacheProbeStore{Store: store.NewMemoryStore()}
	evBus := bus.New()
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:     "edge-cloud-1",
		Name:   "edge-cloud-1",
		Status: core.NodeStatusOnline,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}

	// Nil hubSrv must safely no-op.
	aNil := &App{
		cfg: config.DefaultConfig(),
		sub: &Subsystems{Store: st, Bus: evBus},
	}
	depsNil := aNil.buildWebDeps()
	if depsNil.OnNodeCloudBinding == nil {
		t.Fatal("buildWebDeps().OnNodeCloudBinding must not be nil")
	}
	depsNil.OnNodeCloudBinding("edge-cloud-1", "hetzner", "12345")

	// Live hubSrv loads edge-cloud-1 into its in-memory cache on NewServer.
	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store: st,
		Bus:   evBus,
	})
	if err != nil {
		t.Fatalf("hub.NewServer: %v", err)
	}
	defer func() { _ = hubSrv.Close() }()

	// Force ListNodes to read hubSrv's in-memory s.nodes cache so we prove
	// buildWebDeps().OnNodeCloudBinding invokes hubSrv.SyncNodeCloudBinding.
	st.failList.Store(true)

	a := &App{
		cfg:    config.DefaultConfig(),
		sub:    &Subsystems{Store: st, Bus: evBus},
		hubSrv: hubSrv,
	}
	deps := a.buildWebDeps()
	deps.OnNodeCloudBinding("edge-cloud-1", "Hetzner", " 998877 ")

	findNode := func(id string) (core.NodeInfo, bool) {
		for _, n := range hubSrv.ListNodes() {
			if n.ID == id {
				return n, true
			}
		}
		return core.NodeInfo{}, false
	}

	got, ok := findNode("edge-cloud-1")
	if !ok || got.CloudProvider != "hetzner" || got.CloudInstanceID != "998877" {
		t.Fatalf("after set, hub in-memory node = %+v (ok=%v), want (hetzner, 998877)", got, ok)
	}

	deps.OnNodeCloudBinding("edge-cloud-1", "", "")
	got, ok = findNode("edge-cloud-1")
	if !ok || got.CloudProvider != "" || got.CloudInstanceID != "" {
		t.Fatalf("after clear, hub in-memory node = %+v (ok=%v), want empty cloud binding", got, ok)
	}
}
