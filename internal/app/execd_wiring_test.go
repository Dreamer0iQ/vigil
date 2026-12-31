package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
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
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execd"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func shortExecdTestSockPath(t *testing.T) string {
	t.Helper()
	// macOS sockaddr_un.sun_path is strictly limited to 104 bytes.
	dir, err := os.MkdirTemp("", "vx-app-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "e.sock")
}

type execdMockRegistry struct {
	mu    sync.Mutex
	calls []core.ToolCall
	fn    func(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult
}

func (r *execdMockRegistry) Register(core.Tool) {}
func (r *execdMockRegistry) Get(name string) (core.Tool, bool) {
	return &funcTestTool{
		spec: core.ToolSpec{Name: name, Mode: core.ToolModeAction},
	}, true
}
func (r *execdMockRegistry) List(core.ToolMode) []core.ToolSpec { return nil }
func (r *execdMockRegistry) ListAll() []core.ToolSpec           { return nil }
func (r *execdMockRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	r.mu.Unlock()
	if r.fn != nil {
		return r.fn(ctx, call, allowAction)
	}
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
}

func startAppTestExecdServer(t *testing.T, reg core.ToolRegistry) string {
	t.Helper()
	sockPath := shortExecdTestSockPath(t)
	srv, err := execd.NewServer(execd.ServerConfig{
		SocketPath:  sockPath,
		SocketGID:   -1,
		AllowedUIDs: []uint32{1000},
		Guard:       policy.NewGuard(config.DefaultConfig()),
		Registry:    reg,
		PeerCredFunc: func(*net.UnixConn) (execd.PeerCred, error) {
			return execd.PeerCred{PID: 12345, UID: 1000, GID: 1000}, nil
		},
	})
	if err != nil {
		t.Fatalf("execd.NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("execd.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return sockPath
}

func TestAppExecdSocketDelegationAndJournalIsolation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	var (
		localReadCalls   atomic.Int32
		localActionCalls atomic.Int32
		localJournalHit  atomic.Int32
		execdActionCalls atomic.Int32
		execdConfirmIDs  []string
		execdUndoIDs     []string
		execdMu          sync.Mutex
	)

	now := time.Now().UTC()
	dmExp := now.Add(5 * time.Minute)
	undoExp := now.Add(24 * time.Hour)

	execdReg := &execdMockRegistry{
		fn: func(_ context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
			if !allowAction {
				return core.ToolResult{CallID: call.ID, Name: call.Name, Content: "error: denied", IsError: true}
			}
			execdActionCalls.Add(1)
			switch call.Name {
			case "firewall_action":
				rec := core.ActionRecord{
					ID:               "act-execd-1",
					NodeID:           "hub-solo",
					ActionType:       "firewall_action",
					Target:           "203.0.113.88",
					ParamsJSON:       `{"op":"block_ip","ip":"203.0.113.88"}`,
					Status:           core.ActionStatusApplied,
					DeadmanExpiresAt: &dmExp,
					UndoExpiresAt:    &undoExp,
					CreatedAt:        now,
				}
				return core.ToolResult{
					CallID:  call.ID,
					Name:    call.Name,
					Content: mustMarshalJSON(map[string]any{"ok": true, "action_id": rec.ID, "action_record": rec}),
				}
			case "confirm_action":
				var p map[string]any
				_ = json.Unmarshal([]byte(call.Arguments), &p)
				execdMu.Lock()
				execdConfirmIDs = append(execdConfirmIDs, p["action_id"].(string))
				execdMu.Unlock()
				return core.ToolResult{
					CallID:  call.ID,
					Name:    call.Name,
					Content: mustMarshalJSON(map[string]any{"action_id": p["action_id"], "status": "confirmed"}),
				}
			case "undo_action":
				var p map[string]any
				_ = json.Unmarshal([]byte(call.Arguments), &p)
				execdMu.Lock()
				execdUndoIDs = append(execdUndoIDs, p["action_id"].(string))
				execdMu.Unlock()
				rec := core.ActionRecord{
					ID:         p["action_id"].(string),
					ActionType: "firewall_action",
					Target:     "203.0.113.88",
					Status:     core.ActionStatusUndone,
				}
				return core.ToolResult{
					CallID:  call.ID,
					Name:    call.Name,
					Content: mustMarshalJSON(map[string]any{"action_id": rec.ID, "status": "undone", "action_record": rec}),
				}
			default:
				return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
			}
		},
	}
	sockPath := startAppTestExecdServer(t, execdReg)

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-solo"

	// Local unprivileged registry has both a read-only tool and an action tool (which MUST NOT be called directly).
	localReg := tools.NewEmptyRegistry(policy.NewGuard(cfg), policy.NewRedactor())
	localReg.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "get_survival", Mode: core.ToolModeReadOnly},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localReadCalls.Add(1)
			return `{"status":"ok"}`, nil
		},
	})
	localReg.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "firewall_action", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			localActionCalls.Add(1)
			return "", errors.New("unprivileged local firewall_action should never be called when ExecdSocket is set")
		},
	})

	// Local unprivileged journal with a failing reverter — MUST NEVER be touched when ExecdSocket is set!
	localJournal := policy.NewJournal(t.TempDir(), nil, 5)
	defer localJournal.Close()
	localJournal.RegisterReverter("firewall_action", func(context.Context, core.ActionRecord) error {
		localJournalHit.Add(1)
		return errors.New("local unprivileged journal must not revert when execd owns journal")
	})

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Config:   cfg,
			Store:    st,
			Bus:      evBus,
			Registry: localReg,
			Journal:  localJournal,
		},
	}
	a.SetExecdSocket(sockPath)

	// 1. localToolRegistry returns an *execd.DelegatingRegistry.
	effReg := a.localToolRegistry()
	if _, ok := effReg.(*execd.DelegatingRegistry); !ok {
		t.Fatalf("expected *execd.DelegatingRegistry from localToolRegistry, got %T", effReg)
	}

	// 2. Read-only tools stay local (zero RPC calls to execd).
	roOut, err := a.execReadOnlyTool(ctx, "hub-solo", "get_survival", map[string]any{})
	if err != nil || !strings.Contains(roOut, `"status":"ok"`) {
		t.Fatalf("execReadOnlyTool failed: out=%q err=%v", roOut, err)
	}
	if localReadCalls.Load() != 1 || execdActionCalls.Load() != 0 {
		t.Fatalf("expected local read=1 and execd=0, got local=%d execd=%d", localReadCalls.Load(), execdActionCalls.Load())
	}

	// 3. Action tools fail closed in read-only mode without hitting execd.
	roDeny := effReg.Execute(ctx, core.ToolCall{ID: "deny-1", Name: "firewall_action", Arguments: `{"op":"block_ip","ip":"203.0.113.88"}`}, false)
	if !roDeny.IsError || execdActionCalls.Load() != 0 {
		t.Fatalf("expected action tool denied in read-only mode without calling execd: res=%+v calls=%d", roDeny, execdActionCalls.Load())
	}

	// 4. Local privileged action delegates to execd over Unix socket (never calls local unprivileged firewall_action)
	//    and mirrors ActionRecord into Hub store.
	actOut, err := a.execActionTool(ctx, "hub-solo", "firewall_action", map[string]any{"op": "block_ip", "ip": "203.0.113.88"})
	if err != nil || !strings.Contains(actOut, `"act-execd-1"`) {
		t.Fatalf("execActionTool via execd failed: out=%q err=%v", actOut, err)
	}
	if localActionCalls.Load() != 0 || execdActionCalls.Load() != 1 {
		t.Fatalf("expected localAction=0 execdAction=1, got local=%d execd=%d", localActionCalls.Load(), execdActionCalls.Load())
	}
	mirrored, err := st.GetAction(ctx, "act-execd-1")
	if err != nil || mirrored.Status != core.ActionStatusApplied || mirrored.Target != "203.0.113.88" {
		t.Fatalf("expected mirrored execd ActionRecord in store, got %+v err=%v", mirrored, err)
	}

	// 5. Local confirmActionByID and undoActionByID delegate to execd over Unix socket and NEVER invoke localJournal!
	if err := a.confirmActionByID(ctx, "act-execd-1"); err != nil {
		t.Fatalf("confirmActionByID via execd failed: %v", err)
	}
	afterConfirm, err := st.GetAction(ctx, "act-execd-1")
	if err != nil || afterConfirm.Status != core.ActionStatusConfirmed {
		t.Fatalf("expected store status confirmed after execd confirm_action, got %+v err=%v", afterConfirm, err)
	}

	undoMsg, err := a.undoActionByID(ctx, "act-execd-1")
	if err != nil || !strings.Contains(undoMsg, "act-execd-1") {
		t.Fatalf("undoActionByID via execd failed: msg=%q err=%v", undoMsg, err)
	}
	afterUndo, err := st.GetAction(ctx, "act-execd-1")
	if err != nil || afterUndo.Status != core.ActionStatusUndone {
		t.Fatalf("expected store status undone after execd undo_action, got %+v err=%v", afterUndo, err)
	}
	if localJournalHit.Load() != 0 {
		t.Fatalf("local unprivileged sub.Journal MUST NOT be invoked when ExecdSocket is configured, hits=%d", localJournalHit.Load())
	}
	execdMu.Lock()
	if len(execdConfirmIDs) != 1 || execdConfirmIDs[0] != "act-execd-1" {
		t.Fatalf("expected confirm_action delegated to execd for act-execd-1, got %v", execdConfirmIDs)
	}
	if len(execdUndoIDs) != 1 || execdUndoIDs[0] != "act-execd-1" {
		t.Fatalf("expected undo_action delegated to execd for act-execd-1, got %v", execdUndoIDs)
	}
	execdMu.Unlock()

	// 6. nodeCommandRegistry wrapping execd.DelegatingRegistry routes confirm_action & undo_action through execd even with nil journal.
	nodeCmdReg := newNodeCommandRegistry(effReg, nil, nil)
	cRes := nodeCmdReg.Execute(ctx, core.ToolCall{ID: "nc-1", Name: "confirm_action", Arguments: `{"action_id":"act-execd-node"}`}, true)
	if cRes.IsError {
		t.Fatalf("nodeCommandRegistry confirm_action via execd failed: %+v", cRes)
	}
	uRes := nodeCmdReg.Execute(ctx, core.ToolCall{ID: "nc-2", Name: "undo_action", Arguments: `{"action_id":"act-execd-node"}`}, true)
	if uRes.IsError || !strings.Contains(uRes.Content, `"reverted":true`) {
		t.Fatalf("nodeCommandRegistry undo_action via execd failed: %+v", uRes)
	}

	// 7. RunWithExecdSocket / RunWithOptions preserve Run validation contract.
	if err := RunWithExecdSocket(ctx, nil, "", sockPath); err == nil {
		t.Fatal("expected error for nil config in RunWithExecdSocket")
	}
	badRoleCfg := config.DefaultConfig()
	badRoleCfg.Role = "invalid-role"
	if err := RunWithOptions(ctx, badRoleCfg, "", RunOptions{ExecdSocket: sockPath}); err == nil {
		t.Fatal("expected error for invalid role in RunWithOptions")
	}
}

func TestExecdMirroringRegistryMirrorsDirectLLMActionCalls(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	now := time.Now().UTC()
	dmExp := now.Add(5 * time.Minute)
	undoExp := now.Add(24 * time.Hour)
	var execdCalls atomic.Int32

	execdReg := &execdMockRegistry{
		fn: func(_ context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
			if !allowAction {
				return core.ToolResult{CallID: call.ID, Name: call.Name, Content: "error: denied", IsError: true}
			}
			execdCalls.Add(1)
			rec := core.ActionRecord{
				ID:               "act-llm-execd-1",
				NodeID:           "hub-solo",
				ActionType:       "firewall_action",
				Target:           "203.0.113.120",
				ParamsJSON:       `{"op":"block_ip","ip":"203.0.113.120"}`,
				Status:           core.ActionStatusApplied,
				DeadmanExpiresAt: &dmExp,
				UndoExpiresAt:    &undoExp,
				CreatedAt:        now,
			}
			return core.ToolResult{
				CallID:  call.ID,
				Name:    call.Name,
				Content: mustMarshalJSON(map[string]any{"ok": true, "action_id": rec.ID, "action_record": rec}),
			}
		},
	}
	sockPath := startAppTestExecdServer(t, execdReg)

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-solo"
	localBase := tools.NewEmptyRegistry(policy.NewGuard(cfg), policy.NewRedactor())
	localBase.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "get_survival", Mode: core.ToolModeReadOnly},
		fn:   func(context.Context, json.RawMessage) (string, error) { return `{"status":"ok"}`, nil },
	})
	localBase.Register(&funcTestTool{
		spec: core.ToolSpec{
			Name:           "firewall_action",
			Description:    "Block an attacker IP",
			Mode:           core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"op":{"type":"string"},"ip":{"type":"string"}},"required":["op"]}`),
		},
		fn: func(context.Context, json.RawMessage) (string, error) {
			return "", errors.New("local unprivileged firewall_action must never execute when delegated to execd")
		},
	})
	delegating := execd.NewDelegatingRegistry(localBase, execd.NewClient(sockPath))
	mirroring := &execdMirroringRegistry{
		inner:         delegating,
		nodeID:        "hub-solo",
		actionStoreFn: func() core.Store { return st },
	}

	var (
		resolveStep atomic.Int32
		verifyStep  atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		hasFirewallAction := false
		for _, tl := range body.Tools {
			if tl.Function.Name == "firewall_action" {
				hasFirewallAction = true
				break
			}
		}

		w.Header().Set("Content-Type", "application/json")
		switch {
		case len(body.Tools) == 0:
			// Pass-1 sanitize pass
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"summary\":\"Brute force from 203.0.113.120\",\"ips\":[\"203.0.113.120\"],\"injection_signals\":[]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		case hasFirewallAction:
			if resolveStep.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call-fw","type":"function","function":{"name":"firewall_action","arguments":"{\"op\":\"block_ip\",\"ip\":\"203.0.113.120\"}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			} else {
				_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"actions_taken\":[{\"action\":\"firewall_action\",\"target\":\"203.0.113.120\",\"result\":\"blocked\"}],\"notes\":\"blocked\",\"resolved\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			}
		default:
			if verifyStep.Add(1) == 1 {
				_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call-verify","type":"function","function":{"name":"get_survival","arguments":"{}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			} else {
				_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"verified\":true,\"remaining_issues\":[],\"summary\":\"verified\"}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			}
		}
	}))
	defer srv.Close()

	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = srv.URL
	cfg.Provider.Model = "m"
	router := llm.NewRouter(cfg.Provider, st)
	eng := agent.New(router, mirroring, st, evBus)

	inc := &core.Incident{
		ID:       "inc-llm-execd",
		NodeID:   "hub-solo",
		Source:   "intrusion",
		Severity: core.SeverityHigh,
		Verdict:  core.VerdictAttack,
		Title:    "Suspicious brute force",
		Evidence: `{"ip":"203.0.113.120"}`,
		Status:   core.IncidentStatusOpen,
		PlannedActions: []core.PlannedAction{{
			Tool:   "firewall_action",
			Op:     "block_ip",
			Target: "203.0.113.120",
			Params: map[string]any{"op": "block_ip", "ip": "203.0.113.120"},
		}},
	}
	if err := st.SaveIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	resInc, err := eng.ExecuteResolve(ctx, inc, core.ActionResolve)
	if err != nil {
		t.Fatalf("ExecuteResolve: %v", err)
	}
	if resInc.Status != core.IncidentStatusResolved {
		t.Fatalf("expected incident resolved, got %s (summary=%q)", resInc.Status, resInc.Summary)
	}
	if execdCalls.Load() != 1 {
		t.Fatalf("expected 1 execd firewall_action call, got %d", execdCalls.Load())
	}
	mirrored, err := st.GetAction(ctx, "act-llm-execd-1")
	if err != nil || mirrored.Status != core.ActionStatusApplied || mirrored.Target != "203.0.113.120" {
		t.Fatalf("expected mirrored execd ActionRecord in Hub store, got %+v err=%v", mirrored, err)
	}
	allActions, err := st.ListActions(ctx, "", "", 10)
	if err != nil || len(allActions) != 1 {
		t.Fatalf("expected exactly 1 mirrored ActionRecord (no double-mirror), got %d err=%v", len(allActions), err)
	}
}
