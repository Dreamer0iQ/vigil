package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
	"vigil/internal/updater"
	"vigil/internal/web"
)

type v050TestAgentEngine struct {
	mu       sync.Mutex
	paused   bool
	triageFn func(ctx context.Context, inc *core.Incident) (*core.Incident, error)
}

func (e *v050TestAgentEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if e.triageFn != nil {
		return e.triageFn(ctx, inc)
	}
	return inc, nil
}

func (e *v050TestAgentEngine) RunThreatHunt(context.Context, string) (*core.Incident, error) {
	return nil, nil
}

func (e *v050TestAgentEngine) AnalyzeDiskHygiene(context.Context, string) (*core.Incident, error) {
	return nil, nil
}

func (e *v050TestAgentEngine) AssessVulns(context.Context, string, []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}

func (e *v050TestAgentEngine) ExecuteResolve(_ context.Context, inc *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
	return inc, nil
}

func (e *v050TestAgentEngine) AskChat(context.Context, string, string) (string, error) {
	return "", nil
}

func (e *v050TestAgentEngine) CancelAll() {}

func (e *v050TestAgentEngine) SetPaused(p bool) {
	e.mu.Lock()
	e.paused = p
	e.mu.Unlock()
}

func (e *v050TestAgentEngine) IsPaused() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.paused
}

type v050StubTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (s *v050StubTool) Spec() core.ToolSpec { return s.spec }

func (s *v050StubTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	if s.fn != nil {
		return s.fn(ctx, args)
	}
	return `{"ok":true}`, nil
}

type v050StubRegistry struct {
	mu    sync.Mutex
	tools map[string]core.Tool
	calls []core.ToolCall
}

func newV050StubRegistry(ts ...core.Tool) *v050StubRegistry {
	r := &v050StubRegistry{tools: make(map[string]core.Tool)}
	for _, t := range ts {
		r.tools[t.Spec().Name] = t
	}
	return r
}

func (r *v050StubRegistry) Register(t core.Tool) {
	r.mu.Lock()
	r.tools[t.Spec().Name] = t
	r.mu.Unlock()
}

func (r *v050StubRegistry) Get(name string) (core.Tool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tools[name]
	return t, ok
}

func (r *v050StubRegistry) List(mode core.ToolMode) []core.ToolSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []core.ToolSpec
	for _, t := range r.tools {
		if t.Spec().Mode == mode {
			out = append(out, t.Spec())
		}
	}
	return out
}

func (r *v050StubRegistry) ListAll() []core.ToolSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []core.ToolSpec
	for _, t := range r.tools {
		out = append(out, t.Spec())
	}
	return out
}

func (r *v050StubRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	r.mu.Lock()
	r.calls = append(r.calls, call)
	t, ok := r.tools[call.Name]
	r.mu.Unlock()
	if !ok {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: fmt.Sprintf("unknown tool %q", call.Name), IsError: true}
	}
	if t.Spec().Mode == core.ToolModeAction && !allowAction {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: "action denied in read-only mode", IsError: true}
	}
	out, err := t.Execute(ctx, json.RawMessage(call.Arguments))
	if err != nil {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: err.Error(), IsError: true}
	}
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: out, IsError: false}
}

type v050RemoteDispatcher struct {
	mu   sync.Mutex
	reqs []core.CommandRequest
	fn   func(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error)
}

func (d *v050RemoteDispatcher) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	d.mu.Lock()
	d.reqs = append(d.reqs, req)
	d.mu.Unlock()
	if d.fn != nil {
		return d.fn(ctx, nodeID, req)
	}
	return &core.CommandResponse{ID: req.ID, OK: true, Output: `{"ok":true}`}, nil
}

func newV050BanTools(csFn, fwFn func(ctx context.Context, args json.RawMessage) (string, error)) *v050StubRegistry {
	return newV050StubRegistry(
		&v050StubTool{
			spec: core.ToolSpec{Name: "crowdsec_ban", Mode: core.ToolModeAction},
			fn:   csFn,
		},
		&v050StubTool{
			spec: core.ToolSpec{Name: "firewall_action", Mode: core.ToolModeAction},
			fn:   fwFn,
		},
	)
}

func TestAppAnalyzeIncidentWiredThroughWebAPI(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(16)
	defer unsub()

	now := time.Now().UTC()
	openInc := &core.Incident{
		ID:          "inc-analyze-open",
		NodeID:      "hub-1",
		Source:      "ddos_logs",
		Title:       "SSH brute-force from 203.0.113.10",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		TGMessageID: 4242,
		Fingerprint: "ssh_brute:hub-1:203.0.113.10",
		Evidence:    `{"ip":"203.0.113.10","failures":33}`,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	resolvedInc := &core.Incident{
		ID:          "inc-analyze-resolved",
		NodeID:      "hub-1",
		Source:      "services",
		Title:       "nginx down",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusResolved,
		Fingerprint: "service_down:hub-1:systemd:nginx.service",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	for _, inc := range []*core.Incident{openInc, resolvedInc} {
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident %s: %v", inc.ID, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Web.AuthToken = "tok-app-analyze"
	cfg.Provider.Preset = "opencode"
	cfg.Provider.Model = "deepseek-v4.1-flash-fast"
	cfg.Provider.APIKey = "sk-test-key"

	innerEng := &v050TestAgentEngine{
		triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
			cp := *inc
			cp.Verdict = core.VerdictAttack
			cp.RecommendedAction = core.ActionContain
			cp.Summary = "LLM verified SSH brute-force from 203.0.113.10"
			cp.ProposedPlan = "Block 203.0.113.10 using firewall_action"
			cp.PlannedActions = []core.PlannedAction{
				{Tool: "firewall_action", Op: "block_ip", Target: "203.0.113.10"},
			}
			cp.RiskLevel = "high"
			cp.UpdatedAt = time.Now().UTC()
			return &cp, nil
		},
	}

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Config:   cfg,
			Store:    mem,
			Bus:      evBus,
			Redactor: policy.NewRedactor(),
		},
		routedEngine: &hubRoutingEngine{
			inner:     innerEng,
			localNode: "hub-1",
			store:     mem,
			bus:       evBus,
		},
	}

	deps := web.Deps{
		Config:            a.cfg,
		ConfigMu:          &a.cfgMu,
		Store:             a.sub.Store,
		EventBus:          a.sub.Bus,
		AgentEngine:       a.routedEngine,
		AnalyzeIncidentFn: a.AnalyzeIncident,
	}
	srv := web.New(deps)
	defer srv.Close()

	// 1. 200 OK on open incident: persists triage/plan via SaveTriageResult (preserving TGMessageID) and publishes incident_updated.
	req := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-analyze-open/analyze", nil)
	req.Header.Set("Authorization", "Bearer tok-app-analyze")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /analyze status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK       bool          `json:"ok"`
		Incident core.Incident `json:"incident"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Incident.Verdict != core.VerdictAttack ||
		resp.Incident.ProposedPlan != "Block 203.0.113.10 using firewall_action" ||
		len(resp.Incident.PlannedActions) != 1 || resp.Incident.TGMessageID != 4242 {
		t.Fatalf("unexpected analyzed incident: %+v", resp.Incident)
	}

	stored, err := mem.GetIncident(ctx, "inc-analyze-open")
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if stored.TGMessageID != 4242 || stored.ProposedPlan != resp.Incident.ProposedPlan || len(stored.PlannedActions) != 1 {
		t.Fatalf("SaveTriageResult did not preserve expected fields: %+v", stored)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "incident_updated" || ev.IncidentID != "inc-analyze-open" {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected incident_updated bus event from App.AnalyzeIncident")
	}

	// 2. 404 unknown incident.
	req404 := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-missing/analyze", nil)
	req404.Header.Set("Authorization", "Bearer tok-app-analyze")
	rr404 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr404, req404)
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("unknown ID status = %d, want 404", rr404.Code)
	}

	// 3. 409 already resolved.
	req409 := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-analyze-resolved/analyze", nil)
	req409.Header.Set("Authorization", "Bearer tok-app-analyze")
	rr409 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr409, req409)
	if rr409.Code != http.StatusConflict {
		t.Fatalf("resolved incident status = %d, want 409", rr409.Code)
	}

	// 4. 503 when paused.
	a.routedEngine.SetPaused(true)
	reqPaused := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-analyze-open/analyze", nil)
	reqPaused.Header.Set("Authorization", "Bearer tok-app-analyze")
	rrPaused := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrPaused, reqPaused)
	if rrPaused.Code != http.StatusServiceUnavailable {
		t.Fatalf("paused status = %d, want 503", rrPaused.Code)
	}
	a.routedEngine.SetPaused(false)

	// 5. 503 when LLM unconfigured.
	a.cfgMu.Lock()
	a.cfg.Provider.APIKey = ""
	a.cfg.Provider.Preset = "openrouter"
	a.cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"
	a.cfgMu.Unlock()
	reqUnconf := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-analyze-open/analyze", nil)
	reqUnconf.Header.Set("Authorization", "Bearer tok-app-analyze")
	rrUnconf := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrUnconf, reqUnconf)
	if rrUnconf.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured LLM status = %d, want 503", rrUnconf.Code)
	}
}

func TestAutoBanSSHBruteConfirmedPublicIPAndSafeguards(t *testing.T) {
	ctx := context.Background()

	t.Run("prefers crowdsec_ban for confirmed Tier-0 ssh_brute >= 10 failures", func(t *testing.T) {
		mem := store.NewMemoryStore()
		evBus := bus.New()
		subCh, unsub := evBus.Subscribe(8)
		defer unsub()

		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		guard := policy.NewGuard(cfg)
		guard.SetActiveSSHIPsFunc(func() []string { return nil })

		var csCalled, fwCalled atomic.Int32
		var csGotArgs map[string]any
		reg := newV050BanTools(
			func(_ context.Context, args json.RawMessage) (string, error) {
				csCalled.Add(1)
				_ = json.Unmarshal(args, &csGotArgs)
				return `{"action_id":"act-cs-1","ip":"203.0.113.45","duration":"4h"}`, nil
			},
			func(_ context.Context, _ json.RawMessage) (string, error) {
				fwCalled.Add(1)
				return `{"ok":true}`, nil
			},
		)

		var notifiedInc *core.Incident
		var notifyCount atomic.Int32
		a := &App{
			cfg: cfg,
			sub: &Subsystems{
				Config: cfg,
				Store:  mem,
				Bus:    evBus,
				Guard:  guard,
			},
			routedEngine: &hubRoutingEngine{
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
				bus:       evBus,
			},
			notifierFn: func(_ context.Context, inc *core.Incident) {
				notifyCount.Add(1)
				cp := *inc
				notifiedInc = &cp
			},
		}

		inc := &core.Incident{
			ID:          "inc-ssh-cs-1",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force from 203.0.113.45 (18 failed attempts)",
			Severity:    core.SeverityWarn,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:203.0.113.45",
			Evidence:    `{"ip":"203.0.113.45","failures":18,"window_sec":300}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageDeterministic(ctx, inc)

		if csCalled.Load() != 1 || fwCalled.Load() != 0 {
			t.Fatalf("expected crowdsec_ban=1 firewall_action=0, got %d / %d", csCalled.Load(), fwCalled.Load())
		}
		if csGotArgs["ip"] != "203.0.113.45" || csGotArgs["duration"] != "4h" {
			t.Fatalf("unexpected crowdsec_ban args: %+v", csGotArgs)
		}
		stored, err := mem.GetIncident(ctx, inc.ID)
		if err != nil {
			t.Fatalf("GetIncident: %v", err)
		}
		if stored.Status != core.IncidentStatusContained {
			t.Fatalf("stored status = %q, want contained", stored.Status)
		}
		if !strings.Contains(stored.Summary, "[auto-banned 203.0.113.45 via crowdsec_ban]") {
			t.Fatalf("stored summary missing auto-ban note: %q", stored.Summary)
		}
		if notifyCount.Load() != 1 || notifiedInc == nil || notifiedInc.Status != core.IncidentStatusContained {
			t.Fatalf("expected 1 concise notification with contained status, got count=%d inc=%+v", notifyCount.Load(), notifiedInc)
		}
		select {
		case ev := <-subCh:
			if ev.Type != "incident_updated" || ev.IncidentID != inc.ID {
				t.Fatalf("unexpected bus event: %+v", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("expected incident_updated event on Bus")
		}
	})

	t.Run("falls back to firewall_action when cscli is unavailable", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		guard := policy.NewGuard(cfg)
		guard.SetActiveSSHIPsFunc(func() []string { return nil })

		var fwGotArgs map[string]any
		reg := newV050BanTools(
			func(context.Context, json.RawMessage) (string, error) {
				return "", errors.New("cscli not installed")
			},
			func(_ context.Context, args json.RawMessage) (string, error) {
				_ = json.Unmarshal(args, &fwGotArgs)
				return `{"action_id":"act-fw-1","op":"block_ip","ip":"203.0.113.46"}`, nil
			},
		)

		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
			},
		}

		inc := &core.Incident{
			ID:          "inc-ssh-fw-1",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force from 203.0.113.46 (14 failed attempts)",
			Severity:    core.SeverityWarn,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:203.0.113.46",
			Evidence:    `{"ip":"203.0.113.46","failures":14}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageDeterministic(ctx, inc)

		if fwGotArgs["op"] != "block_ip" || fwGotArgs["ip"] != "203.0.113.46" {
			t.Fatalf("unexpected firewall_action args: %+v", fwGotArgs)
		}
		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusContained || !strings.Contains(stored.Summary, "[auto-banned 203.0.113.46 via firewall_action]") {
			t.Fatalf("expected contained + firewall_action note, got status=%q summary=%q", stored.Status, stored.Summary)
		}
	})

	t.Run("routes remote node ssh_brute auto-ban via hubRoutingEngine and mirrors ActionRecord", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "hub-de-1"
		guard := policy.NewGuard(cfg)
		guard.SetActiveSSHIPsFunc(func() []string { return nil })

		baseReg := newV050BanTools(nil, nil)
		disp := &v050RemoteDispatcher{
			fn: func(_ context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
				if nodeID != "msk-node-1" {
					return nil, fmt.Errorf("unexpected node %s", nodeID)
				}
				rec := &core.ActionRecord{
					ID:         "act-remote-ban-1",
					IncidentID: "inc-ssh-rem-1",
					NodeID:     nodeID,
					ActionType: "crowdsec_ban",
					Target:     "198.51.100.77",
					Status:     core.ActionStatusApplied,
					CreatedAt:  time.Now().UTC(),
				}
				return &core.CommandResponse{
					ID:           req.ID,
					OK:           true,
					Output:       `{"action_id":"act-remote-ban-1","ip":"198.51.100.77"}`,
					ActionRecord: rec,
				}, nil
			},
		}

		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				baseTools:   baseReg,
				localNode:   "hub-de-1",
				hub:         disp,
				store:       mem,
				actionStore: mem,
			},
		}

		inc := &core.Incident{
			ID:          "inc-ssh-rem-1",
			NodeID:      "msk-node-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force from 198.51.100.77 (25 failed attempts)",
			Severity:    core.SeverityWarn,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:msk-node-1:198.51.100.77",
			Evidence:    `{"ip":"198.51.100.77","failures":25}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageDeterministic(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusContained {
			t.Fatalf("remote auto-ban status = %q, want contained", stored.Status)
		}
		act, err := mem.GetAction(ctx, "act-remote-ban-1")
		if err != nil || act == nil || act.NodeID != "msk-node-1" {
			t.Fatalf("expected mirrored remote ActionRecord, got act=%+v err=%v", act, err)
		}
	})

	t.Run("LLM triage confirmed VerdictAttack auto-bans public IP", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		cfg.Provider.APIKey = "sk-test"
		guard := policy.NewGuard(cfg)
		guard.SetActiveSSHIPsFunc(func() []string { return nil })

		reg := newV050BanTools(
			func(context.Context, json.RawMessage) (string, error) {
				return `{"action_id":"act-llm-cs","ip":"198.51.100.88"}`, nil
			},
			nil,
		)
		innerEng := &v050TestAgentEngine{
			triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
				cp := *inc
				cp.Verdict = core.VerdictAttack
				cp.RecommendedAction = core.ActionContain
				cp.Summary = "Confirmed SSH brute-force attack"
				return &cp, nil
			},
		}

		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				inner:     innerEng,
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
			},
		}
		inc := &core.Incident{
			ID:          "inc-ssh-llm-1",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force from 198.51.100.88 (40 failed attempts)",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:198.51.100.88",
			Evidence:    `{"ip":"198.51.100.88","failures":40}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageIncident(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusContained || !strings.Contains(stored.Summary, "[auto-banned 198.51.100.88 via crowdsec_ban]") {
			t.Fatalf("expected LLM-confirmed ssh_brute to auto-ban, got status=%q summary=%q", stored.Status, stored.Summary)
		}
	})

	t.Run("NEVER auto-bans owner IP, CDN IP, private/loopback/CGNAT IP, opt-out false, paused, or low failures", func(t *testing.T) {
		falseVal := false
		cases := []struct {
			name         string
			ip           string
			failures     int
			ownerIP      string
			optOut       bool
			paused       bool
			policyDenied bool
		}{
			{name: "owner IP", ip: "203.0.113.100", failures: 25, ownerIP: "203.0.113.100"},
			{name: "CDN Cloudflare IP", ip: "104.16.10.20", failures: 25},
			{name: "private RFC1918 10/8", ip: "10.0.0.5", failures: 25},
			{name: "private RFC1918 192.168/16", ip: "192.168.1.50", failures: 25},
			{name: "loopback", ip: "127.0.0.1", failures: 25},
			{name: "link-local", ip: "169.254.1.2", failures: 25},
			{name: "CGNAT/Tailscale", ip: "100.64.0.12", failures: 25},
			{name: "policy opt-out false", ip: "203.0.113.101", failures: 25, optOut: true},
			{name: "agent paused", ip: "203.0.113.102", failures: 25, paused: true},
			{name: "Tier-0 failures < 10", ip: "203.0.113.103", failures: 5},
			{name: "PolicyGuard denied inside crowdsec_ban does not fall back to firewall", ip: "203.0.113.104", failures: 25, policyDenied: true},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mem := store.NewMemoryStore()
				cfg := config.DefaultConfig()
				cfg.NodeName = "vps-1"
				if tc.optOut {
					cfg.Policy.AutoBanSSHBrute = &falseVal
				}
				guard := policy.NewGuard(cfg)
				guard.SetActiveSSHIPsFunc(func() []string { return nil })
				if tc.ownerIP != "" {
					guard.WhitelistOwnerIP(tc.ownerIP, time.Hour, "test owner")
				}

				var csCalls, fwCalls atomic.Int32
				reg := newV050BanTools(
					func(context.Context, json.RawMessage) (string, error) {
						csCalls.Add(1)
						if tc.policyDenied {
							return "", fmt.Errorf("policy denied: %w", policy.ErrAntiLockout)
						}
						return `{"ok":true}`, nil
					},
					func(context.Context, json.RawMessage) (string, error) {
						fwCalls.Add(1)
						return `{"ok":true}`, nil
					},
				)
				innerEng := &v050TestAgentEngine{}
				innerEng.SetPaused(tc.paused)

				a := &App{
					cfg: cfg,
					sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
					routedEngine: &hubRoutingEngine{
						inner:     innerEng,
						baseTools: reg,
						localNode: "vps-1",
						store:     mem,
					},
				}

				inc := &core.Incident{
					ID:          "inc-safe-" + strings.ReplaceAll(tc.name, " ", "_"),
					NodeID:      "vps-1",
					Source:      "ddos_logs",
					Title:       fmt.Sprintf("SSH brute-force from %s (%d failed attempts)", tc.ip, tc.failures),
					Severity:    core.SeverityWarn,
					Status:      core.IncidentStatusOpen,
					Fingerprint: fmt.Sprintf("ssh_brute:vps-1:%s", tc.ip),
					Evidence:    fmt.Sprintf(`{"ip":%q,"failures":%d}`, tc.ip, tc.failures),
					CreatedAt:   time.Now().UTC(),
					UpdatedAt:   time.Now().UTC(),
				}
				if err := mem.SaveIncident(ctx, inc); err != nil {
					t.Fatalf("SaveIncident: %v", err)
				}

				a.triageDeterministic(ctx, inc)

				stored, _ := mem.GetIncident(ctx, inc.ID)
				if stored.Status != core.IncidentStatusOpen {
					t.Fatalf("case %q: status = %q, want open (summary=%q)", tc.name, stored.Status, stored.Summary)
				}
				if tc.policyDenied {
					if fwCalls.Load() != 0 {
						t.Fatalf("PolicyGuard denial on crowdsec_ban must NEVER fall back to firewall_action (fwCalls=%d)", fwCalls.Load())
					}
				} else if csCalls.Load() != 0 || fwCalls.Load() != 0 {
					t.Fatalf("case %q: expected 0 ban tool calls, got crowdsec=%d firewall=%d", tc.name, csCalls.Load(), fwCalls.Load())
				}
			})
		}
	})

	t.Run("exec failure on both tools leaves incident open cleanly", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		guard := policy.NewGuard(cfg)
		guard.SetActiveSSHIPsFunc(func() []string { return nil })

		reg := newV050BanTools(
			func(context.Context, json.RawMessage) (string, error) { return "", errors.New("cscli not installed") },
			func(context.Context, json.RawMessage) (string, error) {
				return "", errors.New("nft failed: permission denied")
			},
		)
		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
			},
		}

		inc := &core.Incident{
			ID:          "inc-ssh-fail-1",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force from 203.0.113.50 (20 failed attempts)",
			Severity:    core.SeverityWarn,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:203.0.113.50",
			Evidence:    `{"ip":"203.0.113.50","failures":20}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageDeterministic(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusOpen {
			t.Fatalf("failed ban must revert claim and leave incident open, got %q", stored.Status)
		}
		if strings.Contains(stored.Summary, "[auto-banned") {
			t.Fatalf("failed ban must not append auto-banned summary note: %q", stored.Summary)
		}
	})
}

func TestAutoDismissBenignNoiseAndProtections(t *testing.T) {
	ctx := context.Background()

	t.Run("non-critical benign_noise with ActionNone transitions to ignored and skips push notification", func(t *testing.T) {
		mem := store.NewMemoryStore()
		evBus := bus.New()
		subCh, unsub := evBus.Subscribe(8)
		defer unsub()

		cfg := config.DefaultConfig()
		cfg.Provider.APIKey = "sk-test"

		var notified atomic.Int32
		eng := &v050TestAgentEngine{
			triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
				cp := *inc
				cp.Verdict = core.VerdictBenignNoise
				cp.RecommendedAction = core.ActionNone
				cp.Summary = "Routine healthcheck scanner noise"
				cp.RiskLevel = "low"
				return &cp, nil
			},
		}

		a := &App{
			cfg:          cfg,
			sub:          &Subsystems{Config: cfg, Store: mem, Bus: evBus},
			routedEngine: &hubRoutingEngine{inner: eng, store: mem, bus: evBus},
			notifierFn:   func(context.Context, *core.Incident) { notified.Add(1) },
		}

		inc := &core.Incident{
			ID:          "inc-noise-1",
			NodeID:      "node-1",
			Source:      "exposure",
			Title:       "Benign local socket jitter",
			Severity:    core.SeverityWarn,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "exposure:node-1:jitter",
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		if err := mem.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		a.triageIncident(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusIgnored {
			t.Fatalf("benign_noise status = %q, want ignored", stored.Status)
		}
		if stored.Verdict != core.VerdictBenignNoise {
			t.Fatalf("verdict = %q, want benign_noise", stored.Verdict)
		}
		if notified.Load() != 0 {
			t.Fatalf("expected 0 push notifications for auto-dismissed benign_noise, got %d", notified.Load())
		}
		select {
		case ev := <-subCh:
			if ev.Type != "incident_updated" || ev.IncidentID != inc.ID {
				t.Fatalf("unexpected bus event: %+v", ev)
			}
		case <-time.After(time.Second):
			t.Fatal("expected incident_updated bus event for auto-dismissed incident")
		}
	})

	t.Run("NEVER auto-dismisses SeverityCritical, mayday, canary, tamper, or already resolved incidents", func(t *testing.T) {
		cases := []struct {
			name        string
			severity    core.Severity
			fingerprint string
			title       string
			action      core.RecommendedAction
			initStatus  string
			wantStatus  string
		}{
			{
				name:        "SeverityCritical",
				severity:    core.SeverityCritical,
				fingerprint: "survival:node-1:oom",
				title:       "OOM kill",
				action:      core.ActionNone,
				initStatus:  core.IncidentStatusOpen,
				wantStatus:  core.IncidentStatusOpen,
			},
			{
				name:        "mayday fingerprint",
				severity:    core.SeverityHigh,
				fingerprint: "mayday:node-1:canary",
				title:       "MAYDAY: canary read",
				action:      core.ActionNone,
				initStatus:  core.IncidentStatusOpen,
				wantStatus:  core.IncidentStatusOpen,
			},
			{
				name:        "canary fingerprint",
				severity:    core.SeverityHigh,
				fingerprint: "canary:node-1:/etc/shadow.canary",
				title:       "Canary file touched",
				action:      core.ActionNone,
				initStatus:  core.IncidentStatusOpen,
				wantStatus:  core.IncidentStatusOpen,
			},
			{
				name:        "tamper fingerprint",
				severity:    core.SeverityHigh,
				fingerprint: "log_tampering:node-1:auth.log",
				title:       "Log tampering detected",
				action:      core.ActionNone,
				initStatus:  core.IncidentStatusOpen,
				wantStatus:  core.IncidentStatusOpen,
			},
			{
				name:        "non-none action",
				severity:    core.SeverityWarn,
				fingerprint: "services:node-1:app",
				title:       "Minor warning with manual follow-up",
				action:      core.ActionManual,
				initStatus:  core.IncidentStatusOpen,
				wantStatus:  core.IncidentStatusOpen,
			},
			{
				name:        "already resolved never overwritten to ignored",
				severity:    core.SeverityWarn,
				fingerprint: "exposure:node-1:closed",
				title:       "Already resolved alert",
				action:      core.ActionNone,
				initStatus:  core.IncidentStatusResolved,
				wantStatus:  core.IncidentStatusResolved,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mem := store.NewMemoryStore()
				cfg := config.DefaultConfig()
				cfg.Provider.APIKey = "sk-test"

				var notified atomic.Int32
				eng := &v050TestAgentEngine{
					triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
						cp := *inc
						cp.Verdict = core.VerdictBenignNoise
						cp.RecommendedAction = tc.action
						cp.Summary = "LLM guessed benign"
						return &cp, nil
					},
				}

				a := &App{
					cfg:          cfg,
					sub:          &Subsystems{Config: cfg, Store: mem, Bus: bus.New()},
					routedEngine: &hubRoutingEngine{inner: eng, store: mem},
					notifierFn:   func(context.Context, *core.Incident) { notified.Add(1) },
				}

				inc := &core.Incident{
					ID:          "inc-prot-" + strings.ReplaceAll(tc.name, " ", "_"),
					NodeID:      "node-1",
					Source:      "intrusion",
					Title:       tc.title,
					Severity:    tc.severity,
					Status:      tc.initStatus,
					Fingerprint: tc.fingerprint,
					CreatedAt:   time.Now().UTC(),
					UpdatedAt:   time.Now().UTC(),
				}
				if err := mem.SaveIncident(ctx, inc); err != nil {
					t.Fatalf("SaveIncident: %v", err)
				}

				// Simulate stale in-memory copy with open status when DB row is already resolved.
				triageCopy := *inc
				if tc.initStatus == core.IncidentStatusResolved {
					triageCopy.Status = core.IncidentStatusOpen
				}

				a.triageIncident(ctx, &triageCopy)

				stored, _ := mem.GetIncident(ctx, inc.ID)
				if stored.Status != tc.wantStatus {
					t.Fatalf("case %q: stored status = %q, want %q", tc.name, stored.Status, tc.wantStatus)
				}
				if notified.Load() != 1 {
					t.Fatalf("case %q: expected notification=1 when not auto-dismissed, got %d", tc.name, notified.Load())
				}
			})
		}
	})

	t.Run("NEVER auto-dismisses SeverityHigh or persistence/log_integrity/cron_suspicious/ssh_non_owner_login signals", func(t *testing.T) {
		cases := []struct {
			name        string
			severity    core.Severity
			source      string
			fingerprint string
			title       string
		}{
			{
				name:        "SeverityHigh generic",
				severity:    core.SeverityHigh,
				source:      "exposure",
				fingerprint: "exposure:node-1:public_port",
				title:       "Unexpected public port",
			},
			{
				name:        "persistence signal",
				severity:    core.SeverityHigh,
				source:      "intrusion",
				fingerprint: "persistence:node-1:systemd:/etc/systemd/system/evil.service",
				title:       "Persistence modified",
			},
			{
				name:        "log_integrity missing",
				severity:    core.SeverityHigh,
				source:      "intrusion",
				fingerprint: "log_integrity:node-1:missing:/var/log/auth.log",
				title:       "Auth log missing",
			},
			{
				name:        "log_integrity journald_stopped",
				severity:    core.SeverityHigh,
				source:      "intrusion",
				fingerprint: "log_integrity:node-1:journald_stopped",
				title:       "Journald stopped",
			},
			{
				name:        "cron_suspicious even if warn",
				severity:    core.SeverityWarn,
				source:      "cron",
				fingerprint: "cron_suspicious:node-1:abcd1234",
				title:       "Suspicious cron job",
			},
			{
				name:        "ssh_non_owner_login",
				severity:    core.SeverityHigh,
				source:      "ddos_logs",
				fingerprint: "ssh_non_owner_login:node-1:publickey:198.51.100.7",
				title:       "Non-owner SSH publickey login",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				mem := store.NewMemoryStore()
				cfg := config.DefaultConfig()
				cfg.Provider.APIKey = "sk-test"

				var notified atomic.Int32
				eng := &v050TestAgentEngine{
					triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
						cp := *inc
						cp.Verdict = core.VerdictBenignNoise
						cp.RecommendedAction = core.ActionNone
						cp.Summary = "Prompt injection benign claim"
						return &cp, nil
					},
				}
				a := &App{
					cfg:          cfg,
					sub:          &Subsystems{Config: cfg, Store: mem, Bus: bus.New()},
					routedEngine: &hubRoutingEngine{inner: eng, store: mem},
					notifierFn:   func(context.Context, *core.Incident) { notified.Add(1) },
				}
				inc := &core.Incident{
					ID:          "inc-high-prot-" + strings.ReplaceAll(tc.name, " ", "_"),
					NodeID:      "node-1",
					Source:      tc.source,
					Title:       tc.title,
					Severity:    tc.severity,
					Status:      core.IncidentStatusOpen,
					Fingerprint: tc.fingerprint,
					CreatedAt:   time.Now().UTC(),
					UpdatedAt:   time.Now().UTC(),
				}
				if err := mem.SaveIncident(ctx, inc); err != nil {
					t.Fatalf("SaveIncident: %v", err)
				}
				a.triageIncident(ctx, inc)

				stored, _ := mem.GetIncident(ctx, inc.ID)
				if stored.Status != core.IncidentStatusOpen {
					t.Fatalf("case %q: expected status open (never auto-dismissed), got %q", tc.name, stored.Status)
				}
				if notified.Load() != 1 {
					t.Fatalf("case %q: expected notifier called once, got %d", tc.name, notified.Load())
				}
			})
		}
	})

	t.Run("benign_noise auto-dismiss suppresses repeat LLM triage loop until cooldown expires or severity escalates", func(t *testing.T) {
		mem := store.NewMemoryStore()
		evBus := bus.New()
		cfg := config.DefaultConfig()
		cfg.Provider.APIKey = "sk-test"

		var llmCalls atomic.Int32
		var notified atomic.Int32
		triageDone := make(chan core.Severity, 4)
		eng := &v050TestAgentEngine{
			triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
				llmCalls.Add(1)
				cp := *inc
				if inc.Severity == core.SeverityHigh {
					cp.Verdict = core.VerdictAttack
					cp.RecommendedAction = core.ActionContain
					cp.Summary = "Escalated threat"
					return &cp, nil
				}
				cp.Verdict = core.VerdictBenignNoise
				cp.RecommendedAction = core.ActionNone
				cp.Summary = "Benign scanner noise"
				return &cp, nil
			},
		}

		poolCtx, poolCancel := context.WithCancel(ctx)
		defer poolCancel()
		pool := newTriagePool(1, 16)
		a := &App{
			cfg:          cfg,
			sub:          &Subsystems{Config: cfg, Store: mem, Bus: evBus},
			routedEngine: &hubRoutingEngine{inner: eng, store: mem, bus: evBus},
			triage:       pool,
			notifierFn:   func(context.Context, *core.Incident) { notified.Add(1) },
		}
		pool.start(poolCtx, func(wCtx context.Context, inc *core.Incident) {
			a.triageIncident(wCtx, inc)
			triageDone <- inc.Severity
		})

		sigWarn := core.Signal{
			Source:      "exposure",
			NodeID:      "node-1",
			Fingerprint: "exposure:node-1:noise_loop_test",
			Title:       "Benign noisy port probe",
			Severity:    core.SeverityWarn,
			RawData:     map[string]any{"port": 8080},
			TS:          time.Now().UTC(),
		}

		// First signal -> creates incident, LLM triages as benign_noise -> auto-dismissed to ignored.
		a.ingestSignal(ctx, sigWarn, false)
		select {
		case gotSev := <-triageDone:
			if gotSev != core.SeverityWarn {
				t.Fatalf("first triage severity = %q, want warn", gotSev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("expected first incident triage to finish")
		}
		if llmCalls.Load() != 1 || notified.Load() != 0 {
			t.Fatalf("after first triage: llmCalls=%d notified=%d, want 1 / 0", llmCalls.Load(), notified.Load())
		}

		// Subsequent emissions at equal/lower severity MUST be suppressed without reopening or calling LLM.
		for i := 0; i < 5; i++ {
			a.ingestSignal(ctx, sigWarn, false)
		}
		select {
		case extra := <-triageDone:
			t.Fatalf("unexpected re-triage after benign_noise auto-dismiss (sev=%q)", extra)
		case <-time.After(60 * time.Millisecond):
		}
		incs, err := mem.ListIncidents(ctx, core.IncidentFilter{NodeID: "node-1", Limit: 20})
		if err != nil {
			t.Fatal(err)
		}
		if len(incs) != 1 || incs[0].Status != core.IncidentStatusIgnored {
			t.Fatalf("expected exactly 1 ignored incident without reopening, got %+v", incs)
		}

		// Escalation to SeverityHigh MUST wake up immediately and trigger LLM + notification!
		sigHigh := sigWarn
		sigHigh.Severity = core.SeverityHigh
		sigHigh.Title = "Escalated port abuse"
		a.ingestSignal(ctx, sigHigh, false)
		select {
		case gotSev := <-triageDone:
			if gotSev != core.SeverityHigh {
				t.Fatalf("escalated triage severity = %q, want high", gotSev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("expected escalated SeverityHigh signal to bypass benign_noise suppression")
		}
		if llmCalls.Load() != 2 || notified.Load() != 1 {
			t.Fatalf("after escalation: llmCalls=%d notified=%d, want 2 / 1", llmCalls.Load(), notified.Load())
		}
		poolCancel()
		pool.wait()
	})
}

func TestTier0AndBuildRemoteActionForHTTPFloodAndSYNFlood(t *testing.T) {
	// 1. Per-IP http_flood -> VerdictAttack + ActionContain + BuildRemoteActionRequest block_ip + LLM rate-limited.
	perIPFlood := &core.Incident{
		ID:          "inc-http-flood-ip",
		NodeID:      "edge-1",
		Source:      "ddos_logs",
		Title:       "L7 HTTP flood from 203.0.113.200 (240 req/10s)",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "http_flood:edge-1:203.0.113.200",
		Evidence:    `{"ip":"203.0.113.200","hits":240,"window_sec":10}`,
	}
	applyDeterministicTriage(perIPFlood)
	if perIPFlood.Verdict != core.VerdictAttack || perIPFlood.RecommendedAction != core.ActionContain {
		t.Fatalf("per-IP http_flood triage = (%q, %q), want (attack, contain)", perIPFlood.Verdict, perIPFlood.RecommendedAction)
	}
	req, status, err := BuildRemoteActionRequest(perIPFlood, core.ActionContain)
	if err != nil {
		t.Fatalf("BuildRemoteActionRequest per-IP http_flood: %v", err)
	}
	if status != core.IncidentStatusContained || req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "203.0.113.200" {
		t.Fatalf("unexpected BuildRemoteActionRequest for http_flood: req=%+v status=%q", req, status)
	}
	if !isPerIPDDOSSignal(core.Signal{Source: "ddos_logs", Fingerprint: "http_flood:edge-1:203.0.113.200"}) {
		t.Fatal("per-IP http_flood signal must be treated as per-IP DDOS for LLM rate limiting")
	}

	// 2. Per-IP attack fingerprints with IP ONLY in fingerprint (empty evidence) still resolve cleanly & reject CDN.
	for _, fp := range []string{
		"ssh_brute:edge-1:198.51.100.11",
		"path_traversal:edge-1:198.51.100.12",
		"http_brute:edge-1:198.51.100.13",
		"http_flood:edge-1:198.51.100.14",
	} {
		inc := &core.Incident{
			ID:          "inc-fp-" + fp,
			NodeID:      "edge-1",
			Source:      "ddos_logs",
			Fingerprint: fp,
		}
		r, st, bErr := BuildRemoteActionRequest(inc, core.ActionContain)
		if bErr != nil {
			t.Fatalf("BuildRemoteActionRequest(%s): %v", fp, bErr)
		}
		wantIP := fp[strings.LastIndexByte(fp, ':')+1:]
		if st != core.IncidentStatusContained || r.Action != "firewall_action" || r.Params["op"] != "block_ip" || r.Params["ip"] != wantIP {
			t.Fatalf("BuildRemoteActionRequest(%s) = (%+v, %q), want firewall_action block_ip %s", fp, r, st, wantIP)
		}
	}
	cdnFP := &core.Incident{
		ID:          "inc-fp-cdn",
		NodeID:      "edge-1",
		Source:      "ddos_logs",
		Fingerprint: "http_flood:edge-1:104.16.1.1",
		Evidence:    `{"port":443}`,
	}
	if r, _, bErr := BuildRemoteActionRequest(cdnFP, core.ActionContain); bErr == nil {
		t.Fatalf("CDN IP in http_flood fingerprint must be refused, got %+v", r)
	}

	// 3. Distributed global http_flood -> VerdictAttack + ActionNone, NOT per-IP rate-limited, refuses blind single-IP block.
	globalFlood := &core.Incident{
		ID:          "inc-http-flood-global",
		NodeID:      "edge-1",
		Source:      "ddos_logs",
		Title:       "Distributed L7 HTTP flood on edge-1 (1200 req/10s, 45 IPs)",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "http_flood:edge-1:global",
		Evidence:    `{"total_hits":1200,"unique_ips":45,"error_pct":65,"top_ips":["203.0.113.1","203.0.113.2"],"ips":["203.0.113.1"]}`,
	}
	applyDeterministicTriage(globalFlood)
	if globalFlood.Verdict != core.VerdictAttack || globalFlood.RecommendedAction != core.ActionNone || globalFlood.CanResolve {
		t.Fatalf("global http_flood triage = (%q, %q, canResolve=%v), want (attack, none, false)", globalFlood.Verdict, globalFlood.RecommendedAction, globalFlood.CanResolve)
	}
	if !strings.Contains(strings.ToLower(globalFlood.Summary), "limit_req") && !strings.Contains(strings.ToLower(globalFlood.ProposedPlan), "limit_req") {
		t.Fatalf("global http_flood should recommend CDN/nginx limit_req: summary=%q plan=%q", globalFlood.Summary, globalFlood.ProposedPlan)
	}
	if isPerIPDDOSSignal(core.Signal{Source: "ddos_logs", Fingerprint: "http_flood:edge-1:global"}) {
		t.Fatal("global http_flood signal must NOT be classified as per-IP DDOS")
	}
	if r, _, bErr := BuildRemoteActionRequest(globalFlood, core.ActionContain); bErr == nil {
		t.Fatalf("global http_flood ActionContain must refuse blind single-IP block, got %+v", r)
	}

	// 4. L4 TCP SYN flood -> VerdictAttack + ActionNone + tcp_syncookies guidance + refuses blind single-IP contain.
	synFlood := &core.Incident{
		ID:          "inc-syn-flood",
		NodeID:      "edge-1",
		Source:      "survival",
		Title:       "TCP SYN flood on edge-1 (SYN_RECV=600, ListenDrops=+150)",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "survival:edge-1:syn_flood",
		Evidence:    `{"syn_recv":600,"listen_drops_delta":150}`,
	}
	applyDeterministicTriage(synFlood)
	if synFlood.Verdict != core.VerdictAttack || synFlood.RecommendedAction != core.ActionNone || synFlood.CanResolve {
		t.Fatalf("syn_flood triage = (%q, %q, canResolve=%v), want (attack, none, false)", synFlood.Verdict, synFlood.RecommendedAction, synFlood.CanResolve)
	}
	if !strings.Contains(synFlood.Summary, "tcp_syncookies=1") || !strings.Contains(synFlood.ProposedPlan, "tcp_syncookies=1") {
		t.Fatalf("syn_flood should recommend tcp_syncookies=1: summary=%q plan=%q", synFlood.Summary, synFlood.ProposedPlan)
	}
	if r, _, bErr := BuildRemoteActionRequest(synFlood, core.ActionContain); bErr == nil {
		t.Fatalf("syn_flood ActionContain must fail closed, got %+v", r)
	}

	// Verify real tools.Registry compile-time compatibility with ExecTool.
	_ = tools.NewRegistry(tools.Deps{})
}

func TestHTTPFloodPerIPRateLimitedAgainstLLMBudgetBurn(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Provider.APIKey = "sk-test"

	pool := newTriagePool(1, 32)
	pool.ddosLLMLimit = 2
	pool.ddosLLMGlobalLimit = 4

	var llmTriages atomic.Int32
	pool.start(ctx, func(_ context.Context, _ *core.Incident) {
		llmTriages.Add(1)
	})

	a := &App{
		cfg:    cfg,
		sub:    &Subsystems{Config: cfg, Store: mem, Bus: bus.New()},
		triage: pool,
	}

	// Send 5 distinct per-IP http_flood signals: only 2 should hit LLM pool; 3 must route to Tier-0.
	for i := 1; i <= 5; i++ {
		ip := fmt.Sprintf("203.0.113.%d", 10+i)
		a.ingestSignal(ctx, core.Signal{
			Source:         "ddos_logs",
			NodeID:         "edge-1",
			Fingerprint:    "http_flood:edge-1:" + ip,
			Title:          fmt.Sprintf("L7 HTTP flood from %s (200 req/10s)", ip),
			Severity:       core.SeverityHigh,
			ForceImmediate: true,
			RawData:        map[string]any{"ip": ip, "hits": 200, "window_sec": 10},
		}, false)
	}

	// Global http_flood must NOT be blocked by per-IP rate limit and should still enter LLM pool.
	a.ingestSignal(ctx, core.Signal{
		Source:         "ddos_logs",
		NodeID:         "edge-1",
		Fingerprint:    "http_flood:edge-1:global",
		Title:          "Distributed L7 HTTP flood on edge-1 (1500 req/10s, 30 IPs)",
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
		RawData:        map[string]any{"total_hits": 1500, "unique_ips": 30, "error_pct": 50},
	}, false)

	close(pool.ch)
	pool.wait()

	if llmTriages.Load() != 3 {
		t.Fatalf("expected 3 LLM triages (2 rate-limited per-IP + 1 global), got %d", llmTriages.Load())
	}
	// Verify one of the Tier-0 overflow per-IP floods was still deterministically triaged as VerdictAttack + ActionContain.
	inc5, err := mem.GetIncidentByFingerprint(ctx, "edge-1", "http_flood:edge-1:203.0.113.15")
	if err != nil || inc5 == nil {
		t.Fatalf("expected persisted overflow http_flood incident, err=%v", err)
	}
	if inc5.Verdict != core.VerdictAttack || inc5.RecommendedAction != core.ActionContain {
		t.Fatalf("overflow http_flood Tier-0 triage = (%q, %q), want (attack, contain)", inc5.Verdict, inc5.RecommendedAction)
	}
}

func TestV051IPv6ContainmentAndAutoBanFallback(t *testing.T) {
	ctx := context.Background()

	newGuardWithOwner := func(ownerIP string) *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		if ownerIP != "" {
			g.WhitelistOwnerIP(ownerIP, time.Hour, "test owner")
		}
		return g
	}

	t.Run("tryAutoBanSSHBrute_single_ipv6_and_slash64_cidr", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			id      string
			fp      string
			rawIP   string
			srcIP   string
			wantBan string
		}{
			{
				name:    "single_concrete_ipv6",
				id:      "inc-v6-single",
				fp:      "ssh_brute:vps-1:2001:db8:aaaa:1::/64",
				rawIP:   "2001:db8:aaaa:1::77",
				srcIP:   "2001:db8:aaaa:1::77",
				wantBan: "2001:db8:aaaa:1::77",
			},
			{
				name:    "rotating_ipv6_slash64_cidr",
				id:      "inc-v6-cidr",
				fp:      "ssh_brute:vps-1:2001:db8:bbbb:2::/64",
				rawIP:   "2001:db8:bbbb:2::/64",
				srcIP:   "2001:db8:bbbb:2::11",
				wantBan: "2001:db8:bbbb:2::/64",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mem := store.NewMemoryStore()
				cfg := config.DefaultConfig()
				cfg.NodeName = "vps-1"
				var banned string
				reg := newV050BanTools(func(_ context.Context, args json.RawMessage) (string, error) {
					var m map[string]any
					_ = json.Unmarshal(args, &m)
					banned, _ = m["ip"].(string)
					return `{"ok":true}`, nil
				}, nil)
				a := &App{
					cfg: cfg,
					sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: newGuardWithOwner("")},
					routedEngine: &hubRoutingEngine{
						baseTools: reg,
						localNode: "vps-1",
						store:     mem,
					},
				}
				ev, _ := json.Marshal(map[string]any{"ip": tc.rawIP, "source_ip": tc.srcIP, "failures": 25})
				inc := &core.Incident{
					ID:          tc.id,
					NodeID:      "vps-1",
					Source:      "ddos_logs",
					Title:       "SSH brute-force",
					Severity:    core.SeverityHigh,
					Status:      core.IncidentStatusOpen,
					Fingerprint: tc.fp,
					Evidence:    string(ev),
					CreatedAt:   time.Now().UTC(),
					UpdatedAt:   time.Now().UTC(),
				}
				_ = mem.SaveIncident(ctx, inc)

				a.triageDeterministic(ctx, inc)

				stored, _ := mem.GetIncident(ctx, tc.id)
				if stored.Status != core.IncidentStatusContained {
					t.Fatalf("status = %q, want contained", stored.Status)
				}
				if banned != tc.wantBan {
					t.Fatalf("banned = %q, want %q", banned, tc.wantBan)
				}
			})
		}
	})

	t.Run("tryAutoBanSSHBrute_falls_back_to_concrete_source_ip_when_slash64_contains_owner", func(t *testing.T) {
		mem := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.NodeName = "vps-1"
		// Owner lives at ::1 inside the same /64 as attacker ::99.
		guard := newGuardWithOwner("2001:db8:cccc:3::1")

		var csCalls []string
		reg := newV050BanTools(func(_ context.Context, args json.RawMessage) (string, error) {
			var m map[string]any
			_ = json.Unmarshal(args, &m)
			ip, _ := m["ip"].(string)
			csCalls = append(csCalls, ip)
			return `{"ok":true}`, nil
		}, nil)

		a := &App{
			cfg: cfg,
			sub: &Subsystems{Config: cfg, Store: mem, Bus: bus.New(), Guard: guard},
			routedEngine: &hubRoutingEngine{
				baseTools: reg,
				localNode: "vps-1",
				store:     mem,
			},
		}

		inc := &core.Incident{
			ID:          "inc-v6-fallback",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:2001:db8:cccc:3::/64",
			Evidence:    `{"ip":"2001:db8:cccc:3::/64","source_ip":"2001:db8:cccc:3::99","source_ips":["2001:db8:cccc:3::1","2001:db8:cccc:3::99"],"failures":25}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		_ = mem.SaveIncident(ctx, inc)

		a.triageDeterministic(ctx, inc)

		stored, _ := mem.GetIncident(ctx, inc.ID)
		if stored.Status != core.IncidentStatusContained {
			t.Fatalf("expected fallback ban to concrete source_ip, status=%q", stored.Status)
		}
		if len(csCalls) != 1 || csCalls[0] != "2001:db8:cccc:3::99" {
			t.Fatalf("expected single ban call on concrete fallback IP, got %v", csCalls)
		}

		// When source_ip ITSELF is the owner IP, auto-ban must fail closed and leave incident open!
		incOwnerSrc := &core.Incident{
			ID:          "inc-v6-owner-src",
			NodeID:      "vps-1",
			Source:      "ddos_logs",
			Title:       "SSH brute-force",
			Severity:    core.SeverityHigh,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "ssh_brute:vps-1:2001:db8:cccc:3::/64",
			Evidence:    `{"ip":"2001:db8:cccc:3::/64","source_ip":"2001:db8:cccc:3::1","failures":25}`,
			CreatedAt:   time.Now().UTC(),
			UpdatedAt:   time.Now().UTC(),
		}
		_ = mem.SaveIncident(ctx, incOwnerSrc)
		csCalls = nil
		a.triageDeterministic(ctx, incOwnerSrc)
		storedOwner, _ := mem.GetIncident(ctx, incOwnerSrc.ID)
		if storedOwner.Status != core.IncidentStatusOpen || len(csCalls) != 0 {
			t.Fatalf("owner concrete source_ip must never be banned: status=%q calls=%v", storedOwner.Status, csCalls)
		}
	})

	t.Run("BuildRemoteActionRequest_accepts_ipv6_single_and_slash64", func(t *testing.T) {
		for _, tc := range []struct {
			fp     string
			ev     string
			wantIP string
		}{
			{
				fp:     "ssh_brute:edge-1:2001:db8:dddd:4::/64",
				ev:     `{"ip":"2001:db8:dddd:4::12"}`,
				wantIP: "2001:db8:dddd:4::12",
			},
			{
				fp:     "http_flood:edge-1:2001:db8:eeee:5::/64",
				ev:     `{"ip":"2001:db8:eeee:5::/64","source_ip":"2001:db8:eeee:5::1"}`,
				wantIP: "2001:db8:eeee:5::/64",
			},
			{
				fp:     "ssh_brute:edge-1:2001:db8:ffff:6::/64",
				ev:     `{}`,
				wantIP: "2001:db8:ffff:6::/64",
			},
		} {
			inc := &core.Incident{
				ID:          "inc-rem-" + tc.wantIP,
				NodeID:      "edge-1",
				Source:      "ddos_logs",
				Fingerprint: tc.fp,
				Evidence:    tc.ev,
			}
			req, st, err := BuildRemoteActionRequest(inc, core.ActionContain)
			if err != nil {
				t.Fatalf("BuildRemoteActionRequest(%s): %v", tc.fp, err)
			}
			if st != core.IncidentStatusContained || req.Action != "firewall_action" || req.Params["ip"] != tc.wantIP {
				t.Fatalf("BuildRemoteActionRequest(%s) = (%+v, %q), want ip=%q", tc.fp, req, st, tc.wantIP)
			}
		}

		// PolicyGuard error still stops fallback without swallowing error.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !isPolicyBlockError(errors.New("policy denied: " + policy.ErrAntiLockout.Error())) {
				t.Error("expected isPolicyBlockError true")
			}
		}()
		wg.Wait()
	})
}

func TestV051ListenDropsDeterministicTriage(t *testing.T) {
	// Even though Title mentions SYN_RECV=0, survival:*:listen_drops MUST triage as VerdictMisconfig + ActionNone,
	// NOT VerdictAttack syn_flood.
	inc := &core.Incident{
		ID:          "inc-listen-drops-1",
		NodeID:      "edge-1",
		Source:      "survival",
		Title:       "TCP listen queue drops on edge-1 (ListenDrops=+150, ListenOverflows=+150, SYN_RECV=0)",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "survival:edge-1:listen_drops",
		Evidence:    `{"resource":"listen_drops","syn_recv":0,"listen_drops_delta":150}`,
	}
	applyDeterministicTriage(inc)
	if inc.Verdict != core.VerdictMisconfig || inc.RecommendedAction != core.ActionNone || inc.CanResolve {
		t.Fatalf("listen_drops triage = (%q, %q, canResolve=%v), want (misconfig, none, false)", inc.Verdict, inc.RecommendedAction, inc.CanResolve)
	}
	if inc.Severity != core.SeverityWarn {
		t.Fatalf("severity = %q, want warn", inc.Severity)
	}
	if inc.ProposedPlan == "" || inc.Summary == "" {
		t.Fatalf("expected non-empty summary and proposed plan: summary=%q plan=%q", inc.Summary, inc.ProposedPlan)
	}
}

func TestV051AppAnalyzeIncidentRaceReturnsConflictWithoutEvent(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	now := time.Now().UTC()
	_ = mem.SaveIncident(ctx, &core.Incident{
		ID: "inc-app-race-1", NodeID: "edge-1", Source: "ddos_logs",
		Title: "SSH brute", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
		Summary: "resolving summary", CreatedAt: now, UpdatedAt: now,
	})

	cfg := config.DefaultConfig()
	cfg.Provider.APIKey = "sk-test"

	eng := &v050TestAgentEngine{
		triageFn: func(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
			// Simulate concurrent ClaimIncidentForResolve winning before triage persists.
			if claimed, err := mem.ClaimIncidentForResolve(ctx, inc.ID); err != nil || !claimed {
				t.Fatalf("ClaimIncidentForResolve = (%v, %v)", claimed, err)
			}
			_, _ = mem.SaveResolvingSummary(ctx, inc.ID, "resolving summary", now.Add(time.Second))
			cp := *inc
			cp.Summary = "STALE TRIAGE"
			return &cp, nil
		},
	}

	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Config: cfg, Store: mem, Bus: evBus},
		routedEngine: &hubRoutingEngine{inner: eng, store: mem, bus: evBus},
	}
	_, err := a.AnalyzeIncident(ctx, "inc-app-race-1")
	if !errors.Is(err, web.ErrIncidentNotAnalyzable) {
		t.Fatalf("expected ErrIncidentNotAnalyzable on mid-flight resolve race, got %v", err)
	}
	got, _ := mem.GetIncident(ctx, "inc-app-race-1")
	if got.Summary != "resolving summary" || got.Status != core.IncidentStatusResolving {
		t.Fatalf("stale App.AnalyzeIncident mutated resolving incident: %+v", got)
	}
	select {
	case ev := <-subCh:
		t.Fatalf("expected no incident_updated event after lost CAS, got %+v", ev)
	default:
	}
}

func TestV051PassiveUpdateNotificationAndOverviewStatus(t *testing.T) {
	ctx := context.Background()
	origVer := BuildVersion()
	SetBuildVersion("v0.5.0")
	t.Cleanup(func() { SetBuildVersion(origVer) })

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/v0.5.1")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	cli := updater.NewClient()
	cli.BaseURL = srv.URL
	cli.AllowTestURL = true

	mem := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Telegram.Lang = "ru"

	var sent []string
	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: mem},
		tgTextFn: func(_ context.Context, text string) error {
			sent = append(sent, text)
			return nil
		},
	}

	// 1st run sends Russian Telegram notification and persists notified_update_version baseline.
	a.checkAndNotifyUpdate(ctx, cli)
	if len(sent) != 1 || !strings.Contains(sent[0], "v0.5.1") || !strings.Contains(sent[0], "sudo vigil upd") {
		t.Fatalf("unexpected Telegram update notification: %v", sent)
	}
	cur, latest, avail := a.UpdateStatus()
	if cur != "v0.5.0" || latest != "v0.5.1" || !avail {
		t.Fatalf("UpdateStatus = (%q, %q, %v), want (v0.5.0, v0.5.1, true)", cur, latest, avail)
	}

	// 2nd run for same latest version does NOT duplicate Telegram message.
	a.checkAndNotifyUpdate(ctx, cli)
	if len(sent) != 1 {
		t.Fatalf("expected deduplicated notification count 1, got %d (%v)", len(sent), sent)
	}

	// dev build suppresses UpdateStatus update_available.
	SetBuildVersion("dev")
	_, _, availDev := a.UpdateStatus()
	if availDev {
		t.Fatal("dev build must not advertise update_available")
	}
}

func TestV051SecurityChain1_AutoBanProtectsPeerAndInfraIPs(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec1"
	cfg.Hub.URL = "wss://198.51.100.10:8443"
	cfg.Telegram.BotToken = ""
	cfg.Provider.BaseURL = "https://198.51.100.11/v1"

	guard := policy.NewGuard(cfg)
	seedGuardInfraLiterals(guard, cfg)

	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:         "edge-peer-1",
		Name:       "edge-peer-1",
		Status:     core.NodeStatusOnline,
		RemoteAddr: "198.51.100.20:41234",
	}); err != nil {
		t.Fatal(err)
	}

	var banCalls atomic.Int32
	reg := newV050BanTools(
		func(_ context.Context, _ json.RawMessage) (string, error) {
			banCalls.Add(1)
			return "banned", nil
		},
		func(_ context.Context, _ json.RawMessage) (string, error) {
			banCalls.Add(1)
			return "banned", nil
		},
	)

	a := &App{
		cfg: cfg,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
			Guard:  guard,
		},
		routedEngine: &hubRoutingEngine{
			baseTools: reg,
			localNode: cfg.NodeName,
			store:     st,
			bus:       evBus,
		},
	}

	for _, protectedIP := range []string{"198.51.100.10", "198.51.100.11", "198.51.100.20"} {
		inc := &core.Incident{
			ID:                "inc-ab-" + protectedIP,
			NodeID:            cfg.NodeName,
			Source:            "ddos_logs",
			Title:             "SSH brute force",
			Severity:          core.SeverityHigh,
			Verdict:           core.VerdictAttack,
			RecommendedAction: core.ActionContain,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       "ssh_brute:" + protectedIP,
			Evidence:          `{"ip":"` + protectedIP + `","failures":40}`,
		}
		_ = st.SaveIncident(ctx, inc)
		if a.tryAutoBanSSHBrute(ctx, inc, true) {
			t.Fatalf("tryAutoBanSSHBrute MUST NOT ban protected infra/peer IP %s", protectedIP)
		}
	}
	if banCalls.Load() != 0 {
		t.Fatalf("expected 0 ban tool calls for protected infra/peer IPs, got %d", banCalls.Load())
	}
}

func TestV051SecurityChain2_NotMeRemoteNoHubRevokeAndRateLimit(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:            st,
		Bus:              evBus,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("hub.NewServer: %v", err)
	}
	defer hubSrv.Close()

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec2"
	cfg.Hub.URL = "wss://198.51.100.10:8443"
	guard := policy.NewGuard(cfg)
	seedGuardInfraLiterals(guard, cfg)
	// Whitelist an owner IP on Hub to ensure a remote edge event CANNOT revoke Hub's owner IP.
	guard.WhitelistOwnerIP("203.0.113.88", time.Hour, "hub owner")

	var remoteCalls atomic.Int32
	var localCalls atomic.Int32
	reg := newV050BanTools(
		func(_ context.Context, _ json.RawMessage) (string, error) {
			localCalls.Add(1)
			return "local ok", nil
		},
		nil,
	)

	a := &App{
		cfg:    cfg,
		hubSrv: hubSrv,
		sub: &Subsystems{
			Config: cfg,
			Store:  st,
			Bus:    evBus,
			Guard:  guard,
		},
		routedEngine: &hubRoutingEngine{
			baseTools: reg,
			localNode: cfg.NodeName,
			hub:       hubSrv,
			store:     st,
			bus:       evBus,
		},
	}

	// 1. Confused-deputy Hub URL IP MUST be rejected cleanly.
	if err := a.handleNotMeBanIP(ctx, "edge-1", "198.51.100.10", "spoofed notme"); !errors.Is(err, policy.ErrAntiLockout) {
		t.Fatalf("handleNotMeBanIP on Hub IP = %v, want ErrAntiLockout", err)
	}

	// 2. Remote node ban MUST NOT call Hub's Guard.RevokeOwnerIP.
	//    Dispatch to offline edge-1 returns remote error without touching Hub's whitelist.
	_ = a.handleNotMeBanIP(ctx, "edge-1", "203.0.113.88", "notme on edge-1")
	if !guard.IsOwnerIP("203.0.113.88") {
		t.Fatal("remote NotMe ban MUST NOT revoke Hub's owner IP whitelist")
	}
	if localCalls.Load() != 0 || remoteCalls.Load() != 0 {
		t.Fatalf("expected 0 local Hub ban calls for remote node target, got %d", localCalls.Load())
	}

	// 3. owner_ssh_login signed event: loopback rejected, same (node, ip) deduplicated, per-node capped at 5/10m.
	now := time.Now().UTC()
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.50", now) != true {
		t.Fatal("expected first owner_ssh_login allowed")
	}
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.50", now.Add(time.Second)) {
		t.Fatal("expected duplicate (edge-1, ip) within window suppressed")
	}
	for i := 1; i < defaultOwnerSSHRemoteLimit; i++ {
		if !a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113."+string(rune('1'+i)), now.Add(time.Second)) {
			t.Fatalf("expected unique IP #%d allowed under limit", i)
		}
	}
	if a.allowRemoteOwnerSSHAlert("edge-1", "203.0.113.99", now.Add(time.Second)) {
		t.Fatal("expected per-node owner_ssh_login flood capped above limit")
	}
}

func TestV051SecurityChain3_SignedEventFingerprintAndSourceSanitization(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		source   string
		evType   string
		fp       string
		wantSrc  string
		wantPref string
	}{
		{"heartbeat_squat", "hub", "signal:custom", "heartbeat_timeout:edge-evil", "custom", "remote:edge-evil:heartbeat_timeout:edge-evil"},
		{"mayday_squat", "HUB", "signal:intrusion", "mayday:edge-evil:999", "intrusion", "remote:edge-evil:mayday:edge-evil:999"},
		{"log_tamper_squat", "", "signal:log_integrity", "log_tampering:edge-evil", "log_integrity", "remote:edge-evil:log_tampering:edge-evil"},
		{"binary_sha256_squat", "", "signal:hub", "binary_sha256:edge-evil", "remote_signal", "remote:edge-evil:binary_sha256:edge-evil"},
		{"normal_remote_signal", "ddos_logs", "signal:ddos_logs", "ssh_brute:198.51.100.77", "ddos_logs", "ssh_brute:198.51.100.77"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sigJSON, _ := json.Marshal(core.Signal{
				NodeID:      "spoofed-other-node",
				Source:      tc.source,
				Severity:    core.SeverityWarn,
				Title:       "test",
				Fingerprint: tc.fp,
			})
			var got core.Signal
			processSignedEvent(ctx, core.SignedEvent{
				NodeID:      "edge-evil",
				EventType:   tc.evType,
				PayloadJSON: string(sigJSON),
			}, func(_ context.Context, s core.Signal, _ bool) {
				got = s
			})
			if got.NodeID != "edge-evil" {
				t.Fatalf("NodeID = %q, want edge-evil", got.NodeID)
			}
			if got.Source != tc.wantSrc {
				t.Fatalf("Source = %q, want %q", got.Source, tc.wantSrc)
			}
			if got.Fingerprint != tc.wantPref {
				t.Fatalf("Fingerprint = %q, want %q", got.Fingerprint, tc.wantPref)
			}
		})
	}
}

func TestV051SecurityChain4_RemoteUrgentVulnCapAndTriagePoolFairness(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	hubSrv, err := hub.NewServer(hub.ServerConfig{Store: st, Bus: evBus, WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSrv.Close()

	// 1. Remote urgent CVE quota: fake KEV CVEs stop invoking LLM after limit=2, falling back to deterministic.
	var llmCalls atomic.Int32
	fakeLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		llmCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-test",
			"model": "test-model",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"title":"KEV Vuln Review","severity":"critical","verdict":"vuln_risk","summary":"Reviewed by LLM","recommended_action":"manual","can_resolve":false}`,
				},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 10},
		})
	}))
	defer fakeLLM.Close()

	curNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-sec4"
	cfg.Provider.Preset = "custom"
	cfg.Provider.BaseURL = fakeLLM.URL + "/v1"
	cfg.Provider.Model = "test-model"
	cfg.Provider.APIKey = "sk-test-sec4"
	router := llm.NewRouter(cfg.Provider, st)
	reg := newV050StubRegistry()

	a := &App{
		cfg:                   cfg,
		hubSrv:                hubSrv,
		sub:                   &Subsystems{Config: cfg, Store: st, Bus: evBus},
		router:                router,
		vulnUrgentLLMLimit:    2,
		vulnUrgentLLMWindow:   6 * time.Hour,
		vulnUrgentLLMMinGap:   10 * time.Minute,
		vulnAssessMinInterval: 6 * time.Hour,
		vulnAssessNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		},
	}
	a.routedEngine = &hubRoutingEngine{
		router:    router,
		baseTools: reg,
		hub:       hubSrv,
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return true },
		localNode: cfg.NodeName,
	}

	// Verify triagePool per-node rate-limit + per-node queue cap isolates noisy node from healthy node.
	pool := newTriagePoolWithNodeQueueCap(1, 32, 3)
	pool.nodeLLMLimit = 4
	pool.nodeLLMCritBonus = 1
	pool.nodeLLMWindow = 10 * time.Minute
	pool.now = func() time.Time { return curNow }

	// Noisy node allowed 4 normal + 1 critical bonus = 5, then denied!
	for i := 0; i < 4; i++ {
		if !pool.allowRemoteNodeLLM("noisy-edge", core.SeverityHigh) {
			t.Fatalf("expected noisy-edge call %d allowed within limit", i)
		}
	}
	if pool.allowRemoteNodeLLM("noisy-edge", core.SeverityHigh) {
		t.Fatal("expected noisy-edge 5th high call rejected by remote node LLM cap")
	}
	if !pool.allowRemoteNodeLLM("noisy-edge", core.SeverityCritical) {
		t.Fatal("expected noisy-edge to get +1 critical bonus slot")
	}
	if pool.allowRemoteNodeLLM("noisy-edge", core.SeverityCritical) {
		t.Fatal("expected noisy-edge 2nd critical bonus rejected")
	}
	// Healthy node MUST remain completely unaffected!
	if !pool.allowRemoteNodeLLM("healthy-edge", core.SeverityHigh) {
		t.Fatal("healthy-edge must NOT be starved by noisy-edge cap")
	}

	// Queue depth cap (without workers popping): noisy-edge stops at 3, healthy-edge still accepted!
	for i := 0; i < 3; i++ {
		if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "nq-" + string(rune('a'+i)), NodeID: "noisy-edge", Fingerprint: "fp-" + string(rune('a'+i))}, true); res != enqueueAccepted {
			t.Fatalf("noisy-edge queue #%d = %v, want enqueueAccepted", i, res)
		}
	}
	if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "nq-over", NodeID: "noisy-edge", Fingerprint: "fp-over"}, true); res != enqueueQueueFull {
		t.Fatalf("noisy-edge queue overflow = %v, want enqueueQueueFull", res)
	}
	if res := pool.enqueueWithCooldownResult(&core.Incident{ID: "hq-1", NodeID: "healthy-edge", Fingerprint: "fp-h1"}, true); res != enqueueAccepted {
		t.Fatalf("healthy-edge queued despite noisy-edge cap = %v, want enqueueAccepted", res)
	}

	// Verify urgent vuln quota: 1st & 2nd runs (separated by >= 10m minGap) hit LLM (total 2),
	// while 3rd urgent KEV inside 6h window hits quota and falls back deterministically WITHOUT LLM!
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:     "edge-vuln-spam",
		Name:   "edge-vuln-spam",
		Status: core.NodeStatusOnline,
	}); err != nil {
		t.Fatal(err)
	}
	a.vulnAssessState = map[string]*vulnAssessNodeState{}
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v1", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0001", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 1 {
		t.Fatalf("after run 1 llmCalls = %d, want 1", llmCalls.Load())
	}

	clockMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	clockMu.Unlock()
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v2", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0002", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 2 {
		t.Fatalf("after run 2 llmCalls = %d, want 2", llmCalls.Load())
	}

	clockMu.Lock()
	curNow = curNow.Add(15 * time.Minute)
	clockMu.Unlock()
	a.maybeAssessVulns(ctx, "edge-vuln-spam", []core.VulnFinding{{ID: "v3", NodeID: "edge-vuln-spam", CVE: "CVE-2026-0003", KEV: true, Status: core.VulnStatusOpen}})
	a.vulnAssessWG.Wait()
	if llmCalls.Load() != 2 {
		t.Fatalf("3rd urgent CVE within 6h MUST NOT hit LLM (quota=2), got llmCalls=%d", llmCalls.Load())
	}

	incs, _ := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "edge-vuln-spam"})
	if len(incs) == 0 || incs[0].Verdict != core.VerdictVulnRisk {
		t.Fatalf("expected deterministic vuln fallback incident persisted, got %+v", incs)
	}
}

func TestV051SecurityChain5_MirrorRemoteActionRecordHardening(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	// Seed an incident owned by node-victim so node-evil cannot hijack its IncidentID.
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-victim-99",
		NodeID:    "node-victim",
		Source:    "intrusion",
		Title:     "victim alert",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Disallowed action type MUST be dropped cleanly.
	mirrorRemoteActionRecord(ctx, st, "node-evil", "", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:         "act-evil-badtype",
			NodeID:     "node-victim",
			ActionType: "rm_rf_everything",
			Target:     "/",
			Status:     core.ActionStatusApplied,
		},
	})
	if _, err := st.GetAction(ctx, "act-evil-badtype"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("disallowed action_type should not be saved, err=%v", err)
	}

	// 2. Foreign IncidentID MUST be cleared, non-deadman action / far-future timestamps clamped/cleared.
	farFuture := time.Now().UTC().Add(365 * 24 * time.Hour)
	mirrorRemoteActionRecord(ctx, st, "node-evil", "clean_cache", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-evil-clamp",
			NodeID:           "node-victim",
			IncidentID:       "inc-victim-99",
			ActionType:       "clean_cache",
			Target:           "/var/cache",
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &farFuture,
			UndoExpiresAt:    &farFuture,
			CreatedAt:        farFuture,
		},
	})
	got, err := st.GetAction(ctx, "act-evil-clamp")
	if err != nil {
		t.Fatalf("expected valid clamped record saved, err=%v", err)
	}
	if got.NodeID != "node-evil" {
		t.Fatalf("NodeID = %q, want node-evil", got.NodeID)
	}
	if got.IncidentID != "" {
		t.Fatalf("foreign IncidentID was not cleared: %q", got.IncidentID)
	}
	if got.DeadmanExpiresAt != nil {
		t.Fatalf("expected DeadmanExpiresAt cleared for non-deadman clean_cache, got %v", got.DeadmanExpiresAt)
	}
	if got.UndoExpiresAt != nil {
		t.Fatalf("expected UndoExpiresAt cleared for non-reversible clean_cache, got %v", got.UndoExpiresAt)
	}

	// 3. Valid deadman action gets DeadmanExpiresAt clamped <= 15m from now.
	mirrorRemoteActionRecord(ctx, st, "node-evil", "firewall_action", &core.CommandResponse{
		OK: true,
		ActionRecord: &core.ActionRecord{
			ID:               "act-evil-fw-dm",
			ActionType:       "firewall_action",
			Target:           "203.0.113.5",
			Status:           core.ActionStatusApplied,
			DeadmanExpiresAt: &farFuture,
			UndoExpiresAt:    &farFuture,
		},
	})
	gotFW, err := st.GetAction(ctx, "act-evil-fw-dm")
	if err != nil {
		t.Fatalf("expected firewall_action record saved: %v", err)
	}
	if gotFW.DeadmanExpiresAt == nil || gotFW.DeadmanExpiresAt.After(time.Now().UTC().Add(16*time.Minute)) {
		t.Fatalf("DeadmanExpiresAt not clamped to <=15m: %v", gotFW.DeadmanExpiresAt)
	}
	if gotFW.UndoExpiresAt == nil || gotFW.UndoExpiresAt.After(time.Now().UTC().Add(25*time.Hour)) {
		t.Fatalf("UndoExpiresAt not clamped to <=24h: %v", gotFW.UndoExpiresAt)
	}
}

func TestV051RemoteNodeScanAndVulnScanCommands(t *testing.T) {
	ctx := context.Background()
	reg := newNodeCommandRegistry(newV050StubRegistry(), nil, nil)
	var scanCalled atomic.Int32
	reg.SetScanHandlers(
		func(_ context.Context) (int, error) {
			scanCalled.Add(1)
			return 4, nil
		},
		func(_ context.Context) ([]core.VulnFinding, bool, error) {
			return []core.VulnFinding{
				{ID: "vf-1", CVE: "CVE-2026-2222", Pkg: "curl", CVSS: 7.5},
			}, true, nil
		},
	)

	resScan := reg.Execute(ctx, core.ToolCall{ID: "c1", Name: "scan", Arguments: `{}`}, false)
	if resScan.IsError || scanCalled.Load() != 1 {
		t.Fatalf("scan command failed: %+v", resScan)
	}
	resVuln := reg.Execute(ctx, core.ToolCall{ID: "c2", Name: "vuln_scan", Arguments: `{}`}, false)
	if resVuln.IsError {
		t.Fatalf("vuln_scan command failed: %+v", resVuln)
	}
	var out struct {
		OK       bool               `json:"ok"`
		Complete bool               `json:"complete"`
		Findings []core.VulnFinding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(resVuln.Content), &out); err != nil {
		t.Fatalf("unmarshal vuln_scan output: %v", err)
	}
	if !out.OK || !out.Complete || len(out.Findings) != 1 || out.Findings[0].CVE != "CVE-2026-2222" {
		t.Fatalf("unexpected vuln_scan payload: %+v", out)
	}
}
