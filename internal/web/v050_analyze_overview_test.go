package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestOverviewExposesConfiguredLLMProviderAndModel(t *testing.T) {
	t.Run("configured preset and model", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-1"
		cfg.Provider.Preset = "opencode"
		cfg.Provider.Model = "deepseek-v4.1-flash-fast"

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-1")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200 (body=%s)", rr.Code, rr.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "opencode" {
			t.Fatalf("llm_provider = %v, want opencode", payload["llm_provider"])
		}
		if payload["llm_model"] != "deepseek-v4.1-flash-fast" {
			t.Fatalf("llm_model = %v, want deepseek-v4.1-flash-fast", payload["llm_model"])
		}
	})

	t.Run("empty preset with custom base_url reports custom", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-2"
		cfg.Provider.Preset = ""
		cfg.Provider.BaseURL = "https://llm.example.internal/v1"
		cfg.Provider.Model = "my-custom-model"

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-2")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200", rr.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "custom" {
			t.Fatalf("llm_provider = %v, want custom", payload["llm_provider"])
		}
		if payload["llm_model"] != "my-custom-model" {
			t.Fatalf("llm_model = %v, want my-custom-model", payload["llm_model"])
		}
	})

	t.Run("empty preset and base_url reports empty provider", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "tok-overview-3"
		cfg.Provider.Preset = ""
		cfg.Provider.BaseURL = ""
		cfg.Provider.Model = ""

		srv := New(Deps{Config: cfg, Store: store.NewMemoryStore()})
		defer srv.Close()

		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		req.Header.Set("Authorization", "Bearer tok-overview-3")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("GET /api/overview status = %d, want 200", rr.Code)
		}
		var payload map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode overview JSON: %v", err)
		}
		if payload["llm_provider"] != "" || payload["llm_model"] != "" {
			t.Fatalf("expected empty llm_provider/llm_model, got %v / %v", payload["llm_provider"], payload["llm_model"])
		}
	})
}

func TestWriteDeadlineForIncidentAnalyzePath(t *testing.T) {
	d, ok := writeDeadlineForPath("/api/incidents/inc-123/analyze")
	if !ok || d != longRunningWriteDeadline {
		t.Fatalf("writeDeadlineForPath(/api/incidents/inc-123/analyze) = (%v, %v), want (%v, true)", d, ok, longRunningWriteDeadline)
	}
	// Nested path must not get long-running deadline.
	dNested, okNested := writeDeadlineForPath("/api/incidents/a/b/analyze")
	if !okNested || dNested != defaultWriteDeadline {
		t.Fatalf("writeDeadlineForPath nested = (%v, %v), want (%v, true)", dNested, okNested, defaultWriteDeadline)
	}
}

type analyzingFakeAgent struct {
	fakeAgent
	triageFn func(ctx context.Context, inc *core.Incident) (*core.Incident, error)
}

func (a *analyzingFakeAgent) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	if a.triageFn != nil {
		return a.triageFn(ctx, inc)
	}
	return a.fakeAgent.TriageIncident(ctx, inc)
}

func TestAnalyzeIncidentEndpointStatusesAuthAndCSRF(t *testing.T) {
	const tok = "tok-analyze-test-secret"
	st := store.NewMemoryStore()
	evBus := bus.New()
	now := time.Now().UTC()

	openInc := &core.Incident{
		ID:          "inc-open-1",
		NodeID:      "node-1",
		Source:      "ddos_logs",
		Title:       "SSH brute-force from 203.0.113.55",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "ssh_brute:node-1:203.0.113.55",
		Evidence:    `{"ip":"203.0.113.55","failures":25}`,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	resolvedInc := &core.Incident{
		ID:          "inc-resolved-1",
		NodeID:      "node-1",
		Source:      "services",
		Title:       "nginx down",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusResolved,
		Fingerprint: "service_down:node-1:systemd:nginx.service",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	containedInc := &core.Incident{
		ID:          "inc-contained-1",
		NodeID:      "node-1",
		Source:      "ddos_logs",
		Title:       "SSH brute contained",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusContained,
		Fingerprint: "ssh_brute:node-1:203.0.113.99",
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	for _, inc := range []*core.Incident{openInc, resolvedInc, containedInc} {
		if err := st.SaveIncident(context.Background(), inc); err != nil {
			t.Fatalf("SaveIncident %s: %v", inc.ID, err)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = tok
	cfg.Provider.APIKey = "sk-test-analyze"

	var fnMu sync.Mutex
	var fnMode string // "ok", "unconfigured", "paused"
	srv := New(Deps{
		Config:   cfg,
		Store:    st,
		EventBus: evBus,
		AnalyzeIncidentFn: func(ctx context.Context, incidentID string) (*core.Incident, error) {
			inc, err := st.GetIncident(ctx, incidentID)
			if err != nil {
				return nil, err
			}
			if inc.Status != core.IncidentStatusOpen {
				return nil, fmt.Errorf("%w: status=%s", ErrIncidentNotAnalyzable, inc.Status)
			}
			fnMu.Lock()
			mode := fnMode
			fnMu.Unlock()
			switch mode {
			case "unconfigured":
				return nil, fmt.Errorf("%w: LLM provider not configured", ErrAnalysisUnavailable)
			case "paused":
				return nil, agent.ErrPaused
			}
			cp := *inc
			cp.Verdict = core.VerdictAttack
			cp.RecommendedAction = core.ActionContain
			cp.Summary = "Confirmed SSH brute-force from 203.0.113.55"
			cp.ProposedPlan = "1. Ban 203.0.113.55 via firewall_action"
			cp.PlannedActions = []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "203.0.113.55"}}
			cp.UpdatedAt = time.Now().UTC()
			if err := st.SaveTriageResult(ctx, cp); err != nil {
				return nil, err
			}
			return &cp, nil
		},
	})
	defer srv.Close()

	// 1. Unauthenticated request -> 401.
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-open-1/analyze", nil)
	unauthRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRR, unauthReq)
	if unauthRR.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /analyze status = %d, want 401", unauthRR.Code)
	}

	// 2. Cookie-authenticated CSRF check: login first, then verify cross-origin & bare cookie POST rejected.
	loginBody, _ := json.Marshal(map[string]string{"token": tok})
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", loginRR.Code)
	}
	var authCookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == authCookieName {
			authCookie = c
			break
		}
	}
	if authCookie == nil {
		t.Fatal("expected auth cookie from /api/login")
	}

	// Cross-origin cookie POST must be blocked with 403.
	csrfCrossReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/incidents/inc-open-1/analyze", nil)
	csrfCrossReq.AddCookie(authCookie)
	csrfCrossReq.Header.Set("Origin", "http://evil.example")
	csrfCrossReq.Header.Set("Content-Type", "application/json")
	csrfCrossRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfCrossRR, csrfCrossReq)
	if csrfCrossRR.Code != http.StatusForbidden {
		t.Fatalf("cross-origin cookie POST /analyze status = %d, want 403", csrfCrossRR.Code)
	}

	// Bodiless cookie POST without Origin/Referer/Sec-Fetch-Site/JSON Content-Type -> 403.
	csrfBareReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/incidents/inc-open-1/analyze", nil)
	csrfBareReq.AddCookie(authCookie)
	csrfBareRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfBareRR, csrfBareReq)
	if csrfBareRR.Code != http.StatusForbidden {
		t.Fatalf("bare cookie POST /analyze status = %d, want 403", csrfBareRR.Code)
	}

	// Same-origin cookie POST with application/json -> 200 OK!
	csrfOKReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/incidents/inc-open-1/analyze", strings.NewReader("{}"))
	csrfOKReq.AddCookie(authCookie)
	csrfOKReq.Header.Set("Origin", "http://127.0.0.1:9090")
	csrfOKReq.Header.Set("Sec-Fetch-Site", "same-origin")
	csrfOKReq.Header.Set("Content-Type", "application/json")
	csrfOKRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfOKRR, csrfOKReq)
	if csrfOKRR.Code != http.StatusOK {
		t.Fatalf("same-origin cookie POST /analyze status = %d, want 200 (body=%s)", csrfOKRR.Code, csrfOKRR.Body.String())
	}

	// 3. Bearer 200 OK with updated plan and planned_actions.
	okReq := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-open-1/analyze", nil)
	okReq.Header.Set("Authorization", "Bearer "+tok)
	okRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("bearer POST /analyze status = %d, want 200 (body=%s)", okRR.Code, okRR.Body.String())
	}
	var okResp struct {
		OK       bool          `json:"ok"`
		Incident core.Incident `json:"incident"`
	}
	if err := json.Unmarshal(okRR.Body.Bytes(), &okResp); err != nil {
		t.Fatalf("decode 200 analyze response: %v", err)
	}
	if !okResp.OK || okResp.Incident.ID != "inc-open-1" || okResp.Incident.Verdict != core.VerdictAttack ||
		okResp.Incident.ProposedPlan == "" || len(okResp.Incident.PlannedActions) != 1 {
		t.Fatalf("unexpected analyze 200 payload: %+v", okResp)
	}

	// 4. Unknown incident ID -> 404 Not Found.
	notFoundReq := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-does-not-exist/analyze", nil)
	notFoundReq.Header.Set("Authorization", "Bearer "+tok)
	notFoundRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(notFoundRR, notFoundReq)
	if notFoundRR.Code != http.StatusNotFound {
		t.Fatalf("unknown ID POST /analyze status = %d, want 404 (body=%s)", notFoundRR.Code, notFoundRR.Body.String())
	}

	// 5. Already resolved & already contained -> 409 Conflict.
	for _, closedID := range []string{"inc-resolved-1", "inc-contained-1"} {
		closedReq := httptest.NewRequest(http.MethodPost, "/api/incidents/"+closedID+"/analyze", nil)
		closedReq.Header.Set("Authorization", "Bearer "+tok)
		closedRR := httptest.NewRecorder()
		srv.Handler().ServeHTTP(closedRR, closedReq)
		if closedRR.Code != http.StatusConflict {
			t.Fatalf("closed incident %s POST /analyze status = %d, want 409 (body=%s)", closedID, closedRR.Code, closedRR.Body.String())
		}
	}

	// 6. Unconfigured LLM -> 503 Service Unavailable.
	fnMu.Lock()
	fnMode = "unconfigured"
	fnMu.Unlock()
	unconfReq := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-open-1/analyze", nil)
	unconfReq.Header.Set("Authorization", "Bearer "+tok)
	unconfRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unconfRR, unconfReq)
	if unconfRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured LLM POST /analyze status = %d, want 503 (body=%s)", unconfRR.Code, unconfRR.Body.String())
	}

	// 7. Paused agent -> 503 Service Unavailable.
	fnMu.Lock()
	fnMode = "paused"
	fnMu.Unlock()
	pausedReq := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-open-1/analyze", nil)
	pausedReq.Header.Set("Authorization", "Bearer "+tok)
	pausedRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pausedRR, pausedReq)
	if pausedRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("paused agent POST /analyze status = %d, want 503 (body=%s)", pausedRR.Code, pausedRR.Body.String())
	}
}

func TestAnalyzeIncidentStandaloneFallbackWithAgentEngine(t *testing.T) {
	const tok = "tok-analyze-fallback"
	st := store.NewMemoryStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()

	now := time.Now().UTC()
	if err := st.SaveIncident(context.Background(), &core.Incident{
		ID:          "inc-fb-1",
		NodeID:      "local-1",
		Source:      "ddos_logs",
		Title:       "HTTP flood",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "http_flood:local-1:198.51.100.7",
		Evidence:    `{"ip":"198.51.100.7","hits":150}`,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = tok
	cfg.Provider.APIKey = "" // unconfigured initially

	ag := &analyzingFakeAgent{
		triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
			cp := *inc
			cp.Verdict = core.VerdictAttack
			cp.RecommendedAction = core.ActionContain
			cp.Summary = "Analyzed by standalone engine"
			cp.ProposedPlan = "Block 198.51.100.7"
			cp.PlannedActions = []core.PlannedAction{{Tool: "firewall_action", Op: "block_ip", Target: "198.51.100.7"}}
			cp.UpdatedAt = time.Now().UTC()
			return &cp, nil
		},
	}

	srv := New(Deps{
		Config:      cfg,
		Store:       st,
		EventBus:    evBus,
		AgentEngine: ag,
	})
	defer srv.Close()

	// Unconfigured LLM -> 503.
	req := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-fb-1/analyze", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured standalone POST /analyze = %d, want 503", rr.Code)
	}

	// Configure key, pause agent -> 503.
	srv.cfgMu.Lock()
	cfg.Provider.APIKey = "sk-live"
	srv.cfgMu.Unlock()
	ag.SetPaused(true)

	reqPaused := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-fb-1/analyze", nil)
	reqPaused.Header.Set("Authorization", "Bearer "+tok)
	rrPaused := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrPaused, reqPaused)
	if rrPaused.Code != http.StatusServiceUnavailable {
		t.Fatalf("paused standalone POST /analyze = %d, want 503", rrPaused.Code)
	}

	// Unpause -> 200 OK + persisted + incident_updated published.
	ag.SetPaused(false)
	reqOK := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-fb-1/analyze", nil)
	reqOK.Header.Set("Authorization", "Bearer "+tok)
	rrOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrOK, reqOK)
	if rrOK.Code != http.StatusOK {
		t.Fatalf("ok standalone POST /analyze = %d, want 200 (body=%s)", rrOK.Code, rrOK.Body.String())
	}

	stored, err := st.GetIncident(context.Background(), "inc-fb-1")
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if stored.Summary != "Analyzed by standalone engine" || stored.ProposedPlan != "Block 198.51.100.7" || len(stored.PlannedActions) != 1 {
		t.Fatalf("expected persisted triage/plan in store, got %+v", stored)
	}

	select {
	case ev := <-subCh:
		if ev.Type != "incident_updated" || ev.IncidentID != "inc-fb-1" {
			t.Fatalf("unexpected bus event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected incident_updated bus event after analyze")
	}

	// Engine error -> 500.
	ag.triageFn = func(context.Context, *core.Incident) (*core.Incident, error) {
		return nil, errors.New("upstream 502 bad gateway")
	}
	reqErr := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-fb-1/analyze", nil)
	reqErr.Header.Set("Authorization", "Bearer "+tok)
	rrErr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrErr, reqErr)
	if rrErr.Code != http.StatusInternalServerError {
		t.Fatalf("engine failure POST /analyze = %d, want 500", rrErr.Code)
	}
}
