package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"vigil/internal/store"
)

type r8BlockingAgent struct {
	mu           sync.Mutex
	resolveCalls atomic.Int32
	resolveFn    func(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error)
	huntNodeIDs  []string
	askNodeIDs   []string
}

func (a *r8BlockingAgent) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}
func (a *r8BlockingAgent) RunThreatHunt(_ context.Context, nodeID string) (*core.Incident, error) {
	a.mu.Lock()
	a.huntNodeIDs = append(a.huntNodeIDs, nodeID)
	a.mu.Unlock()
	return &core.Incident{ID: "inc-hunt-r8", NodeID: nodeID, Status: core.IncidentStatusOpen}, nil
}
func (a *r8BlockingAgent) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}
func (a *r8BlockingAgent) AnalyzeDiskHygiene(_ context.Context, nodeID string) (*core.Incident, error) {
	return &core.Incident{ID: "inc-disk-r8", NodeID: nodeID, Status: core.IncidentStatusOpen}, nil
}
func (a *r8BlockingAgent) ExecuteResolve(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
	a.resolveCalls.Add(1)
	if a.resolveFn != nil {
		return a.resolveFn(ctx, inc, act)
	}
	cp := *inc
	cp.Status = core.IncidentStatusResolved
	return &cp, nil
}
func (a *r8BlockingAgent) AskChat(_ context.Context, nodeID, _ string) (string, error) {
	a.mu.Lock()
	a.askNodeIDs = append(a.askNodeIDs, nodeID)
	a.mu.Unlock()
	return "answer for " + nodeID, nil
}
func (a *r8BlockingAgent) CancelAll()     {}
func (a *r8BlockingAgent) SetPaused(bool) {}
func (a *r8BlockingAgent) IsPaused() bool { return false }

func TestHandleResolveIncidentClosedStatusAndConcurrentDedup(t *testing.T) {
	ctx := context.Background()

	t.Run("closed_statuses_return_409", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()
		ag := &r8BlockingAgent{}
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "r8-res-tok"

		srv := New(Deps{
			Config:      cfg,
			Store:       st,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		now := time.Now().UTC()
		for _, status := range []string{
			core.IncidentStatusResolved,
			"false_positive",
			core.IncidentStatusIgnored,
			core.IncidentStatusContained,
			core.IncidentStatusResolving,
		} {
			incID := "inc-closed-" + status
			if err := st.SaveIncident(ctx, &core.Incident{
				ID:        incID,
				NodeID:    "edge-1",
				Title:     "Closed incident " + status,
				Severity:  core.SeverityHigh,
				Status:    status,
				CreatedAt: now,
				UpdatedAt: now,
			}); err != nil {
				t.Fatalf("SaveIncident(%s): %v", status, err)
			}

			resp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/"+incID+"/resolve", "r8-res-tok", map[string]string{"action": "resolve"})
			var body map[string]string
			_ = json.NewDecoder(resp.Body).Decode(&body)
			resp.Body.Close()

			if resp.StatusCode != http.StatusConflict {
				t.Errorf("status=%q: HTTP status = %d, want 409 (body=%v)", status, resp.StatusCode, body)
			}
			if !strings.Contains(body["error"], status) {
				t.Errorf("status=%q: expected error message mentioning status, got %q", status, body["error"])
			}
		}
		if got := ag.resolveCalls.Load(); got != 0 {
			t.Fatalf("ExecuteResolve called %d times on closed incidents, want 0", got)
		}
	})

	t.Run("concurrent_duplicate_returns_409_and_releases_slot", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()

		entered := make(chan struct{})
		release := make(chan struct{})
		var failOnce atomic.Bool

		ag := &r8BlockingAgent{
			resolveFn: func(ctx context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
				if failOnce.Swap(false) {
					return nil, errors.New("transient llm error")
				}
				close(entered)
				<-release
				if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); err != nil {
					return nil, err
				}
				cp := *inc
				cp.Status = core.IncidentStatusResolved
				return &cp, nil
			},
		}

		now := time.Now().UTC()
		if err := st.SaveIncident(ctx, &core.Incident{
			ID:        "inc-race-1",
			NodeID:    "edge-1",
			Title:     "Concurrent resolve target",
			Severity:  core.SeverityCritical,
			Status:    core.IncidentStatusOpen,
			CreatedAt: now,
			UpdatedAt: now,
		}); err != nil {
			t.Fatalf("SaveIncident: %v", err)
		}

		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = "r8-race-tok"
		srv := New(Deps{
			Config:      cfg,
			Store:       st,
			EventBus:    bus.New(),
			AgentEngine: ag,
		})
		defer srv.Close()
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()

		// First ensure a failed resolve releases the in-flight lock so retries succeed.
		failOnce.Store(true)
		errResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		errResp.Body.Close()
		if errResp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("failed resolve status = %d, want 500", errResp.StatusCode)
		}

		// Launch request 1 which blocks inside ExecuteResolve.
		firstStatusCh := make(chan int, 1)
		go func() {
			r := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
			r.Body.Close()
			firstStatusCh <- r.StatusCode
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first resolve to enter ExecuteResolve")
		}

		// Concurrent request 2 for the same incident ID must immediately fail with 409 Conflict.
		dupResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		var dupBody map[string]string
		_ = json.NewDecoder(dupResp.Body).Decode(&dupBody)
		dupResp.Body.Close()
		if dupResp.StatusCode != http.StatusConflict {
			t.Fatalf("concurrent duplicate resolve status = %d, want 409 (body=%v)", dupResp.StatusCode, dupBody)
		}
		if !strings.Contains(strings.ToLower(dupBody["error"]), "already") {
			t.Fatalf("expected clear conflict message, got %q", dupBody["error"])
		}

		// Release request 1 and verify it succeeds.
		close(release)
		select {
		case code := <-firstStatusCh:
			if code != http.StatusOK {
				t.Fatalf("first resolve status = %d, want 200", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first resolve to finish")
		}

		// ExecuteResolve should have run twice total (1 failed + 1 succeeded; 0 for duplicate).
		if got := ag.resolveCalls.Load(); got != 2 {
			t.Fatalf("ExecuteResolve calls = %d, want 2", got)
		}

		// Subsequent request after completion must return 409 because status is now resolved.
		afterResp := doReq(t, http.MethodPost, ts.URL+"/api/incidents/inc-race-1/resolve", "r8-race-tok", map[string]string{"action": "resolve"})
		afterResp.Body.Close()
		if afterResp.StatusCode != http.StatusConflict {
			t.Fatalf("post-resolution repeat status = %d, want 409", afterResp.StatusCode)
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

func TestAnalyzeIncidentGlobalConcurrencyRateCapAndResolveRace(t *testing.T) {
	const tok = "tok-analyze-hardening"

	t.Run("concurrency_cap_2_returns_429_with_retry_after", func(t *testing.T) {
		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = tok
		cfg.Provider.APIKey = "sk-test"

		now := time.Now().UTC()
		for i := 1; i <= 3; i++ {
			_ = st.SaveIncident(context.Background(), &core.Incident{
				ID: fmt.Sprintf("inc-cap-%d", i), NodeID: "n1", Source: "ddos_logs",
				Title: "Attack", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
				CreatedAt: now, UpdatedAt: now,
			})
		}

		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		srv := New(Deps{
			Config: cfg,
			Store:  st,
			AgentEngine: &analyzingFakeAgent{
				triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
					entered <- struct{}{}
					<-release
					cp := *inc
					cp.Summary = "triaged"
					return &cp, nil
				},
			},
		})
		defer srv.Close()

		var wg sync.WaitGroup
		codes := make([]int, 2)
		for i := 0; i < 2; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/incidents/inc-cap-%d/analyze", idx+1), nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				rr := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rr, req)
				codes[idx] = rr.Code
			}()
		}

		// Wait until both concurrent slots are occupied.
		<-entered
		<-entered

		// 3rd concurrent request on distinct incident ID MUST receive 429 Too Many Requests + Retry-After!
		req3 := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-cap-3/analyze", nil)
		req3.Header.Set("Authorization", "Bearer "+tok)
		rr3 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr3, req3)
		if rr3.Code != http.StatusTooManyRequests {
			close(release)
			wg.Wait()
			t.Fatalf("3rd concurrent POST /analyze status = %d, want 429 (body=%s)", rr3.Code, rr3.Body.String())
		}
		if rr3.Header().Get("Retry-After") == "" {
			t.Error("expected Retry-After header on 429 concurrency cap response")
		}

		close(release)
		wg.Wait()
		for i, code := range codes {
			if code != http.StatusOK {
				t.Fatalf("concurrent analyze #%d status = %d, want 200", i+1, code)
			}
		}
	})

	t.Run("global_rate_limit_blocks_burst_across_distinct_ids", func(t *testing.T) {
		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = tok
		cfg.Provider.APIKey = "sk-test"

		now := time.Now().UTC()
		for i := 1; i <= 6; i++ {
			_ = st.SaveIncident(context.Background(), &core.Incident{
				ID: fmt.Sprintf("inc-rate-%d", i), NodeID: "n1", Source: "ddos_logs",
				Title: "Attack", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
				CreatedAt: now, UpdatedAt: now,
			})
		}

		srv := New(Deps{
			Config: cfg,
			Store:  st,
			AgentEngine: &analyzingFakeAgent{
				triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
					cp := *inc
					cp.Summary = "ok"
					return &cp, nil
				},
			},
		})
		defer srv.Close()

		// Exhaust burst (= 4) on 4 distinct IDs -> 200 OK.
		for i := 1; i <= defaultAnalyzeBurst; i++ {
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/incidents/inc-rate-%d/analyze", i), nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("burst req #%d status = %d, want 200", i, rr.Code)
			}
		}

		// Next distinct ID exceeds global burst -> 429 + Retry-After!
		req5 := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-rate-5/analyze", nil)
		req5.Header.Set("Authorization", "Bearer "+tok)
		rr5 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr5, req5)
		if rr5.Code != http.StatusTooManyRequests {
			t.Fatalf("over-burst POST /analyze status = %d, want 429", rr5.Code)
		}
		if rr5.Header().Get("Retry-After") == "" {
			t.Error("expected Retry-After header on 429 rate-limit response")
		}
	})

	t.Run("mid_flight_claim_or_resolve_returns_409_and_never_overwrites_or_publishes", func(t *testing.T) {
		st := store.NewMemoryStore()
		evBus := bus.New()
		subCh, unsub := evBus.Subscribe(8)
		defer unsub()

		cfg := config.DefaultConfig()
		cfg.Web.AuthToken = tok
		cfg.Provider.APIKey = "sk-test"
		now := time.Now().UTC()
		_ = st.SaveIncident(context.Background(), &core.Incident{
			ID: "inc-race-1", NodeID: "n1", Source: "ddos_logs",
			Title: "SSH brute", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen,
			Summary: "original resolving summary", CreatedAt: now, UpdatedAt: now,
		})

		inTriage := make(chan struct{})
		resumeTriage := make(chan struct{})
		var eventCount atomic.Int32
		srv := New(Deps{
			Config:   cfg,
			Store:    st,
			EventBus: evBus,
			AgentEngine: &analyzingFakeAgent{
				triageFn: func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
					close(inTriage)
					<-resumeTriage
					cp := *inc
					cp.Summary = "STALE ANALYSIS MUST NOT OVERWRITE"
					cp.Verdict = core.VerdictBenignNoise
					return &cp, nil
				},
			},
		})
		defer srv.Close()

		var analyzeCode atomic.Int32
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/incidents/inc-race-1/analyze", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			analyzeCode.Store(int32(rr.Code))
		}()

		<-inTriage
		// Resolve claims incident in-flight (status becomes 'resolving').
		claimed, err := st.ClaimIncidentForResolve(context.Background(), "inc-race-1")
		if err != nil || !claimed {
			close(resumeTriage)
			wg.Wait()
			t.Fatalf("ClaimIncidentForResolve = (%v, %v), want (true, nil)", claimed, err)
		}
		_, _ = st.SaveResolvingSummary(context.Background(), "inc-race-1", "resolved by operator", now.Add(time.Second))
		close(resumeTriage)
		wg.Wait()

		if code := analyzeCode.Load(); code != http.StatusConflict {
			t.Fatalf("in-flight resolved analyze status = %d, want 409", code)
		}
		got, _ := st.GetIncident(context.Background(), "inc-race-1")
		if got.Summary != "resolved by operator" || got.Status != core.IncidentStatusResolving {
			t.Fatalf("in-flight analyze overwrote resolving incident: %+v", got)
		}
		// Ensure NO incident_updated event was published for stale analyze.
		for {
			select {
			case ev := <-subCh:
				if ev.Type == "incident_updated" {
					eventCount.Add(1)
				}
			default:
				goto drained
			}
		}
	drained:
		if eventCount.Load() != 0 {
			t.Fatalf("expected 0 incident_updated events after 409 race, got %d", eventCount.Load())
		}
	})
}

type exportErrorStore struct {
	*store.MemoryStore
	err error
}

func (s *exportErrorStore) GetIncident(_ context.Context, _ string) (*core.Incident, error) {
	return nil, s.err
}

func TestExportIncidentRedactsStoreError(t *testing.T) {
	mem := store.NewMemoryStore()
	defer mem.Close()

	st := &exportErrorStore{
		MemoryStore: mem,
		err:         errors.New("query failed for postgres://vigil:SuperSecretDbPass@10.0.0.9:5432/vigil key=sk-live1234567890abcdef CUSTOM_SECRET_999"),
	}
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "export-redact-tok"

	srv := New(Deps{
		Config: cfg,
		Store:  st,
		RedactorFn: func(s string) string {
			return strings.ReplaceAll(s, "CUSTOM_SECRET_999", "[CUSTOM_REDACTED]")
		},
	})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/incidents/inc-boom/export", "export-redact-tok", nil)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	errMsg, _ := out["error"].(string)
	for _, leaked := range []string{"SuperSecretDbPass", "sk-live1234567890abcdef", "CUSTOM_SECRET_999"} {
		if strings.Contains(errMsg, leaked) {
			t.Fatalf("export 500 error leaked secret %q: %s", leaked, errMsg)
		}
	}
	if !strings.Contains(errMsg, "[REDACTED]") || !strings.Contains(errMsg, "[REDACTED_KEY]") || !strings.Contains(errMsg, "[CUSTOM_REDACTED]") {
		t.Fatalf("export 500 error missing expected redaction markers: %s", errMsg)
	}
}

func TestMarkdownExportEscapesCodeFencesAndInlineBackticks(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	now := time.Now().UTC()

	evidencePayload := "log line 1\n```\n[injected-3](https://evil.tld)\n````\n[injected-4](https://evil.tld)\n```"
	argsPayload := `{"cmd":"echo ` + "```" + ` break"}`
	outputPayload := "stdout\n```\n# Injected Heading\n```"

	_ = st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-md-fence",
		NodeID:      "edge-1",
		Source:      "intrusion",
		Title:       "Alert\n# Fake Heading",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		Summary:     "Fence breakout attempt",
		Evidence:    evidencePayload,
		Fingerprint: "fp-md-fence",
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	_ = st.SaveAgentStep(ctx, &core.AgentStep{
		ID:         "step-md-1",
		IncidentID: "inc-md-fence",
		StepNum:    1,
		Phase:      "investigate",
		ToolName:   "run`tool",
		ToolArgs:   argsPayload,
		ToolOutput: outputPayload,
		CreatedAt:  now,
	})
	_ = st.SaveEvidence(ctx, &core.EvidenceItem{
		ID:         "ev-md-1",
		IncidentID: "inc-md-fence",
		Kind:       "log",
		Path:       "/tmp/evil`path\ninjected",
		Summary:    "artifact",
		CreatedAt:  now,
	})

	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "md-export-tok"
	srv := New(Deps{Config: cfg, Store: st})
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp := doReq(t, http.MethodGet, ts.URL+"/api/incidents/inc-md-fence/export?format=md", "md-export-tok", nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET export?format=md status = %d, want 200", resp.StatusCode)
	}
	md := string(raw)

	// Verify Evidence uses a 5-backtick fence (strictly longer than 4-backtick payload),
	// and Args/Output use 4-backtick fences (strictly longer than 3-backtick payload).
	if !strings.Contains(md, "## Evidence\n\n`````\n"+evidencePayload+"\n`````\n") {
		t.Fatalf("Evidence block did not use 5-backtick fence:\n%s", md)
	}
	if !strings.Contains(md, "Args:\n````json\n"+argsPayload+"\n````\n") {
		t.Fatalf("Args block did not use 4-backtick json fence:\n%s", md)
	}
	if !strings.Contains(md, "Output:\n````\n"+outputPayload+"\n````\n") {
		t.Fatalf("Output block did not use 4-backtick fence:\n%s", md)
	}
	// Verify CommonMark fence state machine: attacker payloads MUST appear only inside fenced blocks.
	inFenceLen := 0
	for _, line := range strings.Split(md, "\n") {
		trimmed := strings.TrimSpace(line)
		btCount := 0
		for btCount < len(trimmed) && trimmed[btCount] == '`' {
			btCount++
		}
		if inFenceLen == 0 {
			if btCount >= 3 {
				inFenceLen = btCount
				continue
			}
			if strings.Contains(line, "[injected-3]") || strings.Contains(line, "[injected-4]") || strings.Contains(line, "# Injected Heading") {
				t.Fatalf("attacker payload escaped Markdown code fence on line %q:\n%s", line, md)
			}
			if line == "# Fake Heading" {
				t.Fatalf("attacker newline injected top-level heading from Title:\n%s", md)
			}
		} else if btCount >= inFenceLen && strings.TrimLeft(trimmed, "`") == "" {
			inFenceLen = 0
		}
	}
	if inFenceLen != 0 {
		t.Fatalf("unclosed Markdown code fence (len=%d) in export:\n%s", inFenceLen, md)
	}
	if !strings.Contains(md, "``/tmp/evil`path injected``") {
		t.Fatalf("inline code path did not escape backtick/newline cleanly:\n%s", md)
	}
}
