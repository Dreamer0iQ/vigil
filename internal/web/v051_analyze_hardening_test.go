package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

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

func TestV051OverviewExposesUpdateStatus(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.AuthToken = "tok-ov-upd"
	srv := New(Deps{
		Config: cfg,
		Store:  store.NewMemoryStore(),
		UpdateStatusFn: func() (string, string, bool) {
			return "v0.5.0", "v0.5.1", true
		},
	})
	defer srv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.Header.Set("Authorization", "Bearer tok-ov-upd")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d", rr.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["version"] != "v0.5.0" || payload["latest_version"] != "v0.5.1" || payload["update_available"] != true {
		t.Fatalf("unexpected update status fields in /api/overview: %+v", payload)
	}
}
