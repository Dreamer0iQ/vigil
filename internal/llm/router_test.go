package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

func TestTier2ExplicitBaseURLDoesNotInheritTier1ProviderHeaders(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var t2Headers http.Header
	t2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t2Headers = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"t2-m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer t2Srv.Close()

	router := NewRouter(config.ProviderConfig{
		Preset:       "opencode",
		BaseURL:      "https://opencode.ai/zen/go/v1",
		APIKey:       "k1",
		Model:        "t1-m",
		Tier2Enabled: true,
		Tier2BaseURL: t2Srv.URL,
		Tier2APIKey:  "k2",
		Tier2Model:   "t2-m",
	}, st)

	resp, err := router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true)
	if err != nil {
		t.Fatalf("Tier-2 Complete: %v", err)
	}
	if resp.Provider != "custom" {
		t.Fatalf("Tier-2 provider = %q, want custom", resp.Provider)
	}
	if t2Headers.Get("x-opencode-session") != "" || t2Headers.Get("HTTP-Referer") != "" {
		t.Fatalf("Tier-1 headers leaked to custom Tier-2 host: %v", t2Headers)
	}

	// When Tier2BaseURL is empty, Tier-2 shares Tier-1 URL and inherits t1Provider.
	routerSame := NewRouter(config.ProviderConfig{
		Preset:       "opencode",
		BaseURL:      t2Srv.URL,
		APIKey:       "k1",
		Model:        "t1-m",
		Tier2Enabled: true,
		Tier2Model:   "t2-m",
	}, st)
	routerSame.mu.RLock()
	inheritedProvider := routerSame.tier2.ProviderName()
	routerSame.mu.RUnlock()
	if inheritedProvider != "opencode" {
		t.Fatalf("expected Tier-2 to inherit opencode when Tier2BaseURL is empty, got %q", inheritedProvider)
	}
}

func TestTier2ExplicitConfigAndModelAwareDefaultPricing(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	// 1) Explicit Tier2*CostPerM fields win over model defaults and Tier-1 flash rates.
	rExplicit := NewRouter(config.ProviderConfig{
		Preset:                   "openrouter",
		BaseURL:                  "http://example.invalid",
		Model:                    "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:            0.15,
		OutputCostPerM:           0.60,
		Tier2Enabled:             true,
		Tier2Model:               "anthropic/claude-3.7-sonnet",
		Tier2InputCostPerM:       4.5,
		Tier2OutputCostPerM:      18.0,
		Tier2CachedInputCostPerM: 0.45,
	}, st)
	rExplicit.mu.RLock()
	pExp := rExplicit.tier2.Pricing()
	rExplicit.mu.RUnlock()
	if pExp.InputCostPerM != 4.5 || pExp.OutputCostPerM != 18.0 || pExp.CachedInputCostPerM != 0.45 {
		t.Fatalf("explicit Tier-2 pricing = %+v, want 4.5/18.0/0.45", pExp)
	}

	// 2) Model-aware defaults when Tier2*CostPerM are unset (must NEVER inherit Tier-1 $0.15/$0.60).
	cases := []struct {
		model   string
		wantIn  float64
		wantOut float64
	}{
		{"anthropic/claude-3.7-sonnet", 3.0, 15.0},
		{"anthropic/claude-4-opus", 15.0, 75.0},
		{"openai/gpt-4o", 2.50, 10.0},
		{"openai/o3", 10.0, 40.0},
		{"openai/o3-mini", 1.10, 4.40},
		{"deepseek/deepseek-reasoner", 0.55, 2.19},
		{"deepseek/deepseek-r1", 0.55, 2.19},
		{"google/gemini-2.5-pro", 1.25, 10.0},
		{"custom/unknown-heavy-model", 3.0, 15.0},
	}
	for _, tc := range cases {
		r := NewRouter(config.ProviderConfig{
			Preset:         "openrouter",
			BaseURL:        "http://example.invalid",
			Model:          "deepseek/deepseek-v4.1-flash-1214",
			InputCostPerM:  0.15,
			OutputCostPerM: 0.60,
			Tier2Enabled:   true,
			Tier2Model:     tc.model,
		}, st)
		r.mu.RLock()
		p := r.tier2.Pricing()
		r.mu.RUnlock()
		if p.InputCostPerM != tc.wantIn || p.OutputCostPerM != tc.wantOut {
			t.Errorf("model %q pricing = %+v, want %.2f/%.2f", tc.model, p, tc.wantIn, tc.wantOut)
		}
	}
}

func TestRouterMultiProviderFailover(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var primaryHits, fallbackHits atomic.Int32
	primaryStatus := atomic.Int32{}
	primaryStatus.Store(http.StatusServiceUnavailable)

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(int(primaryStatus.Load()))
		_, _ = w.Write([]byte(`{"error":{"message":"upstream down"}}`))
	}))
	defer primarySrv.Close()

	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "fb-model",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"from-fallback"}}],
			"usage": {"prompt_tokens": 100, "completion_tokens": 50}
		}`))
	}))
	defer fallbackSrv.Close()

	router := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         primarySrv.URL,
		APIKey:          "k1",
		Model:           "primary-model",
		FallbackBaseURL: fallbackSrv.URL,
		FallbackModel:   "fb-model",
		FallbackAPIKey:  "k2",
		DailyBudgetUSD:  5.0,
		InputCostPerM:   0.15,
		OutputCostPerM:  0.60,
	}, st, WithMaxRetries(1), WithBaseBackoff(2*time.Millisecond))

	if !router.HasFallback() {
		t.Fatal("expected HasFallback() == true")
	}

	// 1) Persistent 503 fails over cleanly to fallback provider.
	resp, err := router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "check"}},
	}, "triage", false)
	if err != nil {
		t.Fatalf("expected failover success on 503, got %v", err)
	}
	if resp.Content != "from-fallback" || resp.Model != "fb-model" {
		t.Fatalf("unexpected failover response: %+v", resp)
	}
	if primaryHits.Load() != 2 || fallbackHits.Load() != 1 {
		t.Fatalf("expected 2 primary attempts + 1 fallback, got primary=%d fallback=%d", primaryHits.Load(), fallbackHits.Load())
	}
	usage, _ := st.ListLLMUsage(context.Background(), time.Now().UTC().Format("2006-01-02"), 10)
	if len(usage) != 1 || usage[0].Tier != "tier1_fallback" {
		t.Fatalf("expected tier1_fallback usage recorded, got %+v", usage)
	}

	// 2) Persistent 429 also fails over cleanly.
	primaryStatus.Store(http.StatusTooManyRequests)
	resp, err = router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "check 429"}},
	}, "triage", false)
	if err != nil || resp.Content != "from-fallback" {
		t.Fatalf("expected failover success on 429, got resp=%+v err=%v", resp, err)
	}

	// 3) HTTP 400 (bad request) must NOT fail over.
	primaryStatus.Store(http.StatusBadRequest)
	fbBefore := fallbackHits.Load()
	_, err = router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "bad req"}},
	}, "triage", false)
	if err == nil {
		t.Fatal("expected error on HTTP 400 without failover")
	}
	if fallbackHits.Load() != fbBefore {
		t.Fatal("HTTP 400 should not trigger failover")
	}
}

func TestRouterCircuitBreakerInstantFailoverAndHalfOpenProbe(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var primaryHits, fallbackHits atomic.Int32
	primaryHealthy := atomic.Bool{}

	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		if !primaryHealthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"primary down"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "primary-model",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"from-primary"}}],
			"usage": {"prompt_tokens": 50, "completion_tokens": 10}
		}`))
	}))
	defer primarySrv.Close()

	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "fb-model",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"from-fallback"}}],
			"usage": {"prompt_tokens": 50, "completion_tokens": 10}
		}`))
	}))
	defer fallbackSrv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	router := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         primarySrv.URL,
		APIKey:          "k1",
		Model:           "primary-model",
		FallbackBaseURL: fallbackSrv.URL,
		FallbackModel:   "fb-model",
		FallbackAPIKey:  "k2",
		DailyBudgetUSD:  5.0,
		InputCostPerM:   0.15,
		OutputCostPerM:  0.60,
	}, st, WithMaxRetries(0))
	router.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "ping"}}}

	// 1) 3 consecutive primary failures trip the circuit breaker (each fails over to fallback).
	for i := 1; i <= 3; i++ {
		resp, err := router.Complete(context.Background(), req, "triage", false)
		if err != nil || resp.Content != "from-fallback" {
			t.Fatalf("failure #%d: expected fallback success, got resp=%+v err=%v", i, resp, err)
		}
	}
	if primaryHits.Load() != 3 || fallbackHits.Load() != 3 {
		t.Fatalf("after 3 failures: primary=%d fallback=%d, want 3/3", primaryHits.Load(), fallbackHits.Load())
	}

	// 2) Within the 60s open window, calls MUST route immediately to fallback with ZERO primary hits.
	for i := 0; i < 3; i++ {
		resp, err := router.Complete(context.Background(), req, "triage", false)
		if err != nil || resp.Content != "from-fallback" {
			t.Fatalf("open-circuit call %d: expected instant fallback, got resp=%+v err=%v", i, resp, err)
		}
	}
	if primaryHits.Load() != 3 {
		t.Fatalf("primary was hit while circuit breaker was open: primaryHits=%d, want 3", primaryHits.Load())
	}
	if fallbackHits.Load() != 6 {
		t.Fatalf("expected 6 fallback hits, got %d", fallbackHits.Load())
	}

	// 3) Advance 61s: half-open probe hits primary once, fails, re-opens breaker for another 60s.
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()
	resp, err := router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "from-fallback" {
		t.Fatalf("failed half-open probe should still fail over cleanly: resp=%+v err=%v", resp, err)
	}
	if primaryHits.Load() != 4 {
		t.Fatalf("expected 1 half-open probe hit on primary (total 4), got %d", primaryHits.Load())
	}

	// Immediately after failed probe, circuit is re-opened so primary is skipped again.
	resp, err = router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "from-fallback" {
		t.Fatalf("re-opened circuit call failed: resp=%+v err=%v", resp, err)
	}
	if primaryHits.Load() != 4 {
		t.Fatalf("expected primary skipped after failed half-open probe (still 4), got %d", primaryHits.Load())
	}

	// 4) Primary recovers; advance 61s -> half-open probe succeeds -> circuit closes!
	primaryHealthy.Store(true)
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()
	resp, err = router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "from-primary" {
		t.Fatalf("expected half-open probe recovery on primary, got resp=%+v err=%v", resp, err)
	}
	if primaryHits.Load() != 5 {
		t.Fatalf("expected primaryHits=5 after recovery probe, got %d", primaryHits.Load())
	}

	// Subsequent call stays on primary (circuit is closed).
	resp, err = router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "from-primary" {
		t.Fatalf("expected closed-circuit primary call, got resp=%+v err=%v", resp, err)
	}
	if primaryHits.Load() != 6 {
		t.Fatalf("expected primaryHits=6 on closed circuit, got %d", primaryHits.Load())
	}
}

func TestRouterHungPrimaryFailoverWithinDeadline(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	// 1. Default failover configuration caps primary timeout <= 25s and maxRetries <= 1.
	defaultRouter := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         "http://127.0.0.1:1",
		Model:           "primary-m",
		FallbackBaseURL: "http://127.0.0.1:2",
		FallbackModel:   "fb-m",
	}, st)
	defaultRouter.mu.RLock()
	pTimeout := defaultRouter.tier1.timeout
	pRetries := defaultRouter.tier1.maxRetries
	defaultRouter.mu.RUnlock()
	if pTimeout <= 0 || pTimeout > 25*time.Second {
		t.Fatalf("primary timeout with fallback = %v, want <= 25s", pTimeout)
	}
	if pRetries > 1 {
		t.Fatalf("primary maxRetries with fallback = %d, want <= 1", pRetries)
	}

	// 2. Hung primary fails over quickly to fallback well within caller deadline.
	var primaryHits, fallbackHits atomic.Int32
	release := make(chan struct{})
	hungPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hungPrimary.Close()
	defer close(release)

	fastFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "fb-m",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"from-fast-fallback"}}],
			"usage": {"prompt_tokens": 20, "completion_tokens": 10}
		}`))
	}))
	defer fastFallback.Close()

	router := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         hungPrimary.URL,
		Model:           "primary-m",
		FallbackBaseURL: fastFallback.URL,
		FallbackModel:   "fb-m",
		DailyBudgetUSD:  5.0,
	}, st, WithTimeout(120*time.Millisecond), WithBaseBackoff(5*time.Millisecond))

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	resp, err := router.Complete(ctx, core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "triage"}},
	}, "triage", false)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected failover from hung primary, got err=%v (elapsed=%v)", err, elapsed)
	}
	if resp.Content != "from-fast-fallback" {
		t.Fatalf("content = %q, want from-fast-fallback", resp.Content)
	}
	if fallbackHits.Load() != 1 || primaryHits.Load() < 1 || primaryHits.Load() > 2 {
		t.Fatalf("unexpected hit counts: primary=%d fallback=%d", primaryHits.Load(), fallbackHits.Load())
	}
	if elapsed >= 1200*time.Millisecond {
		t.Fatalf("failover took too long (%v); expected quick failover well inside deadline", elapsed)
	}
}

func TestRouterFailoverOn402_401_403(t *testing.T) {
	for _, code := range []int{http.StatusPaymentRequired, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprintf("http_%d", code), func(t *testing.T) {
			st := store.NewMemoryStore()
			defer st.Close()

			var primaryHits, fallbackHits atomic.Int32
			primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryHits.Add(1)
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"error":{"message":"billing or auth rejected"}}`))
			}))
			defer primarySrv.Close()

			fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fallbackHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"model":"fb-m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok-from-fallback"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
			}))
			defer fallbackSrv.Close()

			router := NewRouter(config.ProviderConfig{
				Preset:          "custom",
				BaseURL:         primarySrv.URL,
				APIKey:          "revoked-or-empty-key",
				Model:           "primary-m",
				FallbackBaseURL: fallbackSrv.URL,
				FallbackAPIKey:  "healthy-fb-key",
				FallbackModel:   "fb-m",
			}, st, WithBaseBackoff(1*time.Millisecond))

			resp, err := router.Complete(context.Background(), core.LLMRequest{
				Messages: []core.ChatMessage{{Role: "user", Content: "triage"}},
			}, "triage", false)
			if err != nil {
				t.Fatalf("expected immediate failover on HTTP %d, got err=%v", code, err)
			}
			if resp.Content != "ok-from-fallback" {
				t.Fatalf("content = %q, want ok-from-fallback", resp.Content)
			}
			if primaryHits.Load() != 1 {
				t.Fatalf("expected exactly 1 primary attempt (no retry backoff) on HTTP %d, got %d", code, primaryHits.Load())
			}
			if fallbackHits.Load() != 1 {
				t.Fatalf("expected 1 fallback hit on HTTP %d, got %d", code, fallbackHits.Load())
			}
		})
	}
}

func TestRouterFailoverEscalateWithoutTier2AndFallbackBudgetReservation(t *testing.T) {
	t.Run("escalate_true_without_tier2_still_fails_over_to_fallback", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()

		var primaryHits, fallbackHits atomic.Int32
		primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			primaryHits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"primary down"}}`))
		}))
		defer primarySrv.Close()

		fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallbackHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "claude-3.7-sonnet",
				"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"fallback-ok"}}],
				"usage": {"prompt_tokens": 1000, "completion_tokens": 500}
			}`))
		}))
		defer fallbackSrv.Close()

		router := NewRouter(config.ProviderConfig{
			Preset:          "custom",
			BaseURL:         primarySrv.URL,
			Model:           "primary-local",
			FallbackBaseURL: fallbackSrv.URL,
			FallbackModel:   "claude-3.7-sonnet",
			FallbackAPIKey:  "fb-key",
			DailyBudgetUSD:  10.0,
			// Tier2Enabled is false (t2 == nil), so escalate=true resolves to Tier 1 (!useTier2).
		}, st, WithMaxRetries(0))

		resp, err := router.Complete(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "triage"}},
		}, "triage", true)
		if err != nil {
			t.Fatalf("expected failover when escalate=true and Tier2 is unconfigured, got err=%v", err)
		}
		if resp.Content != "fallback-ok" || primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
			t.Fatalf("unexpected failover result: resp=%+v primary=%d fallback=%d", resp, primaryHits.Load(), fallbackHits.Load())
		}
	})

	t.Run("failover_re_reserves_budget_at_fallback_pricing_and_releases_cleanly", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()

		inFallback := make(chan struct{})
		releaseFallback := make(chan struct{})

		primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"primary down"}}`))
		}))
		defer primarySrv.Close()

		fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(inFallback)
			<-releaseFallback
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "claude-3.7-sonnet",
				"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"paid-fallback-ok"}}],
				"usage": {"prompt_tokens": 2000, "completion_tokens": 1000}
			}`))
		}))
		defer fallbackSrv.Close()

		// Primary is $0 (free local model), fallback is paid OpenRouter claude-3.7-sonnet ($3/$15 per M tokens).
		router := NewRouter(config.ProviderConfig{
			Preset:          "custom",
			BaseURL:         primarySrv.URL,
			Model:           "local-free",
			InputCostPerM:   0,
			OutputCostPerM:  0,
			FallbackPreset:  "openrouter",
			FallbackBaseURL: fallbackSrv.URL,
			FallbackModel:   "claude-3.7-sonnet",
			FallbackAPIKey:  "fb-key",
			DailyBudgetUSD:  1.0,
		}, st, WithMaxRetries(0))

		req := core.LLMRequest{
			Messages:  []core.ChatMessage{{Role: "user", Content: "check fallback reservation"}},
			MaxTokens: 2000,
		}
		wantFBEst := estimateRequestCost(req, router.fallback.Pricing())
		if wantFBEst <= 0 {
			t.Fatalf("expected positive fallback cost estimate, got %v", wantFBEst)
		}

		doneCh := make(chan error, 1)
		var gotResp *core.LLMResponse
		go func() {
			var err error
			gotResp, err = router.Complete(context.Background(), req, "triage", false)
			doneCh <- err
		}()

		select {
		case <-inFallback:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for fallback call to start")
		}

		today := time.Now().UTC().Format("2006-01-02")
		router.budgetMu.Lock()
		gotReserved := router.reservedUSD[today]
		gotInFlight := router.inFlightCalls[today]
		router.budgetMu.Unlock()

		if gotInFlight != 1 {
			close(releaseFallback)
			t.Fatalf("inFlightCalls during fallback = %d, want 1", gotInFlight)
		}
		if diff := gotReserved - wantFBEst; diff < -1e-9 || diff > 1e-9 {
			close(releaseFallback)
			t.Fatalf("reservedUSD during fallback = %.8f, want fallback estimate %.8f", gotReserved, wantFBEst)
		}

		close(releaseFallback)
		if err := <-doneCh; err != nil {
			t.Fatalf("Complete failed: %v", err)
		}

		router.budgetMu.Lock()
		remReserved := router.reservedUSD[today]
		remInFlight := router.inFlightCalls[today]
		router.budgetMu.Unlock()
		if remInFlight != 0 || remReserved != 0 {
			t.Fatalf("budget reservation leaked after fallback completion: inFlight=%d reserved=%v", remInFlight, remReserved)
		}

		wantActualCost := CalculateCost(2000, 1000, 0, router.fallback.Pricing())
		if diff := gotResp.CostUSD - wantActualCost; diff < -1e-9 || diff > 1e-9 {
			t.Fatalf("resp.CostUSD = %.8f, want fallback actual cost %.8f", gotResp.CostUSD, wantActualCost)
		}
		usage, _ := st.ListLLMUsage(context.Background(), today, 10)
		if len(usage) != 1 || usage[0].Tier != "tier1_fallback" {
			t.Fatalf("expected 1 tier1_fallback usage record, got %+v", usage)
		}
		if diff := usage[0].CostUSD - wantActualCost; diff < -1e-9 || diff > 1e-9 {
			t.Fatalf("recorded usage CostUSD = %.8f, want %.8f", usage[0].CostUSD, wantActualCost)
		}
	})

	t.Run("failover_enforces_budget_cap_when_exhausted_before_fallback", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer st.Close()

		today := time.Now().UTC().Format("2006-01-02")
		var fallbackCalled atomic.Bool

		primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Simulate concurrent spend exhausting the daily cap while primary is failing.
			_ = st.RecordLLMUsage(context.Background(), &core.LLMUsage{
				ID:        "exhaust_1",
				Date:      today,
				Provider:  "custom",
				Model:     "other",
				Tier:      "tier1",
				CostUSD:   1.50,
				Task:      "other",
				CreatedAt: time.Now().UTC(),
			})
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"primary down"}}`))
		}))
		defer primarySrv.Close()

		fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallbackCalled.Store(true)
			w.WriteHeader(http.StatusOK)
		}))
		defer fallbackSrv.Close()

		router := NewRouter(config.ProviderConfig{
			Preset:          "custom",
			BaseURL:         primarySrv.URL,
			Model:           "primary-cheap",
			InputCostPerM:   0.15,
			OutputCostPerM:  0.60,
			FallbackPreset:  "openrouter",
			FallbackBaseURL: fallbackSrv.URL,
			FallbackModel:   "claude-3.7-sonnet",
			FallbackAPIKey:  "fb-key",
			DailyBudgetUSD:  1.0,
		}, st, WithMaxRetries(0))

		_, err := router.Complete(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "check"}},
		}, "triage", false)
		if !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("expected ErrBudgetExceeded on failover after cap exhausted, got %v", err)
		}
		if fallbackCalled.Load() {
			t.Fatal("fallback provider should not be called once daily budget is exceeded")
		}
	})
}

func TestRouterLocalTier2AndLoopbackFallbackZeroPricing(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	// 1. Local keyless Tier-2 providers (ollama, vllm, lmstudio, local) inherited from Tier-1
	//    resolve to $0 on loopback, while non-loopback LAN URLs fall back to conservative pricing.
	for _, preset := range []string{"ollama", "vllm", "lmstudio", "local"} {
		rLoop := NewRouter(config.ProviderConfig{
			Preset:       preset,
			BaseURL:      "http://127.0.0.1:11434/v1",
			Model:        "qwen2.5:7b",
			Tier2Enabled: true,
			Tier2Model:   "qwen2.5:32b",
		}, st)
		rLoop.mu.RLock()
		pLoop := rLoop.tier2.Pricing()
		rLoop.mu.RUnlock()
		if pLoop != (Pricing{}) {
			t.Errorf("preset=%q loopback inherited Tier-2 pricing = %+v, want $0", preset, pLoop)
		}

		rLAN := NewRouter(config.ProviderConfig{
			Preset:       preset,
			BaseURL:      "https://192.168.1.50:11434/v1",
			Model:        "qwen2.5:7b",
			Tier2Enabled: true,
			Tier2Model:   "qwen2.5:32b",
		}, st)
		rLAN.mu.RLock()
		pLAN := rLAN.tier2.Pricing()
		rLAN.mu.RUnlock()
		if pLAN.InputCostPerM == 0 && pLAN.OutputCostPerM == 0 {
			t.Errorf("preset=%q non-loopback Tier-2 must NOT default to $0, got %+v", preset, pLAN)
		}
	}

	// 2. Non-keyless loopback Tier-2 proxies (without local Tier2Preset) MUST NOT default to $0.
	for _, base := range []string{
		"http://127.0.0.1:4000/v1",
		"http://localhost:8000/v1",
		"http://[::1]:1234/v1",
	} {
		r := NewRouter(config.ProviderConfig{
			Preset:         "openrouter",
			BaseURL:        "https://openrouter.ai/api/v1",
			APIKey:         "sk-or",
			Model:          "deepseek/deepseek-v4.1-flash-1214",
			InputCostPerM:  0.15,
			OutputCostPerM: 0.60,
			Tier2Enabled:   true,
			Tier2BaseURL:   base,
			Tier2Model:     "llama-3.3-70b-local",
		}, st)
		r.mu.RLock()
		p := r.tier2.Pricing()
		r.mu.RUnlock()
		if p.InputCostPerM != 3.0 || p.OutputCostPerM != 15.0 {
			t.Errorf("non-keyless loopback Tier2BaseURL=%q pricing = %+v, want conservative default 3/15", base, p)
		}
	}

	// 3. Explicit non-zero Tier-2 costs still override $0 for local/loopback Tier-2.
	rExplicitLocalT2 := NewRouter(config.ProviderConfig{
		Preset:                   "ollama",
		BaseURL:                  "http://127.0.0.1:11434/v1",
		Model:                    "qwen2.5:7b",
		Tier2Enabled:             true,
		Tier2BaseURL:             "http://127.0.0.1:11434/v1",
		Tier2Model:               "qwen2.5:32b",
		Tier2InputCostPerM:       0.25,
		Tier2OutputCostPerM:      0.50,
		Tier2CachedInputCostPerM: 0.05,
	}, st)
	rExplicitLocalT2.mu.RLock()
	pExp := rExplicitLocalT2.tier2.Pricing()
	rExplicitLocalT2.mu.RUnlock()
	if pExp.InputCostPerM != 0.25 || pExp.OutputCostPerM != 0.50 || pExp.CachedInputCostPerM != 0.05 {
		t.Fatalf("explicit non-zero local Tier-2 pricing = %+v, want 0.25/0.50/0.05", pExp)
	}

	// 4. ONLY explicit keyless fallback presets on loopback resolve to $0;
	//    custom loopback proxies and non-loopback endpoints use conservative pricing.
	for _, tc := range []struct {
		name           string
		fallbackPreset string
		fallbackBase   string
		fallbackModel  string
		wantZero       bool
	}{
		{"preset_ollama_loopback", "ollama", "http://127.0.0.1:11434/v1", "qwen2.5:14b", true},
		{"preset_vllm", "vllm", "", "default", true},
		{"preset_lmstudio", "lmstudio", "", "local-model", true},
		{"preset_local", "local", "", "local-model", true},
		{"preset_ollama_remote", "ollama", "https://192.168.1.50:11434/v1", "qwen2.5:14b", false},
		{"custom_127_proxy", "custom", "http://127.0.0.1:4000/v1", "qwen2.5:14b", false},
		{"custom_localhost_proxy", "custom", "http://localhost:8000/v1", "deepseek/deepseek-v4.1-flash-1214", false},
		{"custom_ipv6_loopback_proxy", "custom", "http://[::1]:1234/v1", "anthropic/claude-3.7-sonnet", false},
		{"unset_preset_loopback_proxy", "", "http://127.0.0.1:8080/v1", "llama-3.3-70b", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRouter(config.ProviderConfig{
				Preset:          "openrouter",
				BaseURL:         "https://openrouter.ai/api/v1",
				APIKey:          "sk-or",
				Model:           "deepseek/deepseek-v4.1-flash-1214",
				InputCostPerM:   0.15,
				OutputCostPerM:  0.60,
				FallbackPreset:  tc.fallbackPreset,
				FallbackBaseURL: tc.fallbackBase,
				FallbackModel:   tc.fallbackModel,
			}, st)
			if r.fallback == nil {
				t.Fatalf("expected fallback client to be configured for %s", tc.name)
			}
			r.mu.RLock()
			p := r.fallback.Pricing()
			r.mu.RUnlock()
			isZero := p == (Pricing{})
			if isZero != tc.wantZero {
				t.Errorf("%s fallback pricing = %+v, wantZero=%v", tc.name, p, tc.wantZero)
			}
		})
	}

	// 5. Explicit non-zero costs on the same loopback custom endpoint and model are honored.
	rExplicitFB := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         "http://127.0.0.1:8080/v1",
		Model:           "billed-local",
		InputCostPerM:   0.40,
		OutputCostPerM:  0.80,
		FallbackPreset:  "custom",
		FallbackBaseURL: "http://127.0.0.1:8080/v1",
		FallbackModel:   "billed-local",
	}, st)
	rExplicitFB.mu.RLock()
	pExpFB := rExplicitFB.fallback.Pricing()
	rExplicitFB.mu.RUnlock()
	if pExpFB.InputCostPerM != 0.40 || pExpFB.OutputCostPerM != 0.80 {
		t.Fatalf("explicit same-endpoint loopback fallback pricing = %+v, want 0.40/0.80", pExpFB)
	}

	// 6. End-to-end: explicit keyless loopback Tier-2 & fallback record $0 spend and never consume DailyBudgetUSD.
	t1FailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"cloud primary down"}}`))
	}))
	defer t1FailSrv.Close()

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "qwen2.5:32b",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"local-ok"}}],
			"usage": {"prompt_tokens": 500000, "completion_tokens": 200000}
		}`))
	}))
	defer localSrv.Close()

	liveRouter := NewRouter(config.ProviderConfig{
		Preset:          "openrouter",
		BaseURL:         t1FailSrv.URL,
		APIKey:          "sk-or",
		Model:           "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:   0.15,
		OutputCostPerM:  0.60,
		Tier2Enabled:    true,
		Tier2Preset:     "ollama",
		Tier2BaseURL:    localSrv.URL,
		Tier2Model:      "qwen2.5:32b",
		FallbackPreset:  "local",
		FallbackBaseURL: localSrv.URL,
		FallbackModel:   "qwen2.5:14b",
		DailyBudgetUSD:  0.50,
	}, st, WithMaxRetries(0))

	// Call Tier-2 (500k in / 200k out on explicit keyless loopback ollama must record $0).
	t2Resp, err := liveRouter.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "deep triage"}},
	}, "triage", true)
	if err != nil {
		t.Fatalf("local Tier-2 Complete failed: %v", err)
	}
	if t2Resp.CostUSD != 0 {
		t.Fatalf("local Tier-2 CostUSD = %v, want 0", t2Resp.CostUSD)
	}

	// Call Tier-1 -> fails over to explicit keyless loopback fallback; must record $0 and NOT exhaust DailyBudgetUSD.
	fbResp, err := liveRouter.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "fallback triage"}},
	}, "triage", false)
	if err != nil {
		t.Fatalf("loopback local fallback Complete failed: %v", err)
	}
	if fbResp.CostUSD != 0 {
		t.Fatalf("loopback local fallback CostUSD = %v, want 0", fbResp.CostUSD)
	}

	today := time.Now().UTC().Format("2006-01-02")
	spend, err := st.GetDailySpend(context.Background(), today)
	if err != nil {
		t.Fatalf("GetDailySpend: %v", err)
	}
	if spend != nil && spend.TotalUSD != 0 {
		t.Fatalf("daily spend after local Tier-2 + loopback fallback = %v, want 0", spend.TotalUSD)
	}
}

// TestTier2CrossOriginDoesNotInheritTier1APIKey verifies that Router.UpdateConfig
// only inherits cfg.APIKey for Tier2APIKey when t2Base matches strings.TrimSpace(cfg.BaseURL),
// never leaking Tier-1's secret bearer token to a foreign Tier-2 origin.
func TestTier2CrossOriginDoesNotInheritTier1APIKey(t *testing.T) {
	var t1Auth, t2Auth string
	t1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t1Auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-t1"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer t1Srv.Close()

	t2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t2Auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-t2"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer t2Srv.Close()

	// 1. Cross-origin Tier2BaseURL without Tier2APIKey MUST NOT inherit Tier-1 APIKey.
	rCross := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      t1Srv.URL,
		APIKey:       "sk-tier1-secret",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2BaseURL: t2Srv.URL,
		Tier2Model:   "tier2-m",
	}, nil)
	rCross.mu.RLock()
	crossKey := rCross.tier2.apiKey
	rCross.mu.RUnlock()
	if crossKey != "" {
		t.Fatalf("cross-origin Tier-2 inherited Tier-1 apiKey %q, want empty", crossKey)
	}
	if _, err := rCross.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("cross-origin Tier-2 Complete: %v", err)
	}
	if t2Auth != "" {
		t.Fatalf("cross-origin Tier-2 server received Authorization %q, want empty", t2Auth)
	}

	// 2. Cross-origin Tier2Preset (e.g. deepseek vs openrouter) without Tier2APIKey MUST NOT inherit Tier-1 APIKey.
	rPresetCross := NewRouter(config.ProviderConfig{
		Preset:       "openrouter",
		BaseURL:      "https://openrouter.ai/api/v1",
		APIKey:       "sk-or-secret",
		Model:        "deepseek/deepseek-v4.1-flash-1214",
		Tier2Enabled: true,
		Tier2Preset:  "deepseek",
		Tier2Model:   "deepseek-chat",
	}, nil)
	rPresetCross.mu.RLock()
	presetCrossKey := rPresetCross.tier2.apiKey
	rPresetCross.mu.RUnlock()
	if presetCrossKey != "" {
		t.Fatalf("cross-origin Tier2Preset=deepseek inherited Tier-1 apiKey %q, want empty", presetCrossKey)
	}

	// 3. Same-origin Tier-2 (omitted Tier2BaseURL or identical URL) DOES inherit Tier-1 APIKey.
	t1Auth = ""
	rSame := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      " " + t1Srv.URL + " ",
		APIKey:       "sk-shared-same-origin",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2Model:   "tier2-m",
	}, nil)
	if _, err := rSame.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("same-origin Tier-2 Complete: %v", err)
	}
	if t1Auth != "Bearer sk-shared-same-origin" {
		t.Fatalf("same-origin Tier-2 Authorization = %q, want Bearer sk-shared-same-origin", t1Auth)
	}

	// 4. Explicit Tier2APIKey on cross-origin Tier2BaseURL uses Tier2APIKey (never Tier-1's key).
	t2Auth = ""
	rExplicit := NewRouter(config.ProviderConfig{
		Preset:       "custom",
		BaseURL:      t1Srv.URL,
		APIKey:       "sk-tier1-secret",
		Model:        "tier1-m",
		Tier2Enabled: true,
		Tier2BaseURL: t2Srv.URL,
		Tier2APIKey:  "sk-tier2-explicit",
		Tier2Model:   "tier2-m",
	}, nil)
	if _, err := rExplicit.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}, "triage", true); err != nil {
		t.Fatalf("explicit Tier2APIKey Complete: %v", err)
	}
	if t2Auth != "Bearer sk-tier2-explicit" {
		t.Fatalf("explicit Tier-2 Authorization = %q, want Bearer sk-tier2-explicit", t2Auth)
	}
}

// TestPresetlessLoopbackYAMLRouterNoOpenRouterHeadersOrThinking verifies that loading
// a YAML with only a loopback provider.base_url (no explicit preset) yields Preset="local"
// and NewRouter sends neither OpenRouter headers nor thinking probe fields.
func TestPresetlessLoopbackYAMLRouterNoOpenRouterHeadersOrThinking(t *testing.T) {
	var gotReferer, gotTitle string
	var gotBody map[string]any
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReferer = r.Header.Get("HTTP-Referer")
		gotTitle = r.Header.Get("X-Title")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok-local"}}],"usage":{"prompt_tokens":4,"completion_tokens":2}}`))
	}))
	defer localSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "local.yaml")
	yamlBody := "provider:\n  base_url: " + localSrv.URL + "/v1\n  model: qwen2.5:7b\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	// Ephemeral loopback port (not Ollama/vLLM 11434/8000/1234/8080) must NOT default
	// to $0 local preset, while still clearing OpenRouter preset so no OpenRouter headers
	// or thinking probes are sent.
	if cfg.Provider.Preset != "custom" {
		t.Fatalf("cfg.Provider.Preset = %q, want custom", cfg.Provider.Preset)
	}

	router := NewRouter(cfg.Provider, nil)
	if _, err := router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
	}, "triage", false); err != nil {
		t.Fatalf("router.Complete: %v", err)
	}
	if gotReferer != "" || gotTitle != "" {
		t.Fatalf("local loopback server received OpenRouter headers referer=%q title=%q", gotReferer, gotTitle)
	}
	if _, hasThinking := gotBody["thinking"]; hasThinking {
		t.Fatalf("local loopback server received thinking probe field: %+v", gotBody)
	}
}

func TestSingleProviderCircuitBreakerFastFailAndHalfOpenRecovery(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	healthy := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"upstream down"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"recovered"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	router := NewRouter(config.ProviderConfig{
		Preset:  "custom",
		BaseURL: srv.URL,
		APIKey:  "k",
		Model:   "m",
	}, st, WithMaxRetries(0))
	router.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "ping"}}}

	// 3 consecutive 503 failures trip the single-provider circuit breaker.
	for i := 0; i < 3; i++ {
		if _, err := router.Complete(context.Background(), req, "triage", false); err == nil {
			t.Fatalf("attempt %d: expected 503 error", i+1)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3", hits.Load())
	}

	// While open, calls MUST fast-fail with ErrCircuitOpen and ZERO HTTP requests.
	for i := 0; i < 3; i++ {
		_, err := router.Complete(context.Background(), req, "triage", false)
		if !errors.Is(err, ErrCircuitOpen) {
			t.Fatalf("open call %d: err = %v, want ErrCircuitOpen", i, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("provider hit while single-provider breaker open: hits=%d, want 3", hits.Load())
	}

	// Advance past 60s cooldown and mark healthy -> half-open probe recovers & closes breaker.
	healthy.Store(true)
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()

	resp, err := router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "recovered" {
		t.Fatalf("half-open recovery failed: resp=%+v err=%v", resp, err)
	}
	if hits.Load() != 4 {
		t.Fatalf("hits = %d, want 4", hits.Load())
	}
}

func TestCircuitBreaker401FiveMinuteCooldownAndResetOnUpdateConfig(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer good-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"Invalid API key. Manage keys at https://opencode.ai/console/org_secret123/keys"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	cfg := config.ProviderConfig{Preset: "custom", BaseURL: srv.URL, APIKey: "bad-key", Model: "m"}
	router := NewRouter(cfg, st, WithMaxRetries(0))
	router.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "ping"}}}

	// First 401 sanitizes upstream URL and immediately opens a 5-minute breaker.
	_, err := router.Complete(context.Background(), req, "triage", false)
	if err == nil {
		t.Fatal("expected HTTP 401 error")
	}
	if strings.Contains(err.Error(), "https://opencode.ai") || strings.Contains(err.Error(), "org_secret123") {
		t.Fatalf("upstream URL was not sanitized in error message: %v", err)
	}
	if !strings.Contains(err.Error(), "[url omitted]") {
		t.Fatalf("expected [url omitted] placeholder in sanitized error: %v", err)
	}

	// Even 4 minutes later, single-provider breaker stays open (0 extra HTTP calls).
	clockMu.Lock()
	now = now.Add(4 * time.Minute)
	clockMu.Unlock()
	_, err = router.Complete(context.Background(), req, "triage", false)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen at +4m after 401, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}

	// UpdateConfig resets the breaker immediately so a fixed API key works right away.
	cfg.APIKey = "good-key"
	router.UpdateConfig(cfg)
	resp, err := router.Complete(context.Background(), req, "triage", false)
	if err != nil || resp.Content != "ok" {
		t.Fatalf("expected immediate recovery after UpdateConfig, got resp=%+v err=%v", resp, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits = %d, want 2", hits.Load())
	}
}

func TestCircuitBreaker429ResetWindowParsingAndCap10m(t *testing.T) {
	if d := parseRateLimitReset("", "Rate limit exceeded; resets in 7m. Visit https://opencode.ai/console/org_1/go?use_balance=1"); d != 7*time.Minute {
		t.Fatalf("parseRateLimitReset(7m) = %v, want 7m", d)
	}
	if d := parseRateLimitReset("120", ""); d != 2*time.Minute {
		t.Fatalf("parseRateLimitReset(Retry-After: 120) = %v, want 2m", d)
	}
	if d := parseRateLimitReset("", "Usage limit reached; resets in 45m"); d != 10*time.Minute {
		t.Fatalf("parseRateLimitReset(45m cap) = %v, want 10m", d)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"Quota exceeded; resets in 7m. To keep going visit https://opencode.ai/console/org_x/go?use_balance=1"}}`))
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	router := NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: srv.URL, APIKey: "k", Model: "m"}, st, WithMaxRetries(0))
	router.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "ping"}}}

	// Single 429 with "resets in 7m" opens breaker immediately for 7m.
	_, err := router.Complete(context.Background(), req, "triage", false)
	if err == nil || strings.Contains(err.Error(), "https://opencode.ai") {
		t.Fatalf("unexpected 429 error: %v", err)
	}

	// Still open at +6m -> ErrCircuitOpen with 0 extra HTTP hits.
	clockMu.Lock()
	now = now.Add(6 * time.Minute)
	clockMu.Unlock()
	if _, err := router.Complete(context.Background(), req, "triage", false); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected ErrCircuitOpen at +6m, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}

	// After 7m+1s -> half-open probe fires.
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()
	_, _ = router.Complete(context.Background(), req, "triage", false)
	if hits.Load() != 2 {
		t.Fatalf("expected half-open probe at +7m1s (hits=2), got %d", hits.Load())
	}
}

func TestTier1ModelAwarePricingAndFallbackNoFlashWildcard(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	// 1. Switching Tier-1 model on openrouter preset without changing preset rates applies defaultPricingForModel.
	r := NewRouter(config.ProviderConfig{
		Preset:              "openrouter",
		BaseURL:             "https://openrouter.ai/api/v1",
		APIKey:              "sk-or",
		Model:               "anthropic/claude-opus-4",
		InputCostPerM:       0.15,
		OutputCostPerM:      0.60,
		CachedInputCostPerM: 0.003,
	}, st)
	r.mu.RLock()
	p := r.tier1.Pricing()
	r.mu.RUnlock()
	if p.InputCostPerM != 15.0 || p.OutputCostPerM != 75.0 || p.CachedInputCostPerM != 1.50 {
		t.Fatalf("Tier-1 claude-opus-4 pricing = %+v, want 15/75/1.5", p)
	}

	// 2. Explicit pricing entries for deepseek-v4.1-flash-fast, deepseek-v4.1-flash-1214, deepseek-flash, opencode.
	cases := []struct {
		model               string
		in, out, cachedRate float64
	}{
		{"deepseek-v4.1-flash-fast", 0.45, 1.80, 0.045},
		{"opencode", 0.45, 1.80, 0.045},
		{"deepseek/deepseek-v4.1-flash-1214", 0.15, 0.60, 0.003},
		{"deepseek-flash", 0.15, 0.60, 0.003},
	}
	for _, tc := range cases {
		got := defaultPricingForModel(tc.model)
		if got.InputCostPerM != tc.in || got.OutputCostPerM != tc.out || got.CachedInputCostPerM != tc.cachedRate {
			t.Errorf("defaultPricingForModel(%q) = %+v, want %v/%v/%v", tc.model, got, tc.in, tc.out, tc.cachedRate)
		}
	}

	// 3. fallbackPricingFor MUST NOT map arbitrary "flash" model names to $0.003 cached rate.
	fbP := fallbackPricingFor(config.ProviderConfig{
		Preset:         "openrouter",
		Model:          "deepseek/deepseek-v4.1-flash-1214",
		FallbackPreset: "openrouter",
	}, "openrouter", "https://openrouter.ai/api/v1", "vendor/custom-flash-ultra")
	if fbP.CachedInputCostPerM == 0.003 {
		t.Fatalf("fallbackPricingFor mapped arbitrary 'flash' model to $0.003 cached: %+v", fbP)
	}
	if fbP.InputCostPerM != 3.0 || fbP.OutputCostPerM != 15.0 {
		t.Fatalf("expected conservative default pricing for unknown flash model, got %+v", fbP)
	}

	// 4. CalculateCost with cached_input_cost_per_m: 0 and InputCostPerM > 0 bills at InputCostPerM.
	cost := CalculateCost(1_000_000, 0, 900_000, Pricing{
		InputCostPerM:       3.0,
		OutputCostPerM:      15.0,
		CachedInputCostPerM: 0,
	})
	if math.Abs(cost-3.0) > 1e-9 {
		t.Fatalf("CalculateCost(cached_input_cost_per_m:0) = %f, want 3.0 (not free)", cost)
	}
}

func TestRouterTestConnectionChecksBudgetRecordsUsageAndPreservesHalfOpen(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"pong"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	r := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		APIKey:         "sk-test",
		Model:          "m",
		InputCostPerM:  1.0,
		OutputCostPerM: 2.0,
		DailyBudgetUSD: 1.0,
	}, st, WithMaxRetries(0))

	// Simulate an in-flight half-open probe owned by another goroutine.
	r.cbMu.Lock()
	r.cbHalfOpen = true
	r.cbMu.Unlock()

	if err := r.TestConnection(context.Background()); err != nil {
		t.Fatalf("TestConnection: %v", err)
	}

	// TestConnection MUST NOT clear cbHalfOpen (must call recordPrimarySuccess(false)).
	r.cbMu.Lock()
	stillHalfOpen := r.cbHalfOpen
	r.cbMu.Unlock()
	if !stillHalfOpen {
		t.Fatal("TestConnection cleared cbHalfOpen belonging to another probe")
	}

	// TestConnection MUST record usage in store.
	today := time.Now().UTC().Format("2006-01-02")
	usage, err := st.ListLLMUsage(context.Background(), today, 10)
	if err != nil || len(usage) != 1 || usage[0].Task != "test_connection" {
		t.Fatalf("expected recorded test_connection usage, got len=%d err=%v usage=%+v", len(usage), err, usage)
	}

	// When daily budget is exhausted, TestConnection MUST reject with ErrBudgetExceeded.
	_ = st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID: "exhausted", Date: today, Provider: "custom", Model: "m", Tier: "tier1", CostUSD: 2.0, CreatedAt: time.Now().UTC(),
	})
	if err := r.TestConnection(context.Background()); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("TestConnection after budget cap = %v, want ErrBudgetExceeded", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 total HTTP hit (blocked after budget cap), got %d", hits.Load())
	}
}

func TestHigh10CustomAndNonKeylessLoopbackPricingNeverZero(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	// 1. Tier-1 custom preset on loopback (e.g. LiteLLM proxy) with omitted rates MUST NOT be $0.
	rCustom := NewRouter(config.ProviderConfig{
		Preset:  "custom",
		BaseURL: "http://127.0.0.1:4000/v1",
		Model:   "anthropic/claude-opus-4",
	}, st)
	rCustom.mu.RLock()
	t1p := rCustom.tier1.Pricing()
	rCustom.mu.RUnlock()
	if t1p.InputCostPerM != 15.0 || t1p.OutputCostPerM != 75.0 {
		t.Fatalf("custom loopback proxy Tier-1 pricing = %+v, want 15/75", t1p)
	}

	// 2. Explicit keyless preset (ollama) on NON-loopback URL MUST NOT be $0.
	rRemoteOllama := NewRouter(config.ProviderConfig{
		Preset:  "ollama",
		BaseURL: "https://remote-llm.example.com/v1",
		Model:   "gpt-4o",
	}, st)
	rRemoteOllama.mu.RLock()
	rop := rRemoteOllama.tier1.Pricing()
	rRemoteOllama.mu.RUnlock()
	if rop.InputCostPerM != 2.50 || rop.OutputCostPerM != 10.0 {
		t.Fatalf("non-loopback ollama Tier-1 pricing = %+v, want 2.50/10.0", rop)
	}

	// 3. Explicit keyless preset (ollama) ON loopback IS $0.
	rLocalOllama := NewRouter(config.ProviderConfig{
		Preset:  "ollama",
		BaseURL: "http://127.0.0.1:11434/v1",
		Model:   "qwen2.5:7b",
	}, st)
	rLocalOllama.mu.RLock()
	lop := rLocalOllama.tier1.Pricing()
	rLocalOllama.mu.RUnlock()
	if lop != (Pricing{}) {
		t.Fatalf("loopback ollama Tier-1 pricing = %+v, want $0", lop)
	}
}

func TestHigh10BlockedIPNotFailoverEligibleAndFallbackKeylessNoKeyLeak(t *testing.T) {
	if isFailoverEligible(context.Background(), netguard.ErrBlockedIP) {
		t.Fatal("netguard.ErrBlockedIP must NOT be failover-eligible")
	}

	st := store.NewMemoryStore()
	defer st.Close()
	var fbHits atomic.Int32
	fbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fbHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"fb","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer fbSrv.Close()

	rBlocked := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         "http://169.254.169.254/latest/meta-data",
		APIKey:          "sk-primary",
		Model:           "m1",
		FallbackPreset:  "local",
		FallbackBaseURL: fbSrv.URL,
		FallbackModel:   "fb",
	}, st, WithMaxRetries(0))
	_, err := rBlocked.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
	}, "triage", false)
	if !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected netguard.ErrBlockedIP, got %v", err)
	}
	if fbHits.Load() != 0 {
		t.Fatalf("blocked IP triggered fallback (%d hits, want 0)", fbHits.Load())
	}

	// Keyless fallback preset pointing at same URL as primary MUST NOT inherit primary APIKey.
	rKeylessFB := NewRouter(config.ProviderConfig{
		Preset:          "custom",
		BaseURL:         "http://127.0.0.1:11434/v1",
		APIKey:          "sk-secret-do-not-inherit",
		Model:           "m1",
		FallbackPreset:  "ollama",
		FallbackBaseURL: "http://127.0.0.1:11434/v1",
		FallbackModel:   "qwen2.5:7b",
	}, st)
	rKeylessFB.mu.RLock()
	gotFBKey := rKeylessFB.fallback.apiKey
	rKeylessFB.mu.RUnlock()
	if gotFBKey != "" {
		t.Fatalf("keyless fallback preset inherited primary APIKey %q, want empty", gotFBKey)
	}
}

func TestHigh10BreakerEpochRaceInUpdateConfig(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	oldStarted := make(chan struct{})
	releaseOld := make(chan struct{})
	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(oldStarted)
		<-releaseOld
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"old bad key"}}`))
	}))
	defer oldSrv.Close()

	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"new-m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"new-ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":3}}`))
	}))
	defer newSrv.Close()

	r := NewRouter(config.ProviderConfig{
		Preset:  "custom",
		BaseURL: oldSrv.URL,
		APIKey:  "old-bad-key",
		Model:   "old-m",
	}, st, WithMaxRetries(0))

	doneOld := make(chan error, 1)
	go func() {
		_, err := r.Complete(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "stale"}},
		}, "triage", false)
		doneOld <- err
	}()

	select {
	case <-oldStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stale request to start")
	}

	// Hot-reload to healthy new provider while stale 401 request is still in-flight.
	r.UpdateConfig(config.ProviderConfig{
		Preset:  "custom",
		BaseURL: newSrv.URL,
		APIKey:  "new-good-key",
		Model:   "new-m",
	})

	// Let stale 401 complete: it MUST NOT trip the new provider's circuit breaker!
	close(releaseOld)
	if err := <-doneOld; err == nil {
		t.Fatal("expected stale call to fail with 401")
	}

	resp, err := r.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "fresh"}},
	}, "triage", false)
	if err != nil || resp.Content != "new-ok" {
		t.Fatalf("stale 401 corrupted new config circuit breaker: resp=%+v err=%v", resp, err)
	}
}
