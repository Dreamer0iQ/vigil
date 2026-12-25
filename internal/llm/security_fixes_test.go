package llm

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

func TestDailyBudgetEnforcedWhenEstUSDIsZeroOnNonLocalProvider(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Upstream reports real usage.cost even though local config had $0/$0/$0 rates.
		_, _ = w.Write([]byte(`{"model":"openrouter/paid","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50,"cost":1.25}}`))
	}))
	defer srv.Close()

	// Preset "openrouter" with $0/$0/$0 explicit rates still resolves non-zero pricing
	// AND honors OpenRouter's usage.cost ($1.25), capping call 2 with ErrBudgetExceeded.
	r := NewRouter(config.ProviderConfig{
		Preset:         "openrouter",
		BaseURL:        srv.URL,
		APIKey:         "sk-or",
		Model:          "openrouter/paid",
		DailyBudgetUSD: 1.00,
		InputCostPerM:  0,
		OutputCostPerM: 0,
	}, st, WithMaxRetries(0))

	req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "first"}}}
	// Call 1 succeeds when daily spend is $0 and records $1.25 from OpenRouter usage.cost.
	if _, err := r.Complete(context.Background(), req, "triage", false); err != nil {
		t.Fatalf("first call unexpected error: %v", err)
	}
	// Call 2 MUST fail with ErrBudgetExceeded!
	if _, err := r.Complete(context.Background(), req, "triage", false); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("second call after cap hit: err=%v, want ErrBudgetExceeded", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("HTTP hits = %d, want 1", hits.Load())
	}

	// Preset "custom" with $0/$0/$0 rates MUST NEVER default to $0 pricing (falls back to defaultPricingForModel).
	rCustom := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		APIKey:         "sk-custom",
		Model:          "openrouter/paid",
		DailyBudgetUSD: 1.00,
		InputCostPerM:  0,
		OutputCostPerM: 0,
	}, st, WithMaxRetries(0))
	rCustom.mu.RLock()
	cp := rCustom.tier1.Pricing()
	rCustom.mu.RUnlock()
	if cp.InputCostPerM <= 0 || cp.OutputCostPerM <= 0 {
		t.Fatalf("custom preset with unset costs defaulted to $0 pricing: %+v", cp)
	}
}

func TestReserveBudgetEnforcesHeadroomEvenWhenInFlightIsZero(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"claude-opus-4","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":100}}`))
	}))
	defer srv.Close()

	// Single call estimated cost (estOut=4096 * $75/1M = $0.3072) exceeds $0.10 budget even when inFlight == 0.
	r := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		Model:          "claude-opus-4",
		DailyBudgetUSD: 0.10,
		InputCostPerM:  15.0,
		OutputCostPerM: 75.0,
	}, st, WithMaxRetries(0))

	_, err := r.Complete(context.Background(), core.LLMRequest{
		Messages:  []core.ChatMessage{{Role: "user", Content: "expensive prompt"}},
		MaxTokens: 4096,
	}, "triage", false)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded when inFlight==0 and estUSD > budgetUSD, got: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP hits when single call exceeds budget, got %d", hits.Load())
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

func TestHTTP400DoesNotRetry8x(t *testing.T) {
	t.Run("context_length_400_short_circuits_with_zero_retries", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"This model's maximum context length is 128000 tokens. However, your messages resulted in 140000 tokens."}}`))
		}))
		defer srv.Close()

		// Claude + openrouter + DisableThinking + WithJSONObjectFormat triggers all 3 capability flags.
		c := NewClient(ClientConfig{
			Provider: "openrouter",
			BaseURL:  srv.URL,
			APIKey:   "sk-test",
			Model:    "anthropic/claude-3.7-sonnet",
		}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		_, err := c.Chat(ctx, core.LLMRequest{
			System:          "sys",
			Messages:        []core.ChatMessage{{Role: "user", Content: "huge prompt"}},
			Tools:           []core.ToolSpec{{Name: "t", Description: "d"}},
			DisableThinking: true,
		})
		if err == nil {
			t.Fatal("expected HTTP 400 error")
		}
		if attempts.Load() != 1 {
			t.Fatalf("context-length 400 retried %d times (want 1 total attempt, 0 retries)", attempts.Load())
		}
	})

	t.Run("model_not_found_and_auth_400_short_circuit", func(t *testing.T) {
		for _, msg := range []string{
			`{"error":{"message":"model_not_found: unknown model foo"}}`,
			`{"error":{"message":"invalid_api_key provided"}}`,
		} {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(msg))
			}))
			c := NewClient(ClientConfig{
				Provider: "openrouter",
				BaseURL:  srv.URL,
				APIKey:   "sk-test",
				Model:    "anthropic/claude-3.7-sonnet",
			}, WithMaxRetries(0))
			_, _ = c.Chat(WithJSONObjectFormat(context.Background()), core.LLMRequest{
				System:          "sys",
				Messages:        []core.ChatMessage{{Role: "user", Content: "hi"}},
				DisableThinking: true,
			})
			srv.Close()
			if attempts.Load() != 1 {
				t.Fatalf("non-capability 400 (%s) made %d attempts, want 1", msg, attempts.Load())
			}
		}
	})

	t.Run("opaque_400_bounded_well_below_8_attempts", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"opaque bad request"}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{
			Provider: "openrouter",
			BaseURL:  srv.URL,
			APIKey:   "sk-test",
			Model:    "anthropic/claude-3.7-sonnet",
		}, WithMaxRetries(0))
		_, err := c.Chat(WithJSONObjectFormat(context.Background()), core.LLMRequest{
			System:          "sys",
			Messages:        []core.ChatMessage{{Role: "user", Content: "hi"}},
			Tools:           []core.ToolSpec{{Name: "t", Description: "d"}},
			DisableThinking: true,
		})
		if err == nil {
			t.Fatal("expected opaque 400 error")
		}
		if attempts.Load() > 4 {
			t.Fatalf("opaque 400 triggered retry storm: %d attempts (want <= 4, never 8x)", attempts.Load())
		}
	})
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

func TestLLMNetguardNAT64MulticastAndURLErrorSanitization(t *testing.T) {
	// RFC 8215 NAT64, multicast, 6to4, Teredo, site-local, SIIT must all be blocked.
	for _, raw := range []string{
		"64:ff9b:1::1",
		"224.0.0.1",
		"ff02::1",
		"2002::1",
		"2001::1",
		"fec0::1",
		"::ffff:0:192.0.2.1",
	} {
		addr := netip.MustParseAddr(raw)
		if _, blocked := isBlockedLLMEgressIP(addr); !blocked {
			t.Errorf("expected %s blocked via netguard", raw)
		}
	}

	// URL token / userinfo / query secret must be stripped via netguard.SanitizeURLError.
	c := NewClient(ClientConfig{
		Provider: "custom",
		BaseURL:  "http://user:super-secret-pass@127.0.0.1:1/secret-path?api_key=leaked-query-secret",
		Model:    "m",
	}, WithMaxRetries(0))
	_, err := c.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
	})
	if err == nil {
		t.Fatal("expected dial error")
	}
	for _, secret := range []string{"super-secret-pass", "secret-path", "leaked-query-secret"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("URL secret %q leaked in LLM transport error: %v", secret, err)
		}
	}

	// Direct RFC 8215 NAT64 target must fail with netguard.ErrBlockedIP.
	cNat := NewClient(ClientConfig{
		Provider: "custom",
		BaseURL:  "http://[64:ff9b:1::1]/v1",
		Model:    "m",
	}, WithMaxRetries(0))
	_, err = cNat.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
	})
	if !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected netguard.ErrBlockedIP for 64:ff9b:1::1, got: %v", err)
	}
}
