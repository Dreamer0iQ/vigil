package llm

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestRouterBudgetUsageStatusAndHotReload(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var tier1Calls, tier2Calls atomic.Int32
	t1Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tier1Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "cheap-flash",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"t1"}}],
			"usage": {"prompt_tokens":1000,"completion_tokens":100,"prompt_cache_hit_tokens":750}
		}`))
	}))
	defer t1Srv.Close()

	t2Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tier2Calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "deep-tier2",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"t2"}}],
			"usage": {"prompt_tokens":500,"completion_tokens":100}
		}`))
	}))
	defer t2Srv.Close()

	router := NewRouter(config.ProviderConfig{
		Preset:              "custom",
		BaseURL:             t1Srv.URL,
		APIKey:              "key-1",
		Model:               "cheap-flash",
		Tier2Enabled:        true,
		Tier2BaseURL:        t2Srv.URL,
		Tier2APIKey:         "key-2",
		Tier2Model:          "deep-tier2",
		DailyBudgetUSD:      1.0,
		InputCostPerM:       10.0,
		OutputCostPerM:      10.0,
		CachedInputCostPerM: 2.0,
	}, st, WithBaseBackoff(5*time.Millisecond))

	if _, err := router.Complete(context.Background(), core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "a"}}}, "triage", false); err != nil {
		t.Fatalf("tier1 Complete: %v", err)
	}
	if _, err := router.Complete(context.Background(), core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "b"}}}, "triage", true); err != nil {
		t.Fatalf("tier2 Complete: %v", err)
	}
	if tier1Calls.Load() != 1 || tier2Calls.Load() != 1 {
		t.Fatalf("calls t1=%d t2=%d, want 1/1", tier1Calls.Load(), tier2Calls.Load())
	}

	status := router.Status(context.Background())
	if !status.OK || !status.HasAPIKey || status.Tier2Model != "deep-tier2" {
		t.Errorf("unexpected status: %+v", status)
	}
	// 750 cached out of 1500 total tokens in = 50%
	if math.Abs(status.CacheHitPct-50.0) > 0.01 {
		t.Errorf("CacheHitPct = %.2f, want 50.0", status.CacheHitPct)
	}

	// Exhaust daily budget and verify ErrBudgetExceeded.
	now := time.Now().UTC()
	if err := st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID:        "llm_spent",
		Date:      now.Format("2006-01-02"),
		Provider:  "custom",
		Model:     "cheap-flash",
		Tier:      "tier1",
		CostUSD:   2.0,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("record usage: %v", err)
	}
	_, err := router.Complete(context.Background(), core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "c"}}}, "triage", false)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("err = %v, want ErrBudgetExceeded", err)
	}

	// Hot-reload to higher budget and verify call works again.
	cfg := router.Config()
	cfg.DailyBudgetUSD = 10.0
	router.UpdateConfig(cfg)
	if _, err := router.Complete(context.Background(), core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "d"}}}, "triage", false); err != nil {
		t.Fatalf("after hot-reload Complete: %v", err)
	}

	// Non-keyless loopback Tier-2 URL (preset "custom") MUST NOT bypass pricing at $0;
	// it falls back to conservative defaultPricingForModel ($3/$15).
	router.mu.RLock()
	t2LoopbackPricing := router.tier2.Pricing()
	router.mu.RUnlock()
	if t2LoopbackPricing.InputCostPerM != 3.0 || t2LoopbackPricing.OutputCostPerM != 15.0 {
		t.Errorf("expected conservative default pricing (3/15) for non-keyless loopback Tier-2 URL, got %+v", t2LoopbackPricing)
	}

	// Verify remote Tier-2 client uses conservative default pricing ($3/$15) for unknown models rather than Tier-1 rates.
	cfg.Tier2BaseURL = "https://api.example.invalid/v1"
	router.UpdateConfig(cfg)
	router.mu.RLock()
	t2Pricing := router.tier2.Pricing()
	router.mu.RUnlock()
	if t2Pricing.InputCostPerM != 3.0 || t2Pricing.OutputCostPerM != 15.0 {
		t.Errorf("expected conservative Tier-2 default pricing (3/15), got %+v", t2Pricing)
	}
	// Verify SetTier2Pricing overrides Tier-2 pricing cleanly.
	router.SetTier2Pricing(Pricing{InputCostPerM: 5.0, OutputCostPerM: 25.0, CachedInputCostPerM: 0.5})
	router.mu.RLock()
	t2Pricing = router.tier2.Pricing()
	router.mu.RUnlock()
	if t2Pricing.InputCostPerM != 5.0 || t2Pricing.OutputCostPerM != 25.0 {
		t.Errorf("expected overridden Tier-2 pricing (5/25), got %+v", t2Pricing)
	}
}

func TestRouterConcurrentBudgetEnforcement(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(35 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		// 1000 tokens * $10/1M = $0.01 per call (equals full daily budget)
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":500,"completion_tokens":500}}`))
	}))
	defer srv.Close()

	router := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		Model:          "m",
		DailyBudgetUSD: 0.01,
		InputCostPerM:  10.0,
		OutputCostPerM: 10.0,
	}, st, WithMaxRetries(0))

	const workers = 10
	var wg sync.WaitGroup
	var succeeded, budgetErrs atomic.Int32
	startCh := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			_, err := router.Complete(context.Background(), core.LLMRequest{
				Messages:  []core.ChatMessage{{Role: "user", Content: "check"}},
				MaxTokens: 512,
			}, "triage", false)
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrBudgetExceeded) {
				budgetErrs.Add(1)
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	close(startCh)
	wg.Wait()

	if hits.Load() != 1 || succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 call admitted under $0.01 budget, got hits=%d succeeded=%d", hits.Load(), succeeded.Load())
	}
	if budgetErrs.Load() != workers-1 {
		t.Fatalf("expected %d ErrBudgetExceeded errors, got %d", workers-1, budgetErrs.Load())
	}
}

func TestUsageCostZeroFallsBackToCalculatedPricing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Simulate OpenCode Go returning usage.cost = 0 alongside real token counts.
		_, _ = w.Write([]byte(`{
			"model": "deepseek-v4.1-flash-fast",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],
			"usage": {"prompt_tokens": 1000000, "completion_tokens": 500000, "cost": 0}
		}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		Provider: "opencode",
		BaseURL:  srv.URL,
		Model:    "deepseek-v4.1-flash-fast",
		Pricing:  Pricing{InputCostPerM: 0.15, OutputCostPerM: 0.60, CachedInputCostPerM: 0.003},
	})
	resp, err := c.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	want := 0.15 + 0.30 // 1M * 0.15 + 0.5M * 0.60 = $0.45
	if math.Abs(resp.CostUSD-want) > 1e-9 {
		t.Fatalf("CostUSD = %.9f, want %.9f (must not under-bill when usage.cost == 0)", resp.CostUSD, want)
	}
}

func TestRouterZeroCostCallsRunConcurrently(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	const workers = 5
	var inFlight atomic.Int32
	allArrived := make(chan struct{})
	var closeOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inFlight.Add(1) == workers {
			closeOnce.Do(func() { close(allArrived) })
		}
		select {
		case <-allArrived:
		case <-time.After(2 * time.Second):
			t.Errorf("concurrent $0 calls were serialized (inFlight=%d, want %d)", inFlight.Load(), workers)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"local-llama","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":50,"completion_tokens":10}}`))
	}))
	defer srv.Close()

	// DailyBudgetUSD > 0 with $0 pricing on a local keyless loopback provider: must NEVER serialize concurrent calls!
	router := NewRouter(config.ProviderConfig{
		Preset:         "local",
		BaseURL:        srv.URL,
		Model:          "local-llama",
		DailyBudgetUSD: 5.0,
		InputCostPerM:  0,
		OutputCostPerM: 0,
	}, st, WithMaxRetries(0))

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := router.Complete(context.Background(), core.LLMRequest{
				Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
			}, "triage", false)
			if err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent $0 call failed: %v", err)
	}

	// Verify free ($0) calls still proceed even after paid daily spend reaches DailyBudgetUSD,
	// while paid calls are still rejected with ErrBudgetExceeded.
	now := time.Now().UTC()
	if err := st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID:        "cap-hit",
		Date:      now.Format("2006-01-02"),
		Provider:  "custom",
		Model:     "paid-model",
		Tier:      "tier2",
		CostUSD:   5.0,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("RecordLLMUsage: %v", err)
	}
	if _, err := router.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "after cap"}},
	}, "triage", false); err != nil {
		t.Fatalf("expected free ($0) call to proceed after paid cap reached, got %v", err)
	}
}

type blockingSpendStore struct {
	core.Store
	onGetDailySpend func(ctx context.Context, day string) (*core.DailySpend, error)
}

func (s *blockingSpendStore) GetDailySpend(ctx context.Context, day string) (*core.DailySpend, error) {
	if s.onGetDailySpend != nil {
		return s.onGetDailySpend(ctx, day)
	}
	return s.Store.GetDailySpend(ctx, day)
}

func TestRouterReserveBudgetDoesNotHoldBudgetMuAcrossDBIO(t *testing.T) {
	t.Run("budgetMu_not_held_during_GetDailySpend_and_epoch_catches_stale_snapshot", func(t *testing.T) {
		base := store.NewMemoryStore()
		defer base.Close()

		var getCalls atomic.Int32
		enteredFirstGet := make(chan struct{})
		releaseFirstGet := make(chan struct{})

		st := &blockingSpendStore{
			Store: base,
			onGetDailySpend: func(ctx context.Context, day string) (*core.DailySpend, error) {
				callNum := getCalls.Add(1)
				// Snapshot spend BEFORE blocking so call 1 simulates a slow DB read returning stale $0.00.
				spend, err := base.GetDailySpend(ctx, day)
				if callNum == 1 {
					close(enteredFirstGet)
					<-releaseFirstGet
				}
				return spend, err
			},
		}

		router := NewRouter(config.ProviderConfig{
			Preset:         "custom",
			BaseURL:        "https://api.example.com/v1",
			APIKey:         "sk-test",
			Model:          "m",
			DailyBudgetUSD: 1.00,
			InputCostPerM:  10.0,
			OutputCostPerM: 10.0,
		}, st, WithMaxRetries(0))

		day := time.Now().UTC().Format("2006-01-02")

		// Seed an in-flight call A reserving $0.60.
		router.budgetMu.Lock()
		router.inFlightCalls[day] = 1
		router.reservedUSD[day] = 0.60
		router.budgetMu.Unlock()

		// Goroutine B calls reserveBudget -> enters GetDailySpend and blocks.
		errCh := make(chan error, 1)
		go func() {
			errCh <- router.reserveBudget(context.Background(), day, 1.00, 0.60)
		}()

		select {
		case <-enteredFirstGet:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reserveBudget to enter GetDailySpend")
		}

		// Prove budgetMu is NOT held while GetDailySpend is executing: acquiring budgetMu
		// and running recordAndReleaseBudget must complete immediately without deadlocking!
		lockDone := make(chan struct{})
		go func() {
			router.recordAndReleaseBudget(context.Background(), day, 0.60, &core.LLMUsage{
				ID:        "u_commit_over_cap",
				Date:      day,
				Provider:  "custom",
				Model:     "m",
				Tier:      "tier1",
				CostUSD:   1.05,
				Task:      "triage",
				CreatedAt: time.Now().UTC(),
			}, "triage", "tier1")
			close(lockDone)
		}()

		select {
		case <-lockDone:
		case <-time.After(2 * time.Second):
			close(releaseFirstGet)
			t.Fatal("DEADLOCK: budgetMu was held across store.GetDailySpend DB I/O")
		}

		// Now unblock goroutine B's stale ($0.00) GetDailySpend return.
		// Because budgetEpoch advanced during recordAndReleaseBudget, B MUST re-read
		// GetDailySpend, observe $1.05 >= $1.00, and return ErrBudgetExceeded!
		close(releaseFirstGet)

		select {
		case err := <-errCh:
			if !errors.Is(err, ErrBudgetExceeded) {
				t.Fatalf("reserveBudget err = %v, want ErrBudgetExceeded after concurrent spend commit", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for reserveBudget to finish")
		}
		if getCalls.Load() < 2 {
			t.Fatalf("expected GetDailySpend re-read after epoch invalidation, calls = %d", getCalls.Load())
		}
	})

	t.Run("concurrent_slow_db_race_stress", func(t *testing.T) {
		base := store.NewMemoryStore()
		defer base.Close()

		st := &blockingSpendStore{
			Store: base,
			onGetDailySpend: func(ctx context.Context, day string) (*core.DailySpend, error) {
				// Simulate 5ms DB network latency while budgetMu is unlocked.
				time.Sleep(5 * time.Millisecond)
				return base.GetDailySpend(ctx, day)
			},
		}

		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			time.Sleep(15 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			// 1000 tokens * $10/1M = $0.01 per call
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":500,"completion_tokens":500}}`))
		}))
		defer srv.Close()

		router := NewRouter(config.ProviderConfig{
			Preset:         "custom",
			BaseURL:        srv.URL,
			Model:          "m",
			DailyBudgetUSD: 0.01,
			InputCostPerM:  10.0,
			OutputCostPerM: 10.0,
		}, st, WithMaxRetries(0))

		const workers = 12
		var wg sync.WaitGroup
		var succeeded, budgetErrs atomic.Int32
		startCh := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				_, err := router.Complete(context.Background(), core.LLMRequest{
					Messages:  []core.ChatMessage{{Role: "user", Content: "race check"}},
					MaxTokens: 512,
				}, "triage", false)
				if err == nil {
					succeeded.Add(1)
				} else if errors.Is(err, ErrBudgetExceeded) {
					budgetErrs.Add(1)
				} else {
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
		close(startCh)
		wg.Wait()

		if hits.Load() != 1 || succeeded.Load() != 1 {
			t.Fatalf("expected exactly 1 call admitted under $0.01 budget with slow DB, got hits=%d succeeded=%d", hits.Load(), succeeded.Load())
		}
		if budgetErrs.Load() != workers-1 {
			t.Fatalf("expected %d ErrBudgetExceeded, got %d", workers-1, budgetErrs.Load())
		}
	})
}

func TestRouterFreeFallbackAfterPaidBudgetExhaustedAndTier2Preset(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()

	today := time.Now().UTC().Format("2006-01-02")
	if err := st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID:        "paid-exhausted",
		Date:      today,
		Provider:  "openrouter",
		Model:     "deepseek/deepseek-v4.1-flash-1214",
		Tier:      "tier1",
		CostUSD:   2.50,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordLLMUsage: %v", err)
	}

	var primaryHits, localHits atomic.Int32
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"paid","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"paid"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer primarySrv.Close()

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"qwen2.5:14b","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"local-served"}}],"usage":{"prompt_tokens":20000,"completion_tokens":5000}}`))
	}))
	defer localSrv.Close()

	// 1. Paid Tier-1 with free local Ollama fallback: after paid daily budget is exhausted,
	//    Complete must route to the $0 local fallback without calling paid primary or returning ErrBudgetExceeded.
	r := NewRouter(config.ProviderConfig{
		Preset:          "openrouter",
		BaseURL:         primarySrv.URL,
		APIKey:          "sk-paid",
		Model:           "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:   0.15,
		OutputCostPerM:  0.60,
		FallbackPreset:  "ollama",
		FallbackBaseURL: localSrv.URL,
		FallbackModel:   "qwen2.5:14b",
		DailyBudgetUSD:  2.0,
	}, st, WithMaxRetries(0))

	resp, err := r.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "triage after paid cap"}},
	}, "triage", false)
	if err != nil {
		t.Fatalf("expected free local fallback to serve after paid budget exhaustion, got %v", err)
	}
	if resp.Content != "local-served" || resp.CostUSD != 0 {
		t.Fatalf("unexpected fallback resp: content=%q cost=%v", resp.Content, resp.CostUSD)
	}
	if primaryHits.Load() != 0 || localHits.Load() != 1 {
		t.Fatalf("expected primaryHits=0 localHits=1, got primary=%d local=%d", primaryHits.Load(), localHits.Load())
	}

	// 2. Paid Tier-1 with PAID fallback must still return ErrBudgetExceeded when cap is reached.
	rPaidFB := NewRouter(config.ProviderConfig{
		Preset:          "openrouter",
		BaseURL:         primarySrv.URL,
		APIKey:          "sk-paid",
		Model:           "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:   0.15,
		OutputCostPerM:  0.60,
		FallbackPreset:  "deepseek",
		FallbackBaseURL: localSrv.URL,
		FallbackModel:   "deepseek-flash",
		FallbackAPIKey:  "sk-ds",
		DailyBudgetUSD:  2.0,
	}, st, WithMaxRetries(0))
	if _, err := rPaidFB.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "paid fb after cap"}},
	}, "triage", false); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded for paid primary + paid fallback, got %v", err)
	}

	// 3. Tier2Preset local presets (ollama/vllm/lmstudio/local) price at $0 on loopback
	//    without leaking Tier-1 API key, and use conservative pricing on non-loopback URLs.
	for _, preset := range []string{"ollama", "vllm", "lmstudio", "local"} {
		t.Run("tier2_preset_"+preset, func(t *testing.T) {
			rT2 := NewRouter(config.ProviderConfig{
				Preset:         "openrouter",
				BaseURL:        "https://openrouter.ai/api/v1",
				APIKey:         "sk-or",
				Model:          "deepseek/deepseek-v4.1-flash-1214",
				InputCostPerM:  0.15,
				OutputCostPerM: 0.60,
				Tier2Enabled:   true,
				Tier2Preset:    preset,
				Tier2BaseURL:   "http://127.0.0.1:11434/v1",
				Tier2Model:     "custom-heavy-local",
				DailyBudgetUSD: 2.0,
			}, st, WithMaxRetries(0))
			rT2.mu.RLock()
			t2Client := rT2.tier2
			rT2.mu.RUnlock()
			if t2Client == nil {
				t.Fatalf("expected Tier-2 client for preset=%q", preset)
			}
			if p := t2Client.Pricing(); p != (Pricing{}) {
				t.Fatalf("Tier2Preset=%q loopback pricing = %+v, want $0", preset, p)
			}
			if t2Client.apiKey != "" {
				t.Fatalf("Tier2Preset=%q leaked Tier-1 API key %q", preset, t2Client.apiKey)
			}
		})
	}

	// 4. Tier2Preset: ollama with omitted Tier2BaseURL/Tier2Model uses preset defaults and $0 pricing,
	//    and live local Tier-2 serves even after paid daily spend >= DailyBudgetUSD.
	rT2Live := NewRouter(config.ProviderConfig{
		Preset:         "openrouter",
		BaseURL:        "https://openrouter.ai/api/v1",
		APIKey:         "sk-or",
		Model:          "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:  0.15,
		OutputCostPerM: 0.60,
		Tier2Enabled:   true,
		Tier2Preset:    "ollama",
		Tier2BaseURL:   localSrv.URL,
		DailyBudgetUSD: 2.0,
	}, st, WithMaxRetries(0))
	t2Resp, err := rT2Live.Complete(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "local tier2 after cap"}},
	}, "triage", true)
	if err != nil {
		t.Fatalf("expected local Tier2Preset to serve after paid cap, got %v", err)
	}
	if t2Resp.CostUSD != 0 {
		t.Fatalf("local Tier2Preset CostUSD = %v, want 0", t2Resp.CostUSD)
	}

	// 5. Commercial Tier-2 without local preset or loopback URL preserves $3/$15 conservative default.
	rCommT2 := NewRouter(config.ProviderConfig{
		Preset:         "openrouter",
		BaseURL:        "https://openrouter.ai/api/v1",
		APIKey:         "sk-or",
		Model:          "deepseek/deepseek-v4.1-flash-1214",
		InputCostPerM:  0.15,
		OutputCostPerM: 0.60,
		Tier2Enabled:   true,
		Tier2Preset:    "openrouter",
		Tier2Model:     "vendor/unset-model-xyz",
	}, st)
	rCommT2.mu.RLock()
	commP := rCommT2.tier2.Pricing()
	rCommT2.mu.RUnlock()
	if commP.InputCostPerM != 3.0 || commP.OutputCostPerM != 15.0 {
		t.Fatalf("commercial unset Tier-2 pricing = %+v, want 3.0/15.0", commP)
	}
}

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

type failingRecordStore struct {
	core.Store
	recordErr error
}

func (s *failingRecordStore) RecordLLMUsage(ctx context.Context, usage *core.LLMUsage) error {
	if s.recordErr != nil {
		return s.recordErr
	}
	return s.Store.RecordLLMUsage(ctx, usage)
}

func TestHigh10RecordLLMUsageFailurePreservesLocalSpendBudgetAndCharsDiv3(t *testing.T) {
	base := store.NewMemoryStore()
	defer base.Close()
	flaky := &failingRecordStore{Store: base, recordErr: errors.New("sqlite busy")}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"claude-opus-4","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":1000}}`))
	}))
	defer srv.Close()

	// Opus pricing: $15/M in, $75/M out. Each call with MaxTokens=2048 estimates ~$0.157.
	// Budget = $0.20: call 1 succeeds, DB write fails -> local fallback spend keeps ~$0.157,
	// so call 2 MUST fail with ErrBudgetExceeded instead of bypassing DailyBudgetUSD!
	r := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		Model:          "claude-opus-4",
		DailyBudgetUSD: 0.20,
		InputCostPerM:  15.0,
		OutputCostPerM: 75.0,
	}, flaky, WithMaxRetries(0))

	req := core.LLMRequest{
		Messages:  []core.ChatMessage{{Role: "user", Content: "triage"}},
		MaxTokens: 2048,
	}
	if _, err := r.Complete(context.Background(), req, "triage", false); err != nil {
		t.Fatalf("call 1 failed unexpectedly: %v", err)
	}
	if _, err := r.Complete(context.Background(), req, "triage", false); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("call 2 after RecordLLMUsage failure = %v, want ErrBudgetExceeded", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("HTTP hits = %d, want 1", hits.Load())
	}
	if st := r.Status(context.Background()); st.TodaySpendUSD <= 0 {
		t.Fatalf("Status.TodaySpendUSD = %v, want > 0 from local unrecorded fallback spend", st.TodaySpendUSD)
	}

	// Verify estimateRequestCost uses conservative chars/3 (not chars/4).
	p := Pricing{InputCostPerM: 3.0, OutputCostPerM: 0}
	req3k := core.LLMRequest{
		Messages:  []core.ChatMessage{{Role: "user", Content: strings.Repeat("a", 3000)}},
		MaxTokens: 1,
	}
	gotEst := estimateRequestCost(req3k, p)
	wantEst := CalculateCost(1000, 1, 0, p) // 3000 / 3 = 1000 tokens
	if math.Abs(gotEst-wantEst) > 1e-9 {
		t.Fatalf("estimateRequestCost(3000 chars) = %.9f, want %.9f (chars/3)", gotEst, wantEst)
	}
}

func TestQuotaErrorsFastFailWithoutRetryAndOpenCircuit15m(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
	}{
		{
			name: "http_402_insufficient_balance",
			code: http.StatusPaymentRequired,
			body: `{"error":{"message":"Insufficient Balance"}}`,
		},
		{
			name: "http_429_quota_without_retry_after",
			code: http.StatusTooManyRequests,
			body: `{"error":{"message":"You exceeded your current quota, please check your plan and billing details."}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := store.NewMemoryStore()
			defer st.Close()

			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			var clockMu sync.Mutex
			now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

			router := NewRouter(config.ProviderConfig{
				Preset:  "custom",
				BaseURL: srv.URL,
				APIKey:  "k-secret",
				Model:   "m",
			}, st, WithMaxRetries(3))
			router.now = func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return now
			}

			req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "ping"}}}
			_, err := router.Complete(context.Background(), req, "triage", false)
			if err == nil {
				t.Fatal("expected quota error, got nil")
			}
			// Must NOT retry when quota/balance is exhausted.
			if hits.Load() != 1 {
				t.Fatalf("hits = %d, want 1 (no retry on quota error)", hits.Load())
			}

			status := router.Status(context.Background())
			if !status.CircuitOpen || !strings.Contains(strings.ToLower(status.CircuitReason), "quota") {
				t.Fatalf("Status() = %+v, want CircuitOpen=true with quota reason", status)
			}

			// At +14m breaker must still fast-fail with zero HTTP calls.
			clockMu.Lock()
			now = now.Add(14 * time.Minute)
			clockMu.Unlock()
			if _, err := router.Complete(context.Background(), req, "triage", false); !errors.Is(err, ErrCircuitOpen) {
				t.Fatalf("err at +14m = %v, want ErrCircuitOpen", err)
			}
			if hits.Load() != 1 {
				t.Fatalf("hits at +14m = %d, want 1", hits.Load())
			}

			// After +15m2s half-open probe fires.
			clockMu.Lock()
			now = now.Add(62 * time.Second)
			clockMu.Unlock()
			_, _ = router.Complete(context.Background(), req, "triage", false)
			if hits.Load() != 2 {
				t.Fatalf("hits at +15m2s = %d, want 2", hits.Load())
			}
		})
	}
}

func TestBudgetExceededSetsProviderStatusFlag(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	today := time.Now().UTC().Format("2006-01-02")
	_ = st.RecordLLMUsage(context.Background(), &core.LLMUsage{
		ID:      "u-cap",
		Date:    today,
		CostUSD: 5.00,
	})
	router := NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        "https://api.example.invalid/v1",
		APIKey:         "k",
		Model:          "m",
		DailyBudgetUSD: 5.00,
	}, st)
	got := router.Status(context.Background())
	if !got.BudgetExceeded {
		t.Fatalf("BudgetExceeded = false, want true (status=%+v)", got)
	}
}
