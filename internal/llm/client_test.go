package llm

import (
	"context"
	"encoding/json"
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

func TestOpenRouterHeadersAndCachedTokens(t *testing.T) {
	var gotAuth, gotReferer, gotTitle string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotReferer = r.Header.Get("HTTP-Referer")
		gotTitle = r.Header.Get("X-Title")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-1",
			"model": "deepseek/deepseek-v4.1-flash-1214",
			"choices": [{
				"index": 0,
				"finish_reason": "stop",
				"message": {
					"role": "assistant",
					"content": "ok",
					"reasoning_content": "checked"
				}
			}],
			"usage": {
				"prompt_tokens": 1000,
				"completion_tokens": 200,
				"prompt_tokens_details": { "cached_tokens": 800 }
			}
		}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		Provider: "openrouter",
		BaseURL:  srv.URL,
		APIKey:   "sk-test-secret",
		Model:    "deepseek/deepseek-v4.1-flash-1214",
		Pricing: Pricing{
			InputCostPerM:       0.10,
			OutputCostPerM:      0.28,
			CachedInputCostPerM: 0.02,
		},
		HTTPReferer: "https://vigil.example",
		XTitle:      "vigil-test",
	})

	resp, err := c.Chat(context.Background(), core.LLMRequest{
		System:          "sys",
		Messages:        []core.ChatMessage{{Role: "user", Content: "hi"}},
		DisableThinking: true,
		MaxTokens:       64,
		Temperature:     0.2,
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if gotAuth != "Bearer sk-test-secret" {
		t.Errorf("Authorization = %q, want Bearer sk-test-secret", gotAuth)
	}
	if gotReferer != "https://vigil.example" {
		t.Errorf("HTTP-Referer = %q, want https://vigil.example", gotReferer)
	}
	if gotTitle != "vigil-test" {
		t.Errorf("X-Title = %q, want vigil-test", gotTitle)
	}
	if th, ok := gotBody["thinking"].(map[string]any); !ok || th["type"] != "disabled" {
		t.Errorf("expected thinking.type=disabled, got %#v", gotBody["thinking"])
	}
	if _, hasTools := gotBody["tools"]; hasTools {
		t.Errorf("expected tools omitted when empty, got %#v", gotBody["tools"])
	}
	if resp.CachedTokens != 800 {
		t.Errorf("CachedTokens = %d, want 800", resp.CachedTokens)
	}
	if resp.ReasoningContent != "checked" {
		t.Errorf("ReasoningContent = %q, want checked", resp.ReasoningContent)
	}
	// uncached 200 * 0.10 + cached 800 * 0.02 + output 200 * 0.28 = (20 + 16 + 56) / 1e6
	wantCost := 92.0 / 1_000_000.0
	if math.Abs(resp.CostUSD-wantCost) > 1e-12 {
		t.Errorf("CostUSD = %.12f, want %.12f", resp.CostUSD, wantCost)
	}
}

func TestDeepSeekCacheHitTokensFallbackAndReasoningPreservation(t *testing.T) {
	var turn int
	var secondReqMsgs []map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode req: %v", err)
		}
		turn++
		w.Header().Set("Content-Type", "application/json")
		if turn == 1 {
			_, _ = w.Write([]byte(`{
				"model": "deepseek-flash",
				"choices": [{
					"index": 0,
					"finish_reason": "tool_calls",
					"message": {
						"role": "assistant",
						"content": "",
						"reasoning_content": "step-1-thought",
						"tool_calls": [{
							"id": "call_1",
							"type": "function",
							"function": { "name": "ps", "arguments": "{}" }
						}]
					}
				}],
				"usage": {
					"prompt_tokens": 500,
					"completion_tokens": 50,
					"prompt_cache_hit_tokens": 400
				}
			}`))
			return
		}
		if raw, ok := req["messages"].([]any); ok {
			for _, m := range raw {
				secondReqMsgs = append(secondReqMsgs, m.(map[string]any))
			}
		}
		_, _ = w.Write([]byte(`{
			"model": "deepseek-flash",
			"choices": [{
				"index": 0,
				"finish_reason": "stop",
				"message": { "role": "assistant", "content": "done" }
			}],
			"usage": {
				"prompt_tokens": 600,
				"completion_tokens": 10,
				"prompt_cache_hit_tokens": 500
			}
		}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		Provider: "deepseek",
		BaseURL:  srv.URL,
		APIKey:   "ds-secret",
		Model:    "deepseek-flash",
		Pricing:  Pricing{InputCostPerM: 0.14, OutputCostPerM: 0.28, CachedInputCostPerM: 0.014},
	})

	tools := []core.ToolSpec{{
		Name:           "ps",
		Description:    "list processes",
		Mode:           core.ToolModeReadOnly,
		ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
	}}

	r1, err := c.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "check host"}},
		Tools:    tools,
	})
	if err != nil {
		t.Fatalf("turn 1: %v", err)
	}
	if r1.CachedTokens != 400 {
		t.Fatalf("CachedTokens = %d, want 400", r1.CachedTokens)
	}
	if r1.ReasoningContent != "step-1-thought" {
		t.Fatalf("ReasoningContent = %q, want step-1-thought", r1.ReasoningContent)
	}

	_, err = c.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{
			{Role: "user", Content: "check host"},
			{Role: "assistant", Content: r1.Content, ReasoningContent: r1.ReasoningContent, ToolCalls: r1.ToolCalls},
			{Role: "tool", ToolCallID: "call_1", Name: "ps", Content: "pid 1 systemd"},
		},
		Tools: tools,
	})
	if err != nil {
		t.Fatalf("turn 2: %v", err)
	}
	if len(secondReqMsgs) != 3 {
		t.Fatalf("expected 3 messages in turn 2, got %d", len(secondReqMsgs))
	}
	if rc, _ := secondReqMsgs[1]["reasoning_content"].(string); rc != "step-1-thought" {
		t.Errorf("turn 2 assistant reasoning_content = %q, want step-1-thought", rc)
	}
}

func TestRetriesAndSecretRedaction(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"model": "m",
			"choices": [{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],
			"usage": {"prompt_tokens":10,"completion_tokens":5}
		}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{
		Provider:    "custom",
		BaseURL:     srv.URL,
		APIKey:      "sk-super-secret",
		Model:       "m",
		MaxRetries:  2,
		BaseBackoff: 5 * time.Millisecond,
	})
	resp, err := c.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("expected success after retry, got %v", err)
	}
	if resp.Content != "ok" || attempts.Load() != 3 {
		t.Fatalf("got content=%q attempts=%d, want ok/3", resp.Content, attempts.Load())
	}

	// Verify API key is redacted from 400 error body and not retried.
	var badAttempts atomic.Int32
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badAttempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad key sk-super-secret"}}`))
	}))
	defer badSrv.Close()

	c2 := NewClient(ClientConfig{
		Provider:    "custom",
		BaseURL:     badSrv.URL,
		APIKey:      "sk-super-secret",
		Model:       "m",
		MaxRetries:  2,
		BaseBackoff: 5 * time.Millisecond,
	})
	_, err = c2.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err == nil {
		t.Fatal("expected error on HTTP 400")
	}
	if strings.Contains(err.Error(), "sk-super-secret") {
		t.Errorf("error leaked raw API key: %v", err)
	}
	if badAttempts.Load() != 1 {
		t.Errorf("expected 1 attempt on 400, got %d", badAttempts.Load())
	}
}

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

	// Verify Tier-2 client preserves non-zero pricing instead of zeroing out cost.
	router.mu.RLock()
	t2Pricing := router.tier2.Pricing()
	router.mu.RUnlock()
	if t2Pricing.InputCostPerM != 10.0 || t2Pricing.OutputCostPerM != 10.0 {
		t.Errorf("expected Tier-2 pricing inherited (10/10), got %+v", t2Pricing)
	}
	// Verify SetTier2Pricing overrides Tier-2 pricing cleanly.
	router.SetTier2Pricing(Pricing{InputCostPerM: 3.0, OutputCostPerM: 15.0, CachedInputCostPerM: 0.3})
	router.mu.RLock()
	t2Pricing = router.tier2.Pricing()
	router.mu.RUnlock()
	if t2Pricing.InputCostPerM != 3.0 || t2Pricing.OutputCostPerM != 15.0 {
		t.Errorf("expected overridden Tier-2 pricing (3/15), got %+v", t2Pricing)
	}
}

func TestCalculateCostZeroCachedRateAndTemperatureZero(t *testing.T) {
	// CachedInputCostPerM == 0 must stay 0 (free cached tokens), not fall back to InputCostPerM.
	cost := CalculateCost(1_000_000, 0, 500_000, Pricing{
		InputCostPerM:       1.0,
		OutputCostPerM:      2.0,
		CachedInputCostPerM: 0.0,
	})
	if math.Abs(cost-0.5) > 1e-9 {
		t.Fatalf("CalculateCost with 0 cached rate = %f, want 0.5", cost)
	}
	// Negative CachedInputCostPerM triggers fallback to InputCostPerM.
	costFallback := CalculateCost(1_000_000, 0, 500_000, Pricing{
		InputCostPerM:       1.0,
		OutputCostPerM:      2.0,
		CachedInputCostPerM: -1.0,
	})
	if math.Abs(costFallback-1.0) > 1e-9 {
		t.Fatalf("CalculateCost with -1 cached rate = %f, want 1.0", costFallback)
	}
	// Negative input/output rates must be clamped to >= 0 so cost can never go negative.
	negCost := CalculateCost(1_000_000, 1_000_000, 500_000, Pricing{
		InputCostPerM:       -5.0,
		OutputCostPerM:      -10.0,
		CachedInputCostPerM: -2.0,
	})
	if negCost != 0 {
		t.Fatalf("CalculateCost with negative rates = %f, want 0", negCost)
	}

	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, Model: "m"})
	if _, err := c.Chat(context.Background(), core.LLMRequest{
		Messages:    []core.ChatMessage{{Role: "user", Content: "hi"}},
		Temperature: 0,
	}); err != nil {
		t.Fatal(err)
	}
	temp, ok := gotBody["temperature"].(float64)
	if !ok || temp != 0 {
		t.Fatalf("expected explicit temperature=0 in request JSON, got %#v", gotBody["temperature"])
	}
}

func TestOpenCodeHeadersAttached(t *testing.T) {
	var sessions, reqIDs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sessions = append(sessions, r.Header.Get("x-opencode-session"))
		reqIDs = append(reqIDs, r.Header.Get("x-opencode-request"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"deepseek-v4.1-flash-fast","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{Provider: "opencode", BaseURL: srv.URL, Model: "deepseek-v4.1-flash-fast"})
	for i := 0; i < 2; i++ {
		if _, err := c.Chat(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "ping"}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(sessions) != 2 || !strings.HasPrefix(sessions[0], "vigil-") || sessions[0] != sessions[1] {
		t.Fatalf("expected stable vigil-* x-opencode-session across requests, got %v", sessions)
	}
	if reqIDs[0] != "req-1" || reqIDs[1] != "req-2" {
		t.Fatalf("expected incrementing x-opencode-request headers, got %v", reqIDs)
	}
}

func TestDisableThinkingGatedByProviderAndUsageCostParsed(t *testing.T) {
	var customBody, deepseekBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["model"] == "custom-m" {
			customBody = body
		} else {
			deepseekBody = body
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50,"cost":0.042}}`))
	}))
	defer srv.Close()

	customClient := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, Model: "custom-m"})
	resp, err := customClient.Chat(context.Background(), core.LLMRequest{
		Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
		DisableThinking: true,
	})
	if err != nil {
		t.Fatalf("custom Chat: %v", err)
	}
	if _, hasThinking := customBody["thinking"]; hasThinking {
		t.Fatalf("custom provider should omit thinking field, got %#v", customBody["thinking"])
	}
	if math.Abs(resp.CostUSD-0.042) > 1e-9 {
		t.Fatalf("expected provider usage.cost=0.042, got %f", resp.CostUSD)
	}

	dsClient := NewClient(ClientConfig{Provider: "deepseek", BaseURL: srv.URL, Model: "deepseek-chat"})
	if _, err := dsClient.Chat(context.Background(), core.LLMRequest{
		Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
		DisableThinking: true,
	}); err != nil {
		t.Fatalf("deepseek Chat: %v", err)
	}
	if th, ok := deepseekBody["thinking"].(map[string]any); !ok || th["type"] != "disabled" {
		t.Fatalf("deepseek provider should send thinking.type=disabled, got %#v", deepseekBody["thinking"])
	}
}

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

func TestWithTimeoutAbove60sNotCapped(t *testing.T) {
	c := NewClient(ClientConfig{Provider: "custom", BaseURL: "http://example.invalid", Model: "m"}, WithTimeout(120*time.Second))
	if c.timeout != 120*time.Second {
		t.Fatalf("c.timeout = %v, want 120s", c.timeout)
	}
	if c.httpClient.Timeout != 0 {
		t.Fatalf("default httpClient.Timeout = %v, want 0 so WithTimeout(>60s) is not capped", c.httpClient.Timeout)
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
				Messages: []core.ChatMessage{{Role: "user", Content: "check"}},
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
