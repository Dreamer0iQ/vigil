package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

func TestCalculateCostZeroCachedRateAndTemperatureZero(t *testing.T) {
	// CachedInputCostPerM == 0 with InputCostPerM > 0 must fall back to InputCostPerM (not $0.00 free).
	cost := CalculateCost(1_000_000, 0, 500_000, Pricing{
		InputCostPerM:       1.0,
		OutputCostPerM:      2.0,
		CachedInputCostPerM: 0.0,
	})
	if math.Abs(cost-1.0) > 1e-9 {
		t.Fatalf("CalculateCost with 0 cached rate = %f, want 1.0", cost)
	}
	// Explicit positive cached rate is honored.
	costDiscount := CalculateCost(1_000_000, 0, 500_000, Pricing{
		InputCostPerM:       1.0,
		OutputCostPerM:      2.0,
		CachedInputCostPerM: 0.10,
	})
	if math.Abs(costDiscount-0.55) > 1e-9 {
		t.Fatalf("CalculateCost with 0.10 cached rate = %f, want 0.55", costDiscount)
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
	// Arbitrary non-OpenRouter upstreams MUST NOT override locally calculated cost via usage.cost.
	if resp.CostUSD != 0 {
		t.Fatalf("custom provider should ignore untrusted usage.cost, got %f", resp.CostUSD)
	}

	orClient := NewClient(ClientConfig{Provider: "openrouter", BaseURL: srv.URL, Model: "openrouter-m"})
	orResp, err := orClient.Chat(context.Background(), core.LLMRequest{
		Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
		DisableThinking: true,
	})
	if err != nil {
		t.Fatalf("openrouter Chat: %v", err)
	}
	if math.Abs(orResp.CostUSD-0.042) > 1e-9 {
		t.Fatalf("expected OpenRouter usage.cost=0.042, got %f", orResp.CostUSD)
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

func TestReasoningModelOmitsTemperature(t *testing.T) {
	seen := make(map[string]bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		model, _ := body["model"].(string)
		_, hasTemp := body["temperature"]
		seen[model] = hasTemp
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer srv.Close()

	reasoningModels := []string{
		"o1", "openai/o1-preview", "o3", "o3-mini", "o4-mini",
		"deepseek-reasoner", "deepseek/deepseek-r1", "deepseek-r1-0528",
		"anthropic/claude-3.7-sonnet:thinking", "gemini-2.5-flash-thinking",
	}
	for _, m := range reasoningModels {
		c := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, Model: m})
		if _, err := c.Chat(context.Background(), core.LLMRequest{
			Messages:    []core.ChatMessage{{Role: "user", Content: "hi"}},
			Temperature: 0,
		}); err != nil {
			t.Fatalf("model %q Chat: %v", m, err)
		}
		if seen[m] {
			t.Errorf("reasoning model %q must omit temperature, but temperature was sent", m)
		}
	}

	normalModel := "deepseek-flash"
	c := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, Model: normalModel})
	if _, err := c.Chat(context.Background(), core.LLMRequest{
		Messages:    []core.ChatMessage{{Role: "user", Content: "hi"}},
		Temperature: 0,
	}); err != nil {
		t.Fatalf("normal Chat: %v", err)
	}
	if !seen[normalModel] {
		t.Errorf("non-reasoning model %q should include temperature=0", normalModel)
	}
}

func TestResponseFormatJSONObjectAndFallbackOn400(t *testing.T) {
	var attempts atomic.Int32
	var firstHasRF, secondHasRF bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n := attempts.Add(1)
		if n == 1 {
			if rf, ok := body["response_format"].(map[string]any); ok && rf["type"] == "json_object" {
				firstHasRF = true
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"response_format not supported"}}`))
			return
		}
		_, secondHasRF = body["response_format"]
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer srv.Close()

	c := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, Model: "m", MaxRetries: 0})
	ctx := WithJSONObjectFormat(context.Background())
	resp, err := c.Chat(ctx, core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "return json"}},
	})
	if err != nil {
		t.Fatalf("expected clean fallback when response_format rejected, got %v", err)
	}
	if !firstHasRF {
		t.Error("expected first request to include response_format=json_object")
	}
	if secondHasRF {
		t.Error("expected fallback retry to omit response_format")
	}
	if attempts.Load() != 2 || resp.Content != `{"ok":true}` {
		t.Fatalf("attempts=%d content=%q, want 2 / {\"ok\":true}", attempts.Load(), resp.Content)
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

func TestDisableThinking400And422RetryFallback(t *testing.T) {
	// Subtest 1: OpenRouter rejects `thinking` with HTTP 422 while accepting `response_format`.
	t.Run("422_drops_thinking_keeps_response_format", func(t *testing.T) {
		var attempts atomic.Int32
		var sawThinkingOnAttempt []bool
		var sawRFOnAttempt []bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, hasThinking := body["thinking"]
			_, hasRF := body["response_format"]
			sawThinkingOnAttempt = append(sawThinkingOnAttempt, hasThinking)
			sawRFOnAttempt = append(sawRFOnAttempt, hasRF)
			if attempts.Add(1) == 1 && hasThinking {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"message":"unsupported parameter: thinking"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "openrouter", BaseURL: srv.URL, APIKey: "k", Model: "m"}, WithMaxRetries(0))
		resp, err := c.Chat(WithJSONObjectFormat(context.Background()), core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "sanitize"}},
			DisableThinking: true,
		})
		if err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if resp.Content != `{"ok":true}` {
			t.Fatalf("unexpected content: %q", resp.Content)
		}
		if len(sawThinkingOnAttempt) != 2 || !sawThinkingOnAttempt[0] || sawThinkingOnAttempt[1] {
			t.Fatalf("expected thinking true then false, got %v", sawThinkingOnAttempt)
		}
		if !sawRFOnAttempt[0] || !sawRFOnAttempt[1] {
			t.Fatalf("expected response_format preserved across thinking fallback, got %v", sawRFOnAttempt)
		}
	})

	// Subtest 2: Provider rejects both `thinking` and `response_format` with HTTP 400 -> drops both cleanly.
	t.Run("400_drops_thinking_then_response_format", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			if _, hasThinking := body["thinking"]; hasThinking {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"unknown field thinking"}}`))
				return
			}
			if _, hasRF := body["response_format"]; hasRF {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"unknown field response_format"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"plain-ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "deepseek", BaseURL: srv.URL, APIKey: "k", Model: "m"}, WithMaxRetries(0))
		resp, err := c.Chat(WithJSONObjectFormat(context.Background()), core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
			DisableThinking: true,
		})
		if err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if resp.Content != "plain-ok" || attempts.Load() != 3 {
			t.Fatalf("got content=%q attempts=%d, want plain-ok / 3", resp.Content, attempts.Load())
		}
	})
}

func TestCapabilityFallbackMemoization(t *testing.T) {
	t.Run("thinking_422_memoized_zero_extra_roundtrips", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			if _, hasThinking := body["thinking"]; hasThinking {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"message":"unsupported thinking"}}`))
				return
			}
			if _, hasRF := body["response_format"]; !hasRF {
				t.Errorf("expected response_format to remain enabled when only thinking was rejected")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "openrouter", BaseURL: srv.URL, APIKey: "k", Model: "m"}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		req := core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "call"}},
			DisableThinking: true,
		}

		// 1st call: 2 HTTP requests (rejected with thinking -> retried without thinking).
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("first Chat: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("first call attempts = %d, want 2", attempts.Load())
		}

		// 2nd call: MUST make ONLY 1 HTTP request because thinking rejection is memoized.
		attempts.Store(0)
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("second Chat: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1 (memoized thinking fallback)", attempts.Load())
		}
	})

	t.Run("response_format_400_memoized_zero_extra_roundtrips", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			if _, hasRF := body["response_format"]; hasRF {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"unsupported response_format"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "custom", BaseURL: srv.URL, APIKey: "k", Model: "m"}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		req := core.LLMRequest{Messages: []core.ChatMessage{{Role: "user", Content: "call"}}}

		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("first Chat: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("first call attempts = %d, want 2", attempts.Load())
		}

		attempts.Store(0)
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("second Chat: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1 (memoized response_format fallback)", attempts.Load())
		}
	})

	t.Run("both_thinking_and_response_format_memoized", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			if _, ok := body["thinking"]; ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"no thinking"}}`))
				return
			}
			if _, ok := body["response_format"]; ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"no response_format"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "deepseek", BaseURL: srv.URL, APIKey: "k", Model: "m"}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		req := core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "call"}},
			DisableThinking: true,
		}

		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("first Chat: %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("first call attempts = %d, want 3", attempts.Load())
		}

		attempts.Store(0)
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("second Chat: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1 (both fallbacks memoized)", attempts.Load())
		}
	})
}

func TestClaudeCacheControlOnSystemMessage(t *testing.T) {
	var capturedBodies sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		model, _ := body["model"].(string)
		raw, _ := json.Marshal(body)
		capturedBodies.Store(model, string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"` + model + `","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`))
	}))
	defer srv.Close()

	claudeClient := NewClient(ClientConfig{
		Provider: "openrouter",
		BaseURL:  srv.URL,
		APIKey:   "k",
		Model:    "anthropic/claude-3.7-sonnet",
	}, WithMaxRetries(0))
	if _, err := claudeClient.Chat(context.Background(), core.LLMRequest{
		System:   "You are vigil's Tier-2 analyst.",
		Messages: []core.ChatMessage{{Role: "user", Content: "check host"}},
	}); err != nil {
		t.Fatalf("Claude Chat: %v", err)
	}

	rawClaude, ok := capturedBodies.Load("anthropic/claude-3.7-sonnet")
	if !ok {
		t.Fatal("missing captured Claude request")
	}
	var claudeReq map[string]any
	if err := json.Unmarshal([]byte(rawClaude.(string)), &claudeReq); err != nil {
		t.Fatalf("unmarshal Claude request: %v", err)
	}
	msgs, _ := claudeReq["messages"].([]any)
	if len(msgs) < 2 {
		t.Fatalf("expected >=2 messages, got %d", len(msgs))
	}
	sysMsg := msgs[0].(map[string]any)
	if sysMsg["role"] != "system" {
		t.Fatalf("first message role = %v, want system", sysMsg["role"])
	}
	parts, ok := sysMsg["content"].([]any)
	if !ok || len(parts) != 1 {
		t.Fatalf("Claude system message content should be 1-element array with cache_control, got %#v", sysMsg["content"])
	}
	block := parts[0].(map[string]any)
	if block["type"] != "text" || block["text"] != "You are vigil's Tier-2 analyst." {
		t.Fatalf("unexpected Claude system content block: %#v", block)
	}
	cc, ok := block["cache_control"].(map[string]any)
	if !ok || cc["type"] != "ephemeral" {
		t.Fatalf("expected cache_control={type:ephemeral}, got %#v", block["cache_control"])
	}

	// Non-Claude model must keep plain string system content (no cache_control).
	dsClient := NewClient(ClientConfig{
		Provider: "deepseek",
		BaseURL:  srv.URL,
		APIKey:   "k",
		Model:    "deepseek-chat",
	}, WithMaxRetries(0))
	if _, err := dsClient.Chat(context.Background(), core.LLMRequest{
		System:   "plain system prompt",
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	}); err != nil {
		t.Fatalf("DeepSeek Chat: %v", err)
	}
	rawDS, _ := capturedBodies.Load("deepseek-chat")
	if strings.Contains(rawDS.(string), "cache_control") {
		t.Fatalf("non-Claude model should not emit cache_control: %s", rawDS.(string))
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

func TestCapabilityMemoizationDoesNotFalselyDisableThinkingOnResponseFormat400(t *testing.T) {
	t.Run("explicit_response_format_keyword_preserves_thinking", func(t *testing.T) {
		var attempts atomic.Int32
		var sawThinking []bool
		var sawRF []bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			_, hasThinking := body["thinking"]
			_, hasRF := body["response_format"]
			sawThinking = append(sawThinking, hasThinking)
			sawRF = append(sawRF, hasRF)
			if hasRF {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"json_object response_format is not supported for this model"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "openrouter", BaseURL: srv.URL, APIKey: "sk-test-key", Model: "m"}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		req := core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "sanitize"}},
			DisableThinking: true,
		}

		// Call 1: should strip ONLY response_format on retry and keep thinking intact (2 attempts).
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("first Chat: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("first call attempts = %d, want 2", attempts.Load())
		}
		if c.disableThinkingUnsupported.Load() {
			t.Fatal("falsely memoized disableThinkingUnsupported=true when only response_format was rejected")
		}
		if !c.responseFormatUnsupported.Load() {
			t.Fatal("expected responseFormatUnsupported=true")
		}
		if !sawThinking[0] || !sawThinking[1] {
			t.Fatalf("expected thinking preserved on both attempts, got %v", sawThinking)
		}

		// Call 2: 1 attempt, thinking STILL sent, response_format omitted.
		attempts.Store(0)
		sawThinking = nil
		sawRF = nil
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("second Chat: %v", err)
		}
		if attempts.Load() != 1 || len(sawThinking) != 1 || !sawThinking[0] || sawRF[0] {
			t.Fatalf("second call unexpected: attempts=%d thinking=%v rf=%v", attempts.Load(), sawThinking, sawRF)
		}
	})

	t.Run("ambiguous_400_probes_single_flag_and_preserves_thinking", func(t *testing.T) {
		var attempts atomic.Int32
		var lastHadThinking atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			attempts.Add(1)
			_, hasThinking := body["thinking"]
			_, hasRF := body["response_format"]
			lastHadThinking.Store(hasThinking)
			if hasRF {
				// Opaque generic error with NO keyword hinting at response_format vs thinking.
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"invalid request payload"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{Provider: "deepseek", BaseURL: srv.URL, APIKey: "sk-test-key", Model: "m"}, WithMaxRetries(0))
		ctx := WithJSONObjectFormat(context.Background())
		req := core.LLMRequest{
			Messages:        []core.ChatMessage{{Role: "user", Content: "sanitize"}},
			DisableThinking: true,
		}

		// Call 1: attempt 1 (both -> 400), attempt 2 (no thinking + RF -> 400), attempt 3 (restored thinking + no RF -> 200!).
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("first Chat: %v", err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("first call attempts = %d, want 3 (probe restoring thinking)", attempts.Load())
		}
		if !lastHadThinking.Load() {
			t.Fatal("expected succeeding probe to have restored thinking control")
		}
		if c.disableThinkingUnsupported.Load() {
			t.Fatal("falsely memoized disableThinkingUnsupported=true on ambiguous response_format-only 400")
		}
		if !c.responseFormatUnsupported.Load() {
			t.Fatal("expected responseFormatUnsupported=true")
		}

		// Call 2: single roundtrip with thinking STILL enabled and response_format omitted.
		attempts.Store(0)
		if _, err := c.Chat(ctx, req); err != nil {
			t.Fatalf("second Chat: %v", err)
		}
		if attempts.Load() != 1 || !lastHadThinking.Load() {
			t.Fatalf("second call unexpected: attempts=%d hadThinking=%v", attempts.Load(), lastHadThinking.Load())
		}
	})
}

func TestClaudeMultiTurnCacheControlBreakpoints(t *testing.T) {
	var captured []map[string]any
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		captured = append(captured, body)
		mu.Unlock()
		model, _ := body["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"` + model + `","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1500,"completion_tokens":20}}`))
	}))
	defer srv.Close()

	tools := []core.ToolSpec{
		{Name: "get_survival", Description: "Host health", ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`)},
		{Name: "list_ports", Description: "Listening ports", ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`)},
	}

	// 1. Multi-turn Claude request with system + 2 tools + [user, assistant(tool_call), tool]:
	//    cache_control must appear on system, last tool (tools[1]), and last tool message (messages[3]).
	claudeClient := NewClient(ClientConfig{
		Provider: "openrouter",
		BaseURL:  srv.URL,
		APIKey:   "sk-test",
		Model:    "anthropic/claude-3.7-sonnet",
	}, WithMaxRetries(0))
	if _, err := claudeClient.Chat(context.Background(), core.LLMRequest{
		System: "You are vigil's Tier-2 analyst.",
		Tools:  tools,
		Messages: []core.ChatMessage{
			{Role: "user", Content: "Investigate suspicious process"},
			{
				Role:    "assistant",
				Content: "",
				ToolCalls: []core.ToolCall{{
					ID:        "tc_1",
					Name:      "list_ports",
					Arguments: "{}",
				}},
			},
			{Role: "tool", ToolCallID: "tc_1", Name: "list_ports", Content: `[{"port":4444,"public":true}]`},
		},
	}); err != nil {
		t.Fatalf("Claude multi-turn Chat: %v", err)
	}

	// 2. Non-Claude model with identical multi-turn payload must emit ZERO cache_control fields.
	dsClient := NewClient(ClientConfig{
		Provider: "deepseek",
		BaseURL:  srv.URL,
		APIKey:   "sk-test",
		Model:    "deepseek-chat",
	}, WithMaxRetries(0))
	if _, err := dsClient.Chat(context.Background(), core.LLMRequest{
		System: "You are vigil's Tier-1 analyst.",
		Tools:  tools,
		Messages: []core.ChatMessage{
			{Role: "user", Content: "Investigate"},
			{Role: "assistant", Content: "Checking"},
			{Role: "user", Content: "Any findings?"},
		},
	}); err != nil {
		t.Fatalf("DeepSeek multi-turn Chat: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("expected 2 captured requests, got %d", len(captured))
	}

	claudeBody := captured[0]

	// Verify (1) system block has cache_control.
	msgs, _ := claudeBody["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("expected 4 Claude messages (system+user+assistant+tool), got %d", len(msgs))
	}
	sysParts, ok := msgs[0].(map[string]any)["content"].([]any)
	if !ok || len(sysParts) != 1 {
		t.Fatalf("expected Claude system content array, got %#v", msgs[0].(map[string]any)["content"])
	}
	sysCC, _ := sysParts[0].(map[string]any)["cache_control"].(map[string]any)
	if sysCC["type"] != "ephemeral" {
		t.Fatalf("expected cache_control=ephemeral on Claude system block, got %#v", sysCC)
	}

	// Verify (2) last tool definition has cache_control, first tool does not.
	wireTools, _ := claudeBody["tools"].([]any)
	if len(wireTools) != 2 {
		t.Fatalf("expected 2 wire tools, got %d", len(wireTools))
	}
	if _, hasFirstCC := wireTools[0].(map[string]any)["cache_control"]; hasFirstCC {
		t.Fatalf("first tool should not have cache_control: %#v", wireTools[0])
	}
	lastToolCC, _ := wireTools[1].(map[string]any)["cache_control"].(map[string]any)
	if lastToolCC["type"] != "ephemeral" {
		t.Fatalf("expected cache_control=ephemeral on last tool definition, got %#v", wireTools[1])
	}

	// Verify (3) earlier user turn stays plain string, last tool turn gets advancing cache_control.
	if _, isStr := msgs[1].(map[string]any)["content"].(string); !isStr {
		t.Fatalf("expected earlier user turn (messages[1]) to remain plain string, got %#v", msgs[1])
	}
	lastToolParts, ok := msgs[3].(map[string]any)["content"].([]any)
	if !ok || len(lastToolParts) != 1 {
		t.Fatalf("expected last tool turn (messages[3]) to have content array with cache_control, got %#v", msgs[3])
	}
	lastMsgCC, _ := lastToolParts[0].(map[string]any)["cache_control"].(map[string]any)
	if lastMsgCC["type"] != "ephemeral" {
		t.Fatalf("expected cache_control=ephemeral on last tool turn, got %#v", lastToolParts[0])
	}

	// Verify non-Claude payload has zero cache_control anywhere.
	rawDS, _ := json.Marshal(captured[1])
	if strings.Contains(string(rawDS), "cache_control") {
		t.Fatalf("non-Claude multi-turn request must not emit cache_control: %s", string(rawDS))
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

func TestClientCacheControl400And422FallbackMemoization(t *testing.T) {
	hasCacheControlOrArrayContent := func(body map[string]any) bool {
		if msgs, ok := body["messages"].([]any); ok {
			for _, raw := range msgs {
				mm, _ := raw.(map[string]any)
				if _, isArray := mm["content"].([]any); isArray {
					return true
				}
			}
		}
		if tools, ok := body["tools"].([]any); ok {
			for _, raw := range tools {
				tm, _ := raw.(map[string]any)
				if _, hasCC := tm["cache_control"]; hasCC {
					return true
				}
			}
		}
		return false
	}

	multiTurnClaudeReq := core.LLMRequest{
		System: "You are a security triage assistant.",
		Messages: []core.ChatMessage{
			{Role: "user", Content: "check host"},
			{Role: "assistant", ToolCalls: []core.ToolCall{{ID: "t1", Name: "list_ports", Arguments: "{}"}}},
			{Role: "tool", ToolCallID: "t1", Name: "list_ports", Content: `{"ports":[22,80]}`},
		},
		Tools: []core.ToolSpec{
			{Name: "list_ports", Description: "List open ports"},
		},
		MaxTokens: 128,
	}

	t.Run("400_custom_gateway_strips_cache_control_and_memoizes", func(t *testing.T) {
		var attempts atomic.Int32
		var sawCC []bool
		var mu sync.Mutex

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cc := hasCacheControlOrArrayContent(body)
			mu.Lock()
			sawCC = append(sawCC, cc)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if cc {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"unsupported field cache_control on tools/messages"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"anthropic/claude-3.7-sonnet","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":20,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{
			Provider: "custom",
			BaseURL:  srv.URL,
			Model:    "anthropic/claude-3.7-sonnet",
		}, WithMaxRetries(0))

		// Call 1: attempt 1 sends cache_control -> 400 -> attempt 2 omits cache_control & uses string contents -> 200.
		resp, err := c.Chat(context.Background(), multiTurnClaudeReq)
		if err != nil {
			t.Fatalf("first Chat failed: %v", err)
		}
		if resp.Content != "ok" {
			t.Fatalf("content = %q, want ok", resp.Content)
		}
		if attempts.Load() != 2 {
			t.Fatalf("first call attempts = %d, want 2", attempts.Load())
		}
		if !c.cacheControlUnsupported.Load() {
			t.Fatal("expected cacheControlUnsupported=true after 400 fallback")
		}

		// Call 2: memoized -> single HTTP roundtrip with zero cache_control.
		attempts.Store(0)
		mu.Lock()
		sawCC = nil
		mu.Unlock()
		if _, err := c.Chat(context.Background(), multiTurnClaudeReq); err != nil {
			t.Fatalf("second Chat failed: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1 (memoized)", attempts.Load())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(sawCC) != 1 || sawCC[0] {
			t.Fatalf("second call should not emit cache_control, sawCC=%v", sawCC)
		}
	})

	t.Run("422_with_response_format_preserves_response_format", func(t *testing.T) {
		var attempts atomic.Int32
		var mu sync.Mutex
		var sawRF []bool

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, hasRF := body["response_format"]
			mu.Lock()
			sawRF = append(sawRF, hasRF)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if hasCacheControlOrArrayContent(body) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"message":"invalid parameter: cache_control not supported"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"claude-3-5-sonnet","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":15,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{
			Provider: "custom",
			BaseURL:  srv.URL,
			Model:    "claude-3-5-sonnet",
		}, WithMaxRetries(0))

		ctx := WithJSONObjectFormat(context.Background())
		if _, err := c.Chat(ctx, multiTurnClaudeReq); err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("first call attempts = %d, want 2", attempts.Load())
		}
		if !c.cacheControlUnsupported.Load() {
			t.Fatal("expected cacheControlUnsupported=true")
		}
		if c.responseFormatUnsupported.Load() {
			t.Fatal("falsely memoized responseFormatUnsupported=true when only cache_control was rejected")
		}
		mu.Lock()
		rfCopy := append([]bool(nil), sawRF...)
		mu.Unlock()
		if len(rfCopy) != 2 || !rfCopy[0] || !rfCopy[1] {
			t.Fatalf("expected response_format preserved across cache_control fallback, got %v", rfCopy)
		}

		// Call 2: single roundtrip, response_format still present, cache_control omitted.
		attempts.Store(0)
		if _, err := c.Chat(ctx, multiTurnClaudeReq); err != nil {
			t.Fatalf("second Chat failed: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1", attempts.Load())
		}
	})

	t.Run("opaque_400_rejecting_only_response_format_preserves_cache_control", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if _, hasRF := body["response_format"]; hasRF {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"invalid request"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"claude-3-5-sonnet","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":15,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{
			Provider: "custom",
			BaseURL:  srv.URL,
			Model:    "claude-3-5-sonnet",
		}, WithMaxRetries(0))

		ctx := WithJSONObjectFormat(context.Background())
		if _, err := c.Chat(ctx, multiTurnClaudeReq); err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if c.cacheControlUnsupported.Load() {
			t.Fatal("falsely memoized cacheControlUnsupported=true when only response_format was rejected")
		}
		if !c.responseFormatUnsupported.Load() {
			t.Fatal("expected responseFormatUnsupported=true")
		}
	})

	t.Run("400_both_cache_control_and_response_format_rejected_and_memoized", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			w.Header().Set("Content-Type", "application/json")
			if hasCacheControlOrArrayContent(body) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"cache_control unsupported"}}`))
				return
			}
			if _, hasRF := body["response_format"]; hasRF {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"message":"response_format unsupported"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"model":"claude-3-5-sonnet","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":15,"completion_tokens":5}}`))
		}))
		defer srv.Close()

		c := NewClient(ClientConfig{
			Provider: "custom",
			BaseURL:  srv.URL,
			Model:    "claude-3-5-sonnet",
		}, WithMaxRetries(0))

		ctx := WithJSONObjectFormat(context.Background())
		if _, err := c.Chat(ctx, multiTurnClaudeReq); err != nil {
			t.Fatalf("Chat failed: %v", err)
		}
		if !c.cacheControlUnsupported.Load() || !c.responseFormatUnsupported.Load() {
			t.Fatalf("expected both cacheControlUnsupported and responseFormatUnsupported memoized, got cc=%v rf=%v",
				c.cacheControlUnsupported.Load(), c.responseFormatUnsupported.Load())
		}
		attempts.Store(0)
		if _, err := c.Chat(ctx, multiTurnClaudeReq); err != nil {
			t.Fatalf("second Chat failed: %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("second call attempts = %d, want 1", attempts.Load())
		}
	})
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
