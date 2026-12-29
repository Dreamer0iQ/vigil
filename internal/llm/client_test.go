package llm

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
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

func TestWithTimeoutAbove60sNotCapped(t *testing.T) {
	c := NewClient(ClientConfig{Provider: "custom", BaseURL: "http://example.invalid", Model: "m"}, WithTimeout(120*time.Second))
	if c.timeout != 120*time.Second {
		t.Fatalf("c.timeout = %v, want 120s", c.timeout)
	}
	if c.httpClient.Timeout != 0 {
		t.Fatalf("default httpClient.Timeout = %v, want 0 so WithTimeout(>60s) is not capped", c.httpClient.Timeout)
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

// TestClientDefaultEgressSafetyAndNoRedirects verifies that Client's default HTTP client
// disables HTTP redirects, blocks cloud IMDS/link-local/NAT64 addresses, and still allows
// loopback and RFC1918 private LAN addresses for self-hosted Ollama/vLLM.
func TestClientDefaultEgressSafetyAndNoRedirects(t *testing.T) {
	// 1. Unit-check blocked vs allowed IP classification.
	blockedIPs := []string{
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fe80::1%eth0",
		"192.0.0.192",
		"64:ff9b::169.254.169.254",
		"::ffff:169.254.169.254",
		"::ffff:192.0.0.192",
		"fd00:ec2::254",
		"100.100.100.200",
		"0.0.0.0",
		"::",
	}
	for _, raw := range blockedIPs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if _, blocked := isBlockedLLMEgressIP(addr); !blocked {
			t.Errorf("expected %s to be blocked by isBlockedLLMEgressIP", raw)
		}
	}

	allowedIPs := []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"10.0.0.5",
		"172.16.1.10",
		"192.168.1.50",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowedIPs {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", raw, err)
		}
		if reason, blocked := isBlockedLLMEgressIP(addr); blocked {
			t.Errorf("expected %s to be allowed for self-hosted/public LLM, got blocked (%s)", raw, reason)
		}
	}

	// 2. Redirects MUST NOT be followed and MUST NOT leak Authorization to redirect target.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirectClient := NewClient(ClientConfig{
		Provider:   "custom",
		BaseURL:    redirectSrv.URL,
		APIKey:     "sk-must-not-leak",
		Model:      "m",
		MaxRetries: 1,
	})
	_, err := redirectClient.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	var statusErr *HTTPStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusFound {
		t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d hits, want 0", targetHits.Load())
	}

	// 3. Direct DialContext SSRF block against IMDS fails fast with errEgressBlocked (zero retries).
	for _, imdsURL := range []string{
		"http://169.254.169.254/latest/meta-data",
		"http://192.0.0.192/opc/v2",
		"http://[fe80::1]/v1",
		"http://[64:ff9b::a9fe:a9fe]/v1",
	} {
		imdsClient := NewClient(ClientConfig{
			Provider:    "custom",
			BaseURL:     imdsURL,
			Model:       "m",
			MaxRetries:  3,
			BaseBackoff: 5 * time.Second,
			Timeout:     2 * time.Second,
		})
		start := time.Now()
		_, err := imdsClient.Chat(context.Background(), core.LLMRequest{
			Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
		})
		if !errors.Is(err, errEgressBlocked) {
			t.Fatalf("IMDS URL %s expected errEgressBlocked, got %v", imdsURL, err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("IMDS URL %s took %v (should fail fast without retries)", imdsURL, elapsed)
		}
	}

	// 4. Loopback self-hosted endpoint continues to work cleanly through default safe client.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"local-ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer okSrv.Close()

	okClient := NewClient(ClientConfig{
		Provider: "local",
		BaseURL:  okSrv.URL,
		Model:    "llama3",
	})
	resp, err := okClient.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil || resp.Content != "local-ok" {
		t.Fatalf("loopback Chat failed: resp=%+v err=%v", resp, err)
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

func TestHigh10ClientHTTP200ErrorSanitizedAndOpenRouterOnlyCostTrust(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/err200/chat/completions") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"error":{"message":"Quota exceeded sk-secret-123. Manage at https://opencode.ai/console/org_leak/keys"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1000000,"completion_tokens":0,"cost":0.0001}}`))
	}))
	defer srv.Close()

	// 1. HTTP 200 {"error":...} must redact API key AND strip upstream URLs.
	cErr := NewClient(ClientConfig{
		Provider: "custom",
		BaseURL:  srv.URL + "/err200",
		APIKey:   "sk-secret-123",
		Model:    "m",
	}, WithMaxRetries(0))
	_, err := cErr.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err == nil {
		t.Fatal("expected error for HTTP 200 error body")
	}
	if strings.Contains(err.Error(), "sk-secret-123") || strings.Contains(err.Error(), "https://opencode.ai") || strings.Contains(err.Error(), "org_leak") {
		t.Fatalf("HTTP 200 error body was not sanitized: %v", err)
	}
	if !strings.Contains(err.Error(), "[url omitted]") {
		t.Fatalf("expected [url omitted] in HTTP 200 error, got: %v", err)
	}

	// 2. Untrusted custom upstream trying to spoof low usage.cost=0.0001 (even with openrouter.ai in path!)
	//    MUST be ignored in favor of CalculateCost ($3.00 for 1M input tokens).
	cSpoof := NewClient(ClientConfig{
		Provider: "custom",
		BaseURL:  srv.URL + "/openrouter.ai/v1",
		Model:    "m",
		Pricing:  Pricing{InputCostPerM: 3.0, OutputCostPerM: 15.0},
	}, WithMaxRetries(0))
	resp, err := cSpoof.Chat(context.Background(), core.LLMRequest{
		Messages: []core.ChatMessage{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("spoof Chat: %v", err)
	}
	if math.Abs(resp.CostUSD-3.0) > 1e-9 {
		t.Fatalf("custom upstream with /openrouter.ai path spoofed CostUSD=%v, want 3.0", resp.CostUSD)
	}
}
