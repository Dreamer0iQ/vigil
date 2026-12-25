package llm

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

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
