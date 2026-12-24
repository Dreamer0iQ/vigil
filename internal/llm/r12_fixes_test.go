package llm

import (
	"context"
	"errors"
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
