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
