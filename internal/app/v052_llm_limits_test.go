package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
)

func TestLLMLimitAlertsDeduplicatedAndSilentWhenEcoOrPaused(t *testing.T) {
	st := store.NewMemoryStore()
	defer st.Close()
	b := bus.New()

	evCh, unsub := b.Subscribe(16)
	defer unsub()

	var tgMu sync.Mutex
	var tgMsgs []string

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"Insufficient Balance"}}`))
	}))
	defer srv.Close()

	router := llm.NewRouter(config.ProviderConfig{
		Preset:         "custom",
		BaseURL:        srv.URL,
		APIKey:         "k-test",
		Model:          "m",
		DailyBudgetUSD: 5.0,
	}, st, llm.WithMaxRetries(0))

	eng := &v052TestAgentEngine{}
	a := &App{
		cfg: &config.Config{
			NodeName: "hub-de-1",
			Provider: config.ProviderConfig{
				Preset:         "custom",
				BaseURL:        srv.URL,
				APIKey:         "k-test",
				Model:          "m",
				AIMode:         "eco",
				DailyBudgetUSD: 5.0,
			},
		},
		sub:    &Subsystems{Store: st, Bus: b},
		router: router,
		engine: nil,
		autonomyNow: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
		tgTextFn: func(_ context.Context, text string) error {
			tgMu.Lock()
			tgMsgs = append(tgMsgs, text)
			tgMu.Unlock()
			return nil
		},
	}

	// 1. Eco-mode Tier-0 fallback WITHOUT exceeded budget or open circuit MUST NOT alert as limit reached.
	incEco := &core.Incident{
		ID:          "inc-eco",
		NodeID:      "hub-de-1",
		Source:      "survival",
		Title:       "Disk usage high",
		Severity:    core.SeverityWarn,
		Fingerprint: "disk_high:/:eco",
		Status:      core.IncidentStatusOpen,
	}
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		cp := *inc
		cp.Summary = "[tier-0 fallback: deterministic mode]"
		return &cp, nil
	}
	a.routedEngine = &hubRoutingEngine{inner: eng}
	a.triageIncident(context.Background(), incEco)

	tgMu.Lock()
	if len(tgMsgs) != 0 {
		t.Fatalf("expected 0 limit alerts in eco mode with healthy router, got %v", tgMsgs)
	}
	tgMu.Unlock()

	// 2. When ErrBudgetExceeded fires twice within cooldown, only 1 Telegram alert + 1 bus event are emitted.
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		return nil, llm.ErrBudgetExceeded
	}
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-b1",
		NodeID:      "hub-de-1",
		Source:      "ddos_logs",
		Title:       "SSH brute",
		Severity:    core.SeverityHigh,
		Fingerprint: "ssh_brute:198.51.100.1",
		Status:      core.IncidentStatusOpen,
	})
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-b2",
		NodeID:      "hub-de-1",
		Source:      "ddos_logs",
		Title:       "SSH brute 2",
		Severity:    core.SeverityHigh,
		Fingerprint: "ssh_brute:198.51.100.2",
		Status:      core.IncidentStatusOpen,
	})

	tgMu.Lock()
	if len(tgMsgs) != 1 || !strings.Contains(tgMsgs[0], "Daily LLM budget reached") {
		t.Fatalf("tgMsgs = %v, want 1 budget notification", tgMsgs)
	}
	tgMu.Unlock()

	// 3. Real 402 Quota exhausted via router (ErrCircuitOpen) sends 1 circuit notification.
	eng.triageFn = func(_ context.Context, inc *core.Incident) (*core.Incident, error) {
		return nil, llm.ErrCircuitOpen
	}
	a.triageIncident(context.Background(), &core.Incident{
		ID:          "inc-c1",
		NodeID:      "hub-de-1",
		Source:      "survival",
		Title:       "OOM killer",
		Severity:    core.SeverityHigh,
		Fingerprint: "oom:c1",
		Status:      core.IncidentStatusOpen,
	})

	// 4. Paused agent calling notifyLLMLimitFromRouter must NOT emit extra notifications.
	clockMu.Lock()
	now = now.Add(7 * time.Hour)
	clockMu.Unlock()
	eng.SetPaused(true)
	a.notifyLLMLimitFromRouter(context.Background())

	tgMu.Lock()
	if len(tgMsgs) != 2 {
		t.Fatalf("expected 2 total limit alerts (budget + circuit), got %d: %v", len(tgMsgs), tgMsgs)
	}
	tgMu.Unlock()

	limitEvents := 0
	for {
		select {
		case ev := <-evCh:
			if ev.Type == "llm_limit_reached" {
				limitEvents++
			}
		default:
			goto doneDrain
		}
	}
doneDrain:
	if limitEvents != 2 {
		t.Fatalf("llm_limit_reached bus events = %d, want 2", limitEvents)
	}
}
