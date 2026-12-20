package llm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

// ErrBudgetExceeded is returned when daily LLM spend has reached DailyBudgetUSD.
var ErrBudgetExceeded = errors.New("daily LLM budget exceeded")

// Router dispatches LLM requests between Tier 1 (cheap default) and optional Tier 2
// (escalation) clients while enforcing the daily USD budget and recording usage.
type Router struct {
	mu           sync.RWMutex
	cfg          config.ProviderConfig
	store        core.Store
	opts         []ClientOption
	tier1        *Client
	tier2        *Client
	tier2Pricing *Pricing
	lastOK       bool
	lastMsg      string

	budgetMu      sync.Mutex
	budgetNotify  chan struct{}
	reservedUSD   map[string]float64
	inFlightCalls map[string]int
}

// NewRouter creates a Router initialized from cfg and backed by store for budget/usage accounting.
func NewRouter(cfg config.ProviderConfig, store core.Store, opts ...ClientOption) *Router {
	r := &Router{
		store:         store,
		opts:          append([]ClientOption(nil), opts...),
		budgetNotify:  make(chan struct{}),
		reservedUSD:   make(map[string]float64),
		inFlightCalls: make(map[string]int),
	}
	r.UpdateConfig(cfg)
	return r
}

// SetTier2Pricing configures explicit per-million-token pricing for the Tier 2 client.
func (r *Router) SetTier2Pricing(p Pricing) {
	r.mu.Lock()
	cp := p
	r.tier2Pricing = &cp
	cfg := r.cfg
	r.mu.Unlock()
	r.UpdateConfig(cfg)
}

func tier2PricingFor(cfg config.ProviderConfig, t2Provider string, override *Pricing) Pricing {
	if override != nil {
		return *override
	}
	if cfg.InputCostPerM > 0 || cfg.OutputCostPerM > 0 || cfg.CachedInputCostPerM > 0 {
		return Pricing{
			InputCostPerM:       cfg.InputCostPerM,
			OutputCostPerM:      cfg.OutputCostPerM,
			CachedInputCostPerM: cfg.CachedInputCostPerM,
		}
	}
	if def, ok := config.Presets[t2Provider]; ok && (def.InputCostPerM > 0 || def.OutputCostPerM > 0) {
		return Pricing{
			InputCostPerM:       def.InputCostPerM,
			OutputCostPerM:      def.OutputCostPerM,
			CachedInputCostPerM: def.CachedInputCostPerM,
		}
	}
	return Pricing{}
}

// UpdateConfig hot-reloads the provider configuration and rebuilds Tier 1 / Tier 2 clients.
func (r *Router) UpdateConfig(cfg config.ProviderConfig) {
	r.mu.RLock()
	t2Override := r.tier2Pricing
	r.mu.RUnlock()

	t1Provider := strings.ToLower(strings.TrimSpace(cfg.Preset))
	if t1Provider == "" {
		t1Provider = detectProvider(cfg.BaseURL)
	}
	t1 := NewClient(ClientConfig{
		Provider: t1Provider,
		BaseURL:  cfg.BaseURL,
		APIKey:   cfg.APIKey,
		Model:    cfg.Model,
		Pricing: Pricing{
			InputCostPerM:       cfg.InputCostPerM,
			OutputCostPerM:      cfg.OutputCostPerM,
			CachedInputCostPerM: cfg.CachedInputCostPerM,
		},
		MaxRetries: defaultMaxRetries,
	}, r.opts...)

	var t2 *Client
	if cfg.Tier2Enabled && strings.TrimSpace(cfg.Tier2Model) != "" {
		explicitT2Base := strings.TrimSpace(cfg.Tier2BaseURL)
		t2Base := explicitT2Base
		if t2Base == "" {
			t2Base = cfg.BaseURL
		}
		t2Key := cfg.Tier2APIKey
		if t2Key == "" {
			t2Key = cfg.APIKey
		}
		t2Provider := detectProvider(t2Base)
		if explicitT2Base == "" && t2Provider == "custom" && t1Provider != "" {
			t2Provider = t1Provider
		}
		t2 = NewClient(ClientConfig{
			Provider:   t2Provider,
			BaseURL:    t2Base,
			APIKey:     t2Key,
			Model:      cfg.Tier2Model,
			Pricing:    tier2PricingFor(cfg, t2Provider, t2Override),
			MaxRetries: defaultMaxRetries,
		}, r.opts...)
	}

	r.mu.Lock()
	r.cfg = cfg
	r.tier1 = t1
	r.tier2 = t2
	r.lastMsg = "configured"
	r.mu.Unlock()
}

// Config returns a copy of the active provider configuration.
func (r *Router) Config() config.ProviderConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

// HasTier2 reports whether a Tier 2 escalation client is configured and enabled.
func (r *Router) HasTier2() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tier2 != nil
}

// Complete enforces the daily USD budget, routes to Tier 1 or Tier 2 (when escalate && configured),
// and persists token/cost usage to the store.
func (r *Router) Complete(ctx context.Context, req core.LLMRequest, task string, escalate bool) (*core.LLMResponse, error) {
	r.mu.RLock()
	cfg := r.cfg
	t1 := r.tier1
	t2 := r.tier2
	r.mu.RUnlock()

	client := t1
	tier := "tier1"
	if escalate && t2 != nil {
		client = t2
		tier = "tier2"
		req.Model = t2.ModelName()
	} else if req.Model == "" && client != nil {
		req.Model = client.ModelName()
	}
	if client == nil {
		return nil, errors.New("no LLM client configured")
	}

	budgetEnforced := r.store != nil && cfg.DailyBudgetUSD > 0
	var (
		budgetDay   string
		reservedAmt float64
	)
	if budgetEnforced {
		budgetDay = time.Now().UTC().Format("2006-01-02")
		est := estimateRequestCost(req, client.Pricing())
		if err := r.reserveBudget(ctx, budgetDay, cfg.DailyBudgetUSD, est); err != nil {
			return nil, err
		}
		reservedAmt = est
	}
	released := false
	defer func() {
		if budgetEnforced && !released {
			r.releaseBudget(budgetDay, reservedAmt)
		}
	}()

	resp, err := client.Chat(ctx, req)
	r.mu.Lock()
	if err != nil {
		r.lastOK = false
		r.lastMsg = err.Error()
	} else {
		r.lastOK = true
		r.lastMsg = "ok"
	}
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if r.store != nil {
		now := time.Now().UTC()
		usage := &core.LLMUsage{
			ID:           newUsageID(),
			Date:         now.Format("2006-01-02"),
			Provider:     resp.Provider,
			Model:        resp.Model,
			Tier:         tier,
			TokensIn:     resp.TokensIn,
			TokensOut:    resp.TokensOut,
			CachedTokens: resp.CachedTokens,
			CostUSD:      resp.CostUSD,
			Task:         task,
			CreatedAt:    now,
		}
		if budgetEnforced {
			r.recordAndReleaseBudget(ctx, budgetDay, reservedAmt, usage, task, tier)
			released = true
		} else if err := r.store.RecordLLMUsage(ctx, usage); err != nil {
			log.Printf("llm router: record usage failed (task=%s tier=%s): %v", task, tier, err)
		}
	}

	return resp, nil
}

func (r *Router) reserveBudget(ctx context.Context, day string, budgetUSD, estUSD float64) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.budgetMu.Lock()
		spend, err := r.store.GetDailySpend(ctx, day)
		if err != nil {
			r.budgetMu.Unlock()
			return fmt.Errorf("check daily LLM spend: %w", err)
		}
		spent := 0.0
		if spend != nil {
			spent = spend.TotalUSD
		}
		if spent >= budgetUSD {
			r.budgetMu.Unlock()
			return ErrBudgetExceeded
		}
		inFlight := r.inFlightCalls[day]
		reserved := r.reservedUSD[day]
		// Admit immediately when no other call is in flight, or when estimated headroom fits.
		if inFlight == 0 || (estUSD > 0 && spent+reserved+estUSD <= budgetUSD) {
			r.inFlightCalls[day] = inFlight + 1
			r.reservedUSD[day] = reserved + estUSD
			r.budgetMu.Unlock()
			return nil
		}
		waitCh := r.budgetNotify
		r.budgetMu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waitCh:
		}
	}
}

func (r *Router) releaseBudget(day string, estUSD float64) {
	r.budgetMu.Lock()
	r.releaseBudgetLocked(day, estUSD)
	r.budgetMu.Unlock()
}

func (r *Router) recordAndReleaseBudget(ctx context.Context, day string, estUSD float64, usage *core.LLMUsage, task, tier string) {
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.store.RecordLLMUsage(recCtx, usage); err != nil {
		log.Printf("llm router: record usage failed (task=%s tier=%s): %v", task, tier, err)
	}
	r.releaseBudgetLocked(day, estUSD)
}

func (r *Router) releaseBudgetLocked(day string, estUSD float64) {
	if n := r.inFlightCalls[day] - 1; n <= 0 {
		delete(r.inFlightCalls, day)
		delete(r.reservedUSD, day)
	} else {
		r.inFlightCalls[day] = n
		rem := r.reservedUSD[day] - estUSD
		if rem < 0 {
			rem = 0
		}
		r.reservedUSD[day] = rem
	}
	close(r.budgetNotify)
	r.budgetNotify = make(chan struct{})
}

func estimateRequestCost(req core.LLMRequest, p Pricing) float64 {
	chars := len(req.System)
	for _, m := range req.Messages {
		chars += len(m.Content) + len(m.ReasoningContent)
		for _, tc := range m.ToolCalls {
			chars += len(tc.Name) + len(tc.Arguments)
		}
	}
	for _, t := range req.Tools {
		chars += len(t.Name) + len(t.Description) + len(t.ParametersJSON)
	}
	estIn := chars / 3
	if estIn < 256 {
		estIn = 256
	}
	estOut := req.MaxTokens
	if estOut <= 0 {
		estOut = 1024
	}
	return CalculateCost(estIn, estOut, 0, p)
}

// TestConnection checks connectivity to the active Tier 1 provider and updates status.
func (r *Router) TestConnection(ctx context.Context) error {
	r.mu.RLock()
	t1 := r.tier1
	r.mu.RUnlock()
	if t1 == nil {
		return errors.New("no LLM client configured")
	}
	err := t1.TestConnection(ctx)
	r.mu.Lock()
	if err != nil {
		r.lastOK = false
		r.lastMsg = err.Error()
	} else {
		r.lastOK = true
		r.lastMsg = "ok"
	}
	r.mu.Unlock()
	return err
}

// Status returns the current provider configuration, daily spend, cache hit rate, and health.
func (r *Router) Status(ctx context.Context) core.ProviderStatus {
	r.mu.RLock()
	cfg := r.cfg
	ok := r.lastOK
	msg := r.lastMsg
	hasT2 := r.tier2 != nil
	r.mu.RUnlock()

	t2Model := ""
	if hasT2 {
		t2Model = cfg.Tier2Model
	}

	st := core.ProviderStatus{
		Preset:         cfg.Preset,
		BaseURL:        cfg.BaseURL,
		Model:          cfg.Model,
		Tier2Model:     t2Model,
		DailyBudgetUSD: cfg.DailyBudgetUSD,
		HasAPIKey:      cfg.APIKey != "",
		OK:             ok,
		Message:        msg,
	}

	if r.store != nil {
		today := time.Now().UTC().Format("2006-01-02")
		if spend, err := r.store.GetDailySpend(ctx, today); err == nil && spend != nil {
			st.TodaySpendUSD = spend.TotalUSD
			if spend.TokensIn > 0 {
				st.CacheHitPct = float64(spend.CachedTokens) / float64(spend.TokensIn) * 100.0
			}
		}
	}
	return st
}

func newUsageID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "llm_" + hex.EncodeToString(b[:])
}
