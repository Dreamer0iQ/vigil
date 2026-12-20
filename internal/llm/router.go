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
	mu      sync.RWMutex
	cfg     config.ProviderConfig
	store   core.Store
	opts    []ClientOption
	tier1   *Client
	tier2   *Client
	lastOK  bool
	lastMsg string
}

// NewRouter creates a Router initialized from cfg and backed by store for budget/usage accounting.
func NewRouter(cfg config.ProviderConfig, store core.Store, opts ...ClientOption) *Router {
	r := &Router{
		store: store,
		opts:  append([]ClientOption(nil), opts...),
	}
	r.UpdateConfig(cfg)
	return r
}

// UpdateConfig hot-reloads the provider configuration and rebuilds Tier 1 / Tier 2 clients.
func (r *Router) UpdateConfig(cfg config.ProviderConfig) {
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
		t2Base := strings.TrimSpace(cfg.Tier2BaseURL)
		if t2Base == "" {
			t2Base = cfg.BaseURL
		}
		t2Key := cfg.Tier2APIKey
		if t2Key == "" {
			t2Key = cfg.APIKey
		}
		t2Provider := detectProvider(t2Base)
		if t2Provider == "custom" && t1Provider != "" {
			t2Provider = t1Provider
		}
		t2 = NewClient(ClientConfig{
			Provider: t2Provider,
			BaseURL:  t2Base,
			APIKey:   t2Key,
			Model:    cfg.Tier2Model,
			// Tier-2 models have distinct pricing not represented in ProviderConfig;
			// leave Pricing unset rather than misbilling Tier-2 calls at Tier-1 rates.
			Pricing:    Pricing{},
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

	if r.store != nil && cfg.DailyBudgetUSD > 0 {
		today := time.Now().UTC().Format("2006-01-02")
		spend, err := r.store.GetDailySpend(ctx, today)
		if err != nil {
			return nil, fmt.Errorf("check daily LLM spend: %w", err)
		}
		if spend != nil && spend.TotalUSD >= cfg.DailyBudgetUSD {
			return nil, ErrBudgetExceeded
		}
	}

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
		if err := r.store.RecordLLMUsage(ctx, &core.LLMUsage{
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
		}); err != nil {
			log.Printf("llm router: record usage failed (task=%s tier=%s): %v", task, tier, err)
		}
	}

	return resp, nil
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
