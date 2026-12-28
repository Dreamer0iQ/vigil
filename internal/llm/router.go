package llm

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	cbFailureThreshold        = 3
	cbOpenCooldown            = 60 * time.Second
	cbRateLimitCooldown       = 2 * time.Minute
	cbAuthCooldown            = 5 * time.Minute
	cbQuotaCooldown           = 15 * time.Minute
	failoverPrimaryTimeout    = 20 * time.Second
	failoverPrimaryMaxRetries = 1
)

// ErrBudgetExceeded is returned when daily LLM spend has reached DailyBudgetUSD.
var ErrBudgetExceeded = errors.New("daily LLM budget exceeded")

// ErrCircuitOpen is returned when a single-provider Tier 1 circuit breaker is open so
// callers can fast-fail to Tier-0 deterministic triage instead of hammering a failing provider.
var ErrCircuitOpen = errors.New("LLM provider circuit breaker open")

type nodeIDContextKey struct{}

// WithNodeID attaches the target node ID to ctx so Router usage callbacks can
// attribute per-node LLM spend in Hub multi-node deployments.
func WithNodeID(ctx context.Context, nodeID string) context.Context {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return ctx
	}
	return context.WithValue(ctx, nodeIDContextKey{}, nodeID)
}

// NodeIDFromContext extracts the target node ID attached via WithNodeID, if any.
func NodeIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(nodeIDContextKey{}).(string)
	return strings.TrimSpace(v)
}

// Router dispatches LLM requests between Tier 1 (cheap default), optional failover,
// and optional Tier 2 (escalation) clients while enforcing the daily USD budget and recording usage.
type Router struct {
	mu           sync.RWMutex
	cfg          config.ProviderConfig
	store        core.Store
	opts         []ClientOption
	tier1        *Client
	fallback     *Client
	tier2        *Client
	tier2Pricing *Pricing
	lastOK       bool
	lastMsg      string
	onUsage      func(ctx context.Context, usage core.LLMUsage)

	cbMu         sync.Mutex
	cbEpoch      uint64
	cbFailures   int
	cbOpenUntil  time.Time
	cbOpenReason string
	cbHalfOpen   bool
	cbThreshold  int
	cbCooldown   time.Duration
	now          func() time.Time

	budgetMu           sync.Mutex
	budgetNotify       chan struct{}
	budgetEpoch        uint64
	reservedUSD        map[string]float64
	inFlightCalls      map[string]int
	unrecordedSpendUSD map[string]float64
}

// NewRouter creates a Router initialized from cfg and backed by store for budget/usage accounting.
func NewRouter(cfg config.ProviderConfig, store core.Store, opts ...ClientOption) *Router {
	r := &Router{
		store:              store,
		opts:               append([]ClientOption(nil), opts...),
		cbThreshold:        cbFailureThreshold,
		cbCooldown:         cbOpenCooldown,
		now:                func() time.Time { return time.Now().UTC() },
		budgetNotify:       make(chan struct{}),
		reservedUSD:        make(map[string]float64),
		inFlightCalls:      make(map[string]int),
		unrecordedSpendUSD: make(map[string]float64),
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

// SetUsageCallback registers an optional callback notified after every completed LLM call.
func (r *Router) SetUsageCallback(fn func(ctx context.Context, usage core.LLMUsage)) {
	r.mu.Lock()
	r.onUsage = fn
	r.mu.Unlock()
}

// defaultPricingForModel returns conservative per-million-token USD pricing for a model
// when explicit pricing is not configured, preventing Tier-2 models from being under-billed
// at Tier-1 flash rates.
func defaultPricingForModel(model string) Pricing {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "claude") && strings.Contains(m, "opus"):
		return Pricing{InputCostPerM: 15.0, OutputCostPerM: 75.0, CachedInputCostPerM: 1.50}
	case strings.Contains(m, "claude") && strings.Contains(m, "sonnet"):
		return Pricing{InputCostPerM: 3.0, OutputCostPerM: 15.0, CachedInputCostPerM: 0.30}
	case strings.Contains(m, "claude") && strings.Contains(m, "haiku"):
		return Pricing{InputCostPerM: 0.80, OutputCostPerM: 4.0, CachedInputCostPerM: 0.08}
	case strings.Contains(m, "o3-pro") || strings.Contains(m, "o1-pro"):
		return Pricing{InputCostPerM: 20.0, OutputCostPerM: 80.0, CachedInputCostPerM: 5.0}
	case strings.Contains(m, "o1-mini") || strings.Contains(m, "o3-mini") || strings.Contains(m, "o4-mini"):
		return Pricing{InputCostPerM: 1.10, OutputCostPerM: 4.40, CachedInputCostPerM: 0.55}
	case isOpenAIOSeries(m):
		return Pricing{InputCostPerM: 10.0, OutputCostPerM: 40.0, CachedInputCostPerM: 2.50}
	case strings.Contains(m, "gpt-4o-mini") || strings.Contains(m, "gpt-4.1-mini"):
		return Pricing{InputCostPerM: 0.15, OutputCostPerM: 0.60, CachedInputCostPerM: 0.075}
	case strings.Contains(m, "gpt-4o") || strings.Contains(m, "gpt-4.1"):
		return Pricing{InputCostPerM: 2.50, OutputCostPerM: 10.0, CachedInputCostPerM: 1.25}
	case strings.Contains(m, "deepseek-v4.1-flash-fast") || strings.Contains(m, "opencode"):
		return Pricing{InputCostPerM: 0.45, OutputCostPerM: 1.80, CachedInputCostPerM: 0.045}
	case strings.Contains(m, "deepseek-v4.1-flash-1214") || strings.Contains(m, "deepseek-flash"):
		return Pricing{InputCostPerM: 0.15, OutputCostPerM: 0.60, CachedInputCostPerM: 0.003}
	case strings.Contains(m, "deepseek-reasoner") || strings.Contains(m, "deepseek-r1") || strings.HasSuffix(m, "-r1"):
		return Pricing{InputCostPerM: 0.55, OutputCostPerM: 2.19, CachedInputCostPerM: 0.14}
	case strings.Contains(m, "deepseek-chat") || strings.Contains(m, "deepseek-v3"):
		return Pricing{InputCostPerM: 0.27, OutputCostPerM: 1.10, CachedInputCostPerM: 0.07}
	case strings.Contains(m, "gemini-2.5-pro") || strings.Contains(m, "gemini-pro"):
		return Pricing{InputCostPerM: 1.25, OutputCostPerM: 10.0, CachedInputCostPerM: 0.31}
	case strings.Contains(m, "gemini") && strings.Contains(m, "flash"):
		return Pricing{InputCostPerM: 0.15, OutputCostPerM: 0.60, CachedInputCostPerM: 0.0375}
	default:
		// Conservative Tier-2 default rather than cheap flash rates ($0.15/$0.60).
		return Pricing{InputCostPerM: 3.0, OutputCostPerM: 15.0, CachedInputCostPerM: 0.30}
	}
}

func isOpenAIOSeries(lowerModel string) bool {
	base := lowerModel
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	return base == "o1" || strings.HasPrefix(base, "o1-") ||
		base == "o3" || strings.HasPrefix(base, "o3-")
}

func isLocalKeylessProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	default:
		return false
	}
}

func isFreeLocalClient(c *Client) bool {
	if c == nil {
		return false
	}
	return isLocalKeylessProvider(c.ProviderName()) && isLoopbackBaseURL(c.baseURL)
}

func isLoopbackBaseURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.TrimSpace(strings.Trim(strings.ToLower(u.Hostname()), "[]")), ".")
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func tier1PricingFor(cfg config.ProviderConfig, t1Provider string) Pricing {
	explicit := Pricing{
		InputCostPerM:       cfg.InputCostPerM,
		OutputCostPerM:      cfg.OutputCostPerM,
		CachedInputCostPerM: cfg.CachedInputCostPerM,
	}
	allZero := explicit.InputCostPerM == 0 && explicit.OutputCostPerM == 0 && explicit.CachedInputCostPerM == 0
	// ONLY permit $0 pricing for explicit local keyless presets running on loopback.
	// Never return {0,0,0} for preset "custom" or non-loopback endpoints.
	if isLocalKeylessProvider(t1Provider) {
		if isLoopbackBaseURL(cfg.BaseURL) {
			return explicit
		}
		if allZero {
			return defaultPricingForModel(cfg.Model)
		}
		return explicit
	}
	def, hasPreset := config.Presets[t1Provider]
	if !hasPreset || t1Provider == "custom" {
		if allZero {
			return defaultPricingForModel(cfg.Model)
		}
		return explicit
	}
	model := strings.TrimSpace(cfg.Model)
	matchesDef := explicit.InputCostPerM == def.InputCostPerM &&
		explicit.OutputCostPerM == def.OutputCostPerM &&
		(explicit.CachedInputCostPerM == def.CachedInputCostPerM || explicit.CachedInputCostPerM == 0)
	orDef := config.Presets["openrouter"]
	matchesOpenRouterDef := explicit.InputCostPerM == orDef.InputCostPerM &&
		explicit.OutputCostPerM == orDef.OutputCostPerM &&
		(explicit.CachedInputCostPerM == orDef.CachedInputCostPerM || explicit.CachedInputCostPerM == 0)

	if model != "" && !strings.EqualFold(model, def.Model) {
		if allZero || matchesDef || matchesOpenRouterDef {
			return defaultPricingForModel(model)
		}
		return explicit
	}
	if allZero && (def.InputCostPerM > 0 || def.OutputCostPerM > 0) {
		return Pricing{
			InputCostPerM:       def.InputCostPerM,
			OutputCostPerM:      def.OutputCostPerM,
			CachedInputCostPerM: def.CachedInputCostPerM,
		}
	}
	if allZero {
		return defaultPricingForModel(model)
	}
	return explicit
}

func tier2PricingFor(cfg config.ProviderConfig, t2Provider, t2Base, t2Model string, override *Pricing) Pricing {
	if override != nil {
		return *override
	}
	if cfg.Tier2InputCostPerM > 0 || cfg.Tier2OutputCostPerM > 0 || cfg.Tier2CachedInputCostPerM > 0 {
		return Pricing{
			InputCostPerM:       cfg.Tier2InputCostPerM,
			OutputCostPerM:      cfg.Tier2OutputCostPerM,
			CachedInputCostPerM: cfg.Tier2CachedInputCostPerM,
		}
	}
	// ONLY permit $0 pricing for explicit keyless presets running on loopback;
	// loopback proxies (e.g. LiteLLM under preset "custom") fall back to defaultPricingForModel.
	if (isLocalKeylessProvider(cfg.Tier2Preset) || isLocalKeylessProvider(t2Provider)) && isLoopbackBaseURL(t2Base) {
		return Pricing{}
	}
	return defaultPricingForModel(t2Model)
}

func fallbackPricingFor(cfg config.ProviderConfig, fbProvider, fbBase, fbModel string) Pricing {
	// ONLY permit $0 pricing for explicit keyless presets running on loopback.
	if (isLocalKeylessProvider(cfg.FallbackPreset) || isLocalKeylessProvider(fbProvider)) && isLoopbackBaseURL(fbBase) {
		return Pricing{}
	}
	if def, ok := config.Presets[fbProvider]; ok && (def.InputCostPerM > 0 || def.OutputCostPerM > 0) {
		if strings.EqualFold(strings.TrimSpace(fbModel), def.Model) {
			return Pricing{
				InputCostPerM:       def.InputCostPerM,
				OutputCostPerM:      def.OutputCostPerM,
				CachedInputCostPerM: def.CachedInputCostPerM,
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(fbModel), strings.TrimSpace(cfg.Model)) && (cfg.InputCostPerM > 0 || cfg.OutputCostPerM > 0) {
		return Pricing{
			InputCostPerM:       cfg.InputCostPerM,
			OutputCostPerM:      cfg.OutputCostPerM,
			CachedInputCostPerM: cfg.CachedInputCostPerM,
		}
	}
	return defaultPricingForModel(fbModel)
}

// UpdateConfig hot-reloads the provider configuration and rebuilds Tier 1, failover, and Tier 2 clients.
func (r *Router) UpdateConfig(cfg config.ProviderConfig) {
	r.mu.RLock()
	t2Override := r.tier2Pricing
	r.mu.RUnlock()

	var fb *Client
	fbPreset := strings.ToLower(strings.TrimSpace(cfg.FallbackPreset))
	fbBase := strings.TrimSpace(cfg.FallbackBaseURL)
	fbModel := strings.TrimSpace(cfg.FallbackModel)
	if fbPreset != "" && fbPreset != "custom" {
		if def, ok := config.Presets[fbPreset]; ok {
			if fbBase == "" {
				fbBase = def.BaseURL
			}
			if fbModel == "" {
				fbModel = def.Model
			}
		}
	}
	if fbBase != "" && fbModel != "" {
		fbProvider := fbPreset
		if fbProvider == "" {
			fbProvider = detectProvider(fbBase)
		}
		fbKey := cfg.FallbackAPIKey
		if fbKey == "" && !isLocalKeylessProvider(fbProvider) && fbBase == strings.TrimSpace(cfg.BaseURL) {
			fbKey = cfg.APIKey
		}
		fb = NewClient(ClientConfig{
			Provider:   fbProvider,
			BaseURL:    fbBase,
			APIKey:     fbKey,
			Model:      fbModel,
			Pricing:    fallbackPricingFor(cfg, fbProvider, fbBase, fbModel),
			MaxRetries: defaultMaxRetries,
		}, r.opts...)
	}

	t1Provider := strings.ToLower(strings.TrimSpace(cfg.Preset))
	if t1Provider == "" {
		t1Provider = detectProvider(cfg.BaseURL)
	}
	t1Timeout := defaultTimeout
	t1MaxRetries := defaultMaxRetries
	if fb != nil {
		// When a fallback provider is configured, keep primary attempts bounded so a
		// hung primary fails over cleanly well inside triageIncident's 90s deadline.
		t1Timeout = failoverPrimaryTimeout
		t1MaxRetries = failoverPrimaryMaxRetries
	}
	t1 := NewClient(ClientConfig{
		Provider:   t1Provider,
		BaseURL:    cfg.BaseURL,
		APIKey:     cfg.APIKey,
		Model:      cfg.Model,
		Pricing:    tier1PricingFor(cfg, t1Provider),
		Timeout:    t1Timeout,
		MaxRetries: t1MaxRetries,
	}, r.opts...)
	if fb != nil {
		if t1.timeout <= 0 || t1.timeout > failoverPrimaryTimeout {
			t1.timeout = failoverPrimaryTimeout
		}
		if t1.maxRetries > failoverPrimaryMaxRetries {
			t1.maxRetries = failoverPrimaryMaxRetries
		}
	}

	var t2 *Client
	t2Preset := strings.ToLower(strings.TrimSpace(cfg.Tier2Preset))
	explicitT2Base := strings.TrimSpace(cfg.Tier2BaseURL)
	t2Base := explicitT2Base
	t2Model := strings.TrimSpace(cfg.Tier2Model)
	if t2Preset != "" && t2Preset != "custom" {
		if def, ok := config.Presets[t2Preset]; ok {
			if t2Base == "" {
				t2Base = def.BaseURL
			}
			if t2Model == "" {
				t2Model = def.Model
			}
		}
	}
	if cfg.Tier2Enabled && t2Model != "" {
		if t2Base == "" {
			t2Base = strings.TrimSpace(cfg.BaseURL)
		}
		t2Provider := t2Preset
		if t2Provider == "" || t2Provider == "custom" {
			detected := detectProvider(t2Base)
			if detected != "custom" || t2Provider == "" {
				t2Provider = detected
			}
		}
		if t2Preset == "" && explicitT2Base == "" && t2Provider == "custom" && t1Provider != "" {
			t2Provider = t1Provider
		}
		t2Key := cfg.Tier2APIKey
		if t2Key == "" && !isLocalKeylessProvider(t2Provider) && t2Base == strings.TrimSpace(cfg.BaseURL) {
			t2Key = cfg.APIKey
		}
		t2 = NewClient(ClientConfig{
			Provider:   t2Provider,
			BaseURL:    t2Base,
			APIKey:     t2Key,
			Model:      t2Model,
			Pricing:    tier2PricingFor(cfg, t2Provider, t2Base, t2Model, t2Override),
			MaxRetries: defaultMaxRetries,
		}, r.opts...)
	}

	r.mu.Lock()
	r.cfg = cfg
	r.tier1 = t1
	r.fallback = fb
	r.tier2 = t2
	r.lastMsg = "configured"
	// Atomically advance cbEpoch and reset breaker state under r.mu -> r.cbMu so
	// stale in-flight requests from the previous config cannot trip or corrupt the new breaker.
	r.cbMu.Lock()
	r.cbEpoch++
	r.cbFailures = 0
	r.cbOpenUntil = time.Time{}
	r.cbOpenReason = ""
	r.cbHalfOpen = false
	r.cbMu.Unlock()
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

// HasFallback reports whether a secondary failover client is configured for Tier 1.
func (r *Router) HasFallback() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.fallback != nil
}

func (r *Router) beforePrimaryAttempt(epoch uint64) (skipPrimary bool, halfOpenProbe bool, openReason string, retryIn time.Duration) {
	now := r.now()
	r.cbMu.Lock()
	defer r.cbMu.Unlock()
	if r.cbEpoch != epoch {
		return false, false, "", 0
	}
	if r.cbOpenUntil.IsZero() {
		return false, false, "", 0
	}
	if now.Before(r.cbOpenUntil) {
		reason := r.cbOpenReason
		if reason == "" {
			reason = "provider temporarily unavailable"
		}
		return true, false, reason, r.cbOpenUntil.Sub(now)
	}
	if r.cbHalfOpen {
		// Another goroutine is already probing primary; fast-fail or route immediately to fallback.
		reason := r.cbOpenReason
		if reason == "" {
			reason = "provider recovery probe in flight"
		}
		return true, false, reason, 0
	}
	r.cbHalfOpen = true
	return false, true, "", 0
}

func (r *Router) releaseHalfOpenProbe(epoch uint64) {
	r.cbMu.Lock()
	if r.cbEpoch == epoch {
		r.cbHalfOpen = false
	}
	r.cbMu.Unlock()
}

func (r *Router) recordPrimarySuccess(epoch uint64, halfOpenProbe bool) {
	r.cbMu.Lock()
	if r.cbEpoch == epoch {
		r.cbFailures = 0
		r.cbOpenUntil = time.Time{}
		r.cbOpenReason = ""
		if halfOpenProbe {
			r.cbHalfOpen = false
		}
	}
	r.cbMu.Unlock()
}

func (r *Router) recordPrimaryFailure(ctx context.Context, epoch uint64, err error, halfOpenProbe bool) {
	r.cbMu.Lock()
	defer r.cbMu.Unlock()
	if r.cbEpoch != epoch {
		return
	}
	if halfOpenProbe {
		r.cbHalfOpen = false
	}
	if !isFailoverEligible(ctx, err) {
		return
	}
	threshold := r.cbThreshold
	if threshold <= 0 {
		threshold = cbFailureThreshold
	}
	cooldown := r.cbCooldown
	if cooldown <= 0 {
		cooldown = cbOpenCooldown
	}

	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		if isQuotaExhaustedError(statusErr.StatusCode, statusErr.diagnosticMessage()) {
			d := cbQuotaCooldown
			if statusErr.RetryAfter > 0 {
				d = statusErr.RetryAfter
				if d > maxRateLimitCooldown {
					d = maxRateLimitCooldown
				}
			}
			r.cbFailures = threshold
			r.cbOpenUntil = r.now().Add(d)
			r.cbOpenReason = "LLM quota/balance exhausted"
			return
		}
		switch statusErr.StatusCode {
		case http.StatusUnauthorized:
			r.cbFailures = threshold
			r.cbOpenUntil = r.now().Add(cbAuthCooldown)
			r.cbOpenReason = "HTTP 401 unauthorized"
			return
		case http.StatusTooManyRequests:
			if statusErr.RetryAfter > 0 {
				d := statusErr.RetryAfter
				if d > maxRateLimitCooldown {
					d = maxRateLimitCooldown
				}
				r.cbFailures = threshold
				r.cbOpenUntil = r.now().Add(d)
				r.cbOpenReason = "HTTP 429 rate limited"
				return
			}
			cooldown = cbRateLimitCooldown
		}
	}

	if halfOpenProbe {
		r.cbFailures = threshold
		r.cbOpenUntil = r.now().Add(cooldown)
		r.cbOpenReason = "primary provider probe failed"
		return
	}
	r.cbFailures++
	if r.cbFailures >= threshold {
		r.cbOpenUntil = r.now().Add(cooldown)
		r.cbOpenReason = "consecutive primary provider failures"
	}
}

func isFailoverEligible(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrBudgetExceeded) ||
		errors.Is(err, ErrCircuitOpen) ||
		errors.Is(err, netguard.ErrBlockedIP) {
		return false
	}
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		switch statusErr.StatusCode {
		case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
			return true
		}
		return isRetryableStatus(statusErr.StatusCode) || statusErr.StatusCode >= 500
	}
	// Network / transport / read errors after retries are failover-eligible.
	return true
}

// Complete enforces the daily USD budget, routes to Tier 1 (with automatic failover and a
// primary circuit breaker on persistent 5xx/429/401/network errors) or Tier 2 (when escalate && configured),
// and persists token/cost usage.
func (r *Router) Complete(ctx context.Context, req core.LLMRequest, task string, escalate bool) (*core.LLMResponse, error) {
	r.mu.RLock()
	cfg := r.cfg
	t1 := r.tier1
	fb := r.fallback
	t2 := r.tier2
	r.cbMu.Lock()
	cbEpoch := r.cbEpoch
	r.cbMu.Unlock()
	r.mu.RUnlock()

	client := t1
	tier := "tier1"
	useTier2 := escalate && t2 != nil
	if useTier2 {
		client = t2
		tier = "tier2"
		req.Model = t2.ModelName()
	} else if req.Model == "" && client != nil {
		req.Model = client.ModelName()
	}
	if client == nil {
		return nil, errors.New("no LLM client configured")
	}

	skipPrimary := false
	halfOpenProbe := false
	openReason := ""
	var retryIn time.Duration
	if !useTier2 {
		skipPrimary, halfOpenProbe, openReason, retryIn = r.beforePrimaryAttempt(cbEpoch)
	}
	if skipPrimary && fb == nil {
		var openErr error
		if retryIn > 0 {
			openErr = fmt.Errorf("%w: %s (retry in %s)", ErrCircuitOpen, openReason, retryIn.Round(time.Second))
		} else {
			openErr = fmt.Errorf("%w: %s", ErrCircuitOpen, openReason)
		}
		r.mu.Lock()
		r.lastOK = false
		r.lastMsg = openErr.Error()
		r.mu.Unlock()
		return nil, openErr
	}
	pricingClient := client
	if skipPrimary && fb != nil {
		pricingClient = fb
	}

	budgetEnforced := r.store != nil && cfg.DailyBudgetUSD > 0
	var (
		budgetDay    string
		reservedAmt  float64
		reservedSlot bool
	)
	if budgetEnforced {
		budgetDay = time.Now().UTC().Format("2006-01-02")
		est := estimateRequestCost(req, pricingClient.Pricing())
		if err := r.reserveBudgetFor(ctx, budgetDay, cfg.DailyBudgetUSD, est, isFreeLocalClient(pricingClient)); err != nil {
			if errors.Is(err, ErrBudgetExceeded) && !useTier2 && !skipPrimary && fb != nil {
				fbReq := req
				fbReq.Model = fb.ModelName()
				if isFreeLocalClient(fb) && estimateRequestCost(fbReq, fb.Pricing()) <= 0 {
					if halfOpenProbe {
						r.releaseHalfOpenProbe(cbEpoch)
						halfOpenProbe = false
					}
					skipPrimary = true
					pricingClient = fb
					est = 0
					err = nil
				}
			}
			if err != nil {
				if halfOpenProbe {
					r.releaseHalfOpenProbe(cbEpoch)
				}
				return nil, err
			}
		}
		reservedAmt = est
		reservedSlot = est > 0
	}
	released := false
	defer func() {
		if reservedSlot && !released {
			r.releaseBudget(budgetDay, reservedAmt)
		}
	}()

	var (
		resp         *core.LLMResponse
		err          error
		usedFallback bool
	)
	if skipPrimary && fb != nil {
		slog.Debug("llm router: primary tier1 circuit open; routing directly to fallback",
			"task", task,
			"primary_provider", client.ProviderName(),
			"fallback_provider", fb.ProviderName(),
			"fallback_model", fb.ModelName(),
		)
		fbReq := req
		fbReq.Model = fb.ModelName()
		resp, err = fb.Chat(ctx, fbReq)
		if err == nil {
			tier = "tier1_fallback"
			usedFallback = true
		}
	} else {
		primaryCtx := ctx
		var cancelPrimary context.CancelFunc
		if !useTier2 && fb != nil {
			if deadline, ok := ctx.Deadline(); ok {
				if rem := time.Until(deadline); rem > 0 {
					// Reserve at least half of the remaining caller deadline for fallback
					// so a hung primary fails over cleanly inside triageIncident's 90s budget.
					primaryCtx, cancelPrimary = context.WithTimeout(ctx, rem/2)
				}
			}
		}
		resp, err = client.Chat(primaryCtx, req)
		if cancelPrimary != nil {
			cancelPrimary()
		}
		if !useTier2 {
			if err == nil {
				r.recordPrimarySuccess(cbEpoch, halfOpenProbe)
			} else {
				r.recordPrimaryFailure(ctx, cbEpoch, err, halfOpenProbe)
			}
		}
		if err != nil && !useTier2 && fb != nil && isFailoverEligible(ctx, err) {
			slog.Warn("llm router: primary tier1 failed, failing over to secondary provider",
				"task", task,
				"primary_provider", client.ProviderName(),
				"fallback_provider", fb.ProviderName(),
				"fallback_model", fb.ModelName(),
				"err", err,
			)
			fbReq := req
			fbReq.Model = fb.ModelName()
			if budgetEnforced {
				if reservedSlot {
					r.releaseBudget(budgetDay, reservedAmt)
					reservedSlot = false
					reservedAmt = 0
				}
				budgetDay = time.Now().UTC().Format("2006-01-02")
				fbEst := estimateRequestCost(fbReq, fb.Pricing())
				if fbBudgetErr := r.reserveBudgetFor(ctx, budgetDay, cfg.DailyBudgetUSD, fbEst, isFreeLocalClient(fb)); fbBudgetErr != nil {
					err = fbBudgetErr
				} else {
					reservedAmt = fbEst
					reservedSlot = fbEst > 0
					fbResp, fbErr := fb.Chat(ctx, fbReq)
					if fbErr == nil {
						resp = fbResp
						err = nil
						tier = "tier1_fallback"
						usedFallback = true
					} else {
						err = fmt.Errorf("primary failed (%w); fallback failed (%v)", err, fbErr)
					}
				}
			} else {
				fbResp, fbErr := fb.Chat(ctx, fbReq)
				if fbErr == nil {
					resp = fbResp
					err = nil
					tier = "tier1_fallback"
					usedFallback = true
				} else {
					err = fmt.Errorf("primary failed (%w); fallback failed (%v)", err, fbErr)
				}
			}
		}
	}

	r.mu.Lock()
	if err != nil {
		r.lastOK = false
		r.lastMsg = err.Error()
	} else if usedFallback {
		r.lastOK = true
		r.lastMsg = "ok (fallback)"
	} else {
		r.lastOK = true
		r.lastMsg = "ok"
	}
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}

	r.mu.RLock()
	usageCb := r.onUsage
	r.mu.RUnlock()

	if resp != nil && (r.store != nil || usageCb != nil) {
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
		if usageCb != nil {
			usageCb(ctx, *usage)
		}
		if r.store != nil {
			if reservedSlot {
				r.recordAndReleaseBudget(ctx, budgetDay, reservedAmt, usage, task, tier)
				released = true
			} else if err := r.store.RecordLLMUsage(ctx, usage); err != nil {
				slog.Warn("llm router: record usage failed; retaining local fallback spend accounting", "task", task, "tier", tier, "err", err)
				r.recordUnrecordedSpend(usage.Date, usage.CostUSD)
			}
		}
	}

	return resp, nil
}

func (r *Router) addUnrecordedSpendLocked(day string, amt float64) {
	if day == "" || amt <= 0 || math.IsNaN(amt) || math.IsInf(amt, 0) {
		return
	}
	if r.unrecordedSpendUSD == nil {
		r.unrecordedSpendUSD = make(map[string]float64)
	}
	for k := range r.unrecordedSpendUSD {
		if k != day {
			delete(r.unrecordedSpendUSD, k)
		}
	}
	r.unrecordedSpendUSD[day] += amt
}

func (r *Router) recordUnrecordedSpend(day string, amt float64) {
	if day == "" || amt <= 0 || math.IsNaN(amt) || math.IsInf(amt, 0) {
		return
	}
	r.budgetMu.Lock()
	r.addUnrecordedSpendLocked(day, amt)
	r.budgetEpoch++
	r.budgetMu.Unlock()
}

func (r *Router) reserveBudget(ctx context.Context, day string, budgetUSD, estUSD float64) error {
	return r.reserveBudgetFor(ctx, day, budgetUSD, estUSD, false)
}

func (r *Router) reserveBudgetFor(ctx context.Context, day string, budgetUSD, estUSD float64, allowFreeLocalBypass bool) error {
	if allowFreeLocalBypass && estUSD <= 0 {
		// Strictly local keyless loopback providers ($0) cannot increase daily spend;
		// allow them to run concurrently even when paid daily spend reached DailyBudgetUSD.
		return ctx.Err()
	}
	if estUSD < 0 {
		estUSD = 0
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Snapshot budgetEpoch before performing DB I/O so budgetMu is never held
		// across network/DB calls, while still detecting any concurrent usage write
		// or slot release that invalidated this GetDailySpend snapshot.
		r.budgetMu.Lock()
		epochBefore := r.budgetEpoch
		r.budgetMu.Unlock()

		spend, err := r.store.GetDailySpend(ctx, day)
		if err != nil {
			return fmt.Errorf("check daily LLM spend: %w", err)
		}
		spent := 0.0
		if spend != nil {
			spent = spend.TotalUSD
		}
		if spent >= budgetUSD {
			return ErrBudgetExceeded
		}

		r.budgetMu.Lock()
		if r.budgetEpoch != epochBefore {
			r.budgetMu.Unlock()
			continue
		}
		effectiveSpent := spent + r.unrecordedSpendUSD[day]
		if effectiveSpent >= budgetUSD {
			r.budgetMu.Unlock()
			return ErrBudgetExceeded
		}
		inFlight := r.inFlightCalls[day]
		reserved := r.reservedUSD[day]
		// Enforce effectiveSpent + reserved + estUSD <= budgetUSD even when inFlight == 0.
		if effectiveSpent+reserved+estUSD <= budgetUSD {
			if estUSD > 0 {
				r.inFlightCalls[day] = inFlight + 1
				r.reservedUSD[day] = reserved + estUSD
			}
			r.budgetMu.Unlock()
			return nil
		}
		if inFlight == 0 {
			// No in-flight reservations exist to release headroom; fail closed immediately.
			r.budgetMu.Unlock()
			return ErrBudgetExceeded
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
	if estUSD <= 0 {
		return
	}
	r.budgetMu.Lock()
	r.releaseBudgetLocked(day, estUSD)
	r.budgetMu.Unlock()
}

func (r *Router) recordAndReleaseBudget(ctx context.Context, day string, estUSD float64, usage *core.LLMUsage, task, tier string) {
	// Persist usage before releasing the in-flight slot and without holding budgetMu
	// across DB I/O; the reserved slot remains accounted for until releaseBudgetLocked.
	// If RecordLLMUsage fails (DB hiccup), preserve the conservative spend locally in
	// unrecordedSpendUSD so subsequent calls cannot bypass DailyBudgetUSD.
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	recErr := r.store.RecordLLMUsage(recCtx, usage)
	if recErr != nil {
		slog.Warn("llm router: record usage failed; retaining local fallback spend accounting", "task", task, "tier", tier, "err", recErr)
	}
	r.budgetMu.Lock()
	if recErr != nil {
		fallbackAmt := estUSD
		spendDay := day
		if usage != nil {
			if usage.CostUSD > fallbackAmt {
				fallbackAmt = usage.CostUSD
			}
			if usage.Date != "" {
				spendDay = usage.Date
			}
		}
		r.addUnrecordedSpendLocked(spendDay, fallbackAmt)
	}
	r.releaseBudgetLocked(day, estUSD)
	r.budgetMu.Unlock()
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
	r.budgetEpoch++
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

// TestConnection checks connectivity to the active Tier 1 provider while enforcing
// the daily USD budget, recording usage, and avoiding clearing an unrelated half-open probe.
func (r *Router) TestConnection(ctx context.Context) error {
	r.mu.RLock()
	cfg := r.cfg
	t1 := r.tier1
	r.cbMu.Lock()
	cbEpoch := r.cbEpoch
	r.cbMu.Unlock()
	r.mu.RUnlock()
	if t1 == nil {
		return errors.New("no LLM client configured")
	}

	testCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		testCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	pingReq := core.LLMRequest{
		Model:           t1.ModelName(),
		Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
		MaxTokens:       8,
		DisableThinking: true,
	}

	budgetEnforced := r.store != nil && cfg.DailyBudgetUSD > 0
	var (
		budgetDay    string
		reservedAmt  float64
		reservedSlot bool
	)
	if budgetEnforced {
		budgetDay = time.Now().UTC().Format("2006-01-02")
		est := estimateRequestCost(pingReq, t1.Pricing())
		if err := r.reserveBudgetFor(testCtx, budgetDay, cfg.DailyBudgetUSD, est, isFreeLocalClient(t1)); err != nil {
			r.mu.Lock()
			r.lastOK = false
			r.lastMsg = err.Error()
			r.mu.Unlock()
			return err
		}
		reservedAmt = est
		reservedSlot = est > 0
	}
	released := false
	defer func() {
		if reservedSlot && !released {
			r.releaseBudget(budgetDay, reservedAmt)
		}
	}()

	resp, err := t1.Chat(testCtx, pingReq)
	if err == nil {
		// Do NOT pass halfOpenProbe=true; TestConnection is not an atomic breaker probe.
		r.recordPrimarySuccess(cbEpoch, false)
	}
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
		return err
	}

	if r.store != nil && resp != nil {
		now := time.Now().UTC()
		usage := &core.LLMUsage{
			ID:           newUsageID(),
			Date:         now.Format("2006-01-02"),
			Provider:     resp.Provider,
			Model:        resp.Model,
			Tier:         "tier1",
			TokensIn:     resp.TokensIn,
			TokensOut:    resp.TokensOut,
			CachedTokens: resp.CachedTokens,
			CostUSD:      resp.CostUSD,
			Task:         "test_connection",
			CreatedAt:    now,
		}
		if reservedSlot {
			r.recordAndReleaseBudget(testCtx, budgetDay, reservedAmt, usage, "test_connection", "tier1")
			released = true
		} else if recErr := r.store.RecordLLMUsage(testCtx, usage); recErr != nil {
			slog.Warn("llm router: record test_connection usage failed; retaining local fallback spend accounting", "err", recErr)
			r.recordUnrecordedSpend(usage.Date, usage.CostUSD)
		}
	}
	return nil
}

// Status returns the current provider configuration, daily spend, cache hit rate, and health.
func (r *Router) Status(ctx context.Context) core.ProviderStatus {
	r.mu.RLock()
	cfg := r.cfg
	ok := r.lastOK
	msg := r.lastMsg
	t2Model := ""
	if r.tier2 != nil {
		t2Model = r.tier2.ModelName()
	}
	r.mu.RUnlock()

	st := core.ProviderStatus{
		Preset:         cfg.Preset,
		BaseURL:        cfg.BaseURL,
		Model:          cfg.Model,
		AIMode:         cfg.EffectiveAIMode(),
		Tier2Model:     t2Model,
		DailyBudgetUSD: cfg.DailyBudgetUSD,
		HasAPIKey:      cfg.APIKey != "",
		OK:             ok,
		Message:        msg,
	}

	today := time.Now().UTC().Format("2006-01-02")
	if r.store != nil {
		if spend, err := r.store.GetDailySpend(ctx, today); err == nil && spend != nil {
			st.TodaySpendUSD = spend.TotalUSD
			if spend.TokensIn > 0 {
				st.CacheHitPct = float64(spend.CachedTokens) / float64(spend.TokensIn) * 100.0
			}
		}
	}
	r.budgetMu.Lock()
	st.TodaySpendUSD += r.unrecordedSpendUSD[today]
	r.budgetMu.Unlock()

	st.BudgetExceeded = cfg.DailyBudgetUSD > 0 && st.TodaySpendUSD >= cfg.DailyBudgetUSD
	r.cbMu.Lock()
	if !r.cbOpenUntil.IsZero() && r.now().Before(r.cbOpenUntil) {
		st.CircuitOpen = true
		st.CircuitReason = r.cbOpenReason
	}
	r.cbMu.Unlock()
	return st
}

func newUsageID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "llm_" + hex.EncodeToString(b[:])
}
