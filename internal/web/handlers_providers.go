package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/netguard"
)

func (s *Server) buildProviderPayload(ctx context.Context) map[string]any {
	cfg := s.snapshotConfig()
	var status core.ProviderStatus
	if s.deps.LLMStatusFn != nil {
		status = s.deps.LLMStatusFn(ctx)
	}
	if status.Preset == "" {
		status.Preset = cfg.Provider.Preset
	}
	if status.BaseURL == "" {
		status.BaseURL = cfg.Provider.BaseURL
	}
	if status.Model == "" {
		status.Model = cfg.Provider.Model
	}
	if status.Tier2Model == "" {
		status.Tier2Model = cfg.Provider.Tier2Model
	}
	if status.DailyBudgetUSD == 0 {
		status.DailyBudgetUSD = cfg.Provider.DailyBudgetUSD
	}
	hasKey := cfg.Provider.APIKey != "" || status.HasAPIKey
	status.HasAPIKey = hasKey

	var todayCalls, tokensIn, tokensOut, cachedTokens int
	if s.deps.Store != nil {
		if spend, err := s.deps.Store.GetDailySpend(ctx, time.Now().UTC().Format("2006-01-02")); err == nil && spend != nil {
			status.TodaySpendUSD = spend.TotalUSD
			todayCalls = spend.Calls
			tokensIn = spend.TokensIn
			tokensOut = spend.TokensOut
			cachedTokens = spend.CachedTokens
			if spend.TokensIn > 0 {
				status.CacheHitPct = float64(spend.CachedTokens) / float64(spend.TokensIn) * 100
			}
		}
	}

	apiKeyMask := ""
	if hasKey {
		apiKeyMask = maskedSecretDisplay
	}
	tier2Mask := ""
	hasTier2Key := cfg.Provider.Tier2APIKey != ""
	if hasTier2Key {
		tier2Mask = maskedSecretDisplay
	}
	fallbackMask := ""
	hasFallbackKey := cfg.Provider.FallbackAPIKey != ""
	if hasFallbackKey {
		fallbackMask = maskedSecretDisplay
	}

	presets := make(map[string]map[string]any, len(config.Presets))
	for k, v := range config.Presets {
		presets[k] = map[string]any{
			"base_url":                v.BaseURL,
			"model":                   v.Model,
			"input_cost_per_m":        v.InputCostPerM,
			"output_cost_per_m":       v.OutputCostPerM,
			"cached_input_cost_per_m": v.CachedInputCostPerM,
		}
	}

	return map[string]any{
		"preset":                        status.Preset,
		"base_url":                      status.BaseURL,
		"model":                         status.Model,
		"ai_mode":                       cfg.Provider.EffectiveAIMode(),
		"tier2_enabled":                 cfg.Provider.Tier2Enabled,
		"tier2_base_url":                cfg.Provider.Tier2BaseURL,
		"tier2_model":                   status.Tier2Model,
		"tier2_input_cost_per_m":        cfg.Provider.Tier2InputCostPerM,
		"tier2_output_cost_per_m":       cfg.Provider.Tier2OutputCostPerM,
		"tier2_cached_input_cost_per_m": cfg.Provider.Tier2CachedInputCostPerM,
		"fallback_preset":               cfg.Provider.FallbackPreset,
		"fallback_base_url":             cfg.Provider.FallbackBaseURL,
		"fallback_model":                cfg.Provider.FallbackModel,
		"has_fallback_api_key":          hasFallbackKey,
		"fallback_api_key_masked":       fallbackMask,
		"daily_budget_usd":              status.DailyBudgetUSD,
		"today_spend_usd":               status.TodaySpendUSD,
		"cache_hit_pct":                 status.CacheHitPct,
		"calls_today":                   todayCalls,
		"tokens_in_today":               tokensIn,
		"tokens_out_today":              tokensOut,
		"cached_tokens_today":           cachedTokens,
		"input_cost_per_m":              cfg.Provider.InputCostPerM,
		"output_cost_per_m":             cfg.Provider.OutputCostPerM,
		"cached_input_cost_per_m":       cfg.Provider.CachedInputCostPerM,
		"has_api_key":                   status.HasAPIKey,
		"api_key_masked":                apiKeyMask,
		"has_tier2_api_key":             hasTier2Key,
		"tier2_api_key_masked":          tier2Mask,
		"ok":                            status.OK,
		"message":                       s.redact(status.Message),
		"presets":                       presets,
	}
}

func (s *Server) handleGetProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildProviderPayload(r.Context()))
}

func isMaskedOrEmpty(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, "•") || strings.HasPrefix(trimmed, "***") || trimmed == "[REDACTED]" {
		return true
	}
	return false
}

func validateProviderURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return fmt.Errorf("invalid %s", field)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("invalid %s: must use https:// (or http:// for loopback)", field)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("invalid %s: missing host", field)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s: embedded credentials not allowed", field)
	}
	if scheme == "http" && !isLoopbackURL(trimmed) {
		return fmt.Errorf("invalid %s: non-loopback endpoint must use https://", field)
	}
	return nil
}

func effectivePresetBaseURL(preset, baseURL string) string {
	if u := strings.TrimSpace(baseURL); u != "" {
		return u
	}
	if def, ok := config.Presets[strings.ToLower(strings.TrimSpace(preset))]; ok {
		return strings.TrimSpace(def.BaseURL)
	}
	return ""
}

type providerPutRequest struct {
	Preset                   *string  `json:"preset"`
	BaseURL                  *string  `json:"base_url"`
	Model                    *string  `json:"model"`
	AIMode                   *string  `json:"ai_mode"`
	APIKey                   *string  `json:"api_key"`
	ClearAPIKey              bool     `json:"clear_api_key"`
	Tier2Enabled             *bool    `json:"tier2_enabled"`
	Tier2BaseURL             *string  `json:"tier2_base_url"`
	Tier2Model               *string  `json:"tier2_model"`
	Tier2APIKey              *string  `json:"tier2_api_key"`
	ClearTier2APIKey         bool     `json:"clear_tier2_api_key"`
	Tier2InputCostPerM       *float64 `json:"tier2_input_cost_per_m"`
	Tier2OutputCostPerM      *float64 `json:"tier2_output_cost_per_m"`
	Tier2CachedInputCostPerM *float64 `json:"tier2_cached_input_cost_per_m"`
	FallbackPreset           *string  `json:"fallback_preset"`
	FallbackBaseURL          *string  `json:"fallback_base_url"`
	FallbackModel            *string  `json:"fallback_model"`
	FallbackAPIKey           *string  `json:"fallback_api_key"`
	ClearFallbackAPIKey      bool     `json:"clear_fallback_api_key"`
	DailyBudgetUSD           *float64 `json:"daily_budget_usd"`
	InputCostPerM            *float64 `json:"input_cost_per_m"`
	OutputCostPerM           *float64 `json:"output_cost_per_m"`
	CachedInputCostPerM      *float64 `json:"cached_input_cost_per_m"`
}

type providerValidationError struct {
	status int
	msg    string
}

func (e *providerValidationError) Error() string { return e.msg }

func applyProviderUpdate(prev config.Config, req providerPutRequest) (config.Config, error) {
	next := prev

	if req.BaseURL != nil {
		next.Provider.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Preset != nil && strings.TrimSpace(*req.Preset) != "" {
		if err := next.ApplyPreset(*req.Preset); err != nil {
			return prev, &providerValidationError{status: http.StatusBadRequest, msg: err.Error()}
		}
		if req.BaseURL != nil && strings.TrimSpace(*req.BaseURL) != "" {
			next.Provider.BaseURL = strings.TrimSpace(*req.BaseURL)
		}
	}
	if req.Model != nil {
		next.Provider.Model = strings.TrimSpace(*req.Model)
	}
	if req.AIMode != nil {
		mode, ok := config.NormalizeAIMode(*req.AIMode)
		if !ok {
			return prev, &providerValidationError{
				status: http.StatusBadRequest,
				msg:    fmt.Sprintf("invalid ai_mode %q (expected eco, balanced, or deep)", *req.AIMode),
			}
		}
		next.Provider.AIMode = mode
	}
	if req.Tier2Enabled != nil {
		next.Provider.Tier2Enabled = *req.Tier2Enabled
	}
	if req.Tier2BaseURL != nil {
		next.Provider.Tier2BaseURL = strings.TrimSpace(*req.Tier2BaseURL)
	}
	if req.Tier2Model != nil {
		next.Provider.Tier2Model = strings.TrimSpace(*req.Tier2Model)
	}
	if req.Tier2InputCostPerM != nil && *req.Tier2InputCostPerM >= 0 {
		next.Provider.Tier2InputCostPerM = *req.Tier2InputCostPerM
	}
	if req.Tier2OutputCostPerM != nil && *req.Tier2OutputCostPerM >= 0 {
		next.Provider.Tier2OutputCostPerM = *req.Tier2OutputCostPerM
	}
	if req.Tier2CachedInputCostPerM != nil && *req.Tier2CachedInputCostPerM >= 0 {
		next.Provider.Tier2CachedInputCostPerM = *req.Tier2CachedInputCostPerM
	}
	if req.FallbackPreset != nil {
		fp := strings.ToLower(strings.TrimSpace(*req.FallbackPreset))
		if fp != "" {
			if _, ok := config.Presets[fp]; !ok {
				return prev, &providerValidationError{status: http.StatusBadRequest, msg: "unknown fallback_preset"}
			}
		}
		next.Provider.FallbackPreset = fp
	}
	if req.FallbackBaseURL != nil {
		next.Provider.FallbackBaseURL = strings.TrimSpace(*req.FallbackBaseURL)
	}
	if req.FallbackModel != nil {
		next.Provider.FallbackModel = strings.TrimSpace(*req.FallbackModel)
	}
	if req.DailyBudgetUSD != nil && *req.DailyBudgetUSD >= 0 {
		next.Provider.DailyBudgetUSD = *req.DailyBudgetUSD
	}
	if req.InputCostPerM != nil && *req.InputCostPerM >= 0 {
		next.Provider.InputCostPerM = *req.InputCostPerM
	}
	if req.OutputCostPerM != nil && *req.OutputCostPerM >= 0 {
		next.Provider.OutputCostPerM = *req.OutputCostPerM
	}
	if req.CachedInputCostPerM != nil && *req.CachedInputCostPerM >= 0 {
		next.Provider.CachedInputCostPerM = *req.CachedInputCostPerM
	}

	// Enforce https:// (except loopback) on all configured provider endpoints.
	for _, check := range []struct {
		field string
		raw   string
	}{
		{"base_url", next.Provider.BaseURL},
		{"tier2_base_url", next.Provider.Tier2BaseURL},
		{"fallback_base_url", next.Provider.FallbackBaseURL},
	} {
		if err := validateProviderURL(check.field, check.raw); err != nil {
			return prev, &providerValidationError{status: http.StatusBadRequest, msg: err.Error()}
		}
	}

	// Primary API key: NEVER carry over across host or preset changes without a newly supplied key.
	prevPreset := strings.ToLower(strings.TrimSpace(prev.Provider.Preset))
	nextPreset := strings.ToLower(strings.TrimSpace(next.Provider.Preset))
	prevBaseURL := strings.TrimSpace(prev.Provider.BaseURL)
	nextBaseURL := strings.TrimSpace(next.Provider.BaseURL)
	samePrimaryPreset := prevPreset == nextPreset
	samePrimaryHost := (prevBaseURL == "" && nextBaseURL == "") || sameEndpointHost(prevBaseURL, nextBaseURL)

	switch {
	case req.ClearAPIKey:
		next.Provider.APIKey = ""
	case req.APIKey != nil && !isMaskedOrEmpty(*req.APIKey):
		next.Provider.APIKey = strings.TrimSpace(*req.APIKey)
	case !samePrimaryPreset || !samePrimaryHost:
		next.Provider.APIKey = ""
	}

	// Tier-2 API key: compute effective Tier-2 endpoint (inherits primary BaseURL when unset)
	// so changing primary or Tier-2 host/preset NEVER carries over Tier2APIKey to a different host.
	prevT2Raw := strings.TrimSpace(prev.Provider.Tier2BaseURL)
	nextT2Raw := strings.TrimSpace(next.Provider.Tier2BaseURL)
	prevT2Eff := prevT2Raw
	if prevT2Eff == "" {
		prevT2Eff = prevBaseURL
	}
	nextT2Eff := nextT2Raw
	if nextT2Eff == "" {
		nextT2Eff = nextBaseURL
	}
	sameTier2Host := (prevT2Eff == "" && nextT2Eff == "") || sameEndpointHost(prevT2Eff, nextT2Eff)
	inheritsPrimaryPreset := prevT2Raw == "" && nextT2Raw == ""

	switch {
	case req.ClearTier2APIKey:
		next.Provider.Tier2APIKey = ""
	case req.Tier2APIKey != nil && !isMaskedOrEmpty(*req.Tier2APIKey):
		next.Provider.Tier2APIKey = strings.TrimSpace(*req.Tier2APIKey)
	case !sameTier2Host || (inheritsPrimaryPreset && !samePrimaryPreset):
		next.Provider.Tier2APIKey = ""
	}

	// Fallback API key: clear whenever disabled, explicitly cleared, or fallback preset/host changes.
	prevFBPreset := strings.ToLower(strings.TrimSpace(prev.Provider.FallbackPreset))
	nextFBPreset := strings.ToLower(strings.TrimSpace(next.Provider.FallbackPreset))
	prevFBEff := effectivePresetBaseURL(prevFBPreset, prev.Provider.FallbackBaseURL)
	nextFBEff := effectivePresetBaseURL(nextFBPreset, next.Provider.FallbackBaseURL)
	sameFBPreset := prevFBPreset == nextFBPreset
	sameFBHost := (prevFBEff == "" && nextFBEff == "") || sameEndpointHost(prevFBEff, nextFBEff)
	fallbackDisabled := nextFBPreset == "" && strings.TrimSpace(next.Provider.FallbackBaseURL) == ""

	switch {
	case req.ClearFallbackAPIKey:
		next.Provider.FallbackAPIKey = ""
	case req.FallbackAPIKey != nil && !isMaskedOrEmpty(*req.FallbackAPIKey):
		next.Provider.FallbackAPIKey = strings.TrimSpace(*req.FallbackAPIKey)
	case fallbackDisabled || !sameFBPreset || !sameFBHost:
		next.Provider.FallbackAPIKey = ""
	}

	return next, nil
}

func (s *Server) handleUpdateProviders(w http.ResponseWriter, r *http.Request) {
	var req providerPutRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	var prevAIMode string
	cfgCopy, err := s.updateConfigAtomic(func(cur config.Config) (config.Config, error) {
		prevAIMode = cur.Provider.EffectiveAIMode()
		return applyProviderUpdate(cur, req)
	})
	if err != nil {
		var vErr *providerValidationError
		if errors.As(err, &vErr) {
			writeError(w, vErr.status, vErr.msg)
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}

	s.publish("config_updated", cfgCopy.NodeName, "", map[string]any{
		"preset":  cfgCopy.Provider.Preset,
		"model":   cfgCopy.Provider.Model,
		"ai_mode": cfgCopy.Provider.EffectiveAIMode(),
	})
	if cfgCopy.Provider.EffectiveAIMode() != prevAIMode {
		s.publish("ai_mode_updated", cfgCopy.NodeName, "", map[string]any{
			"ai_mode": cfgCopy.Provider.EffectiveAIMode(),
		})
	}
	writeJSON(w, http.StatusOK, s.buildProviderPayload(r.Context()))
}

func sameEndpointHost(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	sa := strings.ToLower(ua.Scheme)
	sb := strings.ToLower(ub.Scheme)
	if sa == "" || sb == "" || sa != sb {
		return false
	}
	ha := strings.ToLower(ua.Hostname())
	hb := strings.ToLower(ub.Hostname())
	if ha == "" || hb == "" || ha != hb {
		return false
	}
	effPort := func(u *url.URL, scheme string) string {
		if p := u.Port(); p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		if scheme == "http" {
			return "80"
		}
		return ""
	}
	return effPort(ua, sa) == effPort(ub, sb)
}

func isKeylessLocalPreset(preset string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	default:
		return false
	}
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset  string `json:"preset"`
		BaseURL string `json:"base_url"`
		Model   string `json:"model"`
		APIKey  string `json:"api_key"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	req.Preset = strings.TrimSpace(req.Preset)
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.Model = strings.TrimSpace(req.Model)
	req.APIKey = strings.TrimSpace(req.APIKey)

	hasDraft := req.Preset != "" || req.BaseURL != "" || req.Model != "" || req.APIKey != ""
	if hasDraft {
		var next config.Config
		s.cfgMu.RLock()
		if s.deps.Config != nil {
			next = *s.deps.Config
		}
		s.cfgMu.RUnlock()
		saved := next.Provider

		if req.Preset != "" {
			if err := next.ApplyPreset(req.Preset); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if req.BaseURL != "" {
			next.Provider.BaseURL = req.BaseURL
		}
		if req.Model != "" {
			next.Provider.Model = req.Model
		}
		sameSavedHost := sameEndpointHost(next.Provider.BaseURL, saved.BaseURL)
		if !isMaskedOrEmpty(req.APIKey) {
			next.Provider.APIKey = req.APIKey
		} else {
			samePreset := strings.EqualFold(strings.TrimSpace(next.Provider.Preset), strings.TrimSpace(saved.Preset))
			if samePreset && sameSavedHost {
				next.Provider.APIKey = saved.APIKey
			} else {
				next.Provider.APIKey = ""
			}
		}

		lowerURL := strings.ToLower(strings.TrimSpace(next.Provider.BaseURL))
		if !strings.HasPrefix(lowerURL, "http://") && !strings.HasPrefix(lowerURL, "https://") {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "invalid base_url",
			})
			return
		}
		if strings.HasPrefix(lowerURL, "http://") && !isLoopbackURL(next.Provider.BaseURL) && !sameSavedHost {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "non-loopback base_url must use https://",
			})
			return
		}
		// Prevent unkeyed SSRF probing of arbitrary LAN/RFC1918/Tailscale/public hosts
		// via local presets (ollama/vllm/lmstudio/local): require loopback unless
		// already explicitly configured in cfg.Provider.BaseURL.
		if isKeylessLocalPreset(next.Provider.Preset) && !isLoopbackURL(next.Provider.BaseURL) && !sameSavedHost {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "local presets require a loopback base_url unless already configured",
			})
			return
		}
		if next.Provider.APIKey == "" && !isLoopbackURL(next.Provider.BaseURL) && !(isKeylessLocalPreset(next.Provider.Preset) && sameSavedHost) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "enter an API key to test a different provider or base URL",
			})
			return
		}

		tr := &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       15 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableKeepAlives:     true,
			Proxy:                 nil,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: netguard.DialContext(netguard.Options{
				AllowLoopback: true,
				AllowPrivate:  !isKeylessLocalPreset(next.Provider.Preset) || sameSavedHost,
			}, &net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}),
		}
		defer tr.CloseIdleConnections()

		client := llm.NewClient(llm.ClientConfig{
			Provider: next.Provider.Preset,
			BaseURL:  next.Provider.BaseURL,
			APIKey:   next.Provider.APIKey,
			Model:    next.Provider.Model,
			Timeout:  20 * time.Second,
			HTTPClient: &http.Client{
				Transport: tr,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			},
		})
		start := time.Now()
		err := client.TestConnection(r.Context())
		latencyMS := time.Since(start).Milliseconds()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": latencyMS,
				"error":      s.redact(netguard.SanitizeURLError(err).Error()),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"latency_ms": latencyMS,
			"message":    "connection verified",
		})
		return
	}

	if s.deps.TestLLMFn == nil {
		writeError(w, http.StatusNotImplemented, "provider test not configured")
		return
	}
	start := time.Now()
	err := s.deps.TestLLMFn(r.Context())
	latencyMS := time.Since(start).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"latency_ms": latencyMS,
			"error":      s.redact(netguard.SanitizeURLError(err).Error()),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latencyMS,
		"message":    "connection verified",
	})
}
