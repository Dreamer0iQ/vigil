// Package llm implements an OpenAI-compatible HTTP client and tiered cost router
// for vigil's AI triage and remediation workflows.
package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

type responseFormatContextKey struct{}

// WithResponseFormat attaches an OpenAI-compatible response_format type (e.g. "json_object")
// to ctx for Client.Chat requests. If a provider rejects response_format with HTTP 400/422,
// Client.Chat automatically retries once without response_format.
func WithResponseFormat(ctx context.Context, format string) context.Context {
	format = strings.TrimSpace(format)
	if format == "" {
		return ctx
	}
	return context.WithValue(ctx, responseFormatContextKey{}, format)
}

// WithJSONObjectFormat requests structured JSON object output (response_format: {"type":"json_object"})
// on supporting providers, with automatic fallback if rejected.
func WithJSONObjectFormat(ctx context.Context) context.Context {
	return WithResponseFormat(ctx, "json_object")
}

func responseFormatFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(responseFormatContextKey{}).(string)
	return strings.TrimSpace(v)
}

const (
	defaultTimeout     = 60 * time.Second
	defaultMaxRetries  = 2
	defaultBaseBackoff = 200 * time.Millisecond
	defaultMaxBackoff  = 5 * time.Second
	defaultReferer     = "https://github.com/vigil"
	defaultTitle       = "vigil"
	maxErrorBodyBytes  = 4096
)

// Pricing defines per-million-token USD rates for an LLM model.
type Pricing struct {
	InputCostPerM       float64
	OutputCostPerM      float64
	CachedInputCostPerM float64
}

// ClientConfig configures an OpenAI-compatible chat completion Client.
type ClientConfig struct {
	Provider    string
	BaseURL     string
	APIKey      string
	Model       string
	Pricing     Pricing
	Timeout     time.Duration
	MaxRetries  int
	BaseBackoff time.Duration
	HTTPReferer string
	XTitle      string
	HTTPClient  *http.Client
}

// ClientOption customizes a Client or Router-managed Clients.
type ClientOption func(*Client)

// WithHTTPClient overrides the underlying HTTP client used for requests.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout sets the per-request HTTP timeout.
func WithTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithMaxRetries sets the maximum number of retry attempts on 429/5xx responses.
func WithMaxRetries(n int) ClientOption {
	return func(c *Client) {
		if n >= 0 {
			c.maxRetries = n
		}
	}
}

// WithBaseBackoff sets the initial retry backoff duration.
func WithBaseBackoff(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.baseBackoff = d
		}
	}
}

// WithOpenRouterHeaders sets the HTTP-Referer and X-Title headers sent to OpenRouter.
func WithOpenRouterHeaders(referer, title string) ClientOption {
	return func(c *Client) {
		if referer != "" {
			c.httpReferer = referer
		}
		if title != "" {
			c.xTitle = title
		}
	}
}

// Client implements core.LLMClient against any OpenAI-compatible chat completions API.
type Client struct {
	provider                   string
	baseURL                    string
	apiKey                     string
	model                      string
	pricing                    Pricing
	timeout                    time.Duration
	maxRetries                 int
	baseBackoff                time.Duration
	httpReferer                string
	xTitle                     string
	httpClient                 *http.Client
	sessionID                  string
	reqSeq                     atomic.Uint64
	disableThinkingUnsupported atomic.Bool
	responseFormatUnsupported  atomic.Bool
	cacheControlUnsupported    atomic.Bool
}

var _ core.LLMClient = (*Client)(nil)

func newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "vigil-" + hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("vigil-%d", time.Now().UnixNano())
}

// NewClient constructs a Client from cfg and optional overrides.
func NewClient(cfg ClientConfig, opts ...ClientOption) *Client {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if provider == "" {
		provider = detectProvider(cfg.BaseURL)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxRetries := cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultBaseBackoff
	}
	referer := cfg.HTTPReferer
	if referer == "" {
		referer = defaultReferer
	}
	title := cfg.XTitle
	if title == "" {
		title = defaultTitle
	}
	c := &Client{
		provider:    provider,
		baseURL:     baseURL,
		apiKey:      strings.TrimSpace(cfg.APIKey),
		model:       strings.TrimSpace(cfg.Model),
		pricing:     cfg.Pricing,
		timeout:     timeout,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
		httpReferer: referer,
		xTitle:      title,
		httpClient:  cfg.HTTPClient,
		sessionID:   newSessionID(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		// Leave http.Client.Timeout at 0 so WithTimeout(>60s) is never capped;
		// Chat enforces c.timeout via context.WithTimeout on each attempt.
		c.httpClient = newSafeLLMHTTPClient()
	}
	return c
}

var (
	errEgressBlocked = netguard.ErrBlockedIP

	llmNetguardOpts = netguard.Options{
		AllowLoopback: true,
		AllowPrivate:  true,
	}
)

// isBlockedLLMEgressIP delegates to netguard, blocking cloud metadata, link-local,
// NAT64 (including RFC 8215 64:ff9b:1::/48), multicast, 6to4, Teredo, site-local,
// SIIT, benchmark, broadcast, and unspecified addresses while allowing loopback
// and private LAN endpoints for self-hosted Ollama/vLLM.
func isBlockedLLMEgressIP(addr netip.Addr) (string, bool) {
	return netguard.BlockReason(addr, llmNetguardOpts)
}

func safeLLMDialContext(base *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return netguard.DialContext(llmNetguardOpts, base)
}

func newSafeLLMHTTPClient() *http.Client {
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		tr = def.Clone()
	} else {
		tr = &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	tr.Proxy = nil
	tr.DialContext = safeLLMDialContext(&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	})
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ProviderName returns the configured provider identifier.
func (c *Client) ProviderName() string { return c.provider }

// ModelName returns the default model identifier.
func (c *Client) ModelName() string { return c.model }

// Pricing returns the configured per-million token pricing.
func (c *Client) Pricing() Pricing { return c.pricing }

// CalculateCost computes USD cost for a completion call, applying cached input rates when available.
func CalculateCost(tokensIn, tokensOut, cachedTokens int, p Pricing) float64 {
	if tokensIn < 0 {
		tokensIn = 0
	}
	if tokensOut < 0 {
		tokensOut = 0
	}
	if cachedTokens < 0 {
		cachedTokens = 0
	}
	cached := cachedTokens
	if cached > tokensIn {
		cached = tokensIn
	}
	uncached := tokensIn - cached
	inputRate := p.InputCostPerM
	if inputRate < 0 {
		inputRate = 0
	}
	outputRate := p.OutputCostPerM
	if outputRate < 0 {
		outputRate = 0
	}
	cachedRate := p.CachedInputCostPerM
	if cachedRate < 0 || (cachedRate == 0 && inputRate > 0) {
		cachedRate = inputRate
	}
	total := (float64(uncached)*inputRate + float64(cached)*cachedRate + float64(tokensOut)*outputRate) / 1_000_000.0
	if total < 0 {
		total = 0
	}
	return total
}

// --- OpenAI-compatible wire structs ---

type chatCompletionReq struct {
	Model          string           `json:"model"`
	Messages       []wireMessage    `json:"messages"`
	Tools          []wireTool       `json:"tools,omitempty"`
	MaxTokens      int              `json:"max_tokens,omitempty"`
	Temperature    *float64         `json:"temperature,omitempty"`
	Thinking       *thinkingControl `json:"thinking,omitempty"`
	ResponseFormat *responseFormat  `json:"response_format,omitempty"`
}

type thinkingControl struct {
	Type string `json:"type"`
}

type responseFormat struct {
	Type string `json:"type"`
}

type cacheControl struct {
	Type string `json:"type"`
}

type wireContentPart struct {
	Type         string        `json:"type"`
	Text         string        `json:"text"`
	CacheControl *cacheControl `json:"cache_control,omitempty"`
}

type wireMessage struct {
	Role             string         `json:"role"`
	Content          any            `json:"content"`
	ReasoningContent string         `json:"reasoning_content,omitempty"`
	ToolCalls        []wireToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string         `json:"tool_call_id,omitempty"`
	Name             string         `json:"name,omitempty"`
}

type wireTool struct {
	Type         string        `json:"type"`
	Function     wireFunction  `json:"function"`
	CacheControl *cacheControl `json:"cache_control,omitempty"`
}

type wireFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

type wireToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function wireFunctionCall `json:"function"`
}

type wireFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type chatCompletionResp struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role             string         `json:"role"`
			Content          *string        `json:"content"`
			ReasoningContent string         `json:"reasoning_content"`
			Reasoning        string         `json:"reasoning"`
			ToolCalls        []wireToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens         int      `json:"prompt_tokens"`
		CompletionTokens     int      `json:"completion_tokens"`
		PromptCacheHitTokens int      `json:"prompt_cache_hit_tokens"`
		Cost                 *float64 `json:"cost"`
		PromptTokensDetails  *struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
	Error *apiErrorBody `json:"error"`
}

type apiErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    any    `json:"code"`
}

const (
	maxRateLimitCooldown  = 10 * time.Minute
	maxSanitizedErrMsgLen = 240
)

var (
	reUpstreamURL     = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	reResetWindowText = regexp.MustCompile(`(?i)(?:resets?|retry|try\s+again)\s+(?:in|after)\s+(?:(\d+)\s*h(?:ours?|rs?)?\s*)?(?:(\d+)\s*m(?:in(?:ute)?s?)?\s*)?(?:(\d+)\s*s(?:ec(?:ond)?s?)?)?`)
)

// HTTPStatusError reports a non-2xx HTTP response from the LLM provider.
type HTTPStatusError struct {
	StatusCode int
	Message    string
	rawMessage string
	RetryAfter time.Duration
}

func (e *HTTPStatusError) diagnosticMessage() string {
	if e.rawMessage != "" {
		return e.rawMessage
	}
	return e.Message
}

func (e *HTTPStatusError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("LLM API HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("LLM API HTTP %d", e.StatusCode)
}

func sanitizeUpstreamErrorMessage(msg string) string {
	cleaned := reUpstreamURL.ReplaceAllString(msg, "[url omitted]")
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if len(cleaned) > maxSanitizedErrMsgLen {
		cleaned = strings.TrimSpace(cleaned[:maxSanitizedErrMsgLen]) + "..."
	}
	return cleaned
}

func parseRateLimitReset(retryAfterHeader, rawMsg string) time.Duration {
	var parsed time.Duration
	if hdr := strings.TrimSpace(retryAfterHeader); hdr != "" {
		if secs, err := strconv.Atoi(hdr); err == nil && secs > 0 {
			parsed = time.Duration(secs) * time.Second
		} else if ts, err := http.ParseTime(hdr); err == nil {
			if d := time.Until(ts); d > 0 {
				parsed = d
			}
		}
	}
	if parsed <= 0 && rawMsg != "" {
		if m := reResetWindowText.FindStringSubmatch(rawMsg); len(m) == 4 {
			var h, mins, secs int
			if m[1] != "" {
				h, _ = strconv.Atoi(m[1])
			}
			if m[2] != "" {
				mins, _ = strconv.Atoi(m[2])
			}
			if m[3] != "" {
				secs, _ = strconv.Atoi(m[3])
			}
			if h > 0 || mins > 0 || secs > 0 {
				parsed = time.Duration(h)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second
			}
		}
	}
	if parsed <= 0 {
		return 0
	}
	if parsed > maxRateLimitCooldown {
		return maxRateLimitCooldown
	}
	return parsed
}

func isBadRequestOrUnprocessable(err error) (*HTTPStatusError, bool) {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) &&
		(statusErr.StatusCode == http.StatusBadRequest || statusErr.StatusCode == http.StatusUnprocessableEntity) {
		return statusErr, true
	}
	return nil, false
}

func errorMentionsThinking(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "thinking") || strings.Contains(m, "reasoning")
}

func errorMentionsResponseFormat(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "response_format") ||
		strings.Contains(m, "json_object") ||
		strings.Contains(m, "structured")
}

func errorMentionsCacheControl(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "cache_control") ||
		strings.Contains(m, "prompt_cache") ||
		strings.Contains(m, "content must be a string") ||
		strings.Contains(m, "expected string")
}

func isQuotaExhaustedMessage(msg string) bool {
	m := strings.ToLower(msg)
	if m == "" {
		return false
	}
	for _, needle := range []string{
		"insufficient_quota",
		"insufficient balance",
		"insufficient credits",
		"insufficient credit",
		"exceeded your current quota",
		"quota exceeded",
		"credit balance",
		"balance is zero",
		"out of credits",
		"payment required",
		"account balance",
		"billing",
	} {
		if strings.Contains(m, needle) {
			return true
		}
	}
	return false
}

// isQuotaExhaustedError reports whether an upstream HTTP failure indicates an
// exhausted account balance or quota rather than a brief transient slowdown.
func isQuotaExhaustedError(statusCode int, rawMsg string) bool {
	if statusCode == http.StatusPaymentRequired {
		return true
	}
	if statusCode == http.StatusTooManyRequests || statusCode == http.StatusForbidden {
		return isQuotaExhaustedMessage(rawMsg)
	}
	return false
}

// isNonCapabilityBadRequest reports whether a 400/422 error message indicates a
// non-capability failure (context overflow, auth/billing, unknown model, or policy)
// where probing cache_control/thinking/response_format permutations is pointless.
func isNonCapabilityBadRequest(msg string) bool {
	if isQuotaExhaustedMessage(msg) {
		return true
	}
	m := strings.ToLower(msg)
	if m == "" {
		return false
	}
	for _, needle := range []string{
		"context_length",
		"context length",
		"maximum context",
		"too many tokens",
		"token limit",
		"context window",
		"prompt is too long",
		"input is too long",
		"exceeds the maximum",
		"request too large",
		"payload too large",
		"max_tokens",
		"invalid api key",
		"invalid_api_key",
		"unauthorized",
		"authentication",
		"permission",
		"forbidden",
		"model_not_found",
		"model not found",
		"does not exist",
		"unknown model",
		"invalid model",
		"no such model",
		"not a valid model",
		"content_policy",
		"content policy",
		"moderation",
	} {
		if strings.Contains(m, needle) {
			return true
		}
	}
	return false
}

func (c *Client) retryThinkingAndRF(
	ctx context.Context,
	model string,
	baseReq chatCompletionReq,
	firstErr *HTTPStatusError,
) (*core.LLMResponse, bool, bool, error) {
	if isNonCapabilityBadRequest(firstErr.diagnosticMessage()) {
		return nil, false, false, firstErr
	}
	wireReq := baseReq
	origThinking := wireReq.Thinking
	origRF := wireReq.ResponseFormat
	droppedThinking := false
	droppedResponseFormat := false

	var resp *core.LLMResponse
	var err error = firstErr

	switch {
	case origThinking != nil && origRF != nil:
		diagMsg := firstErr.diagnosticMessage()
		firstMentionsRF := errorMentionsResponseFormat(diagMsg)
		firstMentionsThink := errorMentionsThinking(diagMsg)
		if firstMentionsRF && !firstMentionsThink {
			slog.Debug("llm client: provider rejected response_format; retrying without it",
				"provider", c.provider, "model", model, "status", firstErr.StatusCode)
			wireReq.ResponseFormat = nil
			droppedResponseFormat = true
			resp, err = c.doChat(ctx, model, wireReq)
			if err != nil {
				if statusErr2, ok2 := isBadRequestOrUnprocessable(err); ok2 && !isNonCapabilityBadRequest(statusErr2.diagnosticMessage()) {
					slog.Debug("llm client: provider also rejected thinking control; retrying without it",
						"provider", c.provider, "model", model, "status", statusErr2.StatusCode)
					wireReq.Thinking = nil
					droppedThinking = true
					resp, err = c.doChat(ctx, model, wireReq)
				}
			}
		} else {
			slog.Debug("llm client: provider rejected thinking control; retrying without it",
				"provider", c.provider, "model", model, "status", firstErr.StatusCode)
			wireReq.Thinking = nil
			droppedThinking = true
			resp, err = c.doChat(ctx, model, wireReq)
			if err != nil {
				if statusErr2, ok2 := isBadRequestOrUnprocessable(err); ok2 && !isNonCapabilityBadRequest(statusErr2.diagnosticMessage()) {
					if !firstMentionsThink {
						// Ambiguous error: restore thinking and probe dropping ONLY response_format
						// so disableThinkingUnsupported is never falsely memoized.
						slog.Debug("llm client: probing response_format removal while restoring thinking control",
							"provider", c.provider, "model", model, "status", statusErr2.StatusCode)
						wireReq.Thinking = origThinking
						wireReq.ResponseFormat = nil
						droppedThinking = false
						droppedResponseFormat = true
						resp, err = c.doChat(ctx, model, wireReq)
						if err != nil {
							if statusErr3, ok3 := isBadRequestOrUnprocessable(err); ok3 && !isNonCapabilityBadRequest(statusErr3.diagnosticMessage()) {
								slog.Debug("llm client: provider rejected both thinking and response_format; retrying without both",
									"provider", c.provider, "model", model, "status", statusErr3.StatusCode)
								wireReq.Thinking = nil
								droppedThinking = true
								resp, err = c.doChat(ctx, model, wireReq)
							}
						}
					} else {
						slog.Debug("llm client: provider also rejected response_format; retrying without it",
							"provider", c.provider, "model", model, "status", statusErr2.StatusCode)
						wireReq.ResponseFormat = nil
						droppedResponseFormat = true
						resp, err = c.doChat(ctx, model, wireReq)
					}
				}
			}
		}
	case origThinking != nil:
		slog.Debug("llm client: provider rejected thinking control; retrying without it",
			"provider", c.provider, "model", model, "status", firstErr.StatusCode)
		wireReq.Thinking = nil
		droppedThinking = true
		resp, err = c.doChat(ctx, model, wireReq)
	case origRF != nil:
		slog.Debug("llm client: provider rejected response_format; retrying without it",
			"provider", c.provider, "model", model, "status", firstErr.StatusCode)
		wireReq.ResponseFormat = nil
		droppedResponseFormat = true
		resp, err = c.doChat(ctx, model, wireReq)
	}
	return resp, droppedThinking, droppedResponseFormat, err
}

// Chat executes an OpenAI-compatible chat completion request with bounded retries.
func (c *Client) Chat(ctx context.Context, req core.LLMRequest) (*core.LLMResponse, error) {
	if c.baseURL == "" {
		return nil, errors.New("LLM base URL is empty")
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = c.model
	}
	if model == "" {
		return nil, errors.New("LLM model is empty")
	}

	wireReq, usedCacheControl := c.buildWireRequestWithCache(ctx, model, req, !c.cacheControlUnsupported.Load())

	resp, err := c.doChat(ctx, model, wireReq)
	droppedThinking := false
	droppedResponseFormat := false
	droppedCacheControl := false

	if err != nil {
		if statusErr, ok := isBadRequestOrUnprocessable(err); ok && !isNonCapabilityBadRequest(statusErr.diagnosticMessage()) {
			hasOther := wireReq.Thinking != nil || wireReq.ResponseFormat != nil
			switch {
			case !usedCacheControl:
				if hasOther {
					resp, droppedThinking, droppedResponseFormat, err = c.retryThinkingAndRF(ctx, model, wireReq, statusErr)
				}
			case !hasOther:
				slog.Debug("llm client: provider rejected cache_control; retrying without it",
					"provider", c.provider, "model", model, "status", statusErr.StatusCode)
				noCacheReq, _ := c.buildWireRequestWithCache(ctx, model, req, false)
				droppedCacheControl = true
				resp, err = c.doChat(ctx, model, noCacheReq)
			default:
				diagMsg := statusErr.diagnosticMessage()
				mentionsCC := errorMentionsCacheControl(diagMsg)
				mentionsThink := errorMentionsThinking(diagMsg)
				mentionsRF := errorMentionsResponseFormat(diagMsg)
				mentionsOther := mentionsThink || mentionsRF

				switch {
				case mentionsCC && !mentionsOther:
					slog.Debug("llm client: provider rejected cache_control; retrying without it",
						"provider", c.provider, "model", model, "status", statusErr.StatusCode)
					noCacheReq, _ := c.buildWireRequestWithCache(ctx, model, req, false)
					droppedCacheControl = true
					resp, err = c.doChat(ctx, model, noCacheReq)
					if err != nil {
						if statusErr2, ok2 := isBadRequestOrUnprocessable(err); ok2 && !isNonCapabilityBadRequest(statusErr2.diagnosticMessage()) {
							resp, droppedThinking, droppedResponseFormat, err = c.retryThinkingAndRF(ctx, model, noCacheReq, statusErr2)
						}
					}
				case mentionsOther:
					resp, droppedThinking, droppedResponseFormat, err = c.retryThinkingAndRF(ctx, model, wireReq, statusErr)
					if err != nil {
						if statusErr2, ok2 := isBadRequestOrUnprocessable(err); ok2 && !isNonCapabilityBadRequest(statusErr2.diagnosticMessage()) {
							slog.Debug("llm client: provider also rejected cache_control; retrying without it",
								"provider", c.provider, "model", model, "status", statusErr2.StatusCode)
							noCacheReq, _ := c.buildWireRequestWithCache(ctx, model, req, false)
							droppedCacheControl = true
							if droppedThinking {
								noCacheReq.Thinking = nil
							}
							if droppedResponseFormat {
								noCacheReq.ResponseFormat = nil
							}
							resp, err = c.doChat(ctx, model, noCacheReq)
						}
					}
				default:
					// Bounded opaque 400/422 probing (at most 3 probes total, never 8x):
					// 1) drop cache_control only
					// 2) restore cache_control and drop response_format (or thinking if RF absent)
					// 3) drop all optional capability flags together
					slog.Debug("llm client: probing cache_control removal on ambiguous 400/422",
						"provider", c.provider, "model", model, "status", statusErr.StatusCode)
					noCacheReq, _ := c.buildWireRequestWithCache(ctx, model, req, false)
					droppedCacheControl = true
					resp, err = c.doChat(ctx, model, noCacheReq)
					if err != nil {
						if statusErr2, ok2 := isBadRequestOrUnprocessable(err); ok2 && !isNonCapabilityBadRequest(statusErr2.diagnosticMessage()) {
							droppedCacheControl = false
							probeReq := wireReq
							if probeReq.ResponseFormat != nil {
								probeReq.ResponseFormat = nil
								droppedResponseFormat = true
							} else if probeReq.Thinking != nil {
								probeReq.Thinking = nil
								droppedThinking = true
							}
							resp, err = c.doChat(ctx, model, probeReq)
							if err != nil {
								if statusErr3, ok3 := isBadRequestOrUnprocessable(err); ok3 && !isNonCapabilityBadRequest(statusErr3.diagnosticMessage()) {
									strippedReq := noCacheReq
									strippedReq.Thinking = nil
									strippedReq.ResponseFormat = nil
									droppedCacheControl = true
									droppedThinking = wireReq.Thinking != nil
									droppedResponseFormat = wireReq.ResponseFormat != nil
									resp, err = c.doChat(ctx, model, strippedReq)
								}
							}
						}
					}
				}
			}
		}
	}
	if err == nil {
		if droppedThinking {
			c.disableThinkingUnsupported.Store(true)
		}
		if droppedResponseFormat {
			c.responseFormatUnsupported.Store(true)
		}
		if droppedCacheControl {
			c.cacheControlUnsupported.Store(true)
		}
	}
	return resp, err
}

func (c *Client) doChat(ctx context.Context, model string, wireReq chatCompletionReq) (*core.LLMResponse, error) {
	payload, err := json.Marshal(wireReq)
	if err != nil {
		return nil, fmt.Errorf("marshal LLM request: %w", err)
	}

	endpoint := c.endpointURL()
	maxAttempts := c.maxRetries + 1
	if maxAttempts < 1 {
		maxAttempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		reqCtx := ctx
		var cancel context.CancelFunc
		if c.timeout > 0 {
			reqCtx, cancel = context.WithTimeout(ctx, c.timeout)
		}

		httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			if cancel != nil {
				cancel()
			}
			return nil, fmt.Errorf("build LLM request: %w", netguard.SanitizeURLError(err))
		}
		c.setHeaders(httpReq)

		httpResp, err := c.httpClient.Do(httpReq)
		if err != nil {
			if cancel != nil {
				cancel()
			}
			cleanErr := netguard.SanitizeURLError(err)
			if errors.Is(err, errEgressBlocked) {
				return nil, fmt.Errorf("LLM request failed: %w: %s", errEgressBlocked, c.redact(cleanErr.Error()))
			}
			lastErr = fmt.Errorf("LLM request failed: %s", c.redact(cleanErr.Error()))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt+1 < maxAttempts {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, "")); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, lastErr
		}

		body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, 8<<20))
		_ = httpResp.Body.Close()
		if cancel != nil {
			cancel()
		}
		if readErr != nil {
			cleanReadErr := netguard.SanitizeURLError(readErr)
			lastErr = fmt.Errorf("read LLM response: %s", c.redact(cleanReadErr.Error()))
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if attempt+1 < maxAttempts {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, "")); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, lastErr
		}

		if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
			rawMsg := extractRawErrorMessage(body)
			redactedRaw := c.redact(rawMsg)
			retryAfterHeader := httpResp.Header.Get("Retry-After")
			var retryReset time.Duration
			if httpResp.StatusCode == http.StatusTooManyRequests {
				retryReset = parseRateLimitReset(retryAfterHeader, rawMsg)
			}
			statusErr := &HTTPStatusError{
				StatusCode: httpResp.StatusCode,
				Message:    sanitizeUpstreamErrorMessage(redactedRaw),
				rawMessage: rawMsg,
				RetryAfter: retryReset,
			}
			lastErr = statusErr
			if isRetryableStatus(httpResp.StatusCode) && !isQuotaExhaustedError(httpResp.StatusCode, rawMsg) && attempt+1 < maxAttempts {
				if sleepErr := sleepWithContext(ctx, c.backoffDuration(attempt, retryAfterHeader)); sleepErr != nil {
					return nil, sleepErr
				}
				continue
			}
			return nil, statusErr
		}

		resp, err := c.parseResponse(model, body)
		if err != nil {
			return nil, err
		}
		return resp, nil
	}

	return nil, lastErr
}

// TestConnection performs a minimal chat completion ping to verify credentials and model access.
func (c *Client) TestConnection(ctx context.Context) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	_, err := c.Chat(ctx, core.LLMRequest{
		Model:           c.model,
		Messages:        []core.ChatMessage{{Role: "user", Content: "ping"}},
		MaxTokens:       8,
		DisableThinking: true,
	})
	return err
}

func isClaudeModel(model string) bool {
	return strings.Contains(strings.ToLower(model), "claude")
}

func (c *Client) buildWireRequestWithCache(ctx context.Context, model string, req core.LLMRequest, allowCacheControl bool) (chatCompletionReq, bool) {
	claude := allowCacheControl && isClaudeModel(model)
	usedCacheControl := false
	msgs := make([]wireMessage, 0, len(req.Messages)+1)
	if req.System != "" {
		var sysContent any = req.System
		if claude {
			sysContent = []wireContentPart{{
				Type:         "text",
				Text:         req.System,
				CacheControl: &cacheControl{Type: "ephemeral"},
			}}
			usedCacheControl = true
		}
		msgs = append(msgs, wireMessage{
			Role:    "system",
			Content: sysContent,
		})
	}
	for _, m := range req.Messages {
		wm := wireMessage{
			Role:             m.Role,
			Content:          m.Content,
			ReasoningContent: m.ReasoningContent,
			ToolCallID:       m.ToolCallID,
			Name:             m.Name,
		}
		if len(m.ToolCalls) > 0 {
			wm.ToolCalls = make([]wireToolCall, len(m.ToolCalls))
			for i, tc := range m.ToolCalls {
				args := tc.Arguments
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				wm.ToolCalls[i] = wireToolCall{
					ID:   tc.ID,
					Type: "function",
					Function: wireFunctionCall{
						Name:      tc.Name,
						Arguments: args,
					},
				}
			}
		}
		msgs = append(msgs, wm)
	}
	if claude && len(msgs) > 2 {
		// Advance the Anthropic prompt-cache breakpoint onto the latest user/tool turn
		// so multi-turn tool-calling and chat loops hit KV cache across turns.
		for i := len(msgs) - 1; i >= 0; i-- {
			if msgs[i].Role != "user" && msgs[i].Role != "tool" {
				continue
			}
			if text, ok := msgs[i].Content.(string); ok && text != "" {
				msgs[i].Content = []wireContentPart{{
					Type:         "text",
					Text:         text,
					CacheControl: &cacheControl{Type: "ephemeral"},
				}}
				usedCacheControl = true
				break
			}
		}
	}

	wr := chatCompletionReq{
		Model:     model,
		Messages:  msgs,
		MaxTokens: req.MaxTokens,
	}
	if req.Temperature >= 0 && !isReasoningModel(model) {
		t := req.Temperature
		wr.Temperature = &t
	}
	if req.DisableThinking && c.supportsThinkingControl() && !c.disableThinkingUnsupported.Load() {
		wr.Thinking = &thinkingControl{Type: "disabled"}
	}
	if rf := responseFormatFromContext(ctx); rf != "" && !c.responseFormatUnsupported.Load() {
		wr.ResponseFormat = &responseFormat{Type: rf}
	}
	if len(req.Tools) > 0 {
		wr.Tools = make([]wireTool, len(req.Tools))
		for i, spec := range req.Tools {
			params := spec.ParametersJSON
			if len(bytes.TrimSpace(params)) == 0 {
				params = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			wr.Tools[i] = wireTool{
				Type: "function",
				Function: wireFunction{
					Name:        spec.Name,
					Description: spec.Description,
					Parameters:  params,
				},
			}
		}
		if claude {
			// Pin cache_control on the last tool definition so system + tools prefix
			// crosses Anthropic's minimum cacheable token threshold.
			wr.Tools[len(wr.Tools)-1].CacheControl = &cacheControl{Type: "ephemeral"}
			usedCacheControl = true
		}
	}
	return wr, usedCacheControl
}

func (c *Client) parseResponse(requestedModel string, body []byte) (*core.LLMResponse, error) {
	var parsed chatCompletionResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode LLM response: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return nil, fmt.Errorf("LLM API error: %s", sanitizeUpstreamErrorMessage(c.redact(parsed.Error.Message)))
	}
	if len(parsed.Choices) == 0 {
		return nil, errors.New("LLM response contained no choices")
	}

	choice := parsed.Choices[0]
	content := ""
	if choice.Message.Content != nil {
		content = *choice.Message.Content
	}
	reasoning := choice.Message.ReasoningContent
	if reasoning == "" {
		reasoning = choice.Message.Reasoning
	}

	var toolCalls []core.ToolCall
	if len(choice.Message.ToolCalls) > 0 {
		toolCalls = make([]core.ToolCall, len(choice.Message.ToolCalls))
		for i, tc := range choice.Message.ToolCalls {
			toolCalls[i] = core.ToolCall{
				ID:        tc.ID,
				Name:      tc.Function.Name,
				Arguments: tc.Function.Arguments,
			}
		}
	}

	tokensIn := parsed.Usage.PromptTokens
	tokensOut := parsed.Usage.CompletionTokens
	cached := 0
	if parsed.Usage.PromptTokensDetails != nil && parsed.Usage.PromptTokensDetails.CachedTokens > 0 {
		cached = parsed.Usage.PromptTokensDetails.CachedTokens
	} else if parsed.Usage.PromptCacheHitTokens > 0 {
		cached = parsed.Usage.PromptCacheHitTokens
	}

	model := parsed.Model
	if model == "" {
		model = requestedModel
	}

	costUSD := CalculateCost(tokensIn, tokensOut, cached, c.pricing)
	if c.isOpenRouter() && parsed.Usage.Cost != nil {
		reported := *parsed.Usage.Cost
		if !math.IsNaN(reported) && !math.IsInf(reported, 0) && reported > 0 {
			costUSD = reported
		}
	}

	return &core.LLMResponse{
		Content:          content,
		ReasoningContent: reasoning,
		ToolCalls:        toolCalls,
		TokensIn:         tokensIn,
		TokensOut:        tokensOut,
		CachedTokens:     cached,
		CostUSD:          costUSD,
		Model:            model,
		Provider:         c.provider,
		FinishReason:     choice.FinishReason,
	}, nil
}

func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	if c.isOpenRouter() {
		req.Header.Set("HTTP-Referer", c.httpReferer)
		req.Header.Set("X-Title", c.xTitle)
	}
	if c.isOpenCode() {
		req.Header.Set("x-opencode-session", c.sessionID)
		req.Header.Set("x-opencode-request", fmt.Sprintf("req-%d", c.reqSeq.Add(1)))
	}
}

func baseURLHasHost(rawURL, domain string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil {
		return false
	}
	host := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(u.Hostname())), ".")
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func (c *Client) isOpenRouter() bool {
	return c.provider == "openrouter" || baseURLHasHost(c.baseURL, "openrouter.ai")
}

func (c *Client) isOpenCode() bool {
	return c.provider == "opencode" || baseURLHasHost(c.baseURL, "opencode.ai")
}

func (c *Client) supportsThinkingControl() bool {
	switch c.provider {
	case "deepseek", "openrouter", "opencode":
		return true
	}
	return c.isOpenRouter() || c.isOpenCode() || baseURLHasHost(c.baseURL, "deepseek.com")
}

func (c *Client) endpointURL() string {
	base := strings.TrimRight(c.baseURL, "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	return base + "/chat/completions"
}

func extractRawErrorMessage(body []byte) string {
	if len(body) > maxErrorBodyBytes {
		body = body[:maxErrorBodyBytes]
	}
	var parsed struct {
		Error *apiErrorBody `json:"error"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Error != nil && parsed.Error.Message != "" {
		return parsed.Error.Message
	}
	return strings.TrimSpace(string(body))
}

func (c *Client) redact(s string) string {
	if c.apiKey != "" && strings.Contains(s, c.apiKey) {
		return strings.ReplaceAll(s, c.apiKey, "[REDACTED]")
	}
	return s
}

func (c *Client) backoffDuration(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > defaultMaxBackoff {
				d = defaultMaxBackoff
			}
			return d
		}
	}
	d := c.baseBackoff
	for i := 0; i < attempt; i++ {
		d *= 2
		if d >= defaultMaxBackoff {
			return defaultMaxBackoff
		}
	}
	return d
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func detectProvider(baseURL string) string {
	switch {
	case baseURLHasHost(baseURL, "openrouter.ai"):
		return "openrouter"
	case baseURLHasHost(baseURL, "deepseek.com"):
		return "deepseek"
	case baseURLHasHost(baseURL, "opencode.ai"):
		return "opencode"
	default:
		return "custom"
	}
}

// isReasoningModel reports whether model is a strict reasoning model that rejects
// or ignores explicit temperature=0 parameters (e.g. o1, o3, o4, deepseek-reasoner, *-r1, *-thinking).
func isReasoningModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	base := m
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	// Strip provider variant suffixes like ":free" when inspecting prefix, while preserving ":thinking".
	if strings.Contains(base, "-thinking") || strings.HasSuffix(base, ":thinking") {
		return true
	}
	if idx := strings.IndexByte(base, ':'); idx >= 0 {
		base = base[:idx]
	}
	if base == "o1" || strings.HasPrefix(base, "o1-") ||
		base == "o3" || strings.HasPrefix(base, "o3-") ||
		base == "o4" || strings.HasPrefix(base, "o4-") {
		return true
	}
	if strings.Contains(base, "deepseek-reasoner") || strings.HasSuffix(base, "-reasoner") {
		return true
	}
	if base == "r1" || strings.HasSuffix(base, "-r1") || strings.Contains(base, "-r1-") {
		return true
	}
	return false
}
