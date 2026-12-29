// Package telegram implements a pure-Go Telegram Bot API HTTP client,
// long-polling loop, and interactive Human-in-the-Loop alerting UI for vigil.
package telegram

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"vigil/internal/netguard"
	"vigil/internal/policy"
)

const (
	// DefaultAPIBaseURL is the production Telegram Bot API endpoint.
	DefaultAPIBaseURL = "https://api.telegram.org"

	// MaxMessageRunes is the Telegram Bot API limit for a single text message (4096 UTF-16 code units).
	MaxMessageRunes = 4096

	// MaxCallbackDataBytes is the Telegram Bot API limit for inline callback_data.
	MaxCallbackDataBytes = 64

	// ParseModeHTML selects Telegram's HTML formatting mode.
	ParseModeHTML = "HTML"

	defaultMaxRateLimitRetries = 3
	defaultMaxRetryAfter       = 30 * time.Second
	fallbackTooLongMaxUnits    = 3000
	waitChatClockSkewSec       = 2
)

var htmlEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
)

// APIError represents a non-ok response returned by the Telegram Bot API.
type APIError struct {
	Code        int    `json:"error_code"`
	Description string `json:"description"`
	RetryAfter  int    `json:"-"`
	Method      string `json:"-"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("telegram %s failed (%d): %s", e.Method, e.Code, e.Description)
}

// IsNotModified reports whether err indicates an edit produced no visible change.
func IsNotModified(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return strings.Contains(strings.ToLower(apiErr.Description), "message is not modified")
	}
	return false
}

// IsMessageNotFound reports whether err indicates an edited message no longer exists
// or can no longer be edited on Telegram.
func IsMessageNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		desc := strings.ToLower(apiErr.Description)
		return strings.Contains(desc, "message to edit not found") ||
			strings.Contains(desc, "message identifier is not specified") ||
			strings.Contains(desc, "message can't be edited")
	}
	return false
}

// IsParseEntitiesError reports whether err is Telegram HTTP 400 entity parsing failure.
func IsParseEntitiesError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code == http.StatusBadRequest &&
			strings.Contains(strings.ToLower(apiErr.Description), "can't parse entities")
	}
	return false
}

// IsMessageTooLongError reports whether err is Telegram HTTP 400 message-too-long failure.
func IsMessageTooLongError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code == http.StatusBadRequest &&
			strings.Contains(strings.ToLower(apiErr.Description), "message is too long")
	}
	return false
}

// User represents a Telegram user or bot account.
type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

// Chat represents a Telegram chat (private, group, or channel).
type Chat struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title,omitempty"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
}

// Message represents a Telegram message returned by the API or updates.
type Message struct {
	MessageID      int64    `json:"message_id"`
	From           *User    `json:"from,omitempty"`
	Chat           Chat     `json:"chat"`
	Date           int64    `json:"date"`
	Text           string   `json:"text,omitempty"`
	ReplyToMessage *Message `json:"reply_to_message,omitempty"`
}

// CallbackQuery represents an incoming inline keyboard button press.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

// Update represents an incoming update from getUpdates.
type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message,omitempty"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
}

// InlineKeyboardButton defines a single button in an inline keyboard row.
type InlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

// InlineKeyboardMarkup defines a grid of inline keyboard buttons.
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// SendMessageRequest holds parameters for sendMessage.
type SendMessageRequest struct {
	ChatID                int64                 `json:"chat_id"`
	Text                  string                `json:"text"`
	ParseMode             string                `json:"parse_mode,omitempty"`
	DisableWebPagePreview bool                  `json:"disable_web_page_preview,omitempty"`
	DisableNotification   bool                  `json:"disable_notification,omitempty"`
	ReplyMarkup           *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// EditMessageTextRequest holds parameters for editMessageText.
type EditMessageTextRequest struct {
	ChatID                int64                 `json:"chat_id"`
	MessageID             int64                 `json:"message_id"`
	Text                  string                `json:"text"`
	ParseMode             string                `json:"parse_mode,omitempty"`
	DisableWebPagePreview bool                  `json:"disable_web_page_preview,omitempty"`
	ReplyMarkup           *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// AnswerCallbackQueryRequest holds parameters for answerCallbackQuery.
type AnswerCallbackQueryRequest struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text,omitempty"`
	ShowAlert       bool   `json:"show_alert,omitempty"`
}

type getUpdatesRequest struct {
	Offset         int64    `json:"offset,omitempty"`
	Timeout        int      `json:"timeout,omitempty"`
	Limit          int      `json:"limit,omitempty"`
	AllowedUpdates []string `json:"allowed_updates,omitempty"`
}

type apiResponseParameters struct {
	RetryAfter int `json:"retry_after,omitempty"`
}

type apiResponse[T any] struct {
	OK          bool                   `json:"ok"`
	Result      T                      `json:"result"`
	ErrorCode   int                    `json:"error_code,omitempty"`
	Description string                 `json:"description,omitempty"`
	Parameters  *apiResponseParameters `json:"parameters,omitempty"`
}

// ClientOption configures a Telegram Bot API Client.
type ClientOption func(*Client)

// WithBaseURL overrides the Telegram Bot API base URL (e.g. for httptest mocks).
func WithBaseURL(baseURL string) ClientOption {
	return func(c *Client) {
		if trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/"); trimmed != "" {
			c.baseURL = trimmed
		}
	}
}

// WithHTTPClient overrides the underlying HTTP client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// Client is a minimal pure-Go Telegram Bot API HTTP client.
type Client struct {
	baseURL             string
	token               string
	httpClient          *http.Client
	maxRateLimitRetries int
	maxRetryAfter       time.Duration
	sleepFn             func(context.Context, time.Duration) error
	nowFn               func() time.Time
}

// NewClient creates a new Telegram Bot API client for the given bot token.
func NewClient(token string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL:             DefaultAPIBaseURL,
		token:               strings.TrimSpace(token),
		maxRateLimitRetries: defaultMaxRateLimitRetries,
		maxRetryAfter:       defaultMaxRetryAfter,
		sleepFn:             sleepWithContext,
		nowFn:               time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if c.httpClient == nil {
		clientOpts := []netguard.ClientOption{
			netguard.WithTimeout(45 * time.Second),
			netguard.WithDisableRedirects(),
		}
		if isLoopbackBaseURL(c.baseURL) {
			clientOpts = append(clientOpts, netguard.WithEgressOptions(netguard.Options{AllowLoopback: true}))
		}
		c.httpClient = netguard.NewClient(clientOpts...)
	}
	return c
}

func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.Trim(u.Hostname(), "[]")
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func (c *Client) nowTime() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// BaseURL returns the configured API base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) call(ctx context.Context, method string, payload any, out any) error {
	if c.token == "" {
		return fmt.Errorf("telegram %s: bot token is empty", method)
	}
	var bodyBytes []byte
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("telegram %s: marshal request: %w", method, err)
		}
		bodyBytes = data
	}

	endpoint := fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
	maxRetries := c.maxRateLimitRetries
	if maxRetries < 0 {
		maxRetries = 0
	}

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bodyReader)
		if err != nil {
			// Do not wrap raw error if it could contain the endpoint URL with token.
			return fmt.Errorf("telegram %s: build request failed", method)
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("telegram %s: request failed: %s", method, redactToken(netguard.SanitizeURLError(err).Error(), c.token))
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("telegram %s: read response: %w", method, readErr)
		}

		var env apiResponse[json.RawMessage]
		if err := json.Unmarshal(raw, &env); err != nil {
			if resp.StatusCode == http.StatusTooManyRequests && attempt < maxRetries {
				retryAfter := parseRetryAfterHeader(resp.Header.Get("Retry-After"))
				if sleepErr := c.waitRateLimit(ctx, attempt, retryAfter); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("telegram %s: decode response (status %d): %w", method, resp.StatusCode, err)
		}
		if !env.OK {
			code := env.ErrorCode
			if code == 0 {
				code = resp.StatusCode
			}
			retryAfter := 0
			if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
				retryAfter = env.Parameters.RetryAfter
			}
			if retryAfter == 0 {
				retryAfter = parseRetryAfterHeader(resp.Header.Get("Retry-After"))
			}
			if code == http.StatusTooManyRequests && attempt < maxRetries {
				if sleepErr := c.waitRateLimit(ctx, attempt, retryAfter); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return &APIError{
				Code:        code,
				Description: redactToken(env.Description, c.token),
				RetryAfter:  retryAfter,
				Method:      method,
			}
		}
		if out != nil && len(env.Result) > 0 {
			if err := json.Unmarshal(env.Result, out); err != nil {
				return fmt.Errorf("telegram %s: decode result: %w", method, err)
			}
		}
		return nil
	}
	return fmt.Errorf("telegram %s: exceeded max rate-limit retries", method)
}

func (c *Client) waitRateLimit(ctx context.Context, attempt, retryAfterSec int) error {
	var wait time.Duration
	if retryAfterSec > 0 {
		wait = time.Duration(retryAfterSec) * time.Second
	} else {
		wait = time.Duration(1<<attempt) * time.Second
	}
	maxWait := c.maxRetryAfter
	if maxWait <= 0 {
		maxWait = defaultMaxRetryAfter
	}
	if wait > maxWait {
		wait = maxWait
	}
	sleep := c.sleepFn
	if sleep == nil {
		sleep = sleepWithContext
	}
	return sleep(ctx, wait)
}

func parseRetryAfterHeader(val string) int {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return secs
	}
	return 0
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

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	s = strings.ReplaceAll(s, token, "[REDACTED]")
	if strings.Contains(token, ":") {
		s = strings.ReplaceAll(s, strings.ReplaceAll(token, ":", "%3A"), "[REDACTED]")
		s = strings.ReplaceAll(s, strings.ReplaceAll(token, ":", "%3a"), "[REDACTED]")
	}
	if escaped := url.PathEscape(token); escaped != token {
		s = strings.ReplaceAll(s, escaped, "[REDACTED]")
	}
	if escaped := url.QueryEscape(token); escaped != token {
		s = strings.ReplaceAll(s, escaped, "[REDACTED]")
	}
	return s
}

func sanitizeErrText(err error) string {
	return sanitizeErrTextWithTokens(err)
}

func sanitizeErrTextWithTokens(err error, tokens ...string) string {
	if err == nil {
		return ""
	}
	cleaned := netguard.SanitizeURLError(err)
	msg := ""
	if cleaned != nil {
		msg = cleaned.Error()
	}
	for _, tok := range tokens {
		msg = redactToken(msg, tok)
	}
	msg, _ = policy.Redact(msg)
	return msg
}

// GetMe verifies the bot token and returns the bot's user profile.
func (c *Client) GetMe(ctx context.Context) (*User, error) {
	var u User
	if err := c.call(ctx, "getMe", nil, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// GetUpdates performs a long-polling request for incoming updates.
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeoutSec int) ([]Update, error) {
	if timeoutSec < 0 {
		timeoutSec = 0
	}
	req := getUpdatesRequest{
		Offset:         offset,
		Timeout:        timeoutSec,
		Limit:          100,
		AllowedUpdates: []string{"message", "callback_query"},
	}
	var updates []Update
	if err := c.call(ctx, "getUpdates", req, &updates); err != nil {
		return nil, err
	}
	return updates, nil
}

// SendMessage delivers a text message and returns the created Message.
func (c *Client) SendMessage(ctx context.Context, req SendMessageRequest) (*Message, error) {
	origText := req.Text
	if req.ParseMode == ParseModeHTML {
		req.Text = TruncateHTML(req.Text, MaxMessageRunes)
	} else {
		req.Text = TruncateRunes(req.Text, MaxMessageRunes)
	}
	var msg Message
	err := c.call(ctx, "sendMessage", req, &msg)
	if err != nil && req.ParseMode != "" && IsParseEntitiesError(err) {
		fallback := req
		fallback.ParseMode = ""
		fallback.Text = TruncateRunes(stripHTMLTags(origText), MaxMessageRunes)
		err = c.call(ctx, "sendMessage", fallback, &msg)
		if err != nil && IsMessageTooLongError(err) {
			fallback.Text = TruncateRunes(stripHTMLTags(origText), fallbackTooLongMaxUnits)
			err = c.call(ctx, "sendMessage", fallback, &msg)
		}
	} else if err != nil && IsMessageTooLongError(err) {
		fallback := req
		if fallback.ParseMode == ParseModeHTML {
			fallback.Text = TruncateHTML(origText, fallbackTooLongMaxUnits)
		} else {
			fallback.Text = TruncateRunes(origText, fallbackTooLongMaxUnits)
		}
		err = c.call(ctx, "sendMessage", fallback, &msg)
		if err != nil && (IsMessageTooLongError(err) || (fallback.ParseMode != "" && IsParseEntitiesError(err))) {
			fallback.ParseMode = ""
			fallback.Text = TruncateRunes(stripHTMLTags(origText), fallbackTooLongMaxUnits)
			err = c.call(ctx, "sendMessage", fallback, &msg)
		}
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageText edits an existing message's text and inline keyboard in place.
func (c *Client) EditMessageText(ctx context.Context, req EditMessageTextRequest) (*Message, error) {
	origText := req.Text
	if req.ParseMode == ParseModeHTML {
		req.Text = TruncateHTML(req.Text, MaxMessageRunes)
	} else {
		req.Text = TruncateRunes(req.Text, MaxMessageRunes)
	}
	var msg Message
	err := c.call(ctx, "editMessageText", req, &msg)
	if err != nil && req.ParseMode != "" && IsParseEntitiesError(err) {
		fallback := req
		fallback.ParseMode = ""
		fallback.Text = TruncateRunes(stripHTMLTags(origText), MaxMessageRunes)
		err = c.call(ctx, "editMessageText", fallback, &msg)
		if err != nil && IsMessageTooLongError(err) {
			fallback.Text = TruncateRunes(stripHTMLTags(origText), fallbackTooLongMaxUnits)
			err = c.call(ctx, "editMessageText", fallback, &msg)
		}
	} else if err != nil && IsMessageTooLongError(err) {
		fallback := req
		if fallback.ParseMode == ParseModeHTML {
			fallback.Text = TruncateHTML(origText, fallbackTooLongMaxUnits)
		} else {
			fallback.Text = TruncateRunes(origText, fallbackTooLongMaxUnits)
		}
		err = c.call(ctx, "editMessageText", fallback, &msg)
		if err != nil && (IsMessageTooLongError(err) || (fallback.ParseMode != "" && IsParseEntitiesError(err))) {
			fallback.ParseMode = ""
			fallback.Text = TruncateRunes(stripHTMLTags(origText), fallbackTooLongMaxUnits)
			err = c.call(ctx, "editMessageText", fallback, &msg)
		}
	}
	if err != nil {
		return nil, err
	}
	return &msg, nil
}

// AnswerCallbackQuery acknowledges an inline keyboard callback press.
func (c *Client) AnswerCallbackQuery(ctx context.Context, req AnswerCallbackQueryRequest) error {
	req.Text = TruncateRunes(req.Text, 200)
	return c.call(ctx, "answerCallbackQuery", req, nil)
}

// BotCommand defines a single command entry for Telegram setMyCommands.
type BotCommand struct {
	Command     string `json:"command"`
	Description string `json:"description"`
}

// SetMyCommands registers the bot's interactive command menu with Telegram.
func (c *Client) SetMyCommands(ctx context.Context, commands []BotCommand) error {
	req := struct {
		Commands []BotCommand `json:"commands"`
	}{Commands: commands}
	return c.call(ctx, "setMyCommands", req, nil)
}

// SendChatAction broadcasts a transient status (e.g. "typing") to chatID.
func (c *Client) SendChatAction(ctx context.Context, chatID int64, action string) error {
	req := struct {
		ChatID int64  `json:"chat_id"`
		Action string `json:"action"`
	}{ChatID: chatID, Action: action}
	return c.call(ctx, "sendChatAction", req, nil)
}

// GeneratePairingNonce returns a 128-bit cryptographic random hex nonce suitable
// for single-use `/start <nonce>` pairing during interactive setup.
func GeneratePairingNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate pairing nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// WaitForChatID polls getUpdates until an operator sends a fresh private /start
// to the bot, returning their chat ID and display name/username. Used by `vigil setup`.
func WaitForChatID(ctx context.Context, token string) (int64, string, error) {
	return WaitForChatIDWithClient(ctx, NewClient(token))
}

// WaitForChatIDWithClient is like WaitForChatID using a caller-provided Client
// (for example, one configured with WithBaseURL in tests).
func WaitForChatIDWithClient(ctx context.Context, client *Client) (int64, string, error) {
	return waitForChatID(ctx, client, "", false)
}

// WaitForPairedChatID polls getUpdates until an operator sends a fresh private
// `/start <nonce>` matching the one-time pairing nonce, defending against
// unauthenticated first-come takeover during setup.
func WaitForPairedChatID(ctx context.Context, token, nonce string) (int64, string, error) {
	return WaitForPairedChatIDWithClient(ctx, NewClient(token), nonce)
}

// WaitForPairedChatIDWithClient is like WaitForPairedChatID using a caller-provided Client.
func WaitForPairedChatIDWithClient(ctx context.Context, client *Client, nonce string) (int64, string, error) {
	return waitForChatID(ctx, client, nonce, true)
}

func waitForChatID(ctx context.Context, client *Client, nonce string, requireNonce bool) (int64, string, error) {
	if client == nil {
		return 0, "", errors.New("telegram client is nil")
	}
	nonce = strings.TrimSpace(nonce)
	if requireNonce && nonce == "" {
		return 0, "", errors.New("telegram pairing nonce is required")
	}

	startTime := client.nowTime().Unix()

	// Drain any queued backlog updates before waiting so pre-setup /start messages
	// sitting in Telegram's 24h queue cannot hijack control-plane setup.
	var offset int64
	for {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		backlog, err := client.GetUpdates(ctx, -1, 0)
		if err != nil {
			if ctx.Err() != nil {
				return 0, "", ctx.Err()
			}
			select {
			case <-ctx.Done():
				return 0, "", ctx.Err()
			case <-time.After(1 * time.Second):
			}
			continue
		}
		for _, upd := range backlog {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
		}
		break
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		updates, err := client.GetUpdates(ctx, offset, 15)
		if err != nil {
			if ctx.Err() != nil {
				return 0, "", ctx.Err()
			}
			select {
			case <-ctx.Done():
				return 0, "", ctx.Err()
			case <-time.After(1 * time.Second):
			}
			continue
		}
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			msg := upd.Message
			if msg == nil {
				continue
			}
			if msg.Chat.Type != "private" {
				continue
			}
			if msg.From == nil || msg.From.IsBot {
				continue
			}
			if msg.Date < startTime-waitChatClockSkewSec {
				continue
			}
			text := strings.TrimSpace(msg.Text)
			cmd := strings.Fields(text)
			if len(cmd) == 0 {
				continue
			}
			first := strings.ToLower(cmd[0])
			if idx := strings.IndexByte(first, '@'); idx >= 0 {
				first = first[:idx]
			}
			if first != "/start" {
				continue
			}
			if requireNonce {
				if len(cmd) != 2 || subtle.ConstantTimeCompare([]byte(cmd[1]), []byte(nonce)) != 1 {
					continue
				}
			}
			// Acknowledge offset back to Telegram before returning so Bot.Run
			// never replays this setup /start or earlier updates on boot.
			ackCtx, ackCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_, _ = client.GetUpdates(ackCtx, offset, 0)
			ackCancel()

			chat := msg.Chat
			name := formatChatLabel(chat, msg.From)
			return chat.ID, name, nil
		}
	}
}

func formatChatLabel(chat Chat, from *User) string {
	switch {
	case chat.Username != "":
		return "@" + chat.Username
	case from != nil && from.Username != "":
		return "@" + from.Username
	case chat.Title != "":
		return chat.Title
	case chat.FirstName != "":
		return strings.TrimSpace(chat.FirstName + " " + chat.LastName)
	case from != nil && from.FirstName != "":
		return strings.TrimSpace(from.FirstName + " " + from.LastName)
	default:
		return strconv.FormatInt(chat.ID, 10)
	}
}

// EscapeHTML escapes &, <, and > so untrusted text cannot break Telegram HTML parsing.
func EscapeHTML(s string) string {
	return htmlEscaper.Replace(s)
}

// FormatCode wraps HTML-escaped text in an inline <code> element.
func FormatCode(s string) string {
	return "<code>" + EscapeHTML(s) + "</code>"
}

// FormatPre wraps HTML-escaped text in a <pre> block.
func FormatPre(s string) string {
	return "<pre>" + EscapeHTML(s) + "</pre>"
}

func utf16RuneLen(r rune) int {
	if r > 0xFFFF {
		return 2
	}
	return 1
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// TruncateRunes truncates s to at most maxRunes UTF-16 code units (matching Telegram's
// message length accounting where astral/emoji code points > U+FFFF count as 2 units).
// If truncated, an ellipsis is appended while staying within maxRunes.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf16Len(s) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	var b strings.Builder
	b.Grow(maxRunes)
	units := 0
	for _, r := range s {
		u := utf16RuneLen(r)
		if units+u > maxRunes-1 {
			break
		}
		b.WriteRune(r)
		units += u
	}
	b.WriteRune('…')
	return b.String()
}

// TruncateHTML truncates Telegram HTML text to at most maxRunes UTF-16 code units without
// splitting HTML entities (&amp;, &lt;, etc.) or leaving unclosed HTML tags.
func TruncateHTML(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf16Len(s) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}

	var out strings.Builder
	out.Grow(maxRunes)
	outUnits := 0
	var openTags []string
	closingUnits := 0

	for i := 0; i < len(s); {
		if s[i] == '<' {
			if end := strings.IndexByte(s[i:], '>'); end > 0 {
				tag := s[i : i+end+1]
				tagUnits := utf16Len(tag)
				inner := strings.TrimSpace(tag[1 : len(tag)-1])
				switch {
				case strings.HasPrefix(inner, "/"):
					name := parseHTMLTagName(inner[1:])
					if idx := lastTagIndex(openTags, name); idx >= 0 {
						if outUnits+closingUnits+1 > maxRunes {
							goto done
						}
						for k := len(openTags) - 1; k >= idx; k-- {
							ct := "</" + openTags[k] + ">"
							out.WriteString(ct)
							ctUnits := utf16Len(ct)
							outUnits += ctUnits
							closingUnits -= ctUnits
						}
						openTags = openTags[:idx]
						i += end + 1
						continue
					}
					// Unmatched closing tag: skip safely.
					i += end + 1
					continue
				case strings.HasSuffix(inner, "/"):
					if outUnits+tagUnits+closingUnits+1 > maxRunes {
						goto done
					}
					out.WriteString(tag)
					outUnits += tagUnits
					i += end + 1
					continue
				default:
					name := parseHTMLTagName(inner)
					if name != "" {
						closeCost := utf16Len(name) + 3
						if outUnits+tagUnits+closingUnits+closeCost+1 > maxRunes {
							goto done
						}
						out.WriteString(tag)
						outUnits += tagUnits
						openTags = append(openTags, name)
						closingUnits += closeCost
						i += end + 1
						continue
					}
				}
			}
		}

		if s[i] == '&' {
			if entLen := scanHTMLEntity(s[i:]); entLen > 0 {
				ent := s[i : i+entLen]
				entUnits := utf16Len(ent)
				if outUnits+entUnits+closingUnits+1 > maxRunes {
					goto done
				}
				out.WriteString(ent)
				outUnits += entUnits
				i += entLen
				continue
			}
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		rUnits := utf16RuneLen(r)
		if outUnits+rUnits+closingUnits+1 > maxRunes {
			goto done
		}
		out.WriteRune(r)
		outUnits += rUnits
		i += size
	}

done:
	out.WriteRune('…')
	for k := len(openTags) - 1; k >= 0; k-- {
		out.WriteString("</")
		out.WriteString(openTags[k])
		out.WriteByte('>')
	}
	return out.String()
}

func parseHTMLTagName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			end++
			continue
		}
		break
	}
	return strings.ToLower(s[:end])
}

func lastTagIndex(stack []string, name string) int {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == name {
			return i
		}
	}
	return -1
}

func scanHTMLEntity(s string) int {
	if len(s) < 3 || s[0] != '&' {
		return 0
	}
	limit := len(s)
	if limit > 12 {
		limit = 12
	}
	for i := 1; i < limit; i++ {
		c := s[i]
		if c == ';' {
			if i >= 2 {
				return i + 1
			}
			return 0
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#') {
			return 0
		}
	}
	return 0
}

func isValidHTMLTagInner(inner string) bool {
	if inner == "" {
		return false
	}
	idx := 0
	if inner[0] == '/' {
		idx = 1
		if idx >= len(inner) {
			return false
		}
	}
	c := inner[idx]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	for idx < len(inner) {
		ch := inner[idx]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
			idx++
			continue
		}
		break
	}
	if idx < len(inner) {
		ch := inner[idx]
		if ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r' && ch != '/' {
			return false
		}
	}
	return true
}

func stripHTMLTags(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '<' {
			// Scan ahead for '>' without encountering another '<'.
			closeIdx := -1
			for j := i + 1; j < len(s); j++ {
				if s[j] == '<' {
					break
				}
				if s[j] == '>' {
					closeIdx = j
					break
				}
			}
			if closeIdx > i+1 && isValidHTMLTagInner(s[i+1:closeIdx]) {
				i = closeIdx + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return html.UnescapeString(b.String())
}

// shortCallbackToken produces a deterministic 13-byte alias ("#<12 hex chars>")
// for callback arguments that exceed Telegram's 64-byte callback_data limit.
func shortCallbackToken(arg string) string {
	sum := sha256.Sum256([]byte(arg))
	return "#" + hex.EncodeToString(sum[:6])
}

// callbackData builds compact "act:<verb>:<arg>" callback_data guaranteed <= 64 bytes.
// It never silently truncates arg to a prefix (which could collide with another node/incident ID);
// over-length or '#'-prefixed arguments are hashed to a deterministic short token instead.
func callbackData(verb, arg string) string {
	prefix := "act:" + verb + ":"
	if len(prefix)+len(arg) <= MaxCallbackDataBytes && !strings.HasPrefix(arg, "#") {
		return prefix + arg
	}
	token := shortCallbackToken(arg)
	slog.Warn("telegram: callback_data requires hashed alias",
		"verb", verb, "max_bytes", MaxCallbackDataBytes, "len", len(prefix)+len(arg), "alias", token)
	if len(prefix)+len(token) <= MaxCallbackDataBytes {
		return prefix + token
	}
	return prefix[:MaxCallbackDataBytes]
}
