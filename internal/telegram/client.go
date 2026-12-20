// Package telegram implements a pure-Go Telegram Bot API HTTP client,
// long-polling loop, and interactive Human-in-the-Loop alerting UI for vigil.
package telegram

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultAPIBaseURL is the production Telegram Bot API endpoint.
	DefaultAPIBaseURL = "https://api.telegram.org"

	// MaxMessageRunes is the Telegram Bot API limit for a single text message.
	MaxMessageRunes = 4096

	// MaxCallbackDataBytes is the Telegram Bot API limit for inline callback_data.
	MaxCallbackDataBytes = 64

	// ParseModeHTML selects Telegram's HTML formatting mode.
	ParseModeHTML = "HTML"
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

// IsMessageNotFound reports whether err indicates an edited message no longer exists.
func IsMessageNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		desc := strings.ToLower(apiErr.Description)
		return strings.Contains(desc, "message to edit not found") ||
			strings.Contains(desc, "message identifier is not specified")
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
	MessageID int64  `json:"message_id"`
	From      *User  `json:"from,omitempty"`
	Chat      Chat   `json:"chat"`
	Date      int64  `json:"date"`
	Text      string `json:"text,omitempty"`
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

type apiResponse[T any] struct {
	OK          bool   `json:"ok"`
	Result      T      `json:"result"`
	ErrorCode   int    `json:"error_code,omitempty"`
	Description string `json:"description,omitempty"`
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
	baseURL    string
	token      string
	httpClient *http.Client
}

// NewClient creates a new Telegram Bot API client for the given bot token.
func NewClient(token string, opts ...ClientOption) *Client {
	c := &Client{
		baseURL: DefaultAPIBaseURL,
		token:   strings.TrimSpace(token),
		httpClient: &http.Client{
			Timeout: 45 * time.Second,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// BaseURL returns the configured API base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) call(ctx context.Context, method string, payload any, out any) error {
	if c.token == "" {
		return fmt.Errorf("telegram %s: bot token is empty", method)
	}
	var bodyReader io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("telegram %s: marshal request: %w", method, err)
		}
		bodyReader = bytes.NewReader(data)
	}

	endpoint := fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bodyReader)
	if err != nil {
		// Do not wrap raw error if it could contain the endpoint URL with token.
		return fmt.Errorf("telegram %s: build request failed", method)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("telegram %s: request failed: %s", method, redactToken(err.Error(), c.token))
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("telegram %s: read response: %w", method, err)
	}

	var env apiResponse[json.RawMessage]
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("telegram %s: decode response (status %d): %w", method, resp.StatusCode, err)
	}
	if !env.OK {
		code := env.ErrorCode
		if code == 0 {
			code = resp.StatusCode
		}
		return &APIError{
			Code:        code,
			Description: redactToken(env.Description, c.token),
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

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[REDACTED]")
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
	req.Text = TruncateRunes(req.Text, MaxMessageRunes)
	var msg Message
	if err := c.call(ctx, "sendMessage", req, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// EditMessageText edits an existing message's text and inline keyboard in place.
func (c *Client) EditMessageText(ctx context.Context, req EditMessageTextRequest) (*Message, error) {
	req.Text = TruncateRunes(req.Text, MaxMessageRunes)
	var msg Message
	if err := c.call(ctx, "editMessageText", req, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// AnswerCallbackQuery acknowledges an inline keyboard callback press.
func (c *Client) AnswerCallbackQuery(ctx context.Context, req AnswerCallbackQueryRequest) error {
	req.Text = TruncateRunes(req.Text, 200)
	return c.call(ctx, "answerCallbackQuery", req, nil)
}

// WaitForChatID polls getUpdates until an operator sends /start to the bot,
// returning their chat ID and display name/username. Used by `vigil setup`.
func WaitForChatID(ctx context.Context, token string) (int64, string, error) {
	return WaitForChatIDWithClient(ctx, NewClient(token))
}

// WaitForChatIDWithClient is like WaitForChatID using a caller-provided Client
// (for example, one configured with WithBaseURL in tests).
func WaitForChatIDWithClient(ctx context.Context, client *Client) (int64, string, error) {
	if client == nil {
		return 0, "", errors.New("telegram client is nil")
	}
	var offset int64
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
			if upd.Message == nil {
				continue
			}
			text := strings.TrimSpace(upd.Message.Text)
			cmd := strings.Fields(text)
			if len(cmd) == 0 {
				continue
			}
			first := cmd[0]
			if idx := strings.IndexByte(first, '@'); idx >= 0 {
				first = first[:idx]
			}
			if first != "/start" {
				continue
			}
			chat := upd.Message.Chat
			name := formatChatLabel(chat, upd.Message.From)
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

// TruncateRunes truncates s to at most maxRunes Unicode code points.
// If truncated, an ellipsis is appended while staying within maxRunes.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	var b strings.Builder
	b.Grow(maxRunes)
	count := 0
	for _, r := range s {
		if count >= maxRunes-1 {
			break
		}
		b.WriteRune(r)
		count++
	}
	b.WriteRune('…')
	return b.String()
}

// shortCallbackToken produces a deterministic 13-byte alias ("#<12 hex chars>")
// for callback arguments that exceed Telegram's 64-byte callback_data limit.
func shortCallbackToken(arg string) string {
	sum := sha256.Sum256([]byte(arg))
	return "#" + hex.EncodeToString(sum[:6])
}

// callbackData builds compact "act:<verb>:<arg>" callback_data guaranteed <= 64 bytes.
// It never silently truncates arg to a prefix (which could collide with another node/incident ID);
// over-length arguments are hashed to a deterministic short token instead.
func callbackData(verb, arg string) string {
	prefix := "act:" + verb + ":"
	if len(prefix)+len(arg) <= MaxCallbackDataBytes {
		return prefix + arg
	}
	token := shortCallbackToken(arg)
	log.Printf("telegram: callback_data for verb=%q exceeds %d bytes (len=%d); using hashed alias %s instead of truncating",
		verb, MaxCallbackDataBytes, len(prefix)+len(arg), token)
	if len(prefix)+len(token) <= MaxCallbackDataBytes {
		return prefix + token
	}
	return prefix[:MaxCallbackDataBytes]
}
