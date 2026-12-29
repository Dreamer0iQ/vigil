// Package webhook implements the HMAC-signed generic HTTP webhook kill-switch controller.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
)

var _ core.CloudController = (*Controller)(nil)

// Controller dispatches signed out-of-band kill-switch actions to a configured HTTPS webhook.
type Controller struct {
	cfg              config.CloudConfig
	apiToken         string
	webhookSecret    string
	url              string
	client           *http.Client
	maxRetries       int
	retryBaseBackoff time.Duration
}

type webhookPayload struct {
	Action    string        `json:"action"`
	Node      core.NodeInfo `json:"node"`
	Timestamp time.Time     `json:"timestamp"`
}

// New constructs a webhook controller with a hardened default HTTP client.
func New(cfg config.CloudConfig) (*Controller, error) {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a webhook controller using client wrapped with
// hardened transport, TLS pinning/CA, redirect blocking, and netguard SSRF protection.
func NewWithClient(cfg config.CloudConfig, client *http.Client) (*Controller, error) {
	safeClient, err := common.EnsureSafeHTTPClientWithConfig(client, cfg, common.DefaultWebhookHTTPTimeout)
	if err != nil {
		return nil, err
	}
	u := strings.TrimSpace(cfg.WebhookURL)
	if u == "" {
		u = strings.TrimSpace(cfg.Endpoint)
	}
	return &Controller{
		cfg:              cfg,
		apiToken:         strings.TrimSpace(cfg.APIToken),
		webhookSecret:    strings.TrimSpace(cfg.WebhookSecret),
		url:              u,
		client:           safeClient,
		maxRetries:       common.DefaultMaxRetries,
		retryBaseBackoff: common.DefaultRetryBaseBackoff,
	}, nil
}

func (w *Controller) ProviderName() string { return "webhook" }

func (w *Controller) allSecrets() []string {
	var secrets []string
	if w.apiToken != "" {
		secrets = append(secrets, w.apiToken)
	}
	if w.webhookSecret != "" {
		secrets = append(secrets, w.webhookSecret)
	}
	for _, v := range w.cfg.WebhookHeaders {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			secrets = append(secrets, trimmed)
		}
		if v != "" && v != strings.TrimSpace(v) {
			secrets = append(secrets, v)
		}
	}
	return secrets
}

func isReservedWebhookHeader(k string) bool {
	return strings.EqualFold(k, "Content-Type") ||
		strings.EqualFold(k, "X-Vigil-Timestamp") ||
		strings.EqualFold(k, "X-Vigil-Signature-256") ||
		strings.EqualFold(k, "Idempotency-Key")
}

func (w *Controller) post(ctx context.Context, action string, node core.NodeInfo) ([]byte, error) {
	if w.url == "" {
		return nil, fmt.Errorf("webhook: %w (missing webhook_url)", common.ErrNotConfigured)
	}
	now := time.Now().UTC()
	payload := webhookPayload{
		Action:    action,
		Node:      node,
		Timestamp: now,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("webhook: marshal payload: %w", err)
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	keySum := sha256.Sum256(b)
	idempotencyKey := "vigil-" + hex.EncodeToString(keySum[:16])
	var sig string
	if w.webhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(w.webhookSecret))
		_, _ = mac.Write([]byte(ts))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write(b)
		sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	resp, respBody, err := common.DoHTTPWithRetry(ctx, w.client, func() (*http.Request, error) {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(b))
		if reqErr != nil {
			return nil, fmt.Errorf("webhook: build request: %w", reqErr)
		}
		// Apply user WebhookHeaders FIRST (skipping reserved headers) so Content-Type,
		// X-Vigil-Timestamp, X-Vigil-Signature-256, and Idempotency-Key can never be overwritten.
		hasAuth := false
		for k, v := range w.cfg.WebhookHeaders {
			if isReservedWebhookHeader(k) {
				continue
			}
			req.Header.Set(k, strings.TrimSpace(v))
			if strings.EqualFold(k, "Authorization") {
				hasAuth = true
			}
		}
		if !hasAuth && w.apiToken != "" {
			req.Header.Set("Authorization", "Bearer "+w.apiToken)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Vigil-Timestamp", ts)
		req.Header.Set("Idempotency-Key", idempotencyKey)
		if sig != "" {
			req.Header.Set("X-Vigil-Signature-256", sig)
		}
		return req, nil
	}, false, w.maxRetries, w.retryBaseBackoff)
	if err != nil {
		return nil, fmt.Errorf("webhook %s: %w", action, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := common.SanitizeBodySecrets(respBody, w.allSecrets())
		return nil, fmt.Errorf("webhook %s: HTTP %d: %s", action, resp.StatusCode, msg)
	}
	return respBody, nil
}

func checkWebhookNotExplicitlyFailed(action string, body []byte, secrets []string) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var env struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(trimmed, &env); err == nil && env.OK != nil && !*env.OK {
		detail := common.SanitizeBodySecrets([]byte(env.Error), secrets)
		if detail == "" {
			detail = common.SanitizeBodySecrets(trimmed, secrets)
		}
		return fmt.Errorf("webhook %s: remote returned ok=false: %s", action, detail)
	}
	return nil
}

func (w *Controller) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "firewall_lock", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("firewall_lock", body, w.allSecrets())
}

func (w *Controller) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	body, err := w.post(ctx, "snapshot", node)
	if err != nil {
		return "", err
	}
	var parsed struct {
		OK         *bool  `json:"ok"`
		SnapshotID string `json:"snapshot_id"`
		ID         string `json:"id"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &parsed); err != nil {
		return "", fmt.Errorf("webhook snapshot: invalid JSON response (refusing to fabricate snapshot_id): %w", err)
	}
	if parsed.OK != nil && !*parsed.OK {
		detail := common.SanitizeBodySecrets([]byte(parsed.Error), w.allSecrets())
		if detail == "" {
			detail = common.SanitizeBodySecrets(body, w.allSecrets())
		}
		return "", fmt.Errorf("webhook snapshot: remote returned ok=false: %s", detail)
	}
	if id := strings.TrimSpace(parsed.SnapshotID); id != "" {
		return id, nil
	}
	if id := strings.TrimSpace(parsed.ID); id != "" {
		return id, nil
	}
	return "", errors.New("webhook snapshot: HTTP 200 response missing non-empty snapshot_id or id")
}

func (w *Controller) PowerOff(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "power_off", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("power_off", body, w.allSecrets())
}

func (w *Controller) Suspend(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "suspend", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("suspend", body, w.allSecrets())
}
