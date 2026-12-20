package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vigil/internal/core"
)

const maxAlertWebhookRespBytes = 4096

// AlertWebhookPayload is the JSON body delivered by AlertWebhookNotifier.
type AlertWebhookPayload struct {
	Event      string           `json:"event"`
	NodeID     string           `json:"node_id"`
	Severity   core.Severity    `json:"severity"`
	Title      string           `json:"title"`
	Summary    string           `json:"summary,omitempty"`
	IncidentID string           `json:"incident_id,omitempty"`
	Source     string           `json:"source,omitempty"`
	Verdict    core.VerdictType `json:"verdict,omitempty"`
	Status     string           `json:"status,omitempty"`
	TS         time.Time        `json:"ts"`
}

// AlertWebhookNotifier delivers JSON alert webhooks with optional HMAC-SHA256
// signatures (X-Vigil-Signature-256: sha256=<hex>) for high/critical incidents,
// tamper alerts, and MAYDAYs.
type AlertWebhookNotifier struct {
	url    string
	secret string
	client *http.Client
	nowFn  func() time.Time
}

// NewAlertWebhookNotifier constructs an AlertWebhookNotifier when webhookURL is a
// valid http(s) URL, returning nil when alerting webhook delivery is unconfigured.
func NewAlertWebhookNotifier(webhookURL, secret string) *AlertWebhookNotifier {
	raw := strings.TrimSpace(webhookURL)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		slog.Warn("ignoring invalid alert_webhook_url (expected http:// or https://)", "url", raw)
		return nil
	}
	return &AlertWebhookNotifier{
		url:    raw,
		secret: strings.TrimSpace(secret),
		client: &http.Client{Timeout: 10 * time.Second},
		nowFn:  func() time.Time { return time.Now().UTC() },
	}
}

// NotifyIncident sends a webhook alert for high or critical incidents.
// Lower-severity incidents (info/warn) are ignored.
func (n *AlertWebhookNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if n == nil || inc == nil {
		return nil
	}
	if inc.Severity != core.SeverityHigh && inc.Severity != core.SeverityCritical {
		return nil
	}
	summary := strings.TrimSpace(inc.Summary)
	if summary == "" {
		summary = strings.TrimSpace(inc.ProposedPlan)
	}
	ts := inc.UpdatedAt
	if ts.IsZero() {
		ts = inc.CreatedAt
	}
	if ts.IsZero() {
		ts = n.nowFn()
	}
	return n.send(ctx, AlertWebhookPayload{
		Event:      "incident",
		NodeID:     inc.NodeID,
		Severity:   inc.Severity,
		Title:      inc.Title,
		Summary:    summary,
		IncidentID: inc.ID,
		Source:     inc.Source,
		Verdict:    inc.Verdict,
		Status:     inc.Status,
		TS:         ts.UTC(),
	})
}

// NotifyTamper sends a critical tamper alert webhook.
func (n *AlertWebhookNotifier) NotifyTamper(ctx context.Context, nodeID, title, summary string) error {
	if n == nil {
		return nil
	}
	return n.send(ctx, AlertWebhookPayload{
		Event:    "tamper",
		NodeID:   nodeID,
		Severity: core.SeverityCritical,
		Title:    title,
		Summary:  summary,
		Source:   "hub",
		TS:       n.nowFn().UTC(),
	})
}

// NotifyMayday sends a critical MAYDAY alert webhook.
func (n *AlertWebhookNotifier) NotifyMayday(ctx context.Context, nodeID, title, summary string) error {
	if n == nil {
		return nil
	}
	return n.send(ctx, AlertWebhookPayload{
		Event:    "mayday",
		NodeID:   nodeID,
		Severity: core.SeverityCritical,
		Title:    title,
		Summary:  summary,
		Source:   "mayday",
		TS:       n.nowFn().UTC(),
	})
}

func (n *AlertWebhookNotifier) send(ctx context.Context, payload AlertWebhookPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("alert webhook marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("alert webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vigil")
	req.Header.Set("X-Vigil-Event", payload.Event)
	if n.secret != "" {
		mac := hmac.New(sha256.New, []byte(n.secret))
		_, _ = mac.Write(body)
		req.Header.Set("X-Vigil-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	client := n.client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("alert webhook %s: %w", payload.Event, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAlertWebhookRespBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if n.secret != "" {
			msg = strings.ReplaceAll(msg, n.secret, "[REDACTED]")
		}
		return fmt.Errorf("alert webhook %s: HTTP %d: %s", payload.Event, resp.StatusCode, msg)
	}
	return nil
}
