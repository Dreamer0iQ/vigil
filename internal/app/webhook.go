package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vigil/internal/core"
)

const (
	maxAlertWebhookRespBytes  = 4096
	defaultWebhookMaxAttempts = 3
	defaultWebhookRetryBase   = 250 * time.Millisecond
)

var (
	errWebhookBlockedIP = errors.New("alert webhook target IP blocked by egress SSRF guard")

	blockedWebhookPrefixes = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),     // IPv4 link-local & AWS/GCP/Azure IMDS
		netip.MustParsePrefix("fe80::/10"),          // IPv6 link-local
		netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IPv6 IMDS
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
		netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud IMDS
		netip.MustParsePrefix("64:ff9b::/96"),       // IPv4/IPv6 NAT64 translation
		netip.MustParsePrefix("64:ff9b:1::/48"),     // RFC 8215 NAT64 local-use translation
		netip.MustParsePrefix("0.0.0.0/8"),          // IPv4 "this network" / unspecified
	}
)

func isBlockedWebhookIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	for _, pfx := range blockedWebhookPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func newSafeWebhookHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return safeWebhookDialContext(ctx, dialer, network, addr)
		},
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func safeWebhookDialContext(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if isBlockedWebhookIP(ip) {
			return nil, fmt.Errorf("%w: %s", errWebhookBlockedIP, ip)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("alert webhook: no IPs resolved for %q", host)
	}
	// Reject if ANY resolved address falls in a blocked cloud-metadata/link-local range,
	// and dial the validated literal IP directly to prevent DNS rebinding.
	for _, ip := range addrs {
		if isBlockedWebhookIP(ip) {
			return nil, fmt.Errorf("%w: %s (%s)", errWebhookBlockedIP, ip, host)
		}
	}
	var lastErr error
	for _, ip := range addrs {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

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

// AlertWebhookNotifier delivers JSON alert webhooks with X-Vigil-Timestamp and
// optional HMAC-SHA256 signatures (X-Vigil-Signature-256: sha256=<hex> over
// "<timestamp>.<body>") for high/critical incidents, tamper alerts, and MAYDAYs.
type AlertWebhookNotifier struct {
	url         string
	secret      string
	client      *http.Client
	nowFn       func() time.Time
	maxAttempts int
	retryBase   time.Duration
}

var _ core.Notifier = (*AlertWebhookNotifier)(nil)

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
		url:         raw,
		secret:      strings.TrimSpace(secret),
		client:      newSafeWebhookHTTPClient(),
		nowFn:       func() time.Time { return time.Now().UTC() },
		maxAttempts: defaultWebhookMaxAttempts,
		retryBase:   defaultWebhookRetryBase,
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

// NotifyText delivers a plain-text alert message to the configured webhook endpoint.
func (n *AlertWebhookNotifier) NotifyText(ctx context.Context, text string) error {
	if n == nil {
		return nil
	}
	msg := strings.TrimSpace(text)
	if msg == "" {
		return nil
	}
	return n.send(ctx, AlertWebhookPayload{
		Event:    "alert",
		Severity: core.SeverityHigh,
		Title:    truncateStr(msg, 140),
		Summary:  msg,
		Source:   "hub",
		TS:       n.nowFn().UTC(),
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

// NotifyDeadmanAction sends a high-severity webhook alert when a Dead-Man's
// Switch action is armed and awaiting operator confirmation or automatic revert.
func (n *AlertWebhookNotifier) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	if n == nil || rec == nil {
		return nil
	}
	exp := "unknown"
	if rec.DeadmanExpiresAt != nil {
		exp = rec.DeadmanExpiresAt.UTC().Format(time.RFC3339)
	}
	summary := fmt.Sprintf("Dead-Man's Switch armed for %s on %s (action=%s, target=%s, auto-revert=%s)",
		rec.ActionType, rec.NodeID, rec.ID, rec.Target, exp)
	return n.send(ctx, AlertWebhookPayload{
		Event:      "deadman",
		NodeID:     rec.NodeID,
		Severity:   core.SeverityHigh,
		Title:      fmt.Sprintf("DEADMAN ARMED: %s (%s)", rec.ActionType, rec.Target),
		Summary:    summary,
		IncidentID: rec.IncidentID,
		Source:     "deadman",
		Status:     rec.Status,
		TS:         n.nowFn().UTC(),
	})
}

func (n *AlertWebhookNotifier) send(ctx context.Context, payload AlertWebhookPayload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("alert webhook marshal: %w", err)
	}

	client := n.client
	if client == nil {
		client = newSafeWebhookHTTPClient()
	}
	attempts := n.maxAttempts
	if attempts <= 0 {
		attempts = defaultWebhookMaxAttempts
	}
	retryBase := n.retryBase
	if retryBase <= 0 {
		retryBase = defaultWebhookRetryBase
	}
	nowFn := n.nowFn
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			backoff := retryBase << uint(attempt-1)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				if lastErr != nil {
					return fmt.Errorf("%w (canceled: %v)", lastErr, ctx.Err())
				}
				return ctx.Err()
			case <-timer.C:
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("alert webhook request: %w", err)
		}
		ts := strconv.FormatInt(nowFn().UTC().Unix(), 10)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "vigil")
		req.Header.Set("X-Vigil-Event", payload.Event)
		req.Header.Set("X-Vigil-Timestamp", ts)
		if n.secret != "" {
			mac := hmac.New(sha256.New, []byte(n.secret))
			_, _ = mac.Write([]byte(ts))
			_, _ = mac.Write([]byte("."))
			_, _ = mac.Write(body)
			req.Header.Set("X-Vigil-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("alert webhook %s: %w", payload.Event, err)
			if errors.Is(err, errWebhookBlockedIP) || ctx.Err() != nil {
				return lastErr
			}
			continue
		}

		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxAlertWebhookRespBytes))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		msg := strings.TrimSpace(string(respBody))
		if n.secret != "" {
			msg = strings.ReplaceAll(msg, n.secret, "[REDACTED]")
		}
		lastErr = fmt.Errorf("alert webhook %s: HTTP %d: %s", payload.Event, resp.StatusCode, msg)
		if resp.StatusCode < 500 || resp.StatusCode >= 600 {
			// Do not retry 4xx client errors.
			return lastErr
		}
	}
	return lastErr
}
