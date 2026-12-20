// Package cloud implements out-of-band Cloud Kill-Switch controllers
// for Hetzner Cloud, Proxmox VE, and generic HTTP webhooks.
package cloud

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
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

const (
	defaultHetznerEndpoint = "https://api.hetzner.cloud/v1"
	defaultHTTPTimeout     = 15 * time.Second
	maxResponseBodyBytes   = 1 << 20 // 1 MiB
)

var (
	reNumericID   = regexp.MustCompile(`^[0-9]+$`)
	reProxmoxNode = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

	blockedEgressPrefixes = []struct {
		prefix netip.Prefix
		reason string
	}{
		{netip.MustParsePrefix("169.254.0.0/16"), "link-local / cloud metadata"},
		{netip.MustParsePrefix("fe80::/10"), "IPv6 link-local"},
		{netip.MustParsePrefix("fd00:ec2::254/128"), "AWS IPv6 metadata"},
		{netip.MustParsePrefix("100.100.100.200/32"), "Alibaba Cloud metadata"},
		{netip.MustParsePrefix("192.0.0.192/32"), "Oracle Cloud metadata"},
		{netip.MustParsePrefix("64:ff9b::/96"), "IPv4/IPv6 NAT64 translation"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "RFC 8215 NAT64 local-use translation"},
		{netip.MustParsePrefix("0.0.0.0/8"), "unspecified / this-network"},
	}
)

func isBlockedEgressIP(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "invalid IP", true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return "unspecified address", true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "link-local address", true
	}
	for _, b := range blockedEgressPrefixes {
		if b.prefix.Contains(addr) {
			return b.reason, true
		}
	}
	return "", false
}

func safeEgressDialFunc(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialFn == nil {
		base := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		dialFn = base.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("egress dial invalid address %q: %w", address, err)
		}
		if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			if reason, blocked := isBlockedEgressIP(ip); blocked {
				return nil, fmt.Errorf("egress SSRF blocked for %s (%s)", ip.Unmap(), reason)
			}
			return dialFn(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("egress dial: no IP addresses resolved for %q", host)
		}
		validIPs := make([]netip.Addr, 0, len(ips))
		for _, ipAddr := range ips {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if reason, blocked := isBlockedEgressIP(addr); blocked {
				return nil, fmt.Errorf("egress SSRF blocked for %s -> %s (%s)", host, addr, reason)
			}
			validIPs = append(validIPs, addr)
		}
		if len(validIPs) == 0 {
			return nil, fmt.Errorf("egress dial: no usable IP addresses resolved for %q", host)
		}
		var lastErr error
		for _, ip := range validIPs {
			conn, dialErr := dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func isDefaultTransportDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) bool {
	if fn == nil {
		return false
	}
	def, ok := http.DefaultTransport.(*http.Transport)
	if !ok || def == nil || def.DialContext == nil {
		return false
	}
	return reflect.ValueOf(fn).Pointer() == reflect.ValueOf(def.DialContext).Pointer()
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newSafeHTTPTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	var baseDial func(ctx context.Context, network, addr string) (net.Conn, error)
	if base != nil {
		tr = base.Clone()
		if tr.DialContext != nil && !isDefaultTransportDialContext(tr.DialContext) {
			baseDial = tr.DialContext
		}
	} else if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.DialContext = safeEgressDialFunc(baseDial)
	return tr
}

func ensureSafeHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		return &http.Client{
			Timeout:       defaultHTTPTimeout,
			Transport:     newSafeHTTPTransport(nil),
			CheckRedirect: noRedirect,
		}
	}
	c := *client
	c.CheckRedirect = noRedirect
	if c.Transport == nil {
		c.Transport = newSafeHTTPTransport(nil)
	} else if tr, ok := c.Transport.(*http.Transport); ok {
		c.Transport = newSafeHTTPTransport(tr)
	}
	return &c
}

// ErrNotConfigured is returned by the noop controller when no cloud provider is configured.
var ErrNotConfigured = errors.New("cloud controller not configured")

// New returns a core.CloudController for the configured provider.
// Supported providers: "hetzner", "proxmox", "webhook", and ""/"none" (noop).
func New(cfg config.CloudConfig) core.CloudController {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a CloudController using the supplied HTTP client
// (or a default client with a safe timeout and egress SSRF guard when client is nil).
func NewWithClient(cfg config.CloudConfig, client *http.Client) core.CloudController {
	client = ensureSafeHTTPClient(client)
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch provider {
	case "hetzner":
		ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
		if ep == "" {
			ep = defaultHetznerEndpoint
		}
		return &hetznerController{
			cfg:      cfg,
			endpoint: ep,
			client:   client,
		}
	case "proxmox":
		return &proxmoxController{
			cfg:      cfg,
			endpoint: strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/"),
			client:   client,
		}
	case "webhook":
		url := strings.TrimSpace(cfg.WebhookURL)
		if url == "" {
			url = strings.TrimSpace(cfg.Endpoint)
		}
		return &webhookController{
			cfg:    cfg,
			url:    url,
			client: client,
		}
	case "", "none", "noop":
		return &noopController{provider: "none"}
	default:
		return &noopController{
			provider: provider,
			err:      fmt.Errorf("%w: unsupported provider %q", ErrNotConfigured, cfg.Provider),
		}
	}
}

type noopController struct {
	provider string
	err      error
}

func (n *noopController) failure() error {
	if n.err != nil {
		return n.err
	}
	return ErrNotConfigured
}

func (n *noopController) FirewallLock(context.Context, core.NodeInfo) error { return n.failure() }
func (n *noopController) Snapshot(context.Context, core.NodeInfo) (string, error) {
	return "", n.failure()
}
func (n *noopController) PowerOff(context.Context, core.NodeInfo) error { return n.failure() }
func (n *noopController) Suspend(context.Context, core.NodeInfo) error  { return n.failure() }
func (n *noopController) ProviderName() string                          { return n.provider }

// --- Hetzner Cloud controller ---

type hetznerController struct {
	cfg      config.CloudConfig
	endpoint string
	client   *http.Client
}

func (h *hetznerController) ProviderName() string { return "hetzner" }

func (h *hetznerController) instanceID(node core.NodeInfo) (string, error) {
	id := strings.TrimSpace(node.CloudInstanceID)
	if id == "" {
		id = strings.TrimSpace(h.cfg.InstanceID)
	}
	if id == "" {
		return "", fmt.Errorf("hetzner: missing instance ID for node %q", node.Name)
	}
	if !reNumericID.MatchString(id) {
		return "", fmt.Errorf("hetzner: invalid numeric server ID %q", id)
	}
	return id, nil
}

func (h *hetznerController) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	if strings.TrimSpace(h.cfg.APIToken) == "" {
		return nil, fmt.Errorf("hetzner: %w (missing api_token)", ErrNotConfigured)
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("hetzner: marshal request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.endpoint+path, reader)
	if err != nil {
		return nil, fmt.Errorf("hetzner: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.cfg.APIToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hetzner %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("hetzner %s %s: read response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hetzner %s %s: HTTP %d: %s", method, path, resp.StatusCode, sanitizeBody(respBody, h.cfg.APIToken))
	}
	return respBody, nil
}

func (h *hetznerController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	id, err := h.instanceID(node)
	if err != nil {
		return err
	}
	serverID, serverIDErr := strconv.ParseInt(id, 10, 64)
	if fwID := strings.TrimSpace(h.cfg.FirewallID); fwID != "" {
		if !reNumericID.MatchString(fwID) {
			return fmt.Errorf("hetzner: invalid numeric firewall ID %q", fwID)
		}
		if h.cfg.FirewallScopedOverride {
			// Operator explicitly attested FirewallID is dedicated to this server.
			_, err = h.doJSON(ctx, http.MethodPost, "/firewalls/"+fwID+"/actions/set_rules", map[string]any{
				"rules": []any{},
			})
			return err
		}
		if serverIDErr == nil && h.isFirewallScopedToServer(ctx, fwID, serverID) {
			_, err = h.doJSON(ctx, http.MethodPost, "/firewalls/"+fwID+"/actions/set_rules", map[string]any{
				"rules": []any{},
			})
			return err
		}
		// Shared or unscoped FirewallID: do not wipe traffic for unrelated servers.
		// Fall through to creating a dedicated per-server lockdown firewall.
	}
	if serverIDErr != nil {
		return fmt.Errorf("hetzner: invalid numeric server ID %q: %w", id, serverIDErr)
	}
	_, err = h.doJSON(ctx, http.MethodPost, "/firewalls", map[string]any{
		"name":  fmt.Sprintf("vigil-lock-%s-%d", safeLabel(node.ID, id), time.Now().UTC().Unix()),
		"rules": []any{},
		"apply_to": []map[string]any{
			{
				"type": "server",
				"server": map[string]any{
					"id": serverID,
				},
			},
		},
	})
	return err
}

// isFirewallScopedToServer verifies via Hetzner API that fwID applies strictly
// to the single target serverID (no label selectors and no other servers).
func (h *hetznerController) isFirewallScopedToServer(ctx context.Context, fwID string, serverID int64) bool {
	body, err := h.doJSON(ctx, http.MethodGet, "/firewalls/"+fwID, nil)
	if err != nil {
		return false
	}
	var parsed struct {
		Firewall struct {
			ApplyTo []struct {
				Type   string `json:"type"`
				Server *struct {
					ID int64 `json:"id"`
				} `json:"server"`
			} `json:"apply_to"`
		} `json:"firewall"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	if len(parsed.Firewall.ApplyTo) != 1 {
		return false
	}
	target := parsed.Firewall.ApplyTo[0]
	return target.Type == "server" && target.Server != nil && target.Server.ID == serverID
}

func (h *hetznerController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	id, err := h.instanceID(node)
	if err != nil {
		return "", err
	}
	desc := fmt.Sprintf("vigil-snapshot-%s-%s", safeLabel(node.Name, id), time.Now().UTC().Format("20060102T150405Z"))
	body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/create_image", map[string]any{
		"description": desc,
		"type":        "snapshot",
	})
	if err != nil {
		return "", err
	}
	var parsed struct {
		Image struct {
			ID int64 `json:"id"`
		} `json:"image"`
		Action struct {
			ID int64 `json:"id"`
		} `json:"action"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("hetzner: decode snapshot response: %w", err)
	}
	if parsed.Image.ID != 0 {
		return strconv.FormatInt(parsed.Image.ID, 10), nil
	}
	if parsed.Action.ID != 0 {
		return fmt.Sprintf("action-%d", parsed.Action.ID), nil
	}
	return desc, nil
}

func (h *hetznerController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	id, err := h.instanceID(node)
	if err != nil {
		return err
	}
	_, err = h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/poweroff", nil)
	return err
}

func (h *hetznerController) Suspend(ctx context.Context, node core.NodeInfo) error {
	id, err := h.instanceID(node)
	if err != nil {
		return err
	}
	_, err = h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/shutdown", nil)
	return err
}

// --- Proxmox VE controller ---

type proxmoxController struct {
	cfg      config.CloudConfig
	endpoint string
	client   *http.Client
}

func (p *proxmoxController) ProviderName() string { return "proxmox" }

// parseTarget accepts "<node>/<kind>/<vmid>" (kind = qemu|lxc) or "<node>/<vmid>" (defaults to qemu).
func (p *proxmoxController) parseTarget(node core.NodeInfo) (pveNode, kind, vmid string, err error) {
	raw := strings.TrimSpace(node.CloudInstanceID)
	if raw == "" {
		raw = strings.TrimSpace(p.cfg.InstanceID)
	}
	raw = strings.Trim(raw, "/")
	parts := strings.Split(raw, "/")
	switch len(parts) {
	case 2:
		pveNode, kind, vmid = parts[0], "qemu", parts[1]
	case 3:
		pveNode, kind, vmid = parts[0], parts[1], parts[2]
	default:
		return "", "", "", fmt.Errorf("proxmox: invalid instance ID %q (expected node/vmid or node/qemu|lxc/vmid)", raw)
	}
	if pveNode == "" || pveNode == "." || pveNode == ".." || !reProxmoxNode.MatchString(pveNode) {
		return "", "", "", fmt.Errorf("proxmox: invalid node name %q in instance ID %q", pveNode, raw)
	}
	if kind != "qemu" && kind != "lxc" {
		return "", "", "", fmt.Errorf("proxmox: invalid guest kind %q in instance ID %q", kind, raw)
	}
	if !reNumericID.MatchString(vmid) {
		return "", "", "", fmt.Errorf("proxmox: invalid numeric vmid %q in instance ID %q", vmid, raw)
	}
	return pveNode, kind, vmid, nil
}

func (p *proxmoxController) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	if p.endpoint == "" {
		return nil, fmt.Errorf("proxmox: %w (missing endpoint)", ErrNotConfigured)
	}
	if strings.TrimSpace(p.cfg.APIToken) == "" {
		return nil, fmt.Errorf("proxmox: %w (missing api_token)", ErrNotConfigured)
	}
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("proxmox: marshal request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+path, reader)
	if err != nil {
		return nil, fmt.Errorf("proxmox: build request: %w", err)
	}
	req.Header.Set("Authorization", "PVEAPIToken="+p.cfg.APIToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("proxmox %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("proxmox %s %s: read response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("proxmox %s %s: HTTP %d: %s", method, path, resp.StatusCode, sanitizeBody(respBody, p.cfg.APIToken))
	}
	return respBody, nil
}

func (p *proxmoxController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/firewall/options", pveNode, kind, vmid)
	_, err = p.doJSON(ctx, http.MethodPut, path, map[string]any{
		"enable":     1,
		"policy_in":  "DROP",
		"policy_out": "DROP",
	})
	return err
}

func (p *proxmoxController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return "", err
	}
	snapName := fmt.Sprintf("vigil-%d", time.Now().UTC().Unix())
	path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/snapshot", pveNode, kind, vmid)
	body, err := p.doJSON(ctx, http.MethodPost, path, map[string]any{
		"snapname":    snapName,
		"description": fmt.Sprintf("vigil kill-switch snapshot for %s", node.Name),
	})
	if err != nil {
		return "", err
	}
	var parsed struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Data != "" {
		return snapName + " (" + parsed.Data + ")", nil
	}
	return snapName, nil
}

func (p *proxmoxController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/stop", pveNode, kind, vmid)
	_, err = p.doJSON(ctx, http.MethodPost, path, nil)
	return err
}

func (p *proxmoxController) Suspend(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/suspend", pveNode, kind, vmid)
	_, err = p.doJSON(ctx, http.MethodPost, path, nil)
	return err
}

// --- Universal Webhook controller ---

type webhookController struct {
	cfg    config.CloudConfig
	url    string
	client *http.Client
}

type webhookPayload struct {
	Action    string        `json:"action"`
	Node      core.NodeInfo `json:"node"`
	Timestamp time.Time     `json:"timestamp"`
}

func (w *webhookController) ProviderName() string { return "webhook" }

func (w *webhookController) post(ctx context.Context, action string, node core.NodeInfo) ([]byte, error) {
	if w.url == "" {
		return nil, fmt.Errorf("webhook: %w (missing webhook_url)", ErrNotConfigured)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("webhook: build request: %w", err)
	}
	ts := strconv.FormatInt(now.Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vigil-Timestamp", ts)
	hasAuth := false
	for k, v := range w.cfg.WebhookHeaders {
		req.Header.Set(k, v)
		if strings.EqualFold(k, "Authorization") {
			hasAuth = true
		}
	}
	if !hasAuth && strings.TrimSpace(w.cfg.APIToken) != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.APIToken)
	}
	if secret := strings.TrimSpace(w.cfg.WebhookSecret); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte(ts))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write(b)
		req.Header.Set("X-Vigil-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := w.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("webhook %s: %w", action, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("webhook %s: read response: %w", action, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := sanitizeBody(respBody, w.cfg.APIToken)
		if secret := strings.TrimSpace(w.cfg.WebhookSecret); secret != "" {
			msg = strings.ReplaceAll(msg, secret, "[REDACTED]")
		}
		return nil, fmt.Errorf("webhook %s: HTTP %d: %s", action, resp.StatusCode, msg)
	}
	return respBody, nil
}

func (w *webhookController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	_, err := w.post(ctx, "firewall_lock", node)
	return err
}

func (w *webhookController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	body, err := w.post(ctx, "snapshot", node)
	if err != nil {
		return "", err
	}
	var parsed struct {
		SnapshotID string `json:"snapshot_id"`
		ID         string `json:"id"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		if parsed.SnapshotID != "" {
			return parsed.SnapshotID, nil
		}
		if parsed.ID != "" {
			return parsed.ID, nil
		}
	}
	return fmt.Sprintf("webhook-%d", time.Now().UTC().Unix()), nil
}

func (w *webhookController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	_, err := w.post(ctx, "power_off", node)
	return err
}

func (w *webhookController) Suspend(ctx context.Context, node core.NodeInfo) error {
	_, err := w.post(ctx, "suspend", node)
	return err
}

func safeLabel(primary, fallback string) string {
	s := strings.TrimSpace(primary)
	if s == "" {
		s = strings.TrimSpace(fallback)
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "node"
	}
	if len(out) > 32 {
		return out[:32]
	}
	return out
}

func sanitizeBody(body []byte, secret string) string {
	s := strings.TrimSpace(string(body))
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	if len(s) > 256 {
		return s[:256] + "..."
	}
	return s
}
