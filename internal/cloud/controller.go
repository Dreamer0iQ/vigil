// Package cloud implements out-of-band Cloud Kill-Switch controllers
// for Hetzner Cloud, Proxmox VE, and generic HTTP webhooks.
package cloud

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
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
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	defaultHetznerEndpoint    = "https://api.hetzner.cloud/v1"
	defaultHTTPTimeout        = 30 * time.Second
	defaultWebhookHTTPTimeout = 60 * time.Second
	defaultMaxRetries         = 4
	defaultRetryBaseBackoff   = 150 * time.Millisecond
	defaultMaxRetryWait       = 10 * time.Second
	defaultPollInitial        = 100 * time.Millisecond
	defaultPollMax            = 2 * time.Second
	maxResponseBodyBytes      = 1 << 20 // 1 MiB
	hetznerMaxFirewallsPerSrv = 5
)

var (
	// ErrNotConfigured is returned by the noop controller or when required provider credentials/endpoints are missing.
	ErrNotConfigured = errors.New("cloud controller not configured")

	// ErrUnsupported is returned when a cloud provider/guest type does not support a requested action.
	ErrUnsupported = fmt.Errorf("cloud action unsupported: %w", errors.ErrUnsupported)

	reNumericID   = regexp.MustCompile(`^[0-9]+$`)
	reProxmoxNode = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reProxmoxNIC  = regexp.MustCompile(`^net[0-9]+$`)

	cloudNetguardOpts = netguard.Options{
		AllowLoopback: true,
		AllowPrivate:  true,
	}

	// Hetzner Cloud Firewalls permit ALL outbound IPv4+IPv6 traffic by default when zero
	// outbound rules are configured. Including a single unroutable dummy outbound rule
	// (RFC 5737 TEST-NET-1 192.0.2.1/32 + RFC 6666 discard 100::/64) forces Hetzner to
	// enforce outbound default-deny for both IPv4 and IPv6 while keeping inbound default-deny.
	hetznerLockdownRules = []map[string]any{
		{
			"direction":       "out",
			"protocol":        "tcp",
			"port":            "1",
			"destination_ips": []string{"192.0.2.1/32", "100::/64"},
			"description":     "vigil lockdown: enforce outbound default-deny IPv4+IPv6",
		},
	}
)

var (
	_ core.CloudController = (*noopController)(nil)
	_ core.CloudController = (*hetznerController)(nil)
	_ core.CloudUnlocker   = (*hetznerController)(nil)
	_ core.CloudController = (*proxmoxController)(nil)
	_ core.CloudUnlocker   = (*proxmoxController)(nil)
	_ core.CloudController = (*webhookController)(nil)
)

func isBlockedEgressIP(addr netip.Addr) (string, bool) {
	return netguard.BlockReason(addr, cloudNetguardOpts)
}

func safeEgressDialFunc(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialFn == nil {
		return netguard.DialContext(cloudNetguardOpts, &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		})
	}
	return netguard.WrapDialFunc(cloudNetguardOpts, dialFn)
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
	c, _ := ensureSafeHTTPClientWithConfig(client, config.CloudConfig{}, defaultHTTPTimeout)
	return c
}

func parseSHA256Fingerprint(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = strings.TrimSpace(s[7:])
	}
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("invalid tls_cert_fp %q: expected 64-char SHA-256 hex", raw)
	}
	return b, nil
}

func verifyCloudCertPin(certs []*x509.Certificate, wantFP []byte, now time.Time) error {
	if len(certs) == 0 || certs[0] == nil {
		return errors.New("cloud TLS peer presented no certificates")
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("cloud TLS leaf certificate expired or not yet valid (valid %s to %s)",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	leafSum := sha256.Sum256(leaf.Raw)
	if subtle.ConstantTimeCompare(leafSum[:], wantFP) != 1 {
		return fmt.Errorf("cloud TLS leaf certificate fingerprint mismatch: got sha256:%s", hex.EncodeToString(leafSum[:]))
	}
	return nil
}

func buildCloudTLSConfig(base *tls.Config, caFile, certFP string) (*tls.Config, error) {
	caFile = strings.TrimSpace(caFile)
	wantFP, err := parseSHA256Fingerprint(certFP)
	if err != nil {
		return nil, err
	}
	if caFile == "" && len(wantFP) == 0 {
		if base != nil {
			return base.Clone(), nil
		}
		return nil, nil
	}

	var tlsCfg *tls.Config
	if base != nil {
		tlsCfg = base.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	if caFile != "" {
		pemData, readErr := os.ReadFile(caFile)
		if readErr != nil {
			return nil, fmt.Errorf("read cloud tls_ca_file %q: %w", caFile, readErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("cloud tls_ca_file %q contains no valid PEM certificates", caFile)
		}
		tlsCfg.InsecureSkipVerify = false
		tlsCfg.RootCAs = pool
		if len(wantFP) > 0 {
			prevVerify := tlsCfg.VerifyConnection
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if prevVerify != nil {
					if err := prevVerify(cs); err != nil {
						return err
					}
				}
				return verifyCloudCertPin(cs.PeerCertificates, wantFP, time.Now().UTC())
			}
		}
		return tlsCfg, nil
	}

	// Self-signed pin-only mode (e.g. Proxmox VE :8006 without copying /etc/pve/pve-root-ca.pem):
	// certificate identity and validity are enforced strictly against the leaf cert (certs[0])
	// via VerifyConnection SHA-256 pin; non-leaf certs in PeerCertificates are never accepted.
	tlsCfg.InsecureSkipVerify = true // #nosec G402 -- self-signed pin-only mode strictly enforces SHA-256 leaf pin + validity in VerifyConnection
	prevVerify := tlsCfg.VerifyConnection
	tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyCloudCertPin(cs.PeerCertificates, wantFP, time.Now().UTC()); err != nil {
			return err
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	return tlsCfg, nil
}

func ensureSafeHTTPClientWithConfig(client *http.Client, cfg config.CloudConfig, fallbackTimeout time.Duration) (*http.Client, error) {
	timeout := fallbackTimeout
	if cfg.HTTPTimeoutSec > 0 {
		timeout = time.Duration(cfg.HTTPTimeoutSec) * time.Second
	}
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}

	var baseTr *http.Transport
	var c http.Client
	if client == nil {
		c = http.Client{
			Timeout:       timeout,
			CheckRedirect: noRedirect,
		}
	} else {
		c = *client
		c.CheckRedirect = noRedirect
		if c.Timeout <= 0 {
			c.Timeout = timeout
		}
		if tr, ok := c.Transport.(*http.Transport); ok {
			baseTr = tr
		}
	}

	if c.Transport == nil || baseTr != nil {
		tr := newSafeHTTPTransport(baseTr)
		tlsCfg, err := buildCloudTLSConfig(tr.TLSClientConfig, cfg.TLSCAFile, cfg.TLSCertFP)
		if err != nil {
			return nil, err
		}
		if tlsCfg != nil {
			tr.TLSClientConfig = tlsCfg
		}
		c.Transport = tr
	}
	return &c, nil
}

// New returns a core.CloudController for the configured provider.
// Supported providers: "hetzner", "proxmox", "webhook", and ""/"none" (noop).
func New(cfg config.CloudConfig) core.CloudController {
	return NewWithClient(cfg, nil)
}

// NewWithClient constructs a CloudController using the supplied HTTP client
// (or a default client with a safe timeout, custom TLS CA/pin, and netguard SSRF protection).
func NewWithClient(cfg config.CloudConfig, client *http.Client) core.CloudController {
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	fallbackTimeout := defaultHTTPTimeout
	if provider == "webhook" {
		fallbackTimeout = defaultWebhookHTTPTimeout
	}
	safeClient, tlsErr := ensureSafeHTTPClientWithConfig(client, cfg, fallbackTimeout)
	if tlsErr != nil {
		return &noopController{
			provider: provider,
			err:      fmt.Errorf("cloud TLS configuration failed: %w", tlsErr),
		}
	}

	switch provider {
	case "hetzner":
		ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
		if ep == "" {
			ep = defaultHetznerEndpoint
		}
		return &hetznerController{
			cfg:              cfg,
			apiToken:         strings.TrimSpace(cfg.APIToken),
			endpoint:         ep,
			client:           safeClient,
			maxRetries:       defaultMaxRetries,
			retryBaseBackoff: defaultRetryBaseBackoff,
			pollInitial:      defaultPollInitial,
			pollMax:          defaultPollMax,
			lastSnapshots:    make(map[string]string),
		}
	case "proxmox":
		return &proxmoxController{
			cfg:              cfg,
			apiToken:         normalizeProxmoxToken(cfg.APIToken),
			endpoint:         normalizeProxmoxEndpoint(cfg.Endpoint),
			client:           safeClient,
			maxRetries:       defaultMaxRetries,
			retryBaseBackoff: defaultRetryBaseBackoff,
			pollInitial:      defaultPollInitial,
			pollMax:          defaultPollMax,
			lastSnapshots:    make(map[string]string),
		}
	case "webhook":
		u := strings.TrimSpace(cfg.WebhookURL)
		if u == "" {
			u = strings.TrimSpace(cfg.Endpoint)
		}
		return &webhookController{
			cfg:              cfg,
			apiToken:         strings.TrimSpace(cfg.APIToken),
			webhookSecret:    strings.TrimSpace(cfg.WebhookSecret),
			url:              u,
			client:           safeClient,
			maxRetries:       defaultMaxRetries,
			retryBaseBackoff: defaultRetryBaseBackoff,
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

func normalizeProxmoxToken(raw string) string {
	tok := strings.TrimSpace(raw)
	const prefix = "pveapitoken="
	if len(tok) >= len(prefix) && strings.EqualFold(tok[:len(prefix)], prefix) {
		tok = strings.TrimSpace(tok[len(prefix):])
	}
	return tok
}

func normalizeProxmoxEndpoint(raw string) string {
	ep := strings.TrimRight(strings.TrimSpace(raw), "/")
	const suffix = "/api2/json"
	if len(ep) >= len(suffix) && strings.EqualFold(ep[len(ep)-len(suffix):], suffix) {
		ep = strings.TrimRight(ep[:len(ep)-len(suffix)], "/")
	}
	return ep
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

// --- Shared retry & backoff helpers ---

func isRetryableCloudStatus(code int, statusText string, body []byte, proxmox bool) bool {
	switch code {
	case http.StatusLocked, // 423 (Hetzner server locked)
		http.StatusTooManyRequests,    // 429
		http.StatusBadGateway,         // 502
		http.StatusServiceUnavailable, // 503
		http.StatusGatewayTimeout:     // 504
		return true
	case http.StatusConflict: // 409
		// Do not blindly retry deterministic uniqueness_error on POST /firewalls;
		// caller handles reuse directly.
		if bytes.Contains(bytes.ToLower(body), []byte("uniqueness_error")) {
			return false
		}
		return true
	case http.StatusInternalServerError:
		if proxmox {
			combined := strings.ToLower(statusText + " " + string(body))
			if strings.Contains(combined, "is locked") ||
				strings.Contains(combined, "can't lock file") ||
				strings.Contains(combined, "lock timeout") {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func parseCloudRetryDelay(hdr http.Header, attempt int, baseBackoff time.Duration) time.Duration {
	if baseBackoff <= 0 {
		baseBackoff = defaultRetryBaseBackoff
	}
	if ra := strings.TrimSpace(hdr.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			return clampDuration(time.Duration(secs)*time.Second, baseBackoff, defaultMaxRetryWait)
		}
		if ts, err := http.ParseTime(ra); err == nil {
			if d := time.Until(ts); d > 0 {
				return clampDuration(d, baseBackoff, defaultMaxRetryWait)
			}
		}
	}
	if rlr := strings.TrimSpace(hdr.Get("RateLimit-Reset")); rlr != "" {
		if unixSec, err := strconv.ParseInt(rlr, 10, 64); err == nil && unixSec > 0 {
			if d := time.Until(time.Unix(unixSec, 0)); d > 0 {
				return clampDuration(d, baseBackoff, defaultMaxRetryWait)
			}
		}
	}
	d := baseBackoff
	for i := 0; i < attempt; i++ {
		d *= 2
		if d >= defaultMaxRetryWait {
			return defaultMaxRetryWait
		}
	}
	return clampDuration(d, baseBackoff, defaultMaxRetryWait)
}

func clampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func doHTTPWithRetry(
	ctx context.Context,
	client *http.Client,
	buildReq func() (*http.Request, error),
	proxmox bool,
	maxRetries int,
	baseBackoff time.Duration,
) (*http.Response, []byte, error) {
	if maxRetries < 0 {
		maxRetries = 0
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		req, err := buildReq()
		if err != nil {
			return nil, nil, netguard.SanitizeURLError(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, netguard.SanitizeURLError(err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, nil, netguard.SanitizeURLError(readErr)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, body, nil
		}
		if attempt < maxRetries && isRetryableCloudStatus(resp.StatusCode, resp.Status, body, proxmox) {
			wait := parseCloudRetryDelay(resp.Header, attempt, baseBackoff)
			if sleepErr := sleepWithContext(ctx, wait); sleepErr != nil {
				return nil, nil, sleepErr
			}
			continue
		}
		return resp, body, nil
	}
}

// --- Hetzner Cloud controller ---

type hetznerController struct {
	cfg              config.CloudConfig
	apiToken         string
	endpoint         string
	client           *http.Client
	maxRetries       int
	retryBaseBackoff time.Duration
	pollInitial      time.Duration
	pollMax          time.Duration

	snapMu        sync.Mutex
	lastSnapshots map[string]string
}

type hetznerAction struct {
	ID       int64  `json:"id"`
	Status   string `json:"status"`
	Progress int    `json:"progress"`
	Error    *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type hetznerActionEnvelope struct {
	Action  *hetznerAction  `json:"action"`
	Actions []hetznerAction `json:"actions"`
}

type hetznerLockSnapshot struct {
	Provider               string  `json:"provider"`
	ServerID               int64   `json:"server_id"`
	LockFirewallID         int64   `json:"lock_firewall_id,omitempty"`
	LockFirewallName       string  `json:"lock_firewall_name,omitempty"`
	DetachedFirewallIDs    []int64 `json:"detached_firewall_ids,omitempty"`
	DetachedNetworkIDs     []int64 `json:"detached_network_ids,omitempty"`
	LabelSelectedFirewalls []int64 `json:"label_selected_firewalls,omitempty"`
}

func (h *hetznerController) ProviderName() string { return "hetzner" }

// LastLockSnapshot returns the most recent pre-lock snapshot JSON captured for instanceID.
func (h *hetznerController) LastLockSnapshot(instanceID string) string {
	h.snapMu.Lock()
	defer h.snapMu.Unlock()
	return h.lastSnapshots[strings.TrimSpace(instanceID)]
}

func (h *hetznerController) saveSnapshot(id, snapJSON string) {
	h.snapMu.Lock()
	if h.lastSnapshots == nil {
		h.lastSnapshots = make(map[string]string)
	}
	h.lastSnapshots[id] = snapJSON
	h.snapMu.Unlock()
}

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

func (h *hetznerController) doJSONWithStatus(ctx context.Context, method, path string, body any) (int, []byte, error) {
	if h.apiToken == "" {
		return 0, nil, fmt.Errorf("hetzner: %w (missing api_token)", ErrNotConfigured)
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("hetzner: marshal request: %w", err)
		}
	}
	resp, respBody, err := doHTTPWithRetry(ctx, h.client, func() (*http.Request, error) {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, h.endpoint+path, reader)
		if reqErr != nil {
			return nil, fmt.Errorf("hetzner: build request: %w", reqErr)
		}
		req.Header.Set("Authorization", "Bearer "+h.apiToken)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, false, h.maxRetries, h.retryBaseBackoff)
	if err != nil {
		return 0, nil, fmt.Errorf("hetzner %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, respBody, fmt.Errorf("hetzner %s %s: HTTP %d: %s",
			method, path, resp.StatusCode, sanitizeBody(respBody, h.apiToken))
	}
	return resp.StatusCode, respBody, nil
}

func (h *hetznerController) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	_, respBody, err := h.doJSONWithStatus(ctx, method, path, body)
	return respBody, err
}

func formatHetznerActionError(a hetznerAction) error {
	if a.Error != nil && (a.Error.Code != "" || a.Error.Message != "") {
		return fmt.Errorf("hetzner action %d failed (%s): %s", a.ID, a.Error.Code, a.Error.Message)
	}
	return fmt.Errorf("hetzner action %d failed (status=%q)", a.ID, a.Status)
}

func (h *hetznerController) waitAction(ctx context.Context, a hetznerAction) error {
	switch strings.ToLower(strings.TrimSpace(a.Status)) {
	case "success":
		return nil
	case "error":
		return formatHetznerActionError(a)
	}
	if a.ID <= 0 {
		return nil
	}
	delay := h.pollInitial
	if delay <= 0 {
		delay = defaultPollInitial
	}
	maxDelay := h.pollMax
	if maxDelay <= 0 {
		maxDelay = defaultPollMax
	}
	path := fmt.Sprintf("/actions/%d", a.ID)
	for {
		body, err := h.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return fmt.Errorf("hetzner poll action %d: %w", a.ID, err)
		}
		var env struct {
			Action hetznerAction `json:"action"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			return fmt.Errorf("hetzner decode action %d: %w", a.ID, err)
		}
		switch strings.ToLower(strings.TrimSpace(env.Action.Status)) {
		case "success":
			return nil
		case "error":
			return formatHetznerActionError(env.Action)
		case "", "running":
			if err := sleepWithContext(ctx, delay); err != nil {
				return fmt.Errorf("hetzner wait action %d: %w", a.ID, err)
			}
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		default:
			return fmt.Errorf("hetzner action %d unexpected status %q", a.ID, env.Action.Status)
		}
	}
}

func (h *hetznerController) waitResponseActions(ctx context.Context, body []byte) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var env hetznerActionEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil
	}
	if env.Action != nil {
		if err := h.waitAction(ctx, *env.Action); err != nil {
			return err
		}
	}
	for _, a := range env.Actions {
		if err := h.waitAction(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

type hetznerFirewallDetail struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	ApplyTo []struct {
		Type   string `json:"type"`
		Server *struct {
			ID int64 `json:"id"`
		} `json:"server"`
	} `json:"apply_to"`
}

func (h *hetznerController) getFirewall(ctx context.Context, fwID int64) (*hetznerFirewallDetail, error) {
	body, err := h.doJSON(ctx, http.MethodGet, fmt.Sprintf("/firewalls/%d", fwID), nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Firewall hetznerFirewallDetail `json:"firewall"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("hetzner decode firewall %d: %w", fwID, err)
	}
	return &parsed.Firewall, nil
}

func (h *hetznerController) findFirewallByName(ctx context.Context, name string) (*hetznerFirewallDetail, error) {
	body, err := h.doJSON(ctx, http.MethodGet, "/firewalls?name="+url.QueryEscape(name), nil)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Firewalls []hetznerFirewallDetail `json:"firewalls"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("hetzner decode firewall list: %w", err)
	}
	for i := range parsed.Firewalls {
		if parsed.Firewalls[i].Name == name {
			return &parsed.Firewalls[i], nil
		}
	}
	return nil, nil
}

func (h *hetznerController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	_, err := h.FirewallLockWithSnapshot(ctx, node)
	return err
}

// FirewallLockWithSnapshot isolates a Hetzner Cloud server by creating/verifying
// a deterministic vigil-lock-<serverID> firewall enforcing inbound AND outbound
// default-deny (IPv4+IPv6), applying it FIRST whenever a firewall slot is available
// (or after freeing a single slot when 5 firewalls are attached so the server is
// never left firewall-less), then detaching all pre-existing server-applied
// firewalls and private networks. On any failure after a mutation has occurred,
// the partial snapshot is persisted into lastSnapshots and returned alongside the
// error so FirewallUnlock can always recover.
func (h *hetznerController) FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	id, err := h.instanceID(node)
	if err != nil {
		return "", err
	}
	if fwID := strings.TrimSpace(h.cfg.FirewallID); fwID != "" && !reNumericID.MatchString(fwID) {
		return "", fmt.Errorf("hetzner: invalid numeric firewall ID %q", fwID)
	}
	serverID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return "", fmt.Errorf("hetzner: invalid numeric server ID %q: %w", id, err)
	}

	// 1. Fetch server state to discover all attached firewalls and private networks.
	srvBody, err := h.doJSON(ctx, http.MethodGet, "/servers/"+id, nil)
	if err != nil {
		return "", err
	}
	var srvResp struct {
		Server struct {
			ID        int64 `json:"id"`
			PublicNet struct {
				Firewalls []struct {
					ID     int64  `json:"id"`
					Status string `json:"status"`
				} `json:"firewalls"`
			} `json:"public_net"`
			PrivateNet []struct {
				Network int64  `json:"network"`
				IP      string `json:"ip"`
			} `json:"private_net"`
		} `json:"server"`
	}
	if err := json.Unmarshal(srvBody, &srvResp); err != nil {
		return "", fmt.Errorf("hetzner: decode server %s: %w", id, err)
	}

	lockName := fmt.Sprintf("vigil-lock-%s", id)
	snap := hetznerLockSnapshot{
		Provider:         "hetzner",
		ServerID:         serverID,
		LockFirewallName: lockName,
	}

	var (
		lockFWID              int64
		lockAlreadyApplied    bool
		existingAttachedCount int
		detachableFWIDs       []int64
	)

	// 2. Inspect ALL currently attached firewalls (read-only) before performing any mutation.
	for _, fw := range srvResp.Server.PublicNet.Firewalls {
		if fw.ID <= 0 {
			continue
		}
		existingAttachedCount++
		detail, detErr := h.getFirewall(ctx, fw.ID)
		if detErr != nil {
			return "", fmt.Errorf("hetzner: inspect attached firewall %d: %w", fw.ID, detErr)
		}
		if detail.Name == lockName {
			lockFWID = fw.ID
			lockAlreadyApplied = true
			continue
		}
		hasServerRef := false
		hasLabelSelector := false
		for _, target := range detail.ApplyTo {
			switch target.Type {
			case "server":
				if target.Server != nil && target.Server.ID == serverID {
					hasServerRef = true
				}
			case "label_selector":
				hasLabelSelector = true
			}
		}
		if hasLabelSelector {
			slog.Warn("hetzner: label-selected firewall remains attached to server during FirewallLock; remove matching server labels in Hetzner Cloud for full isolation",
				"server_id", serverID,
				"firewall_id", fw.ID,
				"firewall_name", detail.Name,
			)
			snap.LabelSelectedFirewalls = append(snap.LabelSelectedFirewalls, fw.ID)
		}
		if hasServerRef || (!hasLabelSelector && len(detail.ApplyTo) == 0) {
			detachableFWIDs = append(detachableFWIDs, fw.ID)
		}
	}

	mutated := false
	persistPartial := func(opErr error) (string, error) {
		if !mutated {
			return "", opErr
		}
		b, _ := json.Marshal(snap)
		snapJSON := string(b)
		h.saveSnapshot(id, snapJSON)
		return snapJSON, opErr
	}

	applyLockToServer := func(fwID int64) error {
		if lockAlreadyApplied {
			return nil
		}
		appBody, appErr := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/apply_to_resources", fwID), map[string]any{
			"apply_to": []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			},
		})
		if appErr != nil {
			return appErr
		}
		mutated = true
		lockAlreadyApplied = true
		return h.waitResponseActions(ctx, appBody)
	}

	applyExisting := func(fwID int64, applyNow bool) error {
		setBody, setErr := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/set_rules", fwID), map[string]any{
			"rules": hetznerLockdownRules,
		})
		if setErr != nil {
			return setErr
		}
		lockFWID = fwID
		snap.LockFirewallID = fwID
		mutated = true
		if err := h.waitResponseActions(ctx, setBody); err != nil {
			return err
		}
		if applyNow {
			return applyLockToServer(fwID)
		}
		return nil
	}

	ensureLockFirewall := func(applyNow bool) error {
		if lockFWID == 0 {
			if existing, findErr := h.findFirewallByName(ctx, lockName); findErr == nil && existing != nil && existing.ID > 0 {
				lockFWID = existing.ID
			}
		}
		if lockFWID != 0 {
			return applyExisting(lockFWID, applyNow)
		}
		payload := map[string]any{
			"name":  lockName,
			"rules": hetznerLockdownRules,
		}
		if applyNow {
			payload["apply_to"] = []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			}
		}
		statusCode, createBody, createErr := h.doJSONWithStatus(ctx, http.MethodPost, "/firewalls", payload)
		if createErr != nil {
			// Handle concurrent creation race (409 uniqueness_error) by reusing the existing firewall.
			if statusCode == http.StatusConflict && bytes.Contains(bytes.ToLower(createBody), []byte("uniqueness_error")) {
				existing, findErr := h.findFirewallByName(ctx, lockName)
				if findErr != nil || existing == nil || existing.ID <= 0 {
					return createErr
				}
				return applyExisting(existing.ID, applyNow)
			}
			return createErr
		}
		var created struct {
			Firewall struct {
				ID int64 `json:"id"`
			} `json:"firewall"`
		}
		_ = json.Unmarshal(createBody, &created)
		lockFWID = created.Firewall.ID
		snap.LockFirewallID = lockFWID
		mutated = true
		if applyNow {
			lockAlreadyApplied = true
		}
		return h.waitResponseActions(ctx, createBody)
	}

	detachFW := func(fwID int64) error {
		rmBody, rmErr := h.doJSON(ctx, http.MethodPost,
			fmt.Sprintf("/firewalls/%d/actions/remove_from_resources", fwID),
			map[string]any{
				"remove_from": []map[string]any{
					{
						"type":   "server",
						"server": map[string]any{"id": serverID},
					},
				},
			},
		)
		if rmErr != nil {
			return fmt.Errorf("hetzner: detach firewall %d from server %s: %w", fwID, id, rmErr)
		}
		mutated = true
		snap.DetachedFirewallIDs = append(snap.DetachedFirewallIDs, fwID)
		if err := h.waitResponseActions(ctx, rmBody); err != nil {
			return fmt.Errorf("hetzner: wait detach firewall %d: %w", fwID, err)
		}
		return nil
	}

	// 3. Create/verify vigil-lock-<serverID> FIRST, applying it immediately whenever
	//    fewer than 5 firewalls are currently attached so the server is never left
	//    firewall-less during detachment of old firewalls.
	canApplyFirst := lockAlreadyApplied || existingAttachedCount < hetznerMaxFirewallsPerSrv
	if err := ensureLockFirewall(canApplyFirst); err != nil {
		return persistPartial(err)
	}

	// 4. Detach EVERY pre-existing server-applied firewall (additive Hetzner rules would
	//    otherwise keep previously permitted ports open). When 5 firewalls were already
	//    attached, detach just the first firewall to free 1 slot, immediately apply
	//    vigil-lock-<serverID>, and then detach the rest so the server is never firewall-less.
	for _, fwID := range detachableFWIDs {
		if err := detachFW(fwID); err != nil {
			return persistPartial(err)
		}
		if !lockAlreadyApplied {
			if err := applyLockToServer(lockFWID); err != nil {
				return persistPartial(err)
			}
		}
	}
	if !lockAlreadyApplied {
		if err := applyLockToServer(lockFWID); err != nil {
			return persistPartial(err)
		}
	}

	// 5. Detach all private networks (Hetzner firewalls never filter Private Network traffic).
	for _, pn := range srvResp.Server.PrivateNet {
		if pn.Network <= 0 {
			continue
		}
		dnBody, dnErr := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/detach_from_network", map[string]any{
			"network": pn.Network,
		})
		if dnErr != nil {
			return persistPartial(fmt.Errorf("hetzner: detach private network %d from server %s: %w", pn.Network, id, dnErr))
		}
		mutated = true
		snap.DetachedNetworkIDs = append(snap.DetachedNetworkIDs, pn.Network)
		if err := h.waitResponseActions(ctx, dnBody); err != nil {
			return persistPartial(fmt.Errorf("hetzner: wait detach private network %d: %w", pn.Network, err))
		}
	}

	b, _ := json.Marshal(snap)
	snapJSON := string(b)
	h.saveSnapshot(id, snapJSON)
	return snapJSON, nil
}

// FirewallUnlock reverses FirewallLock by restoring previously detached firewalls and
// private networks and removing the Vigil-managed vigil-lock-<serverID> firewall.
func (h *hetznerController) FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error {
	id := strings.TrimSpace(instanceID)
	if id == "" {
		id = strings.TrimSpace(h.cfg.InstanceID)
	}
	if !reNumericID.MatchString(id) {
		return fmt.Errorf("hetzner: invalid numeric server ID %q", id)
	}
	serverID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return fmt.Errorf("hetzner: invalid numeric server ID %q: %w", id, err)
	}

	rawSnap := strings.TrimSpace(snapshotJSON)
	if rawSnap == "" {
		rawSnap = h.LastLockSnapshot(id)
	}
	var snap hetznerLockSnapshot
	if rawSnap != "" {
		if err := json.Unmarshal([]byte(rawSnap), &snap); err != nil {
			return fmt.Errorf("hetzner: invalid unlock snapshot JSON: %w", err)
		}
	}

	lockName := fmt.Sprintf("vigil-lock-%s", id)
	lockFWID := snap.LockFirewallID
	if lockFWID <= 0 {
		if existing, findErr := h.findFirewallByName(ctx, lockName); findErr == nil && existing != nil {
			lockFWID = existing.ID
		}
	}

	reattachFW := func(fwID int64) error {
		body, err := h.doJSON(ctx, http.MethodPost, fmt.Sprintf("/firewalls/%d/actions/apply_to_resources", fwID), map[string]any{
			"apply_to": []map[string]any{
				{
					"type":   "server",
					"server": map[string]any{"id": serverID},
				},
			},
		})
		if err != nil {
			return fmt.Errorf("hetzner: re-attach firewall %d: %w", fwID, err)
		}
		return h.waitResponseActions(ctx, body)
	}

	detachAndDeleteLock := func() error {
		if lockFWID <= 0 {
			return nil
		}
		rmStatus, rmBody, rmErr := h.doJSONWithStatus(ctx, http.MethodPost,
			fmt.Sprintf("/firewalls/%d/actions/remove_from_resources", lockFWID),
			map[string]any{
				"remove_from": []map[string]any{
					{
						"type":   "server",
						"server": map[string]any{"id": serverID},
					},
				},
			},
		)
		if rmErr != nil && rmStatus != http.StatusNotFound {
			lowerBody := strings.ToLower(string(rmBody))
			alreadyDetached := rmStatus == http.StatusUnprocessableEntity &&
				(strings.Contains(lowerBody, "firewall_resource_not_found") || strings.Contains(lowerBody, "not applied"))
			if !alreadyDetached {
				return fmt.Errorf("hetzner: detach lock firewall %d: %w", lockFWID, rmErr)
			}
		}
		if rmErr == nil {
			if err := h.waitResponseActions(ctx, rmBody); err != nil {
				return fmt.Errorf("hetzner: wait detach lock firewall %d: %w", lockFWID, err)
			}
		}
		delStatus, _, delErr := h.doJSONWithStatus(ctx, http.MethodDelete, fmt.Sprintf("/firewalls/%d", lockFWID), nil)
		if delErr != nil && delStatus != http.StatusNotFound {
			return fmt.Errorf("hetzner: delete lock firewall %d: %w", lockFWID, delErr)
		}
		return nil
	}

	// Re-attach original firewalls before removing the lockdown firewall so the server is
	// never briefly exposed firewall-less. Account for BOTH LabelSelectedFirewalls (which
	// remain attached and consume Hetzner's 5-firewall-per-server quota) and the lock firewall
	// slot so re-attachment never trips firewall_resource_limit_exceeded.
	lockSlots := 0
	if lockFWID > 0 {
		lockSlots = 1
	}
	totalWithLock := len(snap.LabelSelectedFirewalls) + lockSlots + len(snap.DetachedFirewallIDs)
	if totalWithLock > hetznerMaxFirewallsPerSrv && lockFWID > 0 {
		freeBeforeLock := hetznerMaxFirewallsPerSrv - len(snap.LabelSelectedFirewalls) - lockSlots
		if freeBeforeLock < 0 {
			freeBeforeLock = 0
		}
		if freeBeforeLock > len(snap.DetachedFirewallIDs) {
			freeBeforeLock = len(snap.DetachedFirewallIDs)
		}
		for _, fwID := range snap.DetachedFirewallIDs[:freeBeforeLock] {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
		if err := detachAndDeleteLock(); err != nil {
			return err
		}
		for _, fwID := range snap.DetachedFirewallIDs[freeBeforeLock:] {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
	} else {
		for _, fwID := range snap.DetachedFirewallIDs {
			if err := reattachFW(fwID); err != nil {
				return err
			}
		}
		if err := detachAndDeleteLock(); err != nil {
			return err
		}
	}

	// Re-attach previously detached private networks.
	for _, netID := range snap.DetachedNetworkIDs {
		if netID <= 0 {
			continue
		}
		body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/attach_to_network", map[string]any{
			"network": netID,
		})
		if err != nil {
			return fmt.Errorf("hetzner: re-attach private network %d: %w", netID, err)
		}
		if err := h.waitResponseActions(ctx, body); err != nil {
			return fmt.Errorf("hetzner: wait re-attach private network %d: %w", netID, err)
		}
	}

	h.snapMu.Lock()
	delete(h.lastSnapshots, id)
	h.snapMu.Unlock()
	return nil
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
		Action *hetznerAction `json:"action"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("hetzner: decode snapshot response: %w", err)
	}
	if parsed.Action != nil {
		if err := h.waitAction(ctx, *parsed.Action); err != nil {
			return "", fmt.Errorf("hetzner: snapshot action failed: %w", err)
		}
	}
	if parsed.Image.ID != 0 {
		return strconv.FormatInt(parsed.Image.ID, 10), nil
	}
	if parsed.Action != nil && parsed.Action.ID != 0 {
		return fmt.Sprintf("action-%d", parsed.Action.ID), nil
	}
	return desc, nil
}

func (h *hetznerController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	id, err := h.instanceID(node)
	if err != nil {
		return err
	}
	body, err := h.doJSON(ctx, http.MethodPost, "/servers/"+id+"/actions/poweroff", nil)
	if err != nil {
		return err
	}
	return h.waitResponseActions(ctx, body)
}

func (h *hetznerController) Suspend(ctx context.Context, node core.NodeInfo) error {
	return fmt.Errorf("hetzner: suspend: %w (Hetzner Cloud does not support hypervisor suspend; ACPI shutdown can be ignored by root attackers — use FirewallLock or PowerOff)", ErrUnsupported)
}

// --- Proxmox VE controller ---

type proxmoxController struct {
	cfg              config.CloudConfig
	apiToken         string
	endpoint         string
	client           *http.Client
	maxRetries       int
	retryBaseBackoff time.Duration
	pollInitial      time.Duration
	pollMax          time.Duration

	snapMu        sync.Mutex
	lastSnapshots map[string]string
}

type proxmoxLockSnapshot struct {
	Provider          string            `json:"provider"`
	PVENode           string            `json:"pve_node"`
	Kind              string            `json:"kind"`
	VMID              string            `json:"vmid"`
	PrevNICs          map[string]string `json:"prev_nics,omitempty"`
	AddedRuleComments []string          `json:"added_rule_comments,omitempty"`
	PrevFWOptions     map[string]any    `json:"prev_fw_options,omitempty"`
}

func (p *proxmoxController) ProviderName() string { return "proxmox" }

// LastLockSnapshot returns the most recent pre-lock snapshot JSON captured for instanceID.
func (p *proxmoxController) LastLockSnapshot(instanceID string) string {
	p.snapMu.Lock()
	defer p.snapMu.Unlock()
	return p.lastSnapshots[strings.Trim(strings.TrimSpace(instanceID), "/")]
}

func (p *proxmoxController) saveSnapshot(key, snapJSON string) {
	p.snapMu.Lock()
	if p.lastSnapshots == nil {
		p.lastSnapshots = make(map[string]string)
	}
	p.lastSnapshots[key] = snapJSON
	p.snapMu.Unlock()
}

// parseTarget accepts "<node>/<kind>/<vmid>" (kind = qemu|lxc) or "<node>/<vmid>" (defaults to qemu).
func parseProxmoxTargetString(raw string) (pveNode, kind, vmid string, err error) {
	raw = strings.Trim(strings.TrimSpace(raw), "/")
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

func (p *proxmoxController) parseTarget(node core.NodeInfo) (pveNode, kind, vmid string, err error) {
	raw := strings.TrimSpace(node.CloudInstanceID)
	if raw == "" {
		raw = strings.TrimSpace(p.cfg.InstanceID)
	}
	return parseProxmoxTargetString(raw)
}

func (p *proxmoxController) doJSON(ctx context.Context, method, path string, body any) ([]byte, error) {
	if p.endpoint == "" {
		return nil, fmt.Errorf("proxmox: %w (missing endpoint)", ErrNotConfigured)
	}
	if p.apiToken == "" {
		return nil, fmt.Errorf("proxmox: %w (missing api_token)", ErrNotConfigured)
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("proxmox: marshal request: %w", err)
		}
	}
	resp, respBody, err := doHTTPWithRetry(ctx, p.client, func() (*http.Request, error) {
		var reader io.Reader
		if payload != nil {
			reader = bytes.NewReader(payload)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, p.endpoint+path, reader)
		if reqErr != nil {
			return nil, fmt.Errorf("proxmox: build request: %w", reqErr)
		}
		req.Header.Set("Authorization", "PVEAPIToken="+p.apiToken)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}, true, p.maxRetries, p.retryBaseBackoff)
	if err != nil {
		return nil, fmt.Errorf("proxmox %s %s: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := sanitizeBody(respBody, p.apiToken)
		statusText := strings.TrimSpace(resp.Status)
		if statusText == "" {
			statusText = strconv.Itoa(resp.StatusCode)
		}
		if msg != "" {
			return nil, fmt.Errorf("proxmox %s %s: HTTP %s: %s", method, path, statusText, msg)
		}
		return nil, fmt.Errorf("proxmox %s %s: HTTP %s", method, path, statusText)
	}
	return respBody, nil
}

func isProxmoxMissingConfigErr(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "configuration file") ||
		strings.Contains(lower, "no such file")
}

func (p *proxmoxController) locateMigratedNode(ctx context.Context, kind, vmid, currentNode string) (string, error) {
	body, err := p.doJSON(ctx, http.MethodGet, "/api2/json/cluster/resources?type=vm", nil)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Data []struct {
			VMID any    `json:"vmid"`
			Node string `json:"node"`
			Type string `json:"type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("proxmox decode cluster resources: %w", err)
	}
	for _, item := range parsed.Data {
		var itemVMID string
		switch v := item.VMID.(type) {
		case float64:
			itemVMID = strconv.FormatInt(int64(v), 10)
		case string:
			itemVMID = strings.TrimSpace(v)
		}
		if itemVMID != vmid {
			continue
		}
		if item.Type != "" && !strings.EqualFold(item.Type, kind) {
			continue
		}
		nodeName := strings.TrimSpace(item.Node)
		if nodeName != "" && nodeName != currentNode && reProxmoxNode.MatchString(nodeName) {
			return nodeName, nil
		}
	}
	return "", fmt.Errorf("proxmox: guest %s/%s not found on another cluster node", kind, vmid)
}

func (p *proxmoxController) withMigrationFallback(ctx context.Context, pveNode, kind, vmid string, fn func(node string) error) (string, error) {
	err := fn(pveNode)
	if err == nil || !isProxmoxMissingConfigErr(err) {
		return pveNode, err
	}
	newNode, locErr := p.locateMigratedNode(ctx, kind, vmid, pveNode)
	if locErr != nil {
		return pveNode, err
	}
	slog.Info("proxmox: detected live-migrated guest; retrying on new cluster node",
		"kind", kind, "vmid", vmid, "old_node", pveNode, "new_node", newNode)
	return newNode, fn(newNode)
}

func (p *proxmoxController) waitTask(ctx context.Context, pveNode, upid string) error {
	upid = strings.TrimSpace(upid)
	if upid == "" || !strings.HasPrefix(upid, "UPID:") {
		return nil
	}
	delay := p.pollInitial
	if delay <= 0 {
		delay = defaultPollInitial
	}
	maxDelay := p.pollMax
	if maxDelay <= 0 {
		maxDelay = defaultPollMax
	}
	path := fmt.Sprintf("/api2/json/nodes/%s/tasks/%s/status", pveNode, url.PathEscape(upid))
	for {
		body, err := p.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return fmt.Errorf("proxmox poll task %s: %w", upid, err)
		}
		var parsed struct {
			Data struct {
				Status     string `json:"status"`
				ExitStatus string `json:"exitstatus"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return fmt.Errorf("proxmox decode task status %s: %w", upid, err)
		}
		switch strings.ToLower(strings.TrimSpace(parsed.Data.Status)) {
		case "stopped":
			if parsed.Data.ExitStatus == "OK" {
				return nil
			}
			return fmt.Errorf("proxmox task %s failed: exitstatus=%q", upid, parsed.Data.ExitStatus)
		case "", "running":
			if err := sleepWithContext(ctx, delay); err != nil {
				return fmt.Errorf("proxmox wait task %s: %w", upid, err)
			}
			delay *= 2
			if delay > maxDelay {
				delay = maxDelay
			}
		default:
			return fmt.Errorf("proxmox task %s unexpected status %q", upid, parsed.Data.Status)
		}
	}
}

func setProxmoxNICParam(nicCfg, key, val string) string {
	parts := strings.Split(nicCfg, ",")
	out := make([]string, 0, len(parts)+1)
	found := false
	prefix := strings.ToLower(key) + "="
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(part), prefix) {
			if !found {
				out = append(out, key+"="+val)
				found = true
			}
			continue
		}
		out = append(out, part)
	}
	if !found {
		out = append(out, key+"="+val)
	}
	return strings.Join(out, ",")
}

func proxmoxBoolEnabled(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case float64:
		return val != 0
	case int:
		return val != 0
	case string:
		s := strings.ToLower(strings.TrimSpace(val))
		return s == "1" || s == "true" || s == "yes" || s == "on"
	default:
		return false
	}
}

func (p *proxmoxController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	_, err := p.FirewallLockWithSnapshot(ctx, node)
	return err
}

// FirewallLockWithSnapshot isolates a Proxmox guest:
//   - For QEMU VMs: fetches .../qemu/{vmid}/config and sets link_down=1 on all net<N> NICs
//     (true L2 disconnect killing established TCP sessions regardless of cluster firewall).
//   - For LXC containers: verifies Datacenter firewall is enabled, ensures firewall=1 on every
//     net<N> NIC, sets DROP policies, and inserts top-priority (pos:0) IN DROP & OUT DROP rules.
//
// On any error after a mutation has occurred (e.g. partial LXC lock failure), the partial
// snapshot is still stored in lastSnapshots and returned alongside the error so
// FirewallUnlock can always recover cleanly.
func (p *proxmoxController) FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return "", err
	}
	var (
		snap    proxmoxLockSnapshot
		mutated bool
	)
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		mutated = false
		snap = proxmoxLockSnapshot{
			Provider: "proxmox",
			PVENode:  curNode,
			Kind:     kind,
			VMID:     vmid,
			PrevNICs: make(map[string]string),
		}
		if kind == "qemu" {
			return p.lockQEMU(ctx, curNode, vmid, &snap, &mutated)
		}
		return p.lockLXC(ctx, curNode, vmid, &snap, &mutated)
	})
	if err != nil {
		if mutated {
			snap.PVENode = resolvedNode
			b, _ := json.Marshal(snap)
			snapJSON := string(b)
			p.saveSnapshot(fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid), snapJSON)
			if resolvedNode != pveNode {
				p.saveSnapshot(fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid), snapJSON)
			}
			return snapJSON, err
		}
		return "", err
	}
	snap.PVENode = resolvedNode
	b, _ := json.Marshal(snap)
	snapJSON := string(b)
	p.saveSnapshot(fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid), snapJSON)
	if resolvedNode != pveNode {
		p.saveSnapshot(fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid), snapJSON)
	}
	return snapJSON, nil
}

func (p *proxmoxController) lockQEMU(ctx context.Context, pveNode, vmid string, snap *proxmoxLockSnapshot, mutated *bool) error {
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%s/config", pveNode, vmid)
	body, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("proxmox decode qemu config %s/%s: %w", pveNode, vmid, err)
	}
	updates := make(map[string]any)
	for k, v := range parsed.Data {
		if !reProxmoxNIC.MatchString(k) {
			continue
		}
		nicVal, ok := v.(string)
		if !ok || strings.TrimSpace(nicVal) == "" {
			continue
		}
		snap.PrevNICs[k] = nicVal
		updates[k] = setProxmoxNICParam(nicVal, "link_down", "1")
	}
	if len(updates) == 0 {
		return fmt.Errorf("proxmox qemu %s/%s: no net<N> interfaces found to disconnect", pveNode, vmid)
	}
	if _, err = p.doJSON(ctx, http.MethodPut, cfgPath, updates); err != nil {
		return err
	}
	if mutated != nil {
		*mutated = true
	}
	return nil
}

func (p *proxmoxController) lockLXC(ctx context.Context, pveNode, vmid string, snap *proxmoxLockSnapshot, mutated *bool) error {
	// 1. Verify Datacenter firewall is enabled (disabled by default on Proxmox VE).
	dcBody, err := p.doJSON(ctx, http.MethodGet, "/api2/json/cluster/firewall/options", nil)
	if err != nil {
		return fmt.Errorf("proxmox lxc %s/%s: check datacenter firewall options: %w", pveNode, vmid, err)
	}
	var dcOpts struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(dcBody, &dcOpts); err != nil {
		return fmt.Errorf("proxmox decode cluster firewall options: %w", err)
	}
	if !proxmoxBoolEnabled(dcOpts.Data["enable"]) {
		return fmt.Errorf("proxmox lxc %s/%s: datacenter firewall is disabled (/cluster/firewall/options enable=0); LXC firewall lock would not be enforced", pveNode, vmid)
	}

	// 2. Read container config and prior firewall options BEFORE mutating state so
	//    partial snapshots always contain complete pre-lock recovery metadata.
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/config", pveNode, vmid)
	cfgBody, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
	if err != nil {
		return err
	}
	var cfgParsed struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(cfgBody, &cfgParsed); err != nil {
		return fmt.Errorf("proxmox decode lxc config %s/%s: %w", pveNode, vmid, err)
	}
	nicUpdates := make(map[string]any)
	for k, v := range cfgParsed.Data {
		if !reProxmoxNIC.MatchString(k) {
			continue
		}
		nicVal, ok := v.(string)
		if !ok || strings.TrimSpace(nicVal) == "" {
			continue
		}
		snap.PrevNICs[k] = nicVal
		updated := setProxmoxNICParam(nicVal, "firewall", "1")
		if updated != nicVal {
			nicUpdates[k] = updated
		}
	}

	fwOptsPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/options", pveNode, vmid)
	if prevBody, prevErr := p.doJSON(ctx, http.MethodGet, fwOptsPath, nil); prevErr == nil {
		var prevParsed struct {
			Data map[string]any `json:"data"`
		}
		if json.Unmarshal(prevBody, &prevParsed) == nil && len(prevParsed.Data) > 0 {
			snap.PrevFWOptions = prevParsed.Data
		}
	}

	// 3. Ensure firewall=1 on every net<N> interface in container config.
	if len(nicUpdates) > 0 {
		if _, err := p.doJSON(ctx, http.MethodPut, cfgPath, nicUpdates); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: enable per-NIC firewall: %w", pveNode, vmid, err)
		}
		if mutated != nil {
			*mutated = true
		}
	}

	// 4. Enable LXC firewall and set DROP policies.
	if _, err := p.doJSON(ctx, http.MethodPut, fwOptsPath, map[string]any{
		"enable":     1,
		"policy_in":  "DROP",
		"policy_out": "DROP",
	}); err != nil {
		return err
	}
	if mutated != nil {
		*mutated = true
	}

	// 5. Insert top-priority (pos:0) OUT DROP and IN DROP rules ahead of any pre-existing rules/security groups.
	//    Record each comment immediately upon insertion so a failure on the second rule still preserves
	//    the exact rules that must be removed on FirewallUnlock.
	rulesPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/rules", pveNode, vmid)
	for _, rule := range []map[string]any{
		{"type": "out", "action": "DROP", "enable": 1, "pos": 0, "comment": "vigil-lock-out"},
		{"type": "in", "action": "DROP", "enable": 1, "pos": 0, "comment": "vigil-lock-in"},
	} {
		if _, err := p.doJSON(ctx, http.MethodPost, rulesPath, rule); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: insert %s DROP rule: %w", pveNode, vmid, rule["type"], err)
		}
		if mutated != nil {
			*mutated = true
		}
		if comment, ok := rule["comment"].(string); ok && comment != "" {
			snap.AddedRuleComments = append(snap.AddedRuleComments, comment)
		}
	}
	return nil
}

// FirewallUnlock reverses Proxmox FirewallLock (restoring link_down=0 on QEMU NICs
// or deleting Vigil's top-priority LXC DROP rules and restoring prior options/NICs).
func (p *proxmoxController) FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error {
	rawSnap := strings.TrimSpace(snapshotJSON)
	if rawSnap == "" {
		rawSnap = p.LastLockSnapshot(instanceID)
	}
	var snap proxmoxLockSnapshot
	if rawSnap != "" {
		if err := json.Unmarshal([]byte(rawSnap), &snap); err != nil {
			return fmt.Errorf("proxmox: invalid unlock snapshot JSON: %w", err)
		}
	}

	var pveNode, kind, vmid string
	var err error
	if strings.TrimSpace(instanceID) != "" {
		pveNode, kind, vmid, err = parseProxmoxTargetString(instanceID)
		if err != nil {
			return err
		}
	} else if snap.PVENode != "" && snap.Kind != "" && snap.VMID != "" {
		pveNode, kind, vmid = snap.PVENode, snap.Kind, snap.VMID
	} else {
		pveNode, kind, vmid, err = parseProxmoxTargetString(p.cfg.InstanceID)
		if err != nil {
			return err
		}
	}
	canonicalKey := fmt.Sprintf("%s/%s/%s", pveNode, kind, vmid)
	if rawSnap == "" {
		if cached := p.LastLockSnapshot(canonicalKey); cached != "" {
			if err := json.Unmarshal([]byte(cached), &snap); err != nil {
				return fmt.Errorf("proxmox: invalid unlock snapshot JSON: %w", err)
			}
		}
	}

	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		if kind == "qemu" {
			return p.unlockQEMU(ctx, curNode, vmid, snap)
		}
		return p.unlockLXC(ctx, curNode, vmid, snap)
	})
	if err != nil {
		return err
	}
	p.snapMu.Lock()
	delete(p.lastSnapshots, canonicalKey)
	if resolvedNode != pveNode {
		delete(p.lastSnapshots, fmt.Sprintf("%s/%s/%s", resolvedNode, kind, vmid))
	}
	p.snapMu.Unlock()
	return nil
}

func (p *proxmoxController) unlockQEMU(ctx context.Context, pveNode, vmid string, snap proxmoxLockSnapshot) error {
	cfgPath := fmt.Sprintf("/api2/json/nodes/%s/qemu/%s/config", pveNode, vmid)
	updates := make(map[string]any)
	if len(snap.PrevNICs) > 0 {
		for k, orig := range snap.PrevNICs {
			if reProxmoxNIC.MatchString(k) {
				updates[k] = setProxmoxNICParam(orig, "link_down", "0")
			}
		}
	} else {
		body, err := p.doJSON(ctx, http.MethodGet, cfgPath, nil)
		if err != nil {
			return err
		}
		var parsed struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return fmt.Errorf("proxmox decode qemu config %s/%s: %w", pveNode, vmid, err)
		}
		for k, v := range parsed.Data {
			if !reProxmoxNIC.MatchString(k) {
				continue
			}
			nicVal, ok := v.(string)
			if !ok || strings.TrimSpace(nicVal) == "" {
				continue
			}
			updates[k] = setProxmoxNICParam(nicVal, "link_down", "0")
		}
	}
	if len(updates) == 0 {
		return nil
	}
	_, err := p.doJSON(ctx, http.MethodPut, cfgPath, updates)
	return err
}

func (p *proxmoxController) unlockLXC(ctx context.Context, pveNode, vmid string, snap proxmoxLockSnapshot) error {
	rulesPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/rules", pveNode, vmid)
	rulesBody, err := p.doJSON(ctx, http.MethodGet, rulesPath, nil)
	if err != nil {
		return err
	}
	var parsed struct {
		Data []struct {
			Pos     int    `json:"pos"`
			Comment string `json:"comment"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rulesBody, &parsed); err != nil {
		return fmt.Errorf("proxmox decode lxc firewall rules: %w", err)
	}
	wantComments := map[string]struct{}{
		"vigil-lock-in":  {},
		"vigil-lock-out": {},
	}
	for _, c := range snap.AddedRuleComments {
		if strings.TrimSpace(c) != "" {
			wantComments[c] = struct{}{}
		}
	}
	var toDelete []int
	for _, r := range parsed.Data {
		if _, ok := wantComments[r.Comment]; ok {
			toDelete = append(toDelete, r.Pos)
		}
	}
	// Delete from highest pos downward so indices of remaining rules do not shift.
	sort.Sort(sort.Reverse(sort.IntSlice(toDelete)))
	for _, pos := range toDelete {
		if _, err := p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("%s/%d", rulesPath, pos), nil); err != nil {
			return fmt.Errorf("proxmox lxc %s/%s: delete lock rule pos %d: %w", pveNode, vmid, pos, err)
		}
	}

	if len(snap.PrevFWOptions) > 0 {
		restoreOpts := make(map[string]any)
		for _, k := range []string{"enable", "policy_in", "policy_out"} {
			if v, ok := snap.PrevFWOptions[k]; ok {
				restoreOpts[k] = v
			}
		}
		if len(restoreOpts) > 0 {
			fwOptsPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/firewall/options", pveNode, vmid)
			if _, err := p.doJSON(ctx, http.MethodPut, fwOptsPath, restoreOpts); err != nil {
				return err
			}
		}
	}

	if len(snap.PrevNICs) > 0 {
		nicRestore := make(map[string]any, len(snap.PrevNICs))
		for k, v := range snap.PrevNICs {
			if reProxmoxNIC.MatchString(k) {
				nicRestore[k] = v
			}
		}
		if len(nicRestore) > 0 {
			cfgPath := fmt.Sprintf("/api2/json/nodes/%s/lxc/%s/config", pveNode, vmid)
			if _, err := p.doJSON(ctx, http.MethodPut, cfgPath, nicRestore); err != nil {
				return err
			}
		}
	}
	return nil
}

func shortRandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UTC().UnixNano()%1000000, 16)
	}
	return hex.EncodeToString(b)
}

func (p *proxmoxController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return "", err
	}
	snapName := fmt.Sprintf("vigil-%d-%s", time.Now().UTC().Unix(), shortRandomHex(3))
	desc := fmt.Sprintf("vigil kill-switch snapshot for %s", safeLabel(node.Name, vmid))
	payload := map[string]any{
		"snapname":    snapName,
		"description": desc,
	}
	if kind == "qemu" {
		payload["vmstate"] = 1
	}

	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/snapshot", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, payload)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if upid != "" {
		if err := p.waitTask(ctx, resolvedNode, upid); err != nil {
			return "", fmt.Errorf("proxmox snapshot %s: %w", snapName, err)
		}
		return snapName + " (" + upid + ")", nil
	}
	return snapName, nil
}

func (p *proxmoxController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/stop", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, nil)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return p.waitTask(ctx, resolvedNode, upid)
}

func (p *proxmoxController) Suspend(ctx context.Context, node core.NodeInfo) error {
	pveNode, kind, vmid, err := p.parseTarget(node)
	if err != nil {
		return err
	}
	if kind == "lxc" {
		return fmt.Errorf("proxmox: suspend lxc %s/%s: %w (LXC containers do not support suspend; use FirewallLock or PowerOff)", pveNode, vmid, ErrUnsupported)
	}
	var upid string
	resolvedNode, err := p.withMigrationFallback(ctx, pveNode, kind, vmid, func(curNode string) error {
		path := fmt.Sprintf("/api2/json/nodes/%s/%s/%s/status/suspend", curNode, kind, vmid)
		body, reqErr := p.doJSON(ctx, http.MethodPost, path, nil)
		if reqErr != nil {
			return reqErr
		}
		var parsed struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &parsed) == nil {
			upid = strings.TrimSpace(parsed.Data)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return p.waitTask(ctx, resolvedNode, upid)
}

// --- Universal Webhook controller ---

type webhookController struct {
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

func (w *webhookController) ProviderName() string { return "webhook" }

func (w *webhookController) allSecrets() []string {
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

	resp, respBody, err := doHTTPWithRetry(ctx, w.client, func() (*http.Request, error) {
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
		msg := sanitizeBodySecrets(respBody, w.allSecrets())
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
		detail := sanitizeBodySecrets([]byte(env.Error), secrets)
		if detail == "" {
			detail = sanitizeBodySecrets(trimmed, secrets)
		}
		return fmt.Errorf("webhook %s: remote returned ok=false: %s", action, detail)
	}
	return nil
}

func (w *webhookController) FirewallLock(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "firewall_lock", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("firewall_lock", body, w.allSecrets())
}

func (w *webhookController) Snapshot(ctx context.Context, node core.NodeInfo) (string, error) {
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
		detail := sanitizeBodySecrets([]byte(parsed.Error), w.allSecrets())
		if detail == "" {
			detail = sanitizeBodySecrets(body, w.allSecrets())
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

func (w *webhookController) PowerOff(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "power_off", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("power_off", body, w.allSecrets())
}

func (w *webhookController) Suspend(ctx context.Context, node core.NodeInfo) error {
	body, err := w.post(ctx, "suspend", node)
	if err != nil {
		return err
	}
	return checkWebhookNotExplicitlyFailed("suspend", body, w.allSecrets())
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
	var secrets []string
	if trimmed := strings.TrimSpace(secret); trimmed != "" {
		secrets = append(secrets, trimmed)
	}
	if secret != "" && secret != strings.TrimSpace(secret) {
		secrets = append(secrets, secret)
	}
	return sanitizeBodySecrets(body, secrets)
}

func sanitizeBodySecrets(body []byte, secrets []string) string {
	s := strings.TrimSpace(string(body))
	if len(secrets) > 0 {
		// Sort longest-first so compound secrets (e.g. "Bearer tok") are replaced cleanly.
		cp := make([]string, 0, len(secrets))
		for _, sec := range secrets {
			if sec != "" {
				cp = append(cp, sec)
			}
		}
		sort.Slice(cp, func(i, j int) bool { return len(cp[i]) > len(cp[j]) })
		for _, sec := range cp {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	if len(s) > 256 {
		return s[:256] + "..."
	}
	return s
}
