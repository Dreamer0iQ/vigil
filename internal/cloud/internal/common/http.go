package common

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/netguard"
)

const (
	DefaultHTTPTimeout        = 30 * time.Second
	DefaultWebhookHTTPTimeout = 60 * time.Second
	DefaultMaxRetries         = 4
	DefaultRetryBaseBackoff   = 150 * time.Millisecond
	DefaultMaxRetryWait       = 10 * time.Second
	DefaultPollInitial        = 100 * time.Millisecond
	DefaultPollMax            = 2 * time.Second
	MaxResponseBodyBytes      = 1 << 20 // 1 MiB
)

var (
	// ReNumericID matches strictly positive-digit server/VMID identifiers.
	ReNumericID = regexp.MustCompile(`^[0-9]+$`)

	// CloudNetguardOpts permits loopback and private networks (for self-hosted
	// Proxmox VE and LAN webhooks) while blocking cloud IMDS and transition/reserved ranges.
	CloudNetguardOpts = netguard.Options{
		AllowLoopback: true,
		AllowPrivate:  true,
	}
)

// IsBlockedEgressIP reports whether addr is blocked by the cloud SSRF egress policy.
func IsBlockedEgressIP(addr netip.Addr) (string, bool) {
	return netguard.BlockReason(addr, CloudNetguardOpts)
}

// SafeEgressDialFunc wraps dialFn (or creates a default net.Dialer) with netguard SSRF validation.
func SafeEgressDialFunc(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialFn == nil {
		return netguard.DialContext(CloudNetguardOpts, &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		})
	}
	return netguard.WrapDialFunc(CloudNetguardOpts, dialFn)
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

// NoRedirect rejects all HTTP redirects to prevent SSRF redirect bypasses.
func NoRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewSafeHTTPTransport clones base (or http.DefaultTransport) with Proxy cleared,
// hardened timeouts preserved/applied, and DialContext wrapped with netguard SSRF protection.
func NewSafeHTTPTransport(base *http.Transport) *http.Transport {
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
		tr = &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	if tr.TLSHandshakeTimeout <= 0 {
		tr.TLSHandshakeTimeout = 10 * time.Second
	}
	if tr.IdleConnTimeout <= 0 {
		tr.IdleConnTimeout = 90 * time.Second
	}
	if tr.ExpectContinueTimeout <= 0 {
		tr.ExpectContinueTimeout = 1 * time.Second
	}
	tr.Proxy = nil
	tr.DialContext = SafeEgressDialFunc(baseDial)
	return tr
}

// EnsureSafeHTTPClient wraps client (or creates a default one) with a hardened transport and redirect blocking.
func EnsureSafeHTTPClient(client *http.Client) *http.Client {
	c, _ := EnsureSafeHTTPClientWithConfig(client, config.CloudConfig{}, DefaultHTTPTimeout)
	return c
}

// ParseSHA256Fingerprint parses an optional "sha256:"-prefixed 64-hex SHA-256 fingerprint.
func ParseSHA256Fingerprint(raw string) ([]byte, error) {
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

// VerifyCloudCertPin verifies that the peer leaf certificate (certs[0]) is temporally valid
// and matches wantFP in constant time.
func VerifyCloudCertPin(certs []*x509.Certificate, wantFP []byte, now time.Time) error {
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

// BuildCloudTLSConfig constructs a TLS config enforcing TLS >= 1.2 plus optional custom CA and leaf cert pin.
func BuildCloudTLSConfig(base *tls.Config, caFile, certFP string) (*tls.Config, error) {
	caFile = strings.TrimSpace(caFile)
	wantFP, err := ParseSHA256Fingerprint(certFP)
	if err != nil {
		return nil, err
	}

	var tlsCfg *tls.Config
	if base != nil {
		tlsCfg = base.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	if caFile == "" && len(wantFP) == 0 {
		return tlsCfg, nil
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
				return VerifyCloudCertPin(cs.PeerCertificates, wantFP, time.Now().UTC())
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
		if err := VerifyCloudCertPin(cs.PeerCertificates, wantFP, time.Now().UTC()); err != nil {
			return err
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	return tlsCfg, nil
}

// EnsureSafeHTTPClientWithConfig configures a hardened *http.Client honoring timeout,
// TLS CA/pin config, no-proxy/netguard transport, and no-redirect enforcement.
func EnsureSafeHTTPClientWithConfig(client *http.Client, cfg config.CloudConfig, fallbackTimeout time.Duration) (*http.Client, error) {
	timeout := fallbackTimeout
	if cfg.HTTPTimeoutSec > 0 {
		timeout = time.Duration(cfg.HTTPTimeoutSec) * time.Second
	}
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}

	if client == nil {
		c := *netguard.NewClient(
			netguard.WithTimeout(timeout),
			netguard.WithResponseHeaderTimeout(0),
			netguard.WithEgressOptions(CloudNetguardOpts),
			netguard.WithCheckRedirect(NoRedirect),
		)
		if tr, ok := c.Transport.(*http.Transport); ok {
			tlsCfg, err := BuildCloudTLSConfig(tr.TLSClientConfig, cfg.TLSCAFile, cfg.TLSCertFP)
			if err != nil {
				return nil, err
			}
			if tlsCfg != nil {
				tr.TLSClientConfig = tlsCfg
			}
		}
		return &c, nil
	}

	var baseTr *http.Transport
	c := *client
	c.CheckRedirect = NoRedirect
	if c.Timeout <= 0 {
		c.Timeout = timeout
	}
	if tr, ok := c.Transport.(*http.Transport); ok {
		baseTr = tr
	}

	if c.Transport == nil || baseTr != nil {
		tr := NewSafeHTTPTransport(baseTr)
		tlsCfg, err := BuildCloudTLSConfig(tr.TLSClientConfig, cfg.TLSCAFile, cfg.TLSCertFP)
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

// IsRetryableCloudStatus reports whether an HTTP error status warrants retrying.
func IsRetryableCloudStatus(code int, statusText string, body []byte, proxmox bool) bool {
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

// ParseCloudRetryDelay extracts Retry-After or RateLimit-Reset, falling back to bounded exponential backoff.
func ParseCloudRetryDelay(hdr http.Header, attempt int, baseBackoff time.Duration) time.Duration {
	if baseBackoff <= 0 {
		baseBackoff = DefaultRetryBaseBackoff
	}
	if ra := strings.TrimSpace(hdr.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			return clampDuration(time.Duration(secs)*time.Second, baseBackoff, DefaultMaxRetryWait)
		}
		if ts, err := http.ParseTime(ra); err == nil {
			if d := time.Until(ts); d > 0 {
				return clampDuration(d, baseBackoff, DefaultMaxRetryWait)
			}
		}
	}
	if rlr := strings.TrimSpace(hdr.Get("RateLimit-Reset")); rlr != "" {
		if unixSec, err := strconv.ParseInt(rlr, 10, 64); err == nil && unixSec > 0 {
			if d := time.Until(time.Unix(unixSec, 0)); d > 0 {
				return clampDuration(d, baseBackoff, DefaultMaxRetryWait)
			}
		}
	}
	d := baseBackoff
	for i := 0; i < attempt; i++ {
		d *= 2
		if d >= DefaultMaxRetryWait {
			return DefaultMaxRetryWait
		}
	}
	return clampDuration(d, baseBackoff, DefaultMaxRetryWait)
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

// SleepWithContext sleeps for d or exits early when ctx is cancelled.
func SleepWithContext(ctx context.Context, d time.Duration) error {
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

// DoHTTPWithRetry executes buildReq with bounded retries and URL error sanitization.
func DoHTTPWithRetry(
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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBodyBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, nil, netguard.SanitizeURLError(readErr)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, body, nil
		}
		if attempt < maxRetries && IsRetryableCloudStatus(resp.StatusCode, resp.Status, body, proxmox) {
			wait := ParseCloudRetryDelay(resp.Header, attempt, baseBackoff)
			if sleepErr := SleepWithContext(ctx, wait); sleepErr != nil {
				return nil, nil, sleepErr
			}
			continue
		}
		return resp, body, nil
	}
}

// PollWithBackoff repeatedly invokes step until it returns done=true or an error.
func PollWithBackoff(ctx context.Context, initial, maxDelay time.Duration, step func() (done bool, err error)) error {
	if initial <= 0 {
		initial = DefaultPollInitial
	}
	if maxDelay <= 0 {
		maxDelay = DefaultPollMax
	}
	delay := initial
	for {
		done, err := step()
		if err != nil || done {
			return err
		}
		if err := SleepWithContext(ctx, delay); err != nil {
			return err
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
}

// SafeLabel normalizes a node name/ID into a safe alphanumeric-dash label capped at 32 bytes.
func SafeLabel(primary, fallback string) string {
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

// SanitizeBody strips secret from body and truncates to 256 characters.
func SanitizeBody(body []byte, secret string) string {
	var secrets []string
	if trimmed := strings.TrimSpace(secret); trimmed != "" {
		secrets = append(secrets, trimmed)
	}
	if secret != "" && secret != strings.TrimSpace(secret) {
		secrets = append(secrets, secret)
	}
	return SanitizeBodySecrets(body, secrets)
}

// SanitizeBodySecrets strips all secrets (longest-first) from body and truncates to 256 characters.
func SanitizeBodySecrets(body []byte, secrets []string) string {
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
