package hub

import (
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/netguard"
)

const (
	defaultResponseHeaderTimeout = 20 * time.Second
	defaultTLSHandshakeTimeout   = 15 * time.Second
)

func (c *NodeClient) buildDialOptions(pinnedTLSFP string, allowTOFU bool, observedPinFP *string, observedLeafFP *string) (*websocket.DialOptions, func(), error) {
	egressOpts := netguard.Options{AllowLoopback: true, AllowPrivate: true}

	if !strings.HasPrefix(c.wsURL, "wss://") {
		if !c.cfg.AllowInsecureWS {
			return nil, nil, errors.New("refusing insecure plaintext ws:// hub URL; use wss:// or explicitly set hub.allow_insecure_ws: true")
		}
		httpCli := netguard.NewClient(
			netguard.WithTimeout(0),
			netguard.WithResponseHeaderTimeout(defaultResponseHeaderTimeout),
			netguard.WithTLSHandshakeTimeout(defaultTLSHandshakeTimeout),
			netguard.WithDialTimeout(15*time.Second),
			netguard.WithEgressOptions(egressOpts),
		)
		opts := &websocket.DialOptions{
			HTTPClient: httpCli,
		}
		return opts, httpCli.CloseIdleConnections, nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	expectedHost := ""
	if parsedURL, pErr := url.Parse(c.wsURL); pErr == nil {
		expectedHost = parsedURL.Hostname()
	}
	captureLeaf := func(cs tls.ConnectionState) {
		if observedLeafFP != nil && len(cs.PeerCertificates) > 0 {
			*observedLeafFP = CertSHA256FromDER(cs.PeerCertificates[0].Raw)
		}
	}

	caFile := strings.TrimSpace(c.cfg.TLSCAFile)
	if caFile != "" {
		pemData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read tls ca file %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, nil, fmt.Errorf("no valid CA certificates found in %s", caFile)
		}
		tlsCfg.RootCAs = pool
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hub presented no TLS certificate")
			}
			captureLeaf(cs)
			if pinnedTLSFP != "" {
				verifyHost := expectedHost
				if verifyHost == "" {
					verifyHost = cs.ServerName
				}
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, verifyHost, time.Now().UTC())
				if err != nil {
					return err
				}
				if observedPinFP != nil {
					*observedPinFP = matchedFP
				}
			}
			return nil
		}
	} else if pinnedTLSFP != "" || allowTOFU {
		// Explicit TLS pinning (--tls-fp / persisted hub_tls_fp) OR explicit AllowTOFU opt-in:
		// NEVER fall back from WebPKI to self-signed TOFU unless AllowTOFU was explicitly opted in.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- verified via VerifyConnection CA/leaf SHA-256 pinning (with hostname + EKU) or explicit AllowTOFU + TLS-bound Ed25519 MsgHelloAck
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hub presented no TLS certificate")
			}
			now := time.Now().UTC()
			verifyHost := expectedHost
			if verifyHost == "" {
				verifyHost = cs.ServerName
			}
			captureLeaf(cs)
			if pinnedTLSFP != "" {
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, verifyHost, now)
				if err != nil {
					return err
				}
				if observedPinFP != nil {
					*observedPinFP = matchedFP
				}
				return nil
			}
			// Explicit AllowTOFU path: prefer WebPKI verification against system roots without
			// persisting a pin that could lock out Let's Encrypt renewals.
			if verifyHost != "" && verifyAgainstSystemRoots(cs.PeerCertificates, verifyHost, c.systemRoots, now) {
				if observedPinFP != nil {
					*observedPinFP = ""
				}
				return nil
			}
			// Explicit AllowTOFU self-signed / Hub Auto-TLS enrollment:
			// Prefer pinning the Hub Root CA when a valid chain is presented so future 365-day
			// leaf rotations under the same 10-year CA reconnect seamlessly.
			if _, ca, ok := verifyPresentedChainCA(cs.PeerCertificates, now); ok {
				if observedPinFP != nil {
					*observedPinFP = CertSHA256FromDER(ca.Raw)
				}
				return nil
			}
			leaf := cs.PeerCertificates[0]
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return fmt.Errorf("hub TLS certificate expired or not yet valid (not_before=%s not_after=%s)",
					leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			if observedPinFP != nil {
				*observedPinFP = CertSHA256FromDER(leaf.Raw)
			}
			return nil
		}
	} else {
		// Standard WebPKI verification (fail closed on self-signed / untrusted certs!).
		// VerifyConnection runs AFTER Go's standard x509 chain & hostname verification succeeds.
		if c.systemRoots != nil {
			tlsCfg.RootCAs = c.systemRoots
		}
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			captureLeaf(cs)
			return nil
		}
	}

	httpCli := netguard.NewClient(
		netguard.WithTimeout(0),
		netguard.WithTLSConfig(tlsCfg),
		netguard.WithResponseHeaderTimeout(defaultResponseHeaderTimeout),
		netguard.WithTLSHandshakeTimeout(defaultTLSHandshakeTimeout),
		netguard.WithDialTimeout(15*time.Second),
		netguard.WithEgressOptions(egressOpts),
	)
	opts := &websocket.DialOptions{
		HTTPClient: httpCli,
	}
	return opts, httpCli.CloseIdleConnections, nil
}

// verifyPresentedChainCA checks whether peer certs contain a valid chain where
// leaf is within its validity window, ca is a valid CA within its validity window, and leaf's
// signature cryptographically verifies under ca (directly or via intermediates).
func verifyPresentedChainCA(certs []*x509.Certificate, now time.Time) (leaf, ca *x509.Certificate, ok bool) {
	if len(certs) < 2 {
		return nil, nil, false
	}
	leaf = certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, false
	}
	// Prefer a root/CA cert in certs[1:] that verifies the full chain (including multi-hop intermediates).
	for i := len(certs) - 1; i >= 1; i-- {
		cand := certs[i]
		if !cand.IsCA || !cand.BasicConstraintsValid {
			continue
		}
		if cand.KeyUsage != 0 && cand.KeyUsage&x509.KeyUsageCertSign == 0 {
			continue
		}
		if now.Before(cand.NotBefore) || now.After(cand.NotAfter) {
			continue
		}
		roots := x509.NewCertPool()
		roots.AddCert(cand)
		inters := x509.NewCertPool()
		for j := 1; j < len(certs); j++ {
			if j != i {
				inters.AddCert(certs[j])
			}
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inters,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			return leaf, cand, true
		}
	}
	return nil, nil, false
}

func leafAllowsServerAuth(leaf *x509.Certificate) bool {
	if len(leaf.ExtKeyUsage) == 0 {
		return true
	}
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// verifyPinnedChain accepts a presented TLS chain if EITHER:
//  1. Any CA/intermediate certificate in certs[1:] has a SHA-256 fingerprint matching pinnedFP
//     and leaf cryptographically verifies to that pinned CA (multi-hop supported) with valid
//     NotBefore/NotAfter, hostname SAN match, and ExtKeyUsageServerAuth, OR
//  2. The leaf certificate itself matches pinnedFP with valid NotBefore/NotAfter, hostname SAN
//     match, and ExtKeyUsageServerAuth.
//
// Any MITM certificate signed by a rogue CA or failing hostname/EKU checks is rejected.
func verifyPinnedChain(certs []*x509.Certificate, pinnedFP, serverName string, now time.Time) (string, error) {
	if len(certs) == 0 {
		return "", errors.New("hub presented no TLS certificate")
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "", fmt.Errorf("hub TLS leaf certificate expired or not yet valid (not_before=%s not_after=%s)",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	// 1. Check multi-hop CA/intermediate pin match.
	for i := 1; i < len(certs); i++ {
		cand := certs[i]
		candFP := CertSHA256FromDER(cand.Raw)
		if subtle.ConstantTimeCompare([]byte(candFP), []byte(pinnedFP)) != 1 {
			continue
		}
		roots := x509.NewCertPool()
		roots.AddCert(cand)
		inters := x509.NewCertPool()
		for j := 1; j < len(certs); j++ {
			if j != i {
				inters.AddCert(certs[j])
			}
		}
		opts := x509.VerifyOptions{
			DNSName:       serverName,
			Roots:         roots,
			Intermediates: inters,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := leaf.Verify(opts); err != nil {
			return "", fmt.Errorf("hub TLS certificate fingerprint mismatch (pinned CA chain verification failed: %w)", err)
		}
		return candFP, nil
	}

	// 2. Check direct leaf certificate pin match (with hostname + EKU ServerAuth enforcement).
	leafFP := CertSHA256FromDER(leaf.Raw)
	if subtle.ConstantTimeCompare([]byte(leafFP), []byte(pinnedFP)) == 1 {
		if !leafAllowsServerAuth(leaf) {
			return "", errors.New("hub TLS pinned leaf certificate missing ServerAuth extended key usage")
		}
		if serverName != "" {
			if err := leaf.VerifyHostname(serverName); err != nil {
				return "", fmt.Errorf("hub TLS pinned leaf hostname mismatch for %q: %w", serverName, err)
			}
		}
		return leafFP, nil
	}

	gotFP := leafFP
	if _, ca, ok := verifyPresentedChainCA(certs, now); ok {
		gotFP = CertSHA256FromDER(ca.Raw)
	}
	return "", fmt.Errorf("hub TLS certificate fingerprint mismatch: pinned=%s, got=%s", pinnedFP, gotFP)
}

func verifyAgainstSystemRoots(certs []*x509.Certificate, serverName string, roots *x509.CertPool, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	opts := x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: inters,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := certs[0].Verify(opts)
	return err == nil
}

func tlsChannelBinding(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	ekm, err := cs.ExportKeyingMaterial("EXPORTER-vigil-hub-channel-v1", nil, 32)
	if err != nil || len(ekm) == 0 {
		return ""
	}
	return "ekm:" + fmt.Sprintf("%x", ekm)
}

// selectHelloTLSBinding determines the TLS channel binding token to include in MsgHello and
// verify in MsgHelloAck based on the Hub's MsgChallenge.
//
//   - Direct TLS Hub (TLSBindingRequired == true): client MUST bind observedBinding (fail closed
//     if observedBinding is empty, defeating TLS-stripping downgrades).
//   - Reverse-proxy TLS termination (Hub explicitly sets TLSBindingDisabled == true because
//     r.TLS == nil behind nginx/Caddy/ALB): client skips TLS channel binding so WebPKI/CA/pinned
//     wss:// proxies work cleanly without signature mismatch, while refusing unauthenticated
//     self-signed AllowTOFU downgrades.
//   - Pre-v0.4.2 Hub (neither field set): preserves backward-compatible behavior by binding
//     observedBinding whenever TLS was negotiated.
func selectHelloTLSBinding(observedBinding string, challengeRaw json.RawMessage, ch ChallengePayload, unpinnedSelfSignedTOFU bool) (string, error) {
	if ch.TLSBindingRequired {
		if observedBinding == "" {
			return "", errors.New("hub requires TLS channel binding but connection has no TLS state")
		}
		return observedBinding, nil
	}

	explicitlyDisabled := ch.TLSBindingDisabled
	if !explicitlyDisabled && len(challengeRaw) > 0 {
		var explicit struct {
			TLSBindingRequired *bool `json:"tls_binding_required"`
		}
		if json.Unmarshal(challengeRaw, &explicit) == nil && explicit.TLSBindingRequired != nil && !*explicit.TLSBindingRequired {
			explicitlyDisabled = true
		}
	}
	if !explicitlyDisabled {
		// Older Hub that does not emit tls_binding_required/tls_binding_disabled: preserve legacy behavior.
		return observedBinding, nil
	}
	// Hub explicitly disabled TLS channel binding (plaintext WS or TLS-terminating reverse proxy).
	if observedBinding != "" && unpinnedSelfSignedTOFU {
		return "", errors.New("refusing unpinned self-signed TLS TOFU when hub disabled TLS channel binding")
	}
	return "", nil
}
