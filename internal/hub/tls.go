package hub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	autoTLSReuseThreshold = 30 * 24 * time.Hour
	autoTLSValidity       = 365 * 24 * time.Hour
)

// EnsureSelfSignedTLS loads an existing self-signed TLS certificate/key pair from dir
// (tls.crt / tls.key) if it is valid and has more than 30 days remaining, or generates
// a fresh ECDSA P-256 self-signed certificate covering hosts (plus localhost/127.0.0.1/::1).
// Private key permissions are enforced at 0600. Returns (certPath, keyPath, "SHA256:<hex>", err).
func EnsureSelfSignedTLS(dir string, hosts []string) (certPath, keyPath string, fp string, err error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", "", "", errors.New("tls directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", fmt.Errorf("create tls dir %s: %w", dir, err)
	}

	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")

	// Reuse an existing valid keypair if it still has >30 days remaining.
	if existingFP, ok := tryLoadValidTLS(certPath, keyPath, time.Now().UTC()); ok {
		_ = os.Chmod(keyPath, 0o600)
		return certPath, keyPath, existingFP, nil
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("generate ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", "", fmt.Errorf("generate serial number: %w", err)
	}

	dnsNames, ipAddrs, cn := collectSANs(hosts)
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Vigil Self-Signed"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(autoTLSValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", "", fmt.Errorf("create self-signed certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal tls private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", "", "", fmt.Errorf("write tls key %s: %w", keyPath, err)
	}
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return "", "", "", fmt.Errorf("write tls cert %s: %w", certPath, err)
	}

	sum := sha256.Sum256(derBytes)
	fp = "SHA256:" + hex.EncodeToString(sum[:])
	return certPath, keyPath, fp, nil
}

func tryLoadValidTLS(certPath, keyPath string, now time.Time) (string, bool) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return "", false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", false
	}
	if now.Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) <= autoTLSReuseThreshold {
		return "", false
	}
	sum := sha256.Sum256(leaf.Raw)
	return "SHA256:" + hex.EncodeToString(sum[:]), true
}

func collectSANs(hosts []string) (dnsNames []string, ipAddrs []net.IP, cn string) {
	seenDNS := make(map[string]struct{})
	seenIP := make(map[string]struct{})

	addHost := func(raw string) {
		h := strings.TrimSpace(raw)
		if h == "" {
			return
		}
		// Strip port if host:port was supplied (e.g. "0.0.0.0:8443" or "hub.example.com:8443").
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		}
		h = strings.Trim(h, "[]")
		if h == "" || h == "0.0.0.0" || h == "::" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			key := ip.String()
			if _, ok := seenIP[key]; !ok {
				seenIP[key] = struct{}{}
				ipAddrs = append(ipAddrs, ip)
			}
			return
		}
		lower := strings.ToLower(h)
		if _, ok := seenDNS[lower]; !ok {
			seenDNS[lower] = struct{}{}
			dnsNames = append(dnsNames, lower)
			if cn == "" {
				cn = lower
			}
		}
	}

	for _, h := range hosts {
		addHost(h)
	}
	if hn, err := os.Hostname(); err == nil {
		addHost(hn)
	}
	addHost("localhost")
	addHost("127.0.0.1")
	addHost("::1")

	if cn == "" {
		cn = "vigil"
	}
	return dnsNames, ipAddrs, cn
}
