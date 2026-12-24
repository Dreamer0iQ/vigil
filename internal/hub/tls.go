package hub

import (
	"bytes"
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
	"sync"
	"time"
)

const (
	autoTLSReuseThreshold   = 30 * 24 * time.Hour
	autoTLSValidity         = 365 * 24 * time.Hour
	autoTLSCALifetime       = 10 * 365 * 24 * time.Hour
	autoTLSCAReuseThreshold = 30 * 24 * time.Hour
)

// EnsureAutoTLS generates or reuses a 10-year ECDSA P-256 Hub Root CA (ca.crt / ca.key)
// and a 365-day CA-signed server leaf certificate (tls.crt / tls.key) covering extraHosts
// (plus hostname, localhost, 127.0.0.1, ::1).
//
// tls.crt is written as the full PEM chain [leaf PEM, ca PEM] so the TLS handshake sends
// both leaf and CA. Private key permissions are enforced at 0600.
// Returns (certPath, keyPath, caFingerprint, err) where caFingerprint is the 10-year CA's
// canonical "SHA256:<hex>" fingerprint so nodes pin the CA and survive leaf rotations.
func EnsureAutoTLS(tlsDir string, extraHosts []string) (certPath, keyPath, fingerprint string, err error) {
	dir := strings.TrimSpace(tlsDir)
	if dir == "" {
		return "", "", "", errors.New("tls directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", fmt.Errorf("create tls dir %s: %w", dir, err)
	}

	caCertPath := filepath.Join(dir, "ca.crt")
	caKeyPath := filepath.Join(dir, "ca.key")
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")

	now := time.Now().UTC()
	caCert, caPriv, caPEM, err := ensureAutoTLSCA(caCertPath, caKeyPath, now)
	if err != nil {
		return "", "", "", err
	}
	caFP := CertSHA256FromDER(caCert.Raw)

	// Reuse an existing valid CA-signed leaf chain if it still has >30 days remaining
	// and covers all requested SANs.
	if tryLoadValidAutoTLSLeaf(certPath, keyPath, caCert, extraHosts, now) {
		_ = os.Chmod(keyPath, 0o600)
		return certPath, keyPath, caFP, nil
	}

	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", fmt.Errorf("generate leaf ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", "", fmt.Errorf("generate leaf serial number: %w", err)
	}

	dnsNames, ipAddrs, cn := collectSANs(extraHosts)
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Vigil Auto-TLS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(autoTLSValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, &tmpl, caCert, &leafPriv.PublicKey, caPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("create CA-signed server certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafPriv)
	if err != nil {
		return "", "", "", fmt.Errorf("marshal tls private key: %w", err)
	}

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM := make([]byte, 0, len(leafPEM)+len(caPEM))
	chainPEM = append(chainPEM, leafPEM...)
	chainPEM = append(chainPEM, caPEM...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", "", "", fmt.Errorf("write tls key %s: %w", keyPath, err)
	}
	if err := writeFileAtomic(certPath, chainPEM, 0o644); err != nil {
		return "", "", "", fmt.Errorf("write tls cert %s: %w", certPath, err)
	}

	return certPath, keyPath, caFP, nil
}

// EnsureSelfSignedTLS is a backward-compatible alias for EnsureAutoTLS.
func EnsureSelfSignedTLS(dir string, hosts []string) (certPath, keyPath string, fp string, err error) {
	return EnsureAutoTLS(dir, hosts)
}

func ensureAutoTLSCA(caCertPath, caKeyPath string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if caCert, caPriv, caPEM, ok := tryLoadValidCA(caCertPath, caKeyPath, now); ok {
		_ = os.Chmod(caKeyPath, 0o600)
		return caCert, caPriv, caPEM, nil
	}

	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca ecdsa key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca serial number: %w", err)
	}

	caTmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Vigil Hub Root CA",
			Organization: []string{"Vigil Auto-TLS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(autoTLSCALifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, &caTmpl, &caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create hub root CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse hub root CA certificate: %w", err)
	}

	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caPriv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal hub root CA private key: %w", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caKeyDER})

	if err := writeFileAtomic(caKeyPath, caKeyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write hub root CA key %s: %w", caKeyPath, err)
	}
	if err := writeFileAtomic(caCertPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write hub root CA cert %s: %w", caCertPath, err)
	}

	return caCert, caPriv, caPEM, nil
}

func tryLoadValidCA(caCertPath, caKeyPath string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, bool) {
	pair, err := tls.LoadX509KeyPair(caCertPath, caKeyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, nil, nil, false
	}
	caPriv, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, nil, false
	}
	caCert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, nil, false
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid || caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, false
	}
	if now.Before(caCert.NotBefore) || caCert.NotAfter.Sub(now) <= autoTLSCAReuseThreshold {
		return nil, nil, nil, false
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	return caCert, caPriv, caPEM, true
}

func tryLoadValidAutoTLSLeaf(certPath, keyPath string, caCert *x509.Certificate, extraHosts []string, now time.Time) bool {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) < 2 {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false
	}
	if leaf.IsCA || now.Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) <= autoTLSReuseThreshold {
		return false
	}
	if err := leaf.CheckSignatureFrom(caCert); err != nil {
		return false
	}
	if !bytes.Equal(pair.Certificate[1], caCert.Raw) {
		return false
	}
	if !leafCoversSANs(leaf, extraHosts) {
		return false
	}
	return true
}

func leafCoversSANs(leaf *x509.Certificate, extraHosts []string) bool {
	if leaf == nil {
		return false
	}
	wantDNS, wantIPs, _ := collectSANs(extraHosts)
	haveDNS := make(map[string]struct{}, len(leaf.DNSNames))
	for _, d := range leaf.DNSNames {
		haveDNS[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
	}
	for _, d := range wantDNS {
		if _, ok := haveDNS[strings.ToLower(strings.TrimSpace(d))]; !ok {
			return false
		}
	}
	for _, ip := range wantIPs {
		matched := false
		for _, have := range leaf.IPAddresses {
			if have.Equal(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

type fileStatSig struct {
	modTime time.Time
	size    int64
}

func statFileSig(path string) (fileStatSig, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStatSig{}, err
	}
	return fileStatSig{modTime: fi.ModTime(), size: fi.Size()}, nil
}

type tlsCertReloader struct {
	mu         sync.RWMutex
	autoTLS    bool
	tlsDir     string
	extraHosts []string
	certPath   string
	keyPath    string
	cert       *tls.Certificate
	leaf       *x509.Certificate
	certStat   fileStatSig
	keyStat    fileStatSig
}

func (r *tlsCertReloader) loadCurrentLocked() (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(r.certPath, r.keyPath)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	if len(pair.Certificate) > 0 {
		if parsed, pErr := x509.ParseCertificate(pair.Certificate[0]); pErr == nil {
			leaf = parsed
			pair.Leaf = parsed
		}
	}
	cs, _ := statFileSig(r.certPath)
	ks, _ := statFileSig(r.keyPath)
	r.cert = &pair
	r.leaf = leaf
	r.certStat = cs
	r.keyStat = ks
	return r.cert, nil
}

func (r *tlsCertReloader) needsReload(now time.Time, cert *tls.Certificate, leaf *x509.Certificate, prevCertStat, prevKeyStat fileStatSig) bool {
	if cert == nil {
		return true
	}
	if r.autoTLS && leaf != nil {
		if now.Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) <= autoTLSReuseThreshold {
			return true
		}
	}
	cs, errC := statFileSig(r.certPath)
	ks, errK := statFileSig(r.keyPath)
	if errC == nil && cs != prevCertStat {
		return true
	}
	if errK == nil && ks != prevKeyStat {
		return true
	}
	return false
}

func (r *tlsCertReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	now := time.Now().UTC()

	r.mu.RLock()
	cert := r.cert
	leaf := r.leaf
	prevCertStat := r.certStat
	prevKeyStat := r.keyStat
	r.mu.RUnlock()

	if !r.needsReload(now, cert, leaf, prevCertStat, prevKeyStat) {
		return cert, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.needsReload(now, r.cert, r.leaf, r.certStat, r.keyStat) {
		return r.cert, nil
	}

	if r.autoTLS {
		if _, _, _, err := EnsureAutoTLS(r.tlsDir, r.extraHosts); err != nil {
			if r.cert != nil && (r.leaf == nil || now.Before(r.leaf.NotAfter)) {
				return r.cert, nil
			}
			return nil, fmt.Errorf("auto-TLS rotate/reload: %w", err)
		}
	}

	reloaded, err := r.loadCurrentLocked()
	if err != nil {
		if r.cert != nil && (r.leaf == nil || now.Before(r.leaf.NotAfter)) {
			return r.cert, nil
		}
		return nil, err
	}
	return reloaded, nil
}

// NewAutoTLSServerConfig prepares a CA-backed Auto-TLS certificate chain in tlsDir and returns
// a *tls.Config (MinVersion TLS 1.2) whose GetCertificate callback automatically hot-reloads
// or rotates the 365-day leaf cert when <30 days remain or when files change on disk while
// keeping the same 10-year Hub Root CA.
func NewAutoTLSServerConfig(tlsDir string, extraHosts []string) (tlsCfg *tls.Config, caFingerprint string, certPath string, err error) {
	certPath, keyPath, caFingerprint, err := EnsureAutoTLS(tlsDir, extraHosts)
	if err != nil {
		return nil, "", "", err
	}
	hostsCopy := make([]string, len(extraHosts))
	copy(hostsCopy, extraHosts)
	reloader := &tlsCertReloader{
		autoTLS:    true,
		tlsDir:     strings.TrimSpace(tlsDir),
		extraHosts: hostsCopy,
		certPath:   certPath,
		keyPath:    keyPath,
	}
	if _, err := reloader.loadCurrentLocked(); err != nil {
		return nil, "", "", fmt.Errorf("load auto-TLS keypair: %w", err)
	}
	tlsCfg = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.getCertificate,
	}
	return tlsCfg, caFingerprint, certPath, nil
}

// NewStaticTLSServerConfig loads a custom/Let's Encrypt TLS certificate and key and returns
// a *tls.Config (MinVersion TLS 1.2) whose GetCertificate callback automatically hot-reloads
// the keypair whenever certPath or keyPath changes on disk.
func NewStaticTLSServerConfig(certPath, keyPath string) (*tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" || keyPath == "" {
		return nil, errors.New("both TLS cert path and key path are required")
	}
	reloader := &tlsCertReloader{
		autoTLS:  false,
		certPath: certPath,
		keyPath:  keyPath,
	}
	if _, err := reloader.loadCurrentLocked(); err != nil {
		return nil, fmt.Errorf("load static TLS keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.getCertificate,
	}, nil
}

// CertSHA256Fingerprint computes the "SHA256:<hex>" fingerprint of the first X.509 certificate
// stored in PEM format at certPath.
func CertSHA256Fingerprint(certPath string) (string, error) {
	data, err := os.ReadFile(strings.TrimSpace(certPath))
	if err != nil {
		return "", fmt.Errorf("read tls cert %s: %w", certPath, err)
	}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("parse tls cert %s: %w", certPath, err)
		}
		return CertSHA256FromDER(cert.Raw), nil
	}
	return "", fmt.Errorf("no CERTIFICATE PEM block found in %s", certPath)
}

// CertSHA256FromDER returns the canonical "SHA256:<lowercase-hex>" fingerprint of a DER-encoded X.509 certificate.
func CertSHA256FromDER(der []byte) string {
	sum := sha256.Sum256(der)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// NormalizeCertFingerprint validates and canonicalizes a TLS certificate SHA-256 fingerprint
// (accepting either "SHA256:<64-hex>" or raw "<64-hex>") into "SHA256:<lowercase-64-hex>".
func NormalizeCertFingerprint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	lower := strings.ToLower(s)
	lower = strings.TrimPrefix(lower, "sha256:")
	lower = strings.ReplaceAll(lower, ":", "")
	if len(lower) != 64 {
		return "", fmt.Errorf("invalid TLS certificate SHA-256 fingerprint length (%d hex chars, want 64)", len(lower))
	}
	if _, err := hex.DecodeString(lower); err != nil {
		return "", fmt.Errorf("invalid TLS certificate SHA-256 fingerprint: %w", err)
	}
	return "SHA256:" + lower, nil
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
