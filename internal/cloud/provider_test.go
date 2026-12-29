package cloud

import (
	"context"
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/cloud/internal/common"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

func TestNoopController(t *testing.T) {
	c := New(config.CloudConfig{})
	if c.ProviderName() != "none" {
		t.Fatalf("ProviderName() = %q, want none", c.ProviderName())
	}
	node := core.NodeInfo{ID: "n1", Name: "node-1"}
	ctx := context.Background()
	if !errors.Is(c.FirewallLock(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from FirewallLock")
	}
	if _, err := c.Snapshot(ctx, node); !errors.Is(err, ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Snapshot")
	}
	if !errors.Is(c.PowerOff(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from PowerOff")
	}
	if !errors.Is(c.Suspend(ctx, node), ErrNotConfigured) {
		t.Fatal("expected ErrNotConfigured from Suspend")
	}
}

func TestProviderFactoryAndTLSValidation(t *testing.T) {
	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "12345"}

	if c := New(config.CloudConfig{Provider: "noop"}); c.ProviderName() != "none" {
		t.Fatalf("noop ProviderName() = %q, want none", c.ProviderName())
	}

	unknown := New(config.CloudConfig{Provider: "aws"})
	if !errors.Is(unknown.PowerOff(ctx, node), ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured for unsupported provider, got %v", unknown.PowerOff(ctx, node))
	}

	badCA := New(config.CloudConfig{
		Provider:  "hetzner",
		APIToken:  "tok",
		TLSCAFile: "/nonexistent/ca.pem",
	})
	if err := badCA.PowerOff(ctx, node); err == nil || !strings.Contains(err.Error(), "TLS configuration failed") {
		t.Fatalf("expected TLS configuration failure for missing CA file, got %v", err)
	}

	badFP := New(config.CloudConfig{
		Provider:  "proxmox",
		APIToken:  "root@pam!t=s",
		Endpoint:  "https://127.0.0.1:8006",
		TLSCertFP: "not-hex",
	})
	if err := badFP.PowerOff(ctx, node); err == nil || !strings.Contains(err.Error(), "TLS configuration failed") {
		t.Fatalf("expected TLS configuration failure for bad cert pin, got %v", err)
	}

	// Verify factory wires each provider subpackage cleanly.
	hz := New(config.CloudConfig{Provider: "hetzner"})
	if hz.ProviderName() != "hetzner" {
		t.Fatalf("hetzner ProviderName() = %q", hz.ProviderName())
	}
	if _, ok := hz.(core.CloudUnlocker); !ok {
		t.Fatal("hetzner controller must implement core.CloudUnlocker")
	}
	if err := hz.Suspend(ctx, node); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("hetzner Suspend err = %v, want ErrUnsupported", err)
	}

	px := New(config.CloudConfig{Provider: "proxmox"})
	if px.ProviderName() != "proxmox" {
		t.Fatalf("proxmox ProviderName() = %q", px.ProviderName())
	}
	if _, ok := px.(core.CloudUnlocker); !ok {
		t.Fatal("proxmox controller must implement core.CloudUnlocker")
	}

	wh := New(config.CloudConfig{Provider: "webhook"})
	if wh.ProviderName() != "webhook" {
		t.Fatalf("webhook ProviderName() = %q", wh.ProviderName())
	}
}

func TestCloudControllerBlocksMetadataSSRF(t *testing.T) {
	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "12345"}

	blockedURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[fe80::1]/",
		"http://0.0.0.0/",
		"http://[64:ff9b:1::1]/",
		"http://[2002::1]/",
	}

	for _, u := range blockedURLs {
		wh := New(config.CloudConfig{Provider: "webhook", WebhookURL: u})
		if err := wh.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("webhook(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}

		hz := NewWithClient(config.CloudConfig{Provider: "hetzner", APIToken: "tok", Endpoint: u}, &http.Client{})
		if err := hz.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("hetzner(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}

		px := New(config.CloudConfig{Provider: "proxmox", APIToken: "root@pam!t=secret", Endpoint: u, InstanceID: "pve1/100"})
		if err := px.PowerOff(ctx, core.NodeInfo{ID: "n1", Name: "node-1", CloudInstanceID: "pve1/100"}); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("proxmox(%s): expected netguard.ErrBlockedIP, got: %v", u, err)
		}
	}
}

func TestNewSafeHTTPTransportClearsProxy(t *testing.T) {
	if tr := common.NewSafeHTTPTransport(nil); tr.Proxy != nil {
		t.Fatal("expected NewSafeHTTPTransport(nil).Proxy to be nil")
	}
	baseWithProxy := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if tr := common.NewSafeHTTPTransport(baseWithProxy); tr.Proxy != nil {
		t.Fatal("expected NewSafeHTTPTransport(baseWithProxy).Proxy to be nil")
	}

	// Verify HTTP_PROXY / HTTPS_PROXY cannot bypass safeEgressDialContext IMDS/SSRF guard.
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-imds-secret"))
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	client := common.EnsureSafeHTTPClient(nil)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected IMDS request to be blocked even with HTTP_PROXY set")
	}
	if !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected netguard.ErrBlockedIP error, got: %v", err)
	}
	if hits := proxyHits.Load(); hits != 0 {
		t.Fatalf("HTTP_PROXY bypassed safeEgressDialContext: proxy received %d hits", hits)
	}
}

func TestIsBlockedEgressIPOracleAndNAT64(t *testing.T) {
	blocked := []string{
		"192.0.0.192",
		"::ffff:192.0.0.192",
		"64:ff9b::1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b::c000:c0",
		"64:ff9b:1::1",
		"169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"fe80::1",
		"0.0.0.0",
		"224.0.0.1",
		"2002::1",
		"2001::1",
		"fec0::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if reason, ok := common.IsBlockedEgressIP(addr); !ok {
			t.Errorf("IsBlockedEgressIP(%s) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("IsBlockedEgressIP(%s) returned empty reason", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"192.0.0.193",
		"127.0.0.1",
		"10.0.0.5",
		"2001:db8::1",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if reason, ok := common.IsBlockedEgressIP(addr); ok {
			t.Errorf("IsBlockedEgressIP(%s) unexpectedly blocked (%s)", raw, reason)
		}
	}
}

func TestEnsureSafeHTTPClientAlwaysBlocksRedirectsAndWrapsDefaultTransport(t *testing.T) {
	ctx := context.Background()
	node := core.NodeInfo{ID: "n1", Name: "edge-1", CloudInstanceID: "12345"}

	// 1. Passing http.DefaultTransport (which has non-nil DialContext) or a clone of it
	// must NOT bypass egress SSRF blocking, and must NOT mutate global http.DefaultTransport.
	defTr, ok := http.DefaultTransport.(*http.Transport)
	if !ok || defTr == nil {
		t.Fatal("expected http.DefaultTransport to be *http.Transport")
	}
	origDefaultProxy := defTr.Proxy

	clonedWithTLS := defTr.Clone()
	clonedWithTLS.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}

	customClients := []struct {
		name   string
		client *http.Client
	}{
		{
			name:   "default_transport",
			client: &http.Client{Transport: http.DefaultTransport, Timeout: 5 * time.Second},
		},
		{
			name:   "cloned_default_transport",
			client: &http.Client{Transport: clonedWithTLS, Timeout: 5 * time.Second},
		},
	}

	ssrfTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
	}

	for _, tc := range customClients {
		for _, target := range ssrfTargets {
			wh := NewWithClient(config.CloudConfig{
				Provider:   "webhook",
				WebhookURL: target,
			}, tc.client)
			err := wh.PowerOff(ctx, node)
			if !errors.Is(err, netguard.ErrBlockedIP) {
				t.Fatalf("%s targeting %s: expected netguard.ErrBlockedIP, got: %v", tc.name, target, err)
			}
		}
	}

	// Ensure http.DefaultTransport itself was cloned, not mutated in-place.
	if (origDefaultProxy == nil) != (defTr.Proxy == nil) {
		t.Fatal("ensureSafeHTTPClient mutated global http.DefaultTransport.Proxy")
	}
	// Ensure custom TLSClientConfig on cloned transport was preserved.
	safeCloned := common.EnsureSafeHTTPClient(&http.Client{Transport: clonedWithTLS})
	safeTr, ok := safeCloned.Transport.(*http.Transport)
	if !ok || safeTr.TLSClientConfig == nil || safeTr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected cloned transport TLSClientConfig to be preserved")
	}

	// 2. Passing a custom Transport with a custom DialContext must still block SSRF targets
	// while invoking the custom DialContext for allowed targets.
	var customDialCalls atomic.Int32
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	customTr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			customDialCalls.Add(1)
			return baseDialer.DialContext(dctx, network, addr)
		},
	}
	whBlocked := NewWithClient(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: "http://192.0.0.192/opc/v2/instance/",
	}, &http.Client{Transport: customTr})
	if err := whBlocked.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("custom DialContext targeting Oracle IMDS: expected netguard.ErrBlockedIP, got %v", err)
	}
	if calls := customDialCalls.Load(); calls != 0 {
		t.Fatalf("custom DialContext should not have been called for blocked IP, got %d calls", calls)
	}

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer okSrv.Close()

	whAllowed := NewWithClient(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: okSrv.URL,
	}, &http.Client{Transport: customTr})
	if err := whAllowed.PowerOff(ctx, node); err != nil {
		t.Fatalf("custom DialContext targeting allowed server failed: %v", err)
	}
	if calls := customDialCalls.Load(); calls == 0 {
		t.Fatal("expected custom DialContext to be invoked for allowed target")
	}

	// 3. Redirects MUST ALWAYS be refused even when caller supplies a custom client
	// with a permissive CheckRedirect.
	var redirectTargetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer targetSrv.Close()

	redirectorSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/secret", http.StatusFound)
	}))
	defer redirectorSrv.Close()

	permissiveClient := &http.Client{
		Transport: http.DefaultTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return nil // attempts to allow redirects
		},
	}
	whRedirect := NewWithClient(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: redirectorSrv.URL + "/hook",
	}, permissiveClient)
	err := whRedirect.PowerOff(ctx, node)
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 error without following redirect, got: %v", err)
	}
	if hits := redirectTargetHits.Load(); hits != 0 {
		t.Fatalf("redirect target received %d hits, want 0 (redirects must be blocked)", hits)
	}
}

func TestR10ZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
	blockedAddrs := []string{
		"fe80::1%eth0",
		"fe80::1",
		"192.0.0.192",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		if reason, blocked := common.IsBlockedEgressIP(addr); !blocked {
			t.Errorf("IsBlockedEgressIP(%q) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("IsBlockedEgressIP(%q) returned empty reason", raw)
		}
	}

	dialFn := common.SafeEgressDialFunc(nil)
	ctx := context.Background()
	for _, hostPort := range []string{
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		conn, err := dialFn(ctx, "tcp", hostPort)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, netguard.ErrBlockedIP) {
			t.Errorf("SafeEgressDialFunc(%q) = %v, want netguard.ErrBlockedIP", hostPort, err)
		}
	}

	node := core.NodeInfo{ID: "n-r10", Name: "node-r10", CloudInstanceID: "12345"}
	for _, targetURL := range []string{
		"http://[fe80::1%25eth0]/latest/meta-data/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
		"http://[64:ff9b:1::1]/latest/meta-data/",
	} {
		wh := New(config.CloudConfig{
			Provider:   "webhook",
			WebhookURL: targetURL,
		})
		if err := wh.PowerOff(ctx, node); !errors.Is(err, netguard.ErrBlockedIP) {
			t.Errorf("webhook PowerOff(%q) = %v, want netguard.ErrBlockedIP", targetURL, err)
		}
	}
}

func generateTestCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil && parentKey != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, key, der
}

func certSHA256FP(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestHigh1CloudPinOnlyTLSRejectsNonLeafAndInvalidDates(t *testing.T) {
	now := time.Now().UTC()
	victimCert, _, victimDER := generateTestCert(t, "victim-pve", false, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	attackerCert, attackerKey, attackerDER := generateTestCert(t, "attacker-mitm", false, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	expiredCert, _, expiredDER := generateTestCert(t, "expired-pve", false, nil, nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
	futureCert, _, futureDER := generateTestCert(t, "future-pve", false, nil, nil, now.Add(2*time.Hour), now.Add(24*time.Hour))

	victimFPBytes, err := common.ParseSHA256Fingerprint(certSHA256FP(victimDER))
	if err != nil {
		t.Fatalf("ParseSHA256Fingerprint: %v", err)
	}

	// Unit checks on VerifyCloudCertPin:
	// 1. [attackerLeaf, victimPinnedCert] MUST be rejected (non-leaf pin smuggling).
	if err := common.VerifyCloudCertPin([]*x509.Certificate{attackerCert, victimCert}, victimFPBytes, now); err == nil {
		t.Fatal("VerifyCloudCertPin accepted pinned cert at PeerCertificates[1] with attacker leaf!")
	}
	// 2. Expired leaf matching pin MUST be rejected.
	expiredFP, _ := common.ParseSHA256Fingerprint(certSHA256FP(expiredDER))
	if err := common.VerifyCloudCertPin([]*x509.Certificate{expiredCert}, expiredFP, now); err == nil {
		t.Fatal("VerifyCloudCertPin accepted expired leaf certificate")
	}
	// 3. Not-yet-valid leaf matching pin MUST be rejected.
	futureFP, _ := common.ParseSHA256Fingerprint(certSHA256FP(futureDER))
	if err := common.VerifyCloudCertPin([]*x509.Certificate{futureCert}, futureFP, now); err == nil {
		t.Fatal("VerifyCloudCertPin accepted not-yet-valid leaf certificate")
	}
	// 4. Valid leaf matching pin MUST succeed.
	if err := common.VerifyCloudCertPin([]*x509.Certificate{victimCert}, victimFPBytes, now); err != nil {
		t.Fatalf("VerifyCloudCertPin rejected valid pinned leaf: %v", err)
	}

	// Live TLS handshake test: MITM presents [attackerLeaf, victimPinnedCert] in pin-only mode.
	mitmSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	mitmSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{attackerDER, victimDER},
				PrivateKey:  attackerKey,
			},
		},
	}
	mitmSrv.StartTLS()
	defer mitmSrv.Close()

	ctrlMITM := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: mitmSrv.URL,
		TLSCertFP:  certSHA256FP(victimDER),
	})
	if err := ctrlMITM.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("pin-only mode failed to reject MITM chain [attackerLeaf, victimCert]: got %v", err)
	}

	// CA + optional leaf pin mode: verify normal RootCAs validation AND strict leaf pin.
	caCert, caKey, caDER := generateTestCert(t, "test-ca", true, nil, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	_, leafKey, leafDER := generateTestCert(t, "ca-leaf", false, caCert, caKey, now.Add(-time.Hour), now.Add(24*time.Hour))

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	caSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	caSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{leafDER, caDER},
				PrivateKey:  leafKey,
			},
		},
	}
	caSrv.StartTLS()
	defer caSrv.Close()

	// CA + matching leaf pin succeeds.
	ctrlCAAndLeaf := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: caSrv.URL,
		TLSCAFile:  caFile,
		TLSCertFP:  certSHA256FP(leafDER),
	})
	if err := ctrlCAAndLeaf.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err != nil {
		t.Fatalf("CA + matching leaf pin failed: %v", err)
	}

	// CA + non-leaf (CA) fingerprint MUST fail because pin checks leaf strictly.
	ctrlCAWithCAPin := New(config.CloudConfig{
		Provider:   "webhook",
		WebhookURL: caSrv.URL,
		TLSCAFile:  caFile,
		TLSCertFP:  certSHA256FP(caDER),
	})
	if err := ctrlCAWithCAPin.PowerOff(context.Background(), core.NodeInfo{ID: "n1"}); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("CA + non-leaf CA pin should fail leaf pin check, got: %v", err)
	}
}

func TestEnsureSafeHTTPClientWithConfigNetguardDefaults(t *testing.T) {
	c, err := common.EnsureSafeHTTPClientWithConfig(nil, config.CloudConfig{HTTPTimeoutSec: 45}, 10*time.Second)
	if err != nil {
		t.Fatalf("EnsureSafeHTTPClientWithConfig(nil): %v", err)
	}
	if c.Timeout != 45*time.Second {
		t.Fatalf("Timeout = %v, want 45s", c.Timeout)
	}
	if c.CheckRedirect == nil {
		t.Fatal("expected CheckRedirect to be set")
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Proxy to be nil")
	}
	if tr.ResponseHeaderTimeout != 0 {
		t.Fatalf("ResponseHeaderTimeout = %v, want 0", tr.ResponseHeaderTimeout)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion >= TLS 1.2, got %+v", tr.TLSClientConfig)
	}
}
