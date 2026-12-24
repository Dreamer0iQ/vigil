package cloud

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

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
		if reason, ok := isBlockedEgressIP(addr); !ok {
			t.Errorf("isBlockedEgressIP(%s) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("isBlockedEgressIP(%s) returned empty reason", raw)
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
		if reason, ok := isBlockedEgressIP(addr); ok {
			t.Errorf("isBlockedEgressIP(%s) unexpectedly blocked (%s)", raw, reason)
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
	safeCloned := ensureSafeHTTPClient(&http.Client{Transport: clonedWithTLS})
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
