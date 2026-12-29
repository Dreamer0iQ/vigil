package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestNewClientDefaultsAndOptions(t *testing.T) {
	// Default client explicitly disables ambient proxy env vars and enforces hardened timeouts + TLS 1.2.
	t.Setenv("HTTP_PROXY", "http://169.254.169.254:80")
	t.Setenv("HTTPS_PROXY", "http://169.254.169.254:80")

	c := NewClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("expected explicit Proxy == nil by default")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLSClientConfig.MinVersion == TLS 1.2, got %+v", tr.TLSClientConfig)
	}
	if c.Timeout != defaultClientTimeout {
		t.Fatalf("Timeout = %v, want %v", c.Timeout, defaultClientTimeout)
	}

	// Default client blocks loopback unless opted in.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	if resp, err := c.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatalf("expected default NewClient to block loopback target")
	} else if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}

	// WithEgressOptions(AllowLoopback) connects directly to loopback while still ignoring HTTP_PROXY.
	cLoop := NewClient(
		WithTimeout(3*time.Second),
		WithEgressOptions(Options{AllowLoopback: true}),
		WithDisableRedirects(),
	)
	resp, err := cLoop.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected loopback-allowed NewClient to ignore HTTP_PROXY and succeed, got %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Explicit opt-in to proxy works when requested.
	proxyCalled := false
	cProxy := NewClient(WithProxy(func(req *http.Request) (*url.URL, error) {
		proxyCalled = true
		return nil, nil
	}), WithEgressOptions(Options{AllowLoopback: true}))
	resp2, err := cProxy.Get(srv.URL)
	if err != nil {
		t.Fatalf("cProxy.Get: %v", err)
	}
	resp2.Body.Close()
	if !proxyCalled {
		t.Fatalf("expected explicit WithProxy callback to be invoked")
	}
}

func TestNewClientZeroTimeoutsPoolOptionsAndCustomDialContext(t *testing.T) {
	// WithTimeout(0) + WithResponseHeaderTimeout(0) leaves both at 0 for streaming/reasoning calls
	// while keeping Proxy == nil and bounded dial/TLS handshake timeouts.
	streamClient := NewClient(
		WithTimeout(0),
		WithResponseHeaderTimeout(0),
		WithIdleConnTimeout(45*time.Second),
		WithMaxIdleConnsPerHost(25),
		WithEgressOptions(Options{AllowLoopback: true}),
	)
	if streamClient.Timeout != 0 {
		t.Fatalf("streamClient.Timeout = %v, want 0", streamClient.Timeout)
	}
	tr, ok := streamClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", streamClient.Transport)
	}
	if tr.ResponseHeaderTimeout != 0 {
		t.Fatalf("Transport.ResponseHeaderTimeout = %v, want 0", tr.ResponseHeaderTimeout)
	}
	if tr.IdleConnTimeout != 45*time.Second {
		t.Fatalf("Transport.IdleConnTimeout = %v, want 45s", tr.IdleConnTimeout)
	}
	if tr.MaxIdleConnsPerHost != 25 {
		t.Fatalf("Transport.MaxIdleConnsPerHost = %d, want 25", tr.MaxIdleConnsPerHost)
	}
	if tr.TLSHandshakeTimeout != defaultTLSHandshakeTimeout {
		t.Fatalf("Transport.TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, defaultTLSHandshakeTimeout)
	}
	if tr.Proxy != nil {
		t.Fatalf("expected explicit Proxy == nil")
	}

	// Explicit WithIdleConnTimeout(0) disables idle timeout cleanly.
	zeroIdle := NewClient(WithIdleConnTimeout(0))
	if zeroIdle.Transport.(*http.Transport).IdleConnTimeout != 0 {
		t.Fatalf("expected IdleConnTimeout == 0, got %v", zeroIdle.Transport.(*http.Transport).IdleConnTimeout)
	}

	// WithDialContext installs a custom dialer (e.g. SSH tunnel) while keeping Proxy == nil.
	t.Setenv("HTTP_PROXY", "http://169.254.169.254:80")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tunneled-ok"))
	}))
	defer srv.Close()

	srvAddr := srv.Listener.Addr().String()
	var dialedAddr string
	tunnelClient := NewClient(
		WithTimeout(3*time.Second),
		WithResponseHeaderTimeout(0),
		WithDisableRedirects(),
		WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr = addr
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srvAddr)
		}),
	)
	resp, err := tunnelClient.Get("http://ssh-tunnel.internal:8080/health")
	if err != nil {
		t.Fatalf("tunnelClient.Get failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if dialedAddr != "ssh-tunnel.internal:8080" {
		t.Fatalf("custom DialContext addr = %q, want ssh-tunnel.internal:8080", dialedAddr)
	}
}

func TestNewLoopbackClientHardening(t *testing.T) {
	// Poison ambient proxy env vars: NewLoopbackClient MUST completely ignore them.
	t.Setenv("HTTP_PROXY", "http://169.254.169.254:80")
	t.Setenv("HTTPS_PROXY", "http://169.254.169.254:80")
	t.Setenv("ALL_PROXY", "socks5://169.254.169.254:1080")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("loopback-ok"))
	}))
	defer srv.Close()

	client := NewLoopbackClient(2*time.Second, false)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("expected explicit Proxy == nil on NewLoopbackClient")
	}
	if !tr.DisableKeepAlives {
		t.Fatalf("expected DisableKeepAlives == true on NewLoopbackClient")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("expected tlsInsecure=false respected")
	}

	// 1. Direct loopback request succeeds even with poisoned HTTP_PROXY.
	resp, err := client.Get(srv.URL + "/health")
	if err != nil {
		t.Fatalf("NewLoopbackClient loopback GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// 2. Redirects are NOT followed (returns 302 directly via http.ErrUseLastResponse).
	respRedir, err := client.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("NewLoopbackClient redirect GET failed: %v", err)
	}
	respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned without following redirect, got %d", respRedir.StatusCode)
	}

	// 3. Non-loopback literal IPs are blocked immediately by LoopbackDialContext.
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1:80/",
		"http://1.1.1.1:80/",
		"http://0.0.0.0:80/",
	} {
		if r, err := client.Get(badURL); err == nil {
			r.Body.Close()
			t.Fatalf("expected NewLoopbackClient to block %s", badURL)
		} else if !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("NewLoopbackClient(%s) err = %v, want ErrBlockedIP", badURL, err)
		}
	}

	// 4. DNS trick resolving a hostname to any non-loopback IP fails closed.
	var dialed []string
	dial := loopbackDialWithLookup(
		func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host == "evil-rebind.local" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		time.Second,
	)

	if conn, err := dial(context.Background(), "tcp", "evil-rebind.local:8080"); err == nil {
		_ = conn.Close()
		t.Fatalf("expected mixed loopback+metadata DNS response blocked")
	} else if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("dialFn must not be invoked when DNS resolves non-loopback IP, got %v", dialed)
	}

	// Valid loopback-only DNS resolution dials literal 127.0.0.1 directly.
	conn, err := dial(context.Background(), "tcp", "localhost:8080")
	if err != nil {
		t.Fatalf("expected pure loopback DNS resolution to succeed, got %v", err)
	}
	_ = conn.Close()
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:8080" {
		t.Fatalf("expected literal 127.0.0.1:8080 dialed, got %v", dialed)
	}

	// 5. tlsInsecure=true works for local self-signed TLS loopback server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer tlsSrv.Close()
	tlsClient := NewLoopbackClient(2*time.Second, true)
	respTLS, err := tlsClient.Get(tlsSrv.URL)
	if err != nil {
		t.Fatalf("NewLoopbackClient(tlsInsecure=true) failed: %v", err)
	}
	respTLS.Body.Close()
	if respTLS.StatusCode != http.StatusNoContent {
		t.Fatalf("TLS status = %d, want 204", respTLS.StatusCode)
	}
}
