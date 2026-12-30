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

func TestLocalInterfaceDialContextAndClientHardening(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://169.254.169.254:80")
	t.Setenv("HTTPS_PROXY", "http://169.254.169.254:80")
	t.Setenv("ALL_PROXY", "socks5://169.254.169.254:1080")

	// 1. Transport hardening invariants on NewLocalInterfaceClient.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("local-ok"))
	}))
	defer srv.Close()

	client := NewLocalInterfaceClient(2*time.Second, false)
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected explicit Proxy == nil on NewLocalInterfaceClient")
	}
	if !tr.DisableKeepAlives {
		t.Fatal("expected DisableKeepAlives == true on NewLocalInterfaceClient")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("unexpected TLSClientConfig: %+v", tr.TLSClientConfig)
	}

	// Loopback succeeds while ignoring poisoned HTTP_PROXY, and redirects are NOT followed.
	resp, err := client.Get(srv.URL + "/health")
	if err != nil {
		t.Fatalf("NewLocalInterfaceClient loopback GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	respRedir, err := client.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("NewLocalInterfaceClient redirect GET failed: %v", err)
	}
	respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned without following redirect, got %d", respRedir.StatusCode)
	}

	// 2. Deterministic hook testing via localInterfaceAddrsFn & localInterfaceDialWithHooks.
	fakeIfaces := func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("192.168.50.10"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("203.0.113.25"), Mask: net.CIDRMask(32, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
			// Even if link-local, multicast, unspecified, or metadata appear on an interface, they must be ignored.
			&net.IPNet{IP: net.ParseIP("169.254.169.254"), Mask: net.CIDRMask(16, 32)},
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("0.0.0.0"), Mask: net.CIDRMask(32, 32)},
			&net.IPNet{IP: net.ParseIP("224.0.0.1"), Mask: net.CIDRMask(32, 32)},
		}, nil
	}

	localInterfaceAddrsMu.Lock()
	origHook := localInterfaceAddrsFn
	localInterfaceAddrsFn = fakeIfaces
	localInterfaceAddrsMu.Unlock()
	defer func() {
		localInterfaceAddrsMu.Lock()
		localInterfaceAddrsFn = origHook
		localInterfaceAddrsMu.Unlock()
	}()

	var dialed []string
	var lookupCalls int
	dial := localInterfaceDialWithHooks(
		func(_ context.Context, _, host string) ([]netip.Addr, error) {
			lookupCalls++
			if host == "localhost" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("192.168.50.10")}, nil
		},
		nil, // exercise package-level localInterfaceAddrsFn hook
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		time.Second,
	)

	// Allowed: loopback, host local interface IPv4/IPv6 (including IPv4-mapped IPv6), and pure-loopback localhost.
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"[::1]:8080", "[::1]:8080"},
		{"[::ffff:127.0.0.1]:8080", "127.0.0.1:8080"},
		{"192.168.50.10:8080", "192.168.50.10:8080"},
		{"[::ffff:192.168.50.10]:8080", "192.168.50.10:8080"},
		{"203.0.113.25:443", "203.0.113.25:443"},
		{"[2001:db8::10]:8443", "[2001:db8::10]:8443"},
		{"localhost:9000", "127.0.0.1:9000"},
	} {
		dialed = nil
		conn, err := dial(context.Background(), "tcp", tc.target)
		if err != nil {
			t.Fatalf("expected %s permitted, got error: %v", tc.target, err)
		}
		_ = conn.Close()
		if len(dialed) != 1 || dialed[0] != tc.want {
			t.Fatalf("target %s dialed %v, want [%s]", tc.target, dialed, tc.want)
		}
	}

	// Blocked: external internet IPs, non-local LAN/private IPs, metadata/link-local/multicast/unspecified, non-localhost hostnames.
	lookupBefore := lookupCalls
	for _, bad := range []string{
		"1.1.1.1:80",
		"8.8.8.8:443",
		"203.0.113.99:80",    // same /24, not local interface IP
		"192.168.50.1:8080",  // same LAN subnet, not this host's IP
		"10.0.0.1:8080",      // private IP not on local interface
		"169.254.169.254:80", // cloud metadata (even when present in fakeIfaces!)
		"[::ffff:169.254.169.254]:80",
		"[fe80::1]:80",       // IPv6 link-local (even when present in fakeIfaces!)
		"0.0.0.0:80",         // unspecified
		"[::]:80",            // IPv6 unspecified
		"224.0.0.1:80",       // multicast
		"100.100.100.200:80", // Alibaba metadata
		"192.0.0.192:80",     // Oracle metadata
		"[fd00:ec2::254]:80", // AWS IPv6 metadata
		"example.com:80",     // non-localhost hostname
		"metadata.google.internal:80",
	} {
		dialed = nil
		conn, err := dial(context.Background(), "tcp", bad)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected %s blocked with ErrBlockedIP, got nil error (dialed=%v)", bad, dialed)
		}
		if !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("target %s err = %v, want ErrBlockedIP", bad, err)
		}
		if len(dialed) != 0 {
			t.Fatalf("dialFn must not be called for blocked target %s, got %v", bad, dialed)
		}
	}
	if lookupCalls != lookupBefore {
		t.Fatalf("non-localhost hostnames must fail closed without DNS lookup, got %d extra lookup(s)", lookupCalls-lookupBefore)
	}

	// Interface enumeration failure must fail closed with ErrBlockedIP.
	errDial := localInterfaceDialWithHooks(
		nil,
		func() ([]net.Addr, error) { return nil, errors.New("netlink unavailable") },
		func(_ context.Context, _, _ string) (net.Conn, error) {
			t.Fatal("dialFn must not be invoked when InterfaceAddrs fails")
			return nil, nil
		},
		time.Second,
	)
	if conn, err := errDial(context.Background(), "tcp", "192.168.50.10:8080"); err == nil {
		_ = conn.Close()
		t.Fatal("expected InterfaceAddrs failure to fail closed")
	} else if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP on InterfaceAddrs failure, got %v", err)
	}

	// Client-level check: external IP and metadata IP return ErrBlockedIP.
	for _, badURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://1.1.1.1:80/",
		"http://192.168.50.1:80/",
		"http://example.com/",
	} {
		if r, err := client.Get(badURL); err == nil {
			r.Body.Close()
			t.Fatalf("expected NewLocalInterfaceClient to block %s", badURL)
		} else if !errors.Is(err, ErrBlockedIP) {
			t.Fatalf("NewLocalInterfaceClient(%s) err = %v, want ErrBlockedIP", badURL, err)
		}
	}
}
