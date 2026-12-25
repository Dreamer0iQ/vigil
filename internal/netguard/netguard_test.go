package netguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIsBlockedIPAlwaysBlocked(t *testing.T) {
	// These addresses MUST be blocked regardless of AllowLoopback / AllowPrivate.
	alwaysBlocked := []struct {
		name string
		ip   string
	}{
		{"unspecified_v4", "0.0.0.0"},
		{"this_network_v4", "0.1.2.3"},
		{"unspecified_v6", "::"},
		{"link_local_v4_imds", "169.254.169.254"},
		{"link_local_v4_other", "169.254.1.1"},
		{"link_local_v6", "fe80::1"},
		{"link_local_v6_zoned", "fe80::1%eth0"},
		{"aws_imds_v6", "fd00:ec2::254"},
		{"alibaba_imds_v4", "100.100.100.200"},
		{"oracle_imds_v4", "192.0.0.192"},
		{"multicast_v4_local", "224.0.0.1"},
		{"multicast_v4_org", "239.255.255.250"},
		{"multicast_v6_link", "ff02::1"},
		{"multicast_v6_global", "ff0e::1"},
		{"nat64_well_known", "64:ff9b::169.254.169.254"},
		{"nat64_well_known_pub", "64:ff9b::93.184.216.34"},
		{"nat64_rfc8215_local", "64:ff9b:1::1"},
		{"nat64_rfc8215_imds", "64:ff9b:1::a9fe:a9fe"},
		{"6to4_loopback", "2002:7f00:1::1"},
		{"6to4_public", "2002:5db8:d822::1"},
		{"teredo", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"},
		{"site_local_v6", "fec0::1"},
		{"siit_v4_translated_loopback", "::ffff:0:127.0.0.1"},
		{"siit_v4_translated_public", "::ffff:0:93.184.216.34"},
		{"benchmark_start", "198.18.0.1"},
		{"benchmark_end", "198.19.255.254"},
		{"broadcast", "255.255.255.255"},
		{"v4_mapped_imds", "::ffff:169.254.169.254"},
		{"v4_mapped_unspecified", "::ffff:0.0.0.0"},
		{"v4_mapped_multicast", "::ffff:224.0.0.1"},
		{"v4_mapped_benchmark", "::ffff:198.18.1.1"},
		{"v4_mapped_broadcast", "::ffff:255.255.255.255"},
		{"v4_mapped_alibaba_imds", "::ffff:100.100.100.200"},
		{"v4_mapped_oracle_imds", "::ffff:192.0.0.192"},
	}

	optCombos := []Options{
		{AllowLoopback: false, AllowPrivate: false},
		{AllowLoopback: true, AllowPrivate: false},
		{AllowLoopback: false, AllowPrivate: true},
		{AllowLoopback: true, AllowPrivate: true},
	}

	// Zero / invalid netip.Addr must always be blocked.
	for _, opts := range optCombos {
		if !IsBlockedIP(netip.Addr{}, opts) {
			t.Fatalf("invalid zero Addr must be blocked under opts=%+v", opts)
		}
	}

	for _, tc := range alwaysBlocked {
		addr, err := netip.ParseAddr(tc.ip)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", tc.ip, err)
		}
		for _, opts := range optCombos {
			if !IsBlockedIP(addr, opts) {
				t.Errorf("%s (%s): expected blocked under opts=%+v", tc.name, tc.ip, opts)
			}
		}
	}
}

func TestIsBlockedIPLoopbackAndPrivateOptions(t *testing.T) {
	loopbackIPs := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
	}
	for _, raw := range loopbackIPs {
		addr := netip.MustParseAddr(raw)
		if !IsBlockedIP(addr, Options{}) {
			t.Errorf("loopback %s should be blocked by default", raw)
		}
		if !IsBlockedIP(addr, Options{AllowPrivate: true}) {
			t.Errorf("loopback %s should remain blocked when only AllowPrivate=true", raw)
		}
		if IsBlockedIP(addr, Options{AllowLoopback: true}) {
			t.Errorf("loopback %s should be allowed when AllowLoopback=true", raw)
		}
	}

	privateIPs := []string{
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.10",
		"100.64.0.1",
		"100.127.255.254",
		"fc00::1",
		"fd12:3456:789a::1",
		"::ffff:10.0.0.5",
		"::ffff:172.16.5.5",
		"::ffff:192.168.0.1",
		"::ffff:100.64.1.2",
	}
	for _, raw := range privateIPs {
		addr := netip.MustParseAddr(raw)
		if !IsBlockedIP(addr, Options{}) {
			t.Errorf("private %s should be blocked by default", raw)
		}
		if !IsBlockedIP(addr, Options{AllowLoopback: true}) {
			t.Errorf("private %s should remain blocked when only AllowLoopback=true", raw)
		}
		if IsBlockedIP(addr, Options{AllowPrivate: true}) {
			t.Errorf("private %s should be allowed when AllowPrivate=true", raw)
		}
	}

	publicIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"172.15.255.255",
		"172.32.0.1",
		"198.17.255.255",
		"198.20.0.1",
		"2606:4700:4700::1111",
		"::ffff:93.184.216.34",
	}
	for _, raw := range publicIPs {
		addr := netip.MustParseAddr(raw)
		if IsBlockedIP(addr, Options{}) {
			reason, _ := BlockReason(addr, Options{})
			t.Errorf("public IP %s unexpectedly blocked (%s)", raw, reason)
		}
	}
}

func TestDialContextEnforcement(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Strict options block loopback httptest server.
	strictClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: DialContext(Options{}, &net.Dialer{Timeout: time.Second}),
		},
	}
	if _, err := strictClient.Get(srv.URL); err == nil {
		t.Fatal("expected strict DialContext to block loopback server")
	} else if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP, got %v", err)
	}

	// AllowLoopback permits dialing the loopback httptest server.
	loopbackClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: DialContext(Options{AllowLoopback: true}, nil),
		},
	}
	resp, err := loopbackClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("expected AllowLoopback DialContext to succeed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	// Always-blocked literal targets are rejected immediately before any TCP dial.
	dialFn := DialContext(Options{AllowLoopback: true, AllowPrivate: true}, nil)
	for _, target := range []string{
		"169.254.169.254:80",
		"[64:ff9b:1::1]:443",
		"[2002:7f00:1::1]:443",
		"[2001:0:4136:e378::1]:80",
		"[::ffff:169.254.169.254]:80",
		"[::ffff:0:127.0.0.1]:80",
		"255.255.255.255:80",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := dialFn(ctx, "tcp", target)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrBlockedIP) {
			t.Errorf("DialContext(%q) = %v, want ErrBlockedIP", target, err)
		}
	}

	// Invalid address without port fails cleanly.
	if _, err := dialFn(context.Background(), "tcp", "not-a-host-port"); err == nil {
		t.Fatal("expected error for address without port")
	}
}

func TestWrapDialFunc(t *testing.T) {
	called := false
	wrapped := WrapDialFunc(Options{}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		called = true
		return nil, errors.New("should not dial")
	})
	_, err := wrapped(context.Background(), "tcp", "169.254.169.254:80")
	if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("WrapDialFunc blocked target err = %v, want ErrBlockedIP", err)
	}
	if called {
		t.Fatal("underlying dialFn must not be called for blocked IP")
	}
}

func TestSanitizeURLError(t *testing.T) {
	if SanitizeURLError(nil) != nil {
		t.Fatal("expected nil for nil error")
	}

	plainErr := errors.New("plain network failure")
	if got := SanitizeURLError(plainErr); got != plainErr {
		t.Fatalf("expected non-URL error unchanged, got %v", got)
	}

	// Direct *url.Error with userinfo, secret path, query token, and fragment.
	origUE := &url.Error{
		Op:  "Post",
		URL: "https://botuser:topsecret@hooks.slack.com:8443/services/T000/B111/SECRETTOKEN?api_key=xyz#frag",
		Err: io.EOF,
	}
	origURLCopy := origUE.URL
	clean := SanitizeURLError(origUE)
	if origUE.URL != origURLCopy {
		t.Fatalf("SanitizeURLError mutated caller *url.Error in place: %q", origUE.URL)
	}
	var gotUE *url.Error
	if !errors.As(clean, &gotUE) {
		t.Fatalf("expected *url.Error, got %T", clean)
	}
	if gotUE.URL != "https://hooks.slack.com:8443" {
		t.Fatalf("sanitized URL = %q, want https://hooks.slack.com:8443", gotUE.URL)
	}
	if !errors.Is(clean, io.EOF) {
		t.Fatalf("expected wrapped inner error io.EOF preserved")
	}
	for _, secret := range []string{"botuser", "topsecret", "SECRETTOKEN", "api_key", "xyz", "frag", "/services"} {
		if strings.Contains(clean.Error(), secret) {
			t.Errorf("sanitized error leaked %q: %s", secret, clean.Error())
		}
	}

	// Wrapped *url.Error preserves outer context and errors.As/errors.Is while stripping secrets.
	wrapped := fmt.Errorf("webhook dispatch failed: %w", &url.Error{
		Op:  "Post",
		URL: "https://user:pw@discord.com/api/webhooks/12345/super-secret-webhook-token?wait=true",
		Err: ErrBlockedIP,
	})
	cleanWrapped := SanitizeURLError(wrapped)
	if !errors.Is(cleanWrapped, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP preserved in wrapped error: %v", cleanWrapped)
	}
	var wrappedUE *url.Error
	if !errors.As(cleanWrapped, &wrappedUE) || wrappedUE.URL != "https://discord.com" {
		t.Fatalf("expected wrapped *url.Error with https://discord.com, got %+v", wrappedUE)
	}
	if !strings.Contains(cleanWrapped.Error(), "webhook dispatch failed:") ||
		!strings.Contains(cleanWrapped.Error(), "https://discord.com") {
		t.Fatalf("expected outer message and scheme://host preserved, got: %s", cleanWrapped.Error())
	}
	for _, secret := range []string{"user", "pw", "super-secret-webhook-token", "wait=true", "/api/webhooks"} {
		if strings.Contains(cleanWrapped.Error(), secret) {
			t.Errorf("wrapped sanitized error leaked %q: %s", secret, cleanWrapped.Error())
		}
	}

	// Malformed URL that fails url.Parse (unescaped % in password) still strips credentials/path/query.
	malformed := &url.Error{
		Op:  "Get",
		URL: "https://admin:p%ss@pve.example.com:8006/api2/json/secret?ticket=tok123",
		Err: errors.New("dial failed"),
	}
	cleanMalformed := SanitizeURLError(malformed)
	if !strings.Contains(cleanMalformed.Error(), "https://pve.example.com:8006") {
		t.Fatalf("malformed URL sanitization unexpected: %s", cleanMalformed.Error())
	}
	for _, secret := range []string{"admin", "p%ss", "secret", "tok123"} {
		if strings.Contains(cleanMalformed.Error(), secret) {
			t.Errorf("malformed sanitized error leaked %q: %s", secret, cleanMalformed.Error())
		}
	}

	// IPv6 host with port preserves brackets and strips path/query/userinfo.
	ipv6UE := &url.Error{
		Op:  "Post",
		URL: "https://u:p@[2606:4700:4700::1111]:8443/v1/chat?key=secret",
		Err: io.ErrUnexpectedEOF,
	}
	cleanIPv6 := SanitizeURLError(ipv6UE)
	if !strings.Contains(cleanIPv6.Error(), "https://[2606:4700:4700::1111]:8443") {
		t.Fatalf("IPv6 URL sanitization unexpected: %s", cleanIPv6.Error())
	}
	if strings.Contains(cleanIPv6.Error(), "secret") || strings.Contains(cleanIPv6.Error(), "/v1/chat") {
		t.Fatalf("IPv6 URL leaked path/query: %s", cleanIPv6.Error())
	}

	// Nested *url.Error inside *url.Error sanitizes both layers.
	nested := &url.Error{
		Op:  "Post",
		URL: "https://a:b@outer.example.com/secret1?t=1",
		Err: &url.Error{
			Op:  "Get",
			URL: "https://c:d@inner.example.com/secret2?t=2",
			Err: errors.New("refused"),
		},
	}
	cleanNested := SanitizeURLError(nested)
	for _, secret := range []string{"secret1", "secret2", "t=1", "t=2", "a:b", "c:d"} {
		if strings.Contains(cleanNested.Error(), secret) {
			t.Errorf("nested sanitized error leaked %q: %s", secret, cleanNested.Error())
		}
	}

	// Joined errors containing multiple *url.Error entries sanitize all of them.
	joined := errors.Join(
		&url.Error{Op: "Post", URL: "https://u1:p1@a.example.com/tok1?k=v1", Err: io.EOF},
		&url.Error{Op: "Get", URL: "https://u2:p2@b.example.com/tok2?k=v2", Err: ErrBlockedIP},
	)
	cleanJoined := SanitizeURLError(joined)
	if !errors.Is(cleanJoined, io.EOF) || !errors.Is(cleanJoined, ErrBlockedIP) {
		t.Fatalf("expected joined inner errors preserved: %v", cleanJoined)
	}
	for _, secret := range []string{"u1", "p1", "tok1", "v1", "u2", "p2", "tok2", "v2"} {
		if strings.Contains(cleanJoined.Error(), secret) {
			t.Errorf("joined sanitized error leaked %q: %s", secret, cleanJoined.Error())
		}
	}

	// SanitizeURL edge cases (empty, opaque scheme, non-URL raw token).
	if got := SanitizeURL("   "); got != "" {
		t.Errorf("SanitizeURL(empty) = %q, want empty", got)
	}
	if got := SanitizeURL("mailto:secret@example.com"); got != "mailto:<redacted>" {
		t.Errorf("SanitizeURL(opaque) = %q, want mailto:<redacted>", got)
	}
	if got := SanitizeURL("not-a-url-secret-token"); got != "<redacted-url>" {
		t.Errorf("SanitizeURL(non-url) = %q, want <redacted-url>", got)
	}
	if got := SanitizeURL("https://user:p%zz@bad host/path"); got != "https://<redacted>" {
		t.Errorf("SanitizeURL(bad-host) = %q, want https://<redacted>", got)
	}
}

func TestDialContextHostnameLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	// Hostname "localhost" resolves to loopback: blocked under strict opts, allowed under AllowLoopback.
	strictDial := DialContext(Options{}, &net.Dialer{Timeout: time.Second})
	if conn, err := strictDial(context.Background(), "tcp", net.JoinHostPort("localhost", port)); err == nil {
		_ = conn.Close()
		t.Fatal("expected localhost to be blocked under strict Options")
	} else if !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("expected ErrBlockedIP for localhost under strict Options, got %v", err)
	}

	allowDial := DialContext(Options{AllowLoopback: true}, &net.Dialer{Timeout: time.Second})
	conn, err := allowDial(context.Background(), "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatalf("expected localhost to succeed under AllowLoopback=true: %v", err)
	}
	_ = conn.Close()

	// WrapDialFunc(opts, nil) defaults cleanly.
	nilWrapped := WrapDialFunc(Options{}, nil)
	if _, err := nilWrapped(context.Background(), "tcp", "127.0.0.1:1"); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("WrapDialFunc(nil) err = %v, want ErrBlockedIP", err)
	}
}

func TestIsBlockedIPReservedTestNetDiscardAndIPv4CompatV6(t *testing.T) {
	alwaysBlocked := []struct {
		name string
		ip   string
	}{
		{"v4_compat_v6_loopback", "::127.0.0.1"},
		{"v4_compat_v6_imds", "::169.254.169.254"},
		{"v4_compat_v6_private", "::10.0.0.1"},
		{"v4_compat_v6_low", "::0.0.0.2"},
		{"v4_compat_v6_public", "::93.184.216.34"},
		{"class_e_start", "240.0.0.1"},
		{"class_e_high", "254.255.255.254"},
		{"v4_mapped_class_e", "::ffff:240.0.0.1"},
		{"test_net_1", "192.0.2.1"},
		{"test_net_2", "198.51.100.42"},
		{"test_net_3", "203.0.113.10"},
		{"v4_mapped_test_net_1", "::ffff:192.0.2.1"},
		{"v4_mapped_test_net_2", "::ffff:198.51.100.42"},
		{"v4_mapped_test_net_3", "::ffff:203.0.113.10"},
		{"discard_v6_start", "100::"},
		{"discard_v6_host", "100::1234:5678"},
	}
	optCombos := []Options{
		{AllowLoopback: false, AllowPrivate: false},
		{AllowLoopback: true, AllowPrivate: false},
		{AllowLoopback: false, AllowPrivate: true},
		{AllowLoopback: true, AllowPrivate: true},
	}
	for _, tc := range alwaysBlocked {
		addr := netip.MustParseAddr(tc.ip)
		for _, opts := range optCombos {
			if !IsBlockedIP(addr, opts) {
				t.Errorf("%s (%s): expected unconditionally blocked under opts=%+v", tc.name, tc.ip, opts)
			}
		}
	}

	// Ensure ::1 (IPv6 loopback inside ::/96) still honors AllowLoopback while :: stays blocked.
	if IsBlockedIP(netip.MustParseAddr("::1"), Options{AllowLoopback: true}) {
		t.Fatal("::1 must remain allowed when AllowLoopback=true")
	}
	if !IsBlockedIP(netip.MustParseAddr("::1"), Options{AllowLoopback: false}) {
		t.Fatal("::1 must remain blocked when AllowLoopback=false")
	}
	if !IsBlockedIP(netip.MustParseAddr("::"), Options{AllowLoopback: true, AllowPrivate: true}) {
		t.Fatal(":: must remain unconditionally blocked")
	}
}

func TestSanitizeURLErrorMultiErrorTrees(t *testing.T) {
	errA := errors.New("sentinel-a")
	errB := errors.New("sentinel-b")
	ue1 := &url.Error{Op: "Post", URL: "https://u1:secretpass1@a.example.com/hook/tok1?api_key=k1", Err: errA}
	ue2 := &url.Error{Op: "Get", URL: "https://u2:secretpass2@b.example.com/hook/tok2?api_key=k2", Err: errB}

	// 1. Single-wrapped errors.Join must sanitize ALL embedded *url.Error branches
	//    and preserve errors.Is for every branch.
	wrappedJoin := fmt.Errorf("batch dispatch failed: %w", errors.Join(ue1, ue2))
	cleanWrappedJoin := SanitizeURLError(wrappedJoin)
	if !errors.Is(cleanWrappedJoin, errA) || !errors.Is(cleanWrappedJoin, errB) {
		t.Fatalf("wrapped errors.Join lost inner sentinels: %v", cleanWrappedJoin)
	}
	if !strings.Contains(cleanWrappedJoin.Error(), "batch dispatch failed:") ||
		!strings.Contains(cleanWrappedJoin.Error(), "https://a.example.com") ||
		!strings.Contains(cleanWrappedJoin.Error(), "https://b.example.com") {
		t.Fatalf("wrapped errors.Join lost context/hosts: %s", cleanWrappedJoin.Error())
	}
	for _, secret := range []string{"secretpass1", "tok1", "k1", "secretpass2", "tok2", "k2"} {
		if strings.Contains(cleanWrappedJoin.Error(), secret) {
			t.Errorf("wrapped errors.Join leaked %q: %s", secret, cleanWrappedJoin.Error())
		}
	}

	// 2. Multi-%w fmt.Errorf (implements Unwrap() []error) preserves formatting & sentinels.
	multiWrap := fmt.Errorf("primary failed (%w); fallback failed (%w)", ue1, ue2)
	cleanMulti := SanitizeURLError(multiWrap)
	if !errors.Is(cleanMulti, errA) || !errors.Is(cleanMulti, errB) {
		t.Fatalf("multi-%%w lost inner sentinels: %v", cleanMulti)
	}
	if !strings.Contains(cleanMulti.Error(), "primary failed (") ||
		!strings.Contains(cleanMulti.Error(), "; fallback failed (") {
		t.Fatalf("multi-%%w lost outer formatting: %s", cleanMulti.Error())
	}
	for _, secret := range []string{"secretpass1", "tok1", "k1", "secretpass2", "tok2", "k2"} {
		if strings.Contains(cleanMulti.Error(), secret) {
			t.Errorf("multi-%%w leaked %q: %s", secret, cleanMulti.Error())
		}
	}
}

func TestDialDualStackSplitsPerIPTimeoutAndInterleavesFamilies(t *testing.T) {
	// Simulate a dual-stack host returning two dead IPv6 addresses followed by one live IPv4 address.
	deadV6A := netip.MustParseAddr("2606:4700:4700::1111")
	deadV6B := netip.MustParseAddr("2606:4700:4700::1001")
	liveV4 := netip.MustParseAddr("1.1.1.1")

	var tried []string
	c1, c2 := net.Pipe()
	defer func() {
		_ = c1.Close()
		_ = c2.Close()
	}()

	dial := dialWithLookup(
		Options{},
		func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{deadV6A, deadV6B, liveV4}, nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			tried = append(tried, addr)
			if strings.HasPrefix(addr, "1.1.1.1:") {
				return c1, nil
			}
			// Simulate blackholed IPv6: block until attempt ctx expires.
			<-ctx.Done()
			return nil, ctx.Err()
		},
		time.Second,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	conn, err := dial(ctx, "tcp", "dualstack.example:443")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected dual-stack dial to succeed on IPv4 before total deadline, got err=%v after %v (tried=%v)", err, elapsed, tried)
	}
	if conn != c1 {
		t.Fatalf("unexpected conn returned")
	}
	if len(tried) != 2 || tried[0] != "[2606:4700:4700::1111]:443" || tried[1] != "1.1.1.1:443" {
		t.Fatalf("expected interleaved attempt order [deadV6A, liveV4], got %v", tried)
	}
	if elapsed >= 280*time.Millisecond {
		t.Fatalf("dead IPv6 consumed nearly entire deadline (%v)", elapsed)
	}
}
