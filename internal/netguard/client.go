package netguard

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultClientTimeout         = 30 * time.Second
	defaultDialTimeout           = 10 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultResponseHeaderTimeout = 15 * time.Second
	defaultLoopbackTimeout       = 5 * time.Second
)

type clientConfig struct {
	timeout               time.Duration
	timeoutSet            bool
	dialTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	responseHeaderSet     bool
	idleConnTimeout       time.Duration
	egressOpts            Options
	dialContextFn         func(ctx context.Context, network, addr string) (net.Conn, error)
	proxyFn               func(*http.Request) (*url.URL, error)
	tlsConfig             *tls.Config
	disableKeepAlives     bool
	checkRedirect         func(req *http.Request, via []*http.Request) error
	maxIdleConns          int
	maxIdleConnsPerHost   int
}

// ClientOption customizes HTTP clients constructed by NewClient.
type ClientOption func(*clientConfig)

// WithTimeout sets the overall http.Client timeout. Passing 0 explicitly
// disables the client-wide timeout (useful for streaming or long-running calls).
func WithTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d >= 0 {
			c.timeout = d
			c.timeoutSet = true
		}
	}
}

// WithDialTimeout sets the TCP dial timeout used by the transport dialer.
func WithDialTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d > 0 {
			c.dialTimeout = d
		}
	}
}

// WithTLSHandshakeTimeout sets the transport TLS handshake timeout.
func WithTLSHandshakeTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d > 0 {
			c.tlsHandshakeTimeout = d
		}
	}
}

// WithResponseHeaderTimeout sets the transport response header timeout.
// Passing 0 disables the response-header timeout (e.g. for streaming/reasoning LLM calls).
func WithResponseHeaderTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d >= 0 {
			c.responseHeaderTimeout = d
			c.responseHeaderSet = true
		}
	}
}

// WithIdleConnTimeout sets the transport's idle keep-alive connection timeout.
// Passing 0 disables the idle connection timeout limit.
func WithIdleConnTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) {
		if d >= 0 {
			c.idleConnTimeout = d
		}
	}
}

// WithDialContext installs a custom transport DialContext (e.g. for SSH-tunneled
// or caller-wrapped transports) instead of the default netguard egress dialer.
func WithDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ClientOption {
	return func(c *clientConfig) {
		c.dialContextFn = fn
	}
}

// WithEgressOptions configures SSRF egress IP rules (e.g. allowing private or loopback targets).
func WithEgressOptions(opts Options) ClientOption {
	return func(c *clientConfig) {
		c.egressOpts = opts
	}
}

// WithProxy sets an explicit HTTP proxy selector. By default Proxy is nil so
// ambient HTTP_PROXY/HTTPS_PROXY environment variables are ignored.
func WithProxy(fn func(*http.Request) (*url.URL, error)) ClientOption {
	return func(c *clientConfig) {
		c.proxyFn = fn
	}
}

// WithProxyFromEnvironment opts in to http.ProxyFromEnvironment.
func WithProxyFromEnvironment() ClientOption {
	return func(c *clientConfig) {
		c.proxyFn = http.ProxyFromEnvironment
	}
}

// WithTLSConfig configures a custom *tls.Config (cloned defensively).
func WithTLSConfig(tlsCfg *tls.Config) ClientOption {
	return func(c *clientConfig) {
		if tlsCfg != nil {
			c.tlsConfig = tlsCfg.Clone()
		}
	}
}

// WithDisableKeepAlives toggles HTTP keep-alive connection reuse.
func WithDisableKeepAlives(disable bool) ClientOption {
	return func(c *clientConfig) {
		c.disableKeepAlives = disable
	}
}

// WithCheckRedirect installs a custom redirect policy on the http.Client.
func WithCheckRedirect(fn func(req *http.Request, via []*http.Request) error) ClientOption {
	return func(c *clientConfig) {
		c.checkRedirect = fn
	}
}

// WithDisableRedirects configures the client to never follow HTTP redirects.
func WithDisableRedirects() ClientOption {
	return WithCheckRedirect(func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	})
}

// WithMaxIdleConns sets the transport's maximum idle connections.
func WithMaxIdleConns(n int) ClientOption {
	return func(c *clientConfig) {
		if n > 0 {
			c.maxIdleConns = n
		}
	}
}

// WithMaxIdleConnsPerHost sets the transport's maximum idle connections per host.
func WithMaxIdleConnsPerHost(n int) ClientOption {
	return func(c *clientConfig) {
		if n > 0 {
			c.maxIdleConnsPerHost = n
		}
	}
}

// NewClient constructs a hardened *http.Client with explicit Proxy: nil by
// default (ignoring ambient HTTP_PROXY/HTTPS_PROXY unless opted in), strict
// netguard egress DialContext, minimum TLS 1.2, and bounded transport timeouts.
func NewClient(opts ...ClientOption) *http.Client {
	cfg := clientConfig{
		timeout:               defaultClientTimeout,
		dialTimeout:           defaultDialTimeout,
		tlsHandshakeTimeout:   defaultTLSHandshakeTimeout,
		responseHeaderTimeout: defaultResponseHeaderTimeout,
		idleConnTimeout:       90 * time.Second,
		maxIdleConns:          100,
		maxIdleConnsPerHost:   10,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if cfg.timeoutSet && cfg.timeout > 0 {
		if cfg.dialTimeout > cfg.timeout {
			cfg.dialTimeout = cfg.timeout
		}
		if cfg.tlsHandshakeTimeout > cfg.timeout {
			cfg.tlsHandshakeTimeout = cfg.timeout
		}
		if !cfg.responseHeaderSet && cfg.responseHeaderTimeout > cfg.timeout {
			cfg.responseHeaderTimeout = cfg.timeout
		}
	}

	tlsCfg := cfg.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	dialCtx := cfg.dialContextFn
	if dialCtx == nil {
		dialer := &net.Dialer{
			Timeout:   cfg.dialTimeout,
			KeepAlive: 30 * time.Second,
		}
		dialCtx = DialContext(cfg.egressOpts, dialer)
	}

	tr := &http.Transport{
		Proxy:                 cfg.proxyFn, // explicit nil by default
		DialContext:           dialCtx,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.maxIdleConns,
		MaxIdleConnsPerHost:   cfg.maxIdleConnsPerHost,
		IdleConnTimeout:       cfg.idleConnTimeout,
		TLSHandshakeTimeout:   cfg.tlsHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: cfg.responseHeaderTimeout,
		DisableKeepAlives:     cfg.disableKeepAlives,
		TLSClientConfig:       tlsCfg,
	}

	return &http.Client{
		Timeout:       cfg.timeout,
		Transport:     tr,
		CheckRedirect: cfg.checkRedirect,
	}
}

// LoopbackDialContext returns a net.Dialer-compatible DialContext that ONLY
// permits connections to verified loopback IPs (127.0.0.0/8 or ::1). Any
// literal non-loopback IP or hostname resolving to any non-loopback IP fails
// closed with ErrBlockedIP, preventing DNS-rebinding or proxy escape tricks.
func LoopbackDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{
			Timeout: defaultLoopbackTimeout,
		}
	}
	resolver := base.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return loopbackDialWithLookup(resolver.LookupNetIP, base.DialContext, base.Timeout)
}

func loopbackDialWithLookup(
	lookupFn func(ctx context.Context, network, host string) ([]netip.Addr, error),
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	dialTimeout time.Duration,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("netguard loopback dial invalid address %q: %w", address, err)
		}
		trimmedHost := strings.Trim(host, "[]")
		if ip, parseErr := netip.ParseAddr(trimmedHost); parseErr == nil {
			unmapped := ip.Unmap()
			if !unmapped.IsLoopback() {
				return nil, fmt.Errorf("%w: loopback-only client rejected non-loopback IP %s", ErrBlockedIP, unmapped)
			}
			return dialFn(ctx, network, net.JoinHostPort(unmapped.WithZone("").String(), port))
		}

		addrs, err := lookupFn(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("netguard loopback dial: no IP addresses resolved for %q", host)
		}

		validIPs := make([]netip.Addr, 0, len(addrs))
		for _, ip := range addrs {
			unmapped := ip.Unmap()
			if !unmapped.IsLoopback() {
				return nil, fmt.Errorf("%w: loopback-only client rejected %s -> %s", ErrBlockedIP, host, unmapped)
			}
			validIPs = append(validIPs, unmapped.WithZone(""))
		}

		orderedIPs := interleaveIPFamilies(validIPs)
		if len(orderedIPs) == 1 {
			return dialFn(ctx, network, net.JoinHostPort(orderedIPs[0].String(), port))
		}

		var totalDeadline time.Time
		parentDL, hasParentDL := ctx.Deadline()
		if hasParentDL {
			totalDeadline = parentDL
			if dialTimeout > 0 {
				if capped := time.Now().Add(dialTimeout); capped.Before(totalDeadline) {
					totalDeadline = capped
				}
			}
		} else {
			budget := dialTimeout
			if budget <= 0 {
				budget = defaultLoopbackTimeout
			}
			totalDeadline = time.Now().Add(budget)
		}

		var lastErr error
		for i, ip := range orderedIPs {
			if err := ctx.Err(); err != nil {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, err
			}
			remaining := len(orderedIPs) - i
			attemptCtx := ctx
			var cancel context.CancelFunc
			rem := time.Until(totalDeadline)
			if rem <= 0 {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, context.DeadlineExceeded
			}
			if remaining > 1 {
				perIP := rem / time.Duration(remaining)
				if perIP < time.Millisecond {
					perIP = time.Millisecond
				}
				attemptCtx, cancel = context.WithTimeout(ctx, perIP)
			} else if !hasParentDL || totalDeadline.Before(parentDL) {
				attemptCtx, cancel = context.WithDeadline(ctx, totalDeadline)
			}
			conn, dialErr := dialFn(attemptCtx, network, net.JoinHostPort(ip.String(), port))
			if cancel != nil {
				cancel()
			}
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewLoopbackClient constructs an *http.Client strictly confined to loopback
// targets: explicit Proxy: nil (ignoring HTTP_PROXY/HTTPS_PROXY), DialContext
// rejecting any non-loopback IP or DNS resolution, redirects disabled
// (http.ErrUseLastResponse), and DisableKeepAlives: true.
func NewLoopbackClient(timeout time.Duration, tlsInsecure bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultLoopbackTimeout
	}
	dialTimeout := timeout
	if dialTimeout > defaultDialTimeout {
		dialTimeout = defaultDialTimeout
	}
	tlsTimeout := timeout
	if tlsTimeout > defaultTLSHandshakeTimeout {
		tlsTimeout = defaultTLSHandshakeTimeout
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: -1,
	}

	tr := &http.Transport{
		Proxy:                 nil, // explicit nil: never honor HTTP_PROXY/HTTPS_PROXY
		DialContext:           LoopbackDialContext(dialer),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   tlsTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: tlsInsecure, // caller-opted for local loopback self-signed probes only
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

var (
	localInterfaceAddrsMu sync.RWMutex
	localInterfaceAddrsFn = net.InterfaceAddrs

	localBlockedMetadataIPs = map[netip.Addr]struct{}{
		netip.MustParseAddr("100.100.100.200"): {},
		netip.MustParseAddr("192.0.0.192"):     {},
		netip.MustParseAddr("fd00:ec2::254"):   {},
	}
)

func getLocalInterfaceAddrsFn() func() ([]net.Addr, error) {
	localInterfaceAddrsMu.RLock()
	fn := localInterfaceAddrsFn
	localInterfaceAddrsMu.RUnlock()
	if fn == nil {
		return net.InterfaceAddrs
	}
	return fn
}

func isAllowedLocalInterfaceAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		return true
	}
	if addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() && addr.As4()[0] == 0 {
		return false
	}
	if _, meta := localBlockedMetadataIPs[addr]; meta {
		return false
	}
	return true
}

func hostHasLocalInterfaceIP(target netip.Addr, ifaceAddrsFn func() ([]net.Addr, error)) (bool, error) {
	addrs, err := ifaceAddrsFn()
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		var netIP net.IP
		switch v := a.(type) {
		case *net.IPNet:
			netIP = v.IP
		case *net.IPAddr:
			netIP = v.IP
		}
		if len(netIP) == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(netIP)
		if !ok {
			continue
		}
		ip = ip.Unmap().WithZone("")
		if ip.IsLoopback() || !isAllowedLocalInterfaceAddr(ip) {
			continue
		}
		if ip == target {
			return true, nil
		}
	}
	return false, nil
}

// LocalInterfaceDialContext returns a net.Dialer-compatible DialContext that
// permits ONLY literal IPs that are loopback (127.0.0.0/8, ::1) OR assigned to
// one of this host's local network interfaces (ignoring unspecified, link-local,
// multicast, and cloud metadata addresses), plus "localhost" when resolving
// exclusively to loopback IPs. Any external IP, non-local private/LAN IP,
// cloud metadata IP, or non-localhost hostname fails closed with ErrBlockedIP.
func LocalInterfaceDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{
			Timeout: defaultLoopbackTimeout,
		}
	}
	resolver := base.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return localInterfaceDialWithHooks(resolver.LookupNetIP, nil, base.DialContext, base.Timeout)
}

func localInterfaceDialWithHooks(
	lookupFn func(ctx context.Context, network, host string) ([]netip.Addr, error),
	ifaceAddrsFn func() ([]net.Addr, error),
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	dialTimeout time.Duration,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	loopbackFallback := loopbackDialWithLookup(lookupFn, dialFn, dialTimeout)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("netguard local-interface dial invalid address %q: %w", address, err)
		}
		trimmedHost := strings.Trim(host, "[]")
		if ip, parseErr := netip.ParseAddr(trimmedHost); parseErr == nil {
			unmapped := ip.Unmap().WithZone("")
			if unmapped.IsLoopback() {
				return dialFn(ctx, network, net.JoinHostPort(unmapped.String(), port))
			}
			if !isAllowedLocalInterfaceAddr(unmapped) {
				return nil, fmt.Errorf("%w: local-interface client rejected disallowed IP %s", ErrBlockedIP, unmapped)
			}
			addrFn := ifaceAddrsFn
			if addrFn == nil {
				addrFn = getLocalInterfaceAddrsFn()
			}
			matched, ifErr := hostHasLocalInterfaceIP(unmapped, addrFn)
			if ifErr != nil {
				return nil, fmt.Errorf("%w: local-interface client failed to read host interfaces: %v", ErrBlockedIP, ifErr)
			}
			if !matched {
				return nil, fmt.Errorf("%w: local-interface client rejected non-local IP %s", ErrBlockedIP, unmapped)
			}
			return dialFn(ctx, network, net.JoinHostPort(unmapped.String(), port))
		}
		if strings.EqualFold(trimmedHost, "localhost") {
			return loopbackFallback(ctx, network, address)
		}
		return nil, fmt.Errorf("%w: local-interface client rejected non-localhost hostname %q", ErrBlockedIP, host)
	}
}

// NewLocalInterfaceClient constructs an *http.Client confined to loopback
// targets and literal IP addresses owned by this host's local network
// interfaces: explicit Proxy: nil (ignoring HTTP_PROXY/HTTPS_PROXY),
// LocalInterfaceDialContext rejecting external, non-local private/LAN,
// link-local/metadata IPs, and non-localhost hostnames with ErrBlockedIP,
// minimum TLS 1.2, redirects disabled (http.ErrUseLastResponse), and
// DisableKeepAlives: true.
func NewLocalInterfaceClient(timeout time.Duration, tlsInsecure bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultLoopbackTimeout
	}
	dialTimeout := timeout
	if dialTimeout > defaultDialTimeout {
		dialTimeout = defaultDialTimeout
	}
	tlsTimeout := timeout
	if tlsTimeout > defaultTLSHandshakeTimeout {
		tlsTimeout = defaultTLSHandshakeTimeout
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: -1,
	}

	tr := &http.Transport{
		Proxy:                 nil, // explicit nil: never honor HTTP_PROXY/HTTPS_PROXY
		DialContext:           LocalInterfaceDialContext(dialer),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   tlsTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: tlsInsecure, // caller-opted for local interface self-signed probes only
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
