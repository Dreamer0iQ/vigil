// Package netguard provides a unified egress SSRF guard and URL error
// sanitizer shared by LLM, Cloud Kill-Switch, Hub Watchdog, and Alert Webhook
// HTTP clients.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrBlockedIP is returned by DialContext / WrapDialFunc when a target IP
// address is rejected by the SSRF egress policy.
var ErrBlockedIP = errors.New("egress IP blocked by netguard")

// Options controls which normally-blocked address classes are permitted by the
// egress guard. Link-local, cloud metadata, unspecified, multicast, NAT64,
// 6to4, Teredo, site-local, SIIT, benchmark, and broadcast addresses are always
// blocked regardless of Options.
type Options struct {
	AllowLoopback bool
	AllowPrivate  bool
}

type blockedPrefix struct {
	prefix netip.Prefix
	reason string
}

var (
	// alwaysBlockedPrefixes are blocked unconditionally regardless of Options.
	alwaysBlockedPrefixes = []blockedPrefix{
		{netip.MustParsePrefix("0.0.0.0/8"), "unspecified / this-network"},
		{netip.MustParsePrefix("169.254.0.0/16"), "link-local / cloud metadata"},
		{netip.MustParsePrefix("fe80::/10"), "IPv6 link-local"},
		{netip.MustParsePrefix("fd00:ec2::254/128"), "AWS IPv6 metadata"},
		{netip.MustParsePrefix("100.100.100.200/32"), "Alibaba Cloud metadata"},
		{netip.MustParsePrefix("192.0.0.192/32"), "Oracle Cloud metadata"},
		{netip.MustParsePrefix("64:ff9b::/96"), "well-known NAT64 translation"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "RFC 8215 NAT64 local-use translation"},
		{netip.MustParsePrefix("2002::/16"), "6to4 transition address"},
		{netip.MustParsePrefix("2001::/32"), "Teredo transition address"},
		{netip.MustParsePrefix("fec0::/10"), "deprecated site-local IPv6"},
		{netip.MustParsePrefix("::ffff:0:0:0/96"), "SIIT IPv4-translated IPv6"},
		{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking address"},
		{netip.MustParsePrefix("255.255.255.255/32"), "limited broadcast"},
	}

	// privatePrefixes are blocked unless Options.AllowPrivate is true.
	privatePrefixes = []blockedPrefix{
		{netip.MustParsePrefix("10.0.0.0/8"), "RFC1918 private"},
		{netip.MustParsePrefix("172.16.0.0/12"), "RFC1918 private"},
		{netip.MustParsePrefix("192.168.0.0/16"), "RFC1918 private"},
		{netip.MustParsePrefix("100.64.0.0/10"), "CGNAT shared address space"},
		{netip.MustParsePrefix("fc00::/7"), "IPv6 unique local address"},
	}
)

// BlockReason reports whether ip is blocked under opts and returns a concise
// human-readable reason when blocked. IPv4-mapped IPv6 addresses are unmapped
// before evaluation.
func BlockReason(ip netip.Addr, opts Options) (string, bool) {
	if !ip.IsValid() {
		return "invalid IP", true
	}
	addr := ip.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return "unspecified address", true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "link-local address", true
	}
	if addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return "multicast address", true
	}
	for _, b := range alwaysBlockedPrefixes {
		if b.prefix.Contains(addr) {
			return b.reason, true
		}
	}
	if addr.IsLoopback() {
		if !opts.AllowLoopback {
			return "loopback address", true
		}
		return "", false
	}
	for _, p := range privatePrefixes {
		if p.prefix.Contains(addr) {
			if !opts.AllowPrivate {
				return p.reason, true
			}
			return "", false
		}
	}
	return "", false
}

// IsBlockedIP reports whether ip is blocked by the egress SSRF policy under opts.
func IsBlockedIP(ip netip.Addr, opts Options) bool {
	_, blocked := BlockReason(ip, opts)
	return blocked
}

// DialContext returns a net.Dialer-compatible DialContext function that resolves
// hostnames up front, verifies every resolved IP against IsBlockedIP(ip, opts),
// and dials the validated literal IP directly to prevent DNS rebinding.
func DialContext(opts Options, base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	resolver := base.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return dialWithResolver(opts, resolver, base.DialContext)
}

// WrapDialFunc wraps a custom dial function (e.g. from an existing http.Transport)
// with the same SSRF validation and DNS-rebinding protection as DialContext.
func WrapDialFunc(opts Options, dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialFn == nil {
		return DialContext(opts, nil)
	}
	return dialWithResolver(opts, net.DefaultResolver, dialFn)
}

func dialWithResolver(
	opts Options,
	resolver *net.Resolver,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("netguard dial invalid address %q: %w", address, err)
		}
		trimmedHost := strings.Trim(host, "[]")
		if ip, parseErr := netip.ParseAddr(trimmedHost); parseErr == nil {
			unmapped := ip.Unmap()
			if reason, blocked := BlockReason(unmapped, opts); blocked {
				return nil, fmt.Errorf("%w: %s (%s)", ErrBlockedIP, unmapped, reason)
			}
			return dialFn(ctx, network, net.JoinHostPort(unmapped.WithZone("").String(), port))
		}

		addrs, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("netguard dial: no IP addresses resolved for %q", host)
		}

		validIPs := make([]netip.Addr, 0, len(addrs))
		for _, ip := range addrs {
			unmapped := ip.Unmap()
			if reason, blocked := BlockReason(unmapped, opts); blocked {
				return nil, fmt.Errorf("%w: %s -> %s (%s)", ErrBlockedIP, host, unmapped, reason)
			}
			validIPs = append(validIPs, unmapped.WithZone(""))
		}

		var lastErr error
		for _, ip := range validIPs {
			conn, dialErr := dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

type sanitizedError struct {
	msg string
	err error
}

func (e *sanitizedError) Error() string { return e.msg }
func (e *sanitizedError) Unwrap() error { return e.err }

// SanitizeURL strips userinfo, path, query, and fragment from a URL string,
// retaining only "scheme://host". Malformed URLs never return raw credentials
// or path/query tokens.
func SanitizeURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		if u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
		if u.Opaque != "" {
			return u.Scheme + ":<redacted>"
		}
		return u.Scheme + "://<redacted>"
	}
	if idx := strings.Index(s, "://"); idx > 0 {
		scheme := s[:idx]
		rest := s[idx+3:]
		if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
			rest = rest[:cut]
		}
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			rest = rest[at+1:]
		}
		if rest != "" && !strings.ContainsAny(rest, " \t\r\n") {
			return scheme + "://" + rest
		}
		return scheme + "://<redacted>"
	}
	return "<redacted-url>"
}

// SanitizeURLError returns an error equivalent to err with any wrapped
// *url.Error URLs stripped down to "scheme://host" (removing userinfo, path,
// query, and fragment) so embedded webhook/cloud/LLM tokens cannot leak into
// logs or API responses. The original *url.Error is never mutated in place.
func SanitizeURLError(err error) error {
	if err == nil {
		return nil
	}
	if ue, ok := err.(*url.Error); ok {
		return &url.Error{
			Op:  ue.Op,
			URL: SanitizeURL(ue.URL),
			Err: SanitizeURLError(ue.Err),
		}
	}
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	cleanURL := SanitizeURL(ue.URL)
	sanitizedUE := &url.Error{
		Op:  ue.Op,
		URL: cleanURL,
		Err: SanitizeURLError(ue.Err),
	}
	msg := err.Error()
	if origUEStr := ue.Error(); origUEStr != "" {
		msg = strings.ReplaceAll(msg, origUEStr, sanitizedUE.Error())
	}
	if ue.URL != "" {
		msg = strings.ReplaceAll(msg, ue.URL, cleanURL)
	}
	// Handle multi-error trees (e.g. errors.Join) by sanitizing any additional
	// *url.Error occurrences that may appear in the message.
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		parts := multi.Unwrap()
		cleanParts := make([]error, len(parts))
		for i, p := range parts {
			cleanParts[i] = SanitizeURLError(p)
		}
		return errors.Join(cleanParts...)
	}
	return &sanitizedError{msg: msg, err: sanitizedUE}
}
