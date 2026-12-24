package web

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	loginRateLimitMax        = 10
	loginRateLimitWindow     = 5 * time.Minute
	loginRateLimitMaxEntries = 4096
	loginMaxBodyBytes        = 4 << 10 // 4 KiB
	defaultBodyReadTimeout   = 10 * time.Second
)

type authKind int

const (
	authNone authKind = iota
	authBearer
	authCookie
)

type loginRateLimiter struct {
	mu         sync.Mutex
	maxFails   int
	window     time.Duration
	maxEntries int
	entries    map[string][]time.Time
}

func newLoginRateLimiter(maxFails int, window time.Duration, maxEntries int) *loginRateLimiter {
	if maxFails <= 0 {
		maxFails = loginRateLimitMax
	}
	if window <= 0 {
		window = loginRateLimitWindow
	}
	if maxEntries <= 0 {
		maxEntries = loginRateLimitMaxEntries
	}
	return &loginRateLimiter{
		maxFails:   maxFails,
		window:     window,
		maxEntries: maxEntries,
		entries:    make(map[string][]time.Time),
	}
}

// rateLimitKey normalizes client IPs for rate-limiting, bucketing IPv6 addresses
// by their /64 prefix so hosts on a single /64 cannot evade limits by rotating interface IDs.
func rateLimitKey(rawIP string) string {
	s := strings.TrimSpace(strings.Trim(rawIP, "[]"))
	if s == "" {
		return "unknown"
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if prefix, pErr := addr.Prefix(64); pErr == nil {
			return prefix.String()
		}
	}
	return addr.String()
}

func (l *loginRateLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	ts := l.entries[ip]
	if len(ts) == 0 {
		return nil
	}
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.entries, ip)
		return nil
	}
	l.entries[ip] = kept
	return kept
}

func (l *loginRateLimiter) allow(ip string, now time.Time) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.pruneLocked(key, now)
	if len(kept) < l.maxFails {
		return true, 0
	}
	oldest := kept[0]
	retryAfter := oldest.Add(l.window).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *loginRateLimiter) recordFailure(ip string, now time.Time) {
	if l == nil {
		return
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.entries[key]; !exists && len(l.entries) >= l.maxEntries {
		// Sweep expired entries first to reclaim space.
		for k := range l.entries {
			l.pruneLocked(k, now)
		}
		// If still at capacity, evict the entry with the oldest last failure timestamp.
		if len(l.entries) >= l.maxEntries {
			var oldestKey string
			var oldestTime time.Time
			for k, ts := range l.entries {
				last := ts[len(ts)-1]
				if oldestKey == "" || last.Before(oldestTime) {
					oldestKey = k
					oldestTime = last
				}
			}
			if oldestKey != "" {
				delete(l.entries, oldestKey)
			}
		}
	}
	kept := l.pruneLocked(key, now)
	if len(kept) < l.maxFails {
		kept = append(kept, now)
		l.entries[key] = kept
	}
}

func (l *loginRateLimiter) reset(ip string) {
	if l == nil {
		return
	}
	key := rateLimitKey(ip)
	l.mu.Lock()
	delete(l.entries, key)
	l.mu.Unlock()
}

// isTrustedProxyIP returns true ONLY when ip matches an entry explicitly configured
// in web.trusted_proxies. Loopback peers are NOT implicitly trusted.
func isTrustedProxyIP(ip net.IP, trusted []string) bool {
	if ip == nil {
		return false
	}
	for _, raw := range trusted {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(entry); err == nil {
			if ipNet.Contains(ip) {
				return true
			}
			continue
		}
		if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

func clientIPWithTrustedProxies(r *http.Request, trusted []string) string {
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	// Trust forwarded client headers ONLY when the immediate peer is explicitly in web.trusted_proxies.
	if ip := net.ParseIP(host); ip != nil && isTrustedProxyIP(ip, trusted) {
		// Parse X-Forwarded-For from RIGHT to LEFT so a reverse proxy (e.g. Caddy/Nginx)
		// appending the real peer IP cannot be bypassed by a client-spoofed leftmost header
		// (or an untouched X-Real-IP header). Skip trailing trusted proxy hops.
		if xffValues := r.Header.Values("X-Forwarded-For"); len(xffValues) > 0 {
			for i := len(xffValues) - 1; i >= 0; i-- {
				parts := strings.Split(xffValues[i], ",")
				for j := len(parts) - 1; j >= 0; j-- {
					cand := strings.TrimSpace(parts[j])
					if parsed := net.ParseIP(cand); parsed != nil && !isTrustedProxyIP(parsed, trusted) {
						return parsed.String()
					}
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil && !isTrustedProxyIP(parsed, trusted) {
				return parsed.String()
			}
		}
	}
	if host == "" {
		return "unknown"
	}
	return host
}

func (s *Server) clientIP(r *http.Request) string {
	var trusted []string
	if s != nil {
		trusted = s.snapshotConfig().Web.TrustedProxies
	}
	return clientIPWithTrustedProxies(r, trusted)
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if s.isHTTPS(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/stream" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentAuthToken() string {
	s.cfgMu.RLock()
	cfgTok := strings.TrimSpace(s.deps.Config.Web.AuthToken)
	s.cfgMu.RUnlock()
	if cfgTok != "" {
		return cfgTok
	}
	return s.authToken
}

func (s *Server) authMethod(r *http.Request) authKind {
	expected := s.currentAuthToken()
	if expected == "" {
		return authNone
	}

	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			provided := strings.TrimSpace(parts[1])
			if constantTimeEqual(provided, expected) {
				return authBearer
			}
		}
	}

	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		if constantTimeEqual(c.Value, expected) {
			return authCookie
		}
	}
	return authNone
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func splitHostPortDefault(hostport, scheme string) (string, string) {
	hp := strings.TrimSpace(hostport)
	if hp == "" {
		return "", ""
	}
	defaultPort := ""
	switch strings.ToLower(scheme) {
	case "https":
		defaultPort = "443"
	case "http":
		defaultPort = "80"
	}
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), strings.TrimSpace(p)
	}
	return strings.ToLower(strings.Trim(hp, "[]")), defaultPort
}

func (s *Server) originMatchesRequest(rawOrigin string, r *http.Request, allowPath bool) bool {
	orig := strings.TrimSpace(rawOrigin)
	if orig == "" || strings.EqualFold(orig, "null") {
		return false
	}
	u, err := url.Parse(orig)
	if err != nil || u == nil || u.User != nil {
		return false
	}
	if !allowPath && (u.Path != "" || u.RawQuery != "" || u.Fragment != "") {
		return false
	}
	origScheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	expectedScheme := "http"
	if s.isHTTPS(r) {
		expectedScheme = "https"
	}
	if origScheme != expectedScheme {
		return false
	}
	origHost, origPort := splitHostPortDefault(u.Host, origScheme)
	reqHost, reqPort := splitHostPortDefault(r.Host, expectedScheme)
	if origHost == "" || reqHost == "" || origPort == "" || reqPort == "" {
		return false
	}
	return origHost == reqHost && origPort == reqPort
}

func isJSONContentType(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(trimmed)
	return err == nil && strings.EqualFold(mt, "application/json")
}

type readCloser struct {
	io.Reader
	io.Closer
}

func (s *Server) requestHasBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength > 0 {
		return true
	}
	if r.ContentLength == 0 || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	// Unknown / chunked Content-Length (-1): peek 1 byte safely under a read deadline.
	setRequestReadDeadline(w, defaultBodyReadTimeout)
	var peek [1]byte
	n, _ := r.Body.Read(peek[:])
	if n > 0 {
		r.Body = readCloser{
			Reader: io.MultiReader(bytes.NewReader(peek[:n]), r.Body),
			Closer: r.Body,
		}
		return true
	}
	return false
}

// checkCookieCSRF enforces strict same-origin and JSON Content-Type invariants on
// cookie-authenticated mutating requests to defeat cross-site and same-site (e.g.
// sibling port / sibling subdomain) CSRF attacks.
func (s *Server) checkCookieCSRF(w http.ResponseWriter, r *http.Request) bool {
	if !isMutatingMethod(r.Method) {
		return true
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			writeError(w, http.StatusForbidden, "cross-origin or same-site request blocked")
			return false
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !s.originMatchesRequest(origin, r, false) {
			writeError(w, http.StatusForbidden, "origin mismatch")
			return false
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if !s.originMatchesRequest(ref, r, true) {
			writeError(w, http.StatusForbidden, "referer origin mismatch")
			return false
		}
	}

	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct != "" || s.requestHasBody(w, r) {
		if !isJSONContentType(ct) {
			writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return false
		}
	}
	return true
}

func (s *Server) checkAuthWithRateLimit(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.authenticateAPIRequest(w, r)
	return ok
}

func (s *Server) authenticateAPIRequest(w http.ResponseWriter, r *http.Request) (authKind, bool) {
	// Check valid credentials BEFORE applying IP failure-lockout so unauthenticated
	// local/NAT noise cannot DoS valid Bearer, cookie, CLI, or SSH-TUI sessions.
	if kind := s.authMethod(r); kind != authNone {
		return kind, true
	}

	ip := s.clientIP(r)
	now := time.Now()
	if allowed, retryAfter := s.loginLimiter.allow(ip, now); !allowed {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts; retry later")
		return authNone, false
	}
	s.loginLimiter.recordFailure(ip, now)
	writeError(w, http.StatusUnauthorized, "unauthorized")
	return authNone, false
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kind, ok := s.authenticateAPIRequest(w, r)
		if !ok {
			return
		}
		if kind == authCookie && isMutatingMethod(r.Method) {
			if !s.checkCookieCSRF(w, r) {
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		// Check if static asset exists without /static prefix (e.g., favicon).
		if strings.Contains(filepath.Base(r.URL.Path), ".") {
			http.NotFound(w, r)
			return
		}
	}
	data, err := fs.ReadFile(s.staticSub, "index.html")
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func isHTTPSWithTrustedProxies(r *http.Request, trusted []string) bool {
	if r.TLS != nil {
		return true
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil && isTrustedProxyIP(ip, trusted) {
		// Parse X-Forwarded-Proto from RIGHT to LEFT so the rightmost hop added by
		// our trusted reverse proxy wins over any client-spoofed prefix.
		if xfpValues := r.Header.Values("X-Forwarded-Proto"); len(xfpValues) > 0 {
			for i := len(xfpValues) - 1; i >= 0; i-- {
				parts := strings.Split(xfpValues[i], ",")
				for j := len(parts) - 1; j >= 0; j-- {
					proto := strings.TrimSpace(parts[j])
					if proto == "" {
						continue
					}
					return strings.EqualFold(proto, "https")
				}
			}
		}
	}
	return false
}

func (s *Server) isHTTPS(r *http.Request) bool {
	var trusted []string
	if s != nil {
		trusted = s.snapshotConfig().Web.TrustedProxies
	}
	return isHTTPSWithTrustedProxies(r, trusted)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now()
	if allowed, retryAfter := s.loginLimiter.allow(ip, now); !allowed {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts; retry later")
		return
	}

	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSONWithLimit(w, r, &req, loginMaxBodyBytes); err != nil {
		s.loginLimiter.recordFailure(ip, now)
		writeDecodeError(w, err)
		return
	}
	expected := s.currentAuthToken()
	if !constantTimeEqual(strings.TrimSpace(req.Token), expected) {
		s.loginLimiter.recordFailure(ip, now)
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	s.loginLimiter.reset(ip)
	// #nosec G124 -- Secure is enabled dynamically via s.isHTTPS(r) so loopback HTTP dashboard login works
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    expected,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.isHTTPS(r),
		MaxAge:   7 * 24 * 60 * 60,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		if !s.checkCookieCSRF(w, r) {
			return
		}
	}
	// #nosec G124 -- Secure is enabled dynamically via s.isHTTPS(r) to match login cookie attributes
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.isHTTPS(r),
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Helpers.

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func setRequestReadDeadline(w http.ResponseWriter, d time.Duration) {
	if w == nil || d <= 0 {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
}

func isMaxBytesError(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	if isMaxBytesError(err) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid request body")
}

func decodeJSONWithLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil || r.Body == http.NoBody {
		return io.EOF
	}
	setRequestReadDeadline(w, defaultBodyReadTimeout)
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return io.EOF
	}
	return json.Unmarshal(data, dst)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeJSONWithLimit(w, r, dst, maxRequestBodyBytes)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	setRequestReadDeadline(w, defaultBodyReadTimeout)
	body := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func parseIntQuery(raw string, def, minVal, maxVal int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func newID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}
