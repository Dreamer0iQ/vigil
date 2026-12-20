package web

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"net/http"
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
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.pruneLocked(ip, now)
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.entries[ip]; !exists && len(l.entries) >= l.maxEntries {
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
	kept := l.pruneLocked(ip, now)
	if len(kept) < l.maxFails {
		kept = append(kept, now)
		l.entries[ip] = kept
	}
}

func (l *loginRateLimiter) reset(ip string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func isTrustedProxyIP(ip net.IP, trusted []string) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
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
	// Trust forwarded client headers only when the immediate peer is loopback or in web.trusted_proxies.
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

func clientIP(r *http.Request) string {
	return clientIPWithTrustedProxies(r, nil)
}

func (s *Server) clientIP(r *http.Request) string {
	var trusted []string
	if s != nil {
		trusted = s.snapshotConfig().Web.TrustedProxies
	}
	return clientIPWithTrustedProxies(r, trusted)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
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

func (s *Server) isAuthenticated(r *http.Request) bool {
	expected := s.currentAuthToken()
	if expected == "" {
		return false
	}

	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			provided := strings.TrimSpace(parts[1])
			if constantTimeEqual(provided, expected) {
				return true
			}
		}
	}

	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		if constantTimeEqual(c.Value, expected) {
			return true
		}
	}
	return false
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) checkAuthWithRateLimit(w http.ResponseWriter, r *http.Request) bool {
	ip := s.clientIP(r)
	now := time.Now()
	if allowed, retryAfter := s.loginLimiter.allow(ip, now); !allowed {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts; retry later")
		return false
	}
	if !s.isAuthenticated(r) {
		s.loginLimiter.recordFailure(ip, now)
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	s.loginLimiter.reset(ip)
	return true
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.checkAuthWithRateLimit(w, r) {
			return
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
	if ip := net.ParseIP(host); ip != nil && isTrustedProxyIP(ip, trusted) {
		if xfp := r.Header.Get("X-Forwarded-Proto"); xfp != "" {
			first := strings.TrimSpace(strings.Split(xfp, ",")[0])
			if strings.EqualFold(first, "https") {
				return true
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
	if err := decodeJSON(r, &req); err != nil {
		s.loginLimiter.recordFailure(ip, now)
		writeError(w, http.StatusBadRequest, "invalid request body")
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

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(lim)
	return dec.Decode(dst)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, maxRequestBodyBytes)
	data, err := io.ReadAll(lim)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return err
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
