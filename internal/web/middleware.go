package web

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBodyReadTimeout   = 10 * time.Second
	defaultWriteDeadline     = 30 * time.Second
	longRunningWriteDeadline = 120 * time.Second
	patchWriteDeadline       = 300 * time.Second
)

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

func matchSingleSegmentPath(urlPath, prefix, suffix string) bool {
	rest, ok := strings.CutPrefix(urlPath, prefix)
	if !ok {
		return false
	}
	mid, ok := strings.CutSuffix(rest, suffix)
	if !ok {
		return false
	}
	return mid != "" && !strings.Contains(mid, "/")
}

func writeDeadlineForPath(urlPath string) (time.Duration, bool) {
	if urlPath == "/api/stream" {
		return 0, false
	}
	switch urlPath {
	case "/api/ask", "/api/hunt", "/api/clean", "/api/scan", "/api/vulns/scan":
		return longRunningWriteDeadline, true
	}
	if matchSingleSegmentPath(urlPath, "/api/vulns/", "/patch") {
		return patchWriteDeadline, true
	}
	if matchSingleSegmentPath(urlPath, "/api/vulns/", "/patch-plan") ||
		matchSingleSegmentPath(urlPath, "/api/incidents/", "/resolve") ||
		matchSingleSegmentPath(urlPath, "/api/incidents/", "/analyze") ||
		matchSingleSegmentPath(urlPath, "/api/nodes/", "/cloud") {
		return longRunningWriteDeadline, true
	}
	return defaultWriteDeadline, true
}

func (s *Server) withWriteDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if d, hasDeadline := writeDeadlineForPath(r.URL.Path); hasDeadline {
			_ = rc.SetWriteDeadline(time.Now().Add(d))
		} else {
			_ = rc.SetWriteDeadline(time.Time{})
		}
		next.ServeHTTP(w, r)
	})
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

// JSON & parameter helpers.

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
