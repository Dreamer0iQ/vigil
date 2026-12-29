package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxWebSessions = 512
	webSessionTTL  = 7 * 24 * time.Hour
)

type authKind int

const (
	authNone authKind = iota
	authBearer
	authCookie
)

type authSessionHashContextKey struct{}

type webSession struct {
	seq        uint64
	tokenHash  string
	createdAt  time.Time
	expiresAt  time.Time
	sseCancels map[uint64]context.CancelFunc
}

type sessionStore struct {
	mu            sync.Mutex
	maxSessions   int
	ttl           time.Duration
	nextSeq       uint64
	nextCancelID  uint64
	lastTokenHash string
	sessions      map[string]*webSession
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newSessionStore(maxSessions int, ttl time.Duration, initialToken string) *sessionStore {
	if maxSessions <= 0 {
		maxSessions = maxWebSessions
	}
	if ttl <= 0 {
		ttl = webSessionTTL
	}
	ss := &sessionStore{
		maxSessions: maxSessions,
		ttl:         ttl,
		sessions:    make(map[string]*webSession),
	}
	if initialToken != "" {
		ss.lastTokenHash = sha256Hex(initialToken)
	}
	return ss
}

func collectCancelsLocked(sess *webSession, dst []context.CancelFunc) []context.CancelFunc {
	if sess == nil || len(sess.sseCancels) == 0 {
		return dst
	}
	for _, fn := range sess.sseCancels {
		if fn != nil {
			dst = append(dst, fn)
		}
	}
	sess.sseCancels = nil
	return dst
}

func (ss *sessionStore) pruneLocked(tokHash string, now time.Time) []context.CancelFunc {
	var cancels []context.CancelFunc
	for k, sess := range ss.sessions {
		if sess == nil || !now.Before(sess.expiresAt) || (tokHash != "" && !constantTimeEqual(sess.tokenHash, tokHash)) {
			cancels = collectCancelsLocked(sess, cancels)
			delete(ss.sessions, k)
		}
	}
	return cancels
}

func (ss *sessionStore) syncToken(expectedToken string, now time.Time) {
	if ss == nil || expectedToken == "" {
		return
	}
	tokHash := sha256Hex(expectedToken)
	var cancels []context.CancelFunc
	ss.mu.Lock()
	if ss.lastTokenHash != tokHash {
		cancels = ss.pruneLocked(tokHash, now)
		ss.lastTokenHash = tokHash
	}
	ss.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (ss *sessionStore) create(expectedToken string, now time.Time) (string, error) {
	if ss == nil {
		return "", errors.New("session store unavailable")
	}
	var raw [32]byte
	if _, err := cryptoRandRead(raw[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	sessionID := base64.RawURLEncoding.EncodeToString(raw[:])
	sidHash := sha256Hex(sessionID)
	tokHash := sha256Hex(expectedToken)

	var cancels []context.CancelFunc
	ss.mu.Lock()
	cancels = ss.pruneLocked(tokHash, now)
	ss.lastTokenHash = tokHash

	for len(ss.sessions) >= ss.maxSessions {
		var (
			oldestKey string
			oldestAt  time.Time
			oldestSeq uint64
		)
		for k, sess := range ss.sessions {
			if oldestKey == "" ||
				sess.createdAt.Before(oldestAt) ||
				(sess.createdAt.Equal(oldestAt) && sess.seq < oldestSeq) {
				oldestKey = k
				oldestAt = sess.createdAt
				oldestSeq = sess.seq
			}
		}
		if oldestKey == "" {
			break
		}
		cancels = collectCancelsLocked(ss.sessions[oldestKey], cancels)
		delete(ss.sessions, oldestKey)
	}

	ss.nextSeq++
	ss.sessions[sidHash] = &webSession{
		seq:       ss.nextSeq,
		tokenHash: tokHash,
		createdAt: now,
		expiresAt: now.Add(ss.ttl),
	}
	ss.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return sessionID, nil
}

func (ss *sessionStore) validate(sessionID, expectedToken string, now time.Time) bool {
	if ss == nil || sessionID == "" || expectedToken == "" {
		return false
	}
	return ss.validateByHash(sha256Hex(sessionID), expectedToken, now)
}

func (ss *sessionStore) validateByHash(sidHash, expectedToken string, now time.Time) bool {
	if ss == nil || sidHash == "" || expectedToken == "" {
		return false
	}
	tokHash := sha256Hex(expectedToken)

	var cancels []context.CancelFunc
	valid := false
	ss.mu.Lock()
	if ss.lastTokenHash != tokHash {
		cancels = ss.pruneLocked(tokHash, now)
		ss.lastTokenHash = tokHash
	}
	if sess, ok := ss.sessions[sidHash]; ok {
		if !now.Before(sess.expiresAt) || !constantTimeEqual(sess.tokenHash, tokHash) {
			cancels = collectCancelsLocked(sess, cancels)
			delete(ss.sessions, sidHash)
		} else {
			valid = true
		}
	}
	ss.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return valid
}

func (ss *sessionStore) revoke(sessionID string) {
	if ss == nil || sessionID == "" {
		return
	}
	sidHash := sha256Hex(sessionID)
	var cancels []context.CancelFunc
	ss.mu.Lock()
	if sess, ok := ss.sessions[sidHash]; ok {
		cancels = collectCancelsLocked(sess, cancels)
		delete(ss.sessions, sidHash)
	}
	ss.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (ss *sessionStore) registerSSE(sessionID, expectedToken string, cancel context.CancelFunc, now time.Time) (uint64, bool) {
	if ss == nil || sessionID == "" || expectedToken == "" || cancel == nil {
		return 0, false
	}
	return ss.registerSSEByHash(sha256Hex(sessionID), expectedToken, cancel, now)
}

func (ss *sessionStore) registerSSEByHash(sidHash, expectedToken string, cancel context.CancelFunc, now time.Time) (uint64, bool) {
	if ss == nil || sidHash == "" || expectedToken == "" || cancel == nil {
		return 0, false
	}
	tokHash := sha256Hex(expectedToken)

	var (
		cancels  []context.CancelFunc
		cancelID uint64
		ok       bool
	)
	ss.mu.Lock()
	if ss.lastTokenHash != tokHash {
		cancels = ss.pruneLocked(tokHash, now)
		ss.lastTokenHash = tokHash
	}
	if sess, exists := ss.sessions[sidHash]; exists {
		if !now.Before(sess.expiresAt) || !constantTimeEqual(sess.tokenHash, tokHash) {
			cancels = collectCancelsLocked(sess, cancels)
			delete(ss.sessions, sidHash)
		} else {
			ss.nextCancelID++
			cancelID = ss.nextCancelID
			if sess.sseCancels == nil {
				sess.sseCancels = make(map[uint64]context.CancelFunc)
			}
			sess.sseCancels[cancelID] = cancel
			ok = true
		}
	}
	ss.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return cancelID, ok
}

func (ss *sessionStore) unregisterSSEByHash(sidHash string, cancelID uint64) {
	if ss == nil || sidHash == "" || cancelID == 0 {
		return
	}
	ss.mu.Lock()
	if sess, exists := ss.sessions[sidHash]; exists && sess.sseCancels != nil {
		delete(sess.sseCancels, cancelID)
	}
	ss.mu.Unlock()
}

func (ss *sessionStore) cancelAll() {
	if ss == nil {
		return
	}
	var cancels []context.CancelFunc
	ss.mu.Lock()
	for _, sess := range ss.sessions {
		cancels = collectCancelsLocked(sess, cancels)
	}
	ss.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (s *Server) currentAuthToken() string {
	s.cfgMu.RLock()
	cfgTok := strings.TrimSpace(s.deps.Config.Web.AuthToken)
	s.cfgMu.RUnlock()
	tok := cfgTok
	if tok == "" {
		tok = s.authToken
	}
	if tok != "" && s.sessions != nil {
		s.sessions.syncToken(tok, time.Now())
	}
	return tok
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
		if s.sessions != nil && s.sessions.validate(c.Value, expected, time.Now()) {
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
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			writeError(w, http.StatusForbidden, "cross-origin or same-site request blocked")
			return false
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if origin != "" {
		if !s.originMatchesRequest(origin, r, false) {
			writeError(w, http.StatusForbidden, "origin mismatch")
			return false
		}
	} else if ref != "" {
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
	// Reject bodiless cookie-authenticated mutations when Sec-Fetch-Site, Origin,
	// Referer, and application/json Content-Type are all absent (legacy/form CSRF gap).
	if sfs == "" && origin == "" && ref == "" && !isJSONContentType(ct) {
		writeError(w, http.StatusForbidden, "missing same-origin header or application/json Content-Type")
		return false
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
		writeRateLimitExceeded(w, retryAfter, "too many failed authentication attempts; retry later")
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
		if kind == authCookie {
			if isMutatingMethod(r.Method) {
				if !s.checkCookieCSRF(w, r) {
					return
				}
			}
			if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
				r = r.WithContext(context.WithValue(r.Context(), authSessionHashContextKey{}, sha256Hex(c.Value)))
			}
		}
		next(w, r)
	}
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	expected := s.currentAuthToken()
	authenticated := false
	if expected != "" && s.sessions != nil {
		if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
			authenticated = s.sessions.validate(c.Value, expected, time.Now())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": authenticated})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	now := time.Now()
	if allowed, retryAfter := s.loginLimiter.allow(ip, now); !allowed {
		writeRateLimitExceeded(w, retryAfter, "too many failed login attempts; retry later")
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
	sessionID, err := s.sessions.create(expected, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.loginLimiter.reset(ip)
	// #nosec G124 -- Secure is enabled dynamically via s.isHTTPS(r) so loopback HTTP dashboard login works
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.isHTTPS(r),
		MaxAge:   int(webSessionTTL / time.Second),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		if !s.checkCookieCSRF(w, r) {
			return
		}
		if s.sessions != nil {
			s.sessions.revoke(c.Value)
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
