package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vigil/internal/core"
)

func (s *Server) tryAcquireSSESlot(ipKey string) (bool, string) {
	globalLimit := s.maxSSEClients
	if globalLimit <= 0 {
		globalLimit = defaultMaxSSEClients
	}
	perIPLimit := s.maxSSEClientsPerIP
	if perIPLimit <= 0 {
		perIPLimit = defaultMaxSSEClientsPerIP
	}

	s.sseIPMu.Lock()
	defer s.sseIPMu.Unlock()
	if s.sseClientsByIP == nil {
		s.sseClientsByIP = make(map[string]int)
	}
	if s.sseClientsByIP[ipKey] >= perIPLimit {
		return false, "too many concurrent SSE streams from this IP"
	}
	if int(s.sseClients.Load()) >= globalLimit {
		return false, "too many concurrent SSE clients"
	}
	s.sseClientsByIP[ipKey]++
	s.sseClients.Add(1)
	return true, ""
}

func (s *Server) releaseSSESlot(ipKey string) {
	s.sseIPMu.Lock()
	if s.sseClientsByIP != nil {
		if cur := s.sseClientsByIP[ipKey]; cur <= 1 {
			delete(s.sseClientsByIP, ipKey)
		} else {
			s.sseClientsByIP[ipKey] = cur - 1
		}
	}
	s.sseClients.Add(-1)
	s.sseIPMu.Unlock()
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	sessionHash, _ := r.Context().Value(authSessionHashContextKey{}).(string)
	if sessionHash == "" && s.authMethod(r) == authCookie {
		if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
			sessionHash = sha256Hex(c.Value)
		}
	}

	streamCtx := r.Context()
	if sessionHash != "" {
		var cancel context.CancelFunc
		streamCtx, cancel = context.WithCancel(r.Context())
		defer cancel()
		cancelID, registered := s.sessions.registerSSEByHash(sessionHash, s.currentAuthToken(), cancel, time.Now())
		if !registered {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		defer s.sessions.unregisterSSEByHash(sessionHash, cancelID)
	}

	ipKey := rateLimitKey(s.clientIP(r))
	if acquired, reason := s.tryAcquireSSESlot(ipKey); !acquired {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, reason)
		return
	}
	defer s.releaseSSESlot(ipKey)

	var ch <-chan core.BusEvent
	var unsub func()
	if s.deps.EventBus != nil {
		ch, unsub = s.deps.EventBus.Subscribe(128)
		defer unsub()
	}

	rc := http.NewResponseController(w)
	writeDeadline := s.sseWriteTimeout
	if writeDeadline <= 0 {
		writeDeadline = defaultSSEWriteDeadline
	}
	writeAndFlush := func(payload string) error {
		_ = rc.SetWriteDeadline(time.Now().Add(writeDeadline))
		if _, err := io.WriteString(w, payload); err != nil {
			return err
		}
		if err := rc.Flush(); err != nil {
			if errors.Is(err, http.ErrNotSupported) {
				flusher.Flush()
			} else {
				return err
			}
		}
		// Clear the write deadline while idle between events so long quiet intervals
		// never trip an expired deadline before the next event write begins.
		_ = rc.SetWriteDeadline(time.Time{})
		return nil
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if err := writeAndFlush("event: ready\ndata: {\"ok\":true}\n\n"); err != nil {
		return
	}

	interval := s.keepaliveEvery
	if interval <= 0 {
		interval = defaultSSEKeepalive
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	select {
	case <-streamCtx.Done():
		return
	case <-s.stopCh:
		return
	default:
	}

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			if sessionHash != "" && !s.sessions.validateByHash(sessionHash, s.currentAuthToken(), time.Now()) {
				return
			}
			if err := writeAndFlush(": keepalive\n\n"); err != nil {
				return
			}
		case ev, open := <-ch:
			if !open {
				return
			}
			if sessionHash != "" && !s.sessions.validateByHash(sessionHash, s.currentAuthToken(), time.Now()) {
				return
			}
			evType := ev.Type
			if evType == "" {
				evType = "message"
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			redacted := s.redact(string(data))
			redacted = strings.ReplaceAll(redacted, "\r", "")
			redacted = strings.ReplaceAll(redacted, "\n", " ")
			if err := writeAndFlush(fmt.Sprintf("event: %s\ndata: %s\n\n", sanitizeEventName(evType), redacted)); err != nil {
				return
			}
		}
	}
}

func sanitizeEventName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "message"
	}
	return b.String()
}
