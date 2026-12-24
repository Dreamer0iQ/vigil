package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vigil/internal/core"
)

func (s *Server) tryAcquireSSESlot(limit int32) bool {
	for {
		cur := s.sseClients.Load()
		if cur >= limit {
			return false
		}
		if s.sseClients.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	limit := s.maxSSEClients
	if limit <= 0 {
		limit = defaultMaxSSEClients
	}
	if !s.tryAcquireSSESlot(int32(limit)) {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "too many concurrent SSE clients")
		return
	}
	defer s.sseClients.Add(-1)

	var ch <-chan core.BusEvent
	var unsub func()
	if s.deps.EventBus != nil {
		ch, unsub = s.deps.EventBus.Subscribe(128)
		defer unsub()
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(w, "event: ready\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	interval := s.keepaliveEvery
	if interval <= 0 {
		interval = defaultSSEKeepalive
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	select {
	case <-s.stopCh:
		return
	default:
	}

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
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
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", sanitizeEventName(evType), redacted); err != nil {
				return
			}
			flusher.Flush()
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
