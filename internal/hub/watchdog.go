package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/core"
)

func (s *Server) watchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.CheckHeartbeats(ctx, time.Now().UTC())
		}
	}
}

// CheckHeartbeats inspects all online (and active tampered) nodes and marks any that exceeded HeartbeatTimeout
// as offline while emitting a SeverityCritical alert with the last 10 preserved event_chain entries.
func (s *Server) CheckHeartbeats(ctx context.Context, now time.Time) {
	nodes := s.ListNodes()
	for _, snap := range nodes {
		lock := s.getNodeLock(snap.ID)
		lock.Lock()

		s.mu.RLock()
		node, ok := s.nodes[snap.ID]
		_, hasSession := s.conns[snap.ID]
		s.mu.RUnlock()
		if !ok {
			node = snap
		}

		shouldMonitor := node.Status == core.NodeStatusOnline || (node.Status == core.NodeStatusTampered && hasSession)
		if !shouldMonitor || now.Sub(node.LastHeartbeat) <= s.cfg.HeartbeatTimeout {
			lock.Unlock()
			continue
		}

		node.Status = core.NodeStatusOffline
		node.UpdatedAt = now
		s.saveNode(ctx, node)

		var tail []core.SignedEvent
		if s.cfg.Store != nil {
			afterSeq := int64(0)
			if node.LastSeq > maxDeadmanEvidenceCount {
				afterSeq = node.LastSeq - maxDeadmanEvidenceCount
			}
			if evs, err := s.cfg.Store.ListSignedEvents(ctx, node.ID, afterSeq, maxDeadmanEvidenceCount); err == nil {
				tail = evs
			}
		}

		summary := fmt.Sprintf("Dead-Man's heartbeat timeout: node %s (%s) silent for %s",
			node.Name, node.ID, now.Sub(node.LastHeartbeat).Round(time.Second))
		createdInc := s.saveCriticalIncidentLocked(ctx, node, "NODE_HEARTBEAT_TIMEOUT", "heartbeat_timeout:"+node.ID, summary, map[string]any{
			"node_id":        node.ID,
			"last_heartbeat": node.LastHeartbeat,
			"timeout_sec":    int(s.cfg.HeartbeatTimeout.Seconds()),
			"last_events":    tail,
		})

		s.mu.Lock()
		stale := s.conns[node.ID]
		delete(s.conns, node.ID)
		s.mu.Unlock()
		lock.Unlock()

		s.dispatchCriticalIncident(ctx, createdInc)
		s.publishBus(core.BusEvent{
			Type:   "node_offline",
			NodeID: node.ID,
			Payload: map[string]any{
				"node_id":     node.ID,
				"name":        node.Name,
				"last_events": tail,
			},
			TS: now,
		})
		if stale != nil {
			stale.close(websocket.StatusGoingAway, "heartbeat timeout")
		}
	}
}

// ProbeNodeExternal checks HTTP/HTTPS or TCP availability directly from the hub,
// independent of the monitored node's local agent.
func (s *Server) ProbeNodeExternal(ctx context.Context, targetURL string) (ProbeResult, error) {
	start := time.Now()
	res := ProbeResult{
		Target:    targetURL,
		CheckedAt: start.UTC(),
	}

	target := strings.TrimSpace(targetURL)
	if target == "" {
		res.Error = "empty probe target"
		return res, errors.New(res.Error)
	}

	pctx, cancel := context.WithTimeout(ctx, s.cfg.ProbeTimeout)
	defer cancel()

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		res.Scheme = "http"
		if strings.HasPrefix(target, "https://") {
			res.Scheme = "https"
		}
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, target, nil)
		if err != nil {
			res.Error = err.Error()
			res.Latency = time.Since(start)
			return res, err
		}
		client := &http.Client{
			Timeout: s.cfg.ProbeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Do(req)
		res.Latency = time.Since(start)
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		_ = resp.Body.Close()
		res.StatusCode = resp.StatusCode
		res.Reachable = resp.StatusCode < 500
		if !res.Reachable {
			res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return res, errors.New(res.Error)
		}
		return res, nil
	}

	addr := target
	res.Scheme = "tcp"
	if strings.HasPrefix(target, "tcp://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			res.Error = fmt.Sprintf("invalid tcp probe target %q", target)
			res.Latency = time.Since(start)
			return res, errors.New(res.Error)
		}
		addr = u.Host
	}

	var d net.Dialer
	conn, err := d.DialContext(pctx, "tcp", addr)
	res.Latency = time.Since(start)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	_ = conn.Close()
	res.Reachable = true
	return res, nil
}
