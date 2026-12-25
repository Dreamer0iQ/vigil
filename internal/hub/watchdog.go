package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	defaultWatchdogCoalesceWindow = 2 * time.Second
	massOutageSummaryThreshold    = 3
	maxWatchdogNotifyQueue        = 256
	defaultAsyncNotifyTimeout     = 15 * time.Second
)

var watchdogEgressOpts = netguard.Options{
	AllowLoopback: false,
	AllowPrivate:  true,
}

func isBlockedEgressIP(addr netip.Addr) (string, bool) {
	return netguard.BlockReason(addr, watchdogEgressOpts)
}

func safeEgressDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return netguard.DialContext(watchdogEgressOpts, base)
}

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
// Outbound notifications are dispatched asynchronously via a bounded coalescing worker so slow
// notifiers (e.g. Telegram 429 retries) never stall offline detection or closeSessionsNow.
func (s *Server) CheckHeartbeats(ctx context.Context, now time.Time) {
	s.mu.RLock()
	startedAt := s.startedAt
	s.mu.RUnlock()
	if !startedAt.IsZero() && now.Sub(startedAt) < s.cfg.HeartbeatTimeout {
		return
	}

	s.pruneExpiredVulnBatches(now)

	nodes := s.ListNodes()
	var staleSessions []*nodeSession
	var busEvents []core.BusEvent
	var offlineIncidents []*core.Incident

	for _, snap := range nodes {
		lock := s.getNodeLock(snap.ID)
		lock.Lock()
		dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)

		s.mu.RLock()
		node, ok := s.nodes[snap.ID]
		_, hasSession := s.conns[snap.ID]
		s.mu.RUnlock()
		if !ok {
			node = snap
		}

		shouldMonitor := node.Status == core.NodeStatusOnline || (node.Status == core.NodeStatusTampered && hasSession)
		if !shouldMonitor || now.Sub(node.LastHeartbeat) <= s.cfg.HeartbeatTimeout {
			dbCancel()
			lock.Unlock()
			continue
		}

		if node.Status != core.NodeStatusTampered {
			node.Status = core.NodeStatusOffline
		}
		s.refreshCloudBindingFromStore(dbCtx, &node)
		node.UpdatedAt = now
		s.saveNode(dbCtx, node)

		var tail []core.SignedEvent
		hasRecentMayday := false
		var tailErr error
		if s.cfg.Store != nil {
			afterSeq := int64(0)
			if node.LastSeq > maxDeadmanEvidenceCount {
				afterSeq = node.LastSeq - maxDeadmanEvidenceCount
			}
			evs, err := s.cfg.Store.ListSignedEvents(dbCtx, node.ID, afterSeq, maxDeadmanEvidenceCount)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				tailErr = err
				s.log.Warn("watchdog failed to load recent signed events; refusing to downgrade verdict to outage",
					"node_id", node.ID, "err", err)
			} else if err == nil {
				tail = evs
				for _, ev := range tail {
					if isMaydayEventType(ev.EventType) {
						hasRecentMayday = true
						break
					}
				}
			}
		}

		verdict := core.VerdictOutage
		recAction := core.ActionManual
		if node.Status == core.NodeStatusTampered || hasRecentMayday {
			verdict = core.VerdictCompromise
			recAction = core.ActionCloudKill
		} else if tailErr != nil {
			// Fail closed: do not falsely downgrade to VerdictOutage when recent event_chain
			// could not be inspected to rule out a pre-silence MAYDAY.
			verdict = core.VerdictCompromise
		}

		summary := fmt.Sprintf("Dead-Man's heartbeat timeout: node %s (%s) silent for %s",
			node.Name, node.ID, now.Sub(node.LastHeartbeat).Round(time.Second))
		evidence := map[string]any{
			"node_id":        node.ID,
			"last_heartbeat": node.LastHeartbeat,
			"timeout_sec":    int(s.cfg.HeartbeatTimeout.Seconds()),
			"last_events":    tail,
		}
		if tailErr != nil {
			summary += " (warning: recent event_chain lookup failed; cannot rule out MAYDAY)"
			evidence["event_tail_error"] = tailErr.Error()
		}
		createdInc := s.saveHubIncidentLocked(dbCtx, node, "NODE_HEARTBEAT_TIMEOUT", "heartbeat_timeout:"+node.ID, summary,
			core.SeverityCritical, verdict, recAction, "high", evidence)

		stale := s.evictSession(node.ID, nil)
		dbCancel()
		lock.Unlock()

		if stale != nil {
			staleSessions = append(staleSessions, stale)
		}
		if createdInc != nil {
			busEvents = append(busEvents, core.BusEvent{
				Type:       "incident_created",
				NodeID:     createdInc.NodeID,
				IncidentID: createdInc.ID,
				Payload:    *createdInc,
				TS:         createdInc.CreatedAt,
			})
			offlineIncidents = append(offlineIncidents, createdInc)
		}
		busEvents = append(busEvents, core.BusEvent{
			Type:   "node_offline",
			NodeID: node.ID,
			Payload: map[string]any{
				"node_id":     node.ID,
				"name":        node.Name,
				"last_events": tail,
			},
			TS: now,
		})
	}

	// Immediately tear down all stale WebSocket sessions and emit internal bus events
	// without waiting for outbound Telegram/webhook delivery.
	closeSessionsNow(staleSessions)
	for _, ev := range busEvents {
		s.publishBus(ev)
	}
	for _, inc := range offlineIncidents {
		s.enqueueWatchdogIncident(inc)
	}
}

func (s *Server) enqueueWatchdogIncident(inc *core.Incident) {
	if inc == nil || s.cfg.Notifier == nil {
		return
	}
	s.ensureNotifyWorkers()
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return
	}
	select {
	case s.watchdogNotifyCh <- inc:
	default:
		s.log.Warn("watchdog notification queue full; dropping offline alert", "node_id", inc.NodeID, "incident_id", inc.ID)
	}
}

func (s *Server) watchdogNotifyLoop(ctx context.Context) {
	for {
		var first *core.Incident
		select {
		case <-ctx.Done():
			return
		case inc := <-s.watchdogNotifyCh:
			if inc == nil {
				continue
			}
			first = inc
		}

		batch := []*core.Incident{first}
		s.mu.RLock()
		window := s.watchdogCoalesceWindow
		s.mu.RUnlock()
		if window <= 0 {
			window = defaultWatchdogCoalesceWindow
		}

		timer := time.NewTimer(window)
	collect:
		for len(batch) < maxWatchdogNotifyQueue {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case inc := <-s.watchdogNotifyCh:
				if inc != nil {
					batch = append(batch, inc)
				}
			case <-timer.C:
				break collect
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}

		if s.cfg.Notifier == nil {
			continue
		}
		if len(batch) >= massOutageSummaryThreshold {
			summaryInc := buildMassOutageIncident(batch)
			nCtx, cancel := context.WithTimeout(ctx, defaultAsyncNotifyTimeout)
			if err := s.cfg.Notifier.NotifyIncident(nCtx, summaryInc); err != nil {
				s.log.Warn("notifier failed for coalesced mass-outage alert", "nodes", len(batch), "err", err)
			}
			cancel()
			continue
		}
		for _, inc := range batch {
			if ctx.Err() != nil {
				return
			}
			nCtx, cancel := context.WithTimeout(ctx, defaultAsyncNotifyTimeout)
			if err := s.cfg.Notifier.NotifyIncident(nCtx, inc); err != nil {
				s.log.Warn("notifier failed for watchdog incident", "incident_id", inc.ID, "node_id", inc.NodeID, "err", err)
			}
			cancel()
		}
	}
}

func buildMassOutageIncident(batch []*core.Incident) *core.Incident {
	now := time.Now().UTC()
	verdict := core.VerdictOutage
	recAction := core.ActionManual
	nodeIDs := make([]string, 0, len(batch))
	seen := make(map[string]struct{}, len(batch))
	for _, inc := range batch {
		if inc == nil {
			continue
		}
		if inc.Verdict == core.VerdictCompromise {
			verdict = core.VerdictCompromise
			recAction = core.ActionCloudKill
		}
		if _, dup := seen[inc.NodeID]; !dup {
			seen[inc.NodeID] = struct{}{}
			nodeIDs = append(nodeIDs, inc.NodeID)
		}
	}
	shown := nodeIDs
	more := 0
	if len(shown) > 20 {
		more = len(shown) - 20
		shown = shown[:20]
	}
	summary := fmt.Sprintf("Mass node outage: %d nodes lost heartbeat simultaneously (%s)", len(nodeIDs), strings.Join(shown, ", "))
	if more > 0 {
		summary += fmt.Sprintf(" ... and %d more", more)
	}
	evBytes, _ := json.Marshal(map[string]any{
		"offline_count": len(nodeIDs),
		"node_ids":      nodeIDs,
	})
	idRand, _ := GenerateToken(8)
	return &core.Incident{
		ID:                "inc-mass-" + idRand,
		NodeID:            "fleet",
		Source:            "hub",
		Title:             fmt.Sprintf("NODE_HEARTBEAT_TIMEOUT: %d nodes offline", len(nodeIDs)),
		Severity:          core.SeverityCritical,
		Verdict:           verdict,
		Summary:           summary,
		Evidence:          string(evBytes),
		CanResolve:        false,
		RecommendedAction: recAction,
		RiskLevel:         "high",
		Status:            core.IncidentStatusOpen,
		Fingerprint:       fmt.Sprintf("heartbeat_timeout_mass:%d", now.Unix()),
		CreatedAt:         now,
		UpdatedAt:         now,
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

	opts := watchdogEgressOpts
	s.mu.RLock()
	if s.allowLoopbackProbe {
		opts.AllowLoopback = true
	}
	s.mu.RUnlock()
	dialFn := netguard.DialContext(opts, &net.Dialer{Timeout: s.cfg.ProbeTimeout})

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
		var tr *http.Transport
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = base.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.Proxy = nil
		tr.DialContext = dialFn
		defer tr.CloseIdleConnections()

		client := &http.Client{
			Timeout:   s.cfg.ProbeTimeout,
			Transport: tr,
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

	conn, err := dialFn(pctx, "tcp", addr)
	res.Latency = time.Since(start)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	_ = conn.Close()
	res.Reachable = true
	return res, nil
}
