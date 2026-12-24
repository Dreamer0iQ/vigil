package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"vigil/internal/core"
)

var blockedEgressPrefixes = []struct {
	prefix netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local / cloud metadata"},
	{netip.MustParsePrefix("fe80::/10"), "IPv6 link-local"},
	{netip.MustParsePrefix("fd00:ec2::254/128"), "AWS IPv6 metadata"},
	{netip.MustParsePrefix("100.100.100.200/32"), "Alibaba Cloud metadata"},
	{netip.MustParsePrefix("192.0.0.192/32"), "Oracle Cloud metadata"},
	{netip.MustParsePrefix("64:ff9b::/96"), "IPv4/IPv6 NAT64 translation"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "RFC 8215 NAT64 local-use translation"},
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified / this-network"},
}

func isBlockedEgressIP(addr netip.Addr) (string, bool) {
	if !addr.IsValid() {
		return "invalid IP", true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return "unspecified address", true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "link-local address", true
	}
	for _, b := range blockedEgressPrefixes {
		if b.prefix.Contains(addr) {
			return b.reason, true
		}
	}
	return "", false
}

func safeEgressDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("egress dial invalid address %q: %w", address, err)
		}
		if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
			if reason, blocked := isBlockedEgressIP(ip); blocked {
				return nil, fmt.Errorf("egress SSRF blocked for %s (%s)", ip.Unmap(), reason)
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("egress dial: no IP addresses resolved for %q", host)
		}
		validIPs := make([]netip.Addr, 0, len(ips))
		for _, ipAddr := range ips {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if reason, blocked := isBlockedEgressIP(addr); blocked {
				return nil, fmt.Errorf("egress SSRF blocked for %s -> %s (%s)", host, addr, reason)
			}
			validIPs = append(validIPs, addr)
		}
		if len(validIPs) == 0 {
			return nil, fmt.Errorf("egress dial: no usable IP addresses resolved for %q", host)
		}
		var lastErr error
		for _, ip := range validIPs {
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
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
func (s *Server) CheckHeartbeats(ctx context.Context, now time.Time) {
	s.mu.RLock()
	startedAt := s.startedAt
	s.mu.RUnlock()
	if !startedAt.IsZero() && now.Sub(startedAt) < s.cfg.HeartbeatTimeout {
		return
	}

	nodes := s.ListNodes()
	var staleSessions []*nodeSession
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
		if s.cfg.Store != nil {
			afterSeq := int64(0)
			if node.LastSeq > maxDeadmanEvidenceCount {
				afterSeq = node.LastSeq - maxDeadmanEvidenceCount
			}
			if evs, err := s.cfg.Store.ListSignedEvents(dbCtx, node.ID, afterSeq, maxDeadmanEvidenceCount); err == nil {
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
		}

		summary := fmt.Sprintf("Dead-Man's heartbeat timeout: node %s (%s) silent for %s",
			node.Name, node.ID, now.Sub(node.LastHeartbeat).Round(time.Second))
		createdInc := s.saveHubIncidentLocked(dbCtx, node, "NODE_HEARTBEAT_TIMEOUT", "heartbeat_timeout:"+node.ID, summary,
			core.SeverityCritical, verdict, recAction, "high", map[string]any{
				"node_id":        node.ID,
				"last_heartbeat": node.LastHeartbeat,
				"timeout_sec":    int(s.cfg.HeartbeatTimeout.Seconds()),
				"last_events":    tail,
			})

		stale := s.evictSession(node.ID, nil)
		dbCancel()
		lock.Unlock()

		if stale != nil {
			staleSessions = append(staleSessions, stale)
		}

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
	}
	closeSessionsNow(staleSessions)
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

	dialFn := safeEgressDialContext(&net.Dialer{Timeout: s.cfg.ProbeTimeout})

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
