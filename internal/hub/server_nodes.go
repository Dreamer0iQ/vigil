package hub

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/core"
)

const (
	pubkeyBaselinePrefix        = "hub:node_pubkey:"
	identityTamperAlertCooldown = 5 * time.Minute
	defaultPendingBinaryTTL     = 24 * time.Hour
	maxSpoofTrackers            = 4096
	maxAsyncAlertQueue          = 256
)

var reValidNodeID = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)

type joinToken struct {
	token      string
	name       string
	expiresAt  time.Time
	used       bool
	inProgress bool
}

func (s *Server) ensureNotifyWorkers() {
	s.notifyStartOnce.Do(func() {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		nCtx, nCancel := context.WithCancel(context.Background())
		s.notifyCancel = nCancel
		s.wg.Add(2)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.watchdogNotifyLoop(nCtx)
		}()
		go func() {
			defer s.wg.Done()
			s.asyncAlertLoop(nCtx)
		}()
	})
}

func (s *Server) asyncAlertLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case fn := <-s.asyncAlertCh:
			if fn == nil {
				continue
			}
			aCtx, cancel := context.WithTimeout(ctx, defaultAsyncNotifyTimeout)
			fn(aCtx)
			cancel()
		}
	}
}

func (s *Server) enqueueAsyncAlert(fn func(context.Context)) {
	if fn == nil {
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
	case s.asyncAlertCh <- fn:
	default:
		s.log.Warn("hub async alert queue full; dropping alert notification")
	}
}

func isValidNodeID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	return reValidNodeID.MatchString(id)
}

func (s *Server) isReservedNodeID(id string) bool {
	if strings.EqualFold(id, "local") {
		return true
	}
	if local := strings.TrimSpace(s.cfg.LocalNodeName); local != "" && id == local {
		return true
	}
	return false
}

func (s *Server) scheduleHeartbeatTimeoutResolve(nodeID string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.hbResolvePending[nodeID] = true
	if s.hbResolveRunning[nodeID] {
		s.mu.Unlock()
		return
	}
	s.hbResolveRunning[nodeID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	go func(id string) {
		defer s.wg.Done()
		for {
			s.mu.Lock()
			if s.closed || !s.hbResolvePending[id] {
				delete(s.hbResolvePending, id)
				delete(s.hbResolveRunning, id)
				s.mu.Unlock()
				return
			}
			s.hbResolvePending[id] = false
			s.mu.Unlock()

			rCtx, rCancel := context.WithTimeout(context.Background(), defaultIngestDBTimeout)
			lock := s.getNodeLock(id)
			lock.Lock()
			s.resolveHeartbeatTimeoutIncident(rCtx, id)
			lock.Unlock()
			rCancel()
		}
	}(nodeID)
}

// checkBinarySHA256 compares reportedSHA against node.BinarySHA256 (and PendingBinarySHA256)
// in Hello-handshake mode.
func (s *Server) checkBinarySHA256(ctx context.Context, node *core.NodeInfo, reportedSHA string) (mismatch bool, reason string, notify bool) {
	mismatch, reason, notify, _ = s.checkBinarySHA256Mode(ctx, node, reportedSHA, true)
	return mismatch, reason, notify
}

// checkBinarySHA256Mode compares reportedSHA against node.BinarySHA256 and PendingBinarySHA256
// while holding the node lock. Before flagging a mismatch, it refreshes BinarySHA256 and
// PendingBinarySHA256/PendingBinaryUntil from the persistent store so out-of-band CLI re-pins
// are picked up cleanly. Any non-ErrNotFound store error fails closed via storeErr.
//
// During a rolling upgrade window (PendingBinarySHA256 set and unexpired):
//   - Either current BinarySHA256 or PendingBinarySHA256 is accepted without tamper alerts.
//   - On the first MsgHello (isHello == true) presenting PendingBinarySHA256, it is promoted
//     to BinarySHA256 and PendingBinarySHA256/PendingBinaryUntil are cleared.
//   - Auto-pinning an empty BinarySHA256 is permitted ONLY on MsgHello (never on MsgHeartbeat).
//   - A node in NodeStatusTampered is NEVER automatically transitioned back to NodeStatusOnline;
//     quarantine can ONLY be cleared via explicit operator UnquarantineNode or RePinNode.
func (s *Server) checkBinarySHA256Mode(ctx context.Context, node *core.NodeInfo, reportedSHA string, isHello bool) (mismatch bool, reason string, notify bool, storeErr error) {
	now := time.Now().UTC()
	reported := strings.ToLower(strings.TrimSpace(reportedSHA))
	pinned := strings.ToLower(strings.TrimSpace(node.BinarySHA256))
	pending := strings.ToLower(strings.TrimSpace(node.PendingBinarySHA256))

	pendingValid := func(p string, until *time.Time) bool {
		if p == "" {
			return false
		}
		if until != nil && now.After(*until) {
			return false
		}
		return true
	}

	hasValidPending := pendingValid(pending, node.PendingBinaryUntil)
	if pending != "" && !hasValidPending {
		// Pending upgrade window expired.
		node.PendingBinarySHA256 = ""
		node.PendingBinaryUntil = nil
		pending = ""
	}

	matchesPinnedOrPending := func() bool {
		if pinned == "" {
			return true
		}
		if reported == pinned {
			return true
		}
		if hasValidPending && reported == pending {
			return true
		}
		return false
	}

	if !matchesPinnedOrPending() {
		if s.cfg.Store != nil {
			stored, err := s.cfg.Store.GetNode(ctx, node.ID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				s.log.Error("failed to refresh node record from store during binary integrity check",
					"node_id", node.ID, "err", err)
				return false, "", false, err
			}
			if err == nil && stored != nil {
				storedSHA := strings.ToLower(strings.TrimSpace(stored.BinarySHA256))
				storedPending := strings.ToLower(strings.TrimSpace(stored.PendingBinarySHA256))
				if storedSHA != pinned {
					node.BinarySHA256 = storedSHA
					pinned = storedSHA
				}
				if storedPending != pending || (stored.PendingBinaryUntil != nil && (node.PendingBinaryUntil == nil || !stored.PendingBinaryUntil.Equal(*node.PendingBinaryUntil))) {
					node.PendingBinarySHA256 = storedPending
					node.PendingBinaryUntil = stored.PendingBinaryUntil
					pending = storedPending
					hasValidPending = pendingValid(pending, node.PendingBinaryUntil)
					if pending != "" && !hasValidPending {
						node.PendingBinarySHA256 = ""
						node.PendingBinaryUntil = nil
						pending = ""
					}
				}
				if stored.Status == core.NodeStatusTampered {
					node.Status = core.NodeStatusTampered
				}
			}
		}
	}

	if !matchesPinnedOrPending() {
		gotDisplay := reported
		if gotDisplay == "" {
			gotDisplay = "<empty>"
		}
		reason = fmt.Sprintf("node %s binary_sha256 changed (pinned=%s, got=%s)", node.ID, pinned, gotDisplay)
		node.Status = core.NodeStatusTampered
		notify = s.shouldAlertBinaryMismatch(node.ID, gotDisplay)
		return true, reason, notify, nil
	}

	// Never automatically clear NodeStatusTampered (even if 0 incidents remain after retention
	// pruning or when Store == nil), and never auto-pin/promote hashes on a quarantined node.
	// Quarantine may ONLY be lifted via explicit operator UnquarantineNode or RePinNode.
	if node.Status == core.NodeStatusTampered {
		return false, "", false, nil
	}

	// Promote PendingBinarySHA256 on first MsgHello presenting the pending digest.
	if isHello && hasValidPending && reported == pending {
		node.BinarySHA256 = pending
		node.PendingBinarySHA256 = ""
		node.PendingBinaryUntil = nil
		pinned = pending
	}

	// Auto-pin when BinarySHA256 is empty ONLY on MsgHello (never on MsgHeartbeat).
	if isHello && pinned == "" && reported != "" && isValidSHA256Hex(reported) {
		node.BinarySHA256 = reported
	}

	s.clearBinaryMismatchAlert(node.ID)
	if node.Status == core.NodeStatusOffline {
		hasNonBin, hasBin, _, err := s.inspectTamperIncidents(ctx, node.ID, false)
		if err != nil {
			s.log.Warn("refusing to transition node to online due to incident lookup error",
				"node_id", node.ID, "status", node.Status, "err", err)
			return false, "", false, err
		}
		if hasNonBin || hasBin {
			node.Status = core.NodeStatusTampered
		} else {
			node.Status = core.NodeStatusOnline
		}
	}
	return false, "", false, nil
}

// RePinNode authorizes a planned binary upgrade for nodeID while keeping its
// pinned Ed25519 identity intact.
//
//   - For a healthy (non-tampered) node that already has a pinned BinarySHA256 and receives a
//     distinct non-empty newBinarySHA256, Hub stages a time-bounded PendingBinarySHA256 (24h TTL)
//     so the running binary keeps heartbeating cleanly until restarted, and promotes to
//     BinarySHA256 on the upgraded node's first MsgHello (zero-alert rolling upgrade).
//   - For a quarantined/tampered node, a node with an empty pin, or an explicit clear
//     (newBinarySHA256 == ""), Hub updates BinarySHA256 directly and clears any pending pin.
//   - Active binary_sha256 incidents are resolved (failing closed if UpdateIncidentStatus fails);
//     tampered status is restored only when no unresolved (including muted/ignored) non-binary
//     tamper incidents remain.
func (s *Server) RePinNode(ctx context.Context, nodeID, newBinarySHA256 string) (core.NodeInfo, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return core.NodeInfo{}, fmt.Errorf("node_id is required")
	}
	newBinarySHA256 = strings.ToLower(strings.TrimSpace(newBinarySHA256))
	if newBinarySHA256 != "" && !isValidSHA256Hex(newBinarySHA256) {
		return core.NodeInfo{}, fmt.Errorf("invalid binary_sha256: expected 64-character hex string")
	}

	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	defer dbCancel()

	lock := s.getNodeLock(nodeID)
	lock.Lock()

	s.mu.RLock()
	cached, hasCached := s.nodes[nodeID]
	_, hasSession := s.conns[nodeID]
	s.mu.RUnlock()

	var node core.NodeInfo
	if s.cfg.Store != nil {
		// Always refresh node state from the persistent store so out-of-band CLI re-pins
		// or cloud binding updates are never clobbered by a stale in-memory cache entry.
		stored, err := s.cfg.Store.GetNode(dbCtx, nodeID)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) && hasCached {
				node = cached
			} else {
				lock.Unlock()
				return core.NodeInfo{}, err
			}
		} else if stored != nil {
			node = *stored
			if hasCached && cached.LastHeartbeat.After(node.LastHeartbeat) {
				node.LastHeartbeat = cached.LastHeartbeat
				node.UptimeSec = cached.UptimeSec
			}
		} else if hasCached {
			node = cached
		} else {
			lock.Unlock()
			return core.NodeInfo{}, fmt.Errorf("%w: node %s", core.ErrNotFound, nodeID)
		}
	} else {
		if !hasCached {
			lock.Unlock()
			return core.NodeInfo{}, fmt.Errorf("%w: node %s", core.ErrNotFound, nodeID)
		}
		node = cached
	}

	hasNonBin := false
	var listErr error
	if s.cfg.Store != nil {
		var binIncIDs []string
		hasNonBin, _, binIncIDs, listErr = s.inspectTamperIncidents(dbCtx, nodeID, true)
		if listErr == nil {
			for _, incID := range binIncIDs {
				if uErr := s.cfg.Store.UpdateIncidentStatus(dbCtx, incID, core.IncidentStatusResolved); uErr != nil {
					s.log.Warn("failed to resolve binary_sha256 incident on re-pin; failing closed",
						"node_id", nodeID, "incident_id", incID, "err", uErr)
					lock.Unlock()
					return core.NodeInfo{}, fmt.Errorf("resolve binary_sha256 incident %s for node %s: %w", incID, nodeID, uErr)
				}
			}
		}
	}

	now := time.Now().UTC()
	curPinned := strings.ToLower(strings.TrimSpace(node.BinarySHA256))
	if node.Status != core.NodeStatusTampered && curPinned != "" && newBinarySHA256 != "" && newBinarySHA256 != curPinned {
		// Stage zero-alert rolling upgrade: accept both old and new hashes until first MsgHello with new hash.
		until := now.Add(defaultPendingBinaryTTL)
		node.PendingBinarySHA256 = newBinarySHA256
		node.PendingBinaryUntil = &until
	} else {
		node.BinarySHA256 = newBinarySHA256
		node.PendingBinarySHA256 = ""
		node.PendingBinaryUntil = nil
	}

	if node.Status == core.NodeStatusTampered {
		if listErr != nil {
			s.log.Warn("refusing to clear tampered status on re-pin due to incident lookup error",
				"node_id", nodeID, "err", listErr)
		} else if !hasNonBin {
			if hasSession {
				node.Status = core.NodeStatusOnline
			} else {
				node.Status = core.NodeStatusOffline
			}
		}
	}
	node.UpdatedAt = now

	if s.cfg.Store != nil {
		if err := s.cfg.Store.UpsertNode(dbCtx, &node); err != nil {
			lock.Unlock()
			return core.NodeInfo{}, fmt.Errorf("persist re-pinned node %s: %w", nodeID, err)
		}
	}

	s.mu.Lock()
	s.nodes[nodeID] = node
	delete(s.alertedBinaryMismatch, nodeID)
	s.mu.Unlock()
	lock.Unlock()

	s.publishBus(core.BusEvent{
		Type:   "node_repinned",
		NodeID: nodeID,
		Payload: map[string]any{
			"node_id":               nodeID,
			"name":                  node.Name,
			"binary_sha256":         node.BinarySHA256,
			"pending_binary_sha256": node.PendingBinarySHA256,
			"status":                node.Status,
		},
		TS: now,
	})

	return node, nil
}

// RePinAll authorizes a planned binary upgrade across all known nodes in the fleet.
// Returns all successfully updated nodes and any joined per-node errors.
func (s *Server) RePinAll(ctx context.Context, newBinarySHA256 string) ([]core.NodeInfo, error) {
	newBinarySHA256 = strings.ToLower(strings.TrimSpace(newBinarySHA256))
	if newBinarySHA256 != "" && !isValidSHA256Hex(newBinarySHA256) {
		return nil, fmt.Errorf("invalid binary_sha256: expected 64-character hex string")
	}
	nodes := s.ListNodes()
	updated := make([]core.NodeInfo, 0, len(nodes))
	var errs []error
	for _, n := range nodes {
		res, err := s.RePinNode(ctx, n.ID, newBinarySHA256)
		if err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", n.ID, err))
			continue
		}
		updated = append(updated, res)
	}
	return updated, errors.Join(errs...)
}

// listActiveNodeIncidents returns only open and resolving incidents for nodeID so
// fallback paths never scan unbounded historical closed/resolved rows.
func (s *Server) listActiveNodeIncidents(ctx context.Context, nodeID string) ([]core.Incident, error) {
	if s.cfg.Store == nil {
		return nil, nil
	}
	openIncs, err := s.cfg.Store.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusOpen,
	})
	if err != nil {
		return nil, err
	}
	resolvingIncs, err := s.cfg.Store.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusResolving,
	})
	if err != nil {
		return nil, err
	}
	if len(resolvingIncs) == 0 {
		return openIncs, nil
	}
	return append(openIncs, resolvingIncs...), nil
}

// inspectTamperIncidents inspects a node's tamper incidents using core.IncidentAtomicStore.ListActiveTamperIncidents
// when available (falling back to filtered active ListIncidents). When includeMutedOrIgnored is true,
// muted and ignored tamper incidents are also treated as blocking recovery from NodeStatusTampered.
func (s *Server) inspectTamperIncidents(ctx context.Context, nodeID string, includeMutedOrIgnored bool) (hasNonBinary bool, hasBinary bool, binIncIDs []string, err error) {
	if s.cfg.Store == nil {
		return false, false, nil, nil
	}
	logFP := "log_tampering:" + nodeID
	idFP := "node_identity_tampered:" + nodeID
	binFP := "binary_sha256:" + nodeID
	fps := []string{logFP, idFP, binFP}

	var incs []core.Incident
	if atomicStore, ok := s.cfg.Store.(core.IncidentAtomicStore); ok {
		incs, err = atomicStore.ListActiveTamperIncidents(ctx, nodeID, fps)
	} else {
		incs, err = s.listActiveNodeIncidents(ctx, nodeID)
	}
	if err != nil {
		return false, false, nil, err
	}

	seenBin := make(map[string]struct{})
	for _, inc := range incs {
		switch inc.Fingerprint {
		case logFP, idFP:
			hasNonBinary = true
		case binFP:
			hasBinary = true
			if inc.ID != "" {
				if _, dup := seenBin[inc.ID]; !dup {
					seenBin[inc.ID] = struct{}{}
					binIncIDs = append(binIncIDs, inc.ID)
				}
			}
		}
	}

	if includeMutedOrIgnored {
		for _, fp := range fps {
			if (fp == logFP || fp == idFP) && hasNonBinary {
				continue
			}
			if fp == binFP && hasBinary {
				continue
			}
			latest, gErr := s.cfg.Store.GetIncidentByFingerprint(ctx, nodeID, fp)
			if gErr != nil {
				if errors.Is(gErr, core.ErrNotFound) {
					continue
				}
				return false, false, nil, gErr
			}
			if latest == nil {
				continue
			}
			switch latest.Status {
			case core.IncidentStatusOpen, core.IncidentStatusResolving, core.IncidentStatusMuted, core.IncidentStatusIgnored:
				if fp == logFP || fp == idFP {
					hasNonBinary = true
				} else if fp == binFP {
					hasBinary = true
					if latest.ID != "" {
						if _, dup := seenBin[latest.ID]; !dup {
							seenBin[latest.ID] = struct{}{}
							binIncIDs = append(binIncIDs, latest.ID)
						}
					}
				}
			}
		}
	}
	return hasNonBinary, hasBinary, binIncIDs, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (s *Server) shouldAlertBinaryMismatch(nodeID, newSHA string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.alertedBinaryMismatch[nodeID]; ok && prev == newSHA {
		return false
	}
	s.alertedBinaryMismatch[nodeID] = newSHA
	return true
}

func (s *Server) clearBinaryMismatchAlert(nodeID string) {
	s.mu.Lock()
	delete(s.alertedBinaryMismatch, nodeID)
	s.mu.Unlock()
}

func (s *Server) shouldAlertIdentityTamper(nodeID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.identityAlertAt[nodeID]; ok && now.Sub(prev) < identityTamperAlertCooldown {
		return false
	}
	s.identityAlertAt[nodeID] = now
	return true
}

// shouldRecordSpoofAlert rate-limits unauthenticated spoof DB writes and audit notifications
// per (remoteIP, nodeID) and per nodeID in s.spoofAlertAt ONLY so unauthenticated spoof
// floods can never populate s.identityAlertAt or silence real authenticated OnTamper alerts.
func (s *Server) shouldRecordSpoofAlert(remoteIP, nodeID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	nodeKey := "node\x00" + nodeID
	if prev, ok := s.spoofAlertAt[nodeKey]; ok && now.Sub(prev) < identityTamperAlertCooldown {
		return false
	}
	ipKey := "ip\x00" + remoteIP + "\x00" + nodeID
	if prev, ok := s.spoofAlertAt[ipKey]; ok && now.Sub(prev) < identityTamperAlertCooldown {
		return false
	}
	if len(s.spoofAlertAt) >= maxSpoofTrackers-1 {
		for k, ts := range s.spoofAlertAt {
			if now.Sub(ts) >= identityTamperAlertCooldown {
				delete(s.spoofAlertAt, k)
			}
		}
		for len(s.spoofAlertAt) >= maxSpoofTrackers-1 {
			// Hard cap: clear oldest entry.
			var oldestKey string
			var oldestTS time.Time
			for k, ts := range s.spoofAlertAt {
				if oldestKey == "" || ts.Before(oldestTS) {
					oldestKey = k
					oldestTS = ts
				}
			}
			if oldestKey == "" {
				break
			}
			delete(s.spoofAlertAt, oldestKey)
		}
	}
	s.spoofAlertAt[nodeKey] = now
	s.spoofAlertAt[ipKey] = now
	return true
}

// reserveJoinToken validates and marks a join token in-progress without consuming it yet.
// When jt.name is non-empty, nodeID MUST match jt.name strictly.
func (s *Server) reserveJoinToken(token, nodeID string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jt, ok := s.tokens[token]
	if !ok || jt.used || jt.inProgress || now.After(jt.expiresAt) {
		return "", false
	}
	if jt.name != "" && jt.name != nodeID {
		return "", false
	}
	jt.inProgress = true
	return jt.name, true
}

func (s *Server) releaseJoinToken(token string) {
	s.mu.Lock()
	if jt, ok := s.tokens[token]; ok && !jt.used {
		jt.inProgress = false
	}
	s.mu.Unlock()
}

func (s *Server) commitJoinToken(token string) {
	s.mu.Lock()
	if jt, ok := s.tokens[token]; ok {
		jt.used = true
		jt.inProgress = false
		delete(s.tokens, token)
	}
	s.mu.Unlock()
}

// evictSession immediately removes a live session for nodeID from s.conns and
// fails any in-flight commands for that session, returning the evicted session
// so the caller can close its WebSocket after flushing any final error frame.
// When sess is nil, whichever active session is currently registered for nodeID is evicted.
func (s *Server) evictSession(nodeID string, sess *nodeSession) *nodeSession {
	s.mu.Lock()
	target := sess
	if cur, ok := s.conns[nodeID]; ok {
		if target == nil || cur.id == target.id {
			target = cur
			delete(s.conns, nodeID)
		}
	}
	for id, p := range s.pending {
		if p.nodeID == nodeID && (target == nil || p.sessID == target.id) {
			close(p.ch)
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
	if target != nil {
		target.markReady(ErrNodeNotConnected)
	}
	return target
}

func (s *Server) flagIdentityTampered(ctx context.Context, nodeID, reason string) {
	s.flagIdentityTamperedSession(ctx, nodeID, reason, nil, "")
}

func (s *Server) flagIdentityTamperedSession(ctx context.Context, nodeID, reason string, sess *nodeSession, errMsg string) {
	lock := s.getNodeLock(nodeID)
	lock.Lock()

	now := time.Now().UTC()
	node, found, loadErr := s.getOrLoadNode(ctx, nodeID)
	if loadErr != nil {
		s.log.Error("failed to load node during identity tamper quarantine; quarantining session without overwriting DB node record",
			"node_id", nodeID, "err", loadErr)
		node = core.NodeInfo{
			ID:        nodeID,
			Name:      nodeID,
			Status:    core.NodeStatusTampered,
			UpdatedAt: now,
		}
		if sess != nil && len(sess.pubKey) > 0 {
			node.PubKeyFP = PubKeyFingerprint(sess.pubKey)
		}
	} else {
		if !found {
			node = core.NodeInfo{ID: nodeID, Name: nodeID}
			if sess != nil && len(sess.pubKey) > 0 {
				node.PubKeyFP = PubKeyFingerprint(sess.pubKey)
			}
		}
		s.refreshCloudBindingFromStore(ctx, &node)
		node.Status = core.NodeStatusTampered
		node.UpdatedAt = now
		s.saveNode(ctx, node)
	}

	createdInc := s.saveCriticalIncidentLocked(ctx, node, "NODE_IDENTITY_TAMPERED", "node_identity_tampered:"+node.ID, reason, map[string]any{
		"node_id":   node.ID,
		"pubkey_fp": node.PubKeyFP,
		"reason":    reason,
	})
	notify := s.shouldAlertIdentityTamper(node.ID, now)
	lock.Unlock()

	target := s.evictSession(node.ID, sess)
	s.dispatchCriticalIncident(ctx, createdInc)
	if notify && s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, reason)
	}
	if sess != nil && errMsg != "" {
		s.sendError(ctx, sess, "node_identity_tampered", errMsg)
	}
	if target != nil {
		target.close(websocket.StatusPolicyViolation, "node_identity_tampered")
	}
	if sess != nil && (target == nil || target.id != sess.id) {
		sess.close(websocket.StatusPolicyViolation, "node_identity_tampered")
	}
}

// saveCriticalIncidentLocked deduplicates or persists a critical hub incident while holding nodeLocks.
// It performs NO external I/O (bus publish or outbound notification); callers MUST pass the returned
// incident (when non-nil) to dispatchCriticalIncident AFTER releasing nodeLocks.
func (s *Server) saveCriticalIncidentLocked(ctx context.Context, node core.NodeInfo, title, fingerprint, summary string, evidence any) *core.Incident {
	return s.saveHubIncidentLocked(ctx, node, title, fingerprint, summary,
		core.SeverityCritical, core.VerdictCompromise, core.ActionCloudKill, "critical", evidence)
}

// saveHubIncidentLocked deduplicates or persists a hub incident with explicit severity/action
// using atomic UpsertSignalIncident. Performs NO external I/O.
func (s *Server) saveHubIncidentLocked(
	ctx context.Context,
	node core.NodeInfo,
	title, fingerprint, summary string,
	severity core.Severity,
	verdict core.VerdictType,
	recommendedAction core.RecommendedAction,
	riskLevel string,
	evidence any,
) *core.Incident {
	now := time.Now().UTC()
	evBytes, _ := json.Marshal(evidence)

	idRand, _ := GenerateToken(8)
	inc := &core.Incident{
		ID:                "inc-" + idRand,
		NodeID:            node.ID,
		Source:            "hub",
		Title:             title,
		Severity:          severity,
		Verdict:           verdict,
		Summary:           summary,
		Evidence:          string(evBytes),
		CanResolve:        false,
		RecommendedAction: recommendedAction,
		RiskLevel:         riskLevel,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       fingerprint,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if s.cfg.Store != nil {
		// Defense-in-depth against fingerprint squatting: if a non-hub row already holds
		// this reserved Hub witness fingerprint in open/resolving state, retire it first
		// so the genuine Hub witness incident is persisted fresh and never suppressed.
		if fingerprint != "" {
			if existing, gErr := s.cfg.Store.GetIncidentByFingerprint(ctx, node.ID, fingerprint); gErr == nil && existing != nil &&
				!strings.EqualFold(strings.TrimSpace(existing.Source), "hub") &&
				(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
				_ = s.cfg.Store.UpdateIncidentStatus(ctx, existing.ID, core.IncidentStatusIgnored)
			}
		}
		saved, isNew, err := s.cfg.Store.UpsertSignalIncident(ctx, inc)
		if err != nil {
			s.log.Error("failed to upsert hub incident", "title", title, "node_id", node.ID, "err", err)
			return inc
		}
		if !isNew {
			if saved != nil && !strings.EqualFold(strings.TrimSpace(saved.Source), "hub") {
				s.log.Warn("non-hub incident squatted hub fingerprint; saving isolated witness alert",
					"node_id", node.ID, "fingerprint", fingerprint, "squatter_id", saved.ID, "squatter_source", saved.Source)
				fallbackInc := *inc
				if !strings.HasPrefix(strings.ToLower(fallbackInc.Fingerprint), "hub:") {
					fallbackInc.Fingerprint = "hub:" + fallbackInc.Fingerprint
				}
				if sErr := s.cfg.Store.SaveIncident(ctx, &fallbackInc); sErr != nil {
					s.log.Error("failed to save isolated hub witness incident", "title", title, "node_id", node.ID, "err", sErr)
				}
				return &fallbackInc
			}
			return nil
		}
		if saved != nil {
			return saved
		}
	}
	return inc
}

// dispatchCriticalIncident publishes incident_created on the bus and calls Notifier.NotifyIncident
// under a bounded timeout so a slow or hung notifier cannot stall WS goroutines indefinitely.
// Must NEVER be called while holding nodeLocks.
func (s *Server) dispatchCriticalIncident(ctx context.Context, inc *core.Incident) {
	if inc == nil {
		return
	}
	s.publishBus(core.BusEvent{
		Type:       "incident_created",
		NodeID:     inc.NodeID,
		IncidentID: inc.ID,
		Payload:    *inc,
		TS:         inc.CreatedAt,
	})

	if s.cfg.Notifier != nil {
		s.mu.RLock()
		timeout := s.notifyTimeout
		s.mu.RUnlock()
		if timeout <= 0 {
			timeout = defaultAsyncNotifyTimeout
		}
		nCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := s.cfg.Notifier.NotifyIncident(nCtx, inc); err != nil {
			s.log.Warn("notifier failed for hub incident", "incident_id", inc.ID, "err", err)
		}
	}
}

func (s *Server) resolveHeartbeatTimeoutIncident(ctx context.Context, nodeID string) {
	if s.cfg.Store == nil || strings.TrimSpace(nodeID) == "" {
		return
	}
	hbFP := "heartbeat_timeout:" + nodeID
	if resolver, ok := s.cfg.Store.(incidentLifecycleStore); ok {
		if _, rErr := resolver.ResolveIncidentsByFingerprint(ctx, nodeID, hbFP); rErr != nil {
			s.log.Warn("failed to auto-resolve heartbeat_timeout incident on reconnect", "node_id", nodeID, "err", rErr)
		}
		return
	}
	if existing, gErr := s.cfg.Store.GetIncidentByFingerprint(ctx, nodeID, hbFP); gErr == nil && existing != nil &&
		(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
		if uErr := s.cfg.Store.UpdateIncidentStatus(ctx, existing.ID, core.IncidentStatusResolved); uErr != nil {
			s.log.Warn("failed to auto-resolve heartbeat_timeout incident on reconnect", "node_id", nodeID, "incident_id", existing.ID, "err", uErr)
		}
	}
}

func (s *Server) unregisterSession(nodeID string, sess *nodeSession) {
	s.mu.Lock()
	if cur, ok := s.conns[nodeID]; ok && cur.id == sess.id {
		delete(s.conns, nodeID)
		delete(s.vulnChunkBatches, nodeID)
		delete(s.lastHeartbeatDBWrite, nodeID)
		delete(s.lastBootIDDBWrite, nodeID)
	}
	for id, p := range s.pending {
		if p.nodeID == nodeID && p.sessID == sess.id {
			close(p.ch)
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
	if sess != nil {
		sess.markReady(ErrNodeNotConnected)
	}
}

// SyncNodeCloudBinding updates the Hub's in-memory cached cloud binding for nodeID
// so live node heartbeats/events and tamper/mayday callbacks reflect operator changes immediately.
func (s *Server) SyncNodeCloudBinding(nodeID, provider, instanceID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	instanceID = strings.TrimSpace(instanceID)

	lock := s.getNodeLock(nodeID)
	lock.Lock()
	defer lock.Unlock()

	s.mu.Lock()
	if n, ok := s.nodes[nodeID]; ok {
		n.CloudProvider = provider
		n.CloudInstanceID = instanceID
		s.nodes[nodeID] = n
	}
	s.mu.Unlock()
}

// refreshCloudBindingFromStore reloads operator-assigned cloud_provider and cloud_instance_id
// from s.cfg.Store so out-of-process CLI changes (e.g. `vigil nodes set-cloud`) take effect
// without restarting Hub and are never clobbered by heartbeats/events.
func (s *Server) refreshCloudBindingFromStore(ctx context.Context, node *core.NodeInfo) {
	if s.cfg.Store == nil || node == nil || node.ID == "" {
		return
	}
	if stored, err := s.cfg.Store.GetNode(ctx, node.ID); err == nil && stored != nil {
		node.CloudProvider = stored.CloudProvider
		node.CloudInstanceID = stored.CloudInstanceID
	}
}

func (s *Server) getPinnedKey(ctx context.Context, nodeID string) (ed25519.PublicKey, error) {
	s.mu.RLock()
	pk, ok := s.pinnedKeys[nodeID]
	s.mu.RUnlock()
	if ok {
		return pk, nil
	}
	if s.cfg.Store != nil {
		bctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		b, err := s.cfg.Store.GetBaseline(bctx, pubkeyBaselinePrefix+nodeID)
		cancel()
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return nil, nil
			}
			return nil, err
		}
		if b != nil {
			decoded, err := DecodePublicKey(b.ValueJSON)
			if err != nil {
				return nil, fmt.Errorf("corrupt pinned pubkey baseline for %s: %w", nodeID, err)
			}
			s.mu.Lock()
			s.pinnedKeys[nodeID] = decoded
			s.mu.Unlock()
			return decoded, nil
		}
	}
	return nil, nil
}

func (s *Server) getOrLoadNode(ctx context.Context, nodeID string) (core.NodeInfo, bool, error) {
	s.mu.RLock()
	n, ok := s.nodes[nodeID]
	s.mu.RUnlock()
	if ok {
		return n, true, nil
	}
	if s.cfg.Store != nil {
		stored, err := s.cfg.Store.GetNode(ctx, nodeID)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return core.NodeInfo{}, false, nil
			}
			return core.NodeInfo{}, false, err
		}
		if stored != nil {
			s.mu.Lock()
			s.nodes[nodeID] = *stored
			s.mu.Unlock()
			return *stored, true, nil
		}
	}
	return core.NodeInfo{}, false, nil
}

func (s *Server) saveNode(ctx context.Context, node core.NodeInfo) {
	s.mu.Lock()
	s.nodes[node.ID] = node
	s.mu.Unlock()
	if s.cfg.Store != nil {
		if err := s.cfg.Store.UpsertNode(ctx, &node); err != nil {
			s.log.Error("failed to upsert node", "node_id", node.ID, "err", err)
		}
	}
}

func (s *Server) getNodeLock(nodeID string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(nodeID))
	return &s.nodeLocks[h.Sum32()%uint32(len(s.nodeLocks))]
}

func (s *Server) publishBus(ev core.BusEvent) {
	if s.cfg.Bus != nil {
		s.cfg.Bus.Publish(ev)
	}
}
