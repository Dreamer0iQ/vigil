package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

// CreateJoinToken mints a cryptographically random, single-use enrollment token
// valid for cfg.JoinTokenTTL (default 15 minutes).
func (s *Server) CreateJoinToken(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name != "" {
		if !isValidNodeID(name) {
			return "", fmt.Errorf("invalid node name %q: must match ^[a-zA-Z0-9._-]{1,64}$", name)
		}
		if s.isReservedNodeID(name) {
			return "", fmt.Errorf("node name %q conflicts with reserved hub local identity", name)
		}
	}
	tok, err := GenerateToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	s.mu.Lock()
	// Prune expired tokens opportunistically.
	for k, v := range s.tokens {
		if now.After(v.expiresAt) || v.used {
			delete(s.tokens, k)
		}
	}
	s.tokens[tok] = &joinToken{
		token:     tok,
		name:      name,
		expiresAt: now.Add(s.cfg.JoinTokenTTL),
	}
	s.mu.Unlock()
	return tok, nil
}

// ListNodes returns a snapshot of all known nodes sorted by name then ID.
func (s *Server) ListNodes() []core.NodeInfo {
	if s.cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nodes, err := s.cfg.Store.ListNodes(ctx)
		cancel()
		if err == nil {
			s.mu.RLock()
			for i := range nodes {
				if mem, ok := s.nodes[nodes[i].ID]; ok {
					if mem.LastHeartbeat.After(nodes[i].LastHeartbeat) {
						nodes[i].LastHeartbeat = mem.LastHeartbeat
						nodes[i].UptimeSec = mem.UptimeSec
					}
					if mem.UpdatedAt.After(nodes[i].UpdatedAt) {
						nodes[i].UpdatedAt = mem.UpdatedAt
					}
				}
			}
			s.mu.RUnlock()
			sort.Slice(nodes, func(i, j int) bool {
				if nodes[i].Name != nodes[j].Name {
					return nodes[i].Name < nodes[j].Name
				}
				return nodes[i].ID < nodes[j].ID
			})
			return nodes
		}
	}

	s.mu.RLock()
	out := make([]core.NodeInfo, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, n)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// DispatchCommand sends a hub-signed CommandRequest to nodeID over WebSocket
// and waits for the correlated CommandResponse or timeout.
func (s *Server) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	if req.ID == "" {
		id, err := GenerateToken(12)
		if err != nil {
			return nil, err
		}
		req.ID = "cmd-" + id
	}
	req.NodeID = nodeID

	timeout := s.cfg.CommandTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ch := make(chan core.CommandResponse, 1)

	// Refuse command dispatch to quarantined/tampered nodes (check both in-memory cache and store).
	s.mu.RLock()
	cachedNode, hasCached := s.nodes[nodeID]
	s.mu.RUnlock()
	if hasCached && cachedNode.Status == core.NodeStatusTampered {
		return nil, fmt.Errorf("%w: %s", ErrNodeTampered, nodeID)
	}
	if !hasCached && s.cfg.Store != nil {
		stored, err := s.cfg.Store.GetNode(cctx, nodeID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return nil, fmt.Errorf("verify node status for %s: %w", nodeID, err)
		}
		if err == nil && stored != nil && stored.Status == core.NodeStatusTampered {
			return nil, fmt.Errorf("%w: %s", ErrNodeTampered, nodeID)
		}
	}

	s.mu.Lock()
	if node, ok := s.nodes[nodeID]; ok && node.Status == core.NodeStatusTampered {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrNodeTampered, nodeID)
	}
	sess, ok := s.conns[nodeID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrNodeNotConnected, nodeID)
	}
	if _, dup := s.pending[req.ID]; dup {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrDuplicateCommandID, req.ID)
	}
	s.pending[req.ID] = pendingCommand{nodeID: nodeID, sessID: sess.id, ch: ch}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if cur, exists := s.pending[req.ID]; exists && cur.ch == ch {
			delete(s.pending, req.ID)
		}
		s.mu.Unlock()
	}()

	// Wait until handleWS has finished writing MsgHelloAck on the wire so MsgCommand
	// can never race ahead of MsgHelloAck while fast clients already see sess registered.
	if sess.readyCh != nil {
		select {
		case <-sess.readyCh:
			if sess.readyErr != nil {
				return nil, fmt.Errorf("%w: %s", ErrNodeNotConnected, nodeID)
			}
		case <-cctx.Done():
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: %s (%s)", ErrCommandTimeout, req.ID, nodeID)
		}
	}

	cmdTS := time.Now().UTC()
	rawPayload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal command payload: %w", err)
	}
	sig := SignBytes(s.privKey, canonicalRawEnvelopeBytes(MsgCommand, req.ID, nodeID, sess.nonce, cmdTS, rawPayload))
	env := marshalRawEnvelope(MsgCommand, req.ID, nodeID, sess.nonce, cmdTS, rawPayload, sig)
	if err := sess.send(cctx, env); err != nil {
		return nil, fmt.Errorf("send command %s to %s: %w", req.ID, nodeID, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("%w: %s disconnected during command %s", ErrNodeNotConnected, nodeID, req.ID)
		}
		return &resp, nil
	case <-cctx.Done():
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s (%s)", ErrCommandTimeout, req.ID, nodeID)
		}
		return nil, cctx.Err()
	}
}

func (s *Server) handleCommandAck(ctx context.Context, sess *nodeSession, env Envelope) bool {
	if sess.cmdAckLimiter != nil && !sess.cmdAckLimiter.allow(time.Now().UTC()) {
		s.sendError(ctx, sess, "rate_limited", "command_ack rate limit exceeded")
		return false
	}
	var resp core.CommandResponse
	if err := json.Unmarshal(env.Payload, &resp); err != nil {
		s.log.Warn("invalid command_ack payload", "node_id", sess.nodeID, "err", err)
		s.sendError(ctx, sess, "bad_command_ack", err.Error())
		return false
	}
	if resp.ID == "" {
		resp.ID = env.ID
	}
	if env.NodeID != "" && env.NodeID != sess.nodeID {
		s.log.Warn("command_ack node_id mismatch", "session_node", sess.nodeID, "env_node", env.NodeID)
		s.sendError(ctx, sess, "node_id_mismatch", "command_ack node_id does not match authenticated session")
		return false
	}
	if sess.nonce != "" && env.Nonce != sess.nonce {
		s.log.Warn("command_ack session nonce mismatch", "node_id", sess.nodeID, "cmd_id", resp.ID)
		s.sendError(ctx, sess, "bad_command_ack_nonce", "command_ack session nonce mismatch")
		return false
	}
	if env.TS.IsZero() {
		s.log.Warn("command_ack missing timestamp", "node_id", sess.nodeID, "cmd_id", resp.ID)
		s.sendError(ctx, sess, "bad_command_ack_ts", "command_ack timestamp is required")
		return false
	}
	skew := time.Since(env.TS)
	if skew < -commandMaxSkew || skew > commandMaxSkew {
		s.log.Warn("command_ack timestamp outside allowed skew window", "node_id", sess.nodeID, "cmd_id", resp.ID, "skew", skew)
		s.sendError(ctx, sess, "stale_command_ack", "command_ack timestamp outside allowed skew window")
		return false
	}
	rawSigErr := VerifyBytes(sess.pubKey, canonicalRawEnvelopeBytes(MsgCommandAck, resp.ID, sess.nodeID, env.Nonce, env.TS, env.Payload), env.Signature)
	if rawSigErr != nil {
		if legacyErr := VerifyBytes(sess.pubKey, canonicalCommandAckBytes(resp, env.Nonce, env.TS), env.Signature); legacyErr != nil {
			s.log.Warn("invalid command_ack signature", "node_id", sess.nodeID, "cmd_id", resp.ID, "err", rawSigErr)
			dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
			reason := fmt.Sprintf("command_ack_bad_signature from %s (cmd_id=%s): %v", sess.nodeID, resp.ID, rawSigErr)
			s.flagIdentityTamperedSession(dbCtx, sess.nodeID, reason, sess, "invalid command_ack signature")
			dbCancel()
			return true
		}
	}

	s.mu.Lock()
	pending, ok := s.pending[resp.ID]
	if ok && pending.nodeID == sess.nodeID && pending.sessID == sess.id {
		delete(s.pending, resp.ID)
	} else {
		ok = false
	}
	s.mu.Unlock()

	if ok {
		select {
		case pending.ch <- resp:
		default:
		}
	}
	return false
}

// UnquarantineNode explicitly clears a node's quarantined NodeStatusTampered status
// and resolves active tamper incidents so the node can reconnect cleanly without
// immediately re-quarantining.
func (s *Server) UnquarantineNode(ctx context.Context, nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return errors.New("node_id is required")
	}

	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	defer dbCancel()

	lock := s.getNodeLock(nodeID)
	lock.Lock()

	var node core.NodeInfo
	if s.cfg.Store != nil {
		stored, err := s.cfg.Store.GetNode(dbCtx, nodeID)
		if err != nil {
			lock.Unlock()
			return err
		}
		if stored == nil {
			lock.Unlock()
			return fmt.Errorf("%w: node %s", core.ErrNotFound, nodeID)
		}
		node = *stored
	} else {
		s.mu.RLock()
		cached, ok := s.nodes[nodeID]
		s.mu.RUnlock()
		if !ok {
			lock.Unlock()
			return fmt.Errorf("%w: node %s", core.ErrNotFound, nodeID)
		}
		node = cached
	}

	tamperPrefixes := []string{
		"log_tampering:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
	}
	var resolvedCount int64
	if s.cfg.Store != nil {
		if resolver, ok := s.cfg.Store.(incidentLifecycleStore); ok {
			for _, prefix := range tamperPrefixes {
				n, rErr := resolver.ResolveIncidentsByFingerprint(dbCtx, nodeID, prefix)
				if rErr != nil {
					lock.Unlock()
					return fmt.Errorf("resolve tamper incidents (%s) for node %s: %w", prefix, nodeID, rErr)
				}
				resolvedCount += n
			}
		} else {
			incs, listErr := s.listActiveNodeIncidents(dbCtx, nodeID)
			if listErr != nil {
				lock.Unlock()
				return fmt.Errorf("list active incidents for node %s: %w", nodeID, listErr)
			}
			for _, inc := range incs {
				for _, prefix := range tamperPrefixes {
					if strings.HasPrefix(inc.Fingerprint, prefix) {
						if uErr := s.cfg.Store.UpdateIncidentStatus(dbCtx, inc.ID, core.IncidentStatusResolved); uErr != nil {
							lock.Unlock()
							return fmt.Errorf("resolve tamper incident %s for node %s: %w", inc.ID, nodeID, uErr)
						}
						resolvedCount++
						break
					}
				}
			}
		}

		// Also resolve any muted/ignored tamper incidents matching exact tamper fingerprints
		// so RePinNode / reconnect checks never see lingering non-resolved tamper records.
		for _, prefix := range tamperPrefixes {
			existing, gErr := s.cfg.Store.GetIncidentByFingerprint(dbCtx, nodeID, prefix+nodeID)
			if gErr != nil {
				if errors.Is(gErr, core.ErrNotFound) {
					continue
				}
				lock.Unlock()
				return fmt.Errorf("lookup tamper incident %s%s: %w", prefix, nodeID, gErr)
			}
			if existing != nil && existing.Status != core.IncidentStatusResolved {
				if uErr := s.cfg.Store.UpdateIncidentStatus(dbCtx, existing.ID, core.IncidentStatusResolved); uErr != nil {
					lock.Unlock()
					return fmt.Errorf("resolve tamper incident %s for node %s: %w", existing.ID, nodeID, uErr)
				}
				resolvedCount++
			}
		}
	}

	s.mu.RLock()
	_, hasSession := s.conns[nodeID]
	s.mu.RUnlock()

	prevStatus := node.Status
	if node.Status == core.NodeStatusTampered {
		if hasSession {
			node.Status = core.NodeStatusOnline
		} else {
			node.Status = core.NodeStatusOffline
		}
	}
	now := time.Now().UTC()
	node.UpdatedAt = now

	if s.cfg.Store != nil {
		if err := s.cfg.Store.UpsertNode(dbCtx, &node); err != nil {
			lock.Unlock()
			return fmt.Errorf("persist unquarantined node %s: %w", nodeID, err)
		}
	}

	s.mu.Lock()
	s.nodes[nodeID] = node
	delete(s.alertedBinaryMismatch, nodeID)
	delete(s.identityAlertAt, nodeID)
	s.mu.Unlock()
	lock.Unlock()

	s.log.Warn("operator unquarantined node",
		"node_id", nodeID,
		"prev_status", prevStatus,
		"new_status", node.Status,
		"resolved_incidents", resolvedCount,
	)

	s.publishBus(core.BusEvent{
		Type:   "node_updated",
		NodeID: nodeID,
		Payload: map[string]any{
			"node_id":            nodeID,
			"name":               node.Name,
			"status":             node.Status,
			"prev_status":        prevStatus,
			"resolved_incidents": resolvedCount,
		},
		TS: now,
	})
	return nil
}
