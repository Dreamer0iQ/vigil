package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vigil/internal/core"
)

func (s *Server) handleHeartbeat(ctx context.Context, sess *nodeSession, env Envelope) {
	var hb HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &hb); err != nil {
		s.sendError(ctx, sess, "bad_heartbeat", err.Error())
		return
	}
	if hb.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "heartbeat node_id does not match authenticated session")
		return
	}
	if sess.nonce != "" && hb.SessionNonce != sess.nonce {
		s.sendError(ctx, sess, "bad_heartbeat_nonce", "heartbeat session nonce mismatch")
		return
	}
	now := time.Now().UTC()
	if hb.TS.IsZero() {
		s.sendError(ctx, sess, "bad_heartbeat_ts", "heartbeat timestamp is required")
		return
	}
	skew := now.Sub(hb.TS)
	if skew < -heartbeatMaxSkew || skew > heartbeatMaxSkew {
		s.sendError(ctx, sess, "stale_heartbeat", "heartbeat timestamp outside allowed skew window")
		return
	}
	if err := VerifyBytes(sess.pubKey, canonicalHeartbeatBytes(hb), env.Signature); err != nil {
		s.flagIdentityTampered(ctx, sess.nodeID, fmt.Sprintf("invalid heartbeat signature from %s: %v", sess.nodeID, err))
		s.sendError(ctx, sess, "node_identity_tampered", "invalid heartbeat signature")
		return
	}

	sess.hbMu.Lock()
	if !sess.lastHeartbeatTS.IsZero() && !hb.TS.After(sess.lastHeartbeatTS) {
		sess.hbMu.Unlock()
		s.sendError(ctx, sess, "replayed_heartbeat", "heartbeat timestamp must be strictly monotonic")
		return
	}
	sess.lastHeartbeatTS = hb.TS
	sess.hbMu.Unlock()

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()

	node := s.getOrLoadNode(ctx, sess.nodeID)
	mismatch, tamperReason, notifyTamper := s.checkBinarySHA256(ctx, &node, hb.BinarySHA256)

	node.BootID = hb.BootID
	node.UptimeSec = hb.UptimeSec
	node.LastHeartbeat = now
	node.UpdatedAt = now
	s.saveNode(ctx, node)

	var createdInc *core.Incident
	if mismatch {
		createdInc = s.saveCriticalIncidentLocked(ctx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+node.ID, tamperReason, map[string]any{
			"old_binary_sha256": node.BinarySHA256,
			"new_binary_sha256": hb.BinarySHA256,
		})
	}
	lock.Unlock()

	s.dispatchCriticalIncident(ctx, createdInc)
	if notifyTamper && s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, tamperReason)
	}
}

func (s *Server) handleNodeTelemetry(ctx context.Context, sess *nodeSession, env Envelope) {
	var tp TelemetryPayload
	if err := json.Unmarshal(env.Payload, &tp); err != nil {
		s.sendError(ctx, sess, "bad_telemetry", err.Error())
		return
	}
	if tp.NodeID == "" {
		tp.NodeID = sess.nodeID
	}
	if tp.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "telemetry node_id does not match authenticated session")
		return
	}
	if sess.nonce != "" && tp.SessionNonce != sess.nonce {
		s.sendError(ctx, sess, "bad_telemetry_nonce", "telemetry session nonce mismatch")
		return
	}
	now := time.Now().UTC()
	if tp.TS.IsZero() {
		s.sendError(ctx, sess, "bad_telemetry_ts", "telemetry timestamp is required")
		return
	}
	skew := now.Sub(tp.TS)
	if skew < -heartbeatMaxSkew || skew > heartbeatMaxSkew {
		s.sendError(ctx, sess, "stale_telemetry", "telemetry timestamp outside allowed skew window")
		return
	}
	if err := VerifyBytes(sess.pubKey, canonicalTelemetryBytes(tp), env.Signature); err != nil {
		s.flagIdentityTampered(ctx, sess.nodeID, fmt.Sprintf("invalid telemetry signature from %s: %v", sess.nodeID, err))
		s.sendError(ctx, sess, "node_identity_tampered", "invalid telemetry signature")
		return
	}

	// Enforce session node_id ownership on all nested telemetry payloads.
	if tp.Snapshot != nil {
		tp.Snapshot.NodeID = sess.nodeID
		if tp.Snapshot.CollectedAt.IsZero() {
			tp.Snapshot.CollectedAt = tp.TS.UTC()
		}
	}
	if tp.Metrics != nil {
		tp.Metrics.NodeID = sess.nodeID
		if tp.Metrics.Timestamp.IsZero() {
			tp.Metrics.Timestamp = tp.TS.UTC()
		}
	}
	for i := range tp.Vulns {
		tp.Vulns[i].NodeID = sess.nodeID
	}

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()
	if s.cfg.Store != nil {
		if tp.Snapshot != nil {
			if err := s.cfg.Store.SaveNodeSnapshot(ctx, tp.Snapshot); err != nil {
				s.log.Warn("failed to persist remote node snapshot", "node_id", sess.nodeID, "err", err)
			}
		}
		if tp.Metrics != nil {
			if err := s.cfg.Store.SaveMetrics(ctx, tp.Metrics); err != nil {
				s.log.Warn("failed to persist remote node metrics", "node_id", sess.nodeID, "err", err)
			}
		}
		for i := range tp.Vulns {
			if err := s.cfg.Store.UpsertVuln(ctx, &tp.Vulns[i]); err != nil {
				s.log.Warn("failed to persist remote node vuln", "node_id", sess.nodeID, "vuln_id", tp.Vulns[i].ID, "err", err)
			}
		}
	}
	lock.Unlock()

	s.publishBus(core.BusEvent{
		Type:    "node_telemetry",
		NodeID:  sess.nodeID,
		Payload: tp,
		TS:      now,
	})
	if s.cfg.OnNodeTelemetry != nil {
		s.cfg.OnNodeTelemetry(ctx, sess.nodeID, tp.Snapshot, tp.Metrics, tp.Vulns)
	}
}

func (s *Server) handleSignedEvent(ctx context.Context, sess *nodeSession, env Envelope, isMayday bool) {
	var ev core.SignedEvent
	if err := json.Unmarshal(env.Payload, &ev); err != nil {
		s.sendError(ctx, sess, "bad_event", err.Error())
		return
	}
	if ev.NodeID == "" {
		ev.NodeID = sess.nodeID
	}
	if ev.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "event node_id does not match authenticated session")
		return
	}

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()

	node := s.getOrLoadNode(ctx, sess.nodeID)

	if err := VerifyEventSignature(sess.pubKey, ev); err != nil {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: signature/hash verification failed: %v", sess.nodeID, err)
		tamperedNode, createdInc := s.flagLogTamperingLocked(ctx, node, ev, reason)
		lock.Unlock()
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}

	lastSeq, lastHash := node.LastSeq, node.LastHash
	if s.cfg.Store != nil {
		if last, err := s.cfg.Store.GetLastSignedEvent(ctx, sess.nodeID); err == nil && last != nil {
			lastSeq, lastHash = last.Seq, last.Hash
		}
	}

	// Idempotent duplicate replay (e.g. reconnect after lost event_ack).
	if ev.Seq == lastSeq && ev.Hash == lastHash {
		lock.Unlock()
		s.sendEventAck(ctx, sess, ev.Seq, ev.Hash)
		return
	}

	// Enforce strict append-only hash chain continuity.
	if ev.Seq != lastSeq+1 {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: seq gap/rewrite (expected %d, got %d)", sess.nodeID, lastSeq+1, ev.Seq)
		tamperedNode, createdInc := s.flagLogTamperingLocked(ctx, node, ev, reason)
		lock.Unlock()
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}
	if lastSeq == 0 {
		if ev.PrevHash != "" && ev.PrevHash != GenesisHash {
			reason := fmt.Sprintf("LOG_TAMPERING on %s: invalid genesis prev_hash %q", sess.nodeID, ev.PrevHash)
			tamperedNode, createdInc := s.flagLogTamperingLocked(ctx, node, ev, reason)
			lock.Unlock()
			s.dispatchCriticalIncident(ctx, createdInc)
			s.notifyTamper(ctx, tamperedNode, reason)
			s.sendError(ctx, sess, "log_tampering", reason)
			return
		}
	} else if ev.PrevHash != lastHash {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: broken prev_hash at seq %d (expected %s, got %s)", sess.nodeID, ev.Seq, lastHash, ev.PrevHash)
		tamperedNode, createdInc := s.flagLogTamperingLocked(ctx, node, ev, reason)
		lock.Unlock()
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.AppendSignedEvent(ctx, &ev); err != nil {
			lock.Unlock()
			s.log.Error("append signed event failed", "node_id", sess.nodeID, "seq", ev.Seq, "err", err)
			s.sendError(ctx, sess, "store_error", err.Error())
			return
		}
	}

	now := time.Now().UTC()
	node.LastSeq = ev.Seq
	node.LastHash = ev.Hash
	node.LastHeartbeat = now
	node.UpdatedAt = now
	s.saveNode(ctx, node)

	fireMayday := isMayday || strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY")
	var maydayInc *core.Incident
	if fireMayday {
		title := "MAYDAY: " + ev.EventType
		maydayInc = s.saveCriticalIncidentLocked(ctx, node, title, fmt.Sprintf("mayday:%s:%d", node.ID, ev.Seq),
			fmt.Sprintf("Immediate MAYDAY alert received from node %s (seq %d): %s", node.Name, ev.Seq, ev.EventType),
			ev,
		)
	}
	lock.Unlock()

	s.sendEventAck(ctx, sess, ev.Seq, ev.Hash)

	s.publishBus(core.BusEvent{
		Type:    "signed_event",
		NodeID:  sess.nodeID,
		Payload: ev,
		TS:      now,
	})
	if fireMayday {
		s.dispatchCriticalIncident(ctx, maydayInc)
		if s.cfg.OnMayday != nil {
			s.cfg.OnMayday(ctx, node, ev)
		}
	}
}

func (s *Server) sendEventAck(ctx context.Context, sess *nodeSession, seq int64, hash string) {
	if seq <= 0 {
		return
	}
	now := time.Now().UTC()
	ack := EventAckPayload{
		NodeID:       sess.nodeID,
		AckSeq:       uint64(seq),
		AckHash:      hash,
		SessionNonce: sess.nonce,
		TS:           now,
	}
	sig := SignBytes(s.privKey, canonicalEventAckBytes(ack))
	env, err := marshalEnvelope(MsgEventAck, fmt.Sprintf("%s-%d", sess.nodeID, seq), sess.nodeID, ack, sig)
	if err != nil {
		return
	}
	env.Nonce = sess.nonce
	env.TS = now
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sess.send(wctx, env); err != nil {
		s.log.Debug("send event_ack failed", "node_id", sess.nodeID, "seq", seq, "err", err)
	}
}

func (s *Server) flagLogTamperingLocked(ctx context.Context, node core.NodeInfo, ev core.SignedEvent, reason string) (core.NodeInfo, *core.Incident) {
	node.Status = core.NodeStatusTampered
	node.UpdatedAt = time.Now().UTC()
	s.saveNode(ctx, node)

	createdInc := s.saveCriticalIncidentLocked(ctx, node, "CRITICAL: LOG_TAMPERING", fmt.Sprintf("log_tampering:%s", node.ID), reason, map[string]any{
		"node_id":       node.ID,
		"expected_seq":  node.LastSeq + 1,
		"expected_hash": node.LastHash,
		"received":      ev,
		"reason":        reason,
	})
	return node, createdInc
}

func (s *Server) notifyTamper(ctx context.Context, node core.NodeInfo, reason string) {
	if s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, reason)
	}
}
