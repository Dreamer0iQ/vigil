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
	if err := VerifyBytes(sess.pubKey, canonicalHeartbeatBytes(hb), env.Signature); err != nil {
		node := s.getOrLoadNode(ctx, sess.nodeID)
		s.flagIdentityTampered(ctx, node, fmt.Sprintf("invalid heartbeat signature from %s: %v", sess.nodeID, err))
		s.sendError(ctx, sess, "node_identity_tampered", "invalid heartbeat signature")
		return
	}

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()
	defer lock.Unlock()

	now := time.Now().UTC()
	node := s.getOrLoadNode(ctx, sess.nodeID)

	var tamperReason string
	if node.BinarySHA256 != "" && hb.BinarySHA256 != "" && hb.BinarySHA256 != node.BinarySHA256 {
		tamperReason = fmt.Sprintf("node %s binary_sha256 changed (pinned=%s, got=%s)", node.ID, node.BinarySHA256, hb.BinarySHA256)
		node.Status = core.NodeStatusTampered
	} else if node.BinarySHA256 == "" && hb.BinarySHA256 != "" {
		node.BinarySHA256 = hb.BinarySHA256
	} else if node.Status == core.NodeStatusOffline {
		node.Status = core.NodeStatusOnline
	}

	node.BootID = hb.BootID
	node.UptimeSec = hb.UptimeSec
	node.LastHeartbeat = now
	node.UpdatedAt = now
	s.saveNode(ctx, node)

	if tamperReason != "" {
		s.emitCriticalIncident(ctx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+node.ID, tamperReason, map[string]any{
			"old_binary_sha256": node.BinarySHA256,
			"new_binary_sha256": hb.BinarySHA256,
		})
		if s.cfg.OnTamper != nil {
			s.cfg.OnTamper(ctx, node, tamperReason)
		}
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
	defer lock.Unlock()

	node := s.getOrLoadNode(ctx, sess.nodeID)

	if err := VerifyEventSignature(sess.pubKey, ev); err != nil {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: signature/hash verification failed: %v", sess.nodeID, err)
		s.flagLogTampering(ctx, node, ev, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}

	lastSeq, lastHash := node.LastSeq, node.LastHash
	if s.cfg.Store != nil {
		if last, err := s.cfg.Store.GetLastSignedEvent(ctx, sess.nodeID); err == nil && last != nil {
			lastSeq, lastHash = last.Seq, last.Hash
		}
	}

	// Idempotent duplicate replay (e.g. reconnect).
	if ev.Seq == lastSeq && ev.Hash == lastHash {
		return
	}

	// Enforce strict append-only hash chain continuity.
	if ev.Seq != lastSeq+1 {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: seq gap/rewrite (expected %d, got %d)", sess.nodeID, lastSeq+1, ev.Seq)
		s.flagLogTampering(ctx, node, ev, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}
	if lastSeq == 0 {
		if ev.PrevHash != "" && ev.PrevHash != GenesisHash {
			reason := fmt.Sprintf("LOG_TAMPERING on %s: invalid genesis prev_hash %q", sess.nodeID, ev.PrevHash)
			s.flagLogTampering(ctx, node, ev, reason)
			s.sendError(ctx, sess, "log_tampering", reason)
			return
		}
	} else if ev.PrevHash != lastHash {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: broken prev_hash at seq %d (expected %s, got %s)", sess.nodeID, ev.Seq, lastHash, ev.PrevHash)
		s.flagLogTampering(ctx, node, ev, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		return
	}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.AppendSignedEvent(ctx, &ev); err != nil {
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

	s.publishBus(core.BusEvent{
		Type:    "signed_event",
		NodeID:  sess.nodeID,
		Payload: ev,
		TS:      now,
	})

	if isMayday || strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY") {
		title := "MAYDAY: " + ev.EventType
		s.emitCriticalIncident(ctx, node, title, fmt.Sprintf("mayday:%s:%d", node.ID, ev.Seq),
			fmt.Sprintf("Immediate MAYDAY alert received from node %s (seq %d): %s", node.Name, ev.Seq, ev.EventType),
			ev,
		)
		if s.cfg.OnMayday != nil {
			s.cfg.OnMayday(ctx, node, ev)
		}
	}
}

func (s *Server) flagLogTampering(ctx context.Context, node core.NodeInfo, ev core.SignedEvent, reason string) {
	node.Status = core.NodeStatusTampered
	node.UpdatedAt = time.Now().UTC()
	s.saveNode(ctx, node)

	s.emitCriticalIncident(ctx, node, "CRITICAL: LOG_TAMPERING", fmt.Sprintf("log_tampering:%s", node.ID), reason, map[string]any{
		"node_id":       node.ID,
		"expected_seq":  node.LastSeq + 1,
		"expected_hash": node.LastHash,
		"received":      ev,
		"reason":        reason,
	})
	if s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, reason)
	}
}
