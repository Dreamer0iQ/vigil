package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/core"
)

const (
	defaultIngestDBTimeout   = 20 * time.Second
	heartbeatDBWriteInterval = 60 * time.Second
)

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type heartbeatToucher interface {
	TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

func (s *Server) handleHeartbeat(ctx context.Context, sess *nodeSession, env Envelope) bool {
	var hb HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &hb); err != nil {
		s.sendError(ctx, sess, "bad_heartbeat", err.Error())
		return false
	}
	if hb.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "heartbeat node_id does not match authenticated session")
		return false
	}
	if sess.nonce != "" && hb.SessionNonce != sess.nonce {
		s.sendError(ctx, sess, "bad_heartbeat_nonce", "heartbeat session nonce mismatch")
		return false
	}
	now := time.Now().UTC()
	if hb.TS.IsZero() {
		s.sendError(ctx, sess, "bad_heartbeat_ts", "heartbeat timestamp is required")
		return false
	}
	skew := now.Sub(hb.TS)
	if skew < -heartbeatMaxSkew || skew > heartbeatMaxSkew {
		s.sendError(ctx, sess, "stale_heartbeat", "heartbeat timestamp outside allowed skew window")
		return false
	}
	if err := VerifyBytes(sess.pubKey, canonicalHeartbeatBytes(hb), env.Signature); err != nil {
		dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
		s.flagIdentityTamperedSession(dbCtx, sess.nodeID, fmt.Sprintf("invalid heartbeat signature from %s: %v", sess.nodeID, err), sess, "invalid heartbeat signature")
		dbCancel()
		return true
	}

	sess.hbMu.Lock()
	if !sess.lastHeartbeatTS.IsZero() && !hb.TS.After(sess.lastHeartbeatTS) {
		sess.hbMu.Unlock()
		s.sendError(ctx, sess, "replayed_heartbeat", "heartbeat timestamp must be strictly monotonic")
		return false
	}
	sess.lastHeartbeatTS = hb.TS
	sess.hbMu.Unlock()

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()
	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)

	node := s.getOrLoadNode(dbCtx, sess.nodeID)
	prevBootID := node.BootID
	prevStatus := node.Status
	prevBinarySHA := node.BinarySHA256
	mismatch, tamperReason, notifyTamper := s.checkBinarySHA256(dbCtx, &node, hb.BinarySHA256)

	node.BootID = hb.BootID
	node.UptimeSec = hb.UptimeSec
	node.LastHeartbeat = now
	node.UpdatedAt = now

	metadataChanged := mismatch || prevBootID != node.BootID || prevStatus != node.Status || prevBinarySHA != node.BinarySHA256
	s.mu.Lock()
	s.nodes[node.ID] = node
	lastWrite := s.lastHeartbeatDBWrite[node.ID]
	hbInterval := s.heartbeatDBInterval
	s.mu.Unlock()
	if hbInterval <= 0 {
		hbInterval = heartbeatDBWriteInterval
	}

	if metadataChanged {
		s.saveNode(dbCtx, node)
		s.mu.Lock()
		s.lastHeartbeatDBWrite[node.ID] = now
		s.mu.Unlock()
	} else if s.cfg.Store != nil && (lastWrite.IsZero() || now.Sub(lastWrite) >= hbInterval) {
		var dbErr error
		if toucher, ok := s.cfg.Store.(heartbeatToucher); ok {
			dbErr = toucher.TouchNodeHeartbeat(dbCtx, node.ID, now, node.UptimeSec)
			if errors.Is(dbErr, core.ErrNotFound) {
				dbErr = s.cfg.Store.UpsertNode(dbCtx, &node)
			}
		} else {
			dbErr = s.cfg.Store.UpsertNode(dbCtx, &node)
		}
		if dbErr != nil {
			s.log.Warn("failed to persist node heartbeat", "node_id", node.ID, "err", dbErr)
		} else {
			s.mu.Lock()
			s.lastHeartbeatDBWrite[node.ID] = now
			s.mu.Unlock()
		}
	}

	var createdInc *core.Incident
	if mismatch {
		s.refreshCloudBindingFromStore(dbCtx, &node)
		createdInc = s.saveCriticalIncidentLocked(dbCtx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+node.ID, tamperReason, map[string]any{
			"old_binary_sha256": node.BinarySHA256,
			"new_binary_sha256": hb.BinarySHA256,
		})
	}
	dbCancel()
	lock.Unlock()

	var evicted *nodeSession
	if mismatch {
		evicted = s.evictSession(sess.nodeID, sess)
	}
	s.dispatchCriticalIncident(ctx, createdInc)
	if notifyTamper && s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, tamperReason)
	}
	if mismatch {
		s.sendError(ctx, sess, "binary_tampered", tamperReason)
		if evicted != nil {
			evicted.close(websocket.StatusPolicyViolation, "binary_tampered")
		} else {
			sess.close(websocket.StatusPolicyViolation, "binary_tampered")
		}
		return true
	}
	return false
}

func (s *Server) handleNodeTelemetry(ctx context.Context, sess *nodeSession, env Envelope) bool {
	var tp TelemetryPayload
	if err := json.Unmarshal(env.Payload, &tp); err != nil {
		s.sendError(ctx, sess, "bad_telemetry", err.Error())
		return false
	}
	if tp.NodeID == "" {
		tp.NodeID = sess.nodeID
	}
	if tp.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "telemetry node_id does not match authenticated session")
		return false
	}
	if sess.nonce != "" && tp.SessionNonce != sess.nonce {
		s.sendError(ctx, sess, "bad_telemetry_nonce", "telemetry session nonce mismatch")
		return false
	}
	now := time.Now().UTC()
	if tp.TS.IsZero() {
		s.sendError(ctx, sess, "bad_telemetry_ts", "telemetry timestamp is required")
		return false
	}
	skew := now.Sub(tp.TS)
	if skew < -heartbeatMaxSkew || skew > heartbeatMaxSkew {
		s.sendError(ctx, sess, "stale_telemetry", "telemetry timestamp outside allowed skew window")
		return false
	}
	if err := VerifyBytes(sess.pubKey, canonicalTelemetryBytes(tp), env.Signature); err != nil {
		dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
		s.flagIdentityTamperedSession(dbCtx, sess.nodeID, fmt.Sprintf("invalid telemetry signature from %s: %v", sess.nodeID, err), sess, "invalid telemetry signature")
		dbCancel()
		return true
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

	isFinalVulnChunk := len(tp.Vulns) > 0 && (tp.VulnChunkCount <= 1 || tp.VulnChunkIndex >= tp.VulnChunkCount-1)

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()
	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	if s.cfg.Store != nil {
		if tp.Snapshot != nil {
			if err := s.cfg.Store.SaveNodeSnapshot(dbCtx, tp.Snapshot); err != nil {
				s.log.Warn("failed to persist remote node snapshot", "node_id", sess.nodeID, "err", err)
			}
		}
		if tp.Metrics != nil {
			if err := s.cfg.Store.SaveMetrics(dbCtx, tp.Metrics); err != nil {
				s.log.Warn("failed to persist remote node metrics", "node_id", sess.nodeID, "err", err)
			}
		}
		if len(tp.Vulns) > 0 {
			upsertOK := true
			if err := s.cfg.Store.UpsertVulnsBatch(dbCtx, tp.Vulns); err != nil {
				upsertOK = false
				s.log.Warn("failed to batch-persist remote node vulns", "node_id", sess.nodeID, "count", len(tp.Vulns), "err", err)
			}
			var activeIDs []string
			canReconcile := false
			if tp.VulnChunkCount <= 1 {
				s.mu.Lock()
				delete(s.vulnChunkBatches, sess.nodeID)
				s.mu.Unlock()
				if upsertOK {
					activeIDs = make([]string, 0, len(tp.Vulns))
					for _, v := range tp.Vulns {
						if v.ID != "" {
							activeIDs = append(activeIDs, v.ID)
						}
					}
					canReconcile = len(activeIDs) > 0
				}
			} else {
				s.mu.Lock()
				batch := s.vulnChunkBatches[sess.nodeID]
				if tp.VulnChunkIndex == 0 {
					batch = &vulnChunkBatch{
						expected: tp.VulnChunkCount,
						received: make(map[int]struct{}, tp.VulnChunkCount),
					}
					s.vulnChunkBatches[sess.nodeID] = batch
				} else if batch == nil || batch.expected != tp.VulnChunkCount {
					// Chunk 0 was missing or chunk count changed mid-batch: mark failed so
					// reconciliation never wipes vulns from missing chunks.
					batch = &vulnChunkBatch{
						expected: tp.VulnChunkCount,
						received: make(map[int]struct{}, tp.VulnChunkCount),
						failed:   true,
					}
					s.vulnChunkBatches[sess.nodeID] = batch
				}
				if upsertOK {
					if tp.VulnChunkIndex >= 0 && tp.VulnChunkIndex < batch.expected {
						batch.received[tp.VulnChunkIndex] = struct{}{}
					} else {
						batch.failed = true
					}
					for _, v := range tp.Vulns {
						if v.ID != "" {
							batch.ids = append(batch.ids, v.ID)
						}
					}
				} else {
					batch.failed = true
				}
				if isFinalVulnChunk {
					if !batch.failed && len(batch.received) == batch.expected && len(batch.ids) > 0 {
						activeIDs = batch.ids
						canReconcile = true
					}
					delete(s.vulnChunkBatches, sess.nodeID)
				}
				s.mu.Unlock()
			}
			if isFinalVulnChunk && canReconcile {
				if reconciler, ok := s.cfg.Store.(vulnReconciler); ok {
					if _, rErr := reconciler.ReconcileNodeVulns(dbCtx, sess.nodeID, activeIDs); rErr != nil {
						s.log.Warn("failed to reconcile remote node vulns", "node_id", sess.nodeID, "err", rErr)
					}
				}
			}
		}
	}
	dbCancel()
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
	if isFinalVulnChunk && s.cfg.OnNodeVulnsSynced != nil {
		nodeID := sess.nodeID
		cb := s.cfg.OnNodeVulnsSynced
		chunkVulns := make([]core.VulnFinding, len(tp.Vulns))
		copy(chunkVulns, tp.Vulns)
		s.mu.Lock()
		closed := s.closed
		if !closed {
			s.wg.Add(1)
		}
		s.mu.Unlock()
		if !closed {
			go func() {
				defer s.wg.Done()
				syncCtx, syncCancel := context.WithTimeout(context.WithoutCancel(ctx), defaultIngestDBTimeout)
				defer syncCancel()
				synced := chunkVulns
				if s.cfg.Store != nil {
					if all, err := s.cfg.Store.ListVulns(syncCtx, nodeID, core.VulnStatusOpen); err == nil && len(all) > 0 {
						synced = all
					}
				}
				cb(syncCtx, nodeID, synced)
			}()
		}
	}
	return false
}

func (s *Server) handleSignedEvent(ctx context.Context, sess *nodeSession, env Envelope, isMayday bool) bool {
	var ev core.SignedEvent
	if err := json.Unmarshal(env.Payload, &ev); err != nil {
		s.sendError(ctx, sess, "bad_event", err.Error())
		return false
	}
	if ev.NodeID == "" {
		ev.NodeID = sess.nodeID
	}
	if ev.NodeID != sess.nodeID {
		s.sendError(ctx, sess, "node_id_mismatch", "event node_id does not match authenticated session")
		return false
	}

	lock := s.getNodeLock(sess.nodeID)
	lock.Lock()
	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)

	node := s.getOrLoadNode(dbCtx, sess.nodeID)

	if err := VerifyEventSignature(sess.pubKey, ev); err != nil {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: signature/hash verification failed: %v", sess.nodeID, err)
		tamperedNode, createdInc := s.flagLogTamperingLocked(dbCtx, node, ev, reason)
		lock.Unlock()
		dbCancel()
		evicted := s.evictSession(sess.nodeID, sess)
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		if evicted != nil {
			evicted.close(websocket.StatusPolicyViolation, "log_tampering")
		} else {
			sess.close(websocket.StatusPolicyViolation, "log_tampering")
		}
		return true
	}

	lastSeq, lastHash := node.LastSeq, node.LastHash
	if s.cfg.Store != nil {
		last, err := s.cfg.Store.GetLastSignedEvent(dbCtx, sess.nodeID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			lock.Unlock()
			dbCancel()
			s.log.Error("get last signed event failed", "node_id", sess.nodeID, "seq", ev.Seq, "err", err)
			s.sendError(ctx, sess, "store_error", err.Error())
			sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
			return true
		}
		if err == nil && last != nil {
			lastSeq, lastHash = last.Seq, last.Hash
		}
	}

	// Idempotent duplicate replay (e.g. reconnect after lost event_ack).
	if ev.Seq == lastSeq && ev.Hash == lastHash {
		lock.Unlock()
		dbCancel()
		s.sendEventAck(ctx, sess, ev.Seq, ev.Hash)
		return false
	}

	// Enforce strict append-only hash chain continuity.
	if ev.Seq != lastSeq+1 {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: seq gap/rewrite (expected %d, got %d)", sess.nodeID, lastSeq+1, ev.Seq)
		tamperedNode, createdInc := s.flagLogTamperingLocked(dbCtx, node, ev, reason)
		lock.Unlock()
		dbCancel()
		evicted := s.evictSession(sess.nodeID, sess)
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		if evicted != nil {
			evicted.close(websocket.StatusPolicyViolation, "log_tampering")
		} else {
			sess.close(websocket.StatusPolicyViolation, "log_tampering")
		}
		return true
	}
	if lastSeq == 0 {
		if ev.PrevHash != "" && ev.PrevHash != GenesisHash {
			reason := fmt.Sprintf("LOG_TAMPERING on %s: invalid genesis prev_hash %q", sess.nodeID, ev.PrevHash)
			tamperedNode, createdInc := s.flagLogTamperingLocked(dbCtx, node, ev, reason)
			lock.Unlock()
			dbCancel()
			evicted := s.evictSession(sess.nodeID, sess)
			s.dispatchCriticalIncident(ctx, createdInc)
			s.notifyTamper(ctx, tamperedNode, reason)
			s.sendError(ctx, sess, "log_tampering", reason)
			if evicted != nil {
				evicted.close(websocket.StatusPolicyViolation, "log_tampering")
			} else {
				sess.close(websocket.StatusPolicyViolation, "log_tampering")
			}
			return true
		}
	} else if ev.PrevHash != lastHash {
		reason := fmt.Sprintf("LOG_TAMPERING on %s: broken prev_hash at seq %d (expected %s, got %s)", sess.nodeID, ev.Seq, lastHash, ev.PrevHash)
		tamperedNode, createdInc := s.flagLogTamperingLocked(dbCtx, node, ev, reason)
		lock.Unlock()
		dbCancel()
		evicted := s.evictSession(sess.nodeID, sess)
		s.dispatchCriticalIncident(ctx, createdInc)
		s.notifyTamper(ctx, tamperedNode, reason)
		s.sendError(ctx, sess, "log_tampering", reason)
		if evicted != nil {
			evicted.close(websocket.StatusPolicyViolation, "log_tampering")
		} else {
			sess.close(websocket.StatusPolicyViolation, "log_tampering")
		}
		return true
	}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.AppendSignedEvent(dbCtx, &ev); err != nil {
			lock.Unlock()
			dbCancel()
			s.log.Error("append signed event failed", "node_id", sess.nodeID, "seq", ev.Seq, "err", err)
			s.sendError(ctx, sess, "store_error", err.Error())
			sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
			return true
		}
	}

	now := time.Now().UTC()
	node.LastSeq = ev.Seq
	node.LastHash = ev.Hash
	node.LastHeartbeat = now
	node.UpdatedAt = now
	s.saveNode(dbCtx, node)

	if ev.EventType == "action_reverted" && s.cfg.Store != nil {
		s.applyActionRevertedEvent(dbCtx, ev)
	}

	fireMayday := isMayday || strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY")
	var maydayInc *core.Incident
	if fireMayday {
		s.refreshCloudBindingFromStore(dbCtx, &node)
		title := "MAYDAY: " + ev.EventType
		maydayInc = s.saveCriticalIncidentLocked(dbCtx, node, title, fmt.Sprintf("mayday:%s:%d", node.ID, ev.Seq),
			fmt.Sprintf("Immediate MAYDAY alert received from node %s (seq %d): %s", node.Name, ev.Seq, ev.EventType),
			ev,
		)
	}
	lock.Unlock()
	dbCancel()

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
	return false
}

func (s *Server) applyActionRevertedEvent(dbCtx context.Context, ev core.SignedEvent) {
	var p struct {
		ActionID string `json:"action_id"`
		Status   string `json:"status"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &p); err != nil {
		s.log.Warn("invalid action_reverted payload", "node_id", ev.NodeID, "err", err)
		return
	}
	actionID := strings.TrimSpace(p.ActionID)
	status := strings.TrimSpace(p.Status)
	if actionID == "" {
		return
	}
	switch status {
	case core.ActionStatusAutoReverted, "reverted":
	default:
		s.log.Warn("ignoring action_reverted event with disallowed status", "node_id", ev.NodeID, "action_id", actionID, "status", status)
		return
	}
	act, err := s.cfg.Store.GetAction(dbCtx, actionID)
	if err != nil {
		s.log.Warn("action_reverted target action lookup failed", "node_id", ev.NodeID, "action_id", actionID, "err", err)
		return
	}
	if act.NodeID != ev.NodeID {
		s.log.Warn("rejecting cross-node action_reverted event", "event_node_id", ev.NodeID, "action_node_id", act.NodeID, "action_id", actionID)
		return
	}
	if err := s.cfg.Store.UpdateActionStatus(dbCtx, actionID, status); err != nil {
		s.log.Warn("failed to update mirrored action status from action_reverted", "node_id", ev.NodeID, "action_id", actionID, "status", status, "err", err)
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
	s.refreshCloudBindingFromStore(ctx, &node)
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
