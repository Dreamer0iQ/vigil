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
	maxVulnChunkCount        = 64
	maxVulnBatchIDs          = 5000
	vulnChunkBatchTTL        = 5 * time.Minute
	maxFutureEventSkew       = 5 * time.Minute

	maxSnapshotCronJobs    = 500
	maxCronKindBytes       = 32
	maxCronSourceBytes     = 256
	maxCronScheduleBytes   = 128
	maxCronUserBytes       = 64
	maxCronCommandBytes    = 2048
	maxCronFilePathBytes   = 512
	maxCronNextRunBytes    = 64
	maxCronRiskReasonBytes = 512

	maxVulnCVEBytes          = 64
	maxVulnPkgBytes          = 256
	maxVulnVersionBytes      = 128
	maxVulnPatchVersionBytes = 128
	maxVulnEcosystemBytes    = 64
	maxVulnServiceBytes      = 256
	maxVulnSummaryBytes      = 2048
)

func sanitizeVulnSingleLine(s string, maxBytes int) string {
	cleaned := strings.ReplaceAll(s, "\x00", "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	return trimValidUTF8Prefix(strings.TrimSpace(cleaned), maxBytes)
}

func sanitizeVulnFinding(nodeID string, v *core.VulnFinding) {
	v.NodeID = nodeID
	v.CVE = sanitizeVulnSingleLine(v.CVE, maxVulnCVEBytes)
	v.Pkg = sanitizeVulnSingleLine(v.Pkg, maxVulnPkgBytes)
	v.Version = sanitizeVulnSingleLine(v.Version, maxVulnVersionBytes)
	v.PatchVersion = sanitizeVulnSingleLine(v.PatchVersion, maxVulnPatchVersionBytes)
	v.Ecosystem = sanitizeVulnSingleLine(v.Ecosystem, maxVulnEcosystemBytes)
	v.Service = sanitizeVulnSingleLine(v.Service, maxVulnServiceBytes)
	v.Summary = trimValidUTF8Prefix(strings.ReplaceAll(v.Summary, "\x00", ""), maxVulnSummaryBytes)
	v.ID = fmt.Sprintf("%s:%s:%s@%s", nodeID, v.CVE, v.Pkg, v.Version)
	v.Status = core.VulnStatusOpen
}

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type heartbeatToucher interface {
	TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

func (s *Server) pruneExpiredVulnBatches(now time.Time) {
	s.mu.Lock()
	for id, b := range s.vulnChunkBatches {
		if b == nil || now.Sub(b.updatedAt) > vulnChunkBatchTTL {
			delete(s.vulnChunkBatches, id)
		}
	}
	s.mu.Unlock()
}

func (s *Server) handleHeartbeat(ctx context.Context, sess *nodeSession, env Envelope) bool {
	now := time.Now().UTC()
	if sess.hbLimiter != nil && !sess.hbLimiter.allow(now) {
		s.sendError(ctx, sess, "rate_limited", "heartbeat rate limit exceeded")
		return false
	}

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

	node, found, loadErr := s.getOrLoadNode(dbCtx, sess.nodeID)
	if loadErr != nil {
		dbCancel()
		lock.Unlock()
		s.log.Error("failed to load node record during heartbeat", "node_id", sess.nodeID, "err", loadErr)
		s.sendError(ctx, sess, "store_error", "failed to load node record")
		sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
		return true
	}
	if !found {
		node = core.NodeInfo{
			ID:       sess.nodeID,
			Name:     sess.nodeID,
			PubKeyFP: PubKeyFingerprint(sess.pubKey),
			Status:   core.NodeStatusOnline,
		}
	}
	prevBootID := node.BootID
	prevStatus := node.Status
	prevBinarySHA := node.BinarySHA256
	// Never auto-pin or promote on MsgHeartbeat (isHello == false).
	mismatch, tamperReason, notifyTamper, checkErr := s.checkBinarySHA256Mode(dbCtx, &node, hb.BinarySHA256, false)
	if checkErr != nil {
		dbCancel()
		lock.Unlock()
		s.log.Error("failed to verify node binary state during heartbeat", "node_id", sess.nodeID, "err", checkErr)
		s.sendError(ctx, sess, "store_error", "failed to verify node binary state")
		sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
		return true
	}

	node.BootID = hb.BootID
	node.UptimeSec = hb.UptimeSec
	node.LastHeartbeat = now
	node.UpdatedAt = now

	s.mu.Lock()
	s.nodes[node.ID] = node
	lastWrite := s.lastHeartbeatDBWrite[node.ID]
	lastBootWrite := s.lastBootIDDBWrite[node.ID]
	hbInterval := s.heartbeatDBInterval
	s.mu.Unlock()
	if hbInterval <= 0 {
		hbInterval = heartbeatDBWriteInterval
	}

	// Throttle repeated BootID flapping so a compromised node cannot force UpsertNode per frame.
	bootChangedForDB := prevBootID != node.BootID && (prevBootID == "" || lastBootWrite.IsZero() || now.Sub(lastBootWrite) >= hbInterval)
	metadataChanged := mismatch || bootChangedForDB || prevStatus != node.Status || prevBinarySHA != node.BinarySHA256

	if metadataChanged {
		s.saveNode(dbCtx, node)
		s.mu.Lock()
		s.lastHeartbeatDBWrite[node.ID] = now
		if bootChangedForDB {
			s.lastBootIDDBWrite[node.ID] = now
		}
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
	now := time.Now().UTC()
	if sess.telemLimiter != nil && !sess.telemLimiter.allow(now) {
		s.sendError(ctx, sess, "rate_limited", "telemetry rate limit exceeded")
		return false
	}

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
	if tp.TS.IsZero() {
		s.sendError(ctx, sess, "bad_telemetry_ts", "telemetry timestamp is required")
		return false
	}
	skew := now.Sub(tp.TS)
	if skew < -heartbeatMaxSkew || skew > heartbeatMaxSkew {
		s.sendError(ctx, sess, "stale_telemetry", "telemetry timestamp outside allowed skew window")
		return false
	}

	// Verify wire payload signature first (rolling-upgrade safe), falling back to legacy struct hash.
	rawSigErr := VerifyBytes(sess.pubKey, canonicalRawEnvelopeBytes(MsgNodeTelemetry, "", tp.NodeID, tp.SessionNonce, tp.TS, env.Payload), env.Signature)
	if rawSigErr != nil {
		if legacyErr := VerifyBytes(sess.pubKey, canonicalTelemetryBytes(tp), env.Signature); legacyErr != nil {
			dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
			s.flagIdentityTamperedSession(dbCtx, sess.nodeID, fmt.Sprintf("invalid telemetry signature from %s: %v", sess.nodeID, rawSigErr), sess, "invalid telemetry signature")
			dbCancel()
			return true
		}
	}

	// Enforce strict bounds on vuln chunk metadata BEFORE allocating any map or acquiring nodeLock.
	if tp.VulnChunkCount < 0 || tp.VulnChunkCount > maxVulnChunkCount {
		s.sendError(ctx, sess, "bad_vuln_chunks", fmt.Sprintf("vuln_chunk_count %d out of allowed range [0, %d]", tp.VulnChunkCount, maxVulnChunkCount))
		return false
	}
	if tp.VulnChunkIndex < 0 {
		s.sendError(ctx, sess, "bad_vuln_chunks", "vuln_chunk_index must be >= 0")
		return false
	}
	if tp.VulnChunkCount > 1 && tp.VulnChunkIndex >= tp.VulnChunkCount {
		s.sendError(ctx, sess, "bad_vuln_chunks", fmt.Sprintf("vuln_chunk_index %d out of range for vuln_chunk_count %d", tp.VulnChunkIndex, tp.VulnChunkCount))
		return false
	}

	// Enforce session node_id ownership and deterministic vulnerability IDs / open status
	// so a compromised node can never overwrite or silence another node's findings.
	if tp.Snapshot != nil {
		tp.Snapshot.NodeID = sess.nodeID
		if tp.Snapshot.CollectedAt.IsZero() {
			tp.Snapshot.CollectedAt = tp.TS.UTC()
		}
		if len(tp.Snapshot.CronJobs) > maxSnapshotCronJobs {
			tp.Snapshot.CronJobs = tp.Snapshot.CronJobs[:maxSnapshotCronJobs]
		}
		for i := range tp.Snapshot.CronJobs {
			cj := &tp.Snapshot.CronJobs[i]
			cj.NodeID = sess.nodeID
			cj.Kind = trimValidUTF8Prefix(cj.Kind, maxCronKindBytes)
			cj.Source = trimValidUTF8Prefix(cj.Source, maxCronSourceBytes)
			cj.Schedule = trimValidUTF8Prefix(cj.Schedule, maxCronScheduleBytes)
			cj.User = trimValidUTF8Prefix(cj.User, maxCronUserBytes)
			cj.Command = trimValidUTF8Prefix(cj.Command, maxCronCommandBytes)
			cj.FilePath = trimValidUTF8Prefix(cj.FilePath, maxCronFilePathBytes)
			cj.NextRun = trimValidUTF8Prefix(cj.NextRun, maxCronNextRunBytes)
			cj.RiskReason = trimValidUTF8Prefix(cj.RiskReason, maxCronRiskReasonBytes)
		}
	}
	if tp.Metrics != nil {
		tp.Metrics.NodeID = sess.nodeID
		if tp.Metrics.Timestamp.IsZero() {
			tp.Metrics.Timestamp = tp.TS.UTC()
		}
	}
	vulnPayloadTruncated := false
	if len(tp.Vulns) > maxVulnBatchIDs {
		s.log.Warn("truncating oversized telemetry vuln payload", "node_id", sess.nodeID, "count", len(tp.Vulns), "cap", maxVulnBatchIDs)
		tp.Vulns = tp.Vulns[:maxVulnBatchIDs]
		vulnPayloadTruncated = true
	}
	for i := range tp.Vulns {
		sanitizeVulnFinding(sess.nodeID, &tp.Vulns[i])
	}

	hasVulnPayload := len(tp.Vulns) > 0 || tp.VulnsComplete
	isFinalVulnChunk := hasVulnPayload && (tp.VulnChunkCount <= 1 || tp.VulnChunkIndex >= tp.VulnChunkCount-1)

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
		if hasVulnPayload {
			syncStore, hasSyncStore := s.cfg.Store.(core.VulnSyncStore)
			if tp.VulnChunkCount <= 1 {
				s.mu.Lock()
				delete(s.vulnChunkBatches, sess.nodeID)
				s.mu.Unlock()
				singleComplete := tp.VulnsComplete && !vulnPayloadTruncated
				if hasSyncStore {
					if _, err := syncStore.SyncNodeVulns(dbCtx, sess.nodeID, tp.Vulns, singleComplete); err != nil {
						s.log.Warn("failed to sync remote node vulns", "node_id", sess.nodeID, "count", len(tp.Vulns), "complete", singleComplete, "err", err)
					}
				} else {
					upsertOK := true
					if len(tp.Vulns) > 0 {
						if err := s.cfg.Store.UpsertVulnsBatch(dbCtx, tp.Vulns); err != nil {
							upsertOK = false
							s.log.Warn("failed to batch-persist remote node vulns", "node_id", sess.nodeID, "count", len(tp.Vulns), "err", err)
						}
					}
					if upsertOK && singleComplete {
						activeIDs := make([]string, 0, len(tp.Vulns))
						seen := make(map[string]struct{}, len(tp.Vulns))
						for _, v := range tp.Vulns {
							if v.ID == "" {
								continue
							}
							if _, dup := seen[v.ID]; dup {
								continue
							}
							seen[v.ID] = struct{}{}
							activeIDs = append(activeIDs, v.ID)
						}
						if reconciler, ok := s.cfg.Store.(vulnReconciler); ok {
							if _, rErr := reconciler.ReconcileNodeVulns(dbCtx, sess.nodeID, activeIDs); rErr != nil {
								s.log.Warn("failed to reconcile remote node vulns", "node_id", sess.nodeID, "err", rErr)
							}
						}
					}
				}
			} else {
				// Multi-chunk vuln batch: persist non-final chunks immediately with complete=false,
				// accumulate deduplicated IDs/findings up to maxVulnBatchIDs (5000), and expire stale batches >5m.
				// Also enforce the maxVulnBatchIDs cap on chunks written to the store so a misbehaving
				// node cannot persist unbounded findings across chunks.
				chunkToPersist := tp.Vulns
				chunkBudgetOverflow := vulnPayloadTruncated
				s.mu.Lock()
				existingBatch := s.vulnChunkBatches[sess.nodeID]
				if tp.VulnChunkIndex > 0 && existingBatch != nil && existingBatch.expected == tp.VulnChunkCount {
					rem := maxVulnBatchIDs - len(existingBatch.idSet)
					if rem < 0 {
						rem = 0
					}
					if len(chunkToPersist) > rem {
						chunkToPersist = chunkToPersist[:rem]
						chunkBudgetOverflow = true
					}
				}
				s.mu.Unlock()

				upsertOK := true
				if len(chunkToPersist) > 0 && !isFinalVulnChunk {
					if hasSyncStore {
						if _, err := syncStore.SyncNodeVulns(dbCtx, sess.nodeID, chunkToPersist, false); err != nil {
							upsertOK = false
							s.log.Warn("failed to sync remote node vuln chunk", "node_id", sess.nodeID, "chunk", tp.VulnChunkIndex, "err", err)
						}
					} else if err := s.cfg.Store.UpsertVulnsBatch(dbCtx, chunkToPersist); err != nil {
						upsertOK = false
						s.log.Warn("failed to batch-persist remote node vuln chunk", "node_id", sess.nodeID, "chunk", tp.VulnChunkIndex, "err", err)
					}
				}

				var activeIDs []string
				var fullFindings []core.VulnFinding
				canReconcile := false

				s.mu.Lock()
				for id, b := range s.vulnChunkBatches {
					if b == nil || now.Sub(b.updatedAt) > vulnChunkBatchTTL {
						delete(s.vulnChunkBatches, id)
					}
				}
				batch := s.vulnChunkBatches[sess.nodeID]
				if tp.VulnChunkIndex == 0 {
					batch = &vulnChunkBatch{
						expected:  tp.VulnChunkCount,
						received:  make(map[int]struct{}),
						idSet:     make(map[string]struct{}),
						updatedAt: now,
					}
					s.vulnChunkBatches[sess.nodeID] = batch
				} else if batch == nil || batch.expected != tp.VulnChunkCount {
					// Chunk 0 was missing, expired, or chunk count changed mid-batch: mark failed so
					// reconciliation never wipes vulns from missing chunks.
					batch = &vulnChunkBatch{
						expected:  tp.VulnChunkCount,
						received:  make(map[int]struct{}),
						idSet:     make(map[string]struct{}),
						failed:    true,
						updatedAt: now,
					}
					s.vulnChunkBatches[sess.nodeID] = batch
				}
				batch.updatedAt = now
				if chunkBudgetOverflow {
					batch.failed = true
				}
				if upsertOK {
					batch.received[tp.VulnChunkIndex] = struct{}{}
					for _, v := range chunkToPersist {
						if v.ID == "" {
							continue
						}
						if _, dup := batch.idSet[v.ID]; dup {
							continue
						}
						if len(batch.idSet) >= maxVulnBatchIDs {
							batch.failed = true
							break
						}
						batch.idSet[v.ID] = struct{}{}
						batch.ids = append(batch.ids, v.ID)
						batch.findings = append(batch.findings, v)
					}
				} else {
					batch.failed = true
				}
				if isFinalVulnChunk {
					if !batch.failed && len(batch.received) == batch.expected && tp.VulnsComplete {
						activeIDs = batch.ids
						fullFindings = batch.findings
						canReconcile = true
					}
					delete(s.vulnChunkBatches, sess.nodeID)
				}
				s.mu.Unlock()

				if isFinalVulnChunk {
					if hasSyncStore {
						if canReconcile {
							if _, err := syncStore.SyncNodeVulns(dbCtx, sess.nodeID, fullFindings, true); err != nil {
								s.log.Warn("failed to sync & reconcile multi-chunk remote node vulns", "node_id", sess.nodeID, "err", err)
							}
						} else if len(chunkToPersist) > 0 {
							if _, err := syncStore.SyncNodeVulns(dbCtx, sess.nodeID, chunkToPersist, false); err != nil {
								s.log.Warn("failed to sync final partial remote node vuln chunk", "node_id", sess.nodeID, "err", err)
							}
						}
					} else {
						finalUpsertOK := true
						if len(chunkToPersist) > 0 {
							if err := s.cfg.Store.UpsertVulnsBatch(dbCtx, chunkToPersist); err != nil {
								finalUpsertOK = false
								s.log.Warn("failed to batch-persist final remote node vuln chunk", "node_id", sess.nodeID, "err", err)
							}
						}
						if finalUpsertOK && canReconcile {
							if reconciler, ok := s.cfg.Store.(vulnReconciler); ok {
								if _, rErr := reconciler.ReconcileNodeVulns(dbCtx, sess.nodeID, activeIDs); rErr != nil {
									s.log.Warn("failed to reconcile remote node vulns", "node_id", sess.nodeID, "err", rErr)
								}
							}
						}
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
		s.scheduleNodeVulnsSynced(sess.nodeID, tp.Vulns)
	}
	return false
}

// scheduleNodeVulnsSynced runs OnNodeVulnsSynced in a per-node singleflight/coalescing loop
// so rapid telemetry bursts never spawn unbounded goroutines or saturate the DB pool.
func (s *Server) scheduleNodeVulnsSynced(nodeID string, latestChunk []core.VulnFinding) {
	chunkCopy := make([]core.VulnFinding, len(latestChunk))
	copy(chunkCopy, latestChunk)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.vulnSyncFallback[nodeID] = chunkCopy
	s.vulnSyncPending[nodeID] = true
	if s.vulnSyncRunning[nodeID] {
		s.mu.Unlock()
		return
	}
	s.vulnSyncRunning[nodeID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	cb := s.cfg.OnNodeVulnsSynced
	go func(id string) {
		defer s.wg.Done()
		for {
			s.mu.Lock()
			if s.closed || !s.vulnSyncPending[id] {
				delete(s.vulnSyncPending, id)
				delete(s.vulnSyncRunning, id)
				delete(s.vulnSyncFallback, id)
				s.mu.Unlock()
				return
			}
			s.vulnSyncPending[id] = false
			fallback := s.vulnSyncFallback[id]
			s.mu.Unlock()

			syncCtx, syncCancel := context.WithTimeout(context.Background(), defaultIngestDBTimeout)
			synced := fallback
			if s.cfg.Store != nil {
				if all, err := s.cfg.Store.ListVulns(syncCtx, id, core.VulnStatusOpen); err == nil {
					if len(all) > 0 || len(fallback) == 0 {
						synced = all
					}
				}
			}
			cb(syncCtx, id, synced)
			syncCancel()
		}
	}(nodeID)
}

func (s *Server) handleSignedEvent(ctx context.Context, sess *nodeSession, env Envelope, isMayday bool) bool {
	now := time.Now().UTC()
	allowed := true
	if isMayday {
		if sess.maydayLimiter != nil && !sess.maydayLimiter.allow(now) {
			allowed = false
		}
	} else {
		if sess.eventLimiter != nil && !sess.eventLimiter.allow(now) {
			allowed = false
		}
	}
	if !allowed {
		sess.rlMu.Lock()
		rlExpected := sess.rateLimitedExpectedSeq
		shouldSendErr := rlExpected == 0 || sess.lastRateLimitErrAt.IsZero() || now.Sub(sess.lastRateLimitErrAt) >= rateLimitErrorThrottle
		sess.rlMu.Unlock()

		if rlExpected == 0 {
			lock := s.getNodeLock(sess.nodeID)
			lock.Lock()
			dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
			node, _, loadErr := s.getOrLoadNode(dbCtx, sess.nodeID)
			if loadErr != nil {
				lock.Unlock()
				dbCancel()
				s.log.Error("load node failed during rate limit", "node_id", sess.nodeID, "err", loadErr)
				s.sendError(ctx, sess, "store_error", "failed to load node record")
				sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
				return true
			}
			lastSeq := node.LastSeq
			if s.cfg.Store != nil {
				last, err := s.cfg.Store.GetLastSignedEvent(dbCtx, sess.nodeID)
				if err != nil && !errors.Is(err, core.ErrNotFound) {
					lock.Unlock()
					dbCancel()
					s.log.Error("get last signed event failed during rate limit", "node_id", sess.nodeID, "err", err)
					s.sendError(ctx, sess, "store_error", err.Error())
					sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
					return true
				}
				if err == nil && last != nil {
					lastSeq = last.Seq
				}
			}
			dbCancel()
			lock.Unlock()

			sess.rlMu.Lock()
			if sess.rateLimitedExpectedSeq == 0 {
				sess.rateLimitedExpectedSeq = lastSeq + 1
			}
			sess.lastRateLimitErrAt = now
			sess.rlMu.Unlock()
			shouldSendErr = true
		} else if shouldSendErr {
			sess.rlMu.Lock()
			sess.lastRateLimitErrAt = now
			sess.rlMu.Unlock()
		}

		if shouldSendErr {
			if isMayday {
				s.sendError(ctx, sess, "rate_limited", "mayday rate limit exceeded")
			} else {
				s.sendError(ctx, sess, "rate_limited", "event rate limit exceeded")
			}
		}
		return false
	}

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

	node, found, loadErr := s.getOrLoadNode(dbCtx, sess.nodeID)
	if loadErr != nil {
		lock.Unlock()
		dbCancel()
		s.log.Error("load node failed during signed event ingest", "node_id", sess.nodeID, "seq", ev.Seq, "err", loadErr)
		s.sendError(ctx, sess, "store_error", "failed to load node record")
		sess.close(websocket.StatusTryAgainLater, "transient store error; reconnect to resync")
		return true
	}
	if !found {
		node = core.NodeInfo{
			ID:       sess.nodeID,
			Name:     sess.nodeID,
			PubKeyFP: PubKeyFingerprint(sess.pubKey),
			Status:   core.NodeStatusOnline,
		}
	}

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

	// Reject future-dated events (> now + 5m) before appending to event_chain so forged
	// far-future timestamps cannot evade retention pruning while keeping chain hashes intact.
	// Close the WS session cleanly afterward so subsequent pipelined events from the node
	// cannot create a seq gap and trigger a false LOG_TAMPERING quarantine.
	if checkNow := time.Now().UTC(); checkNow.After(now) {
		now = checkNow
	}
	if ev.TS.After(now.Add(maxFutureEventSkew)) {
		lock.Unlock()
		dbCancel()
		s.sendError(ctx, sess, "future_event_ts", "event timestamp exceeds allowed future skew (+5m)")
		sess.close(websocket.StatusTryAgainLater, "future_event_ts; resync clock and reconnect")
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

	// Separate rate-limiting from hash-chain tampering: while rateLimitedExpectedSeq > 0,
	// in-flight pipelined frames with ev.Seq > rateLimitedExpectedSeq were sent before the
	// node received MsgError("rate_limited") and must be dropped as rate_limited rather than
	// triggering a false LOG_TAMPERING quarantine. Once ev.Seq == rateLimitedExpectedSeq
	// arrives, clear rateLimitedExpectedSeq and resume strict chain verification.
	// Lower sequences (ev.Seq < rateLimitedExpectedSeq) and signature/hash mismatches still
	// trigger real LOG_TAMPERING.
	sess.rlMu.Lock()
	rlExpected := sess.rateLimitedExpectedSeq
	if rlExpected > 0 && ev.Seq == rlExpected {
		sess.rateLimitedExpectedSeq = 0
		rlExpected = 0
	}
	sess.rlMu.Unlock()

	if rlExpected > 0 && ev.Seq > rlExpected {
		shouldSendErr := false
		sess.rlMu.Lock()
		if sess.lastRateLimitErrAt.IsZero() || now.Sub(sess.lastRateLimitErrAt) >= rateLimitErrorThrottle {
			sess.lastRateLimitErrAt = now
			shouldSendErr = true
		}
		sess.rlMu.Unlock()
		lock.Unlock()
		dbCancel()
		if shouldSendErr {
			if isMayday {
				s.sendError(ctx, sess, "rate_limited", "mayday rate limit exceeded")
			} else {
				s.sendError(ctx, sess, "rate_limited", "event rate limit exceeded")
			}
		}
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

	now = time.Now().UTC()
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
