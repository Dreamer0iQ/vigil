package hub

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"vigil/internal/core"
)

const (
	defaultNodeCommandTimeout   = 60 * time.Second
	maxNodeCommandTimeout       = 300 * time.Second
	maxEventPayloadBytes        = 1536 * 1024                 // 1.5 MiB raw payload cap before signing
	maxEventEnvelopeBytes       = maxWSMessageBytes - 64*1024 // strictly <= 2 MiB - 64 KiB wire Envelope cap
	maxWALEntryBytes            = 1536 * 1024                 // strictly <= 1.5 MiB serialized walEntry cap
	commandMaxSkew              = 2 * time.Minute
	maxSeenCommandIDs           = 1024
	maxConcurrentCommands       = 8
	maxConcurrentBusyAcks       = 8
	maxPriorityMaydayQueue      = 256
	defaultReplayWindowSize     = 16
	defaultReplayWindowTimeout  = 10 * time.Second
	defaultRateLimitBaseBackoff = 250 * time.Millisecond
	defaultRateLimitMaxBackoff  = 1 * time.Second
)

var maydayIDCounter atomic.Uint64

func newMaydayID() string {
	if tok, err := GenerateToken(12); err == nil && tok != "" {
		return "md-" + tok
	}
	return fmt.Sprintf("md-%d-%d", time.Now().UTC().UnixNano(), maydayIDCounter.Add(1))
}

type pendingMayday struct {
	id          string
	eventType   string
	payloadJSON string
	ts          time.Time
}

func isMaydayEventType(eventType string) bool {
	return strings.HasPrefix(strings.ToUpper(eventType), "MAYDAY")
}

// notifyMaydayLocked wakes replayUnacked when a priority MAYDAY is enqueued mid-replay.
// Caller must hold c.mu.
func (c *NodeClient) notifyMaydayLocked() {
	if c.maydayNotifyCh != nil {
		close(c.maydayNotifyCh)
	}
	c.maydayNotifyCh = make(chan struct{})
}

// replayUnacked drains the priority MAYDAY queue and any buffered unacknowledged events
// using a sliding window of at most 16 unacked in-flight events under brief lock acquisitions
// (never holding eventMu or mu across writeConn). On MsgError("rate_limited"), replay pauses
// with jittered exponential backoff (250ms -> 500ms -> 1s) and resumes cleanly from ackedSeq+1.
// Once all queued events are durably acknowledged, it atomically transitions to live connected mode.
func (c *NodeClient) replayUnacked(ctx context.Context, conn *websocket.Conn, sessionNonce string, startSeq int64, startHash string) error {
	lastSentSeq := startSeq
	lastSentHash := startHash
	if lastSentSeq == 0 || lastSentHash == "" {
		lastSentHash = GenesisHash
	}

	c.mu.Lock()
	if c.rateLimitCh == nil {
		c.rateLimitCh = make(chan struct{})
	}
	if c.maydayNotifyCh == nil {
		c.maydayNotifyCh = make(chan struct{})
	}
	maxWindow := c.replayWindowSize
	windowTimeout := c.replayWindowTimeout
	baseBackoff := c.rateLimitBaseBackoff
	maxBackoff := c.rateLimitMaxBackoff
	seenRateLimitGen := c.rateLimitGen
	c.mu.Unlock()

	if maxWindow <= 0 {
		maxWindow = defaultReplayWindowSize
	}
	if windowTimeout <= 0 {
		windowTimeout = defaultReplayWindowTimeout
	}
	if baseBackoff <= 0 {
		baseBackoff = defaultRateLimitBaseBackoff
	}
	if maxBackoff <= 0 {
		maxBackoff = defaultRateLimitMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	curWindow := maxWindow
	rateLimitBackoff := baseBackoff
	ackedAtLastRL := int64(-1)
	ackedAtWindowGrow := startSeq
	var waitTimer *time.Timer
	stopWaitTimer := func() {
		if waitTimer != nil {
			if !waitTimer.Stop() {
				select {
				case <-waitTimer.C:
				default:
				}
			}
			waitTimer = nil
		}
	}
	defer stopWaitTimer()

	for {
		if ctx.Err() != nil {
			c.mu.Lock()
			c.replaying = false
			c.mu.Unlock()
			return ctx.Err()
		}

		c.eventMu.Lock()
		c.mu.Lock()

		if c.rateLimitGen != seenRateLimitGen {
			curAcked := c.ackedSeq
			c.mu.Unlock()
			c.eventMu.Unlock()

			stopWaitTimer()
			if curAcked > ackedAtLastRL {
				rateLimitBackoff = baseBackoff
			}
			sleep := jitterDuration(rateLimitBackoff)
			ackedAtLastRL = curAcked
			if next := rateLimitBackoff * 2; next <= maxBackoff {
				rateLimitBackoff = next
			} else {
				rateLimitBackoff = maxBackoff
			}
			if curWindow > 1 {
				curWindow /= 2
				if curWindow < 1 {
					curWindow = 1
				}
			}
			c.log.Warn("hub rate-limited replay; backing off before resuming from acked_seq+1",
				"acked_seq", curAcked, "backoff", sleep, "window", curWindow)

			rlTimer := time.NewTimer(sleep)
			select {
			case <-ctx.Done():
				rlTimer.Stop()
				c.mu.Lock()
				c.replaying = false
				c.mu.Unlock()
				return ctx.Err()
			case <-rlTimer.C:
			}

			c.mu.Lock()
			// Absorb any trailing rate_limited error frames from already-aborted pipelined events.
			seenRateLimitGen = c.rateLimitGen
			lastSentSeq = c.ackedSeq
			lastSentHash = c.ackedHash
			if lastSentSeq == 0 || lastSentHash == "" {
				lastSentHash = GenesisHash
			}
			ackedAtWindowGrow = c.ackedSeq
			c.mu.Unlock()
			continue
		}

		if c.ackedSeq > lastSentSeq {
			lastSentSeq = c.ackedSeq
			lastSentHash = c.ackedHash
			if lastSentSeq == 0 || lastSentHash == "" {
				lastSentHash = GenesisHash
			}
		}
		if curWindow < maxWindow && c.ackedSeq-ackedAtWindowGrow >= int64(curWindow) {
			curWindow++
			ackedAtWindowGrow = c.ackedSeq
		}

		promotedNow := false
		if len(c.maydayQueue) > 0 {
			promoted, needAck := c.promoteMaydaysLocked(lastSentSeq, lastSentHash)
			if promoted > 0 {
				promotedNow = true
			}
			if needAck {
				ackCh := c.ackCh
				rlCh := c.rateLimitCh
				waitDur := c.ackWaitTimeout
				if waitDur <= 0 {
					waitDur = defaultAckWaitTimeout
				}
				c.mu.Unlock()
				c.eventMu.Unlock()

				timer := time.NewTimer(waitDur)
				select {
				case <-ackCh:
					timer.Stop()
					continue
				case <-rlCh:
					timer.Stop()
					continue
				case <-ctx.Done():
					timer.Stop()
					c.mu.Lock()
					c.replaying = false
					c.mu.Unlock()
					return ctx.Err()
				case <-timer.C:
					c.mu.Lock()
					c.replaying = false
					c.mu.Unlock()
					return errors.New("replay stalled waiting for hub ack to drain priority mayday queue")
				}
			}
		}

		ev, hasNext := c.ring.nextAfter(lastSentSeq)
		inFlight := lastSentSeq - c.ackedSeq
		if !hasNext && len(c.maydayQueue) == 0 && inFlight <= 0 {
			c.replaying = false
			c.conn = conn
			c.sessionNonce = sessionNonce
			c.connected = true
			c.notifyAckLocked()
			c.mu.Unlock()
			c.eventMu.Unlock()
			if promotedNow {
				c.compactWAL()
			}
			return nil
		}

		// Wait for ack progress whenever the sliding window is full OR when all queued
		// events have been sent and we are draining the final in-flight window.
		if (hasNext && inFlight >= int64(curWindow)) || (!hasNext && len(c.maydayQueue) == 0 && inFlight > 0) {
			prevAcked := c.ackedSeq
			ackCh := c.ackCh
			rlCh := c.rateLimitCh
			maydayCh := c.maydayNotifyCh
			c.mu.Unlock()
			c.eventMu.Unlock()

			if promotedNow {
				c.compactWAL()
			}

			if waitTimer == nil {
				waitTimer = time.NewTimer(windowTimeout)
			}
			select {
			case <-ackCh:
				c.mu.Lock()
				progressed := c.ackedSeq > prevAcked
				c.mu.Unlock()
				if progressed {
					stopWaitTimer()
				}
				continue
			case <-rlCh:
				stopWaitTimer()
				continue
			case <-maydayCh:
				continue
			case <-ctx.Done():
				stopWaitTimer()
				c.mu.Lock()
				c.replaying = false
				c.mu.Unlock()
				return ctx.Err()
			case <-waitTimer.C:
				waitTimer = nil
				c.mu.Lock()
				c.replaying = false
				c.mu.Unlock()
				return fmt.Errorf("replay window timed out waiting for hub ack (acked_seq=%d, last_sent_seq=%d)", prevAcked, lastSentSeq)
			}
		}

		_, isMaydaySeq := c.maydaySeqs[ev.Seq]
		c.mu.Unlock()
		c.eventMu.Unlock()

		if promotedNow {
			c.compactWAL()
		}

		if !hasNext {
			continue
		}

		msgType := MsgEvent
		if isMaydaySeq || isMaydayEventType(ev.EventType) {
			msgType = MsgMayday
		}
		env, mErr := marshalEnvelope(msgType, fmt.Sprintf("%s-%d", ev.NodeID, ev.Seq), c.cfg.NodeID, ev, ev.Signature)
		if mErr != nil {
			lastSentSeq = ev.Seq
			lastSentHash = ev.Hash
			continue
		}
		if wErr := c.writeConn(ctx, conn, env); wErr != nil {
			c.mu.Lock()
			c.replaying = false
			c.mu.Unlock()
			return fmt.Errorf("replay event seq %d: %w", ev.Seq, wErr)
		}
		lastSentSeq = ev.Seq
		lastSentHash = ev.Hash
	}
}

func (c *NodeClient) enqueueMaydayLocked(eventType, payloadJSON string, ts time.Time) string {
	if len(c.maydayQueue) >= maxPriorityMaydayQueue {
		copy(c.maydayQueue, c.maydayQueue[1:])
		c.maydayQueue = c.maydayQueue[:len(c.maydayQueue)-1]
	}
	id := newMaydayID()
	c.maydayQueue = append(c.maydayQueue, pendingMayday{
		id:          id,
		eventType:   eventType,
		payloadJSON: payloadJSON,
		ts:          c.clampEventTSLocked(ts),
	})
	c.notifyMaydayLocked()
	return id
}

func (c *NodeClient) pruneMaydaySeqsLocked(ackedSeq int64) {
	for seq := range c.maydaySeqs {
		if seq <= ackedSeq {
			delete(c.maydaySeqs, seq)
		}
	}
}

// promoteMaydaysLocked places pending priority MAYDAY events at the head of the unsent suffix
// (starting at baseSeq+1 with baseHash) and re-chains surviving unsent events behind them,
// evicting oldest non-MAYDAY unsent events if needed to respect ring capacity while keeping
// all already-sent unacked events intact. Caller must hold c.eventMu and c.mu.
func (c *NodeClient) promoteMaydaysLocked(baseSeq int64, baseHash string) (promoted int, needAck bool) {
	if len(c.maydayQueue) == 0 {
		return 0, false
	}
	all := c.ring.all()
	sentUnacked := make([]core.SignedEvent, 0, len(all))
	unsent := make([]core.SignedEvent, 0, len(all))
	for _, ev := range all {
		if ev.Seq <= baseSeq {
			if ev.Seq > c.ackedSeq {
				sentUnacked = append(sentUnacked, ev)
			}
		} else {
			unsent = append(unsent, ev)
		}
	}

	avail := c.ring.cap - len(sentUnacked)
	if avail <= 0 {
		return 0, true
	}

	n := len(c.maydayQueue)
	if n > avail {
		n = avail
	}
	batch := make([]pendingMayday, n)
	copy(batch, c.maydayQueue[:n])
	c.maydayQueue = c.maydayQueue[n:]

	remSlots := avail - len(batch)
	surviving := unsent
	if len(surviving) > remSlots {
		toDrop := len(surviving) - remSlots
		dropped := 0
		kept := make([]core.SignedEvent, 0, remSlots)
		for _, ev := range surviving {
			_, isM := c.maydaySeqs[ev.Seq]
			if dropped < toDrop && !isM && !isMaydayEventType(ev.EventType) {
				dropped++
				continue
			}
			kept = append(kept, ev)
		}
		if len(kept) > remSlots {
			dropped += len(kept) - remSlots
			kept = kept[len(kept)-remSlots:]
		}
		surviving = kept
		if dropped > 0 {
			c.offlineDropped += uint64(dropped)
		}
	}

	// Preserve MAYDAY markers only for still-live sentUnacked events; re-mark promoted/surviving MAYDAYs below.
	newMaydaySeqs := make(map[int64]struct{}, len(batch)+len(c.maydaySeqs))
	for _, ev := range sentUnacked {
		if _, ok := c.maydaySeqs[ev.Seq]; ok || isMaydayEventType(ev.EventType) {
			newMaydaySeqs[ev.Seq] = struct{}{}
		}
	}

	curSeq := baseSeq
	curHash := baseHash
	if curSeq == 0 || curHash == "" {
		curHash = GenesisHash
	}

	newUnsent := make([]core.SignedEvent, 0, len(batch)+len(surviving))
	for _, pm := range batch {
		curSeq++
		ev := core.SignedEvent{
			Seq:         curSeq,
			NodeID:      c.cfg.NodeID,
			EventType:   pm.eventType,
			PrevHash:    curHash,
			PayloadJSON: pm.payloadJSON,
			TS:          c.clampEventTSLocked(pm.ts),
		}
		if err := SignEvent(c.privKey, &ev); err != nil {
			continue
		}
		curHash = ev.Hash
		newMaydaySeqs[ev.Seq] = struct{}{}
		newUnsent = append(newUnsent, ev)
	}

	for _, oldEv := range surviving {
		_, wasMayday := c.maydaySeqs[oldEv.Seq]
		curSeq++
		ev := core.SignedEvent{
			Seq:         curSeq,
			NodeID:      oldEv.NodeID,
			EventType:   oldEv.EventType,
			PrevHash:    curHash,
			PayloadJSON: oldEv.PayloadJSON,
			TS:          c.clampEventTSLocked(oldEv.TS),
		}
		if err := SignEvent(c.privKey, &ev); err != nil {
			continue
		}
		curHash = ev.Hash
		if wasMayday || isMaydayEventType(ev.EventType) {
			newMaydaySeqs[ev.Seq] = struct{}{}
		}
		newUnsent = append(newUnsent, ev)
	}

	rebuilt := make([]core.SignedEvent, 0, len(sentUnacked)+len(newUnsent))
	rebuilt = append(rebuilt, sentUnacked...)
	rebuilt = append(rebuilt, newUnsent...)
	c.ring.reset(rebuilt)
	c.maydaySeqs = newMaydaySeqs
	c.lastSeq = curSeq
	c.lastHash = curHash
	return len(batch), false
}

func (c *NodeClient) handleEventAck(hubPub ed25519.PublicKey, sessionNonce string, env Envelope) {
	var ack EventAckPayload
	if err := json.Unmarshal(env.Payload, &ack); err != nil {
		c.log.Warn("invalid event_ack payload", "err", err)
		return
	}
	if ack.NodeID != c.cfg.NodeID {
		c.log.Warn("event_ack node_id mismatch", "got", ack.NodeID, "want", c.cfg.NodeID)
		return
	}
	if sessionNonce != "" && ack.SessionNonce != sessionNonce {
		c.log.Warn("event_ack session nonce mismatch", "seq", ack.AckSeq)
		return
	}
	if ack.TS.IsZero() {
		c.log.Warn("event_ack missing timestamp", "seq", ack.AckSeq)
		return
	}
	skew := c.syncedNowUTC().Sub(ack.TS)
	if skew < -commandMaxSkew || skew > commandMaxSkew {
		c.log.Warn("event_ack timestamp outside allowed skew window", "seq", ack.AckSeq, "skew", skew)
		return
	}
	if err := VerifyBytes(hubPub, canonicalEventAckBytes(ack), env.Signature); err != nil {
		c.log.Warn("invalid event_ack signature from hub", "seq", ack.AckSeq, "err", err)
		return
	}
	if ack.AckSeq == 0 || ack.AckSeq > math.MaxInt64 {
		return
	}
	seq := int64(ack.AckSeq)

	var persistSeq int64
	var persistHash string
	var needWALCompact bool
	c.mu.Lock()
	c.recordHubClockLocked(ack.TS)
	if seq <= c.lastSeq {
		ev, inRing := c.ring.find(seq)
		if inRing && ack.AckHash != "" && ev.Hash != ack.AckHash {
			c.mu.Unlock()
			c.log.Warn("event_ack hash mismatch", "seq", seq, "got", ack.AckHash, "want", ev.Hash)
			return
		}
		if seq > c.ackedSeq {
			c.ackedSeq = seq
			if ack.AckHash != "" {
				c.ackedHash = ack.AckHash
			} else if inRing {
				c.ackedHash = ev.Hash
			}
			if c.ring.evictUpTo(c.ackedSeq) > 0 {
				c.pruneMaydaySeqsLocked(c.ackedSeq)
				needWALCompact = true
			}
			persistSeq = c.ackedSeq
			persistHash = c.ackedHash
			c.notifyAckLocked()
		}
	}
	c.mu.Unlock()

	if persistSeq > 0 && persistHash != "" {
		c.scheduleChainStatePersist(persistSeq, persistHash)
	}
	if needWALCompact {
		c.scheduleWALCompact()
	}
}

func trimValidUTF8Prefix(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	return s[:cut]
}

var (
	worstCaseSampleHash     = GenesisHash
	worstCaseSampleSig      = strings.Repeat("A", 88)
	worstCaseSampleTS       = time.Date(2099, 12, 31, 23, 59, 59, 999999000, time.UTC)
	worstCaseSampleNodeID   = strings.Repeat("n", 64)
	worstCaseSampleEvType   = strings.Repeat("e", 64)
	worstCaseSampleMaydayID = strings.Repeat("m", 32)
)

// eventPayloadFitsBounds verifies that payloadJSON, AFTER full JSON serialization (including
// JSON string escaping of PayloadJSON inside SignedEvent and Envelope/walEntry), fits strictly
// within both maxEventEnvelopeBytes (maxWSMessageBytes - 64 KiB) and maxWALEntryBytes (1.5 MiB).
func eventPayloadFitsBounds(nodeID, eventType, payloadJSON string) bool {
	if len(payloadJSON) > maxEventPayloadBytes {
		return false
	}
	sampleNode := nodeID
	if sampleNode == "" {
		sampleNode = worstCaseSampleNodeID
	}
	sampleType := eventType
	if sampleType == "" {
		sampleType = worstCaseSampleEvType
	}
	ev := core.SignedEvent{
		Seq:         math.MaxInt64,
		NodeID:      sampleNode,
		EventType:   sampleType,
		PrevHash:    worstCaseSampleHash,
		PayloadJSON: payloadJSON,
		TS:          worstCaseSampleTS,
		Hash:        worstCaseSampleHash,
		Signature:   worstCaseSampleSig,
	}
	env, err := marshalEnvelope(MsgMayday, fmt.Sprintf("%s-%d", sampleNode, ev.Seq), sampleNode, ev, worstCaseSampleSig)
	if err != nil {
		return false
	}
	env.TS = worstCaseSampleTS
	envBytes, err := json.Marshal(env)
	if err != nil || len(envBytes) > maxEventEnvelopeBytes {
		return false
	}
	walEvBytes, err := json.Marshal(walEntry{
		Kind:     "event",
		NodeID:   sampleNode,
		MaydayID: worstCaseSampleMaydayID,
		Event:    &ev,
		IsMayday: true,
	})
	if err != nil || len(walEvBytes) > maxWALEntryBytes {
		return false
	}
	walMDBytes, err := json.Marshal(walEntry{
		Kind:        "mayday_pending",
		NodeID:      sampleNode,
		MaydayID:    worstCaseSampleMaydayID,
		EventType:   sampleType,
		PayloadJSON: payloadJSON,
		TS:          worstCaseSampleTS,
	})
	if err != nil || len(walMDBytes) > maxWALEntryBytes {
		return false
	}
	return true
}

// jsonEscapedUpperBound returns a fast, allocation-free conservative upper bound on the
// byte length of json.Marshal(string(b)) (including surrounding quotes and Go's HTML escaping).
func jsonEscapedUpperBound(b []byte) int {
	n := 2 // surrounding quotes
	for _, c := range b {
		switch {
		case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
			n += 2
		case c < 0x20 || c == '<' || c == '>' || c == '&':
			n += 6
		case c >= 0x80:
			// Conservative bound covering U+2028/U+2029 (3->6 bytes) and invalid UTF-8 (1->3 bytes).
			n += 3
		default:
			n++
		}
	}
	return n
}

// capEventPayloadJSON ensures an event's JSON payload stays strictly within wire Envelope
// (<= maxWSMessageBytes - 64 KiB) and WAL entry (<= 1.5 MiB) serialized bounds even under
// worst-case double JSON escaping so an oversized event can never become a poison pill.
func capEventPayloadJSON(nodeID, eventType string, raw []byte) string {
	// Fast path: even at 6x worst-case JSON escaping (\u00XX for every byte), 200 KiB fits well below 1.5 MiB.
	if len(raw) <= 200*1024 && len(nodeID) <= 256 && len(eventType) <= 256 {
		return string(raw)
	}
	if len(raw) <= maxEventPayloadBytes && eventPayloadFitsBounds(nodeID, eventType, string(raw)) {
		return string(raw)
	}

	limit := maxWALEntryBytes
	if maxEventEnvelopeBytes < limit {
		limit = maxEventEnvelopeBytes
	}
	metaOverhead := 1024 + 6*len(nodeID) + 6*len(eventType)

	// Binary search the largest valid UTF-8 prefix of raw whose double-escaped truncated wrapper
	// stays strictly within serialized Envelope and WAL bounds.
	rawStr := string(raw)
	hi := len(raw)
	if hi > limit {
		hi = limit
	}
	lo := 0
	bestMid := -1
	best := ""
	for lo <= hi {
		mid := lo + (hi-lo)/2
		preview := trimValidUTF8Prefix(rawStr, mid)
		b, err := json.Marshal(map[string]any{
			"truncated":      true,
			"original_bytes": len(raw),
			"preview":        preview,
		})
		if err == nil && len(b) <= maxEventPayloadBytes && jsonEscapedUpperBound(b)+metaOverhead <= limit {
			bestMid = mid
			best = string(b)
			if hi-lo <= 4096 {
				break
			}
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	// Confirm the chosen candidate against the exact marshaled Envelope and walEntry limits,
	// shrinking if extreme metadata caused a slight overrun.
	for best != "" {
		if eventPayloadFitsBounds(nodeID, eventType, best) {
			return best
		}
		if bestMid <= 0 {
			break
		}
		bestMid /= 2
		preview := trimValidUTF8Prefix(rawStr, bestMid)
		b, err := json.Marshal(map[string]any{
			"truncated":      true,
			"original_bytes": len(raw),
			"preview":        preview,
		})
		if err != nil {
			break
		}
		best = string(b)
	}

	b, _ := json.Marshal(map[string]any{
		"truncated":      true,
		"original_bytes": len(raw),
	})
	return string(b)
}

// EnqueueEvent builds, hashes, signs, buffers, and (if connected) immediately transmits
// an event in the node's append-only hash chain.
func (c *NodeClient) EnqueueEvent(ctx context.Context, eventType string, payload any) (*core.SignedEvent, error) {
	return c.emitEvent(ctx, MsgEvent, eventType, payload)
}

// enqueueAndPersistMayday atomically queues a priority MAYDAY in memory and fsyncs it to the WAL
// under c.walMu (lock order: walMu -> mu) so concurrent compactWAL cannot duplicate or resurrect it.
// Caller must NOT hold c.mu or c.walMu.
func (c *NodeClient) enqueueAndPersistMayday(eventType, payloadStr string, ts time.Time) {
	c.walMu.Lock()
	c.mu.Lock()
	id := c.enqueueMaydayLocked(eventType, payloadStr, ts)
	c.mu.Unlock()
	c.appendWALEntryLocked(walEntry{
		Kind:        "mayday_pending",
		NodeID:      c.cfg.NodeID,
		MaydayID:    id,
		EventType:   eventType,
		PayloadJSON: payloadStr,
		TS:          ts,
	})
	c.walMu.Unlock()
}

// SendMayday is the immediate high-priority fast-path for tamper alerts (e.g. fanotify /etc/vigil).
// Urgent MAYDAY alerts are NEVER dropped when the offline ring is flooded with normal signals
// and NEVER starve behind a slow replay: when offline or mid-replay they are queued in a dedicated
// priority queue (and fsynced to pending_events.jsonl) drained BEFORE normal replay events.
func (c *NodeClient) SendMayday(ctx context.Context, eventType string, payload any) error {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal event payload: %w", err)
	}
	payloadStr := capEventPayloadJSON(c.cfg.NodeID, eventType, payloadBytes)

	// Non-blocking fast path serialized with compactWAL via walMu -> mu (never acquires eventMu).
	c.walMu.Lock()
	c.mu.Lock()
	if c.replaying {
		ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
		id := c.enqueueMaydayLocked(eventType, payloadStr, ts)
		c.mu.Unlock()
		c.appendWALEntryLocked(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			MaydayID:    id,
			EventType:   eventType,
			PayloadJSON: payloadStr,
			TS:          ts,
		})
		c.walMu.Unlock()
		return nil
	}
	if !c.connected || c.conn == nil {
		ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
		id := c.enqueueMaydayLocked(eventType, payloadStr, ts)
		c.mu.Unlock()
		c.appendWALEntryLocked(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			MaydayID:    id,
			EventType:   eventType,
			PayloadJSON: payloadStr,
			TS:          ts,
		})
		c.walMu.Unlock()
		return ErrNotConnected
	}
	c.mu.Unlock()
	c.walMu.Unlock()

	_, err = c.emitEventPayload(ctx, MsgMayday, eventType, payloadStr)
	return err
}

// EmitActionReverted emits a signed "action_reverted" event so the hub updates its mirrored
// ActionRecord status (e.g. after a local Dead-Man's Switch auto-revert).
func (c *NodeClient) EmitActionReverted(ctx context.Context, actionID, status, reason string) error {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return errors.New("action_id is required")
	}
	status = strings.TrimSpace(status)
	if status == "" {
		status = core.ActionStatusAutoReverted
	}
	_, err := c.EnqueueEvent(ctx, "action_reverted", map[string]any{
		"action_id": actionID,
		"status":    status,
		"reason":    strings.TrimSpace(reason),
	})
	return err
}

func (c *NodeClient) emitEvent(ctx context.Context, msgType, eventType string, payload any) (*core.SignedEvent, error) {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal event payload: %w", err)
	}
	payloadStr := capEventPayloadJSON(c.cfg.NodeID, eventType, payloadBytes)
	return c.emitEventPayload(ctx, msgType, eventType, payloadStr)
}

func (c *NodeClient) emitEventPayload(ctx context.Context, msgType, eventType, payloadStr string) (*core.SignedEvent, error) {
	isMayday := msgType == MsgMayday || isMaydayEventType(eventType)

	// Serialize seq assignment, signing, buffering, and live wire write under eventMu
	// so concurrent emitters never transmit events out of seq order.
	c.eventMu.Lock()
	defer c.eventMu.Unlock()

	var waitTimer *time.Timer
	defer func() {
		if waitTimer != nil {
			waitTimer.Stop()
		}
	}()

	c.mu.Lock()
	if isMayday {
		if c.replaying {
			ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
			c.mu.Unlock()
			c.enqueueAndPersistMayday(eventType, payloadStr, ts)
			return nil, nil
		}
		if !c.connected || c.conn == nil {
			ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
			c.mu.Unlock()
			c.enqueueAndPersistMayday(eventType, payloadStr, ts)
			return nil, ErrNotConnected
		}
	}

	for c.ring.isFull() && c.ring.oldestSeq() > c.ackedSeq {
		if (!c.connected || c.conn == nil) && !c.replaying {
			if isMayday {
				ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
				c.mu.Unlock()
				c.enqueueAndPersistMayday(eventType, payloadStr, ts)
				return nil, ErrNotConnected
			}
			c.offlineDropped++
			dropped := c.offlineDropped
			capSize := c.ring.cap
			c.mu.Unlock()
			if dropped == 1 || dropped%100 == 0 {
				c.log.Warn("offline event ring buffer full; dropping event to preserve hash-chain continuity",
					"event_type", eventType, "cap", capSize, "dropped_total", dropped)
			}
			return nil, ErrOfflineBufferFull
		}
		if waitTimer == nil {
			waitDur := c.ackWaitTimeout
			if waitDur <= 0 {
				waitDur = defaultAckWaitTimeout
			}
			waitTimer = time.NewTimer(waitDur)
		}
		ackCh := c.ackCh
		c.mu.Unlock()

		select {
		case <-ackCh:
			c.mu.Lock()
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-waitTimer.C:
			c.mu.Lock()
			if c.ring.isFull() && c.ring.oldestSeq() > c.ackedSeq {
				if isMayday {
					// Never drop a MAYDAY when the ring is full of unacked normal events on a
					// stalled connection: preserve it in the priority queue + WAL and force reconnect.
					stalled := c.conn
					if c.conn == stalled {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
					c.mu.Unlock()
					c.enqueueAndPersistMayday(eventType, payloadStr, ts)
					if stalled != nil {
						_ = stalled.CloseNow()
					}
					return nil, ErrNotConnected
				}
				c.offlineDropped++
				dropped := c.offlineDropped
				capSize := c.ring.cap
				c.mu.Unlock()
				if dropped == 1 || dropped%100 == 0 {
					c.log.Warn("unacknowledged event ring buffer full (hub ack timeout); dropping event to preserve hash-chain continuity",
						"event_type", eventType, "cap", capSize, "dropped_total", dropped)
				}
				return nil, ErrOfflineBufferFull
			}
		}
	}

	// Release c.mu to acquire c.walMu -> c.mu in canonical lock order (c.eventMu remains held
	// so no other emitter or replayUnacked can push to c.ring).
	c.mu.Unlock()
	c.walMu.Lock()
	c.mu.Lock()

	if isMayday && (c.replaying || !c.connected || c.conn == nil) {
		wasReplaying := c.replaying
		ts := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
		id := c.enqueueMaydayLocked(eventType, payloadStr, ts)
		c.mu.Unlock()
		c.appendWALEntryLocked(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			MaydayID:    id,
			EventType:   eventType,
			PayloadJSON: payloadStr,
			TS:          ts,
		})
		c.walMu.Unlock()
		if wasReplaying {
			return nil, nil
		}
		return nil, ErrNotConnected
	}

	nextSeq := c.lastSeq + 1
	prevHash := c.lastHash
	if prevHash == "" {
		prevHash = GenesisHash
	}
	ev := core.SignedEvent{
		Seq:         nextSeq,
		NodeID:      c.cfg.NodeID,
		EventType:   eventType,
		PrevHash:    prevHash,
		PayloadJSON: payloadStr,
		TS:          c.syncedNowLocked().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(c.privKey, &ev); err != nil {
		c.mu.Unlock()
		c.walMu.Unlock()
		return nil, err
	}
	c.lastSeq = ev.Seq
	c.lastHash = ev.Hash
	c.ring.push(ev)
	if isMayday {
		if c.maydaySeqs == nil {
			c.maydaySeqs = make(map[int64]struct{})
		}
		c.maydaySeqs[ev.Seq] = struct{}{}
	}
	conn := c.conn
	connected := c.connected
	replaying := c.replaying
	c.mu.Unlock()

	// Durably persist unacked event to pending_events.jsonl (0600 + fsync) while still holding
	// c.walMu so process crash or concurrent compactWAL cannot lose or duplicate the record.
	evCopy := ev
	c.appendWALEntryLocked(walEntry{
		Kind:     "event",
		NodeID:   c.cfg.NodeID,
		Event:    &evCopy,
		IsMayday: isMayday,
	})
	c.walMu.Unlock()

	if replaying || !connected || conn == nil {
		return &ev, ErrNotConnected
	}

	env, err := marshalEnvelope(msgType, fmt.Sprintf("%s-%d", ev.NodeID, ev.Seq), c.cfg.NodeID, ev, ev.Signature)
	if err != nil {
		return &ev, err
	}
	if err := c.writeConn(ctx, conn, env); err != nil {
		// Force clean reconnect + replay so no subsequent event skips this seq on the wire.
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.sessionNonce = ""
			c.connected = false
			c.notifyAckLocked()
		}
		c.mu.Unlock()
		_ = conn.CloseNow()
		return &ev, err
	}
	// Do NOT advance ackedSeq on socket write: only a hub-signed MsgEventAck (or MsgHelloAck)
	// confirms durable persistence and permits evicting this event from the offline ring & WAL.
	return &ev, nil
}

func (c *NodeClient) recordSeenCommand(cmdID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenCmds == nil {
		c.seenCmds = make(map[string]struct{})
	}
	if _, dup := c.seenCmds[cmdID]; dup {
		return false
	}
	if len(c.seenCmdOrder) >= maxSeenCommandIDs {
		evict := c.seenCmdOrder[0]
		c.seenCmdOrder = c.seenCmdOrder[1:]
		delete(c.seenCmds, evict)
	}
	c.seenCmds[cmdID] = struct{}{}
	c.seenCmdOrder = append(c.seenCmdOrder, cmdID)
	return true
}

func (c *NodeClient) verifyCommandEnvelope(hubPub ed25519.PublicKey, req core.CommandRequest, env Envelope) error {
	rawErr := VerifyBytes(hubPub, canonicalRawEnvelopeBytes(MsgCommand, req.ID, req.NodeID, env.Nonce, env.TS, env.Payload), env.Signature)
	if rawErr == nil {
		return nil
	}
	if legacyErr := VerifyBytes(hubPub, canonicalCommandBytes(req, env.Nonce, env.TS), env.Signature); legacyErr == nil {
		return nil
	}
	return rawErr
}

// sendBusyCommandAck validates an authenticated command frame when c.cmdSem is saturated and
// returns a signed busy CommandResponse without blocking the WS reader goroutine.
func (c *NodeClient) sendBusyCommandAck(ctx context.Context, conn *websocket.Conn, hubPub ed25519.PublicKey, sessionNonce string, env Envelope) {
	var req core.CommandRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		return
	}
	if req.NodeID != c.cfg.NodeID {
		return
	}
	if sessionNonce != "" && env.Nonce != sessionNonce {
		return
	}
	if env.TS.IsZero() {
		return
	}
	skew := c.syncedNowUTC().Sub(env.TS)
	if skew < -commandMaxSkew || skew > commandMaxSkew {
		return
	}
	if err := c.verifyCommandEnvelope(hubPub, req, env); err != nil {
		return
	}
	c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
		ID:    req.ID,
		OK:    false,
		Error: "node busy: max concurrent commands reached",
	})
}

func (c *NodeClient) handleCommand(ctx context.Context, conn *websocket.Conn, hubPub ed25519.PublicKey, sessionNonce string, env Envelope) {
	var req core.CommandRequest
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		c.log.Warn("invalid command payload", "err", err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			OK:    false,
			Error: "missing command id",
		})
		return
	}
	if req.NodeID != c.cfg.NodeID {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "command node_id mismatch",
		})
		return
	}
	if sessionNonce != "" && env.Nonce != sessionNonce {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "command session nonce mismatch",
		})
		return
	}
	if env.TS.IsZero() {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "missing command timestamp",
		})
		return
	}
	skew := c.syncedNowUTC().Sub(env.TS)
	if skew < -commandMaxSkew || skew > commandMaxSkew {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "command timestamp expired or skewed",
		})
		return
	}
	if err := c.verifyCommandEnvelope(hubPub, req, env); err != nil {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "invalid hub command signature",
		})
		return
	}
	if !c.recordSeenCommand(req.ID) {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "duplicate or replayed command id",
		})
		return
	}

	if c.cfg.Tools == nil {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "no tool registry configured on node",
		})
		return
	}

	allowAction := false
	if tool, ok := c.cfg.Tools.Get(req.Action); ok {
		if tool.Spec().Mode == core.ToolModeAction {
			allowAction = true
			if req.Params != nil {
				if v, exists := req.Params["allow_action"]; exists {
					if b, isBool := v.(bool); isBool {
						allowAction = b
					}
				} else if v, exists := req.Params["readonly"]; exists {
					if b, isBool := v.(bool); isBool && b {
						allowAction = false
					}
				}
			}
		}
	}

	argsBytes := []byte("{}")
	if len(req.Params) > 0 {
		if b, err := json.Marshal(req.Params); err == nil {
			argsBytes = b
		}
	}

	// Enforce a bounded default per-command timeout (60s, max 300s) even when TimeoutSec <= 0
	// so hung commands can never pin c.cmdSem slots indefinitely.
	cmdTimeout := defaultNodeCommandTimeout
	if req.TimeoutSec > 0 {
		cmdTimeout = time.Duration(req.TimeoutSec) * time.Second
		if cmdTimeout > maxNodeCommandTimeout {
			cmdTimeout = maxNodeCommandTimeout
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()

	result := c.cfg.Tools.Execute(callCtx, core.ToolCall{
		ID:        req.ID,
		Name:      req.Action,
		Arguments: string(argsBytes),
	}, allowAction)

	resp := core.CommandResponse{
		ID:     req.ID,
		OK:     !result.IsError,
		Output: result.Content,
	}
	if result.IsError {
		resp.Error = result.Content
	}
	c.sendCommandAck(ctx, conn, sessionNonce, resp)
}

func (c *NodeClient) sendCommandAck(ctx context.Context, conn *websocket.Conn, sessionNonce string, resp core.CommandResponse) {
	ackTS := c.syncedNowUTC()
	rawPayload, err := json.Marshal(resp)
	if err != nil {
		return
	}
	sig := SignBytes(c.privKey, canonicalRawEnvelopeBytes(MsgCommandAck, resp.ID, c.cfg.NodeID, sessionNonce, ackTS, rawPayload))
	env := marshalRawEnvelope(MsgCommandAck, resp.ID, c.cfg.NodeID, sessionNonce, ackTS, rawPayload, sig)
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.writeConn(wctx, conn, env); err != nil {
		c.log.Debug("send command_ack failed", "id", resp.ID, "err", err)
	}
}
