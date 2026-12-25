package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

const (
	defaultChainFlushInterval = 250 * time.Millisecond
	maxWALLineBytes           = 4 * 1024 * 1024  // 4 MiB bounded line reader limit in loadPendingWAL
	maxWALFileBytes           = 32 * 1024 * 1024 // 32 MiB ceiling before forced WAL compaction
)

type walEntry struct {
	Kind        string            `json:"kind"` // "event" or "mayday_pending"
	NodeID      string            `json:"node_id,omitempty"`
	MaydayID    string            `json:"mayday_id,omitempty"`
	Event       *core.SignedEvent `json:"event,omitempty"`
	IsMayday    bool              `json:"is_mayday,omitempty"`
	EventType   string            `json:"event_type,omitempty"`
	PayloadJSON string            `json:"payload_json,omitempty"`
	TS          time.Time         `json:"ts,omitempty"`
}

// eventRing is a bounded thread-unsafe ring buffer holding signed events in ascending seq order.
type eventRing struct {
	buf   []core.SignedEvent
	cap   int
	head  int
	count int
}

func newEventRing(capacity int) *eventRing {
	if capacity <= 0 {
		capacity = defaultRingBufferSize
	}
	return &eventRing{
		buf: make([]core.SignedEvent, capacity),
		cap: capacity,
	}
}

func (r *eventRing) push(ev core.SignedEvent) {
	if r.count < r.cap {
		idx := (r.head + r.count) % r.cap
		r.buf[idx] = ev
		r.count++
		return
	}
	r.buf[r.head] = ev
	r.head = (r.head + 1) % r.cap
}

func (r *eventRing) isFull() bool {
	return r.count >= r.cap
}

func (r *eventRing) oldestSeq() int64 {
	if r.count == 0 {
		return 0
	}
	return r.buf[r.head].Seq
}

func (r *eventRing) find(seq int64) (core.SignedEvent, bool) {
	lo, hi := 0, r.count-1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		ev := r.buf[(r.head+mid)%r.cap]
		if ev.Seq == seq {
			return ev, true
		}
		if ev.Seq < seq {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return core.SignedEvent{}, false
}

func (r *eventRing) nextAfter(seq int64) (core.SignedEvent, bool) {
	for i := 0; i < r.count; i++ {
		ev := r.buf[(r.head+i)%r.cap]
		if ev.Seq > seq {
			return ev, true
		}
	}
	return core.SignedEvent{}, false
}

func (r *eventRing) all() []core.SignedEvent {
	out := make([]core.SignedEvent, 0, r.count)
	for i := 0; i < r.count; i++ {
		out = append(out, r.buf[(r.head+i)%r.cap])
	}
	return out
}

func (r *eventRing) reset(evs []core.SignedEvent) {
	r.head = 0
	r.count = 0
	if len(evs) > r.cap {
		evs = evs[len(evs)-r.cap:]
	}
	for _, ev := range evs {
		r.buf[r.count] = ev
		r.count++
	}
	for i := r.count; i < r.cap; i++ {
		r.buf[i] = core.SignedEvent{}
	}
}

// evictUpTo removes all events with Seq <= ackedSeq from the ring buffer and clears
// their slots for GC, preventing payload-blanked ghost entries from being replayed.
func (r *eventRing) evictUpTo(ackedSeq int64) int {
	evicted := 0
	for r.count > 0 && r.buf[r.head].Seq <= ackedSeq {
		r.buf[r.head] = core.SignedEvent{}
		r.head = (r.head + 1) % r.cap
		r.count--
		evicted++
	}
	return evicted
}

func (r *eventRing) len() int {
	return r.count
}

type persistedChainState struct {
	NodeID   string `json:"node_id,omitempty"`
	LastSeq  int64  `json:"last_seq"`
	LastHash string `json:"last_hash"`
}

// rechainPreHandshakeLocked reconciles local events buffered before this process's first
// HelloAck (or restored from pending_events.jsonl WAL) against the hub's authoritative
// (hubSeq, hubHash). Caller must hold c.eventMu and c.mu.
func (c *NodeClient) rechainPreHandshakeLocked(hubSeq int64, hubHash string) {
	baseHash := hubHash
	if hubSeq == 0 || baseHash == "" {
		baseHash = GenesisHash
	}

	clampFuture := c.clampFutureOnReconnect
	c.clampFutureOnReconnect = false
	syncedNow := c.syncedNowLocked().UTC().Truncate(time.Microsecond)

	// Always clamp pending priority MAYDAY timestamps to the Hub-synced clock before
	// any early return so a fast local clock can never promote a future-dated MAYDAY
	// and trigger an infinite future_event_ts reconnect loop.
	for i := range c.maydayQueue {
		if c.maydayQueue[i].ts.IsZero() || c.maydayQueue[i].ts.After(syncedNow) {
			c.maydayQueue[i].ts = syncedNow
		}
	}

	all := c.ring.all()
	if len(all) == 0 {
		c.lastSeq = hubSeq
		c.lastHash = baseHash
		return
	}

	// If WAL contains events that were already persisted on Hub before crash (matching hubSeq+hubHash),
	// drop the already-persisted prefix so they are not duplicated.
	if hubSeq > 0 {
		for idx, ev := range all {
			if ev.Seq == hubSeq && (hubHash == "" || ev.Hash == hubHash) {
				all = all[idx+1:]
				c.ring.reset(all)
				c.pruneMaydaySeqsLocked(hubSeq)
				if len(all) == 0 {
					c.lastSeq = hubSeq
					c.lastHash = baseHash
					return
				}
				break
			}
		}
	}

	clamped := false
	clampLimit := syncedNow.Add(maxFutureEventSkew / 2)
	if clampFuture {
		clampLimit = syncedNow
	}
	for i := range all {
		if all[i].TS.IsZero() || all[i].TS.After(clampLimit) {
			all[i].TS = syncedNow
			clamped = true
		}
	}

	// Validate contiguous seq, prev_hash, and self-consistent hash across ALL loaded entries
	// all[0..n-1] (not only all[0]) so skipping a corrupt/oversized WAL line in the middle can
	// never leave an internal gap that trips LOG_TAMPERING on the Hub.
	contiguous := !clamped
	if contiguous {
		expectSeq := hubSeq + 1
		expectPrev := baseHash
		for i, ev := range all {
			if ev.Seq < 1 || ev.Seq != expectSeq {
				contiguous = false
				break
			}
			if i == 0 && hubSeq == 0 {
				if ev.PrevHash != "" && ev.PrevHash != GenesisHash {
					contiguous = false
					break
				}
			} else if ev.PrevHash != expectPrev {
				contiguous = false
				break
			}
			if ev.Hash == "" || ev.Hash != ComputeEventHash(ev.PrevHash, uint64(ev.Seq), ev.NodeID, ev.EventType, ev.PayloadJSON, ev.TS) {
				contiguous = false
				break
			}
			expectSeq++
			expectPrev = ev.Hash
		}
	}
	if contiguous {
		last := all[len(all)-1]
		c.lastSeq = last.Seq
		c.lastHash = last.Hash
		return
	}

	// Otherwise re-sequence, re-chain from baseHash, and re-sign all unsent pre-handshake events.
	curSeq := hubSeq
	curHash := baseHash
	newMaydaySeqs := make(map[int64]struct{}, len(c.maydaySeqs))
	rebuilt := make([]core.SignedEvent, 0, len(all))
	for _, oldEv := range all {
		_, wasMayday := c.maydaySeqs[oldEv.Seq]
		curSeq++
		evTS := oldEv.TS.UTC().Truncate(time.Microsecond)
		if evTS.IsZero() || evTS.After(syncedNow) {
			evTS = syncedNow
		}
		ev := core.SignedEvent{
			Seq:         curSeq,
			NodeID:      oldEv.NodeID,
			EventType:   oldEv.EventType,
			PrevHash:    curHash,
			PayloadJSON: oldEv.PayloadJSON,
			TS:          evTS,
		}
		if err := SignEvent(c.privKey, &ev); err != nil {
			continue
		}
		curHash = ev.Hash
		if wasMayday || isMaydayEventType(ev.EventType) {
			newMaydaySeqs[ev.Seq] = struct{}{}
		}
		rebuilt = append(rebuilt, ev)
	}
	c.ring.reset(rebuilt)
	c.maydaySeqs = newMaydaySeqs
	c.lastSeq = curSeq
	c.lastHash = curHash
}

// readBoundedLine reads a single '\n'-terminated line from r up to maxBytes.
// When a line exceeds maxBytes, it drains and discards the remainder up to the next '\n'
// (or EOF) in O(1) memory and returns (nil, true, err) so WAL recovery can skip a single
// corrupt oversized line cleanly instead of aborting with bufio.ErrTooLong.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !oversized {
			if len(buf)+len(chunk) > maxBytes {
				oversized = true
				buf = nil
			} else if len(chunk) > 0 {
				buf = append(buf, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if oversized {
			if err == io.EOF {
				return nil, true, io.EOF
			}
			return nil, true, err
		}
		return buf, false, err
	}
}

// loadPendingWAL recovers unacknowledged events and pending priority MAYDAYs from
// <DataDir>/pending_events.jsonl after a crash or reboot. Malformed, truncated, or
// oversized lines are skipped cleanly without losing prior or subsequent fsynced records.
func loadPendingWAL(path, nodeID string, ackedSeq int64, maxEvents int, log *slog.Logger) ([]core.SignedEvent, []pendingMayday, map[int64]struct{}) {
	f, err := os.Open(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && log != nil {
			log.Warn("failed to open pending events WAL", "path", path, "err", err)
		}
		return nil, nil, nil
	}
	defer f.Close()

	evBySeq := make(map[int64]core.SignedEvent)
	maydaySeqs := make(map[int64]struct{})
	seenMaydayIDs := make(map[string]struct{})
	var maydays []pendingMayday

	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		rawLine, oversized, rErr := readBoundedLine(reader, maxWALLineBytes)
		if oversized {
			if log != nil {
				log.Warn("ignoring oversized WAL line during recovery", "path", path, "max_bytes", maxWALLineBytes)
			}
			if rErr != nil {
				if !errors.Is(rErr, io.EOF) && log != nil {
					log.Warn("pending events WAL read warning", "path", path, "err", rErr)
				}
				break
			}
			continue
		}
		line := bytes.TrimSpace(rawLine)
		if len(line) > 0 {
			var entry walEntry
			if uErr := json.Unmarshal(line, &entry); uErr != nil {
				if log != nil {
					log.Warn("ignoring corrupt/truncated WAL line during recovery", "path", path, "err", uErr)
				}
			} else if entry.NodeID == "" || nodeID == "" || entry.NodeID == nodeID {
				switch entry.Kind {
				case "event":
					if entry.MaydayID != "" {
						// Drop any matching pending MAYDAY that was already promoted to a signed event.
						seenMaydayIDs[entry.MaydayID] = struct{}{}
						for i := 0; i < len(maydays); {
							if maydays[i].id == entry.MaydayID {
								maydays = append(maydays[:i], maydays[i+1:]...)
								continue
							}
							i++
						}
					}
					if entry.Event != nil && entry.Event.Seq > ackedSeq {
						ev := *entry.Event
						evBySeq[ev.Seq] = ev
						if entry.IsMayday || isMaydayEventType(ev.EventType) {
							maydaySeqs[ev.Seq] = struct{}{}
						}
					}
				case "mayday_pending":
					if entry.EventType != "" {
						dup := false
						if entry.MaydayID != "" {
							if _, exists := seenMaydayIDs[entry.MaydayID]; exists {
								dup = true
							} else {
								seenMaydayIDs[entry.MaydayID] = struct{}{}
							}
						}
						if !dup {
							if len(maydays) >= maxPriorityMaydayQueue {
								copy(maydays, maydays[1:])
								maydays = maydays[:len(maydays)-1]
							}
							maydays = append(maydays, pendingMayday{
								id:          entry.MaydayID,
								eventType:   entry.EventType,
								payloadJSON: entry.PayloadJSON,
								ts:          entry.TS,
							})
						}
					}
				}
			}
		}
		if rErr != nil {
			if !errors.Is(rErr, io.EOF) && log != nil {
				log.Warn("pending events WAL read warning", "path", path, "err", rErr)
			}
			break
		}
	}

	if len(evBySeq) == 0 {
		return nil, maydays, maydaySeqs
	}
	seqs := make([]int64, 0, len(evBySeq))
	for seq := range evBySeq {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if maxEvents > 0 && len(seqs) > maxEvents {
		seqs = seqs[len(seqs)-maxEvents:]
	}
	evs := make([]core.SignedEvent, 0, len(seqs))
	for _, seq := range seqs {
		evs = append(evs, evBySeq[seq])
	}
	return evs, maydays, maydaySeqs
}

func (c *NodeClient) maxWALBytes() int64 {
	if c.walMaxBytes > 0 {
		return c.walMaxBytes
	}
	return maxWALFileBytes
}

// appendWALEntryLocked durably appends a single JSONL record to pending_events.jsonl (0600)
// and fsyncs while c.walMu is held (c.mu must NOT be held), enforcing the WAL size ceiling
// via synchronous compaction when needed.
func (c *NodeClient) appendWALEntryLocked(entry walEntry) {
	if c.walPath == "" {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(c.walPath), 0o700); err != nil {
		c.log.Warn("failed to create WAL dir", "path", c.walPath, "err", err)
		return
	}
	c.notifySelfWrite(c.walPath)
	f, err := os.OpenFile(c.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		c.log.Warn("failed to open pending events WAL for append", "path", c.walPath, "err", err)
		return
	}
	_ = os.Chmod(c.walPath, 0o600)
	_, wErr := f.Write(data)
	sErr := f.Sync()
	var fileSize int64
	if fi, statErr := f.Stat(); statErr == nil {
		fileSize = fi.Size()
	}
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		c.log.Warn("failed to fsync pending events WAL", "path", c.walPath, "write_err", wErr, "sync_err", sErr, "close_err", cErr)
	}
	if fileSize > c.maxWALBytes() {
		c.compactWALLocked()
	}
}

func (c *NodeClient) scheduleWALCompact() {
	if c.walPath == "" {
		return
	}
	c.chainStateMu.Lock()
	c.walNeedComp = true
	dirtyCh := c.chainDirtyCh
	c.chainStateMu.Unlock()
	if dirtyCh != nil {
		select {
		case dirtyCh <- struct{}{}:
		default:
		}
	}
}

// compactWAL rewrites pending_events.jsonl atomically (0600) containing only remaining
// unacknowledged events and pending MAYDAYs. Safe to call concurrently from flusher & Close().
func (c *NodeClient) compactWAL() {
	if c.walPath == "" {
		return
	}
	c.walMu.Lock()
	defer c.walMu.Unlock()
	c.compactWALLocked()
}

// compactWALLocked rewrites pending_events.jsonl while c.walMu is held (c.mu must NOT be held).
func (c *NodeClient) compactWALLocked() {
	if c.walPath == "" {
		return
	}
	c.mu.Lock()
	ackedSeq := c.ackedSeq
	ringEvs := c.ring.all()
	maydays := make([]pendingMayday, len(c.maydayQueue))
	copy(maydays, c.maydayQueue)
	maydaySeqs := make(map[int64]struct{}, len(c.maydaySeqs))
	for seq := range c.maydaySeqs {
		maydaySeqs[seq] = struct{}{}
	}
	c.mu.Unlock()

	c.chainStateMu.Lock()
	c.walNeedComp = false
	c.chainStateMu.Unlock()

	maxBytes := c.maxWALBytes()

	// Priority 1: serialize and preserve ALL pending MAYDAYs FIRST within the WAL cap
	// so high-volume normal traffic in ringEvs can NEVER evict priority tamper alerts.
	encodedMaydays := make([][]byte, 0, len(maydays))
	for _, pm := range maydays {
		b, err := json.Marshal(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			MaydayID:    pm.id,
			EventType:   pm.eventType,
			PayloadJSON: pm.payloadJSON,
			TS:          pm.ts,
		})
		if err != nil {
			continue
		}
		encodedMaydays = append(encodedMaydays, b)
	}

	maydayStart := 0
	maydayBytes := int64(0)
	if maxBytes > 0 && len(encodedMaydays) > 0 {
		maydayStart = len(encodedMaydays)
		for i := len(encodedMaydays) - 1; i >= 0; i-- {
			need := int64(len(encodedMaydays[i]) + 1)
			if maydayBytes+need > maxBytes {
				break
			}
			maydayBytes += need
			maydayStart = i
		}
		if maydayStart > 0 {
			c.log.Warn("pending events WAL reached size cap during compaction; truncating oldest excess pending MAYDAYs",
				"path", c.walPath, "max_bytes", maxBytes, "dropped_maydays", maydayStart)
		}
	} else {
		for _, b := range encodedMaydays {
			maydayBytes += int64(len(b) + 1)
		}
	}
	keptMaydays := encodedMaydays[maydayStart:]

	// Priority 2: fill the remaining WAL budget with the newest unacknowledged ringEvs
	// (keeping a contiguous newest suffix in ascending seq order).
	var keptEvents [][]byte
	droppedEvents := 0
	remaining := maxBytes - maydayBytes
	if maxBytes <= 0 || remaining > 0 {
		usedEvBytes := int64(0)
		for i := len(ringEvs) - 1; i >= 0; i-- {
			ev := ringEvs[i]
			if ev.Seq <= ackedSeq {
				continue
			}
			_, isM := maydaySeqs[ev.Seq]
			b, err := json.Marshal(walEntry{
				Kind:     "event",
				NodeID:   c.cfg.NodeID,
				Event:    &ev,
				IsMayday: isM || isMaydayEventType(ev.EventType),
			})
			if err != nil {
				continue
			}
			need := int64(len(b) + 1)
			if maxBytes > 0 && usedEvBytes+need > remaining {
				droppedEvents++
				for j := i - 1; j >= 0; j-- {
					if ringEvs[j].Seq > ackedSeq {
						droppedEvents++
					}
				}
				break
			}
			usedEvBytes += need
			keptEvents = append(keptEvents, b)
		}
		for l, r := 0, len(keptEvents)-1; l < r; l, r = l+1, r-1 {
			keptEvents[l], keptEvents[r] = keptEvents[r], keptEvents[l]
		}
	} else {
		for i := range ringEvs {
			if ringEvs[i].Seq > ackedSeq {
				droppedEvents++
			}
		}
	}
	if droppedEvents > 0 {
		c.log.Warn("pending events WAL reached size cap during compaction; truncating oldest excess entries",
			"path", c.walPath, "max_bytes", maxBytes, "dropped_events", droppedEvents, "kept_maydays", len(keptMaydays))
	}

	var buf bytes.Buffer
	for _, b := range keptMaydays {
		buf.Write(b)
		buf.WriteByte('\n')
	}
	for _, b := range keptEvents {
		buf.Write(b)
		buf.WriteByte('\n')
	}

	c.notifySelfWrite(c.walPath)
	if err := writeFileAtomic(c.walPath, buf.Bytes(), 0o600); err != nil {
		c.log.Warn("failed to compact pending events WAL", "path", c.walPath, "err", err)
	}
}

func loadPersistedChainState(path, nodeID string, log *slog.Logger) (persistedChainState, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && log != nil {
			log.Warn("failed to read persisted node chain state", "path", path, "err", err)
		}
		return persistedChainState{}, false
	}
	var st persistedChainState
	if err := json.Unmarshal(raw, &st); err != nil {
		if log != nil {
			log.Warn("ignoring invalid persisted node chain state", "path", path, "err", err)
		}
		return persistedChainState{}, false
	}
	if st.NodeID != "" && nodeID != "" && st.NodeID != nodeID {
		return persistedChainState{}, false
	}
	if st.LastSeq <= 0 || strings.TrimSpace(st.LastHash) == "" {
		return persistedChainState{}, false
	}
	return st, true
}

// scheduleChainStatePersist records the highest acked (seq, hash) in memory and signals
// the single-slot coalescing background flusher without doing any disk I/O on the WS reader.
func (c *NodeClient) scheduleChainStatePersist(seq int64, hash string) {
	if c.chainStatePath == "" || seq <= 0 || strings.TrimSpace(hash) == "" {
		return
	}
	c.chainStateMu.Lock()
	if !c.forceChainPersist && (seq <= c.persistedSeq || seq <= c.pendingChainSeq) {
		c.chainStateMu.Unlock()
		return
	}
	c.pendingChainSeq = seq
	c.pendingChainHash = hash
	dirtyCh := c.chainDirtyCh
	c.chainStateMu.Unlock()

	if dirtyCh != nil {
		select {
		case dirtyCh <- struct{}{}:
		default:
		}
	}
}

// resetChainStatePersist forces chain_state.json to be rewritten even when seq < persistedSeq
// (e.g. after detecting a Hub DB rollback where ack.LastSeq < local ackedSeq).
func (c *NodeClient) resetChainStatePersist(seq int64, hash string) {
	if c.chainStatePath == "" {
		return
	}
	c.chainStateMu.Lock()
	c.pendingChainSeq = seq
	c.pendingChainHash = hash
	c.forceChainPersist = true
	dirtyCh := c.chainDirtyCh
	c.chainStateMu.Unlock()

	if dirtyCh != nil {
		select {
		case dirtyCh <- struct{}{}:
		default:
		}
	}
}

func (c *NodeClient) chainStateFlushLoop(ctx context.Context) {
	interval := c.chainFlushInterval
	if interval <= 0 {
		interval = defaultChainFlushInterval
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.chainDirtyCh:
		}

		// Coalesce bursts of EventAcks into a single atomic temp+fsync+rename per interval.
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		c.flushChainState()
		c.chainStateMu.Lock()
		needWAL := c.walNeedComp
		c.chainStateMu.Unlock()
		if needWAL {
			c.compactWAL()
		}
	}
}

func (c *NodeClient) notifySelfWrite(path string) {
	if path != "" && c.cfg.OnSelfWrite != nil {
		c.cfg.OnSelfWrite(path)
	}
}

// flushChainState writes the latest pending chain_state.json atomically if it advances persistedSeq
// or if a rollback reset was requested. Safe to call concurrently from flusher and Close().
func (c *NodeClient) flushChainState() {
	if c.chainStatePath == "" {
		return
	}
	c.chainWriteMu.Lock()
	defer c.chainWriteMu.Unlock()

	c.chainStateMu.Lock()
	seq := c.pendingChainSeq
	hash := c.pendingChainHash
	already := c.persistedSeq
	forced := c.forceChainPersist
	writeFn := c.chainWriteFn
	c.chainStateMu.Unlock()

	if !forced && (seq <= 0 || strings.TrimSpace(hash) == "" || seq <= already) {
		return
	}
	if writeFn == nil {
		writeFn = writeFileAtomic
	}
	data, err := json.Marshal(persistedChainState{
		NodeID:   c.cfg.NodeID,
		LastSeq:  seq,
		LastHash: hash,
	})
	if err != nil {
		return
	}
	c.notifySelfWrite(c.chainStatePath)
	if err := writeFn(c.chainStatePath, append(data, '\n'), 0o600); err != nil {
		c.log.Warn("failed to persist node chain state", "path", c.chainStatePath, "seq", seq, "err", err)
		return
	}
	c.chainStateMu.Lock()
	if forced {
		c.persistedSeq = seq
		c.forceChainPersist = false
	} else if seq > c.persistedSeq {
		c.persistedSeq = seq
	}
	c.chainStateMu.Unlock()
}
