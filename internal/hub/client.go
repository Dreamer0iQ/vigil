package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
)

const (
	defaultHeartbeatInterval      = 20 * time.Second
	defaultRingBufferSize         = 2000
	defaultInitialBackoff         = 500 * time.Millisecond
	defaultMaxBackoff             = 30 * time.Second
	defaultHealthySessionDuration = 30 * time.Second
	maxWSMessageBytes             = 2 * 1024 * 1024
	commandMaxSkew                = 2 * time.Minute
	maxSeenCommandIDs             = 1024
	maxConcurrentCommands         = 8
)

var (
	// ErrNotConnected is returned when an immediate send is attempted while disconnected from the hub.
	ErrNotConnected = errors.New("node client not connected to hub")
	// ErrOfflineBufferFull is returned when the offline ring buffer is full of unsent events and
	// accepting another event would overwrite an unacknowledged event and break hash-chain continuity.
	ErrOfflineBufferFull = errors.New("offline event buffer full")
)

// ClientConfig configures an outbound-only NodeClient connecting to a vigil witness hub.
type ClientConfig struct {
	HubURL            string
	NodeID            string
	NodeName          string
	JoinToken         string
	PrivateKey        ed25519.PrivateKey
	PinnedHubFP       string
	Tools             core.ToolRegistry
	HeartbeatInterval time.Duration
	BufferSize        int
	InitialBackoff    time.Duration
	MaxBackoff        time.Duration
	CloudProvider     string
	CloudInstanceID   string
	BinarySHA256      string
	Logger            *slog.Logger
	OnHubPinned       func(fingerprint string)
	OnEnrolled        func()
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

func (r *eventRing) after(seq int64) []core.SignedEvent {
	var out []core.SignedEvent
	for i := 0; i < r.count; i++ {
		ev := r.buf[(r.head+i)%r.cap]
		if ev.Seq > seq {
			out = append(out, ev)
		}
	}
	return out
}

func (r *eventRing) len() int {
	return r.count
}

// NodeClient maintains an outbound WebSocket connection to a vigil witness hub
// (requiring zero inbound listening ports on the monitored node).
type NodeClient struct {
	cfg     ClientConfig
	pubKey  ed25519.PublicKey
	privKey ed25519.PrivateKey
	wsURL   string
	log     *slog.Logger

	// Lock ordering: eventMu -> mu, eventMu -> writeMu. Never acquire eventMu while holding mu or writeMu.
	eventMu sync.Mutex

	mu                     sync.Mutex
	joinToken              string
	conn                   *websocket.Conn
	sessionNonce           string
	hubPubKey              ed25519.PublicKey
	lastAck                HelloAckPayload
	connected              bool
	lastSeq                int64
	sentSeq                int64
	lastHash               string
	ring                   *eventRing
	offlineDropped         uint64
	healthySessionDuration time.Duration
	seenCmds               map[string]struct{}
	seenCmdOrder           []string
	cmdSem                 chan struct{}
	writeMu                sync.Mutex
}

// NewNodeClient creates a new outbound NodeClient.
func NewNodeClient(cfg ClientConfig) (*NodeClient, error) {
	if strings.TrimSpace(cfg.HubURL) == "" {
		return nil, errors.New("hub URL is required")
	}
	wsURL, err := normalizeWSURL(cfg.HubURL)
	if err != nil {
		return nil, err
	}

	if cfg.NodeName == "" {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "node"
		}
		cfg.NodeName = hn
	}
	if cfg.NodeID == "" {
		cfg.NodeID = cfg.NodeName
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeatInterval
	}
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = defaultRingBufferSize
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.BinarySHA256 == "" {
		cfg.BinarySHA256 = SelfBinarySHA256()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	var pub ed25519.PublicKey
	priv := cfg.PrivateKey
	if len(priv) == 0 {
		pub, priv, err = GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate node keypair: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid node private key length: %d", len(priv))
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	return &NodeClient{
		cfg:                    cfg,
		pubKey:                 pub,
		privKey:                priv,
		wsURL:                  wsURL,
		log:                    cfg.Logger,
		joinToken:              cfg.JoinToken,
		lastHash:               GenesisHash,
		ring:                   newEventRing(cfg.BufferSize),
		healthySessionDuration: defaultHealthySessionDuration,
		seenCmds:               make(map[string]struct{}),
		cmdSem:                 make(chan struct{}, maxConcurrentCommands),
	}, nil
}

// PublicKey returns the node's Ed25519 public key.
func (c *NodeClient) PublicKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(c.pubKey))
	copy(out, c.pubKey)
	return out
}

// Connected reports whether the client currently holds an authenticated hub session.
func (c *NodeClient) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

// LastHubAck returns the most recent HelloAckPayload received from the hub.
func (c *NodeClient) LastHubAck() HelloAckPayload {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastAck
}

// BufferedCount returns the number of signed events retained in the local ring buffer.
func (c *NodeClient) BufferedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ring.len()
}

// OfflineDroppedCount returns how many events were dropped while offline to preserve hash-chain continuity.
func (c *NodeClient) OfflineDroppedCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offlineDropped
}

// Run connects to the hub and automatically reconnects with exponential backoff + jitter
// until ctx is canceled. Backoff resets after any healthy authenticated session.
func (c *NodeClient) Run(ctx context.Context) error {
	backoff := c.cfg.InitialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		healthy, err := c.runOnceSession(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if healthy {
			backoff = c.cfg.InitialBackoff
		}
		if err != nil {
			c.log.Warn("hub connection ended, reconnecting", "url", c.wsURL, "backoff", backoff, "err", err)
		}

		sleep := jitterDuration(backoff)
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}

		backoff *= 2
		if backoff > c.cfg.MaxBackoff {
			backoff = c.cfg.MaxBackoff
		}
	}
}

func (c *NodeClient) runOnce(ctx context.Context) error {
	_, err := c.runOnceSession(ctx)
	return err
}

func (c *NodeClient) runOnceSession(ctx context.Context) (healthy bool, runErr error) {
	conn, _, err := websocket.Dial(ctx, c.wsURL, nil)
	if err != nil {
		return false, fmt.Errorf("dial hub %s: %w", c.wsURL, err)
	}
	conn.SetReadLimit(maxWSMessageBytes)
	var authAt time.Time
	defer func() {
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.sessionNonce = ""
			c.connected = false
		}
		threshold := c.healthySessionDuration
		c.mu.Unlock()
		if threshold <= 0 {
			threshold = defaultHealthySessionDuration
		}
		if !authAt.IsZero() && time.Since(authAt) >= threshold {
			healthy = true
		}
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()

	// Step 1: Read challenge from hub and verify PinnedHubFP if configured.
	chCtx, chCancel := context.WithTimeout(ctx, 15*time.Second)
	var chEnv Envelope
	err = wsjson.Read(chCtx, conn, &chEnv)
	chCancel()
	if err != nil {
		return false, fmt.Errorf("read challenge: %w", err)
	}
	if chEnv.Type != MsgChallenge {
		return false, fmt.Errorf("expected challenge envelope, got %q", chEnv.Type)
	}
	var ch ChallengePayload
	if err := json.Unmarshal(chEnv.Payload, &ch); err != nil {
		return false, fmt.Errorf("decode challenge: %w", err)
	}
	if strings.TrimSpace(ch.Nonce) == "" {
		return false, errors.New("hub challenge missing nonce")
	}
	hubPub, err := DecodePublicKey(ch.HubPubKey)
	if err != nil {
		return false, fmt.Errorf("decode hub pubkey: %w", err)
	}
	hubFP := PubKeyFingerprint(hubPub)
	c.mu.Lock()
	pinnedFP := c.cfg.PinnedHubFP
	c.mu.Unlock()
	if pinnedFP != "" && hubFP != pinnedFP {
		return false, fmt.Errorf("hub fingerprint mismatch: pinned=%s, got=%s", pinnedFP, hubFP)
	}

	// Step 2: Send signed Hello with fresh client nonce so hub must prove key possession in HelloAck.
	clientNonce, err := GenerateToken(32)
	if err != nil {
		return false, fmt.Errorf("generate client nonce: %w", err)
	}

	c.mu.Lock()
	tok := c.joinToken
	lastSeq := c.lastSeq
	c.mu.Unlock()

	hello := HelloPayload{
		JoinToken:       tok,
		NodeID:          c.cfg.NodeID,
		NodeName:        c.cfg.NodeName,
		PubKey:          EncodePublicKey(c.pubKey),
		Nonce:           ch.Nonce,
		ClientNonce:     clientNonce,
		BinarySHA256:    c.cfg.BinarySHA256,
		BootID:          readBootID(),
		UptimeSec:       readUptimeSec(),
		CloudProvider:   c.cfg.CloudProvider,
		CloudInstanceID: c.cfg.CloudInstanceID,
		LastSeq:         lastSeq,
	}
	sig := SignBytes(c.privKey, canonicalHelloBytes(hello))
	helloEnv, err := marshalEnvelope(MsgHello, "", c.cfg.NodeID, hello, sig)
	if err != nil {
		return false, err
	}
	wHelloCtx, wHelloCancel := context.WithTimeout(ctx, 10*time.Second)
	err = c.writeConn(wHelloCtx, conn, helloEnv)
	wHelloCancel()
	if err != nil {
		return false, fmt.Errorf("send hello: %w", err)
	}

	// Step 3: Read and cryptographically verify hub-signed hello_ack before accepting or mutating state.
	ackCtx, ackCancel := context.WithTimeout(ctx, 15*time.Second)
	var ackEnv Envelope
	err = wsjson.Read(ackCtx, conn, &ackEnv)
	ackCancel()
	if err != nil {
		return false, fmt.Errorf("read hello_ack: %w", err)
	}
	if ackEnv.Type == MsgError {
		var ep ErrorPayload
		_ = json.Unmarshal(ackEnv.Payload, &ep)
		return false, fmt.Errorf("hub rejected hello: %s: %s", ep.Code, ep.Message)
	}
	if ackEnv.Type != MsgHelloAck {
		return false, fmt.Errorf("expected hello_ack, got %q", ackEnv.Type)
	}
	var ack HelloAckPayload
	if err := json.Unmarshal(ackEnv.Payload, &ack); err != nil {
		return false, fmt.Errorf("decode hello_ack: %w", err)
	}
	if !ack.Accepted {
		return false, fmt.Errorf("hub rejected hello: %s", ack.Message)
	}
	if ack.NodeID != c.cfg.NodeID {
		return false, fmt.Errorf("hello_ack node_id mismatch: got %q, want %q", ack.NodeID, c.cfg.NodeID)
	}
	if ack.ClientNonce != clientNonce {
		return false, errors.New("hello_ack client_nonce mismatch")
	}
	if ack.HubPubKey != ch.HubPubKey || (ack.HubPubKeyFP != "" && ack.HubPubKeyFP != hubFP) {
		return false, errors.New("hello_ack hub key mismatch")
	}
	if err := VerifyBytes(hubPub, canonicalHelloAckBytes(ack), ackEnv.Signature); err != nil {
		return false, fmt.Errorf("invalid hello_ack signature from hub: %w", err)
	}

	// Step 4: Hold eventMu across replay and transition to connected=true so live emits
	// can NEVER race ahead of buffered replay events on the wire.
	var onPinned func(string)
	var onEnrolled func()
	c.eventMu.Lock()
	c.mu.Lock()
	c.hubPubKey = hubPub
	c.lastAck = ack
	// Persist TOFU pin on first successful authenticated handshake.
	if c.cfg.PinnedHubFP == "" && hubFP != "" {
		c.cfg.PinnedHubFP = hubFP
		onPinned = c.cfg.OnHubPinned
	}
	// Clear single-use join token once enrolled.
	if tok != "" {
		c.joinToken = ""
		onEnrolled = c.cfg.OnEnrolled
	}
	// If hub is ahead of our in-memory chain state (e.g. client restarted), sync chain head.
	if ack.LastSeq > c.lastSeq {
		c.lastSeq = ack.LastSeq
		if ack.LastHash != "" {
			c.lastHash = ack.LastHash
		}
	}
	if ack.LastSeq > c.sentSeq {
		c.sentSeq = ack.LastSeq
	}
	toReplay := c.ring.after(ack.LastSeq)
	c.mu.Unlock()

	var replayErr error
	var lastReplayedSeq int64
	for _, ev := range toReplay {
		msgType := MsgEvent
		if strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY") {
			msgType = MsgMayday
		}
		env, mErr := marshalEnvelope(msgType, fmt.Sprintf("%s-%d", ev.NodeID, ev.Seq), c.cfg.NodeID, ev, ev.Signature)
		if mErr != nil {
			continue
		}
		if wErr := c.writeConn(ctx, conn, env); wErr != nil {
			replayErr = fmt.Errorf("replay event seq %d: %w", ev.Seq, wErr)
			break
		}
		lastReplayedSeq = ev.Seq
	}

	if replayErr == nil {
		c.mu.Lock()
		c.conn = conn
		c.sessionNonce = ch.Nonce
		c.connected = true
		if lastReplayedSeq > c.sentSeq {
			c.sentSeq = lastReplayedSeq
		}
		c.mu.Unlock()
		authAt = time.Now()
	}
	c.eventMu.Unlock()

	if onPinned != nil {
		onPinned(hubFP)
	}
	if onEnrolled != nil {
		onEnrolled()
	}
	if replayErr != nil {
		return false, replayErr
	}

	// Step 5: Start periodic heartbeat sender bound to session nonce.
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		c.heartbeatLoop(hbCtx, conn, ch.Nonce)
	}()
	defer func() {
		hbCancel()
		<-hbDone
	}()

	// Step 6: Read hub messages (commands, errors).
	for {
		var env Envelope
		if err := wsjson.Read(ctx, conn, &env); err != nil {
			return false, err
		}
		switch env.Type {
		case MsgCommand:
			select {
			case c.cmdSem <- struct{}{}:
				go func(e Envelope) {
					defer func() { <-c.cmdSem }()
					c.handleCommand(ctx, conn, hubPub, ch.Nonce, e)
				}(env)
			case <-ctx.Done():
				return false, ctx.Err()
			}
		case MsgError:
			var ep ErrorPayload
			_ = json.Unmarshal(env.Payload, &ep)
			c.log.Warn("hub error", "code", ep.Code, "message", ep.Message)
		}
	}
}

func (c *NodeClient) heartbeatLoop(ctx context.Context, conn *websocket.Conn, sessionNonce string) {
	ticker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer ticker.Stop()
	var lastTS time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			lastSeq := c.lastSeq
			c.mu.Unlock()

			now := time.Now().UTC()
			if !lastTS.IsZero() && !now.After(lastTS) {
				now = lastTS.Add(time.Nanosecond)
			}
			lastTS = now

			hb := HeartbeatPayload{
				NodeID:       c.cfg.NodeID,
				SessionNonce: sessionNonce,
				BootID:       readBootID(),
				UptimeSec:    readUptimeSec(),
				BinarySHA256: c.cfg.BinarySHA256,
				LastSeq:      lastSeq,
				TS:           now,
			}
			sig := SignBytes(c.privKey, canonicalHeartbeatBytes(hb))
			env, err := marshalEnvelope(MsgHeartbeat, "", c.cfg.NodeID, hb, sig)
			if err != nil {
				continue
			}
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err = c.writeConn(wctx, conn, env)
			cancel()
			if err != nil {
				c.log.Debug("heartbeat send failed", "err", err)
				return
			}
		}
	}
}

// SendTelemetry transmits a signed node_telemetry frame containing optional
// services/ports snapshot, survival metrics, and vulnerability findings.
func (c *NodeClient) SendTelemetry(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) error {
	c.mu.Lock()
	conn := c.conn
	connected := c.connected
	sessionNonce := c.sessionNonce
	c.mu.Unlock()

	if !connected || conn == nil {
		return ErrNotConnected
	}

	now := time.Now().UTC()
	tp := TelemetryPayload{
		NodeID:       c.cfg.NodeID,
		SessionNonce: sessionNonce,
		TS:           now,
	}
	if snap != nil {
		sCopy := *snap
		if sCopy.NodeID == "" {
			sCopy.NodeID = c.cfg.NodeID
		}
		if sCopy.CollectedAt.IsZero() {
			sCopy.CollectedAt = now
		} else {
			sCopy.CollectedAt = sCopy.CollectedAt.UTC()
		}
		tp.Snapshot = &sCopy
	}
	if metrics != nil {
		mCopy := *metrics
		if mCopy.NodeID == "" {
			mCopy.NodeID = c.cfg.NodeID
		}
		if mCopy.Timestamp.IsZero() {
			mCopy.Timestamp = now
		} else {
			mCopy.Timestamp = mCopy.Timestamp.UTC()
		}
		tp.Metrics = &mCopy
	}
	if len(vulns) > 0 {
		vCopy := make([]core.VulnFinding, len(vulns))
		copy(vCopy, vulns)
		for i := range vCopy {
			if vCopy[i].NodeID == "" {
				vCopy[i].NodeID = c.cfg.NodeID
			}
		}
		tp.Vulns = vCopy
	}

	sig := SignBytes(c.privKey, canonicalTelemetryBytes(tp))
	env, err := marshalEnvelope(MsgNodeTelemetry, "", c.cfg.NodeID, tp, sig)
	if err != nil {
		return err
	}
	env.Nonce = sessionNonce
	env.TS = now
	return c.writeConn(ctx, conn, env)
}

// EnqueueEvent builds, hashes, signs, buffers, and (if connected) immediately transmits
// an event in the node's append-only hash chain.
func (c *NodeClient) EnqueueEvent(ctx context.Context, eventType string, payload any) (*core.SignedEvent, error) {
	return c.emitEvent(ctx, MsgEvent, eventType, payload)
}

// SendMayday is the immediate high-priority fast-path for tamper alerts (e.g. fanotify /etc/vigil).
// The event is always appended to the local ring buffer for guaranteed replay if disconnected.
func (c *NodeClient) SendMayday(ctx context.Context, eventType string, payload any) error {
	_, err := c.emitEvent(ctx, MsgMayday, eventType, payload)
	return err
}

func (c *NodeClient) emitEvent(ctx context.Context, msgType, eventType string, payload any) (*core.SignedEvent, error) {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal event payload: %w", err)
	}

	// Serialize seq assignment, signing, buffering, and live wire write under eventMu
	// so concurrent emitters never transmit events out of seq order.
	c.eventMu.Lock()
	defer c.eventMu.Unlock()

	c.mu.Lock()
	if c.ring.isFull() && c.ring.oldestSeq() > c.sentSeq {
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
		PayloadJSON: string(payloadBytes),
		TS:          time.Now().UTC(),
	}
	if err := SignEvent(c.privKey, &ev); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.lastSeq = ev.Seq
	c.lastHash = ev.Hash
	c.ring.push(ev)
	conn := c.conn
	connected := c.connected
	c.mu.Unlock()

	if !connected || conn == nil {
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
		}
		c.mu.Unlock()
		_ = conn.Close(websocket.StatusInternalError, "event write failed")
		return &ev, err
	}
	c.mu.Lock()
	if ev.Seq > c.sentSeq {
		c.sentSeq = ev.Seq
	}
	c.mu.Unlock()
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
	skew := time.Since(env.TS)
	if skew < -commandMaxSkew || skew > commandMaxSkew {
		c.sendCommandAck(ctx, conn, sessionNonce, core.CommandResponse{
			ID:    req.ID,
			OK:    false,
			Error: "command timestamp expired or skewed",
		})
		return
	}
	if err := VerifyBytes(hubPub, canonicalCommandBytes(req, env.Nonce, env.TS), env.Signature); err != nil {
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

	callCtx := ctx
	var cancel context.CancelFunc
	if req.TimeoutSec > 0 {
		callCtx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutSec)*time.Second)
		defer cancel()
	}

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
	ackTS := time.Now().UTC()
	sig := SignBytes(c.privKey, canonicalCommandAckBytes(resp, sessionNonce, ackTS))
	env, err := marshalEnvelope(MsgCommandAck, resp.ID, c.cfg.NodeID, resp, sig)
	if err != nil {
		return
	}
	env.Nonce = sessionNonce
	env.TS = ackTS
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.writeConn(wctx, conn, env); err != nil {
		c.log.Debug("send command_ack failed", "id", resp.ID, "err", err)
	}
}

func (c *NodeClient) writeConn(ctx context.Context, conn *websocket.Conn, env Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return wsjson.Write(ctx, conn, env)
}

func normalizeWSURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("parse hub URL %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported hub URL scheme %q", u.Scheme)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	return u.String(), nil
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readUptimeSec() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(f)
}

// jitterDuration returns d +/- 20% using crypto/rand.
func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	spread := int64(d) / 5 // 20%
	if spread <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(spread*2+1))
	if err != nil {
		return d
	}
	return d - time.Duration(spread) + time.Duration(n.Int64())
}
