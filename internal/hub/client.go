package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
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
	defaultAckWaitTimeout         = 2 * time.Second
	defaultWSWriteTimeout         = 10 * time.Second
	defaultDialTimeout            = 20 * time.Second
	defaultWSPingInterval         = 20 * time.Second
	defaultWSPingTimeout          = 10 * time.Second
	maxWSMessageBytes             = 2 * 1024 * 1024
	maxTelemetryFrameBytes        = 256 * 1024
	telemetryEnvelopeOverhead     = 2048
)

var (
	// ErrNotConnected is returned when an immediate send is attempted while disconnected from the hub.
	ErrNotConnected = errors.New("node client not connected to hub")
	// ErrOfflineBufferFull is returned when the offline ring buffer is full of unacknowledged events and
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
	KeyPath           string
	PinnedHubFP       string
	TLSCertFP         string
	TLSCAFile         string
	TLSCertFPPath     string
	WALPath           string
	AllowTOFU         bool
	AllowInsecureWS   bool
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
	OnTLSCertPinned   func(fingerprint string)
	OnEnrolled        func()
	OnSelfWrite       func(path string)
}

// NodeClient maintains an outbound WebSocket connection to a vigil witness hub
// (requiring zero inbound listening ports on the monitored node).
type NodeClient struct {
	cfg            ClientConfig
	pubKey         ed25519.PublicKey
	privKey        ed25519.PrivateKey
	wsURL          string
	tlsCertFPPath  string
	chainStatePath string
	walPath        string
	systemRoots    *x509.CertPool // nil uses system roots; overridable in tests
	log            *slog.Logger

	// Lock ordering: eventMu -> walMu -> mu, eventMu -> writeMu.
	// Never acquire eventMu while holding walMu, mu, or writeMu.
	// Never acquire walMu while holding mu.
	eventMu sync.Mutex

	mu                     sync.Mutex
	joinToken              string
	tlsCertFP              string
	conn                   *websocket.Conn
	sessionNonce           string
	hubPubKey              ed25519.PublicKey
	lastAck                HelloAckPayload
	connected              bool
	replaying              bool
	hasSyncedHub           bool
	clampFutureOnReconnect bool
	hasHubClock            bool
	hubClockOffset         time.Duration
	nowFn                  func() time.Time // nil uses time.Now; overridable in tests
	lastSeq                int64
	ackedSeq               int64
	ackedHash              string
	ackCh                  chan struct{}
	ackWaitTimeout         time.Duration
	rateLimitCh            chan struct{}
	rateLimitGen           uint64
	maydayNotifyCh         chan struct{}
	replayWindowSize       int
	replayWindowTimeout    time.Duration
	rateLimitBaseBackoff   time.Duration
	rateLimitMaxBackoff    time.Duration
	lastHash               string
	ring                   *eventRing
	maydayQueue            []pendingMayday
	maydaySeqs             map[int64]struct{}
	offlineDropped         uint64
	healthySessionDuration time.Duration
	pingInterval           time.Duration
	pingTimeout            time.Duration
	dialTimeout            time.Duration
	seenCmds               map[string]struct{}
	seenCmdOrder           []string
	cmdSem                 chan struct{}
	busyAckSem             chan struct{}
	writeMu                sync.Mutex

	walMu       sync.Mutex
	walDirtyCh  chan struct{}
	walNeedComp bool
	walMaxBytes int64

	chainStateMu       sync.Mutex
	chainWriteMu       sync.Mutex
	persistedSeq       int64
	pendingChainSeq    int64
	pendingChainHash   string
	forceChainPersist  bool
	chainFlushInterval time.Duration
	chainDirtyCh       chan struct{}
	chainWriteFn       func(path string, data []byte, perm os.FileMode) error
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
	if strings.HasPrefix(wsURL, "ws://") && !cfg.AllowInsecureWS {
		return nil, errors.New("refusing insecure plaintext ws:// hub URL; use wss:// or explicitly set hub.allow_insecure_ws: true")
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

	tlsFPPath := strings.TrimSpace(cfg.TLSCertFPPath)
	if tlsFPPath == "" && strings.TrimSpace(cfg.KeyPath) != "" {
		tlsFPPath = filepath.Join(filepath.Dir(strings.TrimSpace(cfg.KeyPath)), "hub_tls_fp")
	}

	var chainStatePath string
	var legacyChainStatePath string
	walPath := strings.TrimSpace(cfg.WALPath)
	if kp := strings.TrimSpace(cfg.KeyPath); kp != "" {
		keysDir := filepath.Dir(kp)
		legacyChainStatePath = filepath.Join(keysDir, "chain_state.json")
		parentDir := filepath.Dir(keysDir)
		// Store chain_state.json & pending_events.jsonl in <DataDir> (parent of keys/) so periodic
		// flushes stay outside the inotify-watched keys/ directory. Only ascend when KeyPath lives
		// inside a "keys" directory so flat KeyPath layouts never write outside their configured dir.
		if filepath.Base(keysDir) == "keys" && parentDir != "" && parentDir != keysDir {
			chainStatePath = filepath.Join(parentDir, "chain_state.json")
			if walPath == "" {
				walPath = filepath.Join(parentDir, "pending_events.jsonl")
			}
		} else {
			chainStatePath = legacyChainStatePath
			if walPath == "" {
				walPath = filepath.Join(keysDir, "pending_events.jsonl")
			}
		}
	}

	var tlsCertFP string
	if strings.TrimSpace(cfg.TLSCertFP) != "" {
		fp, fpErr := NormalizeCertFingerprint(cfg.TLSCertFP)
		if fpErr != nil {
			return nil, fmt.Errorf("invalid tls_cert_fp: %w", fpErr)
		}
		tlsCertFP = fp
	} else if tlsFPPath != "" {
		if raw, readErr := os.ReadFile(tlsFPPath); readErr == nil {
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				fp, fpErr := NormalizeCertFingerprint(trimmed)
				if fpErr != nil {
					return nil, fmt.Errorf("invalid persisted hub TLS fingerprint %s: %w", tlsFPPath, fpErr)
				}
				tlsCertFP = fp
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read persisted hub TLS fingerprint %s: %w", tlsFPPath, readErr)
		}
	}

	initSeq := int64(0)
	initHash := GenesisHash
	if chainStatePath != "" {
		if st, ok := loadPersistedChainState(chainStatePath, cfg.NodeID, cfg.Logger); ok {
			initSeq = st.LastSeq
			initHash = st.LastHash
		} else if legacyChainStatePath != "" && legacyChainStatePath != chainStatePath {
			if _, statErr := os.Stat(chainStatePath); errors.Is(statErr, os.ErrNotExist) {
				if st, ok := loadPersistedChainState(legacyChainStatePath, cfg.NodeID, cfg.Logger); ok {
					initSeq = st.LastSeq
					initHash = st.LastHash
				}
			}
		}
	}

	ring := newEventRing(cfg.BufferSize)
	maydaySeqs := make(map[int64]struct{})
	var maydayQueue []pendingMayday
	lastSeq := initSeq
	lastHash := initHash

	if walPath != "" {
		loadedEvs, loadedMaydays, loadedMaydaySeqs := loadPendingWAL(walPath, cfg.NodeID, initSeq, cfg.BufferSize, cfg.Logger)
		if len(loadedEvs) > 0 {
			ring.reset(loadedEvs)
			lastEv := loadedEvs[len(loadedEvs)-1]
			if lastEv.Seq > lastSeq {
				lastSeq = lastEv.Seq
				lastHash = lastEv.Hash
			}
		}
		for seq := range loadedMaydaySeqs {
			maydaySeqs[seq] = struct{}{}
		}
		if len(loadedMaydays) > 0 {
			maydayQueue = loadedMaydays
		}
	}

	return &NodeClient{
		cfg:                    cfg,
		pubKey:                 pub,
		privKey:                priv,
		wsURL:                  wsURL,
		tlsCertFPPath:          tlsFPPath,
		chainStatePath:         chainStatePath,
		walPath:                walPath,
		log:                    cfg.Logger,
		joinToken:              cfg.JoinToken,
		tlsCertFP:              tlsCertFP,
		lastSeq:                lastSeq,
		ackedSeq:               initSeq,
		ackedHash:              initHash,
		ackCh:                  make(chan struct{}),
		ackWaitTimeout:         defaultAckWaitTimeout,
		rateLimitCh:            make(chan struct{}),
		maydayNotifyCh:         make(chan struct{}),
		replayWindowSize:       defaultReplayWindowSize,
		replayWindowTimeout:    defaultReplayWindowTimeout,
		rateLimitBaseBackoff:   defaultRateLimitBaseBackoff,
		rateLimitMaxBackoff:    defaultRateLimitMaxBackoff,
		lastHash:               lastHash,
		ring:                   ring,
		maydayQueue:            maydayQueue,
		maydaySeqs:             maydaySeqs,
		healthySessionDuration: defaultHealthySessionDuration,
		pingInterval:           defaultWSPingInterval,
		pingTimeout:            defaultWSPingTimeout,
		dialTimeout:            defaultDialTimeout,
		seenCmds:               make(map[string]struct{}),
		cmdSem:                 make(chan struct{}, maxConcurrentCommands),
		busyAckSem:             make(chan struct{}, maxConcurrentBusyAcks),
		walDirtyCh:             make(chan struct{}, 1),
		persistedSeq:           initSeq,
		chainFlushInterval:     defaultChainFlushInterval,
		chainDirtyCh:           make(chan struct{}, 1),
		chainWriteFn:           writeFileAtomic,
	}, nil
}

// Close flushes any pending coalesced chain_state.json and pending_events.jsonl compaction to disk.
func (c *NodeClient) Close() error {
	c.flushChainState()
	c.compactWAL()
	return nil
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

// AckedSeq returns the highest event sequence number durably acknowledged by the hub via signed MsgHelloAck or MsgEventAck.
func (c *NodeClient) AckedSeq() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ackedSeq
}

// PinnedTLSCertFP returns the currently pinned Hub TLS certificate SHA-256 fingerprint ("SHA256:<hex>"), if any.
func (c *NodeClient) PinnedTLSCertFP() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tlsCertFP
}

// BufferedCount returns the number of signed events retained in the local ring buffer plus pending priority MAYDAYs.
func (c *NodeClient) BufferedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ring.len() + len(c.maydayQueue)
}

// OfflineDroppedCount returns how many events were dropped while offline to preserve hash-chain continuity.
func (c *NodeClient) OfflineDroppedCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.offlineDropped
}

// notifyAckLocked wakes any emitter waiting on event_ack backpressure. Caller must hold c.mu.
func (c *NodeClient) notifyAckLocked() {
	if c.ackCh != nil {
		close(c.ackCh)
	}
	c.ackCh = make(chan struct{})
}

// notifyRateLimitLocked signals the replay loop that the hub returned MsgError("rate_limited").
// Caller must hold c.mu.
func (c *NodeClient) notifyRateLimitLocked() {
	c.rateLimitGen++
	if c.rateLimitCh != nil {
		close(c.rateLimitCh)
	}
	c.rateLimitCh = make(chan struct{})
}

func (c *NodeClient) localNowLocked() time.Time {
	if c.nowFn != nil {
		return c.nowFn().UTC()
	}
	return time.Now().UTC()
}

// recordHubClockLocked updates the estimated Hub-vs-local clock offset (hub - local)
// from an authenticated Hub timestamp so fast-clock nodes clamp timestamps to Hub time.
// Caller must hold c.mu.
func (c *NodeClient) recordHubClockLocked(hubTS time.Time) {
	if hubTS.IsZero() {
		return
	}
	offset := hubTS.UTC().Sub(c.localNowLocked())
	if offset > -time.Second && offset < time.Second {
		offset = 0
	}
	c.hubClockOffset = offset
	c.hasHubClock = true
}

// syncedNowLocked returns the current UTC time adjusted to the Hub's clock when known.
// Caller must hold c.mu.
func (c *NodeClient) syncedNowLocked() time.Time {
	now := c.localNowLocked()
	if c.hasHubClock {
		return now.Add(c.hubClockOffset)
	}
	return now
}

// syncedNowUTC returns the current UTC time adjusted to the Hub's clock when known.
func (c *NodeClient) syncedNowUTC() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.syncedNowLocked()
}

// clampEventTSLocked clamps ts so it never exceeds the Hub-synced clock (or local clock
// before handshake), truncated to microsecond precision for canonical event signing.
// Caller must hold c.mu.
func (c *NodeClient) clampEventTSLocked(ts time.Time) time.Time {
	now := c.syncedNowLocked().UTC().Truncate(time.Microsecond)
	ts = ts.UTC().Truncate(time.Microsecond)
	if ts.IsZero() || ts.After(now) {
		return now
	}
	return ts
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
	c.mu.Lock()
	pinnedTLSFP := c.tlsCertFP
	// Never implicitly fall back from WebPKI to self-signed TOFU unless explicitly opted in.
	allowTOFU := c.cfg.AllowTOFU && c.joinToken != ""
	dialTimeout := c.dialTimeout
	c.mu.Unlock()
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}

	var observedPinFP string
	var observedLeafFP string
	dialOpts, cleanupTransport, err := c.buildDialOptions(pinnedTLSFP, allowTOFU, &observedPinFP, &observedLeafFP)
	if err != nil {
		return false, fmt.Errorf("configure hub TLS for %s: %w", c.wsURL, err)
	}
	if cleanupTransport != nil {
		defer cleanupTransport()
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, dialTimeout)
	conn, resp, err := websocket.Dial(dialCtx, c.wsURL, dialOpts)
	dialCancel()
	if err != nil {
		return false, fmt.Errorf("dial hub %s: %w", c.wsURL, err)
	}
	tlsBinding := ""
	if resp != nil && resp.TLS != nil {
		tlsBinding = tlsChannelBinding(resp.TLS)
	}
	if tlsBinding == "" {
		tlsBinding = observedLeafFP
	}
	observedLeafFP = tlsBinding
	conn.SetReadLimit(maxWSMessageBytes)
	var authAt time.Time
	defer func() {
		c.mu.Lock()
		c.replaying = false
		if c.conn == conn {
			c.conn = nil
			c.sessionNonce = ""
			c.connected = false
			c.notifyAckLocked()
		}
		threshold := c.healthySessionDuration
		c.mu.Unlock()
		if threshold <= 0 {
			threshold = defaultHealthySessionDuration
		}
		if !authAt.IsZero() && time.Since(authAt) >= threshold {
			healthy = true
		}
		// Always CloseNow on teardown so a blackholed TCP peer cannot stall reconnect for 5s.
		_ = conn.CloseNow()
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

	// Step 2: Determine TLS channel binding from Hub's MsgChallenge (supporting direct TLS
	// binding AND TLS-terminating reverse proxies), then send signed Hello with fresh client nonce.
	unpinnedSelfSignedTOFU := allowTOFU && pinnedTLSFP == "" && strings.TrimSpace(c.cfg.TLSCAFile) == "" && observedPinFP != ""
	helloTLSBinding, err := selectHelloTLSBinding(observedLeafFP, chEnv.Payload, ch, unpinnedSelfSignedTOFU)
	if err != nil {
		return false, err
	}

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
	sig := SignBytes(c.privKey, canonicalHelloBytesWithTLS(hello, helloTLSBinding))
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

	// Step 3: Read and cryptographically verify hub-signed hello_ack (bound to active TLS channel
	// when TLSBindingRequired is active) before accepting or mutating state.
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
	if err := VerifyBytes(hubPub, canonicalHelloAckBytesWithTLS(ack, helloTLSBinding), ackEnv.Signature); err != nil {
		return false, fmt.Errorf("invalid hello_ack signature from hub: %w", err)
	}

	// Start a single-slot coalescing background flusher for chain_state.json and WAL compaction
	// so EventAck handling on the WS reader goroutine never blocks on temp+fsync+rename, while
	// still flushing cleanly on disconnect or shutdown.
	if c.chainStatePath != "" || c.walPath != "" {
		flushCtx, flushCancel := context.WithCancel(context.Background())
		flushDone := make(chan struct{})
		go func() {
			defer close(flushDone)
			c.chainStateFlushLoop(flushCtx)
		}()
		defer func() {
			flushCancel()
			<-flushDone
			c.flushChainState()
			c.compactWAL()
		}()
	}

	// Bind WS reader and command handlers to a per-session context canceled BEFORE waiting on <-readDone
	// so saturated commands or stalled reads can NEVER deadlock session teardown / reconnection.
	sessCtx, sessCancel := context.WithCancel(ctx)
	readErrCh := make(chan error, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			var env Envelope
			if rErr := wsjson.Read(sessCtx, conn, &env); rErr != nil {
				readErrCh <- rErr
				sessCancel()
				return
			}
			switch env.Type {
			case MsgEventAck:
				c.handleEventAck(hubPub, ch.Nonce, env)
			case MsgCommand:
				// Non-blocking cmdSem acquisition: never block the inbound WS reader when all
				// command slots are saturated; return a signed "busy" CommandAck instead.
				select {
				case c.cmdSem <- struct{}{}:
					go func(e Envelope) {
						defer func() { <-c.cmdSem }()
						c.handleCommand(sessCtx, conn, hubPub, ch.Nonce, e)
					}(env)
				default:
					select {
					case c.busyAckSem <- struct{}{}:
						go func(e Envelope) {
							defer func() { <-c.busyAckSem }()
							c.sendBusyCommandAck(sessCtx, conn, hubPub, ch.Nonce, e)
						}(env)
					default:
						c.log.Warn("command busy-ack queue saturated; dropping excess command")
					}
				}
			case MsgError:
				var ep ErrorPayload
				_ = json.Unmarshal(env.Payload, &ep)
				c.log.Warn("hub error", "code", ep.Code, "message", ep.Message)
				switch ep.Code {
				case "store_error":
					c.mu.Lock()
					if c.conn == conn {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					c.mu.Unlock()
					sessCancel()
					_ = conn.CloseNow()
					readErrCh <- fmt.Errorf("hub store_error: %s", ep.Message)
					return
				case "future_event_ts":
					// Hub rejected an event with a far-future timestamp; immediately close and
					// resync/rechain on reconnect so subsequent events cannot create a seq gap
					// and trigger a false LOG_TAMPERING quarantine.
					c.mu.Lock()
					if c.conn == conn {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
					}
					if !env.TS.IsZero() {
						c.recordHubClockLocked(env.TS)
					}
					c.hasSyncedHub = false
					c.clampFutureOnReconnect = true
					c.notifyAckLocked()
					c.mu.Unlock()
					sessCancel()
					_ = conn.CloseNow()
					readErrCh <- fmt.Errorf("hub future_event_ts; reconnecting to resync: %s", ep.Message)
					return
				case "rate_limited":
					msgLower := strings.ToLower(ep.Message)
					isNonEventRL := strings.Contains(msgLower, "heartbeat") ||
						strings.Contains(msgLower, "telemetry") ||
						strings.Contains(msgLower, "command_ack")
					c.mu.Lock()
					replaying := c.replaying
					hasUnacked := c.ackedSeq < c.lastSeq
					if replaying || !isNonEventRL {
						c.notifyRateLimitLocked()
					}
					needReconnect := !replaying && !isNonEventRL && hasUnacked && c.conn == conn
					if needReconnect {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					c.mu.Unlock()
					if needReconnect {
						sessCancel()
						_ = conn.CloseNow()
						readErrCh <- fmt.Errorf("hub rate_limited during live event stream; reconnecting for paced replay: %s", ep.Message)
						return
					}
				}
			}
		}
	}()
	defer func() {
		sessCancel()
		_ = conn.CloseNow()
		<-readDone
	}()

	// Step 4: Record authenticated state under brief locks, then replay unacked events
	// frame-by-frame without holding eventMu across network I/O so urgent SendMayday calls
	// never starve behind a slow replay.
	var onPinned func(string)
	var onTLSPinned func(string)
	var newlyPinnedTLSFP string
	var onEnrolled func()
	var persistSeq int64
	var persistHash string
	var forceResetPersist bool
	var needWALCompact bool

	c.eventMu.Lock()
	c.mu.Lock()
	c.hubPubKey = hubPub
	c.lastAck = ack
	if !ackEnv.TS.IsZero() {
		c.recordHubClockLocked(ackEnv.TS)
	}
	// Persist Ed25519 TOFU pin on first successful authenticated handshake.
	if c.cfg.PinnedHubFP == "" && hubFP != "" {
		c.cfg.PinnedHubFP = hubFP
		onPinned = c.cfg.OnHubPinned
	}
	// Persist TLS cert TOFU pin ONLY after Hub proved Ed25519 + TLS channel possession in MsgHelloAck.
	if c.tlsCertFP == "" && observedPinFP != "" {
		c.tlsCertFP = observedPinFP
		newlyPinnedTLSFP = observedPinFP
		onTLSPinned = c.cfg.OnTLSCertPinned
	}
	// Clear single-use join token once enrolled.
	if tok != "" {
		c.joinToken = ""
		onEnrolled = c.cfg.OnEnrolled
	}
	// Sync chain head with Hub's authoritative LastSeq/LastHash.
	// Handle fresh/behind chain_state, Hub DB rollback (ack.LastSeq < c.ackedSeq), AND
	// hash divergence at an identical seq (ack.LastSeq == c.lastSeq or c.ackedSeq with mismatched LastHash).
	baseHash := ack.LastHash
	if ack.LastSeq == 0 || baseHash == "" {
		baseHash = GenesisHash
	}
	curLastHash := c.lastHash
	if c.lastSeq == 0 && curLastHash == "" {
		curLastHash = GenesisHash
	}
	curAckedHash := c.ackedHash
	if c.ackedSeq == 0 && curAckedHash == "" {
		curAckedHash = GenesisHash
	}
	hashDiverged := (ack.LastSeq == c.lastSeq && baseHash != curLastHash) ||
		(ack.LastSeq == c.ackedSeq && baseHash != curAckedHash)

	if ack.LastSeq < c.ackedSeq || (c.hasSyncedHub && hashDiverged) {
		c.log.Warn("hub chain head diverged from local state (possible hub DB rollback/rewrite); resyncing to hub head",
			"node_id", c.cfg.NodeID, "hub_seq", ack.LastSeq, "hub_hash", baseHash,
			"local_acked_seq", c.ackedSeq, "local_last_seq", c.lastSeq, "local_last_hash", curLastHash)
		c.ackedSeq = ack.LastSeq
		c.ackedHash = baseHash
		c.rechainPreHandshakeLocked(ack.LastSeq, baseHash)
		c.hasSyncedHub = true
		persistSeq = ack.LastSeq
		persistHash = baseHash
		forceResetPersist = true
		needWALCompact = true
		c.notifyAckLocked()
	} else if !c.hasSyncedHub {
		c.rechainPreHandshakeLocked(ack.LastSeq, baseHash)
		c.hasSyncedHub = true
		needWALCompact = true
	} else if ack.LastSeq > c.lastSeq {
		c.lastSeq = ack.LastSeq
		c.lastHash = baseHash
	}
	if ack.LastSeq > c.ackedSeq {
		c.ackedSeq = ack.LastSeq
		c.ackedHash = baseHash
		if c.ring.evictUpTo(c.ackedSeq) > 0 {
			c.pruneMaydaySeqsLocked(c.ackedSeq)
			needWALCompact = true
		}
		persistSeq = c.ackedSeq
		persistHash = c.ackedHash
		c.notifyAckLocked()
	}
	c.replaying = true
	c.mu.Unlock()
	c.eventMu.Unlock()

	if forceResetPersist {
		c.resetChainStatePersist(persistSeq, persistHash)
	} else if persistSeq > 0 && persistHash != "" {
		c.scheduleChainStatePersist(persistSeq, persistHash)
	}
	if needWALCompact {
		c.scheduleWALCompact()
	}

	replayErr := c.replayUnacked(sessCtx, conn, ch.Nonce, ack.LastSeq, ack.LastHash)
	if replayErr == nil {
		authAt = time.Now()
	}

	if newlyPinnedTLSFP != "" && c.tlsCertFPPath != "" {
		c.notifySelfWrite(c.tlsCertFPPath)
		if wErr := writeFileAtomic(c.tlsCertFPPath, []byte(newlyPinnedTLSFP+"\n"), 0o600); wErr != nil {
			c.log.Warn("failed to persist TOFU hub TLS fingerprint", "path", c.tlsCertFPPath, "err", wErr)
		}
	}
	if onPinned != nil {
		onPinned(hubFP)
	}
	if onTLSPinned != nil {
		onTLSPinned(newlyPinnedTLSFP)
	}
	if onEnrolled != nil {
		if kp := strings.TrimSpace(c.cfg.KeyPath); kp != "" {
			c.notifySelfWrite(filepath.Join(filepath.Dir(kp), "join.token"))
		}
		onEnrolled()
	}
	if replayErr != nil {
		select {
		case rErr := <-readErrCh:
			if rErr != nil {
				return false, rErr
			}
		default:
		}
		return false, replayErr
	}

	// Step 5: Start periodic heartbeat sender and WS Ping liveness monitor bound to sessCtx.
	hbCtx, hbCancel := context.WithCancel(sessCtx)
	defer hbCancel()
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		c.heartbeatLoop(hbCtx, conn, ch.Nonce)
	}()
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		c.pingLoop(hbCtx, sessCancel, conn)
	}()
	defer func() {
		hbCancel()
		<-hbDone
		<-pingDone
	}()

	// Step 6: Wait until the inbound reader terminates (disconnect, ping failure, or ctx cancel).
	return false, <-readErrCh
}

func (c *NodeClient) pingLoop(ctx context.Context, sessCancel context.CancelFunc, conn *websocket.Conn) {
	c.mu.Lock()
	interval := c.pingInterval
	timeout := c.pingTimeout
	c.mu.Unlock()
	if interval <= 0 {
		interval = defaultWSPingInterval
	}
	if timeout <= 0 {
		timeout = defaultWSPingTimeout
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pCtx, pCancel := context.WithTimeout(ctx, timeout)
			err := conn.Ping(pCtx)
			pCancel()
			if err != nil {
				if ctx.Err() == nil {
					c.log.Warn("hub websocket ping failed; closing blackholed connection", "url", c.wsURL, "err", err)
				}
				sessCancel()
				_ = conn.CloseNow()
				return
			}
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
			now := c.syncedNowLocked()
			c.mu.Unlock()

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
				_ = conn.CloseNow()
				return
			}
		}
	}
}

// SendTelemetry transmits one or more signed node_telemetry frames containing optional
// services/ports snapshot, survival metrics, and vulnerability findings. Large vuln
// slices are split across bounded frames (<= maxTelemetryFrameBytes) so they never
// exceed the Hub's 2 MiB WebSocket read limit.
//
// Passing vulns == nil indicates no vulnerability scan was included (VulnsComplete=false).
// Passing a non-nil slice (including an empty []core.VulnFinding{}) marks the final frame
// VulnsComplete=true so patched hosts with 0 findings cleanly reconcile old open vulns.
func (c *NodeClient) SendTelemetry(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) error {
	return c.SendTelemetryWithVulnComplete(ctx, snap, metrics, vulns, vulns != nil)
}

// SendTelemetryWithVulnComplete behaves like SendTelemetry while letting callers explicitly
// signal whether the vulnerability scan completed (vulnsComplete=true) or was partial/degraded
// (vulnsComplete=false, preventing Hub reconciliation from wiping open findings).
func (c *NodeClient) SendTelemetryWithVulnComplete(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding, vulnsComplete bool) error {
	c.mu.Lock()
	conn := c.conn
	connected := c.connected
	sessionNonce := c.sessionNonce
	now := c.syncedNowLocked()
	c.mu.Unlock()

	if !connected || conn == nil {
		return ErrNotConnected
	}

	var sCopy *core.NodeSnapshot
	var mCopy *core.SurvivalMetrics
	if snap != nil {
		sc := *snap
		if sc.NodeID == "" {
			sc.NodeID = c.cfg.NodeID
		}
		if sc.CollectedAt.IsZero() {
			sc.CollectedAt = now
		} else {
			sc.CollectedAt = sc.CollectedAt.UTC()
		}
		if snap.Services != nil {
			sc.Services = make([]core.ServiceStatus, len(snap.Services))
			copy(sc.Services, snap.Services)
		}
		if snap.Ports != nil {
			sc.Ports = make([]core.PortExposure, len(snap.Ports))
			for i, p := range snap.Ports {
				if p.Warnings != nil {
					w := make([]string, len(p.Warnings))
					copy(w, p.Warnings)
					p.Warnings = w
				}
				sc.Ports[i] = p
			}
		}
		if snap.CronJobs != nil {
			sc.CronJobs = make([]core.CronJob, len(snap.CronJobs))
			copy(sc.CronJobs, snap.CronJobs)
			for i := range sc.CronJobs {
				if sc.CronJobs[i].NodeID == "" {
					sc.CronJobs[i].NodeID = sc.NodeID
				}
			}
		}
		sCopy = &sc
	}
	if metrics != nil {
		mc := *metrics
		if mc.NodeID == "" {
			mc.NodeID = c.cfg.NodeID
		}
		if mc.Timestamp.IsZero() {
			mc.Timestamp = now
		} else {
			mc.Timestamp = mc.Timestamp.UTC()
		}
		mCopy = &mc
	}

	if len(vulns) == 0 {
		return c.sendTelemetryFrame(ctx, conn, sessionNonce, now, TelemetryPayload{
			NodeID:        c.cfg.NodeID,
			SessionNonce:  sessionNonce,
			TS:            now,
			Snapshot:      sCopy,
			Metrics:       mCopy,
			VulnsComplete: vulnsComplete,
		})
	}

	vCopy := make([]core.VulnFinding, len(vulns))
	copy(vCopy, vulns)
	vSizes := make([]int, len(vCopy))
	for i := range vCopy {
		if vCopy[i].NodeID == "" {
			vCopy[i].NodeID = c.cfg.NodeID
		}
		b, err := json.Marshal(vCopy[i])
		if err != nil {
			return fmt.Errorf("marshal vuln finding %d: %w", i, err)
		}
		vSizes[i] = len(b) + 1 // account for JSON array comma
	}

	baseBytes := telemetryEnvelopeOverhead
	if sCopy != nil {
		if b, err := json.Marshal(sCopy); err == nil {
			baseBytes += len(b)
		}
	}
	if mCopy != nil {
		if b, err := json.Marshal(mCopy); err == nil {
			baseBytes += len(b)
		}
	}

	// If snapshot+metrics plus the very first vuln would exceed the frame budget,
	// flush snapshot+metrics in their own initial frame first.
	if (sCopy != nil || mCopy != nil) && baseBytes+vSizes[0] > maxTelemetryFrameBytes {
		if err := c.sendTelemetryFrame(ctx, conn, sessionNonce, now, TelemetryPayload{
			NodeID:       c.cfg.NodeID,
			SessionNonce: sessionNonce,
			TS:           now,
			Snapshot:     sCopy,
			Metrics:      mCopy,
		}); err != nil {
			return err
		}
		sCopy = nil
		mCopy = nil
		baseBytes = telemetryEnvelopeOverhead
	}

	type vulnRange struct{ start, end int }
	packChunks := func(frameLimit int) []vulnRange {
		var out []vulnRange
		scanBytes := baseBytes
		start := 0
		for start < len(vCopy) {
			frameBytes := scanBytes
			end := start
			for end < len(vCopy) {
				next := frameBytes + vSizes[end]
				if end > start && next > frameLimit {
					break
				}
				frameBytes = next
				end++
			}
			out = append(out, vulnRange{start: start, end: end})
			scanBytes = telemetryEnvelopeOverhead
			start = end
		}
		return out
	}

	chunks := packChunks(maxTelemetryFrameBytes)
	if len(chunks) > maxVulnChunkCount {
		// Re-pack with a larger frame budget (safely below maxWSMessageBytes) to stay within Hub's 64-chunk limit.
		repackLimit := maxWSMessageBytes - 256*1024
		if repackLimit > maxTelemetryFrameBytes {
			chunks = packChunks(repackLimit)
		}
		if len(chunks) > maxVulnChunkCount {
			c.log.Warn("vuln telemetry exceeded hub max chunk limit; capping chunks and marking batch partial",
				"node_id", c.cfg.NodeID, "total_chunks", len(chunks), "max_chunks", maxVulnChunkCount, "total_vulns", len(vCopy))
			chunks = chunks[:maxVulnChunkCount]
			vulnsComplete = false
		}
	}

	chunkCount := len(chunks)
	for idx, ch := range chunks {
		tp := TelemetryPayload{
			NodeID:        c.cfg.NodeID,
			SessionNonce:  sessionNonce,
			TS:            now,
			Snapshot:      sCopy,
			Metrics:       mCopy,
			Vulns:         vCopy[ch.start:ch.end],
			VulnsComplete: vulnsComplete && idx == chunkCount-1,
		}
		if chunkCount > 1 {
			tp.VulnChunkIndex = idx
			tp.VulnChunkCount = chunkCount
		}
		if err := c.sendTelemetryFrame(ctx, conn, sessionNonce, now, tp); err != nil {
			return err
		}
		sCopy = nil
		mCopy = nil
	}
	return nil
}

func (c *NodeClient) sendTelemetryFrame(ctx context.Context, conn *websocket.Conn, sessionNonce string, now time.Time, tp TelemetryPayload) error {
	rawPayload, err := json.Marshal(tp)
	if err != nil {
		return fmt.Errorf("marshal telemetry payload: %w", err)
	}
	sig := SignBytes(c.privKey, canonicalRawEnvelopeBytes(MsgNodeTelemetry, "", tp.NodeID, tp.SessionNonce, tp.TS, rawPayload))
	env := marshalRawEnvelope(MsgNodeTelemetry, "", c.cfg.NodeID, sessionNonce, now, rawPayload, sig)
	return c.writeConn(ctx, conn, env)
}

func (c *NodeClient) writeConn(ctx context.Context, conn *websocket.Conn, env Envelope) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	writeCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		writeCtx, cancel = context.WithTimeout(ctx, defaultWSWriteTimeout)
		defer cancel()
	}
	return wsjson.Write(writeCtx, conn, env)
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
