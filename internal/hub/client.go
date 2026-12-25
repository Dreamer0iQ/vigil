package hub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	defaultResponseHeaderTimeout  = 20 * time.Second
	defaultTLSHandshakeTimeout    = 15 * time.Second
	defaultWSPingInterval         = 20 * time.Second
	defaultWSPingTimeout          = 10 * time.Second
	defaultNodeCommandTimeout     = 60 * time.Second
	maxNodeCommandTimeout         = 300 * time.Second
	maxWSMessageBytes             = 2 * 1024 * 1024
	maxEventPayloadBytes          = 1536 * 1024 // 1.5 MiB cap before signing to stay safely below 2 MiB WS limit
	maxTelemetryFrameBytes        = 256 * 1024
	telemetryEnvelopeOverhead     = 2048
	commandMaxSkew                = 2 * time.Minute
	maxSeenCommandIDs             = 1024
	maxConcurrentCommands         = 8
	maxConcurrentBusyAcks         = 8
	maxPriorityMaydayQueue        = 256
	defaultChainFlushInterval     = 250 * time.Millisecond
	defaultReplayWindowSize       = 16
	defaultReplayWindowTimeout    = 10 * time.Second
	defaultRateLimitBaseBackoff   = 250 * time.Millisecond
	defaultRateLimitMaxBackoff    = 1 * time.Second
)

type pendingMayday struct {
	eventType   string
	payloadJSON string
	ts          time.Time
}

type walEntry struct {
	Kind        string            `json:"kind"` // "event" or "mayday_pending"
	NodeID      string            `json:"node_id,omitempty"`
	Event       *core.SignedEvent `json:"event,omitempty"`
	IsMayday    bool              `json:"is_mayday,omitempty"`
	EventType   string            `json:"event_type,omitempty"`
	PayloadJSON string            `json:"payload_json,omitempty"`
	TS          time.Time         `json:"ts,omitempty"`
}

func isMaydayEventType(eventType string) bool {
	return strings.HasPrefix(strings.ToUpper(eventType), "MAYDAY")
}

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

	// Lock ordering: eventMu -> mu, eventMu -> writeMu, eventMu -> walMu.
	// Never acquire eventMu while holding mu, writeMu, or walMu.
	// Never acquire mu while holding walMu.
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

// notifyMaydayLocked wakes replayUnacked when a priority MAYDAY is enqueued mid-replay.
// Caller must hold c.mu.
func (c *NodeClient) notifyMaydayLocked() {
	if c.maydayNotifyCh != nil {
		close(c.maydayNotifyCh)
	}
	c.maydayNotifyCh = make(chan struct{})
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

func (c *NodeClient) buildDialOptions(pinnedTLSFP string, allowTOFU bool, observedPinFP *string, observedLeafFP *string) (*websocket.DialOptions, func(), error) {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.ResponseHeaderTimeout = defaultResponseHeaderTimeout
	tr.TLSHandshakeTimeout = defaultTLSHandshakeTimeout
	tr.DialContext = (&net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext

	if !strings.HasPrefix(c.wsURL, "wss://") {
		if !c.cfg.AllowInsecureWS {
			return nil, nil, errors.New("refusing insecure plaintext ws:// hub URL; use wss:// or explicitly set hub.allow_insecure_ws: true")
		}
		opts := &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: tr},
		}
		return opts, tr.CloseIdleConnections, nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	expectedHost := ""
	if parsedURL, pErr := url.Parse(c.wsURL); pErr == nil {
		expectedHost = parsedURL.Hostname()
	}
	captureLeaf := func(cs tls.ConnectionState) {
		if observedLeafFP != nil && len(cs.PeerCertificates) > 0 {
			*observedLeafFP = CertSHA256FromDER(cs.PeerCertificates[0].Raw)
		}
	}

	caFile := strings.TrimSpace(c.cfg.TLSCAFile)
	if caFile != "" {
		pemData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read tls ca file %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, nil, fmt.Errorf("no valid CA certificates found in %s", caFile)
		}
		tlsCfg.RootCAs = pool
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hub presented no TLS certificate")
			}
			captureLeaf(cs)
			if pinnedTLSFP != "" {
				verifyHost := expectedHost
				if verifyHost == "" {
					verifyHost = cs.ServerName
				}
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, verifyHost, time.Now().UTC())
				if err != nil {
					return err
				}
				if observedPinFP != nil {
					*observedPinFP = matchedFP
				}
			}
			return nil
		}
	} else if pinnedTLSFP != "" || allowTOFU {
		// Explicit TLS pinning (--tls-fp / persisted hub_tls_fp) OR explicit AllowTOFU opt-in:
		// NEVER fall back from WebPKI to self-signed TOFU unless AllowTOFU was explicitly opted in.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- verified via VerifyConnection CA/leaf SHA-256 pinning (with hostname + EKU) or explicit AllowTOFU + TLS-bound Ed25519 MsgHelloAck
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hub presented no TLS certificate")
			}
			now := time.Now().UTC()
			verifyHost := expectedHost
			if verifyHost == "" {
				verifyHost = cs.ServerName
			}
			captureLeaf(cs)
			if pinnedTLSFP != "" {
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, verifyHost, now)
				if err != nil {
					return err
				}
				if observedPinFP != nil {
					*observedPinFP = matchedFP
				}
				return nil
			}
			// Explicit AllowTOFU path: prefer WebPKI verification against system roots without
			// persisting a pin that could lock out Let's Encrypt renewals.
			if verifyHost != "" && verifyAgainstSystemRoots(cs.PeerCertificates, verifyHost, c.systemRoots, now) {
				if observedPinFP != nil {
					*observedPinFP = ""
				}
				return nil
			}
			// Explicit AllowTOFU self-signed / Hub Auto-TLS enrollment:
			// Prefer pinning the Hub Root CA when a valid chain is presented so future 365-day
			// leaf rotations under the same 10-year CA reconnect seamlessly.
			if _, ca, ok := verifyPresentedChainCA(cs.PeerCertificates, now); ok {
				if observedPinFP != nil {
					*observedPinFP = CertSHA256FromDER(ca.Raw)
				}
				return nil
			}
			leaf := cs.PeerCertificates[0]
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return fmt.Errorf("hub TLS certificate expired or not yet valid (not_before=%s not_after=%s)",
					leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			if observedPinFP != nil {
				*observedPinFP = CertSHA256FromDER(leaf.Raw)
			}
			return nil
		}
	} else {
		// Standard WebPKI verification (fail closed on self-signed / untrusted certs!).
		// VerifyConnection runs AFTER Go's standard x509 chain & hostname verification succeeds.
		if c.systemRoots != nil {
			tlsCfg.RootCAs = c.systemRoots
		}
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			captureLeaf(cs)
			return nil
		}
	}

	tr.TLSClientConfig = tlsCfg
	opts := &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr},
	}
	return opts, tr.CloseIdleConnections, nil
}

// verifyPresentedChainCA checks whether peer certs contain a valid chain where
// leaf is within its validity window, ca is a valid CA within its validity window, and leaf's
// signature cryptographically verifies under ca (directly or via intermediates).
func verifyPresentedChainCA(certs []*x509.Certificate, now time.Time) (leaf, ca *x509.Certificate, ok bool) {
	if len(certs) < 2 {
		return nil, nil, false
	}
	leaf = certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, false
	}
	// Prefer a root/CA cert in certs[1:] that verifies the full chain (including multi-hop intermediates).
	for i := len(certs) - 1; i >= 1; i-- {
		cand := certs[i]
		if !cand.IsCA || !cand.BasicConstraintsValid {
			continue
		}
		if cand.KeyUsage != 0 && cand.KeyUsage&x509.KeyUsageCertSign == 0 {
			continue
		}
		if now.Before(cand.NotBefore) || now.After(cand.NotAfter) {
			continue
		}
		roots := x509.NewCertPool()
		roots.AddCert(cand)
		inters := x509.NewCertPool()
		for j := 1; j < len(certs); j++ {
			if j != i {
				inters.AddCert(certs[j])
			}
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inters,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			return leaf, cand, true
		}
	}
	return nil, nil, false
}

func leafAllowsServerAuth(leaf *x509.Certificate) bool {
	if len(leaf.ExtKeyUsage) == 0 {
		return true
	}
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// verifyPinnedChain accepts a presented TLS chain if EITHER:
//  1. Any CA/intermediate certificate in certs[1:] has a SHA-256 fingerprint matching pinnedFP
//     and leaf cryptographically verifies to that pinned CA (multi-hop supported) with valid
//     NotBefore/NotAfter, hostname SAN match, and ExtKeyUsageServerAuth, OR
//  2. The leaf certificate itself matches pinnedFP with valid NotBefore/NotAfter, hostname SAN
//     match, and ExtKeyUsageServerAuth.
//
// Any MITM certificate signed by a rogue CA or failing hostname/EKU checks is rejected.
func verifyPinnedChain(certs []*x509.Certificate, pinnedFP, serverName string, now time.Time) (string, error) {
	if len(certs) == 0 {
		return "", errors.New("hub presented no TLS certificate")
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "", fmt.Errorf("hub TLS leaf certificate expired or not yet valid (not_before=%s not_after=%s)",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	// 1. Check multi-hop CA/intermediate pin match.
	for i := 1; i < len(certs); i++ {
		cand := certs[i]
		candFP := CertSHA256FromDER(cand.Raw)
		if subtle.ConstantTimeCompare([]byte(candFP), []byte(pinnedFP)) != 1 {
			continue
		}
		roots := x509.NewCertPool()
		roots.AddCert(cand)
		inters := x509.NewCertPool()
		for j := 1; j < len(certs); j++ {
			if j != i {
				inters.AddCert(certs[j])
			}
		}
		opts := x509.VerifyOptions{
			DNSName:       serverName,
			Roots:         roots,
			Intermediates: inters,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := leaf.Verify(opts); err != nil {
			return "", fmt.Errorf("hub TLS certificate fingerprint mismatch (pinned CA chain verification failed: %w)", err)
		}
		return candFP, nil
	}

	// 2. Check direct leaf certificate pin match (with hostname + EKU ServerAuth enforcement).
	leafFP := CertSHA256FromDER(leaf.Raw)
	if subtle.ConstantTimeCompare([]byte(leafFP), []byte(pinnedFP)) == 1 {
		if !leafAllowsServerAuth(leaf) {
			return "", errors.New("hub TLS pinned leaf certificate missing ServerAuth extended key usage")
		}
		if serverName != "" {
			if err := leaf.VerifyHostname(serverName); err != nil {
				return "", fmt.Errorf("hub TLS pinned leaf hostname mismatch for %q: %w", serverName, err)
			}
		}
		return leafFP, nil
	}

	gotFP := leafFP
	if _, ca, ok := verifyPresentedChainCA(certs, now); ok {
		gotFP = CertSHA256FromDER(ca.Raw)
	}
	return "", fmt.Errorf("hub TLS certificate fingerprint mismatch: pinned=%s, got=%s", pinnedFP, gotFP)
}

func verifyAgainstSystemRoots(certs []*x509.Certificate, serverName string, roots *x509.CertPool, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	opts := x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: inters,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := certs[0].Verify(opts)
	return err == nil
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

	// Step 2: Send signed Hello binding the active peer TLS leaf cert SHA-256 fingerprint
	// and a fresh client nonce so the hub must prove Ed25519 + TLS channel possession in HelloAck.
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
	sig := SignBytes(c.privKey, canonicalHelloBytesWithTLS(hello, observedLeafFP))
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

	// Step 3: Read and cryptographically verify hub-signed hello_ack (bound to peer TLS leaf cert)
	// before accepting or mutating state.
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
	if err := VerifyBytes(hubPub, canonicalHelloAckBytesWithTLS(ack, observedLeafFP), ackEnv.Signature); err != nil {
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
				case "rate_limited":
					msgLower := strings.ToLower(ep.Message)
					isNonEventRL := strings.Contains(msgLower, "heartbeat") || strings.Contains(msgLower, "telemetry")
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
	// Handle both fresh/behind chain_state AND Hub DB rollback (ack.LastSeq < c.ackedSeq).
	baseHash := ack.LastHash
	if ack.LastSeq == 0 || baseHash == "" {
		baseHash = GenesisHash
	}
	if ack.LastSeq < c.ackedSeq {
		c.log.Warn("hub chain head behind local acked_seq (possible hub DB rollback); resyncing to hub head",
			"node_id", c.cfg.NodeID, "hub_seq", ack.LastSeq, "local_acked_seq", c.ackedSeq)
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
				c.scheduleWALCompact()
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
				c.scheduleWALCompact()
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
			c.scheduleWALCompact()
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

func (c *NodeClient) enqueueMaydayLocked(eventType, payloadJSON string, ts time.Time) {
	if len(c.maydayQueue) >= maxPriorityMaydayQueue {
		copy(c.maydayQueue, c.maydayQueue[1:])
		c.maydayQueue = c.maydayQueue[:len(c.maydayQueue)-1]
	}
	c.maydayQueue = append(c.maydayQueue, pendingMayday{
		eventType:   eventType,
		payloadJSON: payloadJSON,
		ts:          ts.UTC().Truncate(time.Microsecond),
	})
	c.notifyMaydayLocked()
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
			TS:          pm.ts,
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
			TS:          oldEv.TS,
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

// rechainPreHandshakeLocked reconciles local events buffered before this process's first
// HelloAck (or restored from pending_events.jsonl WAL) against the hub's authoritative
// (hubSeq, hubHash). Caller must hold c.eventMu and c.mu.
func (c *NodeClient) rechainPreHandshakeLocked(hubSeq int64, hubHash string) {
	baseHash := hubHash
	if hubSeq == 0 || baseHash == "" {
		baseHash = GenesisHash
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

	// If buffered pre-handshake events already start at hubSeq+1 chained off baseHash
	// (e.g. initialized from up-to-date chain_state.json / WAL), keep them as-is.
	first := all[0]
	if first.Seq == hubSeq+1 && (first.PrevHash == baseHash || (hubSeq == 0 && first.PrevHash == "")) {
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
		ev := core.SignedEvent{
			Seq:         curSeq,
			NodeID:      oldEv.NodeID,
			EventType:   oldEv.EventType,
			PrevHash:    curHash,
			PayloadJSON: oldEv.PayloadJSON,
			TS:          oldEv.TS,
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

// loadPendingWAL recovers unacknowledged events and pending priority MAYDAYs from
// <DataDir>/pending_events.jsonl after a crash or reboot. Malformed/truncated trailing
// lines are tolerated cleanly without losing prior fsynced records.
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
	var maydays []pendingMayday

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), maxWSMessageBytes+64*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry walEntry
		if uErr := json.Unmarshal(line, &entry); uErr != nil {
			if log != nil {
				log.Warn("ignoring corrupt/truncated WAL line during recovery", "path", path, "err", uErr)
			}
			continue
		}
		if entry.NodeID != "" && nodeID != "" && entry.NodeID != nodeID {
			continue
		}
		switch entry.Kind {
		case "event":
			if entry.Event == nil || entry.Event.Seq <= ackedSeq {
				continue
			}
			ev := *entry.Event
			evBySeq[ev.Seq] = ev
			if entry.IsMayday || isMaydayEventType(ev.EventType) {
				maydaySeqs[ev.Seq] = struct{}{}
			}
		case "mayday_pending":
			if entry.EventType == "" {
				continue
			}
			if len(maydays) >= maxPriorityMaydayQueue {
				copy(maydays, maydays[1:])
				maydays = maydays[:len(maydays)-1]
			}
			maydays = append(maydays, pendingMayday{
				eventType:   entry.EventType,
				payloadJSON: entry.PayloadJSON,
				ts:          entry.TS,
			})
		}
	}
	if sErr := sc.Err(); sErr != nil && log != nil {
		log.Warn("pending events WAL scan warning", "path", path, "err", sErr)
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

// appendWALEntry durably appends a single JSONL record to pending_events.jsonl (0600)
// and fsyncs before returning so unacked events and MAYDAYs survive power loss / OOM.
// Must NEVER be called while holding c.mu.
func (c *NodeClient) appendWALEntry(entry walEntry) {
	if c.walPath == "" {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	data = append(data, '\n')

	c.walMu.Lock()
	defer c.walMu.Unlock()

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
	cErr := f.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		c.log.Warn("failed to fsync pending events WAL", "path", c.walPath, "write_err", wErr, "sync_err", sErr, "close_err", cErr)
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

	var buf bytes.Buffer
	for i := range ringEvs {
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
		buf.Write(b)
		buf.WriteByte('\n')
	}
	for _, pm := range maydays {
		b, err := json.Marshal(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			EventType:   pm.eventType,
			PayloadJSON: pm.payloadJSON,
			TS:          pm.ts,
		})
		if err != nil {
			continue
		}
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
	skew := time.Since(ack.TS)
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
	c.mu.Unlock()

	if !connected || conn == nil {
		return ErrNotConnected
	}

	now := time.Now().UTC()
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
	var chunks []vulnRange
	scanBytes := baseBytes
	start := 0
	for start < len(vCopy) {
		frameBytes := scanBytes
		end := start
		for end < len(vCopy) {
			next := frameBytes + vSizes[end]
			if end > start && next > maxTelemetryFrameBytes {
				break
			}
			frameBytes = next
			end++
		}
		chunks = append(chunks, vulnRange{start: start, end: end})
		scanBytes = telemetryEnvelopeOverhead
		start = end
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

// capEventPayloadJSON ensures an event's JSON payload stays strictly <= maxEventPayloadBytes (1.5 MiB)
// BEFORE signing so an oversized event can never become a >2 MiB poison pill in the replay ring.
func capEventPayloadJSON(raw []byte) string {
	if len(raw) <= maxEventPayloadBytes {
		return string(raw)
	}
	previewBudget := maxEventPayloadBytes - 1024
	for previewBudget >= 0 {
		preview := trimValidUTF8Prefix(string(raw), previewBudget)
		b, err := json.Marshal(map[string]any{
			"truncated":      true,
			"original_bytes": len(raw),
			"preview":        preview,
		})
		if err == nil && len(b) <= maxEventPayloadBytes {
			return string(b)
		}
		if previewBudget == 0 {
			break
		}
		previewBudget /= 2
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

// SendMayday is the immediate high-priority fast-path for tamper alerts (e.g. fanotify /etc/vigil).
// Urgent MAYDAY alerts are NEVER dropped when the offline ring is flooded with normal signals
// and NEVER starve behind a slow replay: when offline or mid-replay they are queued in a dedicated
// priority queue (and fsynced to pending_events.jsonl) drained BEFORE normal replay events.
func (c *NodeClient) SendMayday(ctx context.Context, eventType string, payload any) error {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal event payload: %w", err)
	}
	payloadStr := capEventPayloadJSON(payloadBytes)
	ts := time.Now().UTC().Truncate(time.Microsecond)

	// Non-blocking fast path under mu (respects lock ordering: never acquires eventMu while holding mu).
	c.mu.Lock()
	if c.replaying {
		c.enqueueMaydayLocked(eventType, payloadStr, ts)
		c.mu.Unlock()
		c.appendWALEntry(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			EventType:   eventType,
			PayloadJSON: payloadStr,
			TS:          ts,
		})
		return nil
	}
	if !c.connected || c.conn == nil {
		c.enqueueMaydayLocked(eventType, payloadStr, ts)
		c.mu.Unlock()
		c.appendWALEntry(walEntry{
			Kind:        "mayday_pending",
			NodeID:      c.cfg.NodeID,
			EventType:   eventType,
			PayloadJSON: payloadStr,
			TS:          ts,
		})
		return ErrNotConnected
	}
	c.mu.Unlock()

	_, err = c.emitEvent(ctx, MsgMayday, eventType, payload)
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
	payloadStr := capEventPayloadJSON(payloadBytes)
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
			ts := time.Now().UTC().Truncate(time.Microsecond)
			c.enqueueMaydayLocked(eventType, payloadStr, ts)
			c.mu.Unlock()
			c.appendWALEntry(walEntry{
				Kind:        "mayday_pending",
				NodeID:      c.cfg.NodeID,
				EventType:   eventType,
				PayloadJSON: payloadStr,
				TS:          ts,
			})
			return nil, nil
		}
		if !c.connected || c.conn == nil {
			ts := time.Now().UTC().Truncate(time.Microsecond)
			c.enqueueMaydayLocked(eventType, payloadStr, ts)
			c.mu.Unlock()
			c.appendWALEntry(walEntry{
				Kind:        "mayday_pending",
				NodeID:      c.cfg.NodeID,
				EventType:   eventType,
				PayloadJSON: payloadStr,
				TS:          ts,
			})
			return nil, ErrNotConnected
		}
	}

	for c.ring.isFull() && c.ring.oldestSeq() > c.ackedSeq {
		if (!c.connected || c.conn == nil) && !c.replaying {
			if isMayday {
				ts := time.Now().UTC().Truncate(time.Microsecond)
				c.enqueueMaydayLocked(eventType, payloadStr, ts)
				c.mu.Unlock()
				c.appendWALEntry(walEntry{
					Kind:        "mayday_pending",
					NodeID:      c.cfg.NodeID,
					EventType:   eventType,
					PayloadJSON: payloadStr,
					TS:          ts,
				})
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
					ts := time.Now().UTC().Truncate(time.Microsecond)
					c.enqueueMaydayLocked(eventType, payloadStr, ts)
					stalled := c.conn
					if c.conn == stalled {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					c.mu.Unlock()
					c.appendWALEntry(walEntry{
						Kind:        "mayday_pending",
						NodeID:      c.cfg.NodeID,
						EventType:   eventType,
						PayloadJSON: payloadStr,
						TS:          ts,
					})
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
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(c.privKey, &ev); err != nil {
		c.mu.Unlock()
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

	// Durably persist unacked event to pending_events.jsonl (0600 + fsync) so process crash
	// or reboot before MsgEventAck never loses signed events or MAYDAYs.
	evCopy := ev
	c.appendWALEntry(walEntry{
		Kind:     "event",
		NodeID:   c.cfg.NodeID,
		Event:    &evCopy,
		IsMayday: isMayday,
	})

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
	skew := time.Since(env.TS)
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
	skew := time.Since(env.TS)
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
	ackTS := time.Now().UTC()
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
