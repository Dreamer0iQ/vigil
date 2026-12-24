package hub

import (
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
	"net/http"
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
	maxWSMessageBytes             = 2 * 1024 * 1024
	maxTelemetryFrameBytes        = 256 * 1024
	telemetryEnvelopeOverhead     = 2048
	commandMaxSkew                = 2 * time.Minute
	maxSeenCommandIDs             = 1024
	maxConcurrentCommands         = 8
	maxPriorityMaydayQueue        = 256
	defaultChainFlushInterval     = 250 * time.Millisecond
)

type pendingMayday struct {
	eventType   string
	payloadJSON string
	ts          time.Time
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

func (r *eventRing) clearPayloadsUpTo(ackedSeq int64) {
	for i := 0; i < r.count; i++ {
		idx := (r.head + i) % r.cap
		if r.buf[idx].Seq <= ackedSeq {
			r.buf[idx].PayloadJSON = ""
		} else {
			break
		}
	}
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
	systemRoots    *x509.CertPool // nil uses system roots; overridable in tests
	log            *slog.Logger

	// Lock ordering: eventMu -> mu, eventMu -> writeMu. Never acquire eventMu while holding mu or writeMu.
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
	lastHash               string
	ring                   *eventRing
	maydayQueue            []pendingMayday
	maydaySeqs             map[int64]struct{}
	offlineDropped         uint64
	healthySessionDuration time.Duration
	seenCmds               map[string]struct{}
	seenCmdOrder           []string
	cmdSem                 chan struct{}
	writeMu                sync.Mutex

	chainStateMu       sync.Mutex
	chainWriteMu       sync.Mutex
	persistedSeq       int64
	pendingChainSeq    int64
	pendingChainHash   string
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
	if kp := strings.TrimSpace(cfg.KeyPath); kp != "" {
		keysDir := filepath.Dir(kp)
		legacyChainStatePath = filepath.Join(keysDir, "chain_state.json")
		parentDir := filepath.Dir(keysDir)
		// Store chain_state.json in <DataDir>/chain_state.json (parent of keys/) so periodic
		// EventAck flushes stay outside the inotify-watched keys/ directory. Only ascend when
		// KeyPath lives inside a "keys" directory so flat KeyPath layouts never write outside
		// their configured directory.
		if filepath.Base(keysDir) == "keys" && parentDir != "" && parentDir != keysDir {
			chainStatePath = filepath.Join(parentDir, "chain_state.json")
		} else {
			chainStatePath = legacyChainStatePath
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

	return &NodeClient{
		cfg:                    cfg,
		pubKey:                 pub,
		privKey:                priv,
		wsURL:                  wsURL,
		tlsCertFPPath:          tlsFPPath,
		chainStatePath:         chainStatePath,
		log:                    cfg.Logger,
		joinToken:              cfg.JoinToken,
		tlsCertFP:              tlsCertFP,
		lastSeq:                initSeq,
		ackedSeq:               initSeq,
		ackedHash:              initHash,
		ackCh:                  make(chan struct{}),
		ackWaitTimeout:         defaultAckWaitTimeout,
		lastHash:               initHash,
		ring:                   newEventRing(cfg.BufferSize),
		maydaySeqs:             make(map[int64]struct{}),
		healthySessionDuration: defaultHealthySessionDuration,
		seenCmds:               make(map[string]struct{}),
		cmdSem:                 make(chan struct{}, maxConcurrentCommands),
		persistedSeq:           initSeq,
		chainFlushInterval:     defaultChainFlushInterval,
		chainDirtyCh:           make(chan struct{}, 1),
		chainWriteFn:           writeFileAtomic,
	}, nil
}

// Close flushes any pending coalesced chain_state.json update synchronously to disk.
func (c *NodeClient) Close() error {
	c.flushChainState()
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

func (c *NodeClient) buildDialOptions(pinnedTLSFP string, allowTOFU bool, observedPeerFP *string) (*websocket.DialOptions, func(), error) {
	if !strings.HasPrefix(c.wsURL, "wss://") {
		if !c.cfg.AllowInsecureWS {
			return nil, nil, errors.New("refusing insecure plaintext ws:// hub URL; use wss:// or explicitly set hub.allow_insecure_ws: true")
		}
		return nil, nil, nil
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	expectedHost := ""
	if parsedURL, pErr := url.Parse(c.wsURL); pErr == nil {
		expectedHost = parsedURL.Hostname()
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
		if pinnedTLSFP != "" {
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, time.Now().UTC())
				if err != nil {
					return err
				}
				*observedPeerFP = matchedFP
				return nil
			}
		}
	} else if pinnedTLSFP != "" || allowTOFU {
		// CA-backed Auto-TLS pinning / initial JoinToken TOFU enrollment:
		// Certificate identity is enforced via VerifyConnection (CA or leaf SHA-256 pin,
		// or standard WebPKI verification against system roots without leaf-pinning lockout)
		// and mutual Ed25519 MsgHelloAck signature before any TOFU pin is persisted.
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- verified via VerifyConnection CA/leaf SHA-256 pinning or system roots + Ed25519 MsgHelloAck
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hub presented no TLS certificate")
			}
			now := time.Now().UTC()
			if pinnedTLSFP != "" {
				matchedFP, err := verifyPinnedChain(cs.PeerCertificates, pinnedTLSFP, now)
				if err != nil {
					return err
				}
				*observedPeerFP = matchedFP
				return nil
			}
			// If hub_tls_fp is empty and the presented chain verifies against system roots
			// (e.g. Let's Encrypt / WebPKI), allow standard WebPKI verification without
			// persisting a leaf/CA pin that could lock out future renewals.
			verifyHost := expectedHost
			if verifyHost == "" {
				verifyHost = cs.ServerName
			}
			if verifyHost != "" && verifyAgainstSystemRoots(cs.PeerCertificates, verifyHost, c.systemRoots, now) {
				*observedPeerFP = ""
				return nil
			}
			// Self-signed / Hub Auto-TLS TOFU during JoinToken enrollment:
			// Prefer pinning the Hub Root CA when a valid [leaf, ca] chain is presented so
			// future 365-day leaf rotations under the same 10-year CA reconnect seamlessly.
			if _, ca, ok := verifyPresentedChainCA(cs.PeerCertificates, now); ok {
				*observedPeerFP = CertSHA256FromDER(ca.Raw)
				return nil
			}
			leaf := cs.PeerCertificates[0]
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return fmt.Errorf("hub TLS certificate expired or not yet valid (not_before=%s not_after=%s)",
					leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
			}
			// Fallback for single self-signed leaf certificate; persisted only after Hub
			// proves Ed25519 key possession in MsgHelloAck.
			*observedPeerFP = CertSHA256FromDER(leaf.Raw)
			return nil
		}
	} else if c.systemRoots != nil {
		tlsCfg.RootCAs = c.systemRoots
	}

	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.TLSClientConfig = tlsCfg

	opts := &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr},
	}
	return opts, tr.CloseIdleConnections, nil
}

// verifyPresentedChainCA checks whether peer certs contain a valid [leaf, ca] chain where
// leaf is within its validity window, ca is a valid CA within its validity window, and leaf's
// signature cryptographically verifies under ca.
func verifyPresentedChainCA(certs []*x509.Certificate, now time.Time) (leaf, ca *x509.Certificate, ok bool) {
	if len(certs) < 2 {
		return nil, nil, false
	}
	leaf = certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, false
	}
	for _, cand := range certs[1:] {
		if !cand.IsCA || !cand.BasicConstraintsValid {
			continue
		}
		if cand.KeyUsage != 0 && cand.KeyUsage&x509.KeyUsageCertSign == 0 {
			continue
		}
		if now.Before(cand.NotBefore) || now.After(cand.NotAfter) {
			continue
		}
		if err := leaf.CheckSignatureFrom(cand); err == nil {
			return leaf, cand, true
		}
	}
	return nil, nil, false
}

// verifyPinnedChain accepts a presented TLS chain if EITHER:
//  1. A verified [leaf, ca] chain has ca's SHA-256 fingerprint matching pinnedFP
//     (and leaf is cryptographically signed by ca & within NotBefore/NotAfter), OR
//  2. The leaf certificate itself matches pinnedFP (backward compatibility for single-cert pins)
//     and is within NotBefore/NotAfter.
//
// Any MITM certificate signed by a rogue CA is rejected.
func verifyPinnedChain(certs []*x509.Certificate, pinnedFP string, now time.Time) (string, error) {
	if len(certs) == 0 {
		return "", errors.New("hub presented no TLS certificate")
	}
	leaf := certs[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return "", fmt.Errorf("hub TLS leaf certificate expired or not yet valid (not_before=%s not_after=%s)",
			leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	if _, ca, ok := verifyPresentedChainCA(certs, now); ok {
		caFP := CertSHA256FromDER(ca.Raw)
		if subtle.ConstantTimeCompare([]byte(caFP), []byte(pinnedFP)) == 1 {
			return caFP, nil
		}
	}

	leafFP := CertSHA256FromDER(leaf.Raw)
	if subtle.ConstantTimeCompare([]byte(leafFP), []byte(pinnedFP)) == 1 {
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
	allowTOFU := c.joinToken != ""
	c.mu.Unlock()

	var observedTLSFP string
	dialOpts, cleanupTransport, err := c.buildDialOptions(pinnedTLSFP, allowTOFU, &observedTLSFP)
	if err != nil {
		return false, fmt.Errorf("configure hub TLS for %s: %w", c.wsURL, err)
	}
	if cleanupTransport != nil {
		defer cleanupTransport()
	}

	conn, _, err := websocket.Dial(ctx, c.wsURL, dialOpts)
	if err != nil {
		return false, fmt.Errorf("dial hub %s: %w", c.wsURL, err)
	}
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

	// Start a single-slot coalescing background flusher for chain_state.json so EventAck
	// handling on the WS reader goroutine never blocks on temp+fsync+rename, while still
	// flushing cleanly on disconnect or shutdown.
	if c.chainStatePath != "" {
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
		}()
	}

	// Start the single inbound frame reader before replay so hub-signed MsgEventAck frames
	// are drained concurrently during large replays without filling TCP buffers.
	readErrCh := make(chan error, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			var env Envelope
			if rErr := wsjson.Read(ctx, conn, &env); rErr != nil {
				readErrCh <- rErr
				return
			}
			switch env.Type {
			case MsgEventAck:
				c.handleEventAck(hubPub, ch.Nonce, env)
			case MsgCommand:
				select {
				case c.cmdSem <- struct{}{}:
					go func(e Envelope) {
						defer func() { <-c.cmdSem }()
						c.handleCommand(ctx, conn, hubPub, ch.Nonce, e)
					}(env)
				case <-ctx.Done():
					readErrCh <- ctx.Err()
					return
				}
			case MsgError:
				var ep ErrorPayload
				_ = json.Unmarshal(env.Payload, &ep)
				c.log.Warn("hub error", "code", ep.Code, "message", ep.Message)
				if ep.Code == "store_error" {
					// Proactively close the WS connection on transient Hub DB errors so Run()
					// immediately reconnects, learns the Hub's true last_seq in MsgHelloAck,
					// and replays unacked events in exact sequence order without false LOG_TAMPERING.
					c.mu.Lock()
					if c.conn == conn {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					c.mu.Unlock()
					_ = conn.Close(websocket.StatusTryAgainLater, "hub store_error resync")
					readErrCh <- fmt.Errorf("hub store_error: %s", ep.Message)
					return
				}
			}
		}
	}()
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "")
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
	c.eventMu.Lock()
	c.mu.Lock()
	c.hubPubKey = hubPub
	c.lastAck = ack
	// Persist Ed25519 TOFU pin on first successful authenticated handshake.
	if c.cfg.PinnedHubFP == "" && hubFP != "" {
		c.cfg.PinnedHubFP = hubFP
		onPinned = c.cfg.OnHubPinned
	}
	// Persist TLS cert TOFU pin ONLY after Hub proved Ed25519 key possession in MsgHelloAck.
	if c.tlsCertFP == "" && observedTLSFP != "" {
		c.tlsCertFP = observedTLSFP
		newlyPinnedTLSFP = observedTLSFP
		onTLSPinned = c.cfg.OnTLSCertPinned
	}
	// Clear single-use join token once enrolled.
	if tok != "" {
		c.joinToken = ""
		onEnrolled = c.cfg.OnEnrolled
	}
	// Sync chain head with Hub's authoritative LastSeq/LastHash.
	// On the first authenticated handshake of this process, if local events were buffered
	// before HelloAck arrived while chain_state.json was absent or stale, re-sequence,
	// re-chain from ack.LastHash, and re-sign them starting at ack.LastSeq+1 so none are
	// silently dropped or cause false LOG_TAMPERING.
	if !c.hasSyncedHub {
		c.rechainPreHandshakeLocked(ack.LastSeq, ack.LastHash)
		c.hasSyncedHub = true
	} else if ack.LastSeq > c.lastSeq {
		c.lastSeq = ack.LastSeq
		if ack.LastHash != "" {
			c.lastHash = ack.LastHash
		}
	}
	if ack.LastSeq > c.ackedSeq {
		c.ackedSeq = ack.LastSeq
		if ack.LastHash != "" {
			c.ackedHash = ack.LastHash
		}
		persistSeq = c.ackedSeq
		persistHash = c.ackedHash
		c.notifyAckLocked()
	}
	c.replaying = true
	c.mu.Unlock()
	c.eventMu.Unlock()

	if persistSeq > 0 && persistHash != "" {
		c.scheduleChainStatePersist(persistSeq, persistHash)
	}

	replayErr := c.replayUnacked(ctx, conn, ch.Nonce, ack.LastSeq, ack.LastHash)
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

	// Step 6: Wait until the inbound reader terminates (disconnect or ctx cancel).
	return false, <-readErrCh
}

// replayUnacked drains the priority MAYDAY queue and any buffered unacknowledged events
// frame-by-frame under brief lock acquisitions (never holding eventMu or mu across writeConn)
// and atomically transitions the client to live connected mode once caught up.
func (c *NodeClient) replayUnacked(ctx context.Context, conn *websocket.Conn, sessionNonce string, startSeq int64, startHash string) error {
	lastSentSeq := startSeq
	lastSentHash := startHash
	if lastSentSeq == 0 || lastSentHash == "" {
		lastSentHash = GenesisHash
	}

	for {
		if ctx.Err() != nil {
			c.mu.Lock()
			c.replaying = false
			c.mu.Unlock()
			return ctx.Err()
		}

		c.eventMu.Lock()
		c.mu.Lock()

		if len(c.maydayQueue) > 0 {
			_, needAck := c.promoteMaydaysLocked(lastSentSeq, lastSentHash)
			if needAck {
				ackCh := c.ackCh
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
		if !hasNext && len(c.maydayQueue) == 0 {
			c.replaying = false
			c.conn = conn
			c.sessionNonce = sessionNonce
			c.connected = true
			c.notifyAckLocked()
			c.mu.Unlock()
			c.eventMu.Unlock()
			return nil
		}
		_, isMaydaySeq := c.maydaySeqs[ev.Seq]
		c.mu.Unlock()
		c.eventMu.Unlock()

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
		ts:          ts,
	})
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
// HelloAck against the hub's authoritative (hubSeq, hubHash). Caller must hold c.eventMu and c.mu.
func (c *NodeClient) rechainPreHandshakeLocked(hubSeq int64, hubHash string) {
	baseHash := hubHash
	if hubSeq == 0 || baseHash == "" {
		baseHash = GenesisHash
	}

	all := c.ring.all()
	if len(all) == 0 {
		if hubSeq > c.lastSeq || (hubSeq == c.lastSeq && hubHash != "" && c.lastHash != hubHash) {
			c.lastSeq = hubSeq
			c.lastHash = baseHash
		}
		return
	}

	// If buffered pre-handshake events already start at hubSeq+1 chained off baseHash
	// (e.g. initialized from up-to-date chain_state.json), keep them as-is.
	first := all[0]
	if first.Seq == hubSeq+1 && (first.PrevHash == baseHash || (hubSeq == 0 && first.PrevHash == "")) {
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
	if seq <= c.persistedSeq || seq <= c.pendingChainSeq {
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
	}
}

func (c *NodeClient) notifySelfWrite(path string) {
	if path != "" && c.cfg.OnSelfWrite != nil {
		c.cfg.OnSelfWrite(path)
	}
}

// flushChainState writes the latest pending chain_state.json atomically if it advances persistedSeq.
// Safe to call concurrently from the background flusher and Close()/session teardown.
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
	writeFn := c.chainWriteFn
	c.chainStateMu.Unlock()

	if seq <= 0 || strings.TrimSpace(hash) == "" || seq <= already {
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
	if seq > c.persistedSeq {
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
			c.ring.clearPayloadsUpTo(c.ackedSeq)
			persistSeq = c.ackedSeq
			persistHash = c.ackedHash
			c.notifyAckLocked()
		}
	}
	c.mu.Unlock()

	if persistSeq > 0 && persistHash != "" {
		c.scheduleChainStatePersist(persistSeq, persistHash)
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

// SendTelemetry transmits one or more signed node_telemetry frames containing optional
// services/ports snapshot, survival metrics, and vulnerability findings. Large vuln
// slices are split across bounded frames (<= maxTelemetryFrameBytes) so they never
// exceed the Hub's 2 MiB WebSocket read limit.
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
			NodeID:       c.cfg.NodeID,
			SessionNonce: sessionNonce,
			TS:           now,
			Snapshot:     sCopy,
			Metrics:      mCopy,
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
			NodeID:       c.cfg.NodeID,
			SessionNonce: sessionNonce,
			TS:           now,
			Snapshot:     sCopy,
			Metrics:      mCopy,
			Vulns:        vCopy[ch.start:ch.end],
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
// Urgent MAYDAY alerts are NEVER dropped when the offline ring is flooded with normal signals
// and NEVER starve behind a slow replay: when offline or mid-replay they are queued in a dedicated
// priority queue drained BEFORE normal replay events.
func (c *NodeClient) SendMayday(ctx context.Context, eventType string, payload any) error {
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal event payload: %w", err)
	}

	// Non-blocking fast path under mu (respects lock ordering: never acquires eventMu while holding mu).
	c.mu.Lock()
	if c.replaying {
		c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
		c.mu.Unlock()
		return nil
	}
	if !c.connected || c.conn == nil {
		c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
		c.mu.Unlock()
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
			c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
			c.mu.Unlock()
			return nil, nil
		}
		if !c.connected || c.conn == nil {
			c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
			c.mu.Unlock()
			return nil, ErrNotConnected
		}
	}

	for c.ring.isFull() && c.ring.oldestSeq() > c.ackedSeq {
		if (!c.connected || c.conn == nil) && !c.replaying {
			if isMayday {
				c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
				c.mu.Unlock()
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
					// stalled connection: preserve it in the priority queue and force reconnect.
					c.enqueueMaydayLocked(eventType, string(payloadBytes), time.Now().UTC())
					stalled := c.conn
					if c.conn == stalled {
						c.conn = nil
						c.sessionNonce = ""
						c.connected = false
						c.notifyAckLocked()
					}
					c.mu.Unlock()
					if stalled != nil {
						_ = stalled.Close(websocket.StatusTryAgainLater, "mayday priority resync")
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
		_ = conn.Close(websocket.StatusInternalError, "event write failed")
		return &ev, err
	}
	// Do NOT advance ackedSeq on socket write: only a hub-signed MsgEventAck (or MsgHelloAck)
	// confirms durable persistence and permits evicting this event from the offline ring.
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
