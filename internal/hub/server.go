package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
)

const (
	defaultHeartbeatTimeout     = 60 * time.Second
	defaultWatchdogInterval     = 10 * time.Second
	defaultJoinTokenTTL         = 15 * time.Minute
	defaultCommandTimeout       = 30 * time.Second
	defaultProbeTimeout         = 10 * time.Second
	pubkeyBaselinePrefix        = "hub:node_pubkey:"
	maxDeadmanEvidenceCount     = 10
	maxConcurrentHandshakes     = 64
	heartbeatMaxSkew            = 2 * time.Minute
	identityTamperAlertCooldown = 5 * time.Minute
	maxConcurrentCloseWorkers   = 32
)

var (
	// ErrNodeNotConnected is returned when dispatching a command to an offline/unknown node.
	ErrNodeNotConnected = errors.New("node not connected")
	// ErrNodeTampered is returned when dispatching a command to a node quarantined in tampered state.
	ErrNodeTampered = errors.New("node is tampered")
	// ErrCommandTimeout is returned when a node does not respond to a command before timeout.
	ErrCommandTimeout = errors.New("command timed out")
	// ErrInvalidToken is returned when a join token is missing, unknown, expired, or already used.
	ErrInvalidToken = errors.New("invalid or expired join token")
)

// ServerConfig configures a witness Hub Server.
type ServerConfig struct {
	Store             core.Store
	Bus               core.EventBus
	Notifier          core.Notifier
	HubPrivKey        ed25519.PrivateKey
	HeartbeatTimeout  time.Duration
	WatchdogInterval  time.Duration
	JoinTokenTTL      time.Duration
	CommandTimeout    time.Duration
	ProbeTimeout      time.Duration
	OnTamper          func(ctx context.Context, node core.NodeInfo, reason string)
	OnMayday          func(ctx context.Context, node core.NodeInfo, ev core.SignedEvent)
	OnNodeTelemetry   func(ctx context.Context, nodeID string, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding)
	OnNodeVulnsSynced func(ctx context.Context, nodeID string, vulns []core.VulnFinding)
	TLSFingerprint    string
	Logger            *slog.Logger
}

// ProbeResult describes the outcome of an out-of-band hub reachability probe.
type ProbeResult struct {
	Target     string        `json:"target"`
	Scheme     string        `json:"scheme"`
	Reachable  bool          `json:"reachable"`
	StatusCode int           `json:"status_code,omitempty"`
	Latency    time.Duration `json:"latency"`
	Error      string        `json:"error,omitempty"`
	CheckedAt  time.Time     `json:"checked_at"`
}

type joinToken struct {
	token     string
	name      string
	expiresAt time.Time
	used      bool
}

type nodeSession struct {
	id              string
	nodeID          string
	nonce           string
	pubKey          ed25519.PublicKey
	conn            *websocket.Conn
	readCancel      context.CancelFunc
	writeMu         sync.Mutex
	hbMu            sync.Mutex
	lastHeartbeatTS time.Time

	readyCh   chan struct{}
	readyErr  error
	readyOnce sync.Once
}

func newNodeSession(id, nonce string, conn *websocket.Conn, readCancel context.CancelFunc) *nodeSession {
	return &nodeSession{
		id:         id,
		nonce:      nonce,
		conn:       conn,
		readCancel: readCancel,
		readyCh:    make(chan struct{}),
	}
}

func (s *nodeSession) markReady(err error) {
	if s == nil {
		return
	}
	s.readyOnce.Do(func() {
		s.readyErr = err
		if s.readyCh != nil {
			close(s.readyCh)
		}
	})
}

func (s *nodeSession) send(ctx context.Context, env Envelope) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return wsjson.Write(ctx, s.conn, env)
}

func (s *nodeSession) close(code websocket.StatusCode, reason string) {
	if s == nil || s.conn == nil {
		return
	}
	if s.writeMu.TryLock() {
		defer s.writeMu.Unlock()
		if err := s.conn.Close(code, reason); err != nil {
			_ = s.conn.CloseNow()
		}
		return
	}
	// A write is currently holding writeMu (e.g. stalled peer); abort immediately via CloseNow
	// so forced teardown never blocks indefinitely waiting for writeMu.
	_ = s.conn.CloseNow()
}

// closeNow immediately tears down the underlying WebSocket without waiting for
// coder/websocket's hardcoded 5-second close handshake, then cancels the session's
// read context so any in-flight handler exits promptly.
func (s *nodeSession) closeNow() {
	if s == nil {
		return
	}
	if s.conn != nil {
		_ = s.conn.CloseNow()
	}
	if s.readCancel != nil {
		s.readCancel()
	}
}

func closeSessionsNow(sessions []*nodeSession) {
	if len(sessions) == 0 {
		return
	}
	workers := maxConcurrentCloseWorkers
	if len(sessions) < workers {
		workers = len(sessions)
	}
	sem := make(chan struct{}, workers)
	var closeWG sync.WaitGroup
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		closeWG.Add(1)
		sem <- struct{}{}
		go func(sess *nodeSession) {
			defer func() {
				<-sem
				closeWG.Done()
			}()
			sess.closeNow()
		}(sess)
	}
	closeWG.Wait()
}

type vulnChunkBatch struct {
	expected int
	received map[int]struct{}
	failed   bool
	ids      []string
}

type pendingCommand struct {
	nodeID string
	sessID string
	ch     chan core.CommandResponse
}

// Server implements the witness hub WebSocket server and core.HubDispatcher.
type Server struct {
	cfg      ServerConfig
	pubKey   ed25519.PublicKey
	privKey  ed25519.PrivateKey
	pubKeyFP string
	log      *slog.Logger
	mux      *http.ServeMux

	mu                    sync.RWMutex
	closed                bool
	startedAt             time.Time
	tlsFP                 string
	tokens                map[string]*joinToken
	nodes                 map[string]core.NodeInfo
	pinnedKeys            map[string]ed25519.PublicKey
	conns                 map[string]*nodeSession
	activeConns           map[*websocket.Conn]struct{}
	pending               map[string]pendingCommand
	alertedBinaryMismatch map[string]string
	identityAlertAt       map[string]time.Time
	lastHeartbeatDBWrite  map[string]time.Time
	heartbeatDBInterval   time.Duration
	vulnChunkBatches      map[string]*vulnChunkBatch

	nodeLocks    [256]sync.Mutex
	handshakeSem chan struct{}

	startOnce sync.Once
	closeOnce sync.Once
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

var _ core.HubDispatcher = (*Server)(nil)

// NewServer creates a new Hub Server. If cfg.HubPrivKey is empty, an ephemeral Ed25519 keypair is generated.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = defaultHeartbeatTimeout
	}
	if cfg.WatchdogInterval <= 0 {
		cfg.WatchdogInterval = defaultWatchdogInterval
	}
	if cfg.JoinTokenTTL <= 0 {
		cfg.JoinTokenTTL = defaultJoinTokenTTL
	}
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = defaultCommandTimeout
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = defaultProbeTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	var pub ed25519.PublicKey
	priv := cfg.HubPrivKey
	if len(priv) == 0 {
		var err error
		pub, priv, err = GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate hub keypair: %w", err)
		}
	} else {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid hub private key length: %d", len(priv))
		}
		pub = priv.Public().(ed25519.PublicKey)
	}

	s := &Server{
		cfg:                   cfg,
		pubKey:                pub,
		privKey:               priv,
		pubKeyFP:              PubKeyFingerprint(pub),
		log:                   cfg.Logger,
		mux:                   http.NewServeMux(),
		tlsFP:                 strings.TrimSpace(cfg.TLSFingerprint),
		tokens:                make(map[string]*joinToken),
		nodes:                 make(map[string]core.NodeInfo),
		pinnedKeys:            make(map[string]ed25519.PublicKey),
		conns:                 make(map[string]*nodeSession),
		activeConns:           make(map[*websocket.Conn]struct{}),
		pending:               make(map[string]pendingCommand),
		alertedBinaryMismatch: make(map[string]string),
		identityAlertAt:       make(map[string]time.Time),
		lastHeartbeatDBWrite:  make(map[string]time.Time),
		heartbeatDBInterval:   heartbeatDBWriteInterval,
		vulnChunkBatches:      make(map[string]*vulnChunkBatch),
		handshakeSem:          make(chan struct{}, maxConcurrentHandshakes),
	}

	// Hydrate previously known nodes and pinned public keys from persistent store.
	if cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if storedNodes, err := cfg.Store.ListNodes(ctx); err == nil {
			for _, n := range storedNodes {
				s.nodes[n.ID] = n
			}
		}
		if baselines, err := cfg.Store.ListBaselines(ctx, pubkeyBaselinePrefix); err == nil {
			for _, b := range baselines {
				nodeID := strings.TrimPrefix(b.Key, pubkeyBaselinePrefix)
				if pk, err := DecodePublicKey(b.ValueJSON); err == nil {
					s.pinnedKeys[nodeID] = pk
				}
			}
		}
		cancel()
	}

	s.mux.HandleFunc("/ws", s.handleWS)
	s.mux.HandleFunc("/health", s.handleHealth)
	return s, nil
}

// PublicKey returns the hub's Ed25519 public key.
func (s *Server) PublicKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(s.pubKey))
	copy(out, s.pubKey)
	return out
}

// Fingerprint returns the hub's SHA256 public key fingerprint ("SHA256:<hex>").
func (s *Server) Fingerprint() string {
	return s.pubKeyFP
}

// SetTLSFingerprint records the hub's Auto-TLS Root CA (or leaf) SHA-256 fingerprint
// ("SHA256:<hex>") so callers such as Telegram /addnode can include --tls-fp directly.
func (s *Server) SetTLSFingerprint(fp string) {
	s.mu.Lock()
	s.tlsFP = strings.TrimSpace(fp)
	s.mu.Unlock()
}

// TLSFingerprint returns the configured hub TLS certificate SHA-256 fingerprint, if any.
func (s *Server) TLSFingerprint() string {
	s.mu.RLock()
	fp := s.tlsFP
	s.mu.RUnlock()
	return fp
}

// Handler returns the HTTP handler serving /ws and /health.
func (s *Server) Handler() http.Handler {
	return s.mux
}

// ServeHTTP dispatches HTTP requests to the hub mux.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// Start launches the background Dead-Man's heartbeat watchdog goroutine.
func (s *Server) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.startedAt = time.Now().UTC()
		wctx, cancel := context.WithCancel(ctx)
		s.cancel = cancel
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.watchdogLoop(wctx)
		}()
	})
}

// Close stops background watchdogs and closes all active node WebSocket sessions.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cancel := s.cancel
		sessions := make([]*nodeSession, 0, len(s.conns))
		for _, sess := range s.conns {
			sessions = append(sessions, sess)
		}
		s.conns = make(map[string]*nodeSession)
		rawConns := make([]*websocket.Conn, 0, len(s.activeConns))
		for c := range s.activeConns {
			rawConns = append(rawConns, c)
		}
		s.activeConns = make(map[*websocket.Conn]struct{})
		for id, p := range s.pending {
			close(p.ch)
			delete(s.pending, id)
		}
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		sessionConns := make(map[*websocket.Conn]struct{}, len(sessions))
		for _, sess := range sessions {
			sess.markReady(ErrNodeNotConnected)
			if sess.conn != nil {
				sessionConns[sess.conn] = struct{}{}
			}
		}
		// Immediately abort unauthenticated/handshaking raw connections.
		for _, c := range rawConns {
			if _, inSession := sessionConns[c]; !inSession {
				_ = c.CloseNow()
			}
		}
		// Immediately abort authenticated sessions concurrently via CloseNow using a bounded
		// worker pool so coder/websocket's hardcoded 5s close handshake cannot stall shutdown.
		closeSessionsNow(sessions)
		for _, c := range rawConns {
			_ = c.CloseNow()
		}
		s.wg.Wait()
	})
	return nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.cfg.Store != nil {
		pctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		err := s.cfg.Store.Ping(pctx)
		cancel()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false,
				"db": "unreachable",
			})
			return
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"hub_pubkey": s.pubKeyFP,
	})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "hub shutting down", http.StatusServiceUnavailable)
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	// Bound concurrent unauthenticated handshakes to mitigate DoS.
	ctx := r.Context()
	semTimer := time.NewTimer(5 * time.Second)
	select {
	case s.handshakeSem <- struct{}{}:
		semTimer.Stop()
	case <-semTimer.C:
		http.Error(w, "hub handshake queue full", http.StatusServiceUnavailable)
		return
	case <-ctx.Done():
		semTimer.Stop()
		return
	}
	handshakeReleased := false
	releaseHandshake := func() {
		if !handshakeReleased {
			handshakeReleased = true
			<-s.handshakeSem
		}
	}
	defer releaseHandshake()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Nodes authenticate via Ed25519 challenge/response, not browser Origin.
	})
	if err != nil {
		s.log.Warn("hub websocket accept failed", "err", err)
		return
	}
	conn.SetReadLimit(maxWSMessageBytes)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.CloseNow()
		return
	}
	s.activeConns[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activeConns, conn)
		s.mu.Unlock()
		_ = conn.CloseNow()
	}()

	sessID, _ := GenerateToken(8)

	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()

	// Step 1: Send random single-use challenge nonce + hub identity.
	nonce, err := GenerateToken(32)
	if err != nil {
		return
	}
	sess := newNodeSession(sessID, nonce, conn, wsCancel)
	chEnv, err := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
		Nonce:       nonce,
		HubPubKey:   EncodePublicKey(s.pubKey),
		HubPubKeyFP: s.pubKeyFP,
	}, "")
	if err != nil {
		return
	}
	chWriteCtx, chWriteCancel := context.WithTimeout(wsCtx, 5*time.Second)
	err = sess.send(chWriteCtx, chEnv)
	chWriteCancel()
	if err != nil {
		return
	}

	// Step 2: Receive and verify Hello handshake.
	hctx, hcancel := context.WithTimeout(wsCtx, 15*time.Second)
	var helloEnv Envelope
	err = wsjson.Read(hctx, conn, &helloEnv)
	hcancel()
	if err != nil || helloEnv.Type != MsgHello {
		s.sendError(wsCtx, sess, "bad_hello", "expected hello envelope")
		return
	}

	var hello HelloPayload
	if err := json.Unmarshal(helloEnv.Payload, &hello); err != nil {
		s.sendError(wsCtx, sess, "bad_hello", "invalid hello payload")
		return
	}
	if hello.Nonce != nonce {
		s.sendError(wsCtx, sess, "bad_nonce", "challenge nonce mismatch")
		return
	}

	presentedPub, err := DecodePublicKey(hello.PubKey)
	if err != nil {
		s.sendError(wsCtx, sess, "bad_pubkey", err.Error())
		return
	}
	nodeID := strings.TrimSpace(hello.NodeID)
	if nodeID == "" {
		nodeID = strings.TrimSpace(hello.NodeName)
	}
	if nodeID == "" {
		s.sendError(wsCtx, sess, "bad_node_id", "node_id is required")
		return
	}

	// Verify signature against presented key first (proof of key possession).
	sigErr := VerifyBytes(presentedPub, canonicalHelloBytes(hello), helloEnv.Signature)

	// Step 3: Identity pinning & join-token enrollment.
	node, targetStatus, errCode, errMsg := s.authenticateOrEnroll(wsCtx, nodeID, hello, presentedPub, sigErr, r.RemoteAddr)
	if errCode != "" {
		s.sendError(wsCtx, sess, errCode, errMsg)
		return
	}

	sess.nodeID = nodeID
	sess.pubKey = presentedPub
	releaseHandshake()

	// Register live session (closing any superseded connection for the same node)
	// BEFORE writing MsgHelloAck so a fast NodeClient flipping Connected()==true
	// never triggers ErrNodeNotConnected. DispatchCommand waits on sess.readyCh
	// before writing MsgCommand, guaranteeing MsgHelloAck precedes MsgCommand on the wire.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	old := s.conns[nodeID]
	s.conns[nodeID] = sess
	delete(s.lastHeartbeatDBWrite, nodeID)
	delete(s.vulnChunkBatches, nodeID)
	s.mu.Unlock()
	if old != nil && old.id != sess.id {
		old.markReady(ErrNodeNotConnected)
		old.closeNow()
	}
	defer s.unregisterSession(nodeID, sess)
	defer sess.markReady(ErrNodeNotConnected)

	ackPayload := HelloAckPayload{
		Accepted:    true,
		NodeID:      nodeID,
		ClientNonce: hello.ClientNonce,
		HubPubKey:   EncodePublicKey(s.pubKey),
		HubPubKeyFP: s.pubKeyFP,
		LastSeq:     node.LastSeq,
		LastHash:    node.LastHash,
	}
	ackSig := SignBytes(s.privKey, canonicalHelloAckBytes(ackPayload))
	ackEnv, err := marshalEnvelope(MsgHelloAck, "", nodeID, ackPayload, ackSig)
	if err != nil {
		sess.markReady(err)
		return
	}
	ackWriteCtx, ackWriteCancel := context.WithTimeout(wsCtx, 5*time.Second)
	err = sess.send(ackWriteCtx, ackEnv)
	ackWriteCancel()
	if err != nil {
		sess.markReady(err)
		return
	}
	sess.markReady(nil)

	// Mark node online/dispatchable only after MsgHelloAck is sent and session is registered,
	// and auto-resolve any active NODE_HEARTBEAT_TIMEOUT incident whenever the node is online
	// (including already-online reconnects where a pre-existing timeout incident stayed open).
	resolvedHeartbeatTimeout := false
	if targetStatus != "" && node.Status != targetStatus {
		lock := s.getNodeLock(nodeID)
		lock.Lock()
		dbCtx, dbCancel := context.WithTimeout(wsCtx, defaultIngestDBTimeout)
		cur := s.getOrLoadNode(dbCtx, nodeID)
		if cur.Status == node.Status {
			cur.Status = targetStatus
			cur.UpdatedAt = time.Now().UTC()
			s.saveNode(dbCtx, cur)
			node = cur
		}
		if s.cfg.Store != nil && node.Status == core.NodeStatusOnline {
			s.resolveHeartbeatTimeoutIncident(dbCtx, nodeID)
			resolvedHeartbeatTimeout = true
		}
		dbCancel()
		lock.Unlock()
	}
	if !resolvedHeartbeatTimeout && s.cfg.Store != nil && node.Status == core.NodeStatusOnline {
		s.mu.Lock()
		closed := s.closed
		if !closed {
			s.wg.Add(1)
		}
		s.mu.Unlock()
		if !closed {
			go func(id string) {
				defer s.wg.Done()
				rCtx, rCancel := context.WithTimeout(context.WithoutCancel(wsCtx), defaultIngestDBTimeout)
				defer rCancel()
				lock := s.getNodeLock(id)
				lock.Lock()
				s.resolveHeartbeatTimeoutIncident(rCtx, id)
				lock.Unlock()
			}(nodeID)
		}
	}

	s.publishBus(core.BusEvent{
		Type:   "node_online",
		NodeID: nodeID,
		Payload: map[string]any{
			"node_id":   nodeID,
			"name":      node.Name,
			"pubkey_fp": node.PubKeyFP,
		},
	})

	// Step 4: Main message loop.
	for {
		var env Envelope
		if err := wsjson.Read(wsCtx, conn, &env); err != nil {
			return
		}
		switch env.Type {
		case MsgHeartbeat:
			if s.handleHeartbeat(wsCtx, sess, env) {
				return
			}
		case MsgEvent:
			if s.handleSignedEvent(wsCtx, sess, env, false) {
				return
			}
		case MsgMayday:
			if s.handleSignedEvent(wsCtx, sess, env, true) {
				return
			}
		case MsgCommandAck:
			if s.handleCommandAck(wsCtx, sess, env) {
				return
			}
		case MsgNodeTelemetry:
			if s.handleNodeTelemetry(wsCtx, sess, env) {
				return
			}
		default:
			s.sendError(wsCtx, sess, "unknown_type", fmt.Sprintf("unsupported message type %q", env.Type))
		}
	}
}

func (s *Server) authenticateOrEnroll(
	ctx context.Context,
	nodeID string,
	hello HelloPayload,
	presentedPub ed25519.PublicKey,
	sigErr error,
	remoteAddr string,
) (core.NodeInfo, string, string, string) {
	now := time.Now().UTC()
	fp := PubKeyFingerprint(presentedPub)

	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	defer dbCancel()

	lock := s.getNodeLock(nodeID)
	lock.Lock()

	// Check existing pinned identity FIRST so a join token can never overwrite a pinned node.
	// Fail CLOSED on store errors so transient DB failures never fall through to enrollment.
	pinnedPub, pinErr := s.getPinnedKey(dbCtx, nodeID)
	if pinErr != nil {
		lock.Unlock()
		s.log.Error("failed to verify pinned node identity", "node_id", nodeID, "err", pinErr)
		return core.NodeInfo{}, "", "store_error", "failed to verify node identity"
	}

	if pinnedPub != nil {
		node := s.getOrLoadNode(dbCtx, nodeID)
		if !bytes.Equal(pinnedPub, presentedPub) || sigErr != nil {
			reason := fmt.Sprintf("node %s presented mismatched Ed25519 key (pinned=%s, got=%s)", nodeID, node.PubKeyFP, fp)
			if sigErr != nil {
				reason = fmt.Sprintf("node %s failed challenge signature verification: %v", nodeID, sigErr)
			}
			s.log.Warn("rejected unauthenticated node identity spoof attempt",
				"node_id", nodeID, "pinned_fp", node.PubKeyFP, "got_fp", fp, "remote_addr", remoteAddr, "reason", reason)

			notify := s.shouldAlertIdentityTamper(nodeID, now)
			// Never taint node.Status to NodeStatusTampered on an unauthenticated /ws handshake
			// (whether the legitimate node is online or offline) so unauthenticated internet
			// callers cannot DoS-taint enrolled nodes. Emit a warning audit alert with ActionNone.
			createdInc := s.saveHubIncidentLocked(dbCtx, node,
				"NODE_IDENTITY_SPOOF_ATTEMPT", "node_identity_spoof:"+node.ID, reason,
				core.SeverityWarn, core.VerdictAttack, core.ActionNone, "low",
				map[string]any{
					"node_id":     node.ID,
					"pubkey_fp":   node.PubKeyFP,
					"got_fp":      fp,
					"remote_addr": remoteAddr,
					"reason":      reason,
				},
			)
			lock.Unlock()

			s.dispatchCriticalIncident(ctx, createdInc)
			if notify && s.cfg.OnTamper != nil {
				s.cfg.OnTamper(ctx, node, reason)
			}
			return node, "", "node_identity_tampered", reason
		}

		// Valid reconnect with pinned key. Check binary SHA256 drift (including empty omission).
		prevStatus := node.Status
		binaryMismatch, binaryTamperReason, notifyBinaryTamper := s.checkBinarySHA256(dbCtx, &node, hello.BinarySHA256)
		targetStatus := node.Status
		if !binaryMismatch && targetStatus == core.NodeStatusOnline && prevStatus != core.NodeStatusOnline {
			// Defer transitioning node.Status to online until MsgHelloAck is sent and s.conns is published.
			node.Status = prevStatus
		}

		if hello.BootID != "" {
			node.BootID = hello.BootID
		}
		if hello.UptimeSec > 0 {
			node.UptimeSec = hello.UptimeSec
		}
		if hello.NodeName != "" {
			node.Name = hello.NodeName
		}
		// Never trust or store node self-reported CloudProvider/CloudInstanceID (confused-deputy prevention).
		// Preserve any Hub-operator-assigned values (refreshing from Store if updated out-of-band).
		if s.cfg.Store != nil {
			if stored, err := s.cfg.Store.GetNode(dbCtx, nodeID); err == nil && stored != nil {
				node.CloudProvider = stored.CloudProvider
				node.CloudInstanceID = stored.CloudInstanceID
			}
		}
		if strings.TrimSpace(hello.CloudProvider) != "" || strings.TrimSpace(hello.CloudInstanceID) != "" {
			s.log.Warn("ignoring self-reported cloud identity from reconnecting node; cloud bindings must be hub-operator-assigned",
				"node_id", nodeID, "attempted_provider", strings.TrimSpace(hello.CloudProvider),
				"attempted_instance_id", strings.TrimSpace(hello.CloudInstanceID), "remote_addr", remoteAddr)
		}
		node.RemoteAddr = remoteAddr
		node.LastHeartbeat = now
		node.UpdatedAt = now

		if s.cfg.Store != nil {
			if last, err := s.cfg.Store.GetLastSignedEvent(dbCtx, nodeID); err == nil && last != nil {
				node.LastSeq = last.Seq
				node.LastHash = last.Hash
			}
		}
		s.saveNode(dbCtx, node)

		var createdInc *core.Incident
		if binaryMismatch {
			createdInc = s.saveCriticalIncidentLocked(dbCtx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+nodeID, binaryTamperReason, map[string]any{
				"old_binary_sha256": node.BinarySHA256,
				"new_binary_sha256": hello.BinarySHA256,
				"remote_addr":       remoteAddr,
			})
		}
		lock.Unlock()

		s.dispatchCriticalIncident(ctx, createdInc)
		if notifyBinaryTamper && s.cfg.OnTamper != nil {
			s.cfg.OnTamper(ctx, node, binaryTamperReason)
		}
		if binaryMismatch {
			// Quarantine binary-tampered nodes: reject and close the session instead of admitting into s.conns.
			return node, "", "binary_tampered", binaryTamperReason
		}
		if targetStatus == core.NodeStatusTampered {
			// Quarantine nodes still in tampered state (e.g. unresolved log_tampering or
			// node_identity_tampered) even if the binary hash matches.
			return node, "", "node_tampered", fmt.Sprintf("node %s is quarantined in tampered state", nodeID)
		}
		return node, targetStatus, "", ""
	}

	defer lock.Unlock()

	// New node: must present a valid, unexpired, single-use join token and valid signature.
	if hello.JoinToken == "" {
		return core.NodeInfo{}, "", "unknown_node", "node is not enrolled and no join token was provided"
	}
	if sigErr != nil {
		return core.NodeInfo{}, "", "bad_signature", fmt.Sprintf("challenge signature verification failed: %v", sigErr)
	}
	tokName, ok := s.consumeJoinToken(hello.JoinToken, nodeID, strings.TrimSpace(hello.NodeName), now)
	if !ok {
		return core.NodeInfo{}, "", "invalid_token", ErrInvalidToken.Error()
	}

	name := strings.TrimSpace(hello.NodeName)
	if name == "" {
		name = tokName
	}
	if name == "" {
		name = nodeID
	}

	if strings.TrimSpace(hello.CloudProvider) != "" || strings.TrimSpace(hello.CloudInstanceID) != "" {
		s.log.Warn("ignoring self-reported cloud identity during node enrollment; cloud bindings must be hub-operator-assigned",
			"node_id", nodeID, "attempted_provider", strings.TrimSpace(hello.CloudProvider),
			"attempted_instance_id", strings.TrimSpace(hello.CloudInstanceID), "remote_addr", remoteAddr)
	}

	// Start enrolled node as offline until handleWS writes MsgHelloAck and publishes s.conns[nodeID].
	node := core.NodeInfo{
		ID:            nodeID,
		Name:          name,
		PubKeyFP:      fp,
		Status:        core.NodeStatusOffline,
		LastHeartbeat: now,
		BinarySHA256:  strings.ToLower(strings.TrimSpace(hello.BinarySHA256)),
		RemoteAddr:    remoteAddr,
		BootID:        hello.BootID,
		UptimeSec:     hello.UptimeSec,
		UpdatedAt:     now,
	}

	s.mu.Lock()
	s.pinnedKeys[nodeID] = append(ed25519.PublicKey(nil), presentedPub...)
	s.nodes[nodeID] = node
	delete(s.alertedBinaryMismatch, nodeID)
	delete(s.identityAlertAt, nodeID)
	s.mu.Unlock()

	if s.cfg.Store != nil {
		if err := s.cfg.Store.SetBaseline(dbCtx, pubkeyBaselinePrefix+nodeID, EncodePublicKey(presentedPub)); err != nil {
			s.log.Error("failed to persist pinned node pubkey", "node_id", nodeID, "err", err)
		}
		if err := s.cfg.Store.UpsertNode(dbCtx, &node); err != nil {
			s.log.Error("failed to persist enrolled node", "node_id", nodeID, "err", err)
		}
	}
	return node, core.NodeStatusOnline, "", ""
}

// checkBinarySHA256 compares reportedSHA against node.BinarySHA256 while holding the node lock.
// Before flagging a mismatch, it refreshes BinarySHA256 from the persistent store so out-of-band
// CLI re-pins are picked up cleanly. An empty reportedSHA when a hash is pinned is treated as tamper.
func (s *Server) checkBinarySHA256(ctx context.Context, node *core.NodeInfo, reportedSHA string) (mismatch bool, reason string, notify bool) {
	reported := strings.ToLower(strings.TrimSpace(reportedSHA))
	pinned := strings.ToLower(strings.TrimSpace(node.BinarySHA256))

	if pinned != "" && reported != pinned {
		if s.cfg.Store != nil {
			if stored, err := s.cfg.Store.GetNode(ctx, node.ID); err == nil && stored != nil {
				storedSHA := strings.ToLower(strings.TrimSpace(stored.BinarySHA256))
				if storedSHA != pinned {
					node.BinarySHA256 = storedSHA
					pinned = storedSHA
				}
			}
		}
	}

	if pinned != "" && reported != pinned {
		gotDisplay := reported
		if gotDisplay == "" {
			gotDisplay = "<empty>"
		}
		reason = fmt.Sprintf("node %s binary_sha256 changed (pinned=%s, got=%s)", node.ID, pinned, gotDisplay)
		node.Status = core.NodeStatusTampered
		notify = s.shouldAlertBinaryMismatch(node.ID, gotDisplay)
		return true, reason, notify
	}

	if pinned == "" && reported != "" {
		node.BinarySHA256 = reported
	}
	s.clearBinaryMismatchAlert(node.ID)
	if node.Status == core.NodeStatusOffline || node.Status == core.NodeStatusTampered {
		hasNonBin, hasBin, err := s.openTamperIncidents(ctx, node.ID)
		if err != nil {
			s.log.Warn("refusing to transition node to online due to incident lookup error",
				"node_id", node.ID, "status", node.Status, "err", err)
		} else if hasNonBin {
			node.Status = core.NodeStatusTampered
		} else if !hasBin {
			node.Status = core.NodeStatusOnline
		}
	}
	return false, "", false
}

// RePinNode authorizes a planned binary upgrade for nodeID while keeping its
// pinned Ed25519 identity intact. When newBinarySHA256 is non-empty, it must be
// a 64-character hex SHA-256 digest and is pinned immediately; when empty, it
// clears BinarySHA256 so the next authenticated handshake or heartbeat pins the
// running binary. It resolves open/resolving binary_sha256 incidents, clears the
// binary-mismatch alert tracker, and restores tampered status to online/offline
// only when no non-binary tamper incidents (log_tampering / node_identity_tampered) remain active.
func (s *Server) RePinNode(ctx context.Context, nodeID, newBinarySHA256 string) (core.NodeInfo, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return core.NodeInfo{}, fmt.Errorf("node_id is required")
	}
	newBinarySHA256 = strings.ToLower(strings.TrimSpace(newBinarySHA256))
	if newBinarySHA256 != "" && !isValidSHA256Hex(newBinarySHA256) {
		return core.NodeInfo{}, fmt.Errorf("invalid binary_sha256: expected 64-character hex string")
	}

	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	defer dbCancel()

	lock := s.getNodeLock(nodeID)
	lock.Lock()

	s.mu.RLock()
	node, ok := s.nodes[nodeID]
	_, hasSession := s.conns[nodeID]
	s.mu.RUnlock()

	if !ok {
		if s.cfg.Store == nil {
			lock.Unlock()
			return core.NodeInfo{}, fmt.Errorf("%w: node %s", core.ErrNotFound, nodeID)
		}
		stored, err := s.cfg.Store.GetNode(dbCtx, nodeID)
		if err != nil {
			lock.Unlock()
			return core.NodeInfo{}, err
		}
		node = *stored
	} else {
		s.refreshCloudBindingFromStore(dbCtx, &node)
	}

	// Query only active statuses (open, resolving) to avoid scanning all historical closed incidents:
	// resolve active binary_sha256 incidents and check for remaining non-binary tamper incidents (fail-closed on DB error).
	hasNonBin := false
	var listErr error
	if s.cfg.Store != nil {
		binFP := "binary_sha256:" + nodeID
		logFP := "log_tampering:" + nodeID
		idFP := "node_identity_tampered:" + nodeID
		var incs []core.Incident
		incs, listErr = s.listActiveNodeIncidents(dbCtx, nodeID)
		if listErr == nil {
			for _, inc := range incs {
				switch inc.Fingerprint {
				case binFP:
					if uErr := s.cfg.Store.UpdateIncidentStatus(dbCtx, inc.ID, core.IncidentStatusResolved); uErr != nil {
						s.log.Warn("failed to resolve binary_sha256 incident on re-pin", "node_id", nodeID, "incident_id", inc.ID, "err", uErr)
					}
				case logFP, idFP:
					hasNonBin = true
				}
			}
		}
	}

	now := time.Now().UTC()
	node.BinarySHA256 = newBinarySHA256
	if node.Status == core.NodeStatusTampered {
		if listErr != nil {
			s.log.Warn("refusing to clear tampered status on re-pin due to incident lookup error",
				"node_id", nodeID, "err", listErr)
		} else if !hasNonBin {
			if hasSession {
				node.Status = core.NodeStatusOnline
			} else {
				node.Status = core.NodeStatusOffline
			}
		}
	}
	node.UpdatedAt = now

	if s.cfg.Store != nil {
		if err := s.cfg.Store.UpsertNode(dbCtx, &node); err != nil {
			lock.Unlock()
			return core.NodeInfo{}, fmt.Errorf("persist re-pinned node %s: %w", nodeID, err)
		}
	}

	s.mu.Lock()
	s.nodes[nodeID] = node
	delete(s.alertedBinaryMismatch, nodeID)
	s.mu.Unlock()
	lock.Unlock()

	s.publishBus(core.BusEvent{
		Type:   "node_repinned",
		NodeID: nodeID,
		Payload: map[string]any{
			"node_id":       nodeID,
			"name":          node.Name,
			"binary_sha256": node.BinarySHA256,
			"status":        node.Status,
		},
		TS: now,
	})

	return node, nil
}

// listActiveNodeIncidents returns only open and resolving incidents for nodeID so
// reconnect/re-pin paths never scan unbounded historical closed/resolved rows.
func (s *Server) listActiveNodeIncidents(ctx context.Context, nodeID string) ([]core.Incident, error) {
	if s.cfg.Store == nil {
		return nil, nil
	}
	openIncs, err := s.cfg.Store.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusOpen,
	})
	if err != nil {
		return nil, err
	}
	resolvingIncs, err := s.cfg.Store.ListIncidents(ctx, core.IncidentFilter{
		NodeID: nodeID,
		Status: core.IncidentStatusResolving,
	})
	if err != nil {
		return nil, err
	}
	if len(resolvingIncs) == 0 {
		return openIncs, nil
	}
	return append(openIncs, resolvingIncs...), nil
}

// openTamperIncidents inspects a node's active (open/resolving) incidents to detect
// any non-binary tamper (log_tampering / node_identity_tampered) and binary_sha256 tamper incidents.
func (s *Server) openTamperIncidents(ctx context.Context, nodeID string) (hasNonBinary bool, hasBinary bool, err error) {
	if s.cfg.Store == nil {
		return false, false, nil
	}
	logFP := "log_tampering:" + nodeID
	idFP := "node_identity_tampered:" + nodeID
	binFP := "binary_sha256:" + nodeID

	for _, status := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving} {
		incs, listErr := s.cfg.Store.ListIncidents(ctx, core.IncidentFilter{
			NodeID: nodeID,
			Status: status,
		})
		if listErr != nil {
			return false, false, listErr
		}
		for _, inc := range incs {
			switch inc.Fingerprint {
			case logFP, idFP:
				hasNonBinary = true
			case binFP:
				hasBinary = true
			}
			if hasNonBinary && hasBinary {
				return true, true, nil
			}
		}
	}
	return hasNonBinary, hasBinary, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (s *Server) shouldAlertBinaryMismatch(nodeID, newSHA string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.alertedBinaryMismatch[nodeID]; ok && prev == newSHA {
		return false
	}
	s.alertedBinaryMismatch[nodeID] = newSHA
	return true
}

func (s *Server) clearBinaryMismatchAlert(nodeID string) {
	s.mu.Lock()
	delete(s.alertedBinaryMismatch, nodeID)
	s.mu.Unlock()
}

func (s *Server) shouldAlertIdentityTamper(nodeID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.identityAlertAt[nodeID]; ok && now.Sub(prev) < identityTamperAlertCooldown {
		return false
	}
	s.identityAlertAt[nodeID] = now
	return true
}

func (s *Server) consumeJoinToken(token, nodeID, nodeName string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jt, ok := s.tokens[token]
	if !ok || jt.used || now.After(jt.expiresAt) {
		return "", false
	}
	if jt.name != "" && jt.name != nodeID && (nodeName == "" || jt.name != nodeName) {
		return "", false
	}
	jt.used = true
	name := jt.name
	delete(s.tokens, token)
	return name, true
}

// evictSession immediately removes a live session for nodeID from s.conns and
// fails any in-flight commands for that session, returning the evicted session
// so the caller can close its WebSocket after flushing any final error frame.
// When sess is nil, whichever active session is currently registered for nodeID is evicted.
func (s *Server) evictSession(nodeID string, sess *nodeSession) *nodeSession {
	s.mu.Lock()
	target := sess
	if cur, ok := s.conns[nodeID]; ok {
		if target == nil || cur.id == target.id {
			target = cur
			delete(s.conns, nodeID)
		}
	}
	for id, p := range s.pending {
		if p.nodeID == nodeID && (target == nil || p.sessID == target.id) {
			close(p.ch)
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
	if target != nil {
		target.markReady(ErrNodeNotConnected)
	}
	return target
}

func (s *Server) flagIdentityTampered(ctx context.Context, nodeID, reason string) {
	s.flagIdentityTamperedSession(ctx, nodeID, reason, nil, "")
}

func (s *Server) flagIdentityTamperedSession(ctx context.Context, nodeID, reason string, sess *nodeSession, errMsg string) {
	lock := s.getNodeLock(nodeID)
	lock.Lock()

	now := time.Now().UTC()
	node := s.getOrLoadNode(ctx, nodeID)
	s.refreshCloudBindingFromStore(ctx, &node)
	node.Status = core.NodeStatusTampered
	node.UpdatedAt = now
	s.saveNode(ctx, node)

	createdInc := s.saveCriticalIncidentLocked(ctx, node, "NODE_IDENTITY_TAMPERED", "node_identity_tampered:"+node.ID, reason, map[string]any{
		"node_id":   node.ID,
		"pubkey_fp": node.PubKeyFP,
		"reason":    reason,
	})
	notify := s.shouldAlertIdentityTamper(node.ID, now)
	lock.Unlock()

	target := s.evictSession(node.ID, sess)
	s.dispatchCriticalIncident(ctx, createdInc)
	if notify && s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, reason)
	}
	if sess != nil && errMsg != "" {
		s.sendError(ctx, sess, "node_identity_tampered", errMsg)
	}
	if target != nil {
		target.close(websocket.StatusPolicyViolation, "node_identity_tampered")
	}
	if sess != nil && (target == nil || target.id != sess.id) {
		sess.close(websocket.StatusPolicyViolation, "node_identity_tampered")
	}
}

// saveCriticalIncidentLocked deduplicates or persists a critical hub incident while holding nodeLocks.
// It performs NO external I/O (bus publish or outbound notification); callers MUST pass the returned
// incident (when non-nil) to dispatchCriticalIncident AFTER releasing nodeLocks.
func (s *Server) saveCriticalIncidentLocked(ctx context.Context, node core.NodeInfo, title, fingerprint, summary string, evidence any) *core.Incident {
	return s.saveHubIncidentLocked(ctx, node, title, fingerprint, summary,
		core.SeverityCritical, core.VerdictCompromise, core.ActionCloudKill, "critical", evidence)
}

// saveHubIncidentLocked deduplicates or persists a hub incident with explicit severity/action
// while holding nodeLocks. Performs NO external I/O.
func (s *Server) saveHubIncidentLocked(
	ctx context.Context,
	node core.NodeInfo,
	title, fingerprint, summary string,
	severity core.Severity,
	verdict core.VerdictType,
	recommendedAction core.RecommendedAction,
	riskLevel string,
	evidence any,
) *core.Incident {
	now := time.Now().UTC()
	evBytes, _ := json.Marshal(evidence)

	if s.cfg.Store != nil && fingerprint != "" {
		if existing, err := s.cfg.Store.GetIncidentByFingerprint(ctx, node.ID, fingerprint); err == nil && existing != nil {
			if existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving {
				existing.Summary = summary
				existing.Evidence = string(evBytes)
				existing.UpdatedAt = now
				if err := s.cfg.Store.SaveIncident(ctx, existing); err != nil {
					s.log.Error("failed to update hub incident", "title", title, "node_id", node.ID, "incident_id", existing.ID, "err", err)
				}
				return nil
			}
		}
	}

	idRand, _ := GenerateToken(8)
	inc := &core.Incident{
		ID:                "inc-" + idRand,
		NodeID:            node.ID,
		Source:            "hub",
		Title:             title,
		Severity:          severity,
		Verdict:           verdict,
		Summary:           summary,
		Evidence:          string(evBytes),
		CanResolve:        false,
		RecommendedAction: recommendedAction,
		RiskLevel:         riskLevel,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       fingerprint,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.SaveIncident(ctx, inc); err != nil {
			s.log.Error("failed to save hub incident", "title", title, "node_id", node.ID, "err", err)
		}
	}
	return inc
}

// dispatchCriticalIncident publishes incident_created on the bus and calls Notifier.NotifyIncident.
// Must NEVER be called while holding nodeLocks.
func (s *Server) dispatchCriticalIncident(ctx context.Context, inc *core.Incident) {
	if inc == nil {
		return
	}
	s.publishBus(core.BusEvent{
		Type:       "incident_created",
		NodeID:     inc.NodeID,
		IncidentID: inc.ID,
		Payload:    *inc,
		TS:         inc.CreatedAt,
	})

	if s.cfg.Notifier != nil {
		if err := s.cfg.Notifier.NotifyIncident(ctx, inc); err != nil {
			s.log.Warn("notifier failed for hub incident", "incident_id", inc.ID, "err", err)
		}
	}
}

func (s *Server) sendError(ctx context.Context, sess *nodeSession, code, msg string) {
	env, err := marshalEnvelope(MsgError, "", sess.nodeID, ErrorPayload{Code: code, Message: msg}, "")
	if err != nil {
		return
	}
	wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = sess.send(wctx, env)
}

func (s *Server) resolveHeartbeatTimeoutIncident(ctx context.Context, nodeID string) {
	if s.cfg.Store == nil || strings.TrimSpace(nodeID) == "" {
		return
	}
	hbFP := "heartbeat_timeout:" + nodeID
	if resolver, ok := s.cfg.Store.(incidentLifecycleStore); ok {
		if _, rErr := resolver.ResolveIncidentsByFingerprint(ctx, nodeID, hbFP); rErr != nil {
			s.log.Warn("failed to auto-resolve heartbeat_timeout incident on reconnect", "node_id", nodeID, "err", rErr)
		}
		return
	}
	if existing, gErr := s.cfg.Store.GetIncidentByFingerprint(ctx, nodeID, hbFP); gErr == nil && existing != nil &&
		(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
		if uErr := s.cfg.Store.UpdateIncidentStatus(ctx, existing.ID, core.IncidentStatusResolved); uErr != nil {
			s.log.Warn("failed to auto-resolve heartbeat_timeout incident on reconnect", "node_id", nodeID, "incident_id", existing.ID, "err", uErr)
		}
	}
}

func (s *Server) unregisterSession(nodeID string, sess *nodeSession) {
	s.mu.Lock()
	if cur, ok := s.conns[nodeID]; ok && cur.id == sess.id {
		delete(s.conns, nodeID)
		delete(s.vulnChunkBatches, nodeID)
		delete(s.lastHeartbeatDBWrite, nodeID)
	}
	for id, p := range s.pending {
		if p.nodeID == nodeID && p.sessID == sess.id {
			close(p.ch)
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
	if sess != nil {
		sess.markReady(ErrNodeNotConnected)
	}
}

// SyncNodeCloudBinding updates the Hub's in-memory cached cloud binding for nodeID
// so live node heartbeats/events and tamper/mayday callbacks reflect operator changes immediately.
func (s *Server) SyncNodeCloudBinding(nodeID, provider, instanceID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	instanceID = strings.TrimSpace(instanceID)

	lock := s.getNodeLock(nodeID)
	lock.Lock()
	defer lock.Unlock()

	s.mu.Lock()
	if n, ok := s.nodes[nodeID]; ok {
		n.CloudProvider = provider
		n.CloudInstanceID = instanceID
		s.nodes[nodeID] = n
	}
	s.mu.Unlock()
}

// refreshCloudBindingFromStore reloads operator-assigned cloud_provider and cloud_instance_id
// from s.cfg.Store so out-of-process CLI changes (e.g. `vigil nodes set-cloud`) take effect
// without restarting Hub and are never clobbered by heartbeats/events.
func (s *Server) refreshCloudBindingFromStore(ctx context.Context, node *core.NodeInfo) {
	if s.cfg.Store == nil || node == nil || node.ID == "" {
		return
	}
	if stored, err := s.cfg.Store.GetNode(ctx, node.ID); err == nil && stored != nil {
		node.CloudProvider = stored.CloudProvider
		node.CloudInstanceID = stored.CloudInstanceID
	}
}

func (s *Server) getPinnedKey(ctx context.Context, nodeID string) (ed25519.PublicKey, error) {
	s.mu.RLock()
	pk, ok := s.pinnedKeys[nodeID]
	s.mu.RUnlock()
	if ok {
		return pk, nil
	}
	if s.cfg.Store != nil {
		bctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		b, err := s.cfg.Store.GetBaseline(bctx, pubkeyBaselinePrefix+nodeID)
		cancel()
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				return nil, nil
			}
			return nil, err
		}
		if b != nil {
			decoded, err := DecodePublicKey(b.ValueJSON)
			if err != nil {
				return nil, fmt.Errorf("corrupt pinned pubkey baseline for %s: %w", nodeID, err)
			}
			s.mu.Lock()
			s.pinnedKeys[nodeID] = decoded
			s.mu.Unlock()
			return decoded, nil
		}
	}
	return nil, nil
}

func (s *Server) getOrLoadNode(ctx context.Context, nodeID string) core.NodeInfo {
	s.mu.RLock()
	n, ok := s.nodes[nodeID]
	s.mu.RUnlock()
	if ok {
		return n
	}
	if s.cfg.Store != nil {
		if stored, err := s.cfg.Store.GetNode(ctx, nodeID); err == nil && stored != nil {
			s.mu.Lock()
			s.nodes[nodeID] = *stored
			s.mu.Unlock()
			return *stored
		}
	}
	return core.NodeInfo{ID: nodeID, Name: nodeID, Status: core.NodeStatusOnline}
}

func (s *Server) saveNode(ctx context.Context, node core.NodeInfo) {
	s.mu.Lock()
	s.nodes[node.ID] = node
	s.mu.Unlock()
	if s.cfg.Store != nil {
		if err := s.cfg.Store.UpsertNode(ctx, &node); err != nil {
			s.log.Error("failed to upsert node", "node_id", node.ID, "err", err)
		}
	}
}

func (s *Server) getNodeLock(nodeID string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(nodeID))
	return &s.nodeLocks[h.Sum32()%uint32(len(s.nodeLocks))]
}

func (s *Server) publishBus(ev core.BusEvent) {
	if s.cfg.Bus != nil {
		s.cfg.Bus.Publish(ev)
	}
}
