package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
)

const (
	defaultHeartbeatTimeout = 60 * time.Second
	defaultWatchdogInterval = 10 * time.Second
	defaultJoinTokenTTL     = 15 * time.Minute
	defaultCommandTimeout   = 30 * time.Second
	defaultProbeTimeout     = 10 * time.Second
	pubkeyBaselinePrefix    = "hub:node_pubkey:"
	maxDeadmanEvidenceCount = 10
)

var (
	// ErrNodeNotConnected is returned when dispatching a command to an offline/unknown node.
	ErrNodeNotConnected = errors.New("node not connected")
	// ErrCommandTimeout is returned when a node does not respond to a command before timeout.
	ErrCommandTimeout = errors.New("command timed out")
	// ErrInvalidToken is returned when a join token is missing, unknown, expired, or already used.
	ErrInvalidToken = errors.New("invalid or expired join token")
)

// ServerConfig configures a witness Hub Server.
type ServerConfig struct {
	Store            core.Store
	Bus              core.EventBus
	Notifier         core.Notifier
	HubPrivKey       ed25519.PrivateKey
	HeartbeatTimeout time.Duration
	WatchdogInterval time.Duration
	JoinTokenTTL     time.Duration
	CommandTimeout   time.Duration
	ProbeTimeout     time.Duration
	OnTamper         func(ctx context.Context, node core.NodeInfo, reason string)
	OnMayday         func(ctx context.Context, node core.NodeInfo, ev core.SignedEvent)
	Logger           *slog.Logger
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
	id      string
	nodeID  string
	pubKey  ed25519.PublicKey
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (s *nodeSession) send(ctx context.Context, env Envelope) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return wsjson.Write(ctx, s.conn, env)
}

func (s *nodeSession) close(code websocket.StatusCode, reason string) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.Close(code, reason)
}

type pendingCommand struct {
	nodeID string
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

	mu         sync.RWMutex
	tokens     map[string]*joinToken
	nodes      map[string]core.NodeInfo
	pinnedKeys map[string]ed25519.PublicKey
	conns      map[string]*nodeSession
	pending    map[string]pendingCommand
	nodeLocks  map[string]*sync.Mutex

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
		cfg:        cfg,
		pubKey:     pub,
		privKey:    priv,
		pubKeyFP:   PubKeyFingerprint(pub),
		log:        cfg.Logger,
		mux:        http.NewServeMux(),
		tokens:     make(map[string]*joinToken),
		nodes:      make(map[string]core.NodeInfo),
		pinnedKeys: make(map[string]ed25519.PublicKey),
		conns:      make(map[string]*nodeSession),
		pending:    make(map[string]pendingCommand),
		nodeLocks:  make(map[string]*sync.Mutex),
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
		wctx, cancel := context.WithCancel(ctx)
		s.cancel = cancel
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.watchdogLoop(wctx)
		}()
	})
}

// Close stops background watchdogs and closes all active node WebSocket sessions.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		s.mu.Lock()
		sessions := make([]*nodeSession, 0, len(s.conns))
		for _, sess := range s.conns {
			sessions = append(sessions, sess)
		}
		s.conns = make(map[string]*nodeSession)
		for id, p := range s.pending {
			close(p.ch)
			delete(s.pending, id)
		}
		s.mu.Unlock()

		for _, sess := range sessions {
			sess.close(websocket.StatusGoingAway, "hub shutting down")
		}
		s.wg.Wait()
	})
	return nil
}

// CreateJoinToken mints a cryptographically random, single-use enrollment token
// valid for cfg.JoinTokenTTL (default 15 minutes).
func (s *Server) CreateJoinToken(name string) (string, error) {
	tok, err := GenerateToken(32)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	s.mu.Lock()
	// Prune expired tokens opportunistically.
	for k, v := range s.tokens {
		if now.After(v.expiresAt) || v.used {
			delete(s.tokens, k)
		}
	}
	s.tokens[tok] = &joinToken{
		token:     tok,
		name:      strings.TrimSpace(name),
		expiresAt: now.Add(s.cfg.JoinTokenTTL),
	}
	s.mu.Unlock()
	return tok, nil
}

// ListNodes returns a snapshot of all known nodes sorted by name then ID.
func (s *Server) ListNodes() []core.NodeInfo {
	if s.cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		nodes, err := s.cfg.Store.ListNodes(ctx)
		cancel()
		if err == nil {
			sort.Slice(nodes, func(i, j int) bool {
				if nodes[i].Name != nodes[j].Name {
					return nodes[i].Name < nodes[j].Name
				}
				return nodes[i].ID < nodes[j].ID
			})
			return nodes
		}
	}

	s.mu.RLock()
	out := make([]core.NodeInfo, 0, len(s.nodes))
	for _, n := range s.nodes {
		out = append(out, n)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// DispatchCommand sends a hub-signed CommandRequest to nodeID over WebSocket
// and waits for the correlated CommandResponse or timeout.
func (s *Server) DispatchCommand(ctx context.Context, nodeID string, req core.CommandRequest) (*core.CommandResponse, error) {
	if req.ID == "" {
		id, err := GenerateToken(12)
		if err != nil {
			return nil, err
		}
		req.ID = "cmd-" + id
	}
	req.NodeID = nodeID

	timeout := s.cfg.CommandTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ch := make(chan core.CommandResponse, 1)

	s.mu.Lock()
	sess, ok := s.conns[nodeID]
	if !ok {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrNodeNotConnected, nodeID)
	}
	s.pending[req.ID] = pendingCommand{nodeID: nodeID, ch: ch}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pending, req.ID)
		s.mu.Unlock()
	}()

	sig := SignBytes(s.privKey, canonicalCommandBytes(req))
	env, err := marshalEnvelope(MsgCommand, req.ID, nodeID, req, sig)
	if err != nil {
		return nil, err
	}
	if err := sess.send(cctx, env); err != nil {
		return nil, fmt.Errorf("send command %s to %s: %w", req.ID, nodeID, err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, fmt.Errorf("%w: %s disconnected during command %s", ErrNodeNotConnected, nodeID, req.ID)
		}
		return &resp, nil
	case <-cctx.Done():
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %s (%s)", ErrCommandTimeout, req.ID, nodeID)
		}
		return nil, cctx.Err()
	}
}

// ProbeNodeExternal checks HTTP/HTTPS or TCP availability directly from the hub,
// independent of the monitored node's local agent.
func (s *Server) ProbeNodeExternal(ctx context.Context, targetURL string) (ProbeResult, error) {
	start := time.Now()
	res := ProbeResult{
		Target:    targetURL,
		CheckedAt: start.UTC(),
	}

	target := strings.TrimSpace(targetURL)
	if target == "" {
		res.Error = "empty probe target"
		return res, errors.New(res.Error)
	}

	pctx, cancel := context.WithTimeout(ctx, s.cfg.ProbeTimeout)
	defer cancel()

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		res.Scheme = "http"
		if strings.HasPrefix(target, "https://") {
			res.Scheme = "https"
		}
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, target, nil)
		if err != nil {
			res.Error = err.Error()
			res.Latency = time.Since(start)
			return res, err
		}
		client := &http.Client{Timeout: s.cfg.ProbeTimeout}
		resp, err := client.Do(req)
		res.Latency = time.Since(start)
		if err != nil {
			res.Error = err.Error()
			return res, err
		}
		_ = resp.Body.Close()
		res.StatusCode = resp.StatusCode
		res.Reachable = resp.StatusCode < 500
		if !res.Reachable {
			res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return res, errors.New(res.Error)
		}
		return res, nil
	}

	addr := target
	res.Scheme = "tcp"
	if strings.HasPrefix(target, "tcp://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			res.Error = fmt.Sprintf("invalid tcp probe target %q", target)
			res.Latency = time.Since(start)
			return res, errors.New(res.Error)
		}
		addr = u.Host
	}

	var d net.Dialer
	conn, err := d.DialContext(pctx, "tcp", addr)
	res.Latency = time.Since(start)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	_ = conn.Close()
	res.Reachable = true
	return res, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":         true,
		"hub_pubkey": s.pubKeyFP,
	})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Nodes authenticate via Ed25519 challenge/response, not browser Origin.
	})
	if err != nil {
		s.log.Warn("hub websocket accept failed", "err", err)
		return
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

	ctx := r.Context()
	sessID, _ := GenerateToken(8)
	sess := &nodeSession{id: sessID, conn: conn}

	// Step 1: Send random single-use challenge nonce + hub identity.
	nonce, err := GenerateToken(32)
	if err != nil {
		return
	}
	chEnv, err := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
		Nonce:       nonce,
		HubPubKey:   EncodePublicKey(s.pubKey),
		HubPubKeyFP: s.pubKeyFP,
	}, "")
	if err != nil {
		return
	}
	if err := sess.send(ctx, chEnv); err != nil {
		return
	}

	// Step 2: Receive and verify Hello handshake.
	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	var helloEnv Envelope
	err = wsjson.Read(hctx, conn, &helloEnv)
	hcancel()
	if err != nil || helloEnv.Type != MsgHello {
		s.sendError(ctx, sess, "bad_hello", "expected hello envelope")
		return
	}

	var hello HelloPayload
	if err := json.Unmarshal(helloEnv.Payload, &hello); err != nil {
		s.sendError(ctx, sess, "bad_hello", "invalid hello payload")
		return
	}
	if hello.Nonce != nonce {
		s.sendError(ctx, sess, "bad_nonce", "challenge nonce mismatch")
		return
	}

	presentedPub, err := DecodePublicKey(hello.PubKey)
	if err != nil {
		s.sendError(ctx, sess, "bad_pubkey", err.Error())
		return
	}
	nodeID := strings.TrimSpace(hello.NodeID)
	if nodeID == "" {
		nodeID = strings.TrimSpace(hello.NodeName)
	}
	if nodeID == "" {
		s.sendError(ctx, sess, "bad_node_id", "node_id is required")
		return
	}

	// Verify signature against presented key first (proof of key possession).
	sigErr := VerifyBytes(presentedPub, canonicalHelloBytes(hello), helloEnv.Signature)

	// Step 3: Identity pinning & join-token enrollment.
	node, errCode, errMsg := s.authenticateOrEnroll(ctx, nodeID, hello, presentedPub, sigErr, r.RemoteAddr)
	if errCode != "" {
		s.sendError(ctx, sess, errCode, errMsg)
		return
	}

	sess.nodeID = nodeID
	sess.pubKey = presentedPub

	// Register live session (closing any superseded connection for the same node).
	s.mu.Lock()
	old := s.conns[nodeID]
	s.conns[nodeID] = sess
	s.mu.Unlock()
	if old != nil && old.id != sess.id {
		old.close(websocket.StatusNormalClosure, "superseded by new connection")
	}
	defer s.unregisterSession(nodeID, sess)

	// Send hello_ack carrying hub's current chain head so node can replay buffered events.
	ackEnv, err := marshalEnvelope(MsgHelloAck, "", nodeID, HelloAckPayload{
		Accepted:    true,
		NodeID:      nodeID,
		HubPubKey:   EncodePublicKey(s.pubKey),
		HubPubKeyFP: s.pubKeyFP,
		LastSeq:     node.LastSeq,
		LastHash:    node.LastHash,
	}, "")
	if err != nil {
		return
	}
	if err := sess.send(ctx, ackEnv); err != nil {
		return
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
		if err := wsjson.Read(ctx, conn, &env); err != nil {
			return
		}
		switch env.Type {
		case MsgHeartbeat:
			s.handleHeartbeat(ctx, sess, env)
		case MsgEvent:
			s.handleSignedEvent(ctx, sess, env, false)
		case MsgMayday:
			s.handleSignedEvent(ctx, sess, env, true)
		case MsgCommandAck:
			s.handleCommandAck(sess, env)
		default:
			s.sendError(ctx, sess, "unknown_type", fmt.Sprintf("unsupported message type %q", env.Type))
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
) (core.NodeInfo, string, string) {
	now := time.Now().UTC()
	fp := PubKeyFingerprint(presentedPub)

	// Check existing pinned identity FIRST so a join token can never overwrite a pinned node.
	if pinnedPub := s.getPinnedKey(nodeID); pinnedPub != nil {
		node := s.getOrLoadNode(ctx, nodeID)
		if !bytes.Equal(pinnedPub, presentedPub) || sigErr != nil {
			reason := fmt.Sprintf("node %s presented mismatched Ed25519 key (pinned=%s, got=%s)", nodeID, node.PubKeyFP, fp)
			if sigErr != nil {
				reason = fmt.Sprintf("node %s failed challenge signature verification: %v", nodeID, sigErr)
			}
			s.flagIdentityTampered(ctx, node, reason)
			return node, "node_identity_tampered", reason
		}

		// Valid reconnect with pinned key. Check binary SHA256 drift.
		if node.BinarySHA256 != "" && hello.BinarySHA256 != "" && hello.BinarySHA256 != node.BinarySHA256 {
			reason := fmt.Sprintf("node %s binary_sha256 changed (pinned=%s, got=%s)", node.ID, node.BinarySHA256, hello.BinarySHA256)
			node.Status = core.NodeStatusTampered
			node.RemoteAddr = remoteAddr
			node.UpdatedAt = now
			s.saveNode(ctx, node)
			s.emitCriticalIncident(ctx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+nodeID, reason, map[string]any{
				"old_binary_sha256": node.BinarySHA256,
				"new_binary_sha256": hello.BinarySHA256,
				"remote_addr":       remoteAddr,
			})
			if s.cfg.OnTamper != nil {
				s.cfg.OnTamper(ctx, node, reason)
			}
		} else if node.Status == core.NodeStatusOffline {
			node.Status = core.NodeStatusOnline
		}

		if hello.BinarySHA256 != "" && node.BinarySHA256 == "" {
			node.BinarySHA256 = hello.BinarySHA256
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
		if hello.CloudProvider != "" {
			node.CloudProvider = hello.CloudProvider
		}
		if hello.CloudInstanceID != "" {
			node.CloudInstanceID = hello.CloudInstanceID
		}
		node.RemoteAddr = remoteAddr
		node.LastHeartbeat = now
		node.UpdatedAt = now

		if s.cfg.Store != nil {
			if last, err := s.cfg.Store.GetLastSignedEvent(ctx, nodeID); err == nil && last != nil {
				node.LastSeq = last.Seq
				node.LastHash = last.Hash
			}
		}
		s.saveNode(ctx, node)
		return node, "", ""
	}

	// New node: must present a valid, unexpired, single-use join token and valid signature.
	if hello.JoinToken == "" {
		return core.NodeInfo{}, "unknown_node", "node is not enrolled and no join token was provided"
	}
	if sigErr != nil {
		return core.NodeInfo{}, "bad_signature", fmt.Sprintf("challenge signature verification failed: %v", sigErr)
	}
	tokName, ok := s.consumeJoinToken(hello.JoinToken, now)
	if !ok {
		return core.NodeInfo{}, "invalid_token", ErrInvalidToken.Error()
	}

	name := strings.TrimSpace(hello.NodeName)
	if name == "" {
		name = tokName
	}
	if name == "" {
		name = nodeID
	}

	node := core.NodeInfo{
		ID:              nodeID,
		Name:            name,
		PubKeyFP:        fp,
		Status:          core.NodeStatusOnline,
		LastHeartbeat:   now,
		BinarySHA256:    hello.BinarySHA256,
		RemoteAddr:      remoteAddr,
		CloudProvider:   hello.CloudProvider,
		CloudInstanceID: hello.CloudInstanceID,
		BootID:          hello.BootID,
		UptimeSec:       hello.UptimeSec,
		UpdatedAt:       now,
	}

	s.mu.Lock()
	s.pinnedKeys[nodeID] = append(ed25519.PublicKey(nil), presentedPub...)
	s.nodes[nodeID] = node
	s.mu.Unlock()

	if s.cfg.Store != nil {
		if err := s.cfg.Store.SetBaseline(ctx, pubkeyBaselinePrefix+nodeID, EncodePublicKey(presentedPub)); err != nil {
			s.log.Error("failed to persist pinned node pubkey", "node_id", nodeID, "err", err)
		}
		if err := s.cfg.Store.UpsertNode(ctx, &node); err != nil {
			s.log.Error("failed to persist enrolled node", "node_id", nodeID, "err", err)
		}
	}
	return node, "", ""
}

func (s *Server) consumeJoinToken(token string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jt, ok := s.tokens[token]
	if !ok || jt.used || now.After(jt.expiresAt) {
		return "", false
	}
	jt.used = true
	name := jt.name
	delete(s.tokens, token)
	return name, true
}

func (s *Server) flagIdentityTampered(ctx context.Context, node core.NodeInfo, reason string) {
	node.Status = core.NodeStatusTampered
	node.UpdatedAt = time.Now().UTC()
	s.saveNode(ctx, node)

	s.emitCriticalIncident(ctx, node, "NODE_IDENTITY_TAMPERED", "node_identity_tampered:"+node.ID, reason, map[string]any{
		"node_id":   node.ID,
		"pubkey_fp": node.PubKeyFP,
		"reason":    reason,
	})
	if s.cfg.OnTamper != nil {
		s.cfg.OnTamper(ctx, node, reason)
	}
}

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

func (s *Server) handleCommandAck(sess *nodeSession, env Envelope) {
	var resp core.CommandResponse
	if err := json.Unmarshal(env.Payload, &resp); err != nil {
		s.log.Warn("invalid command_ack payload", "node_id", sess.nodeID, "err", err)
		return
	}
	if resp.ID == "" {
		resp.ID = env.ID
	}

	s.mu.Lock()
	pending, ok := s.pending[resp.ID]
	if ok && pending.nodeID == sess.nodeID {
		delete(s.pending, resp.ID)
	} else {
		ok = false
	}
	s.mu.Unlock()

	if ok {
		select {
		case pending.ch <- resp:
		default:
		}
	}
}

func (s *Server) watchdogLoop(ctx context.Context) {
	ticker := time.NewTicker(s.cfg.WatchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.CheckHeartbeats(ctx, time.Now().UTC())
		}
	}
}

// CheckHeartbeats inspects all online nodes and marks any that exceeded HeartbeatTimeout
// as offline while emitting a SeverityCritical alert with the last 10 preserved event_chain entries.
func (s *Server) CheckHeartbeats(ctx context.Context, now time.Time) {
	nodes := s.ListNodes()
	for _, node := range nodes {
		if node.Status != core.NodeStatusOnline {
			continue
		}
		if now.Sub(node.LastHeartbeat) <= s.cfg.HeartbeatTimeout {
			continue
		}

		node.Status = core.NodeStatusOffline
		node.UpdatedAt = now
		s.saveNode(ctx, node)

		var tail []core.SignedEvent
		if s.cfg.Store != nil {
			afterSeq := int64(0)
			if node.LastSeq > maxDeadmanEvidenceCount {
				afterSeq = node.LastSeq - maxDeadmanEvidenceCount
			}
			if evs, err := s.cfg.Store.ListSignedEvents(ctx, node.ID, afterSeq, maxDeadmanEvidenceCount); err == nil {
				tail = evs
			}
		}

		summary := fmt.Sprintf("Dead-Man's heartbeat timeout: node %s (%s) silent for %s",
			node.Name, node.ID, now.Sub(node.LastHeartbeat).Round(time.Second))
		s.emitCriticalIncident(ctx, node, "NODE_HEARTBEAT_TIMEOUT", "heartbeat_timeout:"+node.ID, summary, map[string]any{
			"node_id":        node.ID,
			"last_heartbeat": node.LastHeartbeat,
			"timeout_sec":    int(s.cfg.HeartbeatTimeout.Seconds()),
			"last_events":    tail,
		})

		s.publishBus(core.BusEvent{
			Type:   "node_offline",
			NodeID: node.ID,
			Payload: map[string]any{
				"node_id":     node.ID,
				"name":        node.Name,
				"last_events": tail,
			},
			TS: now,
		})

		s.mu.Lock()
		stale := s.conns[node.ID]
		delete(s.conns, node.ID)
		s.mu.Unlock()
		if stale != nil {
			stale.close(websocket.StatusGoingAway, "heartbeat timeout")
		}
	}
}

func (s *Server) emitCriticalIncident(ctx context.Context, node core.NodeInfo, title, fingerprint, summary string, evidence any) {
	idRand, _ := GenerateToken(8)
	now := time.Now().UTC()
	evBytes, _ := json.Marshal(evidence)
	inc := &core.Incident{
		ID:                "inc-" + idRand,
		NodeID:            node.ID,
		Source:            "hub",
		Title:             title,
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		Summary:           summary,
		Evidence:          string(evBytes),
		CanResolve:        false,
		RecommendedAction: core.ActionCloudKill,
		RiskLevel:         "critical",
		Status:            core.IncidentStatusOpen,
		Fingerprint:       fingerprint,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if s.cfg.Store != nil {
		if err := s.cfg.Store.SaveIncident(ctx, inc); err != nil {
			s.log.Error("failed to save critical hub incident", "title", title, "node_id", node.ID, "err", err)
		}
	}

	s.publishBus(core.BusEvent{
		Type:       "incident_created",
		NodeID:     node.ID,
		IncidentID: inc.ID,
		Payload:    inc,
		TS:         now,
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

func (s *Server) unregisterSession(nodeID string, sess *nodeSession) {
	s.mu.Lock()
	if cur, ok := s.conns[nodeID]; ok && cur.id == sess.id {
		delete(s.conns, nodeID)
	}
	for id, p := range s.pending {
		if p.nodeID == nodeID {
			close(p.ch)
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
}

func (s *Server) getPinnedKey(nodeID string) ed25519.PublicKey {
	s.mu.RLock()
	pk, ok := s.pinnedKeys[nodeID]
	s.mu.RUnlock()
	if ok {
		return pk
	}
	if s.cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		b, err := s.cfg.Store.GetBaseline(ctx, pubkeyBaselinePrefix+nodeID)
		cancel()
		if err == nil && b != nil {
			if decoded, err := DecodePublicKey(b.ValueJSON); err == nil {
				s.mu.Lock()
				s.pinnedKeys[nodeID] = decoded
				s.mu.Unlock()
				return decoded
			}
		}
	}
	return nil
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
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.nodeLocks[nodeID]
	if !ok {
		l = &sync.Mutex{}
		s.nodeLocks[nodeID] = l
	}
	return l
}

func (s *Server) publishBus(ev core.BusEvent) {
	if s.cfg.Bus != nil {
		s.cfg.Bus.Publish(ev)
	}
}
