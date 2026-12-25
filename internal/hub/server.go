package hub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
)

const (
	defaultHeartbeatTimeout   = 60 * time.Second
	defaultWatchdogInterval   = 10 * time.Second
	defaultJoinTokenTTL       = 15 * time.Minute
	defaultCommandTimeout     = 30 * time.Second
	defaultProbeTimeout       = 10 * time.Second
	maxDeadmanEvidenceCount   = 10
	maxConcurrentHandshakes   = 256
	maxPerIPHandshakes        = 4
	handshakeReadTimeout      = 5 * time.Second
	heartbeatMaxSkew          = 2 * time.Minute
	maxConcurrentCloseWorkers = 32
	maxIPRateTrackers         = 4096
	defaultEventRateBurst     = 300.0
	defaultEventRatePerSec    = 100.0
	rateLimitErrorThrottle    = 25 * time.Millisecond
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
	// ErrDuplicateCommandID is returned when a caller dispatches a command whose ID is already in flight.
	ErrDuplicateCommandID = errors.New("duplicate in-flight command id")
)

// ServerConfig configures a witness Hub Server.
type ServerConfig struct {
	Store             core.Store
	Bus               core.EventBus
	Notifier          core.Notifier
	HubPrivKey        ed25519.PrivateKey
	LocalNodeName     string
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
	AllowInsecureWS   bool
	TrustedProxies    []string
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

type tokenBucket struct {
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	refillRate float64
	lastRefill time.Time
}

func newTokenBucket(capacity, refillPerSec float64, now time.Time) *tokenBucket {
	return &tokenBucket{
		tokens:     capacity,
		capacity:   capacity,
		refillRate: refillPerSec,
		lastRefill: now,
	}
}

func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.After(b.lastRefill) {
		elapsed := now.Sub(b.lastRefill).Seconds()
		b.tokens += elapsed * b.refillRate
		if b.tokens > b.capacity {
			b.tokens = b.capacity
		}
		b.lastRefill = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

type ipRateEntry struct {
	bucket   *tokenBucket
	lastSeen time.Time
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

	hbLimiter     *tokenBucket
	eventLimiter  *tokenBucket
	maydayLimiter *tokenBucket
	telemLimiter  *tokenBucket
	cmdAckLimiter *tokenBucket

	rlMu                   sync.Mutex
	rateLimitedExpectedSeq int64
	lastRateLimitErrAt     time.Time

	readyCh   chan struct{}
	readyErr  error
	readyOnce sync.Once
}

func newNodeSession(id, nonce string, conn *websocket.Conn, readCancel context.CancelFunc) *nodeSession {
	now := time.Now().UTC()
	return &nodeSession{
		id:            id,
		nonce:         nonce,
		conn:          conn,
		readCancel:    readCancel,
		hbLimiter:     newTokenBucket(16, 4, now),
		eventLimiter:  newTokenBucket(defaultEventRateBurst, defaultEventRatePerSec, now),
		maydayLimiter: newTokenBucket(20, 2, now),
		telemLimiter:  newTokenBucket(80, 16, now),
		cmdAckLimiter: newTokenBucket(64, 16, now),
		readyCh:       make(chan struct{}),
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
	expected  int
	received  map[int]struct{}
	failed    bool
	idSet     map[string]struct{}
	ids       []string
	findings  []core.VulnFinding
	updatedAt time.Time
}

type pendingCommand struct {
	nodeID string
	sessID string
	ch     chan core.CommandResponse
}

// Server implements the witness hub WebSocket server and core.HubDispatcher.
type Server struct {
	cfg            ServerConfig
	pubKey         ed25519.PublicKey
	privKey        ed25519.PrivateKey
	pubKeyFP       string
	log            *slog.Logger
	mux            *http.ServeMux
	trustedProxies []netip.Prefix

	mu                     sync.RWMutex
	closed                 bool
	startedAt              time.Time
	tlsFP                  string
	tlsLeafFP              string
	allowLoopbackProbe     bool
	notifyTimeout          time.Duration
	tokens                 map[string]*joinToken
	nodes                  map[string]core.NodeInfo
	pinnedKeys             map[string]ed25519.PublicKey
	conns                  map[string]*nodeSession
	activeConns            map[*websocket.Conn]struct{}
	pending                map[string]pendingCommand
	alertedBinaryMismatch  map[string]string
	identityAlertAt        map[string]time.Time
	spoofAlertAt           map[string]time.Time
	lastHeartbeatDBWrite   map[string]time.Time
	lastBootIDDBWrite      map[string]time.Time
	heartbeatDBInterval    time.Duration
	vulnChunkBatches       map[string]*vulnChunkBatch
	vulnSyncRunning        map[string]bool
	vulnSyncPending        map[string]bool
	vulnSyncFallback       map[string][]core.VulnFinding
	hbResolveRunning       map[string]bool
	hbResolvePending       map[string]bool
	ipHandshakes           map[string]int
	ipRateLimiters         map[string]*ipRateEntry
	watchdogCoalesceWindow time.Duration
	eventRateBurst         float64
	eventRatePerSec        float64

	nodeLocks    [256]sync.Mutex
	handshakeSem chan struct{}

	watchdogNotifyCh chan *core.Incident
	asyncAlertCh     chan func(context.Context)
	notifyStartOnce  sync.Once
	notifyCancel     context.CancelFunc

	startOnce sync.Once
	closeOnce sync.Once
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

var _ core.HubDispatcher = (*Server)(nil)
var _ interface {
	UnquarantineNode(ctx context.Context, nodeID string) error
} = (*Server)(nil)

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

	var trustedProxies []netip.Prefix
	for _, raw := range cfg.TrustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(entry); err == nil {
			trustedProxies = append(trustedProxies, pfx)
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			addr = addr.Unmap()
			trustedProxies = append(trustedProxies, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		cfg.Logger.Warn("ignoring invalid trusted_proxies entry in hub server config", "entry", entry)
	}

	s := &Server{
		cfg:                    cfg,
		pubKey:                 pub,
		privKey:                priv,
		pubKeyFP:               PubKeyFingerprint(pub),
		log:                    cfg.Logger,
		mux:                    http.NewServeMux(),
		trustedProxies:         trustedProxies,
		tlsFP:                  strings.TrimSpace(cfg.TLSFingerprint),
		tokens:                 make(map[string]*joinToken),
		nodes:                  make(map[string]core.NodeInfo),
		pinnedKeys:             make(map[string]ed25519.PublicKey),
		conns:                  make(map[string]*nodeSession),
		activeConns:            make(map[*websocket.Conn]struct{}),
		pending:                make(map[string]pendingCommand),
		alertedBinaryMismatch:  make(map[string]string),
		identityAlertAt:        make(map[string]time.Time),
		spoofAlertAt:           make(map[string]time.Time),
		lastHeartbeatDBWrite:   make(map[string]time.Time),
		lastBootIDDBWrite:      make(map[string]time.Time),
		heartbeatDBInterval:    heartbeatDBWriteInterval,
		vulnChunkBatches:       make(map[string]*vulnChunkBatch),
		vulnSyncRunning:        make(map[string]bool),
		vulnSyncPending:        make(map[string]bool),
		vulnSyncFallback:       make(map[string][]core.VulnFinding),
		hbResolveRunning:       make(map[string]bool),
		hbResolvePending:       make(map[string]bool),
		ipHandshakes:           make(map[string]int),
		ipRateLimiters:         make(map[string]*ipRateEntry),
		watchdogCoalesceWindow: defaultWatchdogCoalesceWindow,
		handshakeSem:           make(chan struct{}, maxConcurrentHandshakes),
		watchdogNotifyCh:       make(chan *core.Incident, maxWatchdogNotifyQueue),
		asyncAlertCh:           make(chan func(context.Context), maxAsyncAlertQueue),
	}

	// Hydrate previously known nodes and pinned public keys from persistent store.
	// Fail closed on store read errors so the Hub never starts with an empty
	// identity/quarantine cache and admits tampered or spoofed nodes.
	if cfg.Store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		storedNodes, err := cfg.Store.ListNodes(ctx)
		if err != nil {
			s.log.Error("failed to hydrate nodes from store on hub startup", "err", err)
			return nil, fmt.Errorf("hydrate nodes from store: %w", err)
		}
		for _, n := range storedNodes {
			s.nodes[n.ID] = n
		}
		baselines, err := cfg.Store.ListBaselines(ctx, pubkeyBaselinePrefix)
		if err != nil {
			s.log.Error("failed to hydrate pinned node public keys from store on hub startup", "err", err)
			return nil, fmt.Errorf("hydrate pinned node public keys from store: %w", err)
		}
		for _, b := range baselines {
			nodeID := strings.TrimPrefix(b.Key, pubkeyBaselinePrefix)
			pk, err := DecodePublicKey(b.ValueJSON)
			if err != nil {
				s.log.Error("corrupt pinned node pubkey baseline on hub startup; node will fail closed until repaired", "node_id", nodeID, "err", err)
				continue
			}
			s.pinnedKeys[nodeID] = pk
		}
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

// SetTLSLeafFingerprint records an explicit fallback leaf TLS SHA-256 fingerprint
// for channel binding when ServeTLS is used without an inspectable http.Server.TLSConfig.
func (s *Server) SetTLSLeafFingerprint(fp string) {
	s.mu.Lock()
	s.tlsLeafFP = strings.TrimSpace(fp)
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
	s.ensureNotifyWorkers()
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
		notifyCancel := s.notifyCancel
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
		if notifyCancel != nil {
			notifyCancel()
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

func extractRemoteIP(remoteAddr string) string {
	addr := strings.TrimSpace(remoteAddr)
	if addr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(addr, "[]")
}

func (s *Server) isTrustedProxyIP(ip string) bool {
	if len(s.trustedProxies) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range s.trustedProxies {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) resolveClientIP(r *http.Request) string {
	peerIP := extractRemoteIP(r.RemoteAddr)
	if !s.isTrustedProxyIP(peerIP) {
		return peerIP
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := extractRemoteIP(parts[i])
			if cand == "" || cand == "unknown" {
				continue
			}
			if _, err := netip.ParseAddr(cand); err != nil {
				continue
			}
			if !s.isTrustedProxyIP(cand) {
				return cand
			}
		}
	}
	if xri := extractRemoteIP(r.Header.Get("X-Real-IP")); xri != "" && xri != "unknown" {
		if _, err := netip.ParseAddr(xri); err == nil {
			return xri
		}
	}
	return peerIP
}

func (s *Server) allowHandshakeIPRate(remoteIP string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.ipRateLimiters[remoteIP]
	if !ok {
		if len(s.ipRateLimiters) >= maxIPRateTrackers {
			// Evict stale entries (>5m) or oldest entry to bound map memory.
			var oldestKey string
			var oldestTime time.Time
			for k, e := range s.ipRateLimiters {
				if now.Sub(e.lastSeen) > 5*time.Minute {
					delete(s.ipRateLimiters, k)
					continue
				}
				if oldestKey == "" || e.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.lastSeen
				}
			}
			if len(s.ipRateLimiters) >= maxIPRateTrackers && oldestKey != "" {
				delete(s.ipRateLimiters, oldestKey)
			}
		}
		entry = &ipRateEntry{
			bucket:   newTokenBucket(30, 10, now),
			lastSeen: now,
		}
		s.ipRateLimiters[remoteIP] = entry
	}
	entry.lastSeen = now
	return entry.bucket.allow(now)
}

func (s *Server) acquireIPHandshakeSlot(remoteIP string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ipHandshakes[remoteIP] >= maxPerIPHandshakes {
		return false
	}
	s.ipHandshakes[remoteIP]++
	return true
}

func (s *Server) releaseIPHandshakeSlot(remoteIP string) {
	s.mu.Lock()
	if n := s.ipHandshakes[remoteIP]; n <= 1 {
		delete(s.ipHandshakes, remoteIP)
	} else {
		s.ipHandshakes[remoteIP] = n - 1
	}
	s.mu.Unlock()
}

func (s *Server) serverTLSChannelBinding(r *http.Request) string {
	if r == nil || r.TLS == nil {
		return ""
	}
	if binding := tlsChannelBinding(r.TLS); binding != "" {
		return binding
	}
	if httpSrv, ok := r.Context().Value(http.ServerContextKey).(*http.Server); ok && httpSrv != nil && httpSrv.TLSConfig != nil {
		tc := httpSrv.TLSConfig
		if tc.GetCertificate != nil {
			if cert, err := tc.GetCertificate(&tls.ClientHelloInfo{ServerName: r.TLS.ServerName}); err == nil && cert != nil && len(cert.Certificate) > 0 {
				return CertSHA256FromDER(cert.Certificate[0])
			}
		}
		if len(tc.Certificates) > 0 {
			if r.TLS.ServerName != "" && len(tc.Certificates) > 1 {
				for i := range tc.Certificates {
					if len(tc.Certificates[i].Certificate) == 0 {
						continue
					}
					if leaf, err := x509.ParseCertificate(tc.Certificates[i].Certificate[0]); err == nil && leaf.VerifyHostname(r.TLS.ServerName) == nil {
						return CertSHA256FromDER(tc.Certificates[i].Certificate[0])
					}
				}
			}
			if len(tc.Certificates[0].Certificate) > 0 {
				return CertSHA256FromDER(tc.Certificates[0].Certificate[0])
			}
		}
	}
	s.mu.RLock()
	fp := s.tlsLeafFP
	s.mu.RUnlock()
	return fp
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

	// Enforce per-IP pre-auth rate limit and concurrency limit BEFORE global handshakeSem
	// so a single attacker IP cannot starve legitimate fleet nodes.
	remoteIP := s.resolveClientIP(r)
	if !s.allowHandshakeIPRate(remoteIP, time.Now().UTC()) {
		http.Error(w, "handshake rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	if !s.acquireIPHandshakeSlot(remoteIP) {
		http.Error(w, "too many concurrent handshakes from IP", http.StatusTooManyRequests)
		return
	}
	ipSlotReleased := false
	releaseIPSlot := func() {
		if !ipSlotReleased {
			ipSlotReleased = true
			s.releaseIPHandshakeSlot(remoteIP)
		}
	}
	defer releaseIPSlot()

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
			releaseIPSlot()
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
	tlsLeafFP := s.serverTLSChannelBinding(r)

	wsCtx, wsCancel := context.WithCancel(ctx)
	defer wsCancel()

	// Step 1: Send random single-use challenge nonce + hub identity.
	nonce, err := GenerateToken(32)
	if err != nil {
		return
	}
	sess := newNodeSession(sessID, nonce, conn, wsCancel)
	s.mu.RLock()
	evBurst := s.eventRateBurst
	evRate := s.eventRatePerSec
	s.mu.RUnlock()
	if evBurst > 0 || evRate > 0 {
		if evBurst <= 0 {
			evBurst = defaultEventRateBurst
		}
		if evRate <= 0 {
			evRate = defaultEventRatePerSec
		}
		sess.eventLimiter = newTokenBucket(evBurst, evRate, time.Now().UTC())
	}
	chEnv, err := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
		Nonce:              nonce,
		HubPubKey:          EncodePublicKey(s.pubKey),
		HubPubKeyFP:        s.pubKeyFP,
		TLSBindingRequired: tlsLeafFP != "",
		TLSBindingDisabled: tlsLeafFP == "",
	}, "")
	if err != nil {
		return
	}
	chWriteCtx, chWriteCancel := context.WithTimeout(wsCtx, handshakeReadTimeout)
	err = sess.send(chWriteCtx, chEnv)
	chWriteCancel()
	if err != nil {
		return
	}

	// Step 2: Receive and verify Hello handshake with tightened 5s pre-auth read timeout.
	hctx, hcancel := context.WithTimeout(wsCtx, handshakeReadTimeout)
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
	if !isValidNodeID(nodeID) {
		s.sendError(wsCtx, sess, "bad_node_id", "node_id must match ^[a-zA-Z0-9._-]{1,64}$")
		return
	}
	if s.isReservedNodeID(nodeID) {
		s.sendError(wsCtx, sess, "reserved_node_id", "node_id conflicts with reserved hub local identity")
		return
	}

	// Verify signature against presented key (binding active TLS leaf cert SHA-256 fingerprint).
	sigErr := VerifyBytes(presentedPub, canonicalHelloBytesWithTLS(hello, tlsLeafFP), helloEnv.Signature)

	// Step 3: Identity pinning & join-token enrollment.
	node, targetStatus, errCode, errMsg, postRelease := s.authenticateOrEnroll(wsCtx, nodeID, hello, presentedPub, sigErr, r.RemoteAddr, remoteIP)
	releaseHandshake()
	if postRelease != nil {
		postRelease()
	}
	if errCode != "" {
		s.sendError(wsCtx, sess, errCode, errMsg)
		return
	}

	sess.nodeID = nodeID
	sess.pubKey = presentedPub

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
	delete(s.lastBootIDDBWrite, nodeID)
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
	ackSig := SignBytes(s.privKey, canonicalHelloAckBytesWithTLS(ackPayload, tlsLeafFP))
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
		cur, found, loadErr := s.getOrLoadNode(dbCtx, nodeID)
		if loadErr != nil {
			s.log.Warn("failed to load node when promoting online status", "node_id", nodeID, "err", loadErr)
		} else if found && cur.Status == node.Status {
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
		s.scheduleHeartbeatTimeoutResolve(nodeID)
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
	remoteIP string,
) (core.NodeInfo, string, string, string, func()) {
	now := time.Now().UTC()
	fp := PubKeyFingerprint(presentedPub)

	dbCtx, dbCancel := context.WithTimeout(ctx, defaultIngestDBTimeout)
	defer dbCancel()

	// Fast-path unauthenticated spoof rejection BEFORE acquiring nodeLocks:
	// Check existing pinned identity without blocking the legitimate node's lock!
	pinnedPub, pinErr := s.getPinnedKey(dbCtx, nodeID)
	if pinErr != nil {
		s.log.Error("failed to verify pinned node identity", "node_id", nodeID, "err", pinErr)
		return core.NodeInfo{}, "", "store_error", "failed to verify node identity", nil
	}

	if pinnedPub != nil && (!bytes.Equal(pinnedPub, presentedPub) || sigErr != nil) {
		node, found, loadErr := s.getOrLoadNode(dbCtx, nodeID)
		if loadErr != nil {
			s.log.Warn("failed to load node during spoof rejection; rejecting fail-closed", "node_id", nodeID, "err", loadErr)
		}
		if loadErr != nil || !found {
			node = core.NodeInfo{
				ID:       nodeID,
				Name:     nodeID,
				PubKeyFP: PubKeyFingerprint(pinnedPub),
			}
		}
		reason := fmt.Sprintf("node %s presented mismatched Ed25519 key (pinned=%s, got=%s)", nodeID, node.PubKeyFP, fp)
		if sigErr != nil {
			reason = fmt.Sprintf("node %s failed challenge signature verification: %v", nodeID, sigErr)
		}
		s.log.Warn("rejected unauthenticated node identity spoof attempt",
			"node_id", nodeID, "pinned_fp", node.PubKeyFP, "got_fp", fp, "remote_addr", remoteAddr, "reason", reason)

		// Never acquire nodeLocks, never taint node.Status, never write DB incidents per spoof packet
		// (rate-limit per IP/node), and NEVER invoke OnTamper on unauthenticated spoof attempts.
		// Perform the rate-limited incident record + async notification AFTER handshakeSem is released.
		shouldRecord := s.shouldRecordSpoofAlert(remoteIP, nodeID, now)
		var postRelease func()
		if shouldRecord {
			evidence := map[string]any{
				"node_id":     node.ID,
				"pubkey_fp":   node.PubKeyFP,
				"got_fp":      fp,
				"remote_addr": remoteAddr,
				"reason":      reason,
			}
			postRelease = func() {
				incCtx, incCancel := context.WithTimeout(context.Background(), defaultIngestDBTimeout)
				createdInc := s.saveHubIncidentLocked(incCtx, node,
					"NODE_IDENTITY_SPOOF_ATTEMPT", "node_identity_spoof:"+node.ID, reason,
					core.SeverityWarn, core.VerdictAttack, core.ActionNone, "low",
					evidence,
				)
				incCancel()
				if createdInc != nil {
					s.publishBus(core.BusEvent{
						Type:       "incident_created",
						NodeID:     createdInc.NodeID,
						IncidentID: createdInc.ID,
						Payload:    *createdInc,
						TS:         createdInc.CreatedAt,
					})
					if s.cfg.Notifier != nil {
						incCopy := createdInc
						s.enqueueAsyncAlert(func(nCtx context.Context) {
							if err := s.cfg.Notifier.NotifyIncident(nCtx, incCopy); err != nil {
								s.log.Warn("notifier failed for spoof audit incident", "incident_id", incCopy.ID, "err", err)
							}
						})
					}
				}
			}
		}
		return node, "", "node_identity_tampered", reason, postRelease
	}

	lock := s.getNodeLock(nodeID)
	lock.Lock()

	// Re-check pinned identity under nodeLock so concurrent enrollment races fail closed.
	pinnedPub, pinErr = s.getPinnedKey(dbCtx, nodeID)
	if pinErr != nil {
		lock.Unlock()
		s.log.Error("failed to verify pinned node identity", "node_id", nodeID, "err", pinErr)
		return core.NodeInfo{}, "", "store_error", "failed to verify node identity", nil
	}

	if pinnedPub != nil {
		node, found, loadErr := s.getOrLoadNode(dbCtx, nodeID)
		if loadErr != nil {
			lock.Unlock()
			s.log.Error("failed to load node record during handshake", "node_id", nodeID, "err", loadErr)
			return core.NodeInfo{}, "", "store_error", "failed to load node record", nil
		}
		if !found {
			node = core.NodeInfo{
				ID:       nodeID,
				Name:     nodeID,
				PubKeyFP: PubKeyFingerprint(pinnedPub),
				Status:   core.NodeStatusOffline,
			}
		}
		if !bytes.Equal(pinnedPub, presentedPub) || sigErr != nil {
			lock.Unlock()
			reason := fmt.Sprintf("node %s presented mismatched Ed25519 key (pinned=%s, got=%s)", nodeID, node.PubKeyFP, fp)
			if sigErr != nil {
				reason = fmt.Sprintf("node %s failed challenge signature verification: %v", nodeID, sigErr)
			}
			return node, "", "node_identity_tampered", reason, nil
		}

		// Valid reconnect with pinned key. Check binary SHA256 drift (including empty omission
		// and PendingBinarySHA256 rolling-upgrade promotion).
		prevStatus := node.Status
		binaryMismatch, binaryTamperReason, notifyBinaryTamper, checkErr := s.checkBinarySHA256Mode(dbCtx, &node, hello.BinarySHA256, true)
		if checkErr != nil {
			lock.Unlock()
			s.log.Error("failed to verify node integrity state during handshake", "node_id", nodeID, "err", checkErr)
			return core.NodeInfo{}, "", "store_error", "failed to verify node integrity state", nil
		}
		targetStatus := node.Status

		// On rejected tampered reconnects (binary mismatch or already quarantined):
		// NEVER overwrite persisted node metadata (RemoteAddr, LastHeartbeat, BootID, UptimeSec).
		// Persist ONLY the newly latched NodeStatusTampered transition (if prevStatus wasn't already tampered).
		if binaryMismatch || targetStatus == core.NodeStatusTampered {
			s.refreshCloudBindingFromStore(dbCtx, &node)
			if node.Status != prevStatus {
				node.UpdatedAt = now
				s.saveNode(dbCtx, node)
			}

			var createdInc *core.Incident
			if binaryMismatch {
				createdInc = s.saveCriticalIncidentLocked(dbCtx, node, "BINARY_SHA256_CHANGED", "binary_sha256:"+nodeID, binaryTamperReason, map[string]any{
					"old_binary_sha256": node.BinarySHA256,
					"new_binary_sha256": hello.BinarySHA256,
					"remote_addr":       remoteAddr,
				})
			}
			lock.Unlock()

			var postRelease func()
			if createdInc != nil || (notifyBinaryTamper && s.cfg.OnTamper != nil) {
				incCopy := createdInc
				nodeCopy := node
				reasonCopy := binaryTamperReason
				fireTamper := notifyBinaryTamper && s.cfg.OnTamper != nil
				postRelease = func() {
					s.dispatchCriticalIncident(ctx, incCopy)
					if fireTamper {
						s.cfg.OnTamper(ctx, nodeCopy, reasonCopy)
					}
				}
			}
			if binaryMismatch {
				// Quarantine binary-tampered nodes: reject and close the session instead of admitting into s.conns.
				return node, "", "binary_tampered", binaryTamperReason, postRelease
			}
			// Quarantine nodes still in tampered state (e.g. unresolved log_tampering or
			// node_identity_tampered) even if the binary hash matches.
			return node, "", "node_tampered", fmt.Sprintf("node %s is quarantined in tampered state", nodeID), postRelease
		}

		// Never trust or store node self-reported CloudProvider/CloudInstanceID (confused-deputy prevention).
		// Preserve any Hub-operator-assigned values (refreshing from Store if updated out-of-band)
		// and honor any out-of-band quarantine recorded in Store.
		if s.cfg.Store != nil {
			stored, err := s.cfg.Store.GetNode(dbCtx, nodeID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				lock.Unlock()
				s.log.Error("failed to refresh node record from store during handshake", "node_id", nodeID, "err", err)
				return core.NodeInfo{}, "", "store_error", "failed to load node record", nil
			}
			if err == nil && stored != nil {
				if stored.Status == core.NodeStatusTampered {
					node.Status = core.NodeStatusTampered
					s.mu.Lock()
					s.nodes[nodeID] = *stored
					s.mu.Unlock()
					lock.Unlock()
					return *stored, "", "node_tampered", fmt.Sprintf("node %s is quarantined in tampered state", nodeID), nil
				}
				node.CloudProvider = stored.CloudProvider
				node.CloudInstanceID = stored.CloudInstanceID
			}
		}

		// Load authoritative event chain head from store BEFORE mutating or saving node state.
		// Fail closed on any non-ErrNotFound store error so we never send stale/zero LastSeq/LastHash
		// in MsgHelloAck and cause the node to reset chain_state.json into permanent LOG_TAMPERING.
		if s.cfg.Store != nil {
			last, err := s.cfg.Store.GetLastSignedEvent(dbCtx, nodeID)
			if err != nil && !errors.Is(err, core.ErrNotFound) {
				lock.Unlock()
				s.log.Error("failed to load last signed event during handshake", "node_id", nodeID, "err", err)
				return core.NodeInfo{}, "", "store_error", "failed to load event chain head", nil
			}
			if err == nil && last != nil {
				node.LastSeq = last.Seq
				node.LastHash = last.Hash
			}
		}

		if targetStatus == core.NodeStatusOnline && prevStatus != core.NodeStatusOnline {
			// Defer transitioning node.Status to online until MsgHelloAck is sent and s.conns is published.
			node.Status = prevStatus
		}

		if hello.BootID != "" {
			node.BootID = hello.BootID
		}
		if hello.UptimeSec > 0 {
			node.UptimeSec = hello.UptimeSec
		}
		// Keep node.Name Hub-owned after enrollment (never overwrite from hello.NodeName).
		if node.Name == "" {
			node.Name = nodeID
		}
		if strings.TrimSpace(hello.CloudProvider) != "" || strings.TrimSpace(hello.CloudInstanceID) != "" {
			s.log.Warn("ignoring self-reported cloud identity from reconnecting node; cloud bindings must be hub-operator-assigned",
				"node_id", nodeID, "attempted_provider", strings.TrimSpace(hello.CloudProvider),
				"attempted_instance_id", strings.TrimSpace(hello.CloudInstanceID), "remote_addr", remoteAddr)
		}
		node.RemoteAddr = remoteAddr
		node.LastHeartbeat = now
		node.UpdatedAt = now

		s.saveNode(dbCtx, node)
		lock.Unlock()

		return node, targetStatus, "", "", nil
	}

	defer lock.Unlock()

	// New node: must present a valid, unexpired, single-use join token and valid signature.
	if hello.JoinToken == "" {
		return core.NodeInfo{}, "", "unknown_node", "node is not enrolled and no join token was provided", nil
	}
	if sigErr != nil {
		return core.NodeInfo{}, "", "bad_signature", fmt.Sprintf("challenge signature verification failed: %v", sigErr), nil
	}
	binSHA := strings.ToLower(strings.TrimSpace(hello.BinarySHA256))
	if binSHA != "" && !isValidSHA256Hex(binSHA) {
		return core.NodeInfo{}, "", "bad_binary_sha256", "binary_sha256 must be a 64-character hex SHA-256 digest", nil
	}

	// Reserve join token without permanently consuming it until persistent DB writes succeed.
	tokName, ok := s.reserveJoinToken(hello.JoinToken, nodeID, now)
	if !ok {
		return core.NodeInfo{}, "", "invalid_token", ErrInvalidToken.Error(), nil
	}

	name := tokName
	if name == "" {
		name = strings.TrimSpace(hello.NodeName)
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
		BinarySHA256:  binSHA,
		RemoteAddr:    remoteAddr,
		BootID:        hello.BootID,
		UptimeSec:     hello.UptimeSec,
		UpdatedAt:     now,
	}

	// Persist pinned public key and node record BEFORE committing RAM state or consuming token.
	// Fail CLOSED on store errors so enrollment never succeeds in RAM-only mode.
	if s.cfg.Store != nil {
		if err := s.cfg.Store.SetBaseline(dbCtx, pubkeyBaselinePrefix+nodeID, EncodePublicKey(presentedPub)); err != nil {
			s.releaseJoinToken(hello.JoinToken)
			s.log.Error("failed to persist pinned node pubkey; aborting enrollment", "node_id", nodeID, "err", err)
			return core.NodeInfo{}, "", "store_error", "failed to persist node identity", nil
		}
		if err := s.cfg.Store.UpsertNode(dbCtx, &node); err != nil {
			_ = s.cfg.Store.DeleteBaseline(dbCtx, pubkeyBaselinePrefix+nodeID)
			s.releaseJoinToken(hello.JoinToken)
			s.log.Error("failed to persist enrolled node; aborting enrollment", "node_id", nodeID, "err", err)
			return core.NodeInfo{}, "", "store_error", "failed to persist enrolled node", nil
		}
	}

	s.commitJoinToken(hello.JoinToken)
	s.mu.Lock()
	s.pinnedKeys[nodeID] = append(ed25519.PublicKey(nil), presentedPub...)
	s.nodes[nodeID] = node
	delete(s.alertedBinaryMismatch, nodeID)
	delete(s.identityAlertAt, nodeID)
	s.mu.Unlock()

	return node, core.NodeStatusOnline, "", "", nil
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
