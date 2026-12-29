// Package web implements vigil's embedded HTTP REST API, SSE event stream,
// and self-contained Vercel/Geist-styled web dashboard.
package web

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

//go:embed all:static
var staticFS embed.FS

const (
	authCookieName                 = "vigil_token"
	maskedSecretDisplay            = "••••••••"
	defaultSSEKeepalive            = 15 * time.Second
	defaultSSEWriteDeadline        = 15 * time.Second
	defaultMaxSSEClients           = 64
	defaultMaxSSEClientsPerIP      = 8
	maxRequestBodyBytes            = 1 << 20 // 1 MiB
	defaultHealthPingCacheTTL      = 2 * time.Second
	defaultMetricsCacheTTL         = 5 * time.Second
	defaultMetricsPublicRatePerMin = 12
	defaultMetricsPublicBurst      = 5
	defaultMetricsPublicMaxEntries = 4096
	defaultMaxConcurrentAnalyzes   = 2
	defaultAnalyzeRatePerMin       = 10
	defaultAnalyzeBurst            = 4
	defaultMaxConcurrentPatchPlans = 2
	defaultPatchPlanRatePerMin     = 10
	defaultPatchPlanBurst          = 4
)

var cryptoRandRead = rand.Read

type metricsFlight struct {
	done chan struct{}
	body []byte
}

// Deps supplies all optional and required subsystems wired into the web server.
type Deps struct {
	Config              *config.Config
	ConfigMu            *sync.RWMutex
	BuildVersion        string
	OnConfigUpdate      func(cfg *config.Config) error
	UpdateConfigFn      func(mut func(cur config.Config) (config.Config, error)) (config.Config, error)
	Store               core.Store
	EventBus            core.EventBus
	AgentEngine         core.AgentEngine
	HubDispatcher       core.HubDispatcher
	HubFingerprint      string
	CloudController     core.CloudController
	CloudForNodeFn      func(node core.NodeInfo) core.CloudController
	OnNodeCloudBinding  func(nodeID, provider, instanceID string)
	LLMStatusFn         func(ctx context.Context) core.ProviderStatus
	TestLLMFn           func(ctx context.Context) error
	SurvivalFn          func(ctx context.Context) core.SurvivalMetrics
	PortsFn             func(ctx context.Context) []core.PortExposure
	ServicesFn          func(ctx context.Context) []core.ServiceStatus
	CronFn              func(ctx context.Context) []core.CronJob
	ScanFn              func(ctx context.Context) error
	ScanNodeFn          func(ctx context.Context, nodeID string) error
	VulnScanFn          func(ctx context.Context) ([]core.VulnFinding, error)
	VulnScanNodeFn      func(ctx context.Context, nodeID string) ([]core.VulnFinding, error)
	PlanVulnPatchFn     func(ctx context.Context, vulnID string) (*core.VulnPatchPlan, error)
	ApplyVulnPatchFn    func(ctx context.Context, vulnID string) (*core.VulnPatchResult, error)
	UndoFn              func(ctx context.Context, actionID string) error
	ConfirmFn           func(ctx context.Context, actionID string) error
	DisableServiceFn    func(ctx context.Context, nodeID, service string) error
	RestoreServiceFn    func(ctx context.Context, nodeID, service string) error
	WorkWindowFn        func(duration time.Duration) (core.DeployPhase, time.Time)
	DeployPhaseFn       func() (core.DeployPhase, time.Time)
	SetAutonomousModeFn func(ctx context.Context, enabled bool) error
	SetAIModeFn         func(ctx context.Context, mode string) (string, error)
	AnalyzeIncidentFn   func(ctx context.Context, incidentID string) (*core.Incident, error)
	UpdateStatusFn      func() (current, latest string, available bool)
	RedactorFn          func(s string) string
}

// Server serves the vigil REST API, SSE stream, and embedded dashboard UI.
type Server struct {
	deps        Deps
	cfgMu       *sync.RWMutex
	cfgUpdateMu sync.Mutex
	authToken   string
	handler     http.Handler
	staticSub   fs.FS

	localPaused          atomic.Bool
	keepaliveEvery       time.Duration
	sseWriteTimeout      time.Duration
	maxSSEClients        int
	maxSSEClientsPerIP   int
	sseClients           atomic.Int32
	sseIPMu              sync.Mutex
	sseClientsByIP       map[string]int
	loginLimiter         *loginRateLimiter
	metricsPublicLimiter *metricsRateLimiter
	sessions             *sessionStore
	resolvingIncidents   sync.Map
	analyzingIncidents   sync.Map
	analyzeSem           chan struct{}
	analyzeLimiter       *metricsRateLimiter
	planningVulns        sync.Map
	patchPlanSem         chan struct{}
	patchPlanLimiter     *metricsRateLimiter
	vulnLocks            keyedLocker

	healthPingMu  sync.Mutex
	healthPingAt  time.Time
	healthPingOK  bool
	healthPingTTL time.Duration

	metricsCacheMu     sync.Mutex
	metricsCacheAt     time.Time
	metricsCacheBody   []byte
	metricsCacheTTL    time.Duration
	metricsCacheFlight *metricsFlight

	workMu    sync.RWMutex
	workPhase core.DeployPhase
	workUntil time.Time

	stopCh   chan struct{}
	stopOnce sync.Once
}

// New constructs a Server ready to mount on an http.Server via Handler().
// If Config.Web.AuthToken is empty, a cryptographically random ephemeral token
// is generated so unauthenticated access is always denied.
func New(deps Deps) *Server {
	cfgMu := deps.ConfigMu
	if cfgMu == nil {
		cfgMu = &sync.RWMutex{}
	}
	if deps.Config == nil {
		deps.Config = config.DefaultConfig()
	}

	token := strings.TrimSpace(deps.Config.Web.AuthToken)
	if token == "" {
		var b [24]byte
		if _, err := cryptoRandRead(b[:]); err != nil {
			panic(fmt.Sprintf("web: crypto/rand failed generating ephemeral auth token: %v", err))
		}
		token = hex.EncodeToString(b[:])
	}

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(fmt.Sprintf("web: embed static fs: %v", err))
	}

	s := &Server{
		deps:                 deps,
		cfgMu:                cfgMu,
		authToken:            token,
		staticSub:            sub,
		keepaliveEvery:       defaultSSEKeepalive,
		sseWriteTimeout:      defaultSSEWriteDeadline,
		maxSSEClients:        defaultMaxSSEClients,
		maxSSEClientsPerIP:   defaultMaxSSEClientsPerIP,
		sseClientsByIP:       make(map[string]int),
		loginLimiter:         newLoginRateLimiter(loginRateLimitMax, loginRateLimitWindow, loginRateLimitMaxEntries),
		metricsPublicLimiter: newMetricsRateLimiter(defaultMetricsPublicRatePerMin, defaultMetricsPublicBurst, defaultMetricsPublicMaxEntries),
		analyzeSem:           make(chan struct{}, defaultMaxConcurrentAnalyzes),
		analyzeLimiter:       newMetricsRateLimiter(defaultAnalyzeRatePerMin, defaultAnalyzeBurst, 1),
		patchPlanSem:         make(chan struct{}, defaultMaxConcurrentPatchPlans),
		patchPlanLimiter:     newMetricsRateLimiter(defaultPatchPlanRatePerMin, defaultPatchPlanBurst, 1),
		sessions:             newSessionStore(maxWebSessions, webSessionTTL, token),
		healthPingTTL:        defaultHealthPingCacheTTL,
		metricsCacheTTL:      defaultMetricsCacheTTL,
		workPhase:            core.DeployNormal,
		stopCh:               make(chan struct{}),
	}
	s.handler = s.buildHandler()
	return s
}

// Close signals active SSE streams to terminate immediately so http.Server.Shutdown
// does not block until its deadline. Safe to call multiple times.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
		if s.sessions != nil {
			s.sessions.cancelAll()
		}
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

// Handler returns the root http.Handler with security headers and auth enforcement.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// AuthToken returns the active bearer/cookie authentication token.
func (s *Server) AuthToken() string {
	return s.authToken
}

// TLSConfigured reports whether both Web TLS certificate and key paths are set.
func (s *Server) TLSConfigured() (certPath, keyPath string, ok bool) {
	cfg := s.snapshotConfig()
	cert := strings.TrimSpace(cfg.Web.TLSCertPath)
	key := strings.TrimSpace(cfg.Web.TLSKeyPath)
	return cert, key, cert != "" && key != ""
}

type httpServerLogWriter struct {
	logger *slog.Logger
}

func (w httpServerLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg == "" {
		return len(p), nil
	}
	l := w.logger
	if l == nil {
		l = slog.Default()
	}
	if strings.Contains(msg, "http: TLS handshake error") {
		l.Debug("http server tls handshake error", "msg", msg)
	} else {
		l.Warn("http server error", "msg", msg)
	}
	return len(p), nil
}

func newHTTPServerErrorLogger(logger *slog.Logger) *log.Logger {
	return log.New(httpServerLogWriter{logger: logger}, "", 0)
}

// ListenAndServeWithTLS serves httpSrv using TLS when cfg.Web.TLSCertPath and
// cfg.Web.TLSKeyPath are both configured, otherwise plain HTTP.
func (s *Server) ListenAndServeWithTLS(httpSrv *http.Server) error {
	if httpSrv == nil {
		return fmt.Errorf("web: nil http.Server")
	}
	if httpSrv.Handler == nil {
		httpSrv.Handler = s.Handler()
	}
	if httpSrv.ErrorLog == nil {
		httpSrv.ErrorLog = newHTTPServerErrorLogger(slog.Default())
	}
	if cert, key, ok := s.TLSConfigured(); ok {
		return httpSrv.ListenAndServeTLS(cert, key)
	}
	return httpSrv.ListenAndServe()
}

func (s *Server) newHTTPServer(addr string) *http.Server {
	if strings.TrimSpace(addr) == "" {
		addr = s.snapshotConfig().Web.Listen
	}
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// WriteTimeout is intentionally 0 so long-lived SSE streams are not terminated;
		// per-request write deadlines are enforced by withWriteDeadline and per-event in SSE.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       newHTTPServerErrorLogger(slog.Default()),
	}
}

// ListenAndServe starts a hardened HTTP/HTTPS server bound to addr using
// cfg.Web.TLSCertPath/TLSKeyPath when configured.
func (s *Server) ListenAndServe(addr string) error {
	return s.ListenAndServeWithTLS(s.newHTTPServer(addr))
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated routes.
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	// Prometheus metrics endpoint (auth enforced unless web.metrics_public is true).
	mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Authenticated REST API routes.
	mux.HandleFunc("GET /api/overview", s.requireAuth(s.handleOverview))
	mux.HandleFunc("GET /api/metrics/history", s.requireAuth(s.handleMetricsHistory))
	mux.HandleFunc("GET /api/ports", s.requireAuth(s.handlePorts))
	mux.HandleFunc("GET /api/services", s.requireAuth(s.handleServices))
	mux.HandleFunc("GET /api/cron", s.requireAuth(s.handleListCronJobs))

	mux.HandleFunc("GET /api/incidents", s.requireAuth(s.handleListIncidents))
	mux.HandleFunc("GET /api/incidents/{id}", s.requireAuth(s.handleGetIncident))
	mux.HandleFunc("POST /api/incidents/{id}/analyze", s.requireAuth(s.handleAnalyzeIncident))
	mux.HandleFunc("POST /api/incidents/{id}/resolve", s.requireAuth(s.handleResolveIncident))
	mux.HandleFunc("POST /api/incidents/{id}/trust", s.requireAuth(s.handleTrustIncident))
	mux.HandleFunc("POST /api/incidents/{id}/mute", s.requireAuth(s.handleMuteIncident))
	mux.HandleFunc("GET /api/incidents/{id}/export", s.requireAuth(s.handleExportIncident))

	mux.HandleFunc("GET /api/vulns", s.requireAuth(s.handleListVulns))
	mux.HandleFunc("POST /api/vulns/scan", s.requireAuth(s.handleVulnScan))
	mux.HandleFunc("POST /api/vulns/{id}/quarantine", s.requireAuth(s.handleQuarantineVuln))
	mux.HandleFunc("POST /api/vulns/{id}/restore", s.requireAuth(s.handleRestoreVuln))
	mux.HandleFunc("POST /api/vulns/{id}/accept", s.requireAuth(s.handleAcceptVuln))
	mux.HandleFunc("POST /api/vulns/{id}/patch-plan", s.requireAuth(s.handlePlanVulnPatch))
	mux.HandleFunc("POST /api/vulns/{id}/patch", s.requireAuth(s.handleApplyVulnPatch))

	mux.HandleFunc("GET /api/nodes", s.requireAuth(s.handleListNodes))
	mux.HandleFunc("POST /api/nodes/token", s.requireAuth(s.handleCreateNodeToken))
	mux.HandleFunc("POST /api/nodes/{id}/cloud", s.requireAuth(s.handleNodeCloudAction))
	mux.HandleFunc("PUT /api/nodes/{id}/cloud", s.requireAuth(s.handleSetNodeCloudBinding))
	mux.HandleFunc("POST /api/nodes/{id}/repin", s.requireAuth(s.handleNodeRePin))
	mux.HandleFunc("POST /api/nodes/{id}/unquarantine", s.requireAuth(s.handleNodeUnquarantine))

	mux.HandleFunc("GET /api/graph", s.requireAuth(s.handleGraphOverview))
	mux.HandleFunc("GET /api/graph/{id}", s.requireAuth(s.handleGraphNode))

	mux.HandleFunc("GET /api/trust", s.requireAuth(s.handleListTrust))
	mux.HandleFunc("POST /api/trust", s.requireAuth(s.handleCreateTrust))
	mux.HandleFunc("DELETE /api/trust/{id}", s.requireAuth(s.handleDeleteTrust))

	mux.HandleFunc("GET /api/providers", s.requireAuth(s.handleGetProviders))
	mux.HandleFunc("PUT /api/providers", s.requireAuth(s.handleUpdateProviders))
	mux.HandleFunc("POST /api/providers/test", s.requireAuth(s.handleTestProvider))

	mux.HandleFunc("GET /api/audit", s.requireAuth(s.handleListAudit))
	mux.HandleFunc("GET /api/audit/metadata", s.requireAuth(s.handleAuditMetadata))
	mux.HandleFunc("POST /api/audit/{id}/undo", s.requireAuth(s.handleUndoAudit))
	mux.HandleFunc("POST /api/audit/{id}/confirm", s.requireAuth(s.handleConfirmAudit))

	mux.HandleFunc("POST /api/hunt", s.requireAuth(s.handleHunt))
	mux.HandleFunc("POST /api/clean", s.requireAuth(s.handleClean))
	mux.HandleFunc("POST /api/scan", s.requireAuth(s.handleScan))
	mux.HandleFunc("POST /api/work", s.requireAuth(s.handleWorkWindow))
	mux.HandleFunc("POST /api/ask", s.requireAuth(s.handleAsk))

	mux.HandleFunc("GET /api/killswitch", s.requireAuth(s.handleGetKillSwitch))
	mux.HandleFunc("POST /api/killswitch", s.requireAuth(s.handleSetKillSwitch))
	mux.HandleFunc("GET /api/autonomy", s.requireAuth(s.handleGetAutonomy))
	mux.HandleFunc("POST /api/autonomy", s.requireAuth(s.handleSetAutonomy))
	mux.HandleFunc("GET /api/ai-mode", s.requireAuth(s.handleGetAIMode))
	mux.HandleFunc("POST /api/ai-mode", s.requireAuth(s.handleSetAIMode))

	// SSE real-time stream.
	mux.HandleFunc("GET /api/stream", s.requireAuth(s.handleStream))

	// Reject unknown /api/* cleanly with JSON 404 (protected by auth).
	mux.HandleFunc("/api/", s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "api endpoint not found")
	}))

	// Embedded static files (CSS/JS/SVG) for login UI and dashboard.
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(s.staticSub)))
	mux.Handle("GET /static/", fileServer)

	// Root SPA handler (registered without method to avoid ServeMux conflict with /api/).
	mux.HandleFunc("/", s.handleIndex)

	return s.withWriteDeadline(s.withSecurityHeaders(mux))
}

func (s *Server) isPaused() bool {
	if s.deps.AgentEngine != nil {
		return s.deps.AgentEngine.IsPaused()
	}
	return s.localPaused.Load()
}

func (s *Server) currentDeployPhase() (core.DeployPhase, time.Time) {
	if s.deps.DeployPhaseFn != nil {
		phase, until := s.deps.DeployPhaseFn()
		if phase == "" {
			phase = core.DeployNormal
		}
		return phase, until
	}
	s.workMu.RLock()
	defer s.workMu.RUnlock()
	if s.workPhase != "" && s.workPhase != core.DeployNormal && (s.workUntil.IsZero() || time.Now().Before(s.workUntil)) {
		return s.workPhase, s.workUntil
	}
	return core.DeployNormal, time.Time{}
}

func (s *Server) publish(evType, nodeID, incidentID string, payload any) {
	if s.deps.EventBus == nil {
		return
	}
	s.deps.EventBus.Publish(core.BusEvent{
		Type:       evType,
		NodeID:     nodeID,
		IncidentID: incidentID,
		Payload:    payload,
		TS:         time.Now().UTC(),
	})
}

func (s *Server) snapshotConfig() config.Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return *s.deps.Config
}

func (s *Server) localNodeID() string {
	cfg := s.snapshotConfig()
	if name := strings.TrimSpace(cfg.NodeName); name != "" {
		return name
	}
	return "local"
}

// updateConfigAtomic serializes read -> mut -> OnConfigUpdate -> commit so concurrent
// settings saves never interleave, deadlock against OnConfigUpdate, or clobber
// external concurrent writes when persistence fails.
func (s *Server) updateConfigAtomic(mut func(cur config.Config) (config.Config, error)) (config.Config, error) {
	if s.deps.UpdateConfigFn != nil {
		return s.deps.UpdateConfigFn(mut)
	}
	s.cfgUpdateMu.Lock()
	defer s.cfgUpdateMu.Unlock()

	var prev config.Config
	s.cfgMu.RLock()
	if s.deps.Config != nil {
		prev = *s.deps.Config
	}
	s.cfgMu.RUnlock()

	next, err := mut(prev)
	if err != nil {
		return prev, err
	}
	if s.deps.OnConfigUpdate != nil {
		cfgCopy := next
		if err := s.deps.OnConfigUpdate(&cfgCopy); err != nil {
			return prev, err
		}
		next = cfgCopy
	}
	s.cfgMu.Lock()
	if s.deps.Config != nil {
		*s.deps.Config = next
	}
	s.cfgMu.Unlock()
	return next, nil
}
