// Package web implements vigil's embedded HTTP REST API, SSE event stream,
// and self-contained Vercel/Geist-styled web dashboard.
package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

//go:embed static/*
var staticFS embed.FS

const (
	authCookieName       = "vigil_token"
	maskedSecretDisplay  = "••••••••"
	defaultSSEKeepalive  = 15 * time.Second
	maxRequestBodyBytes  = 1 << 20 // 1 MiB
)

// Deps supplies all optional and required subsystems wired into the web server.
type Deps struct {
	Config           *config.Config
	ConfigMu         *sync.RWMutex
	OnConfigUpdate   func(cfg *config.Config) error
	Store            core.Store
	EventBus         core.EventBus
	AgentEngine      core.AgentEngine
	HubDispatcher    core.HubDispatcher
	HubFingerprint   string
	CloudController  core.CloudController
	CloudForNodeFn   func(node core.NodeInfo) core.CloudController
	LLMStatusFn      func(ctx context.Context) core.ProviderStatus
	TestLLMFn        func(ctx context.Context) error
	SurvivalFn       func(ctx context.Context) core.SurvivalMetrics
	PortsFn          func(ctx context.Context) []core.PortExposure
	ServicesFn       func(ctx context.Context) []core.ServiceStatus
	ScanFn           func(ctx context.Context) error
	VulnScanFn       func(ctx context.Context) ([]core.VulnFinding, error)
	UndoFn           func(ctx context.Context, actionID string) error
	ConfirmFn        func(ctx context.Context, actionID string) error
	DisableServiceFn func(ctx context.Context, nodeID, service string) error
	RestoreServiceFn func(ctx context.Context, nodeID, service string) error
	WorkWindowFn     func(duration time.Duration) (core.DeployPhase, time.Time)
	DeployPhaseFn    func() (core.DeployPhase, time.Time)
	RedactorFn       func(s string) string
}

// Server serves the vigil REST API, SSE stream, and embedded dashboard UI.
type Server struct {
	deps      Deps
	cfgMu     *sync.RWMutex
	authToken string
	handler   http.Handler
	staticSub fs.FS

	localPaused    atomic.Bool
	keepaliveEvery time.Duration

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
		if _, err := rand.Read(b[:]); err == nil {
			token = hex.EncodeToString(b[:])
		} else {
			token = fmt.Sprintf("ephemeral-%d", time.Now().UnixNano())
		}
	}

	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(fmt.Sprintf("web: embed static fs: %v", err))
	}

	s := &Server{
		deps:           deps,
		cfgMu:          cfgMu,
		authToken:      token,
		staticSub:      sub,
		keepaliveEvery: defaultSSEKeepalive,
		workPhase:      core.DeployNormal,
		stopCh:         make(chan struct{}),
	}
	s.handler = s.buildHandler()
	return s
}

// Close signals active SSE streams to terminate immediately so http.Server.Shutdown
// does not block until its deadline. Safe to call multiple times.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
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

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated routes.
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	// Authenticated REST API routes.
	mux.HandleFunc("GET /api/overview", s.requireAuth(s.handleOverview))
	mux.HandleFunc("GET /api/metrics/history", s.requireAuth(s.handleMetricsHistory))
	mux.HandleFunc("GET /api/ports", s.requireAuth(s.handlePorts))
	mux.HandleFunc("GET /api/services", s.requireAuth(s.handleServices))

	mux.HandleFunc("GET /api/incidents", s.requireAuth(s.handleListIncidents))
	mux.HandleFunc("GET /api/incidents/{id}", s.requireAuth(s.handleGetIncident))
	mux.HandleFunc("POST /api/incidents/{id}/resolve", s.requireAuth(s.handleResolveIncident))
	mux.HandleFunc("POST /api/incidents/{id}/trust", s.requireAuth(s.handleTrustIncident))
	mux.HandleFunc("POST /api/incidents/{id}/mute", s.requireAuth(s.handleMuteIncident))
	mux.HandleFunc("GET /api/incidents/{id}/export", s.requireAuth(s.handleExportIncident))

	mux.HandleFunc("GET /api/vulns", s.requireAuth(s.handleListVulns))
	mux.HandleFunc("POST /api/vulns/scan", s.requireAuth(s.handleVulnScan))
	mux.HandleFunc("POST /api/vulns/{id}/quarantine", s.requireAuth(s.handleQuarantineVuln))
	mux.HandleFunc("POST /api/vulns/{id}/restore", s.requireAuth(s.handleRestoreVuln))
	mux.HandleFunc("POST /api/vulns/{id}/accept", s.requireAuth(s.handleAcceptVuln))

	mux.HandleFunc("GET /api/nodes", s.requireAuth(s.handleListNodes))
	mux.HandleFunc("POST /api/nodes/token", s.requireAuth(s.handleCreateNodeToken))
	mux.HandleFunc("POST /api/nodes/{id}/cloud", s.requireAuth(s.handleNodeCloudAction))

	mux.HandleFunc("GET /api/trust", s.requireAuth(s.handleListTrust))
	mux.HandleFunc("POST /api/trust", s.requireAuth(s.handleCreateTrust))
	mux.HandleFunc("DELETE /api/trust/{id}", s.requireAuth(s.handleDeleteTrust))

	mux.HandleFunc("GET /api/providers", s.requireAuth(s.handleGetProviders))
	mux.HandleFunc("PUT /api/providers", s.requireAuth(s.handleUpdateProviders))
	mux.HandleFunc("POST /api/providers/test", s.requireAuth(s.handleTestProvider))

	mux.HandleFunc("GET /api/audit", s.requireAuth(s.handleListAudit))
	mux.HandleFunc("POST /api/audit/{id}/undo", s.requireAuth(s.handleUndoAudit))
	mux.HandleFunc("POST /api/audit/{id}/confirm", s.requireAuth(s.handleConfirmAudit))

	mux.HandleFunc("POST /api/hunt", s.requireAuth(s.handleHunt))
	mux.HandleFunc("POST /api/scan", s.requireAuth(s.handleScan))
	mux.HandleFunc("POST /api/work", s.requireAuth(s.handleWorkWindow))
	mux.HandleFunc("POST /api/ask", s.requireAuth(s.handleAsk))

	mux.HandleFunc("GET /api/killswitch", s.requireAuth(s.handleGetKillSwitch))
	mux.HandleFunc("POST /api/killswitch", s.requireAuth(s.handleSetKillSwitch))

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

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/stream" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentAuthToken() string {
	s.cfgMu.RLock()
	cfgTok := strings.TrimSpace(s.deps.Config.Web.AuthToken)
	s.cfgMu.RUnlock()
	if cfgTok != "" {
		return cfgTok
	}
	return s.authToken
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	expected := s.currentAuthToken()
	if expected == "" {
		return false
	}

	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			provided := strings.TrimSpace(parts[1])
			if constantTimeEqual(provided, expected) {
				return true
			}
		}
	}

	if c, err := r.Cookie(authCookieName); err == nil && c.Value != "" {
		if constantTimeEqual(c.Value, expected) {
			return true
		}
	}
	return false
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		// Check if static asset exists without /static prefix (e.g., favicon).
		if strings.Contains(filepath.Base(r.URL.Path), ".") {
			http.NotFound(w, r)
			return
		}
	}
	data, err := fs.ReadFile(s.staticSub, "index.html")
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if xfp := r.Header.Get("X-Forwarded-Proto"); xfp != "" {
		first := strings.TrimSpace(strings.Split(xfp, ",")[0])
		if strings.EqualFold(first, "https") {
			return true
		}
	}
	return false
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	expected := s.currentAuthToken()
	if !constantTimeEqual(strings.TrimSpace(req.Token), expected) {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    expected,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		MaxAge:   7 * 24 * 60 * 60,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.snapshotConfig()

	var survival core.SurvivalMetrics
	if s.deps.SurvivalFn != nil {
		survival = s.deps.SurvivalFn(ctx)
	} else if s.deps.Store != nil {
		if hist, err := s.deps.Store.ListMetrics(ctx, "", time.Time{}, 1); err == nil && len(hist) > 0 {
			survival = hist[0]
		}
	}
	if survival.Status == "" {
		survival.Status = core.SurvivalOK
	}

	var ports []core.PortExposure
	if s.deps.PortsFn != nil {
		ports = s.deps.PortsFn(ctx)
	}
	exposedPorts, openProxyCount, ssrfCount := 0, 0, 0
	for _, p := range ports {
		if p.Public {
			exposedPorts++
		}
		if p.OpenProxy {
			openProxyCount++
		}
		if p.LoopbackSSRF {
			ssrfCount++
		}
	}

	activeIncidents, criticalIncidents := 0, 0
	openVulns, kevVulns := 0, 0
	var dailySpendUSD, cacheHitPct float64
	if s.deps.Store != nil {
		if incs, err := s.deps.Store.ListIncidents(ctx, core.IncidentFilter{Limit: 500}); err == nil {
			for _, inc := range incs {
				if inc.Status == core.IncidentStatusOpen || inc.Status == core.IncidentStatusResolving {
					activeIncidents++
					if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
						criticalIncidents++
					}
				}
			}
		}
		if vulns, err := s.deps.Store.ListVulns(ctx, "", core.VulnStatusOpen); err == nil {
			openVulns = len(vulns)
			for _, v := range vulns {
				if v.KEV {
					kevVulns++
				}
			}
		}
		if spend, err := s.deps.Store.GetDailySpend(ctx, time.Now().UTC().Format("2006-01-02")); err == nil && spend != nil {
			dailySpendUSD = spend.TotalUSD
			if spend.TokensIn > 0 {
				cacheHitPct = float64(spend.CachedTokens) / float64(spend.TokensIn) * 100
			}
		}
	}

	nodes := s.collectNodes(ctx)
	onlineNodes := 0
	for _, n := range nodes {
		if n.Status == core.NodeStatusOnline {
			onlineNodes++
		}
	}

	phase, workUntil := s.currentDeployPhase()
	var workUntilStr string
	if !workUntil.IsZero() {
		workUntilStr = workUntil.UTC().Format(time.RFC3339)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_name":          cfg.NodeName,
		"role":               cfg.Role,
		"status":             survival.Status,
		"deploy_phase":       phase,
		"work_until":         workUntilStr,
		"survival":           survival,
		"exposed_ports":      exposedPorts,
		"open_proxy_count":   openProxyCount,
		"ssrf_count":         ssrfCount,
		"active_incidents":   activeIncidents,
		"critical_incidents": criticalIncidents,
		"open_vulns":         openVulns,
		"kev_vulns":          kevVulns,
		"node_count":         len(nodes),
		"online_nodes":       onlineNodes,
		"daily_spend_usd":    dailySpendUSD,
		"daily_budget_usd":   cfg.Provider.DailyBudgetUSD,
		"cache_hit_pct":      cacheHitPct,
		"paused":             s.isPaused(),
		"theme":              cfg.Web.Theme,
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.SurvivalMetrics{})
		return
	}
	q := r.URL.Query()
	nodeID := q.Get("node_id")
	limit := parseIntQuery(q.Get("limit"), 120, 1, 1000)
	minutes := parseIntQuery(q.Get("minutes"), 60, 0, 10080)
	var since time.Time
	if minutes > 0 {
		since = time.Now().UTC().Add(-time.Duration(minutes) * time.Minute)
	}

	items, err := s.deps.Store.ListMetrics(r.Context(), nodeID, since, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// ListMetrics returns newest-first; sort ascending for sparkline rendering.
	sort.Slice(items, func(i, j int) bool {
		return items[i].Timestamp.Before(items[j].Timestamp)
	})
	if items == nil {
		items = []core.SurvivalMetrics{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	var ports []core.PortExposure
	if s.deps.PortsFn != nil {
		ports = s.deps.PortsFn(r.Context())
	}
	if ports == nil {
		ports = []core.PortExposure{}
	}
	writeJSON(w, http.StatusOK, ports)
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	var services []core.ServiceStatus
	if s.deps.ServicesFn != nil {
		services = s.deps.ServicesFn(r.Context())
	}
	if services == nil {
		services = []core.ServiceStatus{}
	}
	writeJSON(w, http.StatusOK, services)
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.Incident{})
		return
	}
	q := r.URL.Query()
	filter := core.IncidentFilter{
		NodeID:   q.Get("node_id"),
		Status:   q.Get("status"),
		Severity: core.Severity(q.Get("severity")),
		Source:   q.Get("source"),
		Limit:    parseIntQuery(q.Get("limit"), 100, 1, 500),
		Offset:   parseIntQuery(q.Get("offset"), 0, 0, 100000),
	}

	viewFilter := strings.ToLower(strings.TrimSpace(q.Get("filter")))
	if viewFilter == "open" && filter.Status == "" {
		filter.Status = core.IncidentStatusOpen
	}
	if viewFilter == "critical" && filter.Severity == "" {
		filter.Severity = core.SeverityCritical
	}

	items, err := s.deps.Store.ListIncidents(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if viewFilter == "compromise" {
		filtered := make([]core.Incident, 0)
		for _, inc := range items {
			if inc.Verdict == core.VerdictCompromise {
				filtered = append(filtered, inc)
			}
		}
		items = filtered
	}
	if items == nil {
		items = []core.Incident{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	steps, err := s.deps.Store.ListAgentSteps(r.Context(), id)
	if err != nil {
		steps = []core.AgentStep{}
	}
	if steps == nil {
		steps = []core.AgentStep{}
	}
	evidence, err := s.deps.Store.ListEvidence(r.Context(), id)
	if err != nil {
		evidence = []core.EvidenceItem{}
	}
	if evidence == nil {
		evidence = []core.EvidenceItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incident":    inc,
		"agent_steps": steps,
		"evidence":    evidence,
	})
}

func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req struct {
		Action  string `json:"action"`
		Service string `json:"service"`
	}
	_ = decodeOptionalJSON(r, &req)

	action := core.RecommendedAction(strings.TrimSpace(req.Action))
	if action == "" {
		if inc.RecommendedAction != "" && inc.RecommendedAction != core.ActionNone {
			action = inc.RecommendedAction
		} else {
			action = core.ActionResolve
		}
	}

	if s.deps.AgentEngine != nil {
		updated, err := s.deps.AgentEngine.ExecuteResolve(r.Context(), inc, action)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if updated != nil {
			inc = updated
		}
	} else {
		if action == core.ActionDisableService && s.deps.DisableServiceFn != nil {
			svc := strings.TrimSpace(req.Service)
			if svc == "" {
				svc = inc.Source
			}
			if err := s.deps.DisableServiceFn(r.Context(), inc.NodeID, svc); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		newStatus := core.IncidentStatusResolved
		if action == core.ActionContain || action == core.ActionFreeze || action == core.ActionCloudKill {
			newStatus = core.IncidentStatusContained
		}
		if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, newStatus); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		inc.Status = newStatus
		inc.UpdatedAt = time.Now().UTC()
	}

	s.publish("incident", inc.NodeID, inc.ID, inc)
	writeJSON(w, http.StatusOK, inc)
}

func (s *Server) handleTrustIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	cfg := s.snapshotConfig()
	var req struct {
		Scope     string `json:"scope"`
		MatchExpr string `json:"match_expr"`
		Note      string `json:"note"`
		TTLDays   int    `json:"ttl_days"`
	}
	_ = decodeOptionalJSON(r, &req)

	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "fingerprint"
	}
	matchExpr := strings.TrimSpace(req.MatchExpr)
	if matchExpr == "" {
		matchExpr = inc.Fingerprint
	}
	if matchExpr == "" {
		matchExpr = inc.ID
	}
	ttlDays := req.TTLDays
	if ttlDays <= 0 {
		ttlDays = cfg.Security.TrustTTLDays
	}
	if ttlDays <= 0 {
		ttlDays = 30
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = fmt.Sprintf("trusted from incident %s: %s", inc.ID, inc.Title)
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(ttlDays) * 24 * time.Hour)
	rule := &core.TrustRule{
		ID:        newID("tr"),
		Scope:     scope,
		MatchExpr: matchExpr,
		Note:      note,
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, core.IncidentStatusIgnored); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	inc.Status = core.IncidentStatusIgnored
	inc.UpdatedAt = now
	s.publish("incident", inc.NodeID, inc.ID, inc)
	writeJSON(w, http.StatusOK, map[string]any{
		"trust_rule": rule,
		"incident":   inc,
	})
}

func (s *Server) handleMuteIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req struct {
		Hours int    `json:"hours"`
		Note  string `json:"note"`
	}
	_ = decodeOptionalJSON(r, &req)
	hours := req.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > 720 {
		hours = 720
	}
	matchExpr := inc.Fingerprint
	if matchExpr == "" {
		matchExpr = inc.ID
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = fmt.Sprintf("muted %dh from web ui", hours)
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(hours) * time.Hour)
	rule := &core.TrustRule{
		ID:        newID("tr"),
		Scope:     "fingerprint",
		MatchExpr: matchExpr,
		Note:      note,
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, core.IncidentStatusMuted); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	inc.Status = core.IncidentStatusMuted
	inc.UpdatedAt = now
	s.publish("incident", inc.NodeID, inc.ID, inc)
	writeJSON(w, http.StatusOK, map[string]any{
		"trust_rule": rule,
		"incident":   inc,
	})
}

func (s *Server) redact(input string) string {
	out := defaultRedactSecrets(input)
	if s.deps.RedactorFn != nil {
		out = s.deps.RedactorFn(out)
	}
	return out
}

var (
	reBearer     = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]+`)
	reAPIKey     = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	reSecretPair = regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password)\s*[=:]\s*["']?)[^\s"',;]{6,}`)
	rePEMBlock   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`)
)

func defaultRedactSecrets(s string) string {
	if s == "" {
		return s
	}
	s = rePEMBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reAPIKey.ReplaceAllString(s, "[REDACTED_KEY]")
	s = reSecretPair.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

var exportHTMLTmpl = template.Must(template.New("incident_export").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vigil incident {{.Incident.ID}}</title>
<style>
:root{color-scheme:dark;--bg:#000;--surface:#0a0a0a;--border:rgba(255,255,255,.1);--text:#ededed;--muted:#888;--crit:#ff4545;--warn:#f5a623;--ok:#22c55e;--info:#0070f3}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:32px 20px}
.mark{font-weight:600;letter-spacing:-.02em;margin-bottom:20px;color:var(--muted)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 8px;letter-spacing:-.02em}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 10px}
.meta{display:flex;flex-wrap:wrap;gap:12px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--border);font-size:11px;font-weight:500}
pre{margin:8px 0 0;padding:12px;background:#000;border:1px solid var(--border);border-radius:6px;overflow-x:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word}
.step{border-top:1px solid var(--border);padding-top:12px;margin-top:12px}
.step:first-child{border-top:0;padding-top:0;margin-top:0}
</style>
</head>
<body>
<div class="wrap">
  <div class="mark">▲ vigil · Redacted Incident Export · {{.ExportedAt}}</div>
  <div class="card">
    <h1>{{.Incident.Title}}</h1>
    <div class="meta">
      <span class="badge">{{.Incident.Severity}}</span>
      <span class="badge">{{.Incident.Status}}</span>
      <span>ID: {{.Incident.ID}}</span>
      <span>Node: {{.Incident.NodeID}}</span>
      <span>Source: {{.Incident.Source}}</span>
      <span>Verdict: {{.Incident.Verdict}}</span>
      <span>Action: {{.Incident.RecommendedAction}}</span>
    </div>
  </div>
  <div class="card">
    <h2>Summary</h2>
    <div>{{.Incident.Summary}}</div>
  </div>
  {{if .Incident.ProposedPlan}}
  <div class="card">
    <h2>Proposed Plan</h2>
    <pre>{{.Incident.ProposedPlan}}</pre>
  </div>
  {{end}}
  {{if .Incident.Evidence}}
  <div class="card">
    <h2>Evidence</h2>
    <pre>{{.Incident.Evidence}}</pre>
  </div>
  {{end}}
  <div class="card">
    <h2>Agent Steps ({{len .Steps}})</h2>
    {{range .Steps}}
    <div class="step">
      <div class="meta"><span>#{{.StepNum}}</span><span>{{.Phase}}</span>{{if .ToolName}}<span>tool: {{.ToolName}}</span>{{end}}<span>{{.DurationMS}}ms</span><span>${{printf "%.5f" .CostUSD}}</span></div>
      {{if .Reasoning}}<pre>{{.Reasoning}}</pre>{{end}}
      {{if .ToolArgs}}<pre>args: {{.ToolArgs}}</pre>{{end}}
      {{if .ToolOutput}}<pre>output: {{.ToolOutput}}</pre>{{end}}
    </div>
    {{else}}
    <div style="color:var(--muted)">No agent steps recorded.</div>
    {{end}}
  </div>
  <div class="card">
    <h2>Forensic Artifacts ({{len .EvidenceItems}})</h2>
    {{range .EvidenceItems}}
    <div class="step">
      <div class="meta"><span>{{.Kind}}</span><span>{{.Path}}</span></div>
      <div>{{.Summary}}</div>
    </div>
    {{else}}
    <div style="color:var(--muted)">No forensic evidence items recorded.</div>
    {{end}}
  </div>
</div>
</body>
</html>`))

func (s *Server) handleExportIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	steps, _ := s.deps.Store.ListAgentSteps(r.Context(), id)
	evidenceItems, _ := s.deps.Store.ListEvidence(r.Context(), id)

	cleanInc := *inc
	cleanInc.Title = s.redact(cleanInc.Title)
	cleanInc.Summary = s.redact(cleanInc.Summary)
	cleanInc.Evidence = s.redact(cleanInc.Evidence)
	cleanInc.ProposedPlan = s.redact(cleanInc.ProposedPlan)

	cleanSteps := make([]core.AgentStep, len(steps))
	for i, st := range steps {
		st.ToolArgs = s.redact(st.ToolArgs)
		st.ToolOutput = s.redact(st.ToolOutput)
		st.Reasoning = s.redact(st.Reasoning)
		cleanSteps[i] = st
	}
	cleanEv := make([]core.EvidenceItem, len(evidenceItems))
	for i, ev := range evidenceItems {
		ev.Path = s.redact(ev.Path)
		ev.Summary = s.redact(ev.Summary)
		cleanEv[i] = ev
	}

	safeID := sanitizeFilename(cleanInc.ID)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "md"
	}
	exportedAt := time.Now().UTC().Format(time.RFC3339)

	if format == "html" {
		var buf bytes.Buffer
		err := exportHTMLTmpl.Execute(&buf, struct {
			Incident      core.Incident
			Steps         []core.AgentStep
			EvidenceItems []core.EvidenceItem
			ExportedAt    string
		}{
			Incident:      cleanInc,
			Steps:         cleanSteps,
			EvidenceItems: cleanEv,
			ExportedAt:    exportedAt,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "render html export failed")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vigil-incident-%s.html"`, safeID))
		_, _ = w.Write(buf.Bytes())
		return
	}

	var md strings.Builder
	fmt.Fprintf(&md, "# ▲ vigil Incident Report: %s\n\n", cleanInc.Title)
	fmt.Fprintf(&md, "- **ID:** `%s`\n", cleanInc.ID)
	fmt.Fprintf(&md, "- **Node:** `%s`\n", cleanInc.NodeID)
	fmt.Fprintf(&md, "- **Source:** `%s`\n", cleanInc.Source)
	fmt.Fprintf(&md, "- **Severity:** `%s`\n", cleanInc.Severity)
	fmt.Fprintf(&md, "- **Status:** `%s`\n", cleanInc.Status)
	fmt.Fprintf(&md, "- **Verdict:** `%s`\n", cleanInc.Verdict)
	fmt.Fprintf(&md, "- **Recommended Action:** `%s`\n", cleanInc.RecommendedAction)
	fmt.Fprintf(&md, "- **Exported At:** `%s`\n\n", exportedAt)
	fmt.Fprintf(&md, "## Summary\n\n%s\n\n", cleanInc.Summary)
	if cleanInc.ProposedPlan != "" {
		fmt.Fprintf(&md, "## Proposed Plan\n\n%s\n\n", cleanInc.ProposedPlan)
	}
	if cleanInc.Evidence != "" {
		fmt.Fprintf(&md, "## Evidence\n\n```\n%s\n```\n\n", cleanInc.Evidence)
	}
	fmt.Fprintf(&md, "## Agent Steps (%d)\n\n", len(cleanSteps))
	for _, st := range cleanSteps {
		fmt.Fprintf(&md, "### Step %d — %s", st.StepNum, st.Phase)
		if st.ToolName != "" {
			fmt.Fprintf(&md, " (`%s`)", st.ToolName)
		}
		fmt.Fprintf(&md, "\n\nTokens: in=%d out=%d cached=%d | Cost: `$%.5f` | Duration: `%dms`\n\n",
			st.TokensIn, st.TokensOut, st.CachedTokens, st.CostUSD, st.DurationMS)
		if st.Reasoning != "" {
			fmt.Fprintf(&md, "%s\n\n", st.Reasoning)
		}
		if st.ToolArgs != "" {
			fmt.Fprintf(&md, "Args:\n```json\n%s\n```\n\n", st.ToolArgs)
		}
		if st.ToolOutput != "" {
			fmt.Fprintf(&md, "Output:\n```\n%s\n```\n\n", st.ToolOutput)
		}
	}
	if len(cleanEv) > 0 {
		fmt.Fprintf(&md, "## Forensic Artifacts (%d)\n\n", len(cleanEv))
		for _, ev := range cleanEv {
			fmt.Fprintf(&md, "- **%s** `%s`: %s\n", ev.Kind, ev.Path, ev.Summary)
		}
	}

	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vigil-incident-%s.md"`, safeID))
	_, _ = io.WriteString(w, md.String())
}

func (s *Server) handleListVulns(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.VulnFinding{})
		return
	}
	q := r.URL.Query()
	vulns, err := s.deps.Store.ListVulns(r.Context(), q.Get("node_id"), q.Get("status"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sortVulns(vulns)
	if vulns == nil {
		vulns = []core.VulnFinding{}
	}
	writeJSON(w, http.StatusOK, vulns)
}

func sortVulns(vulns []core.VulnFinding) {
	sort.Slice(vulns, func(i, j int) bool {
		if vulns[i].KEV != vulns[j].KEV {
			return vulns[i].KEV
		}
		if vulns[i].Exposed != vulns[j].Exposed {
			return vulns[i].Exposed
		}
		if vulns[i].CVSS != vulns[j].CVSS {
			return vulns[i].CVSS > vulns[j].CVSS
		}
		return vulns[i].UpdatedAt.After(vulns[j].UpdatedAt)
	})
}

func (s *Server) handleVulnScan(w http.ResponseWriter, r *http.Request) {
	if s.deps.VulnScanFn == nil {
		writeError(w, http.StatusNotImplemented, "vulnerability scanner not configured")
		return
	}
	findings, err := s.deps.VulnScanFn(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.deps.Store != nil {
		for i := range findings {
			if findings[i].Status == "" {
				findings[i].Status = core.VulnStatusOpen
			}
			_ = s.deps.Store.UpsertVuln(r.Context(), &findings[i])
		}
	}
	sortVulns(findings)
	if findings == nil {
		findings = []core.VulnFinding{}
	}
	s.publish("vuln_scan", "", "", map[string]any{"count": len(findings)})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": len(findings),
		"vulns": findings,
	})
}

func (s *Server) handleQuarantineVuln(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	v, err := s.deps.Store.GetVuln(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vulnerability not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.deps.DisableServiceFn != nil && v.Service != "" {
		if err := s.deps.DisableServiceFn(r.Context(), v.NodeID, v.Service); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusQuarantined); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	v.Status = core.VulnStatusQuarantined
	v.UpdatedAt = time.Now().UTC()
	s.publish("vuln", v.NodeID, "", v)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleRestoreVuln(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	v, err := s.deps.Store.GetVuln(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vulnerability not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.deps.RestoreServiceFn != nil && v.Service != "" {
		if err := s.deps.RestoreServiceFn(r.Context(), v.NodeID, v.Service); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusOpen); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	v.Status = core.VulnStatusOpen
	v.UpdatedAt = time.Now().UTC()
	s.publish("vuln", v.NodeID, "", v)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleAcceptVuln(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	v, err := s.deps.Store.GetVuln(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vulnerability not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req struct {
		Days int    `json:"days"`
		Note string `json:"note"`
	}
	_ = decodeOptionalJSON(r, &req)
	days := req.Days
	if days <= 0 {
		days = 7
	}
	if days > 365 {
		days = 365
	}
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = fmt.Sprintf("accepted risk %dd for %s", days, v.CVE)
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(days) * 24 * time.Hour)
	rule := &core.TrustRule{
		ID:        newID("tr"),
		Scope:     "cve",
		MatchExpr: v.CVE,
		Note:      note,
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusAccepted); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	v.Status = core.VulnStatusAccepted
	v.UpdatedAt = now
	s.publish("vuln", v.NodeID, "", v)
	writeJSON(w, http.StatusOK, map[string]any{
		"vuln":       v,
		"trust_rule": rule,
	})
}

func (s *Server) collectNodes(ctx context.Context) []core.NodeInfo {
	byID := make(map[string]core.NodeInfo)
	if s.deps.Store != nil {
		if stored, err := s.deps.Store.ListNodes(ctx); err == nil {
			for _, n := range stored {
				byID[n.ID] = n
			}
		}
	}
	if s.deps.HubDispatcher != nil {
		for _, n := range s.deps.HubDispatcher.ListNodes() {
			byID[n.ID] = n
		}
	}
	out := make([]core.NodeInfo, 0, len(byID))
	for _, n := range byID {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name || (out[i].Name == out[j].Name && out[i].ID < out[j].ID)
	})
	return out
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.collectNodes(r.Context()))
}

func (s *Server) hubPort(cfg config.Config) string {
	listen := strings.TrimSpace(cfg.Hub.Listen)
	if listen != "" {
		if _, port, err := net.SplitHostPort(listen); err == nil && port != "" {
			return port
		}
		if strings.HasPrefix(listen, ":") && len(listen) > 1 {
			return strings.TrimPrefix(listen, ":")
		}
	}
	return "8443"
}

func (s *Server) hubFingerprint() string {
	if fp := strings.TrimSpace(s.deps.HubFingerprint); fp != "" {
		return fp
	}
	if fpProvider, ok := s.deps.HubDispatcher.(interface{ Fingerprint() string }); ok {
		return strings.TrimSpace(fpProvider.Fingerprint())
	}
	return ""
}

func (s *Server) handleCreateNodeToken(w http.ResponseWriter, r *http.Request) {
	if s.deps.HubDispatcher == nil {
		writeError(w, http.StatusNotImplemented, "hub mode not enabled")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "node name is required")
		return
	}
	tok, err := s.deps.HubDispatcher.CreateJoinToken(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := s.snapshotConfig()
	hubURL := strings.TrimSpace(cfg.Hub.URL)
	if hubURL == "" {
		scheme := "ws"
		if isHTTPS(r) {
			scheme = "wss"
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil && h != "" {
			host = h
		}
		hubURL = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, s.hubPort(cfg)))
	}
	hubFP := s.hubFingerprint()
	cmd := fmt.Sprintf("vigil setup --join %s --token %s --node-name %s",
		shellQuote(hubURL), shellQuote(tok), shellQuote(name))
	if hubFP != "" {
		cmd += " --hub-fp " + shellQuote(hubFP)
	}
	resp := map[string]any{
		"name":    name,
		"token":   tok,
		"hub_url": hubURL,
		"command": cmd,
	}
	if hubFP != "" {
		resp["hub_fp"] = hubFP
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) cloudControllerForNode(node core.NodeInfo) core.CloudController {
	if s.deps.CloudForNodeFn != nil {
		if ctrl := s.deps.CloudForNodeFn(node); ctrl != nil {
			return ctrl
		}
	}
	return s.deps.CloudController
}

func (s *Server) handleNodeCloudAction(w http.ResponseWriter, r *http.Request) {
	if s.deps.CloudController == nil && s.deps.CloudForNodeFn == nil {
		writeError(w, http.StatusNotImplemented, "cloud controller not configured")
		return
	}
	nodeID := r.PathValue("id")
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		writeError(w, http.StatusBadRequest, "action is required")
		return
	}

	var target *core.NodeInfo
	for _, n := range s.collectNodes(r.Context()) {
		if n.ID == nodeID {
			copyNode := n
			target = &copyNode
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}

	ctrl := s.cloudControllerForNode(*target)
	if ctrl == nil {
		writeError(w, http.StatusNotImplemented, "cloud controller not configured")
		return
	}

	var snapshotID string
	var err error
	switch action {
	case "firewall_lock":
		err = ctrl.FirewallLock(r.Context(), *target)
	case "snapshot":
		snapshotID, err = ctrl.Snapshot(r.Context(), *target)
	case "power_off":
		err = ctrl.PowerOff(r.Context(), *target)
	case "suspend":
		err = ctrl.Suspend(r.Context(), *target)
	case "snap_off":
		snapshotID, err = ctrl.Snapshot(r.Context(), *target)
		if err == nil {
			err = ctrl.PowerOff(r.Context(), *target)
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported cloud action")
		return
	}

	status := core.ActionStatusApplied
	if err != nil {
		status = core.ActionStatusFailed
	}
	if s.deps.Store != nil {
		params, _ := json.Marshal(map[string]any{"provider": ctrl.ProviderName(), "action": action})
		snap, _ := json.Marshal(map[string]any{"snapshot_id": snapshotID})
		_ = s.deps.Store.SaveAction(r.Context(), &core.ActionRecord{
			ID:           newID("act"),
			NodeID:       target.ID,
			ActionType:   "cloud_" + action,
			Target:       target.Name,
			ParamsJSON:   string(params),
			SnapshotJSON: string(snap),
			Status:       status,
			CreatedAt:    time.Now().UTC(),
		})
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	res := map[string]any{
		"ok":          true,
		"node_id":     target.ID,
		"action":      action,
		"provider":    ctrl.ProviderName(),
		"snapshot_id": snapshotID,
	}
	s.publish("cloud_action", target.ID, "", res)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListTrust(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.TrustRule{})
		return
	}
	rules, err := s.deps.Store.ListTrustRules(r.Context(), r.URL.Query().Get("scope"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []core.TrustRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateTrust(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	var req struct {
		Scope     string     `json:"scope"`
		MatchExpr string     `json:"match_expr"`
		Note      string     `json:"note"`
		TTLDays   int        `json:"ttl_days"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	scope := strings.TrimSpace(req.Scope)
	matchExpr := strings.TrimSpace(req.MatchExpr)
	if scope == "" || matchExpr == "" {
		writeError(w, http.StatusBadRequest, "scope and match_expr are required")
		return
	}

	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		exp = &t
	} else if req.TTLDays > 0 {
		t := now.Add(time.Duration(req.TTLDays) * 24 * time.Hour)
		exp = &t
	}
	rule := &core.TrustRule{
		ID:        newID("tr"),
		Scope:     scope,
		MatchExpr: matchExpr,
		Note:      strings.TrimSpace(req.Note),
		ExpiresAt: exp,
		CreatedAt: now,
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteTrust(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := r.PathValue("id")
	if err := s.deps.Store.DeleteTrustRule(r.Context(), id); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "trust rule not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) buildProviderPayload(ctx context.Context) map[string]any {
	cfg := s.snapshotConfig()
	var status core.ProviderStatus
	if s.deps.LLMStatusFn != nil {
		status = s.deps.LLMStatusFn(ctx)
	}
	if status.Preset == "" {
		status.Preset = cfg.Provider.Preset
	}
	if status.BaseURL == "" {
		status.BaseURL = cfg.Provider.BaseURL
	}
	if status.Model == "" {
		status.Model = cfg.Provider.Model
	}
	if status.Tier2Model == "" {
		status.Tier2Model = cfg.Provider.Tier2Model
	}
	if status.DailyBudgetUSD == 0 {
		status.DailyBudgetUSD = cfg.Provider.DailyBudgetUSD
	}
	hasKey := cfg.Provider.APIKey != "" || status.HasAPIKey
	status.HasAPIKey = hasKey

	var todayCalls, tokensIn, tokensOut, cachedTokens int
	if s.deps.Store != nil {
		if spend, err := s.deps.Store.GetDailySpend(ctx, time.Now().UTC().Format("2006-01-02")); err == nil && spend != nil {
			status.TodaySpendUSD = spend.TotalUSD
			todayCalls = spend.Calls
			tokensIn = spend.TokensIn
			tokensOut = spend.TokensOut
			cachedTokens = spend.CachedTokens
			if spend.TokensIn > 0 {
				status.CacheHitPct = float64(spend.CachedTokens) / float64(spend.TokensIn) * 100
			}
		}
	}

	apiKeyMask := ""
	if hasKey {
		apiKeyMask = maskedSecretDisplay
	}
	tier2Mask := ""
	hasTier2Key := cfg.Provider.Tier2APIKey != ""
	if hasTier2Key {
		tier2Mask = maskedSecretDisplay
	}

	presets := make(map[string]map[string]any, len(config.Presets))
	for k, v := range config.Presets {
		presets[k] = map[string]any{
			"base_url":               v.BaseURL,
			"model":                  v.Model,
			"input_cost_per_m":       v.InputCostPerM,
			"output_cost_per_m":      v.OutputCostPerM,
			"cached_input_cost_per_m": v.CachedInputCostPerM,
		}
	}

	return map[string]any{
		"preset":                  status.Preset,
		"base_url":                status.BaseURL,
		"model":                   status.Model,
		"tier2_enabled":           cfg.Provider.Tier2Enabled,
		"tier2_base_url":          cfg.Provider.Tier2BaseURL,
		"tier2_model":             status.Tier2Model,
		"daily_budget_usd":        status.DailyBudgetUSD,
		"today_spend_usd":         status.TodaySpendUSD,
		"cache_hit_pct":           status.CacheHitPct,
		"calls_today":             todayCalls,
		"tokens_in_today":         tokensIn,
		"tokens_out_today":        tokensOut,
		"cached_tokens_today":     cachedTokens,
		"input_cost_per_m":        cfg.Provider.InputCostPerM,
		"output_cost_per_m":       cfg.Provider.OutputCostPerM,
		"cached_input_cost_per_m": cfg.Provider.CachedInputCostPerM,
		"has_api_key":             status.HasAPIKey,
		"api_key_masked":          apiKeyMask,
		"has_tier2_api_key":       hasTier2Key,
		"tier2_api_key_masked":    tier2Mask,
		"ok":                      status.OK,
		"message":                 status.Message,
		"presets":                 presets,
	}
}

func (s *Server) handleGetProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildProviderPayload(r.Context()))
}

func isMaskedOrEmpty(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if strings.Contains(trimmed, "•") || strings.HasPrefix(trimmed, "***") || trimmed == "[REDACTED]" {
		return true
	}
	return false
}

func (s *Server) handleUpdateProviders(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset              *string  `json:"preset"`
		BaseURL             *string  `json:"base_url"`
		Model               *string  `json:"model"`
		APIKey              *string  `json:"api_key"`
		Tier2Enabled        *bool    `json:"tier2_enabled"`
		Tier2BaseURL        *string  `json:"tier2_base_url"`
		Tier2Model          *string  `json:"tier2_model"`
		Tier2APIKey         *string  `json:"tier2_api_key"`
		DailyBudgetUSD      *float64 `json:"daily_budget_usd"`
		InputCostPerM       *float64 `json:"input_cost_per_m"`
		OutputCostPerM      *float64 `json:"output_cost_per_m"`
		CachedInputCostPerM *float64 `json:"cached_input_cost_per_m"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	s.cfgMu.Lock()
	prev := *s.deps.Config
	next := prev

	if req.Preset != nil && strings.TrimSpace(*req.Preset) != "" {
		if err := next.ApplyPreset(*req.Preset); err != nil {
			s.cfgMu.Unlock()
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.BaseURL != nil {
		next.Provider.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Model != nil {
		next.Provider.Model = strings.TrimSpace(*req.Model)
	}
	// Preserve existing key when field is omitted, empty, or masked.
	if req.APIKey != nil && !isMaskedOrEmpty(*req.APIKey) {
		next.Provider.APIKey = strings.TrimSpace(*req.APIKey)
	}
	if req.Tier2Enabled != nil {
		next.Provider.Tier2Enabled = *req.Tier2Enabled
	}
	if req.Tier2BaseURL != nil {
		next.Provider.Tier2BaseURL = strings.TrimSpace(*req.Tier2BaseURL)
	}
	if req.Tier2Model != nil {
		next.Provider.Tier2Model = strings.TrimSpace(*req.Tier2Model)
	}
	if req.Tier2APIKey != nil && !isMaskedOrEmpty(*req.Tier2APIKey) {
		next.Provider.Tier2APIKey = strings.TrimSpace(*req.Tier2APIKey)
	}
	if req.DailyBudgetUSD != nil && *req.DailyBudgetUSD >= 0 {
		next.Provider.DailyBudgetUSD = *req.DailyBudgetUSD
	}
	if req.InputCostPerM != nil && *req.InputCostPerM >= 0 {
		next.Provider.InputCostPerM = *req.InputCostPerM
	}
	if req.OutputCostPerM != nil && *req.OutputCostPerM >= 0 {
		next.Provider.OutputCostPerM = *req.OutputCostPerM
	}
	if req.CachedInputCostPerM != nil && *req.CachedInputCostPerM >= 0 {
		next.Provider.CachedInputCostPerM = *req.CachedInputCostPerM
	}

	*s.deps.Config = next
	cfgCopy := next
	s.cfgMu.Unlock()

	if s.deps.OnConfigUpdate != nil {
		if err := s.deps.OnConfigUpdate(&cfgCopy); err != nil {
			s.cfgMu.Lock()
			*s.deps.Config = prev
			s.cfgMu.Unlock()
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	s.publish("config_updated", cfgCopy.NodeName, "", map[string]any{
		"preset": cfgCopy.Provider.Preset,
		"model":  cfgCopy.Provider.Model,
	})
	writeJSON(w, http.StatusOK, s.buildProviderPayload(r.Context()))
}

func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	if s.deps.TestLLMFn == nil {
		writeError(w, http.StatusNotImplemented, "provider test not configured")
		return
	}
	start := time.Now()
	err := s.deps.TestLLMFn(r.Context())
	latencyMS := time.Since(start).Milliseconds()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"latency_ms": latencyMS,
			"error":      err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latencyMS,
		"message":    "connection verified",
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.ActionRecord{})
		return
	}
	q := r.URL.Query()
	limit := parseIntQuery(q.Get("limit"), 100, 1, 500)
	actions, err := s.deps.Store.ListActions(r.Context(), q.Get("incident_id"), q.Get("node_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if actions == nil {
		actions = []core.ActionRecord{}
	}
	writeJSON(w, http.StatusOK, actions)
}

func (s *Server) handleUndoAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.deps.UndoFn != nil {
		if err := s.deps.UndoFn(r.Context(), id); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else if s.deps.Store != nil {
		if err := s.deps.Store.UpdateActionStatus(r.Context(), id, core.ActionStatusUndone); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		writeError(w, http.StatusNotImplemented, "undo handler not configured")
		return
	}
	s.publish("audit", "", "", map[string]any{"action_id": id, "status": core.ActionStatusUndone})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "status": core.ActionStatusUndone})
}

func (s *Server) handleConfirmAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.deps.ConfirmFn != nil {
		if err := s.deps.ConfirmFn(r.Context(), id); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else if s.deps.Store != nil {
		if err := s.deps.Store.UpdateActionStatus(r.Context(), id, core.ActionStatusConfirmed); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		writeError(w, http.StatusNotImplemented, "confirm handler not configured")
		return
	}
	s.publish("audit", "", "", map[string]any{"action_id": id, "status": core.ActionStatusConfirmed})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "status": core.ActionStatusConfirmed})
}

func (s *Server) handleHunt(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	_ = decodeOptionalJSON(r, &req)
	inc, err := s.deps.AgentEngine.RunThreatHunt(r.Context(), strings.TrimSpace(req.NodeID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.publish("hunt", req.NodeID, "", inc)
	if inc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": inc})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if s.deps.ScanFn == nil {
		writeError(w, http.StatusNotImplemented, "scan handler not configured")
		return
	}
	if err := s.deps.ScanFn(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.publish("scan", "", "", map[string]any{"ok": true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWorkWindow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	_ = decodeOptionalJSON(r, &req)
	minutes := req.Minutes
	if minutes <= 0 {
		minutes = 30
	}
	if minutes > 1440 {
		minutes = 1440
	}
	dur := time.Duration(minutes) * time.Minute

	var phase core.DeployPhase
	var until time.Time
	if s.deps.WorkWindowFn != nil {
		phase, until = s.deps.WorkWindowFn(dur)
	} else {
		phase = core.DeployDeploying
		until = time.Now().UTC().Add(dur)
	}
	if phase == "" {
		phase = core.DeployDeploying
	}
	s.workMu.Lock()
	s.workPhase = phase
	s.workUntil = until
	s.workMu.Unlock()

	payload := map[string]any{
		"ok":    true,
		"phase": phase,
		"until": until.UTC().Format(time.RFC3339),
	}
	s.publish("deploy_phase", "", "", payload)
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAsk(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
		Prompt string `json:"prompt"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		writeError(w, http.StatusBadRequest, "prompt is required")
		return
	}
	answer, err := s.deps.AgentEngine.AskChat(r.Context(), strings.TrimSpace(req.NodeID), prompt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": req.NodeID,
		"answer":  answer,
	})
}

func (s *Server) handleGetKillSwitch(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"paused": s.isPaused(),
	})
}

func (s *Server) handleSetKillSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Paused *bool  `json:"paused"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	var stop bool
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "stop", "pause", "halt":
		stop = true
	case "resume", "start", "run":
		stop = false
	case "":
		if req.Paused == nil {
			writeError(w, http.StatusBadRequest, "action (stop|resume) or paused is required")
			return
		}
		stop = *req.Paused
	default:
		writeError(w, http.StatusBadRequest, "action must be stop or resume")
		return
	}

	s.localPaused.Store(stop)
	if s.deps.AgentEngine != nil {
		s.deps.AgentEngine.SetPaused(stop)
		if stop {
			s.deps.AgentEngine.CancelAll()
		}
	}

	payload := map[string]any{"ok": true, "paused": stop}
	s.publish("killswitch", "", "", payload)
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(w, "event: ready\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	var ch <-chan core.BusEvent
	var unsub func()
	if s.deps.EventBus != nil {
		ch, unsub = s.deps.EventBus.Subscribe(128)
		defer unsub()
	}

	interval := s.keepaliveEvery
	if interval <= 0 {
		interval = defaultSSEKeepalive
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	select {
	case <-s.stopCh:
		return
	default:
	}

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			evType := ev.Type
			if evType == "" {
				evType = "message"
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", sanitizeEventName(evType), data); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// Helpers.

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(lim)
	return dec.Decode(dst)
}

func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	defer r.Body.Close()
	lim := io.LimitReader(r.Body, maxRequestBodyBytes)
	data, err := io.ReadAll(lim)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return err
	}
	return json.Unmarshal(data, dst)
}

func parseIntQuery(raw string, def, minVal, maxVal int) int {
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func newID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "report"
	}
	return out
}

func sanitizeEventName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "message"
	}
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
