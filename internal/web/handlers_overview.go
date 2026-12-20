package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/core"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.deps.Store.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok": false,
				"db": "unreachable",
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
	openVulns, kevVulns, actionableVulns := 0, 0, 0
	var dailySpendUSD, cacheHitPct float64
	if s.deps.Store != nil {
		if counts, err := s.deps.Store.CountIncidentsByStatus(ctx); err == nil {
			openCount := counts[core.IncidentStatusOpen]
			resolvingCount := counts[core.IncidentStatusResolving]
			activeIncidents = openCount + resolvingCount
			if openCount > 0 {
				limit := openCount
				if limit < 500 {
					limit = 500
				}
				if incs, lErr := s.deps.Store.ListIncidents(ctx, core.IncidentFilter{Status: core.IncidentStatusOpen, Limit: limit}); lErr == nil {
					for _, inc := range incs {
						if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
							criticalIncidents++
						}
					}
				}
			}
			if resolvingCount > 0 {
				limit := resolvingCount
				if limit < 500 {
					limit = 500
				}
				if incs, lErr := s.deps.Store.ListIncidents(ctx, core.IncidentFilter{Status: core.IncidentStatusResolving, Limit: limit}); lErr == nil {
					for _, inc := range incs {
						if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
							criticalIncidents++
						}
					}
				}
			}
		} else {
			for _, st := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving} {
				if incs, lErr := s.deps.Store.ListIncidents(ctx, core.IncidentFilter{Status: st, Limit: 500}); lErr == nil {
					for _, inc := range incs {
						activeIncidents++
						if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
							criticalIncidents++
						}
					}
				}
			}
		}
		if vCounts, err := s.deps.Store.CountOpenVulnsBySeverity(ctx); err == nil {
			openVulns = vCounts["open"]
			kevVulns = vCounts["kev"]
			actionableVulns = vCounts["actionable"]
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
		"actionable_vulns":   actionableVulns,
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

func webChatScope(r *http.Request) string {
	return webChatScopeForIP(r, clientIP(r))
}

func (s *Server) webChatScope(r *http.Request) string {
	return webChatScopeForIP(r, s.clientIP(r))
}

func webChatScopeForIP(r *http.Request, ip string) string {
	kind := "anon"
	cred := ""
	if auth := r.Header.Get("Authorization"); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			if tok := strings.TrimSpace(parts[1]); tok != "" {
				kind = "bearer"
				cred = tok
			}
		}
	}
	if cred == "" {
		if c, err := r.Cookie(authCookieName); err == nil {
			if tok := strings.TrimSpace(c.Value); tok != "" {
				kind = "cookie"
				cred = tok
			}
		}
	}
	sum := sha256.Sum256([]byte(kind + ":" + cred + ":" + ip))
	return "web:" + hex.EncodeToString(sum[:8])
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
	askCtx := agent.WithChatScope(r.Context(), s.webChatScope(r))
	answer, err := s.deps.AgentEngine.AskChat(askCtx, strings.TrimSpace(req.NodeID), prompt)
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
