package web

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

func (s *Server) pingStoreCached() bool {
	if s.deps.Store == nil {
		return true
	}
	ttl := s.healthPingTTL
	now := time.Now()
	s.healthPingMu.Lock()
	defer s.healthPingMu.Unlock()
	if ttl > 0 && !s.healthPingAt.IsZero() && now.Sub(s.healthPingAt) < ttl {
		return s.healthPingOK
	}
	// Use a detached bounded context so an abrupt client disconnect cannot poison
	// the shared 2s health cache with a spurious context.Canceled failure.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ok := s.deps.Store.Ping(ctx) == nil
	s.healthPingAt = time.Now()
	s.healthPingOK = ok
	return ok
}

func (s *Server) redactProcessList(in []core.ProcessUsage) []core.ProcessUsage {
	if len(in) == 0 {
		return in
	}
	out := make([]core.ProcessUsage, len(in))
	for i, p := range in {
		if p.Cmdline != "" {
			p.Cmdline = s.redact(p.Cmdline)
		}
		out[i] = p
	}
	return out
}

func (s *Server) redactSurvivalMetrics(m core.SurvivalMetrics) core.SurvivalMetrics {
	m.TopCPU = s.redactProcessList(m.TopCPU)
	m.TopMem = s.redactProcessList(m.TopMem)
	m.TopIO = s.redactProcessList(m.TopIO)
	return m
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if !s.pingStoreCached() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok": false,
			"db": "unreachable",
		})
		return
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
	survival = s.redactSurvivalMetrics(survival)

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
	cronSuspicious := 0
	localNode := s.localNodeID()
	seenLocalSnap := false
	var dailySpendUSD, cacheHitPct float64
	if s.deps.Store != nil {
		if counts, err := s.deps.Store.CountIncidentsByStatus(ctx); err == nil {
			activeIncidents = counts[core.IncidentStatusOpen] + counts[core.IncidentStatusResolving]
		}
		if critCount, err := s.deps.Store.CountOpenCriticalIncidents(ctx); err == nil {
			criticalIncidents = critCount
		}
		if vCounts, err := s.deps.Store.CountOpenVulnsBySeverity(ctx); err == nil {
			openVulns = vCounts["open"]
			kevVulns = vCounts["kev"]
			actionableVulns = vCounts["actionable"]
		}
		if snaps, err := s.deps.Store.ListLatestNodeSnapshots(ctx); err == nil {
			for snapKey, snap := range snaps {
				snapNodeID := strings.TrimSpace(snap.NodeID)
				if snapNodeID == "" {
					snapNodeID = strings.TrimSpace(snapKey)
				}
				if snapNodeID == localNode || snapKey == localNode {
					seenLocalSnap = true
				}
				for _, job := range snap.CronJobs {
					if job.Suspicious {
						cronSuspicious++
					}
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
	if !seenLocalSnap && s.deps.CronFn != nil {
		for _, job := range s.deps.CronFn(ctx) {
			if job.Suspicious {
				cronSuspicious++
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

	llmProvider := strings.TrimSpace(cfg.Provider.Preset)
	if llmProvider == "" && strings.TrimSpace(cfg.Provider.BaseURL) != "" {
		llmProvider = "custom"
	}
	llmModel := strings.TrimSpace(cfg.Provider.Model)

	payload := map[string]any{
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
		"cron_suspicious":    cronSuspicious,
		"node_count":         len(nodes),
		"online_nodes":       onlineNodes,
		"daily_spend_usd":    dailySpendUSD,
		"daily_budget_usd":   cfg.Provider.DailyBudgetUSD,
		"cache_hit_pct":      cacheHitPct,
		"llm_provider":       llmProvider,
		"llm_model":          llmModel,
		"ai_mode":            cfg.Provider.EffectiveAIMode(),
		"paused":             s.isPaused(),
		"autonomous_mode":    cfg.Policy.AutonomousMode,
		"theme":              cfg.Web.Theme,
		"timestamp":          time.Now().UTC().Format(time.RFC3339),
	}
	if s.deps.UpdateStatusFn != nil {
		curVer, latestVer, updAvail := s.deps.UpdateStatusFn()
		if curVer != "" {
			payload["version"] = curVer
		}
		if latestVer != "" {
			payload["latest_version"] = latestVer
		}
		payload["update_available"] = updAvail
	}
	writeJSON(w, http.StatusOK, payload)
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	// ListMetrics returns newest-first; sort ascending for sparkline rendering.
	sort.Slice(items, func(i, j int) bool {
		return items[i].Timestamp.Before(items[j].Timestamp)
	})
	if items == nil {
		items = []core.SurvivalMetrics{}
	}
	for i := range items {
		items[i] = s.redactSurvivalMetrics(items[i])
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) requestedNodeID(r *http.Request) string {
	if r == nil {
		return ""
	}
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("node_id"))
	if id == "" {
		id = strings.TrimSpace(q.Get("node"))
	}
	return id
}

func (s *Server) isRemoteTargetNode(nodeID string) bool {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || strings.EqualFold(nodeID, "local") {
		return false
	}
	return nodeID != s.localNodeID()
}

func (s *Server) lookupNodeSnapshot(ctx context.Context, nodeID string) (*core.NodeSnapshot, error) {
	if s.deps.Store == nil {
		return nil, nil
	}
	snaps, err := s.deps.Store.ListLatestNodeSnapshots(ctx)
	if err != nil {
		return nil, err
	}
	for key, snap := range snaps {
		if snap.NodeID == nodeID || key == nodeID {
			cp := snap
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	nodeID := s.requestedNodeID(r)
	if s.isRemoteTargetNode(nodeID) {
		snap, err := s.lookupNodeSnapshot(r.Context(), nodeID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		var ports []core.PortExposure
		if snap != nil {
			ports = snap.Ports
		}
		if ports == nil {
			ports = []core.PortExposure{}
		}
		writeJSON(w, http.StatusOK, ports)
		return
	}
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
	nodeID := s.requestedNodeID(r)
	if s.isRemoteTargetNode(nodeID) {
		snap, err := s.lookupNodeSnapshot(r.Context(), nodeID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		var services []core.ServiceStatus
		if snap != nil {
			services = snap.Services
		}
		if services == nil {
			services = []core.ServiceStatus{}
		}
		writeJSON(w, http.StatusOK, services)
		return
	}
	var services []core.ServiceStatus
	if s.deps.ServicesFn != nil {
		services = s.deps.ServicesFn(r.Context())
	}
	if services == nil {
		services = []core.ServiceStatus{}
	}
	writeJSON(w, http.StatusOK, services)
}
