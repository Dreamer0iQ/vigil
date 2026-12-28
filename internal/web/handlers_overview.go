package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

const defaultAgentRequestTimeout = 90 * time.Second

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

func (s *Server) handleListCronJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nodeFilter := strings.TrimSpace(q.Get("node"))
	if nodeFilter == "" {
		nodeFilter = strings.TrimSpace(q.Get("node_id"))
	}

	jobs := make([]core.CronJob, 0)
	seenLocalSnap := false
	localNode := s.localNodeID()

	appendJobs := func(defaultNode string, in []core.CronJob) {
		for _, job := range in {
			if strings.TrimSpace(job.NodeID) == "" {
				job.NodeID = defaultNode
			}
			if nodeFilter != "" && job.NodeID != nodeFilter {
				continue
			}
			if job.Command != "" {
				job.Command = s.redact(job.Command)
			}
			if job.RiskReason != "" {
				job.RiskReason = s.redact(job.RiskReason)
			}
			jobs = append(jobs, job)
		}
	}

	if s.deps.Store != nil {
		snaps, err := s.deps.Store.ListLatestNodeSnapshots(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		for snapKey, snap := range snaps {
			snapNodeID := strings.TrimSpace(snap.NodeID)
			if snapNodeID == "" {
				snapNodeID = strings.TrimSpace(snapKey)
			}
			if snapNodeID == localNode || snapKey == localNode {
				seenLocalSnap = true
			}
			if nodeFilter != "" && snapNodeID != nodeFilter && snapKey != nodeFilter {
				continue
			}
			appendJobs(snapNodeID, snap.CronJobs)
		}
	}

	if !seenLocalSnap && s.deps.CronFn != nil && (nodeFilter == "" || nodeFilter == localNode) {
		appendJobs(localNode, s.deps.CronFn(r.Context()))
	}

	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].Suspicious != jobs[j].Suspicious {
			return jobs[i].Suspicious
		}
		if jobs[i].NodeID != jobs[j].NodeID {
			return jobs[i].NodeID < jobs[j].NodeID
		}
		if jobs[i].Kind != jobs[j].Kind {
			return jobs[i].Kind < jobs[j].Kind
		}
		if jobs[i].Source != jobs[j].Source {
			return jobs[i].Source < jobs[j].Source
		}
		return jobs[i].Command < jobs[j].Command
	})

	suspicious := 0
	for _, job := range jobs {
		if job.Suspicious {
			suspicious++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cron_jobs":  jobs,
		"total":      len(jobs),
		"suspicious": suspicious,
	})
}

func (s *Server) handleHunt(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = s.localNodeID()
	}
	huntCtx, cancel := context.WithTimeout(r.Context(), defaultAgentRequestTimeout)
	defer cancel()
	inc, err := s.deps.AgentEngine.RunThreatHunt(huntCtx, nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	s.publish("hunt", nodeID, "", inc)
	if inc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": inc})
}

func (s *Server) handleClean(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = s.localNodeID()
	}
	cleanCtx, cancel := context.WithTimeout(r.Context(), defaultAgentRequestTimeout)
	defer cancel()
	inc, err := s.deps.AgentEngine.AnalyzeDiskHygiene(cleanCtx, nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	s.publish("disk_hygiene", nodeID, "", inc)
	if inc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": inc})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = s.requestedNodeID(r)
	}
	if s.isRemoteTargetNode(nodeID) {
		if s.deps.ScanNodeFn == nil {
			writeError(w, http.StatusNotImplemented, "remote node scan not configured")
			return
		}
		if err := s.deps.ScanNodeFn(r.Context(), nodeID); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
		s.publish("scan", nodeID, "", map[string]any{"ok": true, "node_id": nodeID})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": nodeID})
		return
	}
	localNode := s.localNodeID()
	if s.deps.ScanNodeFn != nil {
		if err := s.deps.ScanNodeFn(r.Context(), localNode); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	} else if s.deps.ScanFn != nil {
		if err := s.deps.ScanFn(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	} else {
		writeError(w, http.StatusNotImplemented, "scan handler not configured")
		return
	}
	s.publish("scan", localNode, "", map[string]any{"ok": true, "node_id": localNode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node_id": localNode})
}

func (s *Server) handleWorkWindow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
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
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" {
		writeError(w, http.StatusBadRequest, "prompt is required")
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = s.localNodeID()
	}
	askTimeoutCtx, cancel := context.WithTimeout(r.Context(), defaultAgentRequestTimeout)
	defer cancel()
	askCtx := agent.WithChatScope(askTimeoutCtx, s.webChatScope(r))
	answer, err := s.deps.AgentEngine.AskChat(askCtx, nodeID, prompt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": nodeID,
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
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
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

func (s *Server) handleGetAutonomy(w http.ResponseWriter, _ *http.Request) {
	cfg := s.snapshotConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"autonomous_mode": cfg.Policy.AutonomousMode,
	})
}

func (s *Server) handleSetAutonomy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutonomousMode *bool `json:"autonomous_mode"`
		Enabled        *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.AutonomousMode != nil && req.Enabled != nil && *req.AutonomousMode != *req.Enabled {
		writeError(w, http.StatusBadRequest, "conflicting autonomous_mode and enabled values")
		return
	}
	var target *bool
	if req.AutonomousMode != nil {
		target = req.AutonomousMode
	} else if req.Enabled != nil {
		target = req.Enabled
	}
	if target == nil {
		writeError(w, http.StatusBadRequest, "autonomous_mode (boolean) is required")
		return
	}

	if s.deps.SetAutonomousModeFn != nil {
		if err := s.deps.SetAutonomousModeFn(r.Context(), *target); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	} else {
		if s.deps.UpdateConfigFn != nil {
			if _, err := s.deps.UpdateConfigFn(func(cur config.Config) (config.Config, error) {
				cur.Policy.AutonomousMode = *target
				return cur, nil
			}); err != nil {
				writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
				return
			}
		} else {
			s.cfgUpdateMu.Lock()
			var next config.Config
			s.cfgMu.RLock()
			if s.deps.Config != nil {
				next = *s.deps.Config
			}
			s.cfgMu.RUnlock()
			next.Policy.AutonomousMode = *target

			if s.deps.OnConfigUpdate != nil {
				cfgCopy := next
				if err := s.deps.OnConfigUpdate(&cfgCopy); err != nil {
					s.cfgUpdateMu.Unlock()
					writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
					return
				}
				next = cfgCopy
			}
			s.cfgMu.Lock()
			if s.deps.Config != nil {
				*s.deps.Config = next
			}
			s.cfgMu.Unlock()
			s.cfgUpdateMu.Unlock()
		}

		nodeID := s.localNodeID()
		now := time.Now().UTC()
		if s.deps.Store != nil {
			_ = s.deps.Store.SaveAction(r.Context(), &core.ActionRecord{
				ID:         newID("act"),
				NodeID:     nodeID,
				ActionType: "autonomy_toggle",
				Target:     "policy",
				ParamsJSON: fmt.Sprintf(`{"autonomous_mode":%t}`, *target),
				Status:     core.ActionStatusApplied,
				CreatedAt:  now,
			})
		}
		s.publish("autonomy_updated", nodeID, "", map[string]any{"autonomous_mode": *target})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"autonomous_mode": *target,
	})
}

func (s *Server) handleGetAIMode(w http.ResponseWriter, _ *http.Request) {
	cfg := s.snapshotConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ai_mode": cfg.Provider.EffectiveAIMode(),
	})
}

func (s *Server) handleSetAIMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AIMode *string `json:"ai_mode"`
		Mode   *string `json:"mode"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.AIMode != nil && req.Mode != nil {
		m1, ok1 := config.NormalizeAIMode(*req.AIMode)
		m2, ok2 := config.NormalizeAIMode(*req.Mode)
		if !ok1 || !ok2 || m1 != m2 {
			writeError(w, http.StatusBadRequest, "conflicting ai_mode and mode values")
			return
		}
	}
	var raw string
	switch {
	case req.AIMode != nil:
		raw = *req.AIMode
	case req.Mode != nil:
		raw = *req.Mode
	default:
		writeError(w, http.StatusBadRequest, "ai_mode (eco, balanced, or deep) is required")
		return
	}
	mode, ok := config.NormalizeAIMode(raw)
	if !ok {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid ai_mode %q (expected eco, balanced, or deep)", raw))
		return
	}

	if s.deps.SetAIModeFn != nil {
		applied, err := s.deps.SetAIModeFn(r.Context(), mode)
		if err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
		mode = applied
	} else {
		if s.deps.UpdateConfigFn != nil {
			if _, err := s.deps.UpdateConfigFn(func(cur config.Config) (config.Config, error) {
				cur.Provider.AIMode = mode
				return cur, nil
			}); err != nil {
				writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
				return
			}
		} else {
			s.cfgUpdateMu.Lock()
			var next config.Config
			s.cfgMu.RLock()
			if s.deps.Config != nil {
				next = *s.deps.Config
			}
			s.cfgMu.RUnlock()
			next.Provider.AIMode = mode

			if s.deps.OnConfigUpdate != nil {
				cfgCopy := next
				if err := s.deps.OnConfigUpdate(&cfgCopy); err != nil {
					s.cfgUpdateMu.Unlock()
					writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
					return
				}
				next = cfgCopy
			}
			s.cfgMu.Lock()
			if s.deps.Config != nil {
				*s.deps.Config = next
			}
			s.cfgMu.Unlock()
			s.cfgUpdateMu.Unlock()
		}

		nodeID := s.localNodeID()
		now := time.Now().UTC()
		if s.deps.Store != nil {
			_ = s.deps.Store.SaveAction(r.Context(), &core.ActionRecord{
				ID:         newID("act"),
				NodeID:     nodeID,
				ActionType: "ai_mode_change",
				Target:     "provider",
				ParamsJSON: fmt.Sprintf(`{"ai_mode":%q}`, mode),
				Status:     core.ActionStatusApplied,
				CreatedAt:  now,
			})
		}
		s.publish("ai_mode_updated", nodeID, "", map[string]any{"ai_mode": mode})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"ai_mode": mode,
	})
}
