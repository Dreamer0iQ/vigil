package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"vigil/internal/agent"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/netguard"
)

const defaultAgentRequestTimeout = 90 * time.Second

func (s *Server) runAgentNodeIncidentOp(w http.ResponseWriter, r *http.Request, eventType string, fn func(ctx context.Context, nodeID string) (*core.Incident, error)) {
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
	opCtx, cancel := context.WithTimeout(r.Context(), defaultAgentRequestTimeout)
	defer cancel()
	inc, err := fn(opCtx, nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	s.publish(eventType, nodeID, "", inc)
	if inc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "incident": inc})
}

func (s *Server) handleHunt(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	s.runAgentNodeIncidentOp(w, r, "hunt", s.deps.AgentEngine.RunThreatHunt)
}

func (s *Server) handleClean(w http.ResponseWriter, r *http.Request) {
	if s.deps.AgentEngine == nil {
		writeError(w, http.StatusNotImplemented, "agent engine not configured")
		return
	}
	s.runAgentNodeIncidentOp(w, r, "disk_hygiene", s.deps.AgentEngine.AnalyzeDiskHygiene)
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
		if _, err := s.updateConfigAtomic(func(cur config.Config) (config.Config, error) {
			cur.Policy.AutonomousMode = *target
			return cur, nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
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
		if _, err := s.updateConfigAtomic(func(cur config.Config) (config.Config, error) {
			cur.Provider.AIMode = mode
			return cur, nil
		}); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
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
