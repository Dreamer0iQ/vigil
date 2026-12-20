package web

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"vigil/internal/core"
)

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

func isIncidentResolveBlocked(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.IncidentStatusResolving,
		core.IncidentStatusResolved,
		core.IncidentStatusContained,
		core.IncidentStatusIgnored,
		"false_positive":
		return true
	default:
		return false
	}
}

func (s *Server) handleResolveIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if _, loaded := s.resolvingIncidents.LoadOrStore(id, struct{}{}); loaded {
		writeError(w, http.StatusConflict, fmt.Sprintf("incident %s is already being resolved", id))
		return
	}
	defer s.resolvingIncidents.Delete(id)

	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if isIncidentResolveBlocked(inc.Status) {
		writeError(w, http.StatusConflict, fmt.Sprintf("incident %s is already closed or resolving (status: %s)", id, inc.Status))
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
		Days      int    `json:"days"`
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
	if ttlDays <= 0 && req.Days > 0 {
		ttlDays = req.Days
	}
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
