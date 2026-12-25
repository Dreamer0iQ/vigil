package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	minTrustTTLDays = 1
	maxTrustTTLDays = 365
)

var reSafeServiceUnit = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]+$`)

func isSafeServiceUnitName(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed != "" &&
		trimmed != "." &&
		trimmed != ".." &&
		!strings.HasPrefix(trimmed, "-") &&
		len(trimmed) <= 128 &&
		reSafeServiceUnit.MatchString(trimmed)
}

// extractValidatedServiceFromIncident extracts a validated systemd unit strictly from
// collector-authored incident Evidence JSON or immutable ":systemd:" Fingerprint.
// It NEVER falls back to inc.Source or LLM-authored ProposedPlan.
func extractValidatedServiceFromIncident(inc *core.Incident) (string, error) {
	if inc == nil {
		return "", errors.New("incident required")
	}
	var raw map[string]any
	if json.Unmarshal([]byte(inc.Evidence), &raw) == nil && raw != nil {
		for _, k := range []string{"unit", "service", "systemd_unit", "name"} {
			if v, ok := raw[k].(string); ok && isSafeServiceUnitName(v) {
				return strings.TrimSpace(v), nil
			}
		}
		if list, ok := raw["services"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if isSafeServiceUnitName(v) {
						return strings.TrimSpace(v), nil
					}
				case map[string]any:
					for _, k := range []string{"unit", "service", "systemd_unit", "name"} {
						if s, ok := v[k].(string); ok && isSafeServiceUnitName(s) {
							return strings.TrimSpace(s), nil
						}
					}
				}
			}
		}
	}

	fp := strings.TrimSpace(inc.Fingerprint)
	fpLower := strings.ToLower(fp)
	if idx := strings.Index(fpLower, ":systemd:"); idx >= 0 {
		cand := strings.TrimSpace(fp[idx+len(":systemd:"):])
		if isSafeServiceUnitName(cand) {
			return cand, nil
		}
	}

	return "", fmt.Errorf("no validated service unit found in incident %s evidence", inc.ID)
}

func isAllowedResolveAction(action core.RecommendedAction) bool {
	switch action {
	case core.ActionResolve,
		core.ActionContain,
		core.ActionDisableService,
		core.ActionFreeze,
		core.ActionCloudKill,
		core.ActionManual:
		return true
	default:
		return false
	}
}

func isAllowedTrustScope(scope string) bool {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case "fingerprint", "ip", "port", "service", "process", "path", "cve",
		"exposure", "intrusion", "survival", "services", "ddos_logs", "vulns":
		return true
	default:
		return false
	}
}

// isOverlyBroadTrustMatchExpr rejects global wildcard expressions (e.g. "*", "**",
// "*.*", "*:*", "*/*", "/*", "?", "0.0.0.0/0", "::/0") that would silently suppress
// every alert across a trust scope.
func isOverlyBroadTrustMatchExpr(expr string) bool {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return true
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil && pfx.Bits() == 0 {
		return true
	}
	if strings.ContainsAny(trimmed, "*?") {
		for _, r := range trimmed {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				return false
			}
		}
		return true
	}
	return false
}

func validateTrustTTLDays(ttlDays, days *int, defaultDays int) (int, error) {
	if ttlDays != nil {
		if *ttlDays < minTrustTTLDays || *ttlDays > maxTrustTTLDays {
			return 0, fmt.Errorf("ttl_days must be between %d and %d", minTrustTTLDays, maxTrustTTLDays)
		}
		return *ttlDays, nil
	}
	if days != nil {
		if *days < minTrustTTLDays || *days > maxTrustTTLDays {
			return 0, fmt.Errorf("days must be between %d and %d", minTrustTTLDays, maxTrustTTLDays)
		}
		return *days, nil
	}
	if defaultDays < minTrustTTLDays {
		defaultDays = 30
	}
	if defaultDays > maxTrustTTLDays {
		defaultDays = maxTrustTTLDays
	}
	return defaultDays, nil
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		core.IncidentStatusMuted,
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

	var req struct {
		Action  string `json:"action"`
		Service string `json:"service"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	reqAction := core.RecommendedAction(strings.ToLower(strings.TrimSpace(req.Action)))
	if reqAction != "" && !isAllowedResolveAction(reqAction) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unsupported action %q", req.Action))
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	if isIncidentResolveBlocked(inc.Status) {
		writeError(w, http.StatusConflict, fmt.Sprintf("incident %s is already closed or resolving (status: %s)", id, inc.Status))
		return
	}

	action := reqAction
	if action == "" {
		if isAllowedResolveAction(inc.RecommendedAction) {
			action = inc.RecommendedAction
		} else {
			action = core.ActionResolve
		}
	}

	var disableSvc string
	if s.deps.AgentEngine == nil && action == core.ActionDisableService && s.deps.DisableServiceFn != nil {
		if svc := strings.TrimSpace(req.Service); svc != "" {
			if !isSafeServiceUnitName(svc) {
				writeError(w, http.StatusBadRequest, "invalid service unit name")
				return
			}
			disableSvc = svc
		} else {
			extracted, extractErr := extractValidatedServiceFromIncident(inc)
			if extractErr != nil {
				writeError(w, http.StatusBadRequest, extractErr.Error())
				return
			}
			disableSvc = extracted
		}
	}

	claimed := false
	if atomicStore, ok := s.deps.Store.(core.IncidentAtomicStore); ok {
		var claimErr error
		claimed, claimErr = atomicStore.ClaimIncidentForResolve(r.Context(), id)
		if claimErr != nil {
			writeError(w, http.StatusInternalServerError, s.redact(claimErr.Error()))
			return
		}
		if !claimed {
			writeError(w, http.StatusConflict, fmt.Sprintf("incident %s is already closed or resolving", id))
			return
		}
	}

	revertClaim := func() {
		if !claimed {
			return
		}
		rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if cur, getErr := s.deps.Store.GetIncident(rCtx, id); getErr == nil && cur != nil && cur.Status == core.IncidentStatusResolving {
			_ = s.deps.Store.UpdateIncidentStatus(rCtx, id, core.IncidentStatusOpen)
		}
	}

	if s.deps.AgentEngine != nil {
		updated, err := s.deps.AgentEngine.ExecuteResolve(r.Context(), inc, action)
		if err != nil {
			revertClaim()
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
		if updated != nil {
			inc = updated
		}
	} else {
		if action == core.ActionDisableService && s.deps.DisableServiceFn != nil {
			if err := s.deps.DisableServiceFn(r.Context(), inc.NodeID, disableSvc); err != nil {
				revertClaim()
				writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
				return
			}
		}
		newStatus := core.IncidentStatusResolved
		if action == core.ActionContain || action == core.ActionFreeze || action == core.ActionCloudKill {
			newStatus = core.IncidentStatusContained
		}
		if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, newStatus); err != nil {
			revertClaim()
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}

	cfg := s.snapshotConfig()
	var req struct {
		Scope     string `json:"scope"`
		MatchExpr string `json:"match_expr"`
		Note      string `json:"note"`
		TTLDays   *int   `json:"ttl_days"`
		Days      *int   `json:"days"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "fingerprint"
	}
	if !isAllowedTrustScope(scope) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid trust scope %q", req.Scope))
		return
	}
	matchExpr := strings.TrimSpace(req.MatchExpr)
	if matchExpr == "" {
		matchExpr = inc.Fingerprint
	}
	if matchExpr == "" {
		matchExpr = inc.ID
	}
	if isOverlyBroadTrustMatchExpr(matchExpr) {
		writeError(w, http.StatusBadRequest, "wildcard-only match_expr is not allowed")
		return
	}
	ttlDays, ttlErr := validateTrustTTLDays(req.TTLDays, req.Days, cfg.Security.TrustTTLDays)
	if ttlErr != nil {
		writeError(w, http.StatusBadRequest, ttlErr.Error())
		return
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
	prevStatus := inc.Status
	if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, core.IncidentStatusIgnored); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if revErr := s.deps.Store.UpdateIncidentStatus(rCtx, id, prevStatus); revErr != nil {
			slog.Warn("web: failed to revert incident status after SaveTrustRule error", "incident_id", id, "prev_status", prevStatus, "err", s.redact(revErr.Error()))
		}
		cancel()
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}

	var req struct {
		Hours int    `json:"hours"`
		Note  string `json:"note"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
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
	prevStatus := inc.Status
	if err := s.deps.Store.UpdateIncidentStatus(r.Context(), id, core.IncidentStatusMuted); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
		rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if revErr := s.deps.Store.UpdateIncidentStatus(rCtx, id, prevStatus); revErr != nil {
			slog.Warn("web: failed to revert incident status after SaveTrustRule error", "incident_id", id, "prev_status", prevStatus, "err", s.redact(revErr.Error()))
		}
		cancel()
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
