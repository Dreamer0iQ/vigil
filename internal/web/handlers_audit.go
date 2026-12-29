package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"vigil/internal/actions"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/policy"
)

var defaultAuditActionRegistry = actions.NewDefaultRegistry()

func isAuditActionUndoable(a core.ActionRecord, now time.Time) bool {
	return policy.CanUndoAction(a, now) && defaultAuditActionRegistry.IsReversibleSnapshot(a.ActionType, a.SnapshotJSON)
}

func (s *Server) saveAuditAction(ctx context.Context, rec *core.ActionRecord) string {
	if s.deps.Store == nil || rec == nil {
		return ""
	}
	if err := s.deps.Store.SaveAction(ctx, rec); err != nil {
		safeErr := s.redact(netguard.SanitizeURLError(err).Error())
		slog.Error("web: failed to persist audit action",
			"action_type", rec.ActionType,
			"node_id", rec.NodeID,
			"target", rec.Target,
			"err", safeErr,
		)
		return "audit log persistence failed: " + safeErr
	}
	return ""
}

type auditActionResponse struct {
	core.ActionRecord
	CanUndo    bool `json:"can_undo"`
	CanConfirm bool `json:"can_confirm"`
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []auditActionResponse{})
		return
	}
	q := r.URL.Query()
	limit := parseIntQuery(q.Get("limit"), 100, 1, 500)
	records, err := s.deps.Store.ListActions(r.Context(), q.Get("incident_id"), q.Get("node_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	now := time.Now().UTC()
	out := make([]auditActionResponse, len(records))
	for i, a := range records {
		out[i] = auditActionResponse{
			ActionRecord: a,
			CanUndo:      isAuditActionUndoable(a, now),
			CanConfirm:   policy.CanConfirmAction(a, now),
		}
	}
	writeJSON(w, http.StatusOK, out)
}

type auditMetadataResponse struct {
	Descriptors              []actions.Descriptor `json:"descriptors"`
	NonReversibleActionTypes []string             `json:"non_reversible_action_types"`
}

func (s *Server) handleAuditMetadata(w http.ResponseWriter, r *http.Request) {
	descriptors := actions.NewDefaultRegistry().Metadata()
	nonReversible := make([]string, 0, len(descriptors))
	for _, d := range descriptors {
		if !d.Reversible {
			nonReversible = append(nonReversible, d.Name)
		}
	}
	writeJSON(w, http.StatusOK, auditMetadataResponse{
		Descriptors:              descriptors,
		NonReversibleActionTypes: nonReversible,
	})
}

func (s *Server) applyAuditDecision(
	w http.ResponseWriter,
	r *http.Request,
	fn func(ctx context.Context, id string) error,
	targetStatus string,
	unconfiguredMsg string,
) {
	id := r.PathValue("id")
	if fn != nil {
		if err := fn(r.Context(), id); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			if errors.Is(err, policy.ErrActionNotUndoable) {
				writeError(w, http.StatusConflict, s.redact(err.Error()))
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	} else if s.deps.Store != nil {
		if err := s.deps.Store.UpdateActionStatus(r.Context(), id, targetStatus); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	} else {
		writeError(w, http.StatusNotImplemented, unconfiguredMsg)
		return
	}
	s.publish("audit", "", "", map[string]any{"action_id": id, "status": targetStatus})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "status": targetStatus})
}

func (s *Server) handleUndoAudit(w http.ResponseWriter, r *http.Request) {
	s.applyAuditDecision(w, r, s.deps.UndoFn, core.ActionStatusUndone, "undo handler not configured")
}

func (s *Server) handleConfirmAudit(w http.ResponseWriter, r *http.Request) {
	s.applyAuditDecision(w, r, s.deps.ConfirmFn, core.ActionStatusConfirmed, "confirm handler not configured")
}

func (s *Server) handleListTrust(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.TrustRule{})
		return
	}
	rules, err := s.deps.Store.ListTrustRules(r.Context(), r.URL.Query().Get("scope"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		TTLDays   *int       `json:"ttl_days"`
		Days      *int       `json:"days"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	matchExpr := strings.TrimSpace(req.MatchExpr)
	if scope == "" || matchExpr == "" {
		writeError(w, http.StatusBadRequest, "scope and match_expr are required")
		return
	}
	if !isAllowedTrustScope(scope) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid trust scope %q", req.Scope))
		return
	}
	if err := core.ValidateTrustRuleMatchExpr(matchExpr); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	cfg := s.snapshotConfig()
	now := time.Now().UTC()
	var exp *time.Time
	if req.ExpiresAt != nil {
		t := req.ExpiresAt.UTC()
		if !t.After(now) || t.After(now.Add(maxTrustTTLDays*24*time.Hour)) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("expires_at must be in the future and within %d days", maxTrustTTLDays))
			return
		}
		exp = &t
	} else {
		ttlDays, ttlErr := validateTrustTTLDays(req.TTLDays, req.Days, cfg.Security.TrustTTLDays)
		if ttlErr != nil {
			writeError(w, http.StatusBadRequest, ttlErr.Error())
			return
		}
		t := now.Add(time.Duration(ttlDays) * 24 * time.Hour)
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
