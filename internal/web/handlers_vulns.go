package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/policy"
)

type vulnActionResponse struct {
	*core.VulnFinding
	AuditWarning string `json:"audit_warning,omitempty"`
}

func vulnServiceLockKey(nodeID, svc string) string {
	normNode := strings.ToLower(strings.TrimSpace(nodeID))
	normSvc := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(svc)), ".service")
	return "svc:" + normNode + ":" + normSvc
}

func (s *Server) handleListVulns(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeJSON(w, http.StatusOK, []core.VulnFinding{})
		return
	}
	q := r.URL.Query()
	vulns, err := s.deps.Store.ListVulns(r.Context(), q.Get("node_id"), q.Get("status"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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

	var (
		findings []core.VulnFinding
		err      error
		pubNode  string
	)
	if s.isRemoteTargetNode(nodeID) {
		if s.deps.VulnScanNodeFn == nil {
			writeError(w, http.StatusNotImplemented, "remote vulnerability scanner not configured")
			return
		}
		pubNode = nodeID
		findings, err = s.deps.VulnScanNodeFn(r.Context(), nodeID)
	} else if s.deps.VulnScanNodeFn != nil {
		pubNode = s.localNodeID()
		findings, err = s.deps.VulnScanNodeFn(r.Context(), pubNode)
	} else if s.deps.VulnScanFn != nil {
		pubNode = s.localNodeID()
		findings, err = s.deps.VulnScanFn(r.Context())
	} else {
		writeError(w, http.StatusNotImplemented, "vulnerability scanner not configured")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	for i := range findings {
		if findings[i].Status == "" {
			findings[i].Status = core.VulnStatusOpen
		}
	}
	sortVulns(findings)
	if findings == nil {
		findings = []core.VulnFinding{}
	}
	s.publish("vuln_scan", pubNode, "", map[string]any{"count": len(findings), "node_id": pubNode})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"node_id": pubNode,
		"count":   len(findings),
		"vulns":   findings,
	})
}

type vulnServiceToggleSpec struct {
	unconfiguredMsg string
	missingSvcMsg   string
	targetStatus    string
	auditActionType string
	serviceFn       func(ctx context.Context, nodeID, service string) error
}

func (s *Server) toggleVulnServiceState(w http.ResponseWriter, r *http.Request, spec vulnServiceToggleSpec) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	if spec.serviceFn == nil {
		writeError(w, http.StatusNotImplemented, spec.unconfiguredMsg)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "vulnerability id is required")
		return
	}

	unlockVuln := s.vulnLocks.lock("vuln:" + id)
	defer unlockVuln()

	v, err := s.deps.Store.GetVuln(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vulnerability not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	svc := strings.TrimSpace(v.Service)
	if svc == "" {
		writeError(w, http.StatusBadRequest, spec.missingSvcMsg)
		return
	}
	if !strings.EqualFold(svc, "system") {
		if !isSafeServiceUnitName(svc) {
			writeError(w, http.StatusBadRequest, "invalid service unit name")
			return
		}
		unlockSvc := s.vulnLocks.lock(vulnServiceLockKey(v.NodeID, svc))
		defer unlockSvc()

		if err := spec.serviceFn(r.Context(), v.NodeID, svc); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, spec.targetStatus); err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	v.Status = spec.targetStatus
	v.UpdatedAt = time.Now().UTC()
	params, _ := json.Marshal(map[string]any{"vuln_id": v.ID, "cve": v.CVE, "service": svc})
	auditWarn := s.saveAuditAction(r.Context(), &core.ActionRecord{
		ID:         newID("act"),
		NodeID:     v.NodeID,
		ActionType: spec.auditActionType,
		Target:     svc,
		ParamsJSON: string(params),
		Status:     core.ActionStatusApplied,
		CreatedAt:  v.UpdatedAt,
	})
	s.publish("vuln", v.NodeID, "", v)
	writeJSON(w, http.StatusOK, vulnActionResponse{
		VulnFinding:  v,
		AuditWarning: auditWarn,
	})
}

func (s *Server) handleQuarantineVuln(w http.ResponseWriter, r *http.Request) {
	s.toggleVulnServiceState(w, r, vulnServiceToggleSpec{
		unconfiguredMsg: "service quarantine not configured",
		missingSvcMsg:   "vulnerability has no associated service to quarantine",
		targetStatus:    core.VulnStatusQuarantined,
		auditActionType: "vuln_quarantine",
		serviceFn:       s.deps.DisableServiceFn,
	})
}

func (s *Server) handleRestoreVuln(w http.ResponseWriter, r *http.Request) {
	s.toggleVulnServiceState(w, r, vulnServiceToggleSpec{
		unconfiguredMsg: "service restore not configured",
		missingSvcMsg:   "vulnerability has no associated service to restore",
		targetStatus:    core.VulnStatusOpen,
		auditActionType: "vuln_restore",
		serviceFn:       s.deps.RestoreServiceFn,
	})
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
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}

	var req struct {
		Days int    `json:"days"`
		Note string `json:"note"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	days := req.Days
	if days <= 0 {
		days = 7
	}
	if days > 365 {
		days = 365
	}
	matchExpr := strings.TrimSpace(v.CVE)
	if err := core.ValidateTrustRuleMatchExpr(matchExpr); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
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
		MatchExpr: matchExpr,
		Note:      note,
		ExpiresAt: &exp,
		CreatedAt: now,
	}
	if atomicStore, ok := s.deps.Store.(core.TrustRuleAtomicStore); ok {
		if err := atomicStore.SaveTrustRuleAndUpdateVuln(r.Context(), rule, id, core.VulnStatusAccepted); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "vulnerability not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	} else {
		prevStatus := v.Status
		if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusAccepted); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "vulnerability not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		if err := s.deps.Store.SaveTrustRule(r.Context(), rule); err != nil {
			rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if revErr := s.deps.Store.UpdateVulnStatus(rCtx, id, prevStatus); revErr != nil {
				slog.Warn("web: failed to revert vuln status after SaveTrustRule error", "vuln_id", id, "prev_status", prevStatus, "err", s.redact(revErr.Error()))
			}
			cancel()
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	}
	v.Status = core.VulnStatusAccepted
	v.UpdatedAt = now
	s.publish("vuln", v.NodeID, "", v)
	writeJSON(w, http.StatusOK, map[string]any{
		"vuln":       v,
		"trust_rule": rule,
	})
}

func vulnPatchErrorStatus(err error) int {
	if errors.Is(err, core.ErrNotFound) {
		return http.StatusNotFound
	}
	if errors.Is(err, policy.ErrAntiLockout) || errors.Is(err, policy.ErrDangerousAction) {
		return http.StatusForbidden
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "quarantined") || strings.Contains(lower, "not open") || strings.Contains(lower, "cannot be patched") {
		return http.StatusConflict
	}
	if strings.Contains(lower, "invalid ") || strings.Contains(lower, "required") || strings.Contains(lower, "kernel package") || strings.Contains(lower, "dry-run") {
		return http.StatusBadRequest
	}
	if strings.Contains(lower, "policy denied") || strings.Contains(lower, "refused") {
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

func (s *Server) handlePlanVulnPatch(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	if s.deps.PlanVulnPatchFn == nil {
		writeError(w, http.StatusNotImplemented, "patch pre-flight planner not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "vulnerability id is required")
		return
	}
	releasePlanning, claimed := tryClaimInFlight(&s.planningVulns, id)
	if !claimed {
		writeError(w, http.StatusConflict, fmt.Sprintf("patch plan for vulnerability %s is already running", id))
		return
	}
	defer releasePlanning()

	releaseLimit, allowed := acquireOperationLimit(
		s.patchPlanSem,
		s.patchPlanLimiter,
		"global",
		w,
		"too many concurrent patch pre-flight checks in progress; retry shortly",
		"patch pre-flight rate limit exceeded; retry shortly",
	)
	if !allowed {
		return
	}
	defer releaseLimit()

	plan, err := s.deps.PlanVulnPatchFn(r.Context(), id)
	if err != nil {
		writeError(w, vulnPatchErrorStatus(err), s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	writeJSON(w, http.StatusOK, plan)
}

func (s *Server) handleApplyVulnPatch(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	if s.deps.ApplyVulnPatchFn == nil {
		writeError(w, http.StatusNotImplemented, "package patching not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "vulnerability id is required")
		return
	}
	v, err := s.deps.Store.GetVuln(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "vulnerability not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	nodeKey := strings.ToLower(strings.TrimSpace(v.NodeID))
	if nodeKey == "" {
		nodeKey = "local"
	}
	lockKey := "vuln-patch:" + nodeKey
	unlockPatch := s.vulnLocks.lock(lockKey)
	defer unlockPatch()

	res, err := s.deps.ApplyVulnPatchFn(r.Context(), id)
	if err != nil {
		writeError(w, vulnPatchErrorStatus(err), s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	if res != nil && res.OK {
		if updated, getErr := s.deps.Store.GetVuln(r.Context(), id); getErr == nil && updated != nil {
			s.publish("vuln", updated.NodeID, "", updated)
		}
	}
	writeJSON(w, http.StatusOK, res)
}
