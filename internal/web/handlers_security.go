package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/netguard"
	"vigil/internal/policy"
)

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

func (s *Server) handleQuarantineVuln(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	if s.deps.DisableServiceFn == nil {
		writeError(w, http.StatusNotImplemented, "service quarantine not configured")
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
		writeError(w, http.StatusBadRequest, "vulnerability has no associated service to quarantine")
		return
	}
	if !strings.EqualFold(svc, "system") {
		if !isSafeServiceUnitName(svc) {
			writeError(w, http.StatusBadRequest, "invalid service unit name")
			return
		}
		unlockSvc := s.vulnLocks.lock(vulnServiceLockKey(v.NodeID, svc))
		defer unlockSvc()

		if err := s.deps.DisableServiceFn(r.Context(), v.NodeID, svc); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusQuarantined); err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	v.Status = core.VulnStatusQuarantined
	v.UpdatedAt = time.Now().UTC()
	params, _ := json.Marshal(map[string]any{"vuln_id": v.ID, "cve": v.CVE, "service": svc})
	auditWarn := s.saveAuditAction(r.Context(), &core.ActionRecord{
		ID:         newID("act"),
		NodeID:     v.NodeID,
		ActionType: "vuln_quarantine",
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

func (s *Server) handleRestoreVuln(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	if s.deps.RestoreServiceFn == nil {
		writeError(w, http.StatusNotImplemented, "service restore not configured")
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
		writeError(w, http.StatusBadRequest, "vulnerability has no associated service to restore")
		return
	}
	if !strings.EqualFold(svc, "system") {
		if !isSafeServiceUnitName(svc) {
			writeError(w, http.StatusBadRequest, "invalid service unit name")
			return
		}
		unlockSvc := s.vulnLocks.lock(vulnServiceLockKey(v.NodeID, svc))
		defer unlockSvc()

		if err := s.deps.RestoreServiceFn(r.Context(), v.NodeID, svc); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
	}
	if err := s.deps.Store.UpdateVulnStatus(r.Context(), id, core.VulnStatusOpen); err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}
	v.Status = core.VulnStatusOpen
	v.UpdatedAt = time.Now().UTC()
	params, _ := json.Marshal(map[string]any{"vuln_id": v.ID, "cve": v.CVE, "service": svc})
	auditWarn := s.saveAuditAction(r.Context(), &core.ActionRecord{
		ID:         newID("act"),
		NodeID:     v.NodeID,
		ActionType: "vuln_restore",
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
	if _, loaded := s.planningVulns.LoadOrStore(id, struct{}{}); loaded {
		writeError(w, http.StatusConflict, fmt.Sprintf("patch plan for vulnerability %s is already running", id))
		return
	}
	defer s.planningVulns.Delete(id)

	if s.patchPlanSem != nil {
		select {
		case s.patchPlanSem <- struct{}{}:
			defer func() { <-s.patchPlanSem }()
		default:
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "too many concurrent patch pre-flight checks in progress; retry shortly")
			return
		}
	}
	if s.patchPlanLimiter != nil {
		if allowed, retryAfter := s.patchPlanLimiter.allow("global", time.Now()); !allowed {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeError(w, http.StatusTooManyRequests, "patch pre-flight rate limit exceeded; retry shortly")
			return
		}
	}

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

func (s *Server) collectNodes(ctx context.Context) []core.NodeInfo {
	byID := make(map[string]core.NodeInfo)
	if s.deps.HubDispatcher != nil {
		for _, n := range s.deps.HubDispatcher.ListNodes() {
			if n.ID != "" {
				byID[n.ID] = n
			}
		}
		// *hub.Server.ListNodes() already reads Store.ListNodes() and merges live heartbeats;
		// avoid executing a duplicate Store.ListNodes() query on every request.
		if _, isRealHub := s.deps.HubDispatcher.(*hub.Server); !isRealHub && s.deps.Store != nil {
			if stored, err := s.deps.Store.ListNodes(ctx); err == nil {
				for _, n := range stored {
					if n.ID == "" {
						continue
					}
					if _, exists := byID[n.ID]; !exists {
						byID[n.ID] = n
					}
				}
			}
		}
	} else if s.deps.Store != nil {
		if stored, err := s.deps.Store.ListNodes(ctx); err == nil {
			for _, n := range stored {
				if n.ID != "" {
					byID[n.ID] = n
				}
			}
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
		if _, port, err := net.SplitHostPort(listen); err == nil && isValidNumericPort(port) {
			return port
		}
		if port, ok := strings.CutPrefix(listen, ":"); ok && isValidNumericPort(port) {
			return port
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

func (s *Server) hubTLSFingerprint(cfg config.Config) string {
	if fpProvider, ok := s.deps.HubDispatcher.(interface{ TLSFingerprint() string }); ok {
		if fp := strings.TrimSpace(fpProvider.TLSFingerprint()); fp != "" {
			return fp
		}
	}
	if strings.TrimSpace(cfg.Hub.TLSCertPath) != "" {
		return ""
	}
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		return ""
	}
	caPath := filepath.Join(dataDir, "tls", "ca.crt")
	fp, err := hub.CertSHA256Fingerprint(caPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(fp)
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.TrimSpace(strings.Trim(strings.ToLower(host), "[]")), ".")
	if h == "" {
		return false
	}
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isValidJoinHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidNumericPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func extractValidatedRequestHost(rawHost string) (string, bool) {
	raw := strings.TrimSpace(rawHost)
	if raw == "" {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '\'' || c == '"' || c == '`' || c == '\\' {
			return "", false
		}
	}
	host := raw
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if !isValidNumericPort(p) {
			return "", false
		}
		host = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		if net.ParseIP(inner) == nil {
			return "", false
		}
		host = inner
	} else if strings.Contains(raw, ":") {
		if net.ParseIP(raw) == nil {
			return "", false
		}
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if !isValidJoinHost(host) {
		return "", false
	}
	return host, true
}

func extractNonWildcardListenHost(listenAddr string) (string, bool) {
	raw := strings.TrimSpace(listenAddr)
	if raw == "" {
		return "", false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else if strings.HasPrefix(raw, ":") {
		return "", false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || host == "*" {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			return "", false
		}
		return host, true
	}
	if !isValidJoinHost(host) {
		return "", false
	}
	return host, true
}

func joinHostsEqual(a, b string) bool {
	ipA := net.ParseIP(a)
	ipB := net.ParseIP(b)
	if ipA != nil && ipB != nil {
		return ipA.Equal(ipB)
	}
	if ipA != nil || ipB != nil {
		return false
	}
	normA := strings.ToLower(strings.TrimSuffix(a, "."))
	normB := strings.ToLower(strings.TrimSuffix(b, "."))
	return normA != "" && normA == normB
}

func isTrustedJoinFallbackHost(host string, cfg config.Config) bool {
	if !isValidJoinHost(host) {
		return false
	}
	if isLoopbackHost(host) {
		return true
	}
	for _, listenAddr := range []string{cfg.Hub.Listen, cfg.Web.Listen} {
		if listenHost, ok := extractNonWildcardListenHost(listenAddr); ok {
			if joinHostsEqual(host, listenHost) {
				return true
			}
		}
	}
	return false
}

const (
	installScriptURL        = "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"
	untrustedJoinHostErrMsg = "hub.url must be configured in config.yaml before generating remote node join commands (refusing untrusted Host header)"
)

func (s *Server) handleCreateNodeToken(w http.ResponseWriter, r *http.Request) {
	if s.deps.HubDispatcher == nil {
		writeError(w, http.StatusNotImplemented, "hub mode not enabled")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "node name is required")
		return
	}
	cfg := s.snapshotConfig()
	hubURL := strings.TrimSpace(cfg.Hub.URL)
	var warning string
	if hubURL == "" {
		host, ok := extractValidatedRequestHost(r.Host)
		if !ok || !isTrustedJoinFallbackHost(host, cfg) {
			writeError(w, http.StatusBadRequest, untrustedJoinHostErrMsg)
			return
		}
		scheme := "ws"
		if s.isHTTPS(r) || cfg.Hub.AutoTLS || strings.TrimSpace(cfg.Hub.TLSCertPath) != "" {
			scheme = "wss"
		}
		host = strings.Trim(host, "[]")
		hubURL = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, s.hubPort(cfg)))
		if isLoopbackHost(host) {
			warning = "hub.url is not configured and was derived from a loopback host; remote nodes cannot reach this URL. Configure hub.url (or run vigil setup --role hub --hub-url wss://<public-host>:8443) and update --join before running on a remote host."
		}
	}
	tok, err := s.deps.HubDispatcher.CreateJoinToken(name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	hubFP := s.hubFingerprint()
	tlsFP := s.hubTLSFingerprint(cfg)
	cmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- --join %s --token %s --node-name %s",
		installScriptURL, shellQuote(hubURL), shellQuote(tok), shellQuote(name))
	if hubFP != "" {
		cmd += " --hub-fp " + shellQuote(hubFP)
	}
	if tlsFP != "" {
		cmd += " --tls-fp " + shellQuote(tlsFP)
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
	if tlsFP != "" {
		resp["tls_fp"] = tlsFP
	}
	if warning != "" {
		resp["warning"] = warning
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

type nodeCloudRequest struct {
	Action          string  `json:"action"`
	Provider        *string `json:"provider"`
	CloudProvider   *string `json:"cloud_provider"`
	InstanceID      *string `json:"instance_id"`
	CloudInstanceID *string `json:"cloud_instance_id"`
}

func (r nodeCloudRequest) hasBindingFields() bool {
	return r.Provider != nil || r.CloudProvider != nil || r.InstanceID != nil || r.CloudInstanceID != nil
}

func (r nodeCloudRequest) resolvedBinding() (provider, instanceID string) {
	if r.Provider != nil {
		provider = *r.Provider
	} else if r.CloudProvider != nil {
		provider = *r.CloudProvider
	}
	if r.InstanceID != nil {
		instanceID = *r.InstanceID
	} else if r.CloudInstanceID != nil {
		instanceID = *r.CloudInstanceID
	}
	return strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(instanceID)
}

func isAllowedCloudProvider(provider string) bool {
	switch provider {
	case "", "hetzner", "proxmox", "webhook":
		return true
	default:
		return false
	}
}

func (s *Server) handleSetNodeCloudBinding(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	var req nodeCloudRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	s.applyNodeCloudBinding(w, r, nodeID, req)
}

func (s *Server) applyNodeCloudBinding(w http.ResponseWriter, r *http.Request, nodeID string, req nodeCloudRequest) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotImplemented, "store not configured")
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}
	provider, instanceID := req.resolvedBinding()
	if !isAllowedCloudProvider(provider) {
		writeError(w, http.StatusBadRequest, "invalid cloud provider (expected hetzner, proxmox, or webhook)")
		return
	}
	if provider == "" && instanceID != "" {
		writeError(w, http.StatusBadRequest, "provider is required when instance_id is set")
		return
	}
	if provider != "" && instanceID == "" {
		writeError(w, http.StatusBadRequest, "instance_id is required when provider is set")
		return
	}
	if provider != "" {
		if err := config.ValidateCloudInstanceID(provider, instanceID); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := s.deps.Store.SetNodeCloudBinding(r.Context(), nodeID, provider, instanceID); err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	if s.deps.OnNodeCloudBinding != nil {
		s.deps.OnNodeCloudBinding(nodeID, provider, instanceID)
	}

	node := core.NodeInfo{
		ID:              nodeID,
		Name:            nodeID,
		CloudProvider:   provider,
		CloudInstanceID: instanceID,
	}
	if updated, err := s.deps.Store.GetNode(r.Context(), nodeID); err == nil && updated != nil {
		node = *updated
	}

	params, _ := json.Marshal(map[string]any{
		"cloud_provider":    provider,
		"cloud_instance_id": instanceID,
	})
	auditWarn := s.saveAuditAction(r.Context(), &core.ActionRecord{
		ID:         newID("act"),
		NodeID:     node.ID,
		ActionType: "node_set_cloud",
		Target:     node.Name,
		ParamsJSON: string(params),
		Status:     core.ActionStatusApplied,
		CreatedAt:  time.Now().UTC(),
	})

	s.publish("node_updated", node.ID, "", node)
	resp := map[string]any{
		"ok":   true,
		"node": node,
	}
	if auditWarn != "" {
		resp["audit_warning"] = auditWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

type cloudLockSnapshotter interface {
	FirewallLockWithSnapshot(ctx context.Context, node core.NodeInfo) (string, error)
}

func (s *Server) handleNodeCloudAction(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	var req nodeCloudRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" && req.hasBindingFields() {
		s.applyNodeCloudBinding(w, r, nodeID, req)
		return
	}

	if s.deps.CloudController == nil && s.deps.CloudForNodeFn == nil {
		writeError(w, http.StatusNotImplemented, "cloud controller not configured")
		return
	}
	if action == "" {
		writeError(w, http.StatusBadRequest, "action is required")
		return
	}

	cfg := s.snapshotConfig()
	localName := strings.TrimSpace(cfg.NodeName)
	var target *core.NodeInfo
	for _, n := range s.collectNodes(r.Context()) {
		if n.ID == nodeID {
			copyNode := n
			target = &copyNode
			break
		}
	}
	if target == nil && (nodeID == "local" || (localName != "" && nodeID == localName)) {
		id := localName
		if id == "" {
			id = "local"
		}
		target = &core.NodeInfo{
			ID:              id,
			Name:            id,
			Status:          core.NodeStatusOnline,
			CloudProvider:   strings.ToLower(strings.TrimSpace(cfg.Cloud.Provider)),
			CloudInstanceID: strings.TrimSpace(cfg.Cloud.InstanceID),
		}
	} else if target != nil && (target.ID == "local" || (localName != "" && target.ID == localName)) {
		if strings.TrimSpace(target.CloudProvider) == "" {
			target.CloudProvider = strings.ToLower(strings.TrimSpace(cfg.Cloud.Provider))
		}
		if strings.TrimSpace(target.CloudInstanceID) == "" {
			target.CloudInstanceID = strings.TrimSpace(cfg.Cloud.InstanceID)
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
	var lockSnapJSON string
	var err error
	switch action {
	case "firewall_lock":
		if snapCtrl, ok := ctrl.(cloudLockSnapshotter); ok {
			lockSnapJSON, err = snapCtrl.FirewallLockWithSnapshot(r.Context(), *target)
		} else {
			err = ctrl.FirewallLock(r.Context(), *target)
		}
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
	_, canUnlock := ctrl.(core.CloudUnlocker)
	now := time.Now().UTC()
	var undoExp *time.Time
	if action == "firewall_lock" && err == nil && canUnlock {
		exp := now.Add(24 * time.Hour)
		undoExp = &exp
	}
	var auditWarn string
	if s.deps.Store != nil {
		params, _ := json.Marshal(map[string]any{"provider": ctrl.ProviderName(), "action": action})
		snapJSON := strings.TrimSpace(lockSnapJSON)
		if snapJSON == "" {
			if action == "firewall_lock" {
				snapMap := map[string]any{"instance_id": target.CloudInstanceID}
				if !canUnlock {
					snapMap["reversible"] = false
					snapMap["non_reversible"] = true
				}
				snapBytes, _ := json.Marshal(snapMap)
				snapJSON = string(snapBytes)
			} else {
				snapBytes, _ := json.Marshal(map[string]any{"snapshot_id": snapshotID})
				snapJSON = string(snapBytes)
			}
		}
		auditWarn = s.saveAuditAction(r.Context(), &core.ActionRecord{
			ID:            newID("act"),
			NodeID:        target.ID,
			ActionType:    "cloud_" + action,
			Target:        target.Name,
			ParamsJSON:    string(params),
			SnapshotJSON:  snapJSON,
			Status:        status,
			UndoExpiresAt: undoExp,
			CreatedAt:     now,
		})
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, s.redact(netguard.SanitizeURLError(err).Error()))
		return
	}

	res := map[string]any{
		"ok":          true,
		"node_id":     target.ID,
		"action":      action,
		"provider":    ctrl.ProviderName(),
		"snapshot_id": snapshotID,
	}
	if auditWarn != "" {
		res["audit_warning"] = auditWarn
	}
	s.publish("cloud_action", target.ID, "", res)
	writeJSON(w, http.StatusOK, res)
}

type nodeRePinner interface {
	RePinNode(ctx context.Context, nodeID, newBinarySHA256 string) (core.NodeInfo, error)
}

func (s *Server) handleNodeRePin(w http.ResponseWriter, r *http.Request) {
	if s.deps.HubDispatcher == nil {
		writeError(w, http.StatusNotImplemented, "hub mode not enabled")
		return
	}
	repinner, ok := s.deps.HubDispatcher.(nodeRePinner)
	if !ok {
		writeError(w, http.StatusNotImplemented, "hub re-pin not supported")
		return
	}

	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}

	var req struct {
		BinarySHA256 string `json:"binary_sha256"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	node, err := repinner.RePinNode(r.Context(), nodeID, strings.TrimSpace(req.BinarySHA256))
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}

	var auditWarn string
	if s.deps.Store != nil {
		params, _ := json.Marshal(map[string]any{"binary_sha256": node.BinarySHA256})
		auditWarn = s.saveAuditAction(r.Context(), &core.ActionRecord{
			ID:         newID("act"),
			NodeID:     node.ID,
			ActionType: "node_repin",
			Target:     node.Name,
			ParamsJSON: string(params),
			Status:     core.ActionStatusApplied,
			CreatedAt:  time.Now().UTC(),
		})
	}

	resp := map[string]any{
		"ok":   true,
		"node": node,
	}
	if auditWarn != "" {
		resp["audit_warning"] = auditWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

type nodeUnquarantiner interface {
	UnquarantineNode(ctx context.Context, nodeID string) error
}

var tamperIncidentPrefixes = []string{
	"log_tampering:",
	"binary_sha256:",
	"binary_sha256_changed:",
	"node_identity_tampered:",
}

func resolveNodeTamperIncidents(ctx context.Context, st core.Store, nodeID string) (int64, error) {
	if st == nil {
		return 0, nil
	}
	var total int64
	if resolver, ok := st.(core.FingerprintResolverStore); ok {
		for _, prefix := range tamperIncidentPrefixes {
			n, err := resolver.ResolveIncidentsByFingerprint(ctx, nodeID, prefix)
			if err != nil {
				return total, err
			}
			total += n
		}
	} else {
		seen := make(map[string]struct{})
		for _, status := range []string{core.IncidentStatusOpen, core.IncidentStatusResolving} {
			incs, err := st.ListIncidents(ctx, core.IncidentFilter{
				NodeID: nodeID,
				Status: status,
			})
			if err != nil {
				return total, err
			}
			for _, inc := range incs {
				if _, dup := seen[inc.ID]; dup {
					continue
				}
				for _, prefix := range tamperIncidentPrefixes {
					if strings.HasPrefix(inc.Fingerprint, prefix) {
						if err := st.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusResolved); err != nil {
							return total, err
						}
						seen[inc.ID] = struct{}{}
						total++
						break
					}
				}
			}
		}
	}

	// Also resolve any muted/ignored tamper incidents matching exact tamper fingerprints
	// so RePinNode / reconnect checks never see lingering non-resolved tamper records.
	for _, prefix := range tamperIncidentPrefixes {
		existing, gErr := st.GetIncidentByFingerprint(ctx, nodeID, prefix+nodeID)
		if gErr != nil {
			if errors.Is(gErr, core.ErrNotFound) {
				continue
			}
			return total, fmt.Errorf("lookup tamper incident %s%s: %w", prefix, nodeID, gErr)
		}
		if existing != nil && existing.Status != core.IncidentStatusResolved {
			if uErr := st.UpdateIncidentStatus(ctx, existing.ID, core.IncidentStatusResolved); uErr != nil {
				return total, fmt.Errorf("resolve tamper incident %s for node %s: %w", existing.ID, nodeID, uErr)
			}
			total++
		}
	}
	return total, nil
}

func (s *Server) handleNodeUnquarantine(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "node id is required")
		return
	}
	if err := decodeOptionalJSON(w, r, &struct{}{}); err != nil {
		writeDecodeError(w, err)
		return
	}

	var (
		node   *core.NodeInfo
		status = core.NodeStatusOffline
	)

	if unq, ok := s.deps.HubDispatcher.(nodeUnquarantiner); ok && unq != nil {
		if err := unq.UnquarantineNode(r.Context(), nodeID); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		if s.deps.Store != nil {
			if updated, err := s.deps.Store.GetNode(r.Context(), nodeID); err == nil && updated != nil {
				cp := *updated
				if cp.Status != "" && cp.Status != core.NodeStatusTampered {
					status = cp.Status
				} else {
					cp.Status = status
				}
				node = &cp
			}
		}
	} else {
		if s.deps.Store == nil {
			writeError(w, http.StatusNotImplemented, "store not configured")
			return
		}
		stored, err := s.deps.Store.GetNode(r.Context(), nodeID)
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		if _, err := resolveNodeTamperIncidents(r.Context(), s.deps.Store, nodeID); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		stored.Status = core.NodeStatusOffline
		stored.UpdatedAt = time.Now().UTC()
		if err := s.deps.Store.UpsertNode(r.Context(), stored); err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		node = stored
		status = stored.Status
	}

	if node == nil {
		node = &core.NodeInfo{
			ID:        nodeID,
			Name:      nodeID,
			Status:    status,
			UpdatedAt: time.Now().UTC(),
		}
	}

	var auditWarn string
	if s.deps.Store != nil {
		target := strings.TrimSpace(node.Name)
		if target == "" {
			target = nodeID
		}
		auditWarn = s.saveAuditAction(r.Context(), &core.ActionRecord{
			ID:         newID("act"),
			NodeID:     nodeID,
			ActionType: "node_unquarantine",
			Target:     target,
			ParamsJSON: "{}",
			Status:     core.ActionStatusApplied,
			CreatedAt:  time.Now().UTC(),
		})
	}

	s.publish("node_updated", nodeID, "", *node)
	resp := map[string]any{
		"ok":      true,
		"node_id": nodeID,
		"status":  status,
	}
	if auditWarn != "" {
		resp["audit_warning"] = auditWarn
	}
	writeJSON(w, http.StatusOK, resp)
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
	fallbackMask := ""
	hasFallbackKey := cfg.Provider.FallbackAPIKey != ""
	if hasFallbackKey {
		fallbackMask = maskedSecretDisplay
	}

	presets := make(map[string]map[string]any, len(config.Presets))
	for k, v := range config.Presets {
		presets[k] = map[string]any{
			"base_url":                v.BaseURL,
			"model":                   v.Model,
			"input_cost_per_m":        v.InputCostPerM,
			"output_cost_per_m":       v.OutputCostPerM,
			"cached_input_cost_per_m": v.CachedInputCostPerM,
		}
	}

	return map[string]any{
		"preset":                        status.Preset,
		"base_url":                      status.BaseURL,
		"model":                         status.Model,
		"ai_mode":                       cfg.Provider.EffectiveAIMode(),
		"tier2_enabled":                 cfg.Provider.Tier2Enabled,
		"tier2_base_url":                cfg.Provider.Tier2BaseURL,
		"tier2_model":                   status.Tier2Model,
		"tier2_input_cost_per_m":        cfg.Provider.Tier2InputCostPerM,
		"tier2_output_cost_per_m":       cfg.Provider.Tier2OutputCostPerM,
		"tier2_cached_input_cost_per_m": cfg.Provider.Tier2CachedInputCostPerM,
		"fallback_preset":               cfg.Provider.FallbackPreset,
		"fallback_base_url":             cfg.Provider.FallbackBaseURL,
		"fallback_model":                cfg.Provider.FallbackModel,
		"has_fallback_api_key":          hasFallbackKey,
		"fallback_api_key_masked":       fallbackMask,
		"daily_budget_usd":              status.DailyBudgetUSD,
		"today_spend_usd":               status.TodaySpendUSD,
		"cache_hit_pct":                 status.CacheHitPct,
		"calls_today":                   todayCalls,
		"tokens_in_today":               tokensIn,
		"tokens_out_today":              tokensOut,
		"cached_tokens_today":           cachedTokens,
		"input_cost_per_m":              cfg.Provider.InputCostPerM,
		"output_cost_per_m":             cfg.Provider.OutputCostPerM,
		"cached_input_cost_per_m":       cfg.Provider.CachedInputCostPerM,
		"has_api_key":                   status.HasAPIKey,
		"api_key_masked":                apiKeyMask,
		"has_tier2_api_key":             hasTier2Key,
		"tier2_api_key_masked":          tier2Mask,
		"ok":                            status.OK,
		"message":                       s.redact(status.Message),
		"presets":                       presets,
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

func validateProviderURL(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return fmt.Errorf("invalid %s", field)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("invalid %s: must use https:// (or http:// for loopback)", field)
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("invalid %s: missing host", field)
	}
	if u.User != nil {
		return fmt.Errorf("invalid %s: embedded credentials not allowed", field)
	}
	if scheme == "http" && !isLoopbackURL(trimmed) {
		return fmt.Errorf("invalid %s: non-loopback endpoint must use https://", field)
	}
	return nil
}

func effectivePresetBaseURL(preset, baseURL string) string {
	if u := strings.TrimSpace(baseURL); u != "" {
		return u
	}
	if def, ok := config.Presets[strings.ToLower(strings.TrimSpace(preset))]; ok {
		return strings.TrimSpace(def.BaseURL)
	}
	return ""
}

type providerPutRequest struct {
	Preset                   *string  `json:"preset"`
	BaseURL                  *string  `json:"base_url"`
	Model                    *string  `json:"model"`
	AIMode                   *string  `json:"ai_mode"`
	APIKey                   *string  `json:"api_key"`
	ClearAPIKey              bool     `json:"clear_api_key"`
	Tier2Enabled             *bool    `json:"tier2_enabled"`
	Tier2BaseURL             *string  `json:"tier2_base_url"`
	Tier2Model               *string  `json:"tier2_model"`
	Tier2APIKey              *string  `json:"tier2_api_key"`
	ClearTier2APIKey         bool     `json:"clear_tier2_api_key"`
	Tier2InputCostPerM       *float64 `json:"tier2_input_cost_per_m"`
	Tier2OutputCostPerM      *float64 `json:"tier2_output_cost_per_m"`
	Tier2CachedInputCostPerM *float64 `json:"tier2_cached_input_cost_per_m"`
	FallbackPreset           *string  `json:"fallback_preset"`
	FallbackBaseURL          *string  `json:"fallback_base_url"`
	FallbackModel            *string  `json:"fallback_model"`
	FallbackAPIKey           *string  `json:"fallback_api_key"`
	ClearFallbackAPIKey      bool     `json:"clear_fallback_api_key"`
	DailyBudgetUSD           *float64 `json:"daily_budget_usd"`
	InputCostPerM            *float64 `json:"input_cost_per_m"`
	OutputCostPerM           *float64 `json:"output_cost_per_m"`
	CachedInputCostPerM      *float64 `json:"cached_input_cost_per_m"`
}

type providerValidationError struct {
	status int
	msg    string
}

func (e *providerValidationError) Error() string { return e.msg }

func applyProviderUpdate(prev config.Config, req providerPutRequest) (config.Config, error) {
	next := prev

	if req.BaseURL != nil {
		next.Provider.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Preset != nil && strings.TrimSpace(*req.Preset) != "" {
		if err := next.ApplyPreset(*req.Preset); err != nil {
			return prev, &providerValidationError{status: http.StatusBadRequest, msg: err.Error()}
		}
		if req.BaseURL != nil && strings.TrimSpace(*req.BaseURL) != "" {
			next.Provider.BaseURL = strings.TrimSpace(*req.BaseURL)
		}
	}
	if req.Model != nil {
		next.Provider.Model = strings.TrimSpace(*req.Model)
	}
	if req.AIMode != nil {
		mode, ok := config.NormalizeAIMode(*req.AIMode)
		if !ok {
			return prev, &providerValidationError{
				status: http.StatusBadRequest,
				msg:    fmt.Sprintf("invalid ai_mode %q (expected eco, balanced, or deep)", *req.AIMode),
			}
		}
		next.Provider.AIMode = mode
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
	if req.Tier2InputCostPerM != nil && *req.Tier2InputCostPerM >= 0 {
		next.Provider.Tier2InputCostPerM = *req.Tier2InputCostPerM
	}
	if req.Tier2OutputCostPerM != nil && *req.Tier2OutputCostPerM >= 0 {
		next.Provider.Tier2OutputCostPerM = *req.Tier2OutputCostPerM
	}
	if req.Tier2CachedInputCostPerM != nil && *req.Tier2CachedInputCostPerM >= 0 {
		next.Provider.Tier2CachedInputCostPerM = *req.Tier2CachedInputCostPerM
	}
	if req.FallbackPreset != nil {
		fp := strings.ToLower(strings.TrimSpace(*req.FallbackPreset))
		if fp != "" {
			if _, ok := config.Presets[fp]; !ok {
				return prev, &providerValidationError{status: http.StatusBadRequest, msg: "unknown fallback_preset"}
			}
		}
		next.Provider.FallbackPreset = fp
	}
	if req.FallbackBaseURL != nil {
		next.Provider.FallbackBaseURL = strings.TrimSpace(*req.FallbackBaseURL)
	}
	if req.FallbackModel != nil {
		next.Provider.FallbackModel = strings.TrimSpace(*req.FallbackModel)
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

	// Enforce https:// (except loopback) on all configured provider endpoints.
	for _, check := range []struct {
		field string
		raw   string
	}{
		{"base_url", next.Provider.BaseURL},
		{"tier2_base_url", next.Provider.Tier2BaseURL},
		{"fallback_base_url", next.Provider.FallbackBaseURL},
	} {
		if err := validateProviderURL(check.field, check.raw); err != nil {
			return prev, &providerValidationError{status: http.StatusBadRequest, msg: err.Error()}
		}
	}

	// Primary API key: NEVER carry over across host or preset changes without a newly supplied key.
	prevPreset := strings.ToLower(strings.TrimSpace(prev.Provider.Preset))
	nextPreset := strings.ToLower(strings.TrimSpace(next.Provider.Preset))
	prevBaseURL := strings.TrimSpace(prev.Provider.BaseURL)
	nextBaseURL := strings.TrimSpace(next.Provider.BaseURL)
	samePrimaryPreset := prevPreset == nextPreset
	samePrimaryHost := (prevBaseURL == "" && nextBaseURL == "") || sameEndpointHost(prevBaseURL, nextBaseURL)

	switch {
	case req.ClearAPIKey:
		next.Provider.APIKey = ""
	case req.APIKey != nil && !isMaskedOrEmpty(*req.APIKey):
		next.Provider.APIKey = strings.TrimSpace(*req.APIKey)
	case !samePrimaryPreset || !samePrimaryHost:
		next.Provider.APIKey = ""
	}

	// Tier-2 API key: compute effective Tier-2 endpoint (inherits primary BaseURL when unset)
	// so changing primary or Tier-2 host/preset NEVER carries over Tier2APIKey to a different host.
	prevT2Raw := strings.TrimSpace(prev.Provider.Tier2BaseURL)
	nextT2Raw := strings.TrimSpace(next.Provider.Tier2BaseURL)
	prevT2Eff := prevT2Raw
	if prevT2Eff == "" {
		prevT2Eff = prevBaseURL
	}
	nextT2Eff := nextT2Raw
	if nextT2Eff == "" {
		nextT2Eff = nextBaseURL
	}
	sameTier2Host := (prevT2Eff == "" && nextT2Eff == "") || sameEndpointHost(prevT2Eff, nextT2Eff)
	inheritsPrimaryPreset := prevT2Raw == "" && nextT2Raw == ""

	switch {
	case req.ClearTier2APIKey:
		next.Provider.Tier2APIKey = ""
	case req.Tier2APIKey != nil && !isMaskedOrEmpty(*req.Tier2APIKey):
		next.Provider.Tier2APIKey = strings.TrimSpace(*req.Tier2APIKey)
	case !sameTier2Host || (inheritsPrimaryPreset && !samePrimaryPreset):
		next.Provider.Tier2APIKey = ""
	}

	// Fallback API key: clear whenever disabled, explicitly cleared, or fallback preset/host changes.
	prevFBPreset := strings.ToLower(strings.TrimSpace(prev.Provider.FallbackPreset))
	nextFBPreset := strings.ToLower(strings.TrimSpace(next.Provider.FallbackPreset))
	prevFBEff := effectivePresetBaseURL(prevFBPreset, prev.Provider.FallbackBaseURL)
	nextFBEff := effectivePresetBaseURL(nextFBPreset, next.Provider.FallbackBaseURL)
	sameFBPreset := prevFBPreset == nextFBPreset
	sameFBHost := (prevFBEff == "" && nextFBEff == "") || sameEndpointHost(prevFBEff, nextFBEff)
	fallbackDisabled := nextFBPreset == "" && strings.TrimSpace(next.Provider.FallbackBaseURL) == ""

	switch {
	case req.ClearFallbackAPIKey:
		next.Provider.FallbackAPIKey = ""
	case req.FallbackAPIKey != nil && !isMaskedOrEmpty(*req.FallbackAPIKey):
		next.Provider.FallbackAPIKey = strings.TrimSpace(*req.FallbackAPIKey)
	case fallbackDisabled || !sameFBPreset || !sameFBHost:
		next.Provider.FallbackAPIKey = ""
	}

	return next, nil
}

func (s *Server) handleUpdateProviders(w http.ResponseWriter, r *http.Request) {
	var req providerPutRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	var cfgCopy config.Config
	var prevAIMode string

	if s.deps.UpdateConfigFn != nil {
		updated, err := s.deps.UpdateConfigFn(func(cur config.Config) (config.Config, error) {
			prevAIMode = cur.Provider.EffectiveAIMode()
			return applyProviderUpdate(cur, req)
		})
		if err != nil {
			var vErr *providerValidationError
			if errors.As(err, &vErr) {
				writeError(w, vErr.status, vErr.msg)
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}
		cfgCopy = updated
	} else {
		// Serialize the full read -> validate -> OnConfigUpdate -> commit cycle via
		// cfgUpdateMu so concurrent provider saves never interleave or clobber one
		// another, and never speculatively mutate *s.deps.Config before OnConfigUpdate
		// succeeds (avoiding both rollback races and cfgMu lock inversion/deadlock
		// when OnConfigUpdate itself updates a.cfg under a.cfgMu).
		s.cfgUpdateMu.Lock()
		s.cfgMu.RLock()
		prev := *s.deps.Config
		s.cfgMu.RUnlock()
		prevAIMode = prev.Provider.EffectiveAIMode()

		next, err := applyProviderUpdate(prev, req)
		if err != nil {
			s.cfgUpdateMu.Unlock()
			var vErr *providerValidationError
			if errors.As(err, &vErr) {
				writeError(w, vErr.status, vErr.msg)
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
			return
		}

		cfgCopy = next
		if s.deps.OnConfigUpdate != nil {
			if err := s.deps.OnConfigUpdate(&cfgCopy); err != nil {
				s.cfgUpdateMu.Unlock()
				writeError(w, http.StatusInternalServerError, s.redact(netguard.SanitizeURLError(err).Error()))
				return
			}
		}

		s.cfgMu.Lock()
		*s.deps.Config = cfgCopy
		s.cfgMu.Unlock()
		s.cfgUpdateMu.Unlock()
	}

	s.publish("config_updated", cfgCopy.NodeName, "", map[string]any{
		"preset":  cfgCopy.Provider.Preset,
		"model":   cfgCopy.Provider.Model,
		"ai_mode": cfgCopy.Provider.EffectiveAIMode(),
	})
	if cfgCopy.Provider.EffectiveAIMode() != prevAIMode {
		s.publish("ai_mode_updated", cfgCopy.NodeName, "", map[string]any{
			"ai_mode": cfgCopy.Provider.EffectiveAIMode(),
		})
	}
	writeJSON(w, http.StatusOK, s.buildProviderPayload(r.Context()))
}

func sameEndpointHost(a, b string) bool {
	ua, errA := url.Parse(strings.TrimSpace(a))
	ub, errB := url.Parse(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return false
	}
	sa := strings.ToLower(ua.Scheme)
	sb := strings.ToLower(ub.Scheme)
	if sa == "" || sb == "" || sa != sb {
		return false
	}
	ha := strings.ToLower(ua.Hostname())
	hb := strings.ToLower(ub.Hostname())
	if ha == "" || hb == "" || ha != hb {
		return false
	}
	effPort := func(u *url.URL, scheme string) string {
		if p := u.Port(); p != "" {
			return p
		}
		if scheme == "https" {
			return "443"
		}
		if scheme == "http" {
			return "80"
		}
		return ""
	}
	return effPort(ua, sa) == effPort(ub, sb)
}

func isKeylessLocalPreset(preset string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	default:
		return false
	}
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *Server) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Preset  string `json:"preset"`
		BaseURL string `json:"base_url"`
		Model   string `json:"model"`
		APIKey  string `json:"api_key"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}

	req.Preset = strings.TrimSpace(req.Preset)
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.Model = strings.TrimSpace(req.Model)
	req.APIKey = strings.TrimSpace(req.APIKey)

	hasDraft := req.Preset != "" || req.BaseURL != "" || req.Model != "" || req.APIKey != ""
	if hasDraft {
		var next config.Config
		s.cfgMu.RLock()
		if s.deps.Config != nil {
			next = *s.deps.Config
		}
		s.cfgMu.RUnlock()
		saved := next.Provider

		if req.Preset != "" {
			if err := next.ApplyPreset(req.Preset); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if req.BaseURL != "" {
			next.Provider.BaseURL = req.BaseURL
		}
		if req.Model != "" {
			next.Provider.Model = req.Model
		}
		sameSavedHost := sameEndpointHost(next.Provider.BaseURL, saved.BaseURL)
		if !isMaskedOrEmpty(req.APIKey) {
			next.Provider.APIKey = req.APIKey
		} else {
			samePreset := strings.EqualFold(strings.TrimSpace(next.Provider.Preset), strings.TrimSpace(saved.Preset))
			if samePreset && sameSavedHost {
				next.Provider.APIKey = saved.APIKey
			} else {
				next.Provider.APIKey = ""
			}
		}

		lowerURL := strings.ToLower(strings.TrimSpace(next.Provider.BaseURL))
		if !strings.HasPrefix(lowerURL, "http://") && !strings.HasPrefix(lowerURL, "https://") {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "invalid base_url",
			})
			return
		}
		if strings.HasPrefix(lowerURL, "http://") && !isLoopbackURL(next.Provider.BaseURL) && !sameSavedHost {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "non-loopback base_url must use https://",
			})
			return
		}
		// Prevent unkeyed SSRF probing of arbitrary LAN/RFC1918/Tailscale/public hosts
		// via local presets (ollama/vllm/lmstudio/local): require loopback unless
		// already explicitly configured in cfg.Provider.BaseURL.
		if isKeylessLocalPreset(next.Provider.Preset) && !isLoopbackURL(next.Provider.BaseURL) && !sameSavedHost {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "local presets require a loopback base_url unless already configured",
			})
			return
		}
		if next.Provider.APIKey == "" && !isLoopbackURL(next.Provider.BaseURL) && !(isKeylessLocalPreset(next.Provider.Preset) && sameSavedHost) {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": int64(0),
				"error":      "enter an API key to test a different provider or base URL",
			})
			return
		}

		tr := &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       15 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableKeepAlives:     true,
			Proxy:                 nil,
			DialContext: netguard.DialContext(netguard.Options{
				AllowLoopback: true,
				AllowPrivate:  !isKeylessLocalPreset(next.Provider.Preset) || sameSavedHost,
			}, &net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}),
		}
		defer tr.CloseIdleConnections()

		client := llm.NewClient(llm.ClientConfig{
			Provider: next.Provider.Preset,
			BaseURL:  next.Provider.BaseURL,
			APIKey:   next.Provider.APIKey,
			Model:    next.Provider.Model,
			Timeout:  20 * time.Second,
			HTTPClient: &http.Client{
				Transport: tr,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			},
		})
		start := time.Now()
		err := client.TestConnection(r.Context())
		latencyMS := time.Since(start).Milliseconds()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":         false,
				"latency_ms": latencyMS,
				"error":      s.redact(netguard.SanitizeURLError(err).Error()),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"latency_ms": latencyMS,
			"message":    "connection verified",
		})
		return
	}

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
			"error":      s.redact(netguard.SanitizeURLError(err).Error()),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"latency_ms": latencyMS,
		"message":    "connection verified",
	})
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
	actions, err := s.deps.Store.ListActions(r.Context(), q.Get("incident_id"), q.Get("node_id"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	now := time.Now().UTC()
	out := make([]auditActionResponse, len(actions))
	for i, a := range actions {
		out[i] = auditActionResponse{
			ActionRecord: a,
			CanUndo:      policy.CanUndoAction(a, now),
			CanConfirm:   policy.CanConfirmAction(a, now),
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUndoAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.deps.UndoFn != nil {
		if err := s.deps.UndoFn(r.Context(), id); err != nil {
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
		if err := s.deps.Store.UpdateActionStatus(r.Context(), id, core.ActionStatusUndone); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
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
			if errors.Is(err, policy.ErrActionNotUndoable) {
				writeError(w, http.StatusConflict, s.redact(err.Error()))
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	} else if s.deps.Store != nil {
		if err := s.deps.Store.UpdateActionStatus(r.Context(), id, core.ActionStatusConfirmed); err != nil {
			if errors.Is(err, core.ErrNotFound) {
				writeError(w, http.StatusNotFound, "action not found")
				return
			}
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
	} else {
		writeError(w, http.StatusNotImplemented, "confirm handler not configured")
		return
	}
	s.publish("audit", "", "", map[string]any{"action_id": id, "status": core.ActionStatusConfirmed})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "status": core.ActionStatusConfirmed})
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
