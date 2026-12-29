package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
)

const untrustedJoinHostErrMsg = "hub.url must be configured in config.yaml before generating remote node join commands (refusing untrusted Host header)"

var reInstallScriptSemver = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`)

func installScriptURLForVersion(ver string) string {
	ref := "main"
	trimmed := strings.TrimSpace(ver)
	if trimmed != "" &&
		!strings.EqualFold(trimmed, "dev") &&
		!strings.Contains(trimmed, "..") &&
		reInstallScriptSemver.MatchString(trimmed) {
		ref = trimmed
	}
	return fmt.Sprintf("https://raw.githubusercontent.com/Dreamer0iQ/vigil/%s/scripts/install.sh", ref)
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
	scriptURL := installScriptURLForVersion(s.deps.BuildVersion)
	cmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- --join %s --token %s --node-name %s",
		scriptURL, shellQuote(hubURL), shellQuote(tok), shellQuote(name))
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

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
