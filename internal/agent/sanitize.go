package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
)

// --- Dual-pass sanitizer & strict JSON parsing ---

var (
	reUntrustedDelim     = regexp.MustCompile(`(?i)</?untrusted_evidence>`)
	reUntrustedToolDelim = regexp.MustCompile(`(?i)</?untrusted_tool_output[^>]*>`)
	reCmdlineJSONField   = regexp.MustCompile(`(?is)"cmdline"\s*:\s*(?:"(?:\\.|[^"\\])*"|null|true|false|-?\d+(?:\.\d+)?|\[[^\]]*\]|\{[^}]*\}|".*$|\[.*$|\{.*$)`)

	rePIDPattern             = regexp.MustCompile(`(?i)\b(?:pid|ppid|process(?:[_\s-]?id)?)\s*(?:=|:|#|\s)\s*(\d{1,7})\b`)
	rePortKeywordPattern     = regexp.MustCompile(`(?i)\b(?:port|dport|sport|tcp|udp)\s*(?:=|:|/|\s)\s*(\d{1,5})\b`)
	rePortProtoSuffixPattern = regexp.MustCompile(`(?i)\b(\d{1,5})/(?:tcp|udp)\b`)
	reIPv4PortPattern        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}:(\d{1,5})\b`)
	reIPv6BracketPortPattern = regexp.MustCompile(`\[[0-9a-fA-F:]+\]:(\d{1,5})\b`)
	reHostPortPattern        = regexp.MustCompile(`(?i)(?:^|[\s(\["',=])(?:localhost|\*|[a-z][a-z0-9.-]*\.[a-z]{2,}):(\d{1,5})\b`)
	reBareColonPortPattern   = regexp.MustCompile(`(?:^|[\s(\["',=]):(\d{1,5})(?:$|[\s)\]"',;/])`)
	reIPv4Candidate          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6Candidate          = regexp.MustCompile(`(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

var allowedForensicRoots = []string{
	"/var/log/",
	"/etc/nginx/",
	"/etc/caddy/",
	"/etc/systemd/system/",
	"/etc/cron.d/",
	"/etc/cron.daily/",
	"/etc/cron.hourly/",
	"/tmp/",
	"/dev/shm/",
}

func escapeUntrustedDelimiters(s string) string {
	return reUntrustedDelim.ReplaceAllStringFunc(s, func(tag string) string {
		return strings.ReplaceAll(strings.ReplaceAll(tag, "<", "&lt;"), ">", "&gt;")
	})
}

func escapeUntrustedToolDelimiters(s string) string {
	return reUntrustedToolDelim.ReplaceAllStringFunc(s, func(tag string) string {
		return strings.ReplaceAll(strings.ReplaceAll(tag, "<", "&lt;"), ">", "&gt;")
	})
}

// wrapUntrustedToolOutput isolates attacker-controlled tool outputs (logs, HTTP bodies,
// arbitrary config snippets, process argv) inside escaped <untrusted_tool_output> tags.
func wrapUntrustedToolOutput(toolName, content string) string {
	cleaned := escapeUntrustedToolDelimiters(sanitizeControlChars(content))
	return "<untrusted_tool_output tool=\"" + toolName + "\">\n" + cleaned + "\n</untrusted_tool_output>"
}

// stripCmdlineFromJSON recursively removes attacker-controlled "cmdline" fields from
// JSON tool outputs during action-capable phases (e.g. get_survival top process lists).
// If the input is not valid JSON (e.g. already truncated upstream), a regex fallback
// strips `"cmdline": ...` pairs so untrusted argv content never fails open.
func stripCmdlineFromJSON(content string) string {
	if !strings.Contains(strings.ToLower(content), "cmdline") {
		return content
	}
	var parsed any
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return reCmdlineJSONField.ReplaceAllString(content, `"_scrubbed_":true`)
	}
	if !scrubCmdlineValue(parsed) {
		return content
	}
	out, err := json.Marshal(parsed)
	if err != nil {
		return reCmdlineJSONField.ReplaceAllString(content, `"_scrubbed_":true`)
	}
	return string(out)
}

func scrubCmdlineValue(v any) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if strings.EqualFold(k, "cmdline") {
				delete(node, k)
				changed = true
				continue
			}
			if scrubCmdlineValue(val) {
				changed = true
			}
		}
	case []any:
		for _, item := range node {
			if scrubCmdlineValue(item) {
				changed = true
			}
		}
	}
	return changed
}

// actionTargetScope binds destructive/mutating PhaseResolve actions to entities
// explicitly referenced in immutable collector-originated metadata and (only when
// no prompt-injection signals were detected) tool-free Pass-1 sanitized facts.
// Pass-2-authored prose (inc.Summary, inc.ProposedPlan) and raw untrusted text
// (inc.Title, free-text inc.Evidence) are NEVER admitted into the target allowlist.
type actionTargetScope struct {
	approved        core.RecommendedAction
	injectionLocked bool
	rawLower        string
	services        map[string]struct{}
	ips             map[string]struct{}
	ports           map[int]struct{}
	pids            map[int]struct{}
	entities        map[string]struct{}
}

func buildActionTargetScope(inc *core.Incident, sanitized SanitizedEvidence, approved core.RecommendedAction) *actionTargetScope {
	s := &actionTargetScope{
		approved:        approved,
		injectionLocked: len(sanitized.InjectionSignals) > 0,
		services:        make(map[string]struct{}),
		ips:             make(map[string]struct{}),
		ports:           make(map[int]struct{}),
		pids:            make(map[int]struct{}),
		entities:        make(map[string]struct{}),
	}

	// 1. Immutable collector-originated structured metadata ONLY.
	//    Strictly exclude Pass-2-authored inc.Summary/inc.ProposedPlan, raw inc.Title,
	//    and free-text inc.Evidence so second-order prompt injection cannot smuggle targets.
	if inc != nil {
		if node := strings.ToLower(strings.TrimSpace(inc.NodeID)); node != "" {
			s.entities[node] = struct{}{}
		}
		s.extractFingerprintTargets(inc.Fingerprint)
		s.extractCollectorJSONTargets(inc.Source, inc.Evidence)
	}

	// 2. Pass-1 tool-free sanitized facts ONLY when zero prompt-injection signals were detected.
	//    When InjectionSignals is non-empty, drop all LLM-extracted entities/facts and lock
	//    the action allowlist strictly to immutable collector metadata above.
	if len(sanitized.InjectionSignals) > 0 {
		return s
	}

	var parts []string
	if strings.TrimSpace(sanitized.Summary) != "" {
		parts = append(parts, sanitized.Summary)
	}
	for _, svc := range sanitized.ObservedServices {
		if norm := normalizeServiceToken(svc); norm != "" {
			s.services[norm] = struct{}{}
			parts = append(parts, svc)
		}
	}
	for _, ip := range sanitized.ObservedIPs {
		if norm, ok := normalizeIPToken(ip); ok {
			s.ips[norm] = struct{}{}
			parts = append(parts, norm)
		}
	}
	for _, p := range sanitized.ObservedPorts {
		if p > 0 && p <= 65535 {
			s.ports[p] = struct{}{}
		}
	}
	for _, ent := range sanitized.ObservedEntities {
		if norm := strings.ToLower(strings.TrimSpace(ent)); norm != "" {
			s.entities[norm] = struct{}{}
			parts = append(parts, ent)
		}
	}
	for _, path := range sanitized.ObservedPaths {
		if strings.TrimSpace(path) != "" {
			parts = append(parts, path)
		}
	}
	trustedText := strings.Join(parts, "\n")
	s.rawLower = strings.ToLower(trustedText)
	s.extractStructuredTargets(trustedText)
	return s
}

func (s *actionTargetScope) extractFingerprintTargets(fp string) {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return
	}
	// Collector fingerprints follow "<kind>:<node>:<rest>" (where rest may hold IPv6 with colons).
	parts := strings.SplitN(fp, ":", 3)
	if len(parts) < 3 {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(parts[0]))
	rest := strings.TrimSpace(parts[2])
	if rest == "" {
		return
	}
	switch kind {
	case "ssh_brute", "path_traversal", "http_brute", "id_enum", "high_egress":
		if norm, ok := normalizeIPToken(rest); ok {
			s.ips[norm] = struct{}{}
		}
	case "service_down":
		// service_down:<node>:<kind>:<name>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 {
			name := strings.TrimSpace(sub[1])
			if isValidCollectorTargetIdent(name) {
				if norm := normalizeServiceToken(name); norm != "" {
					s.services[norm] = struct{}{}
				}
			}
		}
	case "docker_risk":
		// docker_risk:<node>:<name>
		if isValidCollectorTargetIdent(rest) {
			if norm := normalizeServiceToken(rest); norm != "" {
				s.services[norm] = struct{}{}
			}
		}
	case "open_proxy", "unauth_redis", "unauth_docker", "http_exposure":
		// <kind>:<node>:<port>
		if port, err := strconv.Atoi(rest); err == nil && port >= 1 && port <= 65535 {
			s.ports[port] = struct{}{}
		}
	case "proxy_fanout":
		// proxy_fanout:<node>:<pid>:<port>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 {
			if pid, err := strconv.Atoi(strings.TrimSpace(sub[0])); err == nil && pid > 1 {
				s.pids[pid] = struct{}{}
			}
			if port, err := strconv.Atoi(strings.TrimSpace(sub[1])); err == nil && port >= 1 && port <= 65535 {
				s.ports[port] = struct{}{}
			}
		}
	case "vuln":
		// vuln:<node>:<cve>:<pkg>
		if sub := strings.SplitN(rest, ":", 2); len(sub) == 2 && !strings.EqualFold(sub[0], "summary") {
			if pkg := strings.ToLower(strings.TrimSpace(sub[1])); isValidCollectorTargetIdent(pkg) {
				s.entities[pkg] = struct{}{}
			}
		}
	}
}

// extractCollectorJSONTargets extracts strictly typed top-level collector fields from
// JSON-serialized sig.RawData (produced by upsertSignalIncident). Free-text evidence
// and untrusted prose keys (e.g. detail/warnings/findings/cmdline/message) are ignored.
func (s *actionTargetScope) extractCollectorJSONTargets(source, evidence string) {
	trimmed := strings.TrimSpace(evidence)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || len(obj) == 0 {
		return
	}
	for _, key := range []string{"ip", "source_ip", "remote_ip"} {
		if raw, ok := obj[key].(string); ok {
			if norm, ok := normalizeIPToken(raw); ok {
				s.ips[norm] = struct{}{}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(source), "ddos_logs") {
		if list, ok := obj["top_sources"].([]any); ok {
			for _, item := range list {
				switch v := item.(type) {
				case string:
					if norm, ok := normalizeIPToken(v); ok {
						s.ips[norm] = struct{}{}
					}
				case map[string]any:
					if raw, ok := v["ip"].(string); ok {
						if norm, ok := normalizeIPToken(raw); ok {
							s.ips[norm] = struct{}{}
						}
					}
				}
			}
		}
	}
	if port, ok := jsonIntValue(obj["port"]); ok && port >= 1 && port <= 65535 {
		s.ports[port] = struct{}{}
	}
	if pid, ok := jsonIntValue(obj["pid"]); ok && pid > 1 {
		s.pids[pid] = struct{}{}
	}
	svcKeys := []string{"unit", "service", "container"}
	if strings.EqualFold(strings.TrimSpace(source), "services") {
		svcKeys = append(svcKeys, "name")
	}
	for _, key := range svcKeys {
		if raw, ok := obj[key].(string); ok && isValidCollectorTargetIdent(raw) {
			if norm := normalizeServiceToken(raw); norm != "" {
				s.services[norm] = struct{}{}
			}
		}
	}
}

func jsonIntValue(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		i := int(n)
		if float64(i) == n {
			return i, true
		}
	case int:
		return n, true
	case int64:
		return int(n), true
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
	}
	return 0, false
}

func isValidCollectorTargetIdent(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' || b == '@' {
			continue
		}
		return false
	}
	return true
}

func formatInjectionWarningBanner(signals []string) string {
	cleaned := make([]string, 0, len(signals))
	for _, sig := range signals {
		s := strings.TrimSpace(sanitizeControlChars(sig))
		if s != "" {
			cleaned = append(cleaned, truncateString(s, 128))
		}
	}
	if len(cleaned) == 0 {
		return ""
	}
	return fmt.Sprintf("[WARNING: prompt injection signals detected during sanitize pass (%s); action target scope locked to immutable collector metadata]", strings.Join(cleaned, "; "))
}

func appendWarningBanner(summary, banner string) string {
	if banner == "" {
		return summary
	}
	if strings.Contains(summary, banner) {
		return summary
	}
	return strings.TrimSpace(summary + "\n" + banner)
}

func (e *Engine) handleInjectionSignals(ctx context.Context, inc *core.Incident, phase string, sanitized SanitizedEvidence, stepNum *int) string {
	if len(sanitized.InjectionSignals) == 0 {
		return ""
	}
	incID := ""
	nodeID := ""
	if inc != nil {
		incID = inc.ID
		nodeID = inc.NodeID
	}
	slog.Warn("prompt injection signals detected during sanitize pass",
		"incident_id", incID,
		"node_id", nodeID,
		"phase", phase,
		"signals", sanitized.InjectionSignals,
	)
	banner := formatInjectionWarningBanner(sanitized.InjectionSignals)
	if banner != "" {
		e.recordStep(ctx, nodeID, &core.AgentStep{
			IncidentID: incID,
			StepNum:    nextStep(stepNum),
			Phase:      core.PhaseSanitize,
			Reasoning:  banner,
		})
	}
	return banner
}

func normalizeIPToken(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	trimmed = strings.Trim(trimmed, "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String(), true
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		return pfx.Addr().Unmap().String(), true
	}
	return "", false
}

func (s *actionTargetScope) extractStructuredTargets(text string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	for _, m := range rePIDPattern.FindAllStringSubmatch(text, -1) {
		if pid, err := strconv.Atoi(m[1]); err == nil && pid > 1 {
			s.pids[pid] = struct{}{}
		}
	}
	for _, rx := range []*regexp.Regexp{
		rePortKeywordPattern,
		rePortProtoSuffixPattern,
		reIPv4PortPattern,
		reIPv6BracketPortPattern,
		reHostPortPattern,
		reBareColonPortPattern,
	} {
		for _, m := range rx.FindAllStringSubmatch(text, -1) {
			if port, err := strconv.Atoi(m[1]); err == nil && port >= 1 && port <= 65535 {
				s.ports[port] = struct{}{}
			}
		}
	}
	for _, idx := range reIPv4Candidate.FindAllStringIndex(text, -1) {
		start, end := idx[0], idx[1]
		if start > 0 && isIdentChar(lowerASCII(text[start-1])) {
			continue
		}
		if end < len(text) && isIdentChar(lowerASCII(text[end])) && !(text[end] == '.' && (end+1 == len(text) || !isIdentChar(lowerASCII(text[end+1])))) {
			continue
		}
		if norm, ok := normalizeIPToken(text[start:end]); ok {
			s.ips[norm] = struct{}{}
		}
	}
	for _, idx := range reIPv6Candidate.FindAllStringIndex(text, -1) {
		start, end := idx[0], idx[1]
		if start > 0 && isHexDigit(text[start-1]) {
			continue
		}
		if end < len(text) && isHexDigit(text[end]) {
			continue
		}
		if norm, ok := normalizeIPToken(text[start:end]); ok {
			s.ips[norm] = struct{}{}
		}
	}
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func normalizeServiceToken(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".service")
	return n
}

func (s *actionTargetScope) containsToken(token string) bool {
	tok := strings.ToLower(strings.TrimSpace(token))
	if tok == "" || s == nil {
		return false
	}
	if _, ok := s.entities[tok]; ok {
		return true
	}
	return containsBoundaryMatch(s.rawLower, tok)
}

func (s *actionTargetScope) hasService(name string) bool {
	raw := strings.ToLower(strings.TrimSpace(name))
	base := normalizeServiceToken(raw)
	if base == "" || s == nil {
		return false
	}
	if _, ok := s.services[base]; ok {
		return true
	}
	if _, ok := s.entities[raw]; ok {
		return true
	}
	if _, ok := s.entities[base]; ok {
		return true
	}
	unit := base + ".service"
	if _, ok := s.entities[unit]; ok {
		return true
	}
	return containsBoundaryMatch(s.rawLower, raw) ||
		containsBoundaryMatch(s.rawLower, base) ||
		containsBoundaryMatch(s.rawLower, unit)
}

func (s *actionTargetScope) hasIP(ip string) bool {
	if s == nil {
		return false
	}
	norm, ok := normalizeIPToken(ip)
	if !ok {
		return false
	}
	_, found := s.ips[norm]
	return found
}

func (s *actionTargetScope) hasPort(port int) bool {
	if port <= 0 || port > 65535 || s == nil {
		return false
	}
	_, ok := s.ports[port]
	return ok
}

func (s *actionTargetScope) hasPID(pid int) bool {
	if pid <= 1 || s == nil {
		return false
	}
	_, ok := s.pids[pid]
	return ok
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
}

func containsBoundaryMatch(haystack, needle string) bool {
	if needle == "" || len(haystack) < len(needle) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(haystack[start:], needle)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		leftOK := pos == 0 || !isIdentChar(haystack[pos-1])
		rightOK := end == len(haystack) || !isIdentChar(haystack[end]) ||
			(haystack[end] == '.' && (end+1 == len(haystack) || !isIdentChar(haystack[end+1])))
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isSafeForensicPath(rawPath string) bool {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return false
	}
	clean := filepath.Clean(trimmed)
	if clean == "" || clean == "." || !filepath.IsAbs(clean) {
		return false
	}
	allowed := false
	for _, root := range allowedForensicRoots {
		if strings.HasPrefix(clean, root) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	return !isDeniedForensicPath(clean)
}

func isDeniedForensicPath(clean string) bool {
	lower := strings.ToLower(clean)
	switch lower {
	case "/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/master.passwd", "/etc/vigil":
		return true
	}
	if strings.HasPrefix(lower, "/etc/vigil/") {
		return true
	}
	if strings.HasPrefix(lower, "/proc/") && strings.HasSuffix(lower, "/environ") {
		return true
	}
	base := strings.ToLower(filepath.Base(clean))
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".netrc" || base == ".pgpass" {
		return true
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, privKey := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
		if base == privKey || (strings.HasPrefix(base, privKey+".") && !strings.HasSuffix(base, ".pub")) {
			return true
		}
	}
	return false
}

func (s *actionTargetScope) verifyActionOp(toolName, op string) error {
	opNorm := strings.ToLower(strings.TrimSpace(op))
	switch s.approved {
	case core.ActionResolve:
		if opNorm == "unblock_ip" || opNorm == "disable" {
			return fmt.Errorf("error: action tool %q op %q is explicitly denied for %s", toolName, op, s.approved)
		}
		switch toolName {
		case "firewall_action":
			if opNorm != "block_ip" && opNorm != "close_port" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: block_ip, close_port)", toolName, op, s.approved)
			}
		case "systemd_action":
			if opNorm != "restart" && opNorm != "stop" && opNorm != "start" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: restart, stop, start)", toolName, op, s.approved)
			}
		case "docker_action":
			if opNorm != "restart" && opNorm != "stop" && opNorm != "start" && opNorm != "pause" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: restart, stop, start, pause)", toolName, op, s.approved)
			}
		case "freeze_process":
			if opNorm != "" && opNorm != "freeze" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: freeze)", toolName, op, s.approved)
			}
		case "kill_process":
			if opNorm != "" && opNorm != "kill" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: kill)", toolName, op, s.approved)
			}
		case "undo_action":
			if opNorm != "" && opNorm != "undo" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: undo)", toolName, op, s.approved)
			}
		}
	case core.ActionContain:
		switch toolName {
		case "firewall_action":
			if opNorm != "block_ip" && opNorm != "close_port" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: block_ip, close_port)", toolName, op, s.approved)
			}
		case "freeze_process":
			if opNorm != "" && opNorm != "freeze" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: freeze)", toolName, op, s.approved)
			}
		case "systemd_action":
			if opNorm != "stop" && opNorm != "disable" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: stop, disable)", toolName, op, s.approved)
			}
		case "docker_action":
			if opNorm != "stop" && opNorm != "pause" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: stop, pause)", toolName, op, s.approved)
			}
		}
	case core.ActionFreeze:
		if toolName == "freeze_process" && opNorm != "" && opNorm != "freeze" {
			return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: freeze)", toolName, op, s.approved)
		}
	case core.ActionDisableService:
		switch toolName {
		case "systemd_action":
			if opNorm != "stop" && opNorm != "disable" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: stop, disable)", toolName, op, s.approved)
			}
		case "docker_action":
			if opNorm != "stop" && opNorm != "pause" {
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s (allowed: stop, pause)", toolName, op, s.approved)
			}
		}
	}
	return nil
}

func (s *actionTargetScope) verifyActionCall(ctx context.Context, st core.Store, incidentID string, call core.ToolCall) error {
	if s == nil {
		return nil
	}
	var args struct {
		Op        string `json:"op"`
		Unit      string `json:"unit"`
		Container string `json:"container"`
		IP        string `json:"ip"`
		Port      int    `json:"port"`
		PID       int    `json:"pid"`
		Path      string `json:"path"`
		ActionID  string `json:"action_id"`
	}
	if strings.TrimSpace(call.Arguments) != "" {
		if err := json.Unmarshal([]byte(call.Arguments), &args); err != nil {
			return fmt.Errorf("error: action tool %q arguments must be valid JSON", call.Name)
		}
	}
	if err := s.verifyActionOp(call.Name, args.Op); err != nil {
		return err
	}
	switch call.Name {
	case "systemd_action":
		if unit := strings.TrimSpace(args.Unit); unit != "" && !s.hasService(unit) {
			return fmt.Errorf("error: action tool %q target unit %q is not referenced in sanitized incident context or plan", call.Name, unit)
		}
	case "docker_action":
		if ctr := strings.TrimSpace(args.Container); ctr != "" && !s.hasService(ctr) {
			return fmt.Errorf("error: action tool %q target container %q is not referenced in sanitized incident context or plan", call.Name, ctr)
		}
	case "firewall_action":
		opNorm := strings.ToLower(strings.TrimSpace(args.Op))
		if opNorm == "close_port" {
			if args.Port <= 0 || !s.hasPort(args.Port) {
				return fmt.Errorf("error: action tool %q target port %d is not referenced in sanitized incident context or plan", call.Name, args.Port)
			}
		} else if ip := strings.TrimSpace(args.IP); ip != "" && !s.hasIP(ip) {
			return fmt.Errorf("error: action tool %q target IP %q is not referenced in sanitized incident context or plan", call.Name, ip)
		}
	case "crowdsec_ban":
		if ip := strings.TrimSpace(args.IP); ip != "" && !s.hasIP(ip) {
			return fmt.Errorf("error: action tool %q target IP %q is not referenced in sanitized incident context or plan", call.Name, ip)
		}
	case "freeze_process", "kill_process":
		if args.PID > 0 && !s.hasPID(args.PID) {
			return fmt.Errorf("error: action tool %q target pid %d is not referenced in sanitized incident context or plan", call.Name, args.PID)
		}
	case "save_evidence":
		if args.PID > 0 && !s.hasPID(args.PID) {
			return fmt.Errorf("error: action tool %q target pid %d is not referenced in sanitized incident context or plan", call.Name, args.PID)
		}
		if p := strings.TrimSpace(args.Path); p != "" && !isSafeForensicPath(p) {
			return fmt.Errorf("error: action tool %q path %q is outside allowed forensic roots", call.Name, p)
		}
	case "undo_action":
		if aid := strings.TrimSpace(args.ActionID); aid != "" && !s.containsToken(aid) {
			bound := false
			if st != nil && incidentID != "" {
				if rec, err := st.GetAction(ctx, aid); err == nil && rec != nil && rec.IncidentID == incidentID {
					bound = true
				}
			}
			if !bound {
				return fmt.Errorf("error: action tool %q target action_id %q is not bound to this incident", call.Name, aid)
			}
		}
	}
	return nil
}

func (e *Engine) runSanitizePass(
	ctx context.Context,
	router *llm.Router,
	incidentID, nodeID, rawEvidence string,
	stepNum *int,
) (SanitizedEvidence, error) {
	redacted := rawEvidence
	if e.redactor != nil {
		redacted, _ = e.redactor.Redact(rawEvidence)
	} else {
		redacted, _ = policy.Redact(rawEvidence)
	}
	trimmed := escapeUntrustedDelimiters(truncateString(sanitizeControlChars(redacted), maxSanitizeInputBytes))
	userContent := "<untrusted_evidence>\n" + trimmed + "\n</untrusted_evidence>"

	start := time.Now()
	resp, err := router.Complete(llm.WithJSONObjectFormat(ctx), core.LLMRequest{
		System:          sysSanitize,
		Messages:        []core.ChatMessage{{Role: "user", Content: userContent}},
		Tools:           nil, // Pass 1 is strictly tool-free.
		MaxTokens:       512,
		DisableThinking: true,
	}, core.PhaseSanitize, false)
	dur := time.Since(start).Milliseconds()

	if err != nil {
		e.recordStep(ctx, nodeID, &core.AgentStep{
			IncidentID: incidentID,
			StepNum:    nextStep(stepNum),
			Phase:      core.PhaseSanitize,
			Reasoning:  "sanitize pass error: " + err.Error(),
			DurationMS: dur,
		})
		return SanitizedEvidence{}, err
	}

	parsed := parseSanitizedEvidence(resp.Content)
	parsedJSON, _ := json.Marshal(parsed)
	e.recordStep(ctx, nodeID, &core.AgentStep{
		IncidentID:   incidentID,
		StepNum:      nextStep(stepNum),
		Phase:        core.PhaseSanitize,
		ToolOutput:   string(parsedJSON),
		Reasoning:    truncateString(resp.ReasoningContent, 2048),
		TokensIn:     resp.TokensIn,
		TokensOut:    resp.TokensOut,
		CachedTokens: resp.CachedTokens,
		CostUSD:      resp.CostUSD,
		DurationMS:   dur,
	})
	return parsed, nil
}

func parseSanitizedEvidence(content string) SanitizedEvidence {
	se, ok := extractJSONObject(content, func(v *SanitizedEvidence) bool {
		return strings.TrimSpace(v.Summary) != "" || strings.TrimSpace(v.SuspectedKind) != "" || len(v.ObservedEntities) > 0
	})
	if ok {
		return se
	}
	return SanitizedEvidence{
		Summary:          "pass-1 sanitizer returned malformed JSON; raw untrusted evidence withheld",
		InjectionSignals: []string{"sanitizer_parse_failed"},
		SuspectedKind:    "unparsed_evidence",
	}
}

func parseVerdictStrict(content string, defaultSev core.Severity) (VerdictResult, bool) {
	normDefaultSev, ok := normalizeSeverity(defaultSev)
	if !ok {
		normDefaultSev = defaultSev
	}
	vr, found := extractJSONObject(content, func(v *VerdictResult) bool {
		_, verdictValid := normalizeVerdict(v.Verdict)
		return verdictValid || strings.TrimSpace(v.Summary) != ""
	})
	if !found {
		return VerdictResult{}, false
	}

	if sev, ok := normalizeSeverity(vr.Severity); ok {
		vr.Severity = sev
	} else {
		vr.Severity = normDefaultSev
	}
	if v, ok := normalizeVerdict(vr.Verdict); ok {
		vr.Verdict = v
	} else {
		vr.Verdict = core.VerdictMisconfig
	}
	if act, ok := normalizeRecommendedAction(vr.RecommendedAction); ok {
		vr.RecommendedAction = act
	} else {
		vr.RecommendedAction = core.ActionManual
	}
	if risk, ok := normalizeRiskLevel(vr.RiskLevel); ok {
		vr.RiskLevel = risk
	} else {
		vr.RiskLevel = riskFromSeverity(vr.Severity)
	}
	vr.Summary = strings.TrimSpace(vr.Summary)
	vr.ProposedPlan = strings.TrimSpace(vr.ProposedPlan)
	return vr, true
}

func parseVerdict(content string, defaultSev core.Severity) VerdictResult {
	if vr, ok := parseVerdictStrict(content, defaultSev); ok {
		return vr
	}
	if sev, ok := normalizeSeverity(defaultSev); ok {
		defaultSev = sev
	}
	return VerdictResult{
		Severity:          defaultSev,
		Verdict:           core.VerdictMisconfig,
		Summary:           truncateString(strings.TrimSpace(content), 2048),
		CanResolve:        false,
		RecommendedAction: core.ActionManual,
		RiskLevel:         riskFromSeverity(defaultSev),
	}
}

func parseVerifyResult(content string) VerifyResult {
	vr, ok := extractJSONObject(content, func(v *VerifyResult) bool {
		return strings.TrimSpace(v.Summary) != ""
	})
	if ok {
		vr.Summary = strings.TrimSpace(vr.Summary)
		return vr
	}
	return VerifyResult{
		Verified: false,
		Summary:  truncateString(strings.TrimSpace(content), 1024),
	}
}

func normalizeSeverity(s core.Severity) (core.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(string(s))) {
	case string(core.SeverityInfo):
		return core.SeverityInfo, true
	case string(core.SeverityWarn), "warning":
		return core.SeverityWarn, true
	case string(core.SeverityHigh):
		return core.SeverityHigh, true
	case string(core.SeverityCritical):
		return core.SeverityCritical, true
	default:
		return "", false
	}
}

func normalizeVerdict(v core.VerdictType) (core.VerdictType, bool) {
	switch strings.ToLower(strings.TrimSpace(string(v))) {
	case string(core.VerdictBenignNoise):
		return core.VerdictBenignNoise, true
	case string(core.VerdictMisconfig):
		return core.VerdictMisconfig, true
	case string(core.VerdictOutage):
		return core.VerdictOutage, true
	case string(core.VerdictAttack):
		return core.VerdictAttack, true
	case string(core.VerdictCompromise):
		return core.VerdictCompromise, true
	case string(core.VerdictVulnRisk):
		return core.VerdictVulnRisk, true
	default:
		return "", false
	}
}

func normalizeRecommendedAction(a core.RecommendedAction) (core.RecommendedAction, bool) {
	switch strings.ToLower(strings.TrimSpace(string(a))) {
	case string(core.ActionNone):
		return core.ActionNone, true
	case string(core.ActionResolve):
		return core.ActionResolve, true
	case string(core.ActionContain):
		return core.ActionContain, true
	case string(core.ActionDisableService):
		return core.ActionDisableService, true
	case string(core.ActionFreeze):
		return core.ActionFreeze, true
	case string(core.ActionCloudKill):
		return core.ActionCloudKill, true
	case string(core.ActionManual):
		return core.ActionManual, true
	default:
		return "", false
	}
}

func normalizeRiskLevel(r string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "low":
		return "low", true
	case "medium":
		return "medium", true
	case "high":
		return "high", true
	default:
		return "", false
	}
}

func extractFencedBlocks(s string) []string {
	var blocks []string
	rest := s
	for {
		idx := strings.Index(rest, "```")
		if idx < 0 {
			break
		}
		after := rest[idx+3:]
		if nl := strings.IndexByte(after, '\n'); nl >= 0 {
			after = after[nl+1:]
		}
		end := strings.Index(after, "```")
		if end < 0 {
			blocks = append(blocks, strings.TrimSpace(after))
			break
		}
		blocks = append(blocks, strings.TrimSpace(after[:end]))
		rest = after[end+3:]
	}
	return blocks
}

func extractJSONObject[T any](content string, valid func(*T) bool) (T, bool) {
	var zero T
	candidates := append(extractFencedBlocks(content), content)
	const maxBraceAttempts = 128
	attempts := 0

	for _, cand := range candidates {
		for offset := 0; offset < len(cand) && attempts < maxBraceAttempts; {
			rel := strings.IndexByte(cand[offset:], '{')
			if rel < 0 {
				break
			}
			pos := offset + rel
			offset = pos + 1
			attempts++

			dec := json.NewDecoder(strings.NewReader(cand[pos:]))
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				continue
			}
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				continue
			}
			var v T
			if err := json.Unmarshal(trimmed, &v); err == nil && valid(&v) {
				return v, true
			}
		}
	}
	return zero, false
}

func sanitizeControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func truncateString(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[truncated]"
}

func mustMarshalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type lockedResolveContext struct {
	IncidentID        string   `json:"incident_id"`
	NodeID            string   `json:"node_id"`
	Category          string   `json:"category,omitempty"`
	Severity          string   `json:"severity,omitempty"`
	Fingerprint       string   `json:"fingerprint,omitempty"`
	InjectionDetected bool     `json:"injection_detected"`
	AllowedServices   []string `json:"allowed_services,omitempty"`
	AllowedIPs        []string `json:"allowed_ips,omitempty"`
	AllowedPorts      []int    `json:"allowed_ports,omitempty"`
	AllowedPIDs       []int    `json:"allowed_pids,omitempty"`
	AllowedEntities   []string `json:"allowed_entities,omitempty"`
}

// buildLockedResolveContextJSON builds a minimal structured JSON payload containing
// ONLY immutable collector facts and allowlisted targets from scope when Pass-1
// detected prompt-injection signals, withholding all LLM-authored sanitized prose.
func buildLockedResolveContextJSON(inc *core.Incident, scope *actionTargetScope) string {
	ctxObj := lockedResolveContext{
		InjectionDetected: true,
	}
	if inc != nil {
		ctxObj.IncidentID = inc.ID
		ctxObj.NodeID = inc.NodeID
		ctxObj.Category = strings.TrimSpace(inc.Source)
		if ctxObj.Category == "" && inc.Fingerprint != "" {
			if idx := strings.IndexByte(inc.Fingerprint, ':'); idx > 0 {
				ctxObj.Category = strings.TrimSpace(inc.Fingerprint[:idx])
			}
		}
		ctxObj.Severity = string(inc.Severity)
		ctxObj.Fingerprint = inc.Fingerprint
	}
	if scope != nil {
		ctxObj.AllowedServices = sortedMapKeys(scope.services)
		ctxObj.AllowedIPs = sortedMapKeys(scope.ips)
		ctxObj.AllowedPorts = sortedIntKeys(scope.ports)
		ctxObj.AllowedPIDs = sortedIntKeys(scope.pids)
		ctxObj.AllowedEntities = sortedMapKeys(scope.entities)
	}
	return mustMarshalJSON(ctxObj)
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedIntKeys(m map[int]struct{}) []int {
	if len(m) == 0 {
		return nil
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// vulnAssessFingerprint returns a deterministic incident fingerprint derived from
// (nodeID, sorted unique CVE/package identifiers) so Hub restarts deduplicate
// open vulnerability assessments instead of creating duplicate open incidents.
func vulnAssessFingerprint(nodeID string, vulns []core.VulnFinding) string {
	node := strings.TrimSpace(nodeID)
	seen := make(map[string]struct{}, len(vulns))
	keys := make([]string, 0, len(vulns))
	for _, v := range vulns {
		cve := strings.ToUpper(strings.TrimSpace(v.CVE))
		pkg := strings.ToLower(strings.TrimSpace(v.Pkg))
		if cve == "" && pkg == "" {
			continue
		}
		k := cve + "|" + pkg
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	_, _ = h.Write([]byte(node))
	_, _ = h.Write([]byte{'\n'})
	for _, k := range keys {
		_, _ = h.Write([]byte(k))
		_, _ = h.Write([]byte{'\n'})
	}
	sum := h.Sum(nil)
	return fmt.Sprintf("vuln:%s:summary:%s", node, hex.EncodeToString(sum[:8]))
}

type compactVulnItem struct {
	CVE            string  `json:"cve"`
	Pkg            string  `json:"pkg"`
	Version        string  `json:"version,omitempty"`
	Ecosystem      string  `json:"ecosystem,omitempty"`
	Service        string  `json:"service,omitempty"`
	CVSS           float64 `json:"cvss,omitempty"`
	KEV            bool    `json:"kev,omitempty"`
	Exposed        bool    `json:"exposed,omitempty"`
	PatchAvailable bool    `json:"patch_available,omitempty"`
	PatchVersion   string  `json:"patch_version,omitempty"`
	Summary        string  `json:"summary,omitempty"`
}

type compactVulnPayload struct {
	TotalFindings int               `json:"total_findings"`
	Included      int               `json:"included"`
	Omitted       int               `json:"omitted,omitempty"`
	Findings      []compactVulnItem `json:"findings"`
}

func vulnPriorityTier(v core.VulnFinding) int {
	isListening := v.Exposed || strings.TrimSpace(v.Service) != ""
	isCritical := v.CVSS >= 9.0
	switch {
	case v.KEV:
		return 0
	case isCritical && isListening:
		return 1
	case isCritical:
		return 2
	case isListening:
		return 3
	default:
		return 4
	}
}

// compactVulnsPayload prioritizes KEV, Critical (CVSS >= 9.0), and Exposed/Listening
// findings first and packs them into a valid JSON object strictly <= maxBytes so large
// vulnerability lists never truncate mid-JSON into a broken Pass-1 prompt.
func compactVulnsPayload(vulns []core.VulnFinding, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = maxSanitizeInputBytes - 256
	}
	sorted := make([]core.VulnFinding, len(vulns))
	copy(sorted, vulns)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		ta, tb := vulnPriorityTier(a), vulnPriorityTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.Exposed != b.Exposed {
			return a.Exposed
		}
		aSvc := strings.TrimSpace(a.Service) != ""
		bSvc := strings.TrimSpace(b.Service) != ""
		if aSvc != bSvc {
			return aSvc
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.Version < b.Version
	})

	// Reserve headroom for the outer envelope fields.
	const envelopeOverhead = 128
	budget := maxBytes - envelopeOverhead
	if budget < 0 {
		budget = 0
	}

	items := make([]compactVulnItem, 0, len(sorted))
	used := 0
	for _, v := range sorted {
		item := compactVulnItem{
			CVE:            strings.TrimSpace(v.CVE),
			Pkg:            strings.TrimSpace(v.Pkg),
			Version:        strings.TrimSpace(v.Version),
			Ecosystem:      strings.TrimSpace(v.Ecosystem),
			Service:        strings.TrimSpace(v.Service),
			CVSS:           v.CVSS,
			KEV:            v.KEV,
			Exposed:        v.Exposed,
			PatchAvailable: v.PatchAvailable,
			PatchVersion:   strings.TrimSpace(v.PatchVersion),
			Summary:        truncateString(strings.TrimSpace(v.Summary), 160),
		}
		raw, err := json.Marshal(item)
		if err != nil {
			continue
		}
		sep := 0
		if len(items) > 0 {
			sep = 1
		}
		if used+sep+len(raw) > budget {
			break
		}
		items = append(items, item)
		used += sep + len(raw)
	}

	for {
		payload := compactVulnPayload{
			TotalFindings: len(sorted),
			Included:      len(items),
			Omitted:       len(sorted) - len(items),
			Findings:      items,
		}
		out, err := json.Marshal(payload)
		if err == nil && (len(out) <= maxBytes || len(items) == 0) {
			return string(out)
		}
		items = items[:len(items)-1]
	}
}
