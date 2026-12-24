package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
)

// --- Dual-pass sanitizer & strict JSON parsing ---

var (
	reUntrustedDelim     = regexp.MustCompile(`(?i)</?\s*untrusted_evidence\b[^>]*>`)
	reUntrustedToolDelim = regexp.MustCompile(`(?i)</?\s*untrusted_tool_output\b[^>]*>`)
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
	source          string
	injectionLocked bool
	rawLower        string
	services        map[string]struct{}
	ips             map[string]struct{}
	ports           map[int]struct{}
	pids            map[int]struct{}
	entities        map[string]struct{}
	cacheTargets    map[string]struct{}
}

func canonicalCacheTargetKey(op, target string) string {
	opNorm := strings.ToLower(strings.TrimSpace(op))
	tgt := strings.TrimSpace(target)
	if tgt == "" {
		switch opNorm {
		case "journal_vacuum":
			tgt = "/var/log/journal"
		case "apt_clean":
			tgt = "/var/cache/apt/archives"
		case "docker_builder_prune":
			tgt = "docker:build_cache"
		case "docker_image_prune":
			tgt = "docker:unused_images"
		case "tmp_stale_clean":
			tgt = "/tmp"
		}
	}
	if strings.HasPrefix(tgt, "/") {
		tgt = filepath.Clean(tgt)
	}
	return opNorm + "|" + tgt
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
		cacheTargets:    make(map[string]struct{}),
	}

	// 1. Immutable collector-originated structured metadata ONLY.
	//    Strictly exclude Pass-2-authored inc.Summary/inc.ProposedPlan, raw inc.Title,
	//    and free-text inc.Evidence so second-order prompt injection cannot smuggle targets.
	//    Also intentionally exclude inc.NodeID from s.services/s.entities so a host named
	//    after a service (e.g. VPS "nginx") cannot allowlist systemd_action/docker_action
	//    on an unrelated incident.
	if inc != nil {
		s.source = strings.ToLower(strings.TrimSpace(inc.Source))
		s.extractFingerprintTargets(inc.Fingerprint)
		s.extractCollectorJSONTargets(inc.Source, inc.Evidence)
	}

	// 2. When immutable collector metadata already identified concrete targets
	//    (services, IPs, ports, or PIDs), lock the allowlist strictly to those
	//    collector-verified targets and NEVER widen it via free-text sanitized.Summary
	//    or LLM-extracted entities — even if Pass-1 failed to report InjectionSignals.
	if s.hasCollectorTargets() {
		return s
	}

	// 3. Fallback to Pass-1 tool-free sanitized facts ONLY when immutable collector
	//    metadata yielded no concrete targets AND zero prompt-injection signals were detected.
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

func (s *actionTargetScope) hasCollectorTargets() bool {
	return len(s.services) > 0 || len(s.ips) > 0 || len(s.ports) > 0 || len(s.pids) > 0 || len(s.cacheTargets) > 0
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
// JSON-serialized sig.RawData (produced by upsertSignalIncident) or structured
// collector evidence JSON produced by AssessVulns/RunThreatHunt. Free-text evidence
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
	if list, ok := obj["ips"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok {
				if norm, ok := normalizeIPToken(raw); ok {
					s.ips[norm] = struct{}{}
				}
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
	if list, ok := obj["ports"].([]any); ok {
		for _, item := range list {
			if port, ok := jsonIntValue(item); ok && port >= 1 && port <= 65535 {
				s.ports[port] = struct{}{}
			}
		}
	}
	if pid, ok := jsonIntValue(obj["pid"]); ok && pid > 1 {
		s.pids[pid] = struct{}{}
	}
	if list, ok := obj["pids"].([]any); ok {
		for _, item := range list {
			if pid, ok := jsonIntValue(item); ok && pid > 1 {
				s.pids[pid] = struct{}{}
			}
		}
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
	if list, ok := obj["services"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				if norm := normalizeServiceToken(raw); norm != "" {
					s.services[norm] = struct{}{}
				}
			}
		}
	}
	for _, entKey := range []string{"pkg", "package", "cve"} {
		if raw, ok := obj[entKey].(string); ok && isValidCollectorTargetIdent(raw) {
			s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
		}
	}
	for _, entKey := range []string{"packages", "cves"} {
		if list, ok := obj[entKey].([]any); ok {
			for _, item := range list {
				if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
					s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
				}
			}
		}
	}
	if list, ok := obj["safe_cache_targets"].([]any); ok {
		for _, item := range list {
			raw, ok := item.(string)
			if !ok {
				continue
			}
			op, tgt, found := strings.Cut(strings.TrimSpace(raw), "|")
			if !found || op == "" {
				continue
			}
			s.cacheTargets[canonicalCacheTargetKey(op, tgt)] = struct{}{}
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
		case "clean_cache":
			switch opNorm {
			case "journal_vacuum", "apt_clean", "docker_builder_prune", "docker_image_prune", "pkg_cache_clean", "tmp_stale_clean":
			default:
				return fmt.Errorf("error: action tool %q op %q is not permitted for %s", toolName, op, s.approved)
			}
		case "patch_package":
			// allowed only under ActionResolve; target checked in verifyActionCall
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
		Target    string `json:"target"`
		Package   string `json:"package"`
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
	case "clean_cache":
		if s.source != "disk_hygiene" && s.source != "survival" {
			return fmt.Errorf("error: action tool %q is only permitted for disk_hygiene or survival incidents (got %q)", call.Name, s.source)
		}
		opNorm := strings.ToLower(strings.TrimSpace(args.Op))
		tgt := strings.TrimSpace(args.Target)
		if opNorm == "pkg_cache_clean" && !isAllowedAgentCachePath(tgt) {
			return fmt.Errorf("error: action tool %q target %q is not an allowlisted package cache path", call.Name, tgt)
		}
		if opNorm == "tmp_stale_clean" && tgt != "" {
			clean := filepath.Clean(tgt)
			if clean != "/tmp" && clean != "/var/tmp" {
				return fmt.Errorf("error: action tool %q target %q must be /tmp or /var/tmp", call.Name, tgt)
			}
		}
		key := canonicalCacheTargetKey(opNorm, tgt)
		if _, ok := s.cacheTargets[key]; !ok {
			return fmt.Errorf("error: action tool %q target (%s) is not referenced in collector-verified disk hygiene evidence", call.Name, key)
		}
	case "patch_package":
		pkg := strings.ToLower(strings.TrimSpace(args.Package))
		if pkg == "" || !s.containsToken(pkg) {
			return fmt.Errorf("error: action tool %q target package %q is not referenced in collector-verified incident evidence", call.Name, args.Package)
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

func isAllowedAgentCachePath(raw string) bool {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, "..") {
		return false
	}
	clean := filepath.Clean(raw)
	if !filepath.IsAbs(clean) || clean != raw {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	allowedSub := func(s string) bool {
		switch s {
		case "pip", "uv", "npm", "yarn", "pnpm", "go-build", "huggingface", "torch", "playwright", "cypress", "node-gyp":
			return true
		default:
			return false
		}
	}
	switch {
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".cache":
		return allowedSub(parts[2])
	case len(parts) == 4 && parts[0] == "home" && parts[2] == ".cache":
		return isValidCollectorTargetIdent(parts[1]) && allowedSub(parts[3])
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".npm" && parts[2] == "_cacache":
		return true
	case len(parts) == 4 && parts[0] == "home" && parts[2] == ".npm" && parts[3] == "_cacache":
		return isValidCollectorTargetIdent(parts[1])
	case len(parts) == 5 && parts[0] == "root" && parts[1] == "go" && parts[2] == "pkg" && parts[3] == "mod" && parts[4] == "cache":
		return true
	case len(parts) == 6 && parts[0] == "home" && parts[2] == "go" && parts[3] == "pkg" && parts[4] == "mod" && parts[5] == "cache":
		return isValidCollectorTargetIdent(parts[1])
	}
	return false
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
		MaxTokens:       sanitizeMaxTokens,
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

func normalizeVerdictResult(vr VerdictResult, normDefaultSev core.Severity) VerdictResult {
	return normalizeVerdictResultForSource(vr, normDefaultSev, "")
}

func normalizeVerdictResultForSource(vr VerdictResult, normDefaultSev core.Severity, source string) VerdictResult {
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
	return enforceVerdictActionInvariants(source, vr)
}

func enforceVerdictActionInvariants(source string, vr VerdictResult) VerdictResult {
	src := strings.ToLower(strings.TrimSpace(source))
	if vr.Verdict == core.VerdictBenignNoise && src != "disk_hygiene" {
		vr.RecommendedAction = core.ActionNone
		vr.CanResolve = false
	}
	if vr.RecommendedAction == core.ActionNone || vr.RecommendedAction == core.ActionManual {
		vr.CanResolve = false
	}
	return vr
}

func isValidVerdictCandidate(v *VerdictResult) bool {
	_, verdictValid := normalizeVerdict(v.Verdict)
	return verdictValid || strings.TrimSpace(v.Summary) != ""
}

func parseVerdictStrict(content string, defaultSev core.Severity) (VerdictResult, bool) {
	normDefaultSev, ok := normalizeSeverity(defaultSev)
	if !ok {
		normDefaultSev = defaultSev
	}
	vr, found := extractJSONObject(content, isValidVerdictCandidate)
	if !found {
		return VerdictResult{}, false
	}
	return normalizeVerdictResult(vr, normDefaultSev), true
}

func recoverTruncatedVerdictJSON(content string, defaultSev core.Severity) (VerdictResult, bool) {
	return recoverTruncatedVerdictJSONForSource(content, defaultSev, "")
}

func recoverTruncatedVerdictJSONForSource(content string, defaultSev core.Severity, source string) (VerdictResult, bool) {
	normDefaultSev, ok := normalizeSeverity(defaultSev)
	if !ok {
		normDefaultSev = defaultSev
	}
	candidates := append(extractFencedBlocks(content), content)
	const maxBraceAttempts = 32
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

			slice := strings.TrimRightFunc(cand[pos:], unicode.IsSpace)
			if len(slice) < 2 {
				continue
			}
			lower := strings.ToLower(slice)
			if !strings.Contains(lower, `"verdict"`) &&
				!strings.Contains(lower, `"severity"`) &&
				!strings.Contains(lower, `"summary"`) {
				continue
			}

			depth := 0
			inString := false
			escaped := false
			lastTopComma := -1
			for i := 0; i < len(slice); i++ {
				ch := slice[i]
				if inString {
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' {
						escaped = true
						continue
					}
					if ch == '"' {
						inString = false
					}
					continue
				}
				switch ch {
				case '"':
					inString = true
				case '{', '[':
					depth++
				case '}', ']':
					depth--
				case ',':
					if depth == 1 {
						lastTopComma = i
					}
				}
			}

			// Attempt 1: truncated inside an open JSON string value at object depth 1.
			if inString && depth == 1 {
				repaired := slice
				backslashes := 0
				for i := len(repaired) - 1; i >= 0 && repaired[i] == '\\'; i-- {
					backslashes++
				}
				if backslashes%2 == 1 {
					repaired = repaired[:len(repaired)-1]
				}
				repaired += `"}`
				var vr VerdictResult
				if err := json.Unmarshal([]byte(repaired), &vr); err == nil && isValidVerdictCandidate(&vr) {
					vr = normalizeVerdictResultForSource(vr, normDefaultSev, source)
					if vr.ProposedPlan != "" {
						if !strings.HasSuffix(vr.ProposedPlan, "...[truncated]") {
							vr.ProposedPlan += " ...[truncated]"
						}
					} else if vr.Summary != "" {
						if !strings.HasSuffix(vr.Summary, "...[truncated]") {
							vr.Summary += " ...[truncated]"
						}
					}
					return vr, true
				}
			}

			// Attempt 2: truncated inside a key, colon, primitive, or trailing comma.
			if lastTopComma > 0 {
				repaired := slice[:lastTopComma] + "}"
				var vr VerdictResult
				if err := json.Unmarshal([]byte(repaired), &vr); err == nil && isValidVerdictCandidate(&vr) {
					return normalizeVerdictResultForSource(vr, normDefaultSev, source), true
				}
			}
		}
	}
	return VerdictResult{}, false
}

func parseVerdict(content string, defaultSev core.Severity) VerdictResult {
	return parseVerdictForSource(content, defaultSev, "")
}

func parseVerdictForSource(content string, defaultSev core.Severity, source string) VerdictResult {
	normDefaultSev, ok := normalizeSeverity(defaultSev)
	if !ok {
		normDefaultSev = defaultSev
	}
	if vr, found := extractJSONObject(content, isValidVerdictCandidate); found {
		return normalizeVerdictResultForSource(vr, normDefaultSev, source)
	}
	if vr, ok := recoverTruncatedVerdictJSONForSource(content, normDefaultSev, source); ok {
		return vr
	}
	return VerdictResult{
		Severity:          normDefaultSev,
		Verdict:           core.VerdictMisconfig,
		Summary:           truncateString(strings.TrimSpace(content), 2048),
		CanResolve:        false,
		RecommendedAction: core.ActionManual,
		RiskLevel:         riskFromSeverity(normDefaultSev),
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

// vulnAssessFingerprint returns a single stable per-node incident fingerprint so
// vulnerability re-assessments update the active assessment in place instead of spawning
// duplicate open incidents whenever a CVE is added or removed.
func vulnAssessFingerprint(nodeID string, _ []core.VulnFinding) string {
	return fmt.Sprintf("vuln:%s:assessment", strings.TrimSpace(nodeID))
}

var (
	reSafeSurvivalMount = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,64}$`)
	reSafeVulnToken     = regexp.MustCompile(`^[A-Za-z0-9._:+~/@-]{1,96}$`)
)

// buildDeterministicSurvivalSanitized constructs SanitizedEvidence directly without an LLM
// sanitize pass when a survival incident contains strictly numeric/typed collector fields.
// Returns (_, false) if any unexpected/free-text field is present so tainted input falls back
// to the LLM sanitizer.
func buildDeterministicSurvivalSanitized(inc *core.Incident) (SanitizedEvidence, bool) {
	if inc == nil || !strings.EqualFold(strings.TrimSpace(inc.Source), "survival") {
		return SanitizedEvidence{}, false
	}
	raw := strings.TrimSpace(inc.Evidence)
	if raw == "" {
		return SanitizedEvidence{}, false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || len(obj) == 0 {
		return SanitizedEvidence{}, false
	}
	diskMount := "/"
	status := ""
	for k, v := range obj {
		switch val := v.(type) {
		case float64, bool, nil:
			// Safe numeric/boolean collector metric.
		case string:
			switch k {
			case "status":
				ls := strings.ToLower(strings.TrimSpace(val))
				if ls != "ok" && ls != "pressure" && ls != "critical" {
					return SanitizedEvidence{}, false
				}
				status = ls
			case "disk_mount":
				clean := filepath.Clean(strings.TrimSpace(val))
				if !reSafeSurvivalMount.MatchString(clean) || strings.Contains(clean, "..") {
					return SanitizedEvidence{}, false
				}
				diskMount = clean
			default:
				// Any unexpected string field in survival evidence must go through LLM sanitizer.
				return SanitizedEvidence{}, false
			}
		case []any:
			if k != "safe_cache_targets" {
				return SanitizedEvidence{}, false
			}
			for _, item := range val {
				s, ok := item.(string)
				if !ok || len(s) > 160 || strings.ContainsAny(s, "\r\n<>") {
					return SanitizedEvidence{}, false
				}
			}
		default:
			return SanitizedEvidence{}, false
		}
	}

	num := func(k string) (float64, bool) {
		f, ok := obj[k].(float64)
		return f, ok
	}
	var parts []string
	if status != "" {
		parts = append(parts, fmt.Sprintf("Host %s survival status=%s", strings.TrimSpace(inc.NodeID), status))
	} else {
		parts = append(parts, fmt.Sprintf("Host %s survival alert", strings.TrimSpace(inc.NodeID)))
	}
	if diskPct, ok := num("disk_pct"); ok {
		if freeB, okF := num("disk_free_bytes"); okF {
			parts = append(parts, fmt.Sprintf("disk %s=%.1f%% (%.1f MiB free)", diskMount, diskPct, freeB/(1024*1024)))
		} else {
			parts = append(parts, fmt.Sprintf("disk %s=%.1f%%", diskMount, diskPct))
		}
	}
	if eta, ok := num("disk_eta_full_days"); ok && eta > 0 {
		parts = append(parts, fmt.Sprintf("disk_eta=%.1fd", eta))
	}
	if memAvail, ok := num("mem_avail_bytes"); ok {
		parts = append(parts, fmt.Sprintf("mem_avail=%.1f MiB", memAvail/(1024*1024)))
	}
	if cpu, ok := num("cpu_pct"); ok {
		parts = append(parts, fmt.Sprintf("cpu=%.1f%%", cpu))
	}
	if iow, ok := num("iowait_pct"); ok && iow >= 5 {
		parts = append(parts, fmt.Sprintf("iowait=%.1f%%", iow))
	}
	if steal, ok := num("steal_pct"); ok && steal >= 5 {
		parts = append(parts, fmt.Sprintf("steal=%.1f%%", steal))
	}
	if load1, ok := num("load1"); ok {
		if nproc, okN := num("nproc"); okN && nproc > 0 {
			parts = append(parts, fmt.Sprintf("load1=%.2f/%dcpu", load1, int(nproc)))
		} else {
			parts = append(parts, fmt.Sprintf("load1=%.2f", load1))
		}
	}
	if psiIO, ok := num("psi_io_10"); ok && psiIO >= 5 {
		parts = append(parts, fmt.Sprintf("psi_io10=%.1f", psiIO))
	}
	if oom, ok := num("oom_kills_recent"); ok && oom > 0 {
		parts = append(parts, fmt.Sprintf("oom_kills=%d", int(oom)))
	}

	var entities []string
	if n := strings.TrimSpace(inc.NodeID); n != "" {
		entities = append(entities, n)
	}
	return SanitizedEvidence{
		Summary:          strings.Join(parts, "; ") + ".",
		ObservedEntities: entities,
		ObservedPaths:    []string{diskMount},
		SuspectedKind:    "host_resource_pressure",
	}, true
}

func safeVulnDigestToken(s string) string {
	t := strings.TrimSpace(s)
	if t == "" || !reSafeVulnToken.MatchString(t) {
		return ""
	}
	return t
}

type proseFreeVulnGroup struct {
	Pkg            string   `json:"pkg"`
	Version        string   `json:"version,omitempty"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	Service        string   `json:"service,omitempty"`
	Exposed        bool     `json:"exposed,omitempty"`
	KEV            bool     `json:"kev,omitempty"`
	MaxCVSS        float64  `json:"max_cvss,omitempty"`
	PatchAvailable bool     `json:"patch_available,omitempty"`
	PatchVersion   string   `json:"patch_version,omitempty"`
	CVECount       int      `json:"cve_count"`
	CVEs           []string `json:"cves"`
}

type proseFreeVulnDigest struct {
	NodeID        string               `json:"node_id"`
	TotalFindings int                  `json:"total_findings"`
	TotalPackages int                  `json:"total_packages"`
	Included      int                  `json:"included"`
	Omitted       int                  `json:"omitted,omitempty"`
	Packages      []proseFreeVulnGroup `json:"packages"`
}

// buildProseFreeVulnDigest constructs a compact, strictly token-validated, package-grouped
// JSON digest omitting all untrusted free-text OSV advisory summaries. Passing this directly
// to PhaseVuln avoids an expensive uncached Pass-1 sanitize LLM call while preventing prompt
// injection via advisory prose.
func buildProseFreeVulnDigest(nodeID string, vulns []core.VulnFinding, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 10 * 1024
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

	type accEntry struct {
		grp      proseFreeVulnGroup
		seenCVEs map[string]struct{}
		seenSvcs map[string]struct{}
		svcs     []string
	}
	groups := make([]*accEntry, 0)
	byKey := make(map[string]*accEntry)
	const maxCVEsPerGroup = 10

	for _, v := range sorted {
		pkg := safeVulnDigestToken(v.Pkg)
		if pkg == "" {
			continue
		}
		ver := safeVulnDigestToken(v.Version)
		eco := safeVulnDigestToken(v.Ecosystem)
		key := strings.ToLower(eco + "|" + pkg + "|" + ver)
		acc, ok := byKey[key]
		if !ok {
			acc = &accEntry{
				grp: proseFreeVulnGroup{
					Pkg:       pkg,
					Version:   ver,
					Ecosystem: eco,
					CVEs:      make([]string, 0, 4),
				},
				seenCVEs: make(map[string]struct{}),
				seenSvcs: make(map[string]struct{}),
			}
			byKey[key] = acc
			groups = append(groups, acc)
		}
		if v.Exposed {
			acc.grp.Exposed = true
		}
		if v.KEV {
			acc.grp.KEV = true
		}
		if v.CVSS > acc.grp.MaxCVSS {
			acc.grp.MaxCVSS = v.CVSS
		}
		if v.PatchAvailable {
			acc.grp.PatchAvailable = true
		}
		if acc.grp.PatchVersion == "" {
			if pv := safeVulnDigestToken(v.PatchVersion); pv != "" {
				acc.grp.PatchVersion = pv
			}
		}
		if svc := safeVulnDigestToken(v.Service); svc != "" {
			ls := strings.ToLower(svc)
			if _, dup := acc.seenSvcs[ls]; !dup {
				acc.seenSvcs[ls] = struct{}{}
				acc.svcs = append(acc.svcs, svc)
			}
		}
		if cve := safeVulnDigestToken(v.CVE); cve != "" {
			uc := strings.ToUpper(cve)
			if _, dup := acc.seenCVEs[uc]; !dup {
				acc.seenCVEs[uc] = struct{}{}
				acc.grp.CVECount++
				if len(acc.grp.CVEs) < maxCVEsPerGroup {
					label := cve
					if v.CVSS > 0 && v.KEV {
						label = fmt.Sprintf("%s(%.1f,KEV)", cve, v.CVSS)
					} else if v.CVSS > 0 {
						label = fmt.Sprintf("%s(%.1f)", cve, v.CVSS)
					} else if v.KEV {
						label = cve + "(KEV)"
					}
					acc.grp.CVEs = append(acc.grp.CVEs, label)
				}
			}
		}
	}

	outGroups := make([]proseFreeVulnGroup, 0, len(groups))
	for _, acc := range groups {
		if len(acc.svcs) > 0 {
			sort.Strings(acc.svcs)
			acc.grp.Service = strings.Join(acc.svcs, ",")
		}
		outGroups = append(outGroups, acc.grp)
	}

	const envelopeHeadroom = 160
	budget := maxBytes - envelopeHeadroom
	if budget < 0 {
		budget = 0
	}
	packed := make([]proseFreeVulnGroup, 0, len(outGroups))
	used := 2
	for _, g := range outGroups {
		raw, err := json.Marshal(g)
		if err != nil {
			continue
		}
		sep := 0
		if len(packed) > 0 {
			sep = 1
		}
		if len(packed) > 0 && used+sep+len(raw) > budget {
			break
		}
		packed = append(packed, g)
		used += sep + len(raw)
	}

	digest := proseFreeVulnDigest{
		NodeID:        safeVulnDigestToken(nodeID),
		TotalFindings: len(vulns),
		TotalPackages: len(outGroups),
		Included:      len(packed),
		Omitted:       len(outGroups) - len(packed),
		Packages:      packed,
	}
	b, _ := json.Marshal(digest)
	return string(b)
}

// mergeSafeCacheTargetsIntoEvidence merges collector-observed safe_cache_targets from
// inspect_disk_usage into an existing JSON evidence object (such as survival metrics) so
// ExecuteResolve can authorize clean_cache against collector-verified targets.
func mergeSafeCacheTargetsIntoEvidence(existingEvidence string, acc *collectorEvidenceAccumulator) string {
	if acc == nil {
		return existingEvidence
	}
	acc.mu.Lock()
	if len(acc.cacheTargets) == 0 {
		acc.mu.Unlock()
		return existingEvidence
	}
	targets := sortedMapKeys(acc.cacheTargets)
	acc.mu.Unlock()

	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(existingEvidence)), &obj); err != nil || obj == nil {
		return acc.EncodeJSON("survival")
	}
	obj["safe_cache_targets"] = targets
	b, err := json.Marshal(obj)
	if err != nil {
		return existingEvidence
	}
	return string(b)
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

const (
	maxVulnEvidenceItems = 256
	maxHuntEvidenceItems = 128
)

var reProcExePID = regexp.MustCompile(`^/proc/([1-9][0-9]{0,6})/exe$`)

type vulnCollectorEvidence struct {
	TotalFindings int      `json:"total_findings"`
	Services      []string `json:"services"`
	Packages      []string `json:"packages"`
	Ports         []int    `json:"ports"`
	CVEs          []string `json:"cves"`
}

func extractVulnServiceTokens(raw string) ([]string, []int) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var svcs []string
	var ports []int
	for _, part := range strings.Split(raw, ",") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if idx := strings.LastIndexByte(tok, ':'); idx > 0 {
			if port, err := strconv.Atoi(strings.TrimSpace(tok[idx+1:])); err == nil && port >= 1 && port <= 65535 {
				ports = append(ports, port)
				tok = strings.TrimSpace(tok[:idx])
			}
		}
		if isValidCollectorTargetIdent(tok) {
			if norm := normalizeServiceToken(tok); norm != "" {
				svcs = append(svcs, norm)
			}
		}
	}
	return svcs, ports
}

// buildVulnCollectorEvidence builds an immutable structured collector JSON summary directly
// from vuln scanner findings (never LLM prose) so ExecuteResolve has collector-verified
// services, packages, ports, and CVEs for operator-approved remediation.
func buildVulnCollectorEvidence(vulns []core.VulnFinding, extraPorts map[int]struct{}) string {
	sorted := make([]core.VulnFinding, len(vulns))
	copy(sorted, vulns)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		ta, tb := vulnPriorityTier(a), vulnPriorityTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		return a.Pkg < b.Pkg
	})

	svcSet := make(map[string]struct{})
	pkgSet := make(map[string]struct{})
	portSet := make(map[int]struct{})
	cveSet := make(map[string]struct{})

	for _, v := range sorted {
		svcs, ports := extractVulnServiceTokens(v.Service)
		for _, svc := range svcs {
			if len(svcSet) < maxVulnEvidenceItems {
				svcSet[svc] = struct{}{}
			}
		}
		for _, p := range ports {
			if len(portSet) < maxVulnEvidenceItems {
				portSet[p] = struct{}{}
			}
		}
		if pkg := strings.ToLower(strings.TrimSpace(v.Pkg)); isValidCollectorTargetIdent(pkg) && len(pkgSet) < maxVulnEvidenceItems {
			pkgSet[pkg] = struct{}{}
		}
		if cve := strings.ToUpper(strings.TrimSpace(v.CVE)); isValidCollectorTargetIdent(cve) && len(cveSet) < maxVulnEvidenceItems {
			cveSet[cve] = struct{}{}
		}
	}
	for p := range extraPorts {
		if p >= 1 && p <= 65535 && len(portSet) < maxVulnEvidenceItems {
			portSet[p] = struct{}{}
		}
	}

	services := sortedMapKeys(svcSet)
	if services == nil {
		services = []string{}
	}
	packages := sortedMapKeys(pkgSet)
	if packages == nil {
		packages = []string{}
	}
	ports := sortedIntKeys(portSet)
	if ports == nil {
		ports = []int{}
	}
	cves := sortedMapKeys(cveSet)
	if cves == nil {
		cves = []string{}
	}

	return mustMarshalJSON(vulnCollectorEvidence{
		TotalFindings: len(vulns),
		Services:      services,
		Packages:      packages,
		Ports:         ports,
		CVEs:          cves,
	})
}

type huntCollectorEvidence struct {
	Source           string   `json:"source"`
	IPs              []string `json:"ips"`
	Services         []string `json:"services"`
	PIDs             []int    `json:"pids"`
	Ports            []int    `json:"ports"`
	SafeCacheTargets []string `json:"safe_cache_targets,omitempty"`
}

// collectorEvidenceAccumulator captures strictly typed target identifiers observed in
// trusted read-only collector tool JSON outputs during RunThreatHunt / AssessVulns / AnalyzeDiskHygiene.
// It ignores LLM prose and attacker-controlled free-text fields (cmdline, warnings,
// cwd, detail, working_dir, image, logs, HTTP bodies, config snippets).
type collectorEvidenceAccumulator struct {
	mu           sync.Mutex
	ips          map[string]struct{}
	services     map[string]struct{}
	pids         map[int]struct{}
	ports        map[int]struct{}
	servicePorts map[string]map[int]struct{}
	cacheTargets map[string]struct{}
}

func newCollectorEvidenceAccumulator() *collectorEvidenceAccumulator {
	return &collectorEvidenceAccumulator{
		ips:          make(map[string]struct{}),
		services:     make(map[string]struct{}),
		pids:         make(map[int]struct{}),
		ports:        make(map[int]struct{}),
		servicePorts: make(map[string]map[int]struct{}),
		cacheTargets: make(map[string]struct{}),
	}
}

func (a *collectorEvidenceAccumulator) addIP(raw string) {
	norm, ok := normalizeIPToken(raw)
	if !ok {
		return
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return
	}
	if len(a.ips) < maxHuntEvidenceItems {
		a.ips[norm] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addService(raw string) {
	if !isValidCollectorTargetIdent(raw) {
		return
	}
	if norm := normalizeServiceToken(raw); norm != "" && len(a.services) < maxHuntEvidenceItems {
		a.services[norm] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addPID(pid int) {
	if pid > 1 && len(a.pids) < maxHuntEvidenceItems {
		a.pids[pid] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addPort(port int) {
	if port >= 1 && port <= 65535 && len(a.ports) < maxHuntEvidenceItems {
		a.ports[port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addServicePort(rawSvc string, port int) {
	if port < 1 || port > 65535 || !isValidCollectorTargetIdent(rawSvc) {
		return
	}
	norm := normalizeServiceToken(rawSvc)
	if norm == "" {
		return
	}
	if a.servicePorts[norm] == nil {
		a.servicePorts[norm] = make(map[int]struct{})
	}
	if len(a.servicePorts[norm]) < maxHuntEvidenceItems {
		a.servicePorts[norm][port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) ObserveToolOutput(toolName, rawOutput string) {
	if a == nil {
		return
	}
	trimmed := strings.TrimSpace(rawOutput)
	if trimmed == "" {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	switch toolName {
	case "net_connections":
		type netConnRow struct {
			LocalPort  int    `json:"local_port"`
			RemoteAddr string `json:"remote_addr"`
			PID        int    `json:"pid"`
		}
		var env struct {
			Connections []netConnRow `json:"connections"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Connections != nil {
			for _, r := range env.Connections {
				a.addIP(r.RemoteAddr)
				a.addPort(r.LocalPort)
				a.addPID(r.PID)
			}
			return
		}
		var rows []netConnRow
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				a.addIP(r.RemoteAddr)
				a.addPort(r.LocalPort)
				a.addPID(r.PID)
			}
		}
	case "list_ports":
		var rows []struct {
			Port        int    `json:"port"`
			PID         int    `json:"pid"`
			Service     string `json:"service"`
			ProcessName string `json:"process_name"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				a.addPort(r.Port)
				a.addPID(r.PID)
				a.addService(r.Service)
				a.addServicePort(r.Service, r.Port)
				a.addServicePort(r.ProcessName, r.Port)
			}
		}
	case "list_services":
		var env struct {
			Services []struct {
				Name string `json:"name"`
			} `json:"services"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && len(env.Services) > 0 {
			for _, s := range env.Services {
				a.addService(s.Name)
			}
			return
		}
		var rows []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, s := range rows {
				a.addService(s.Name)
			}
		}
	case "get_survival":
		var surv struct {
			TopCPU []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_cpu"`
			TopMem []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_mem"`
			TopIO []struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			} `json:"top_io"`
		}
		if err := json.Unmarshal([]byte(trimmed), &surv); err == nil {
			for _, list := range [][]struct {
				PID         int  `json:"pid"`
				IsProtected bool `json:"is_protected"`
			}{surv.TopCPU, surv.TopMem, surv.TopIO} {
				for _, p := range list {
					if !p.IsProtected {
						a.addPID(p.PID)
					}
				}
			}
		}
	case "inspect_process":
		var proc struct {
			PID         int  `json:"pid"`
			IsProtected bool `json:"is_protected"`
		}
		if err := json.Unmarshal([]byte(trimmed), &proc); err == nil && !proc.IsProtected {
			a.addPID(proc.PID)
		}
	case "check_proxy":
		var px struct {
			Port int `json:"port"`
		}
		if err := json.Unmarshal([]byte(trimmed), &px); err == nil {
			a.addPort(px.Port)
		}
	case "list_vulns":
		var rows []struct {
			Service string `json:"service"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				svcs, ports := extractVulnServiceTokens(r.Service)
				for _, svc := range svcs {
					a.addService(svc)
				}
				for _, p := range ports {
					a.addPort(p)
				}
			}
		}
	case "check_persistence":
		var env struct {
			Findings []struct {
				File string `json:"file"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(trimmed), &env); err == nil && env.Findings != nil {
			for _, r := range env.Findings {
				if m := reProcExePID.FindStringSubmatch(strings.TrimSpace(r.File)); len(m) == 2 {
					if pid, err := strconv.Atoi(m[1]); err == nil {
						a.addPID(pid)
					}
				}
			}
			return
		}
		var rows []struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rows); err == nil {
			for _, r := range rows {
				if m := reProcExePID.FindStringSubmatch(strings.TrimSpace(r.File)); len(m) == 2 {
					if pid, err := strconv.Atoi(m[1]); err == nil {
						a.addPID(pid)
					}
				}
			}
		}
	case "inspect_disk_usage":
		var rep struct {
			Candidates []struct {
				Op     string `json:"op"`
				Target string `json:"target"`
				Safety string `json:"safety"`
			} `json:"candidates"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rep); err == nil {
			for _, c := range rep.Candidates {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Safety)), "safe_") {
					op := strings.ToLower(strings.TrimSpace(c.Op))
					if isValidCollectorTargetIdent(op) && len(a.cacheTargets) < maxHuntEvidenceItems {
						a.cacheTargets[canonicalCacheTargetKey(op, c.Target)] = struct{}{}
					}
				}
			}
		}
	}
}

func (a *collectorEvidenceAccumulator) HasTargets() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.ips) > 0 || len(a.services) > 0 || len(a.pids) > 0 || len(a.ports) > 0 || len(a.cacheTargets) > 0
}

func (a *collectorEvidenceAccumulator) PortsForVulns(vulns []core.VulnFinding) map[int]struct{} {
	if a == nil || len(vulns) == 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.servicePorts) == 0 {
		return nil
	}
	out := make(map[int]struct{})
	for _, v := range vulns {
		svcs, _ := extractVulnServiceTokens(v.Service)
		for _, svc := range svcs {
			for p := range a.servicePorts[svc] {
				out[p] = struct{}{}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (a *collectorEvidenceAccumulator) EncodeJSON(source string) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ips := sortedMapKeys(a.ips)
	if ips == nil {
		ips = []string{}
	}
	services := sortedMapKeys(a.services)
	if services == nil {
		services = []string{}
	}
	pids := sortedIntKeys(a.pids)
	if pids == nil {
		pids = []int{}
	}
	ports := sortedIntKeys(a.ports)
	if ports == nil {
		ports = []int{}
	}
	return mustMarshalJSON(huntCollectorEvidence{
		Source:           source,
		IPs:              ips,
		Services:         services,
		PIDs:             pids,
		Ports:            ports,
		SafeCacheTargets: sortedMapKeys(a.cacheTargets),
	})
}
