package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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

// actionTargetScope binds destructive/mutating PhaseResolve actions strictly to
// validated operator-approved PlannedActions, or (when PlannedActions is empty)
// to a single immutable collector-confirmed target from the original signal.
// Pass-1 LLM prose/ObservedPaths/Summary and Pass-2 prose are NEVER admitted into
// the mutating target allowlist.
type actionTargetScope struct {
	approved        core.RecommendedAction
	source          string
	injectionLocked bool
	enforcePlanned  bool
	planned         []core.PlannedAction
	services        map[string]struct{}
	ips             map[string]struct{}
	ports           map[int]struct{}
	pids            map[int]struct{}
	packages        map[string]struct{}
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

func newEmptyActionTargetScope(source string, approved core.RecommendedAction) *actionTargetScope {
	return &actionTargetScope{
		approved:     approved,
		source:       strings.ToLower(strings.TrimSpace(source)),
		services:     make(map[string]struct{}),
		ips:          make(map[string]struct{}),
		ports:        make(map[int]struct{}),
		pids:         make(map[int]struct{}),
		packages:     make(map[string]struct{}),
		entities:     make(map[string]struct{}),
		cacheTargets: make(map[string]struct{}),
	}
}

func buildCollectorTargetScope(inc *core.Incident, approved core.RecommendedAction) *actionTargetScope {
	src := ""
	if inc != nil {
		src = inc.Source
	}
	s := newEmptyActionTargetScope(src, approved)
	if inc != nil {
		s.extractFingerprintTargets(inc.Fingerprint)
		s.extractCollectorJSONTargets(inc.Source, inc.Evidence)
	}
	return s
}

func buildActionTargetScope(inc *core.Incident, sanitized SanitizedEvidence, approved core.RecommendedAction) *actionTargetScope {
	// 1. Immutable collector-originated structured metadata ONLY.
	//    Strictly exclude Pass-1 LLM-authored Summary/ObservedPaths/rawLower,
	//    Pass-2 inc.Summary/inc.ProposedPlan, raw inc.Title, free-text inc.Evidence,
	//    and inc.NodeID so indirect prompt injection cannot smuggle targets.
	s := buildCollectorTargetScope(inc, approved)
	s.injectionLocked = len(sanitized.InjectionSignals) > 0

	// 2. When the incident carries operator-approved structured PlannedActions,
	//    re-validate each planned step against collector-confirmed targets and
	//    enforce the validated PlannedActions as the EXACT PhaseResolve allowlist.
	if inc != nil && len(inc.PlannedActions) > 0 {
		validated := validatePlannedActions(inc.PlannedActions, approved, s)
		if approved == inc.RecommendedAction || inc.RecommendedAction == "" || len(validated) > 0 {
			s.enforcePlanned = true
			s.planned = validated
			return s
		}
	}

	// 3. When PlannedActions is empty, restrict strictly to a single collector-confirmed
	//    target per category from the original signal (or collector-verified safe_cache_targets
	//    for disk_hygiene/survival), failing closed on ambiguous multi-target sets or empty metadata.
	if len(s.services) > 1 {
		clear(s.services)
	}
	if len(s.ips) > 1 {
		clear(s.ips)
	}
	if len(s.ports) > 1 {
		clear(s.ports)
	}
	if len(s.pids) > 1 {
		clear(s.pids)
	}
	if len(s.packages) > 1 {
		clear(s.packages)
	}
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
				s.packages[pkg] = struct{}{}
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
	for _, pkgKey := range []string{"pkg", "package"} {
		if raw, ok := obj[pkgKey].(string); ok && isValidCollectorTargetIdent(raw) {
			norm := strings.ToLower(strings.TrimSpace(raw))
			s.packages[norm] = struct{}{}
			s.entities[norm] = struct{}{}
		}
	}
	if list, ok := obj["packages"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				norm := strings.ToLower(strings.TrimSpace(raw))
				s.packages[norm] = struct{}{}
				s.entities[norm] = struct{}{}
			}
		}
	}
	if raw, ok := obj["cve"].(string); ok && isValidCollectorTargetIdent(raw) {
		s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
	}
	if list, ok := obj["cves"].([]any); ok {
		for _, item := range list {
			if raw, ok := item.(string); ok && isValidCollectorTargetIdent(raw) {
				s.entities[strings.ToLower(strings.TrimSpace(raw))] = struct{}{}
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
	if _, ok := s.packages[tok]; ok {
		return true
	}
	if _, ok := s.entities[tok]; ok {
		return true
	}
	return false
}

func (s *actionTargetScope) hasPackage(pkg string) bool {
	tok := strings.ToLower(strings.TrimSpace(pkg))
	if tok == "" || s == nil {
		return false
	}
	if _, ok := s.packages[tok]; ok {
		return true
	}
	if _, ok := s.entities[tok]; ok {
		return true
	}
	return false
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
	return false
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

// decodeCanonicalLowerActionArgs parses raw JSON arguments token-by-token, rejecting
// ANY non-lowercase key, ANY duplicate key under strings.EqualFold (recursively across
// nested objects), and any trailing tokens. Returns the canonical map and canonical JSON.
func decodeCanonicalLowerActionArgs(raw string) (map[string]any, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return make(map[string]any), "{}", nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, "", fmt.Errorf("invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, "", fmt.Errorf("arguments must be a JSON object")
	}
	obj, err := decodeStrictLowerObject(dec, 0)
	if err != nil {
		return nil, "", err
	}
	if extra, err := dec.Token(); err != io.EOF {
		return nil, "", fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return nil, "", fmt.Errorf("marshal canonical arguments: %w", err)
	}
	return obj, string(b), nil
}

func decodeStrictLowerObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > 16 {
		return nil, fmt.Errorf("JSON nesting depth exceeded")
	}
	obj := make(map[string]any)
	seenFold := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key, got %T", keyTok)
		}
		lowerKey := strings.ToLower(key)
		if key != lowerKey {
			return nil, fmt.Errorf("non-lowercase JSON key %q is rejected", key)
		}
		if _, dup := seenFold[lowerKey]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q is rejected", key)
		}
		seenFold[lowerKey] = struct{}{}
		val, err := decodeStrictLowerValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated JSON object: %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, fmt.Errorf("expected closing '}', got %v", endTok)
	}
	return obj, nil
}

func decodeStrictLowerValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON value: %w", err)
	}
	if delim, ok := tok.(json.Delim); ok {
		switch delim {
		case '{':
			return decodeStrictLowerObject(dec, depth)
		case '[':
			if depth > 16 {
				return nil, fmt.Errorf("JSON nesting depth exceeded")
			}
			var arr []any
			for dec.More() {
				item, err := decodeStrictLowerValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, item)
			}
			endTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("unterminated JSON array: %w", err)
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return nil, fmt.Errorf("expected closing ']', got %v", endTok)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
		}
	}
	return tok, nil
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

type actionCallArgs struct {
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

func (s *actionTargetScope) matchesPlannedAction(toolName string, args actionCallArgs) bool {
	if len(s.planned) == 0 {
		return false
	}
	opNorm := strings.ToLower(strings.TrimSpace(args.Op))
	for _, pa := range s.planned {
		if !strings.EqualFold(pa.Tool, toolName) {
			continue
		}
		paOp := strings.ToLower(strings.TrimSpace(pa.Op))
		switch toolName {
		case "systemd_action":
			if paOp != "" && paOp != opNorm && !(paOp == "disable" && opNorm == "stop") {
				continue
			}
			unit := normalizeServiceToken(args.Unit)
			if unit != "" && unit == normalizeServiceToken(pa.Target) {
				return true
			}
		case "docker_action":
			if paOp != "" && paOp != opNorm {
				continue
			}
			ctr := normalizeServiceToken(args.Container)
			if ctr != "" && ctr == normalizeServiceToken(pa.Target) {
				return true
			}
		case "firewall_action":
			if paOp != opNorm {
				continue
			}
			if opNorm == "close_port" {
				if p, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil && p > 0 && p == args.Port {
					return true
				}
			} else if opNorm == "block_ip" {
				gotIP, ok1 := normalizeIPToken(args.IP)
				wantIP, ok2 := normalizeIPToken(pa.Target)
				if ok1 && ok2 && gotIP == wantIP {
					return true
				}
			}
		case "crowdsec_ban":
			gotIP, ok1 := normalizeIPToken(args.IP)
			wantIP, ok2 := normalizeIPToken(pa.Target)
			if ok1 && ok2 && gotIP == wantIP {
				return true
			}
		case "freeze_process", "kill_process":
			if paOp != "" && opNorm != "" && paOp != opNorm {
				continue
			}
			if pid, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil && pid > 1 && pid == args.PID {
				return true
			}
		case "clean_cache":
			if canonicalCacheTargetKey(opNorm, args.Target) == canonicalCacheTargetKey(paOp, pa.Target) {
				return true
			}
		case "patch_package":
			pkg := strings.ToLower(strings.TrimSpace(args.Package))
			if pkg != "" && pkg == strings.ToLower(strings.TrimSpace(pa.Target)) {
				return true
			}
		case "save_evidence":
			if pa.Target == "" {
				return true
			}
			if pid, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil && pid > 1 && pid == args.PID {
				return true
			}
			if strings.TrimSpace(args.Path) != "" && filepath.Clean(args.Path) == filepath.Clean(pa.Target) {
				return true
			}
		case "undo_action":
			if strings.TrimSpace(args.ActionID) != "" && strings.TrimSpace(args.ActionID) == strings.TrimSpace(pa.Target) {
				return true
			}
		}
	}
	return false
}

func (s *actionTargetScope) verifyActionCall(ctx context.Context, st core.Store, incidentID string, call core.ToolCall) error {
	if s == nil {
		return nil
	}
	// Strictly validate lowercase non-duplicate JSON keys BEFORE any unmarshal/validation.
	_, canonJSON, err := decodeCanonicalLowerActionArgs(call.Arguments)
	if err != nil {
		return fmt.Errorf("error: action tool %q arguments rejected: %v", call.Name, err)
	}
	var args actionCallArgs
	if err := json.Unmarshal([]byte(canonJSON), &args); err != nil {
		return fmt.Errorf("error: action tool %q arguments must be valid JSON", call.Name)
	}
	if err := s.verifyActionOp(call.Name, args.Op); err != nil {
		return err
	}
	// Enforce exact operator-approved PlannedActions allowlist when present.
	if s.enforcePlanned {
		if !s.matchesPlannedAction(call.Name, args) {
			return fmt.Errorf("error: action tool %q is outside approved planned_actions", call.Name)
		}
	}
	switch call.Name {
	case "systemd_action":
		unit := strings.TrimSpace(args.Unit)
		if unit == "" || !s.hasService(unit) {
			return fmt.Errorf("error: action tool %q target unit %q is not referenced in collector-verified incident context or plan", call.Name, unit)
		}
	case "docker_action":
		ctr := strings.TrimSpace(args.Container)
		if ctr == "" || !s.hasService(ctr) {
			return fmt.Errorf("error: action tool %q target container %q is not referenced in collector-verified incident context or plan", call.Name, ctr)
		}
	case "firewall_action":
		opNorm := strings.ToLower(strings.TrimSpace(args.Op))
		if opNorm == "close_port" {
			if args.Port <= 0 || !s.hasPort(args.Port) {
				return fmt.Errorf("error: action tool %q target port %d is not referenced in collector-verified incident context or plan", call.Name, args.Port)
			}
		} else {
			ip := strings.TrimSpace(args.IP)
			if ip == "" || !s.hasIP(ip) {
				return fmt.Errorf("error: action tool %q target IP %q is not referenced in collector-verified incident context or plan", call.Name, ip)
			}
		}
	case "crowdsec_ban":
		ip := strings.TrimSpace(args.IP)
		if ip == "" || !s.hasIP(ip) {
			return fmt.Errorf("error: action tool %q target IP %q is not referenced in collector-verified incident context or plan", call.Name, ip)
		}
	case "freeze_process", "kill_process":
		if args.PID <= 1 || !s.hasPID(args.PID) {
			return fmt.Errorf("error: action tool %q target pid %d is not referenced in collector-verified incident context or plan", call.Name, args.PID)
		}
	case "save_evidence":
		if args.PID > 0 && !s.hasPID(args.PID) {
			return fmt.Errorf("error: action tool %q target pid %d is not referenced in collector-verified incident context or plan", call.Name, args.PID)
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
		if pkg == "" || !s.hasPackage(pkg) {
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

// validatePlannedActions filters and normalizes structured PlannedActions against
// allowedActionToolsFor(approved), verifyActionOp, and collector-confirmed targets.
func validatePlannedActions(actions []core.PlannedAction, approved core.RecommendedAction, collector *actionTargetScope) []core.PlannedAction {
	if len(actions) == 0 || collector == nil {
		return nil
	}
	allowedTools := allowedActionToolsFor(approved)
	if len(allowedTools) == 0 {
		return nil
	}
	checkScope := *collector
	checkScope.approved = approved
	checkScope.enforcePlanned = false

	seen := make(map[string]struct{}, len(actions))
	out := make([]core.PlannedAction, 0, len(actions))

	for _, raw := range actions {
		tool := strings.ToLower(strings.TrimSpace(raw.Tool))
		if _, ok := allowedTools[tool]; !ok {
			continue
		}
		op := strings.ToLower(strings.TrimSpace(raw.Op))
		target := strings.TrimSpace(raw.Target)

		// Extract target from Params fallback if Target field omitted.
		if target == "" && len(raw.Params) > 0 {
			for _, k := range []string{"unit", "container", "ip", "port", "pid", "target", "package", "path", "action_id"} {
				if v, ok := raw.Params[k]; ok {
					switch tv := v.(type) {
					case string:
						if strings.TrimSpace(tv) != "" {
							target = strings.TrimSpace(tv)
						}
					case float64:
						target = strconv.FormatInt(int64(tv), 10)
					case int:
						target = strconv.Itoa(tv)
					}
					if target != "" {
						break
					}
				}
			}
		}
		if op == "" && len(raw.Params) > 0 {
			if v, ok := raw.Params["op"].(string); ok {
				op = strings.ToLower(strings.TrimSpace(v))
			}
		}

		var norm core.PlannedAction
		var key string
		switch tool {
		case "systemd_action":
			if op == "" {
				if approved == core.ActionDisableService {
					op = "disable"
				} else if approved == core.ActionContain {
					op = "stop"
				} else {
					op = "restart"
				}
			}
			if checkScope.verifyActionOp(tool, op) != nil {
				continue
			}
			svc := normalizeServiceToken(target)
			if svc == "" || !checkScope.hasService(svc) {
				continue
			}
			norm = core.PlannedAction{Tool: tool, Op: op, Target: svc}
			key = tool + "|" + op + "|" + svc
		case "docker_action":
			if op == "" {
				if approved == core.ActionDisableService || approved == core.ActionContain {
					op = "stop"
				} else {
					op = "restart"
				}
			}
			if checkScope.verifyActionOp(tool, op) != nil {
				continue
			}
			ctr := normalizeServiceToken(target)
			if ctr == "" || !checkScope.hasService(ctr) {
				continue
			}
			norm = core.PlannedAction{Tool: tool, Op: op, Target: ctr}
			key = tool + "|" + op + "|" + ctr
		case "firewall_action":
			if op == "" {
				if _, ipOK := normalizeIPToken(target); ipOK {
					op = "block_ip"
				} else if p, err := strconv.Atoi(target); err == nil && p >= 1 && p <= 65535 {
					op = "close_port"
				}
			}
			if checkScope.verifyActionOp(tool, op) != nil {
				continue
			}
			if op == "close_port" {
				p, err := strconv.Atoi(target)
				if err != nil || !checkScope.hasPort(p) {
					continue
				}
				norm = core.PlannedAction{Tool: tool, Op: op, Target: strconv.Itoa(p)}
				key = tool + "|" + op + "|" + norm.Target
			} else if op == "block_ip" {
				ip, ok := normalizeIPToken(target)
				if !ok || !checkScope.hasIP(ip) {
					continue
				}
				norm = core.PlannedAction{Tool: tool, Op: op, Target: ip}
				key = tool + "|" + op + "|" + ip
			} else {
				continue
			}
		case "crowdsec_ban":
			ip, ok := normalizeIPToken(target)
			if !ok || !checkScope.hasIP(ip) {
				continue
			}
			norm = core.PlannedAction{Tool: tool, Op: "ban", Target: ip}
			key = tool + "|ban|" + ip
		case "freeze_process":
			if op == "" {
				op = "freeze"
			}
			if checkScope.verifyActionOp(tool, op) != nil {
				continue
			}
			pid, err := strconv.Atoi(target)
			if err != nil || !checkScope.hasPID(pid) {
				continue
			}
			norm = core.PlannedAction{Tool: tool, Op: op, Target: strconv.Itoa(pid)}
			key = tool + "|" + op + "|" + norm.Target
		case "clean_cache":
			if checkScope.source != "disk_hygiene" && checkScope.source != "survival" {
				continue
			}
			if checkScope.verifyActionOp(tool, op) != nil {
				continue
			}
			if op == "pkg_cache_clean" && !isAllowedAgentCachePath(target) {
				continue
			}
			if op == "tmp_stale_clean" && target != "" {
				clean := filepath.Clean(target)
				if clean != "/tmp" && clean != "/var/tmp" {
					continue
				}
				target = clean
			}
			ck := canonicalCacheTargetKey(op, target)
			if _, ok := checkScope.cacheTargets[ck]; !ok {
				continue
			}
			_, canonTarget, _ := strings.Cut(ck, "|")
			norm = core.PlannedAction{Tool: tool, Op: op, Target: canonTarget}
			key = tool + "|" + ck
		case "patch_package":
			pkg := strings.ToLower(strings.TrimSpace(target))
			if pkg == "" || !checkScope.hasPackage(pkg) {
				continue
			}
			norm = core.PlannedAction{Tool: tool, Target: pkg}
			key = tool + "|" + pkg
		case "save_evidence":
			if target != "" {
				if pid, err := strconv.Atoi(target); err == nil && pid > 1 {
					if !checkScope.hasPID(pid) {
						continue
					}
					norm = core.PlannedAction{Tool: tool, Target: strconv.Itoa(pid)}
					key = tool + "|pid:" + norm.Target
				} else if isSafeForensicPath(target) {
					clean := filepath.Clean(target)
					norm = core.PlannedAction{Tool: tool, Target: clean}
					key = tool + "|path:" + clean
				} else {
					continue
				}
			} else {
				continue
			}
		default:
			continue
		}

		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, norm)
		if len(out) >= 16 {
			break
		}
	}
	return out
}

// extractAndValidatePlannedActions validates explicit verdict.PlannedActions against
// collector-confirmed targets, or (when the LLM omitted planned_actions) extracts strictly
// collector-confirmed actions explicitly referenced by the verdict's ProposedPlan / signal.
func extractAndValidatePlannedActions(
	inc *core.Incident,
	v VerdictResult,
	collector *actionTargetScope,
	vulns []core.VulnFinding,
) []core.PlannedAction {
	if collector == nil || len(allowedActionToolsFor(v.RecommendedAction)) == 0 {
		return nil
	}
	if len(v.PlannedActions) > 0 {
		return validatePlannedActions(v.PlannedActions, v.RecommendedAction, collector)
	}

	planLower := strings.ToLower(strings.TrimSpace(v.ProposedPlan))
	var inferred []core.PlannedAction

	switch v.RecommendedAction {
	case core.ActionResolve:
		// 1. Disk hygiene / survival safe caches
		if collector.source == "disk_hygiene" || collector.source == "survival" {
			keys := sortedMapKeys(collector.cacheTargets)
			for _, ck := range keys {
				op, tgt, _ := strings.Cut(ck, "|")
				if planLower == "" || strings.Contains(planLower, op) || strings.Contains(planLower, strings.ToLower(tgt)) {
					inferred = append(inferred, core.PlannedAction{Tool: "clean_cache", Op: op, Target: tgt})
				}
			}
			if len(inferred) == 0 && v.CanResolve && len(keys) > 0 &&
				(strings.Contains(planLower, "clean") || strings.Contains(planLower, "prune") || strings.Contains(planLower, "vacuum") || strings.Contains(planLower, "cache")) {
				for _, ck := range keys {
					op, tgt, _ := strings.Cut(ck, "|")
					inferred = append(inferred, core.PlannedAction{Tool: "clean_cache", Op: op, Target: tgt})
				}
			}
		}
		// 2. Patchable vulnerability packages
		if len(inferred) == 0 && (collector.source == "vuln_scan" || collector.source == "vulns" || len(vulns) > 0) {
			pkgs := sortedMapKeys(collector.packages)
			for _, pkg := range pkgs {
				if containsBoundaryMatch(planLower, pkg) {
					inferred = append(inferred, core.PlannedAction{Tool: "patch_package", Target: pkg})
				}
			}
			if len(inferred) == 0 && len(pkgs) == 1 && v.CanResolve {
				inferred = append(inferred, core.PlannedAction{Tool: "patch_package", Target: pkgs[0]})
			}
		}
		// 3. Service restart/stop
		if len(inferred) == 0 && len(collector.services) > 0 {
			svcs := sortedMapKeys(collector.services)
			for _, svc := range svcs {
				if containsBoundaryMatch(planLower, svc) || len(svcs) == 1 {
					tool := "systemd_action"
					if inc != nil && (strings.Contains(strings.ToLower(inc.Fingerprint), ":docker:") || strings.HasPrefix(strings.ToLower(inc.Fingerprint), "docker_risk:") || strings.Contains(planLower, "docker")) {
						tool = "docker_action"
					}
					op := "restart"
					if strings.Contains(planLower, "stop") {
						op = "stop"
					}
					inferred = append(inferred, core.PlannedAction{Tool: tool, Op: op, Target: svc})
				}
			}
		}
		// 4. Firewall block_ip / close_port
		if len(inferred) == 0 {
			ips := sortedMapKeys(collector.ips)
			for _, ip := range ips {
				if strings.Contains(planLower, strings.ToLower(ip)) || len(ips) == 1 {
					inferred = append(inferred, core.PlannedAction{Tool: "firewall_action", Op: "block_ip", Target: ip})
				}
			}
			ports := sortedIntKeys(collector.ports)
			for _, p := range ports {
				ps := strconv.Itoa(p)
				if containsBoundaryMatch(planLower, ps) || (len(ports) == 1 && len(ips) == 0) {
					inferred = append(inferred, core.PlannedAction{Tool: "firewall_action", Op: "close_port", Target: ps})
				}
			}
		}
	case core.ActionDisableService:
		svcs := sortedMapKeys(collector.services)
		for _, svc := range svcs {
			if containsBoundaryMatch(planLower, svc) || len(svcs) == 1 {
				tool := "systemd_action"
				op := "disable"
				if (inc != nil && (strings.Contains(strings.ToLower(inc.Fingerprint), ":docker:") || strings.HasPrefix(strings.ToLower(inc.Fingerprint), "docker_risk:"))) || strings.Contains(planLower, "docker") || strings.Contains(planLower, "container") {
					tool = "docker_action"
					op = "stop"
				} else if strings.Contains(planLower, "stop") && !strings.Contains(planLower, "disable") {
					op = "stop"
				}
				inferred = append(inferred, core.PlannedAction{Tool: tool, Op: op, Target: svc})
			}
		}
	case core.ActionFreeze:
		pids := sortedIntKeys(collector.pids)
		for _, pid := range pids {
			ps := strconv.Itoa(pid)
			if containsBoundaryMatch(planLower, ps) || len(pids) == 1 {
				inferred = append(inferred, core.PlannedAction{Tool: "freeze_process", Op: "freeze", Target: ps})
			}
		}
	case core.ActionContain:
		ips := sortedMapKeys(collector.ips)
		for _, ip := range ips {
			if strings.Contains(planLower, strings.ToLower(ip)) || (len(ips) == 1 && collector.source != "threat_hunt") {
				inferred = append(inferred, core.PlannedAction{Tool: "firewall_action", Op: "block_ip", Target: ip})
			}
		}
		pids := sortedIntKeys(collector.pids)
		for _, pid := range pids {
			ps := strconv.Itoa(pid)
			if containsBoundaryMatch(planLower, ps) || (len(pids) == 1 && collector.source != "threat_hunt") {
				inferred = append(inferred, core.PlannedAction{Tool: "freeze_process", Op: "freeze", Target: ps})
			}
		}
		ports := sortedIntKeys(collector.ports)
		for _, p := range ports {
			ps := strconv.Itoa(p)
			if containsBoundaryMatch(planLower, ps) || (len(ports) == 1 && len(ips) == 0 && len(pids) == 0 && collector.source != "threat_hunt") {
				inferred = append(inferred, core.PlannedAction{Tool: "firewall_action", Op: "close_port", Target: ps})
			}
		}
		svcs := sortedMapKeys(collector.services)
		for _, svc := range svcs {
			if containsBoundaryMatch(planLower, svc) {
				tool := "systemd_action"
				if strings.Contains(planLower, "docker") || strings.Contains(planLower, "container") {
					tool = "docker_action"
				}
				inferred = append(inferred, core.PlannedAction{Tool: tool, Op: "stop", Target: svc})
			}
		}
	}

	return validatePlannedActions(inferred, v.RecommendedAction, collector)
}

func renderPlannedActionsPlan(actions []core.PlannedAction, origPlan string) string {
	origPlan = strings.TrimSpace(origPlan)
	if len(actions) == 0 {
		return origPlan
	}
	var b strings.Builder
	for _, a := range actions {
		if a.Op != "" && a.Target != "" {
			fmt.Fprintf(&b, "- %s op=%s target=%s\n", a.Tool, a.Op, a.Target)
		} else if a.Target != "" {
			fmt.Fprintf(&b, "- %s target=%s\n", a.Tool, a.Target)
		} else if a.Op != "" {
			fmt.Fprintf(&b, "- %s op=%s\n", a.Tool, a.Op)
		} else {
			fmt.Fprintf(&b, "- %s\n", a.Tool)
		}
	}
	rendered := strings.TrimSpace(b.String())
	if origPlan == "" {
		return rendered
	}
	return rendered + "\n\n" + origPlan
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
		case "pip", "uv", "npm", "yarn", "pnpm", "go-build", "node-gyp":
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

func clampStringSlice(in []string, maxItems, maxBytes int) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		cleaned := strings.TrimSpace(sanitizeControlChars(item))
		if cleaned == "" {
			continue
		}
		if len(cleaned) > maxBytes {
			cleaned = truncateString(cleaned, maxBytes)
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func clampPortsSlice(in []int, maxItems int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

// parseSanitizedEvidence strictly decodes the ENTIRE Pass-1 response body as a single
// JSON object (optionally wrapped as a sole fenced block with zero surrounding prose),
// rejecting embedded/salvaged JSON fragments in prose and enforcing per-field byte bounds.
func parseSanitizedEvidence(content string) SanitizedEvidence {
	failClosed := func() SanitizedEvidence {
		return SanitizedEvidence{
			Summary:          "pass-1 sanitizer returned malformed JSON; raw untrusted evidence withheld",
			InjectionSignals: []string{"sanitizer_parse_failed"},
			SuspectedKind:    "unparsed_evidence",
		}
	}

	raw := strings.TrimSpace(content)
	if raw == "" {
		return failClosed()
	}
	// Allow a single outer ```json ... ``` fence ONLY when the entire response is that fence.
	if strings.HasPrefix(raw, "```") && strings.HasSuffix(raw, "```") && strings.Count(raw, "```") == 2 {
		inner := raw[3 : len(raw)-3]
		if nl := strings.IndexByte(inner, '\n'); nl >= 0 {
			inner = inner[nl+1:]
		}
		raw = strings.TrimSpace(inner)
	}
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return failClosed()
	}

	dec := json.NewDecoder(strings.NewReader(raw))
	var se SanitizedEvidence
	if err := dec.Decode(&se); err != nil {
		return failClosed()
	}
	if _, err := dec.Token(); err != io.EOF {
		return failClosed()
	}

	se.Summary = truncateString(strings.TrimSpace(sanitizeControlChars(se.Summary)), 1024)
	se.SuspectedKind = truncateString(strings.TrimSpace(sanitizeControlChars(se.SuspectedKind)), 128)
	se.ObservedEntities = clampStringSlice(se.ObservedEntities, 20, 256)
	se.ObservedPaths = clampStringSlice(se.ObservedPaths, 20, 256)
	se.ObservedServices = clampStringSlice(se.ObservedServices, 20, 128)
	se.ObservedIPs = clampStringSlice(se.ObservedIPs, 20, 64)
	se.ObservedPorts = clampPortsSlice(se.ObservedPorts, 20)
	se.InjectionSignals = clampStringSlice(se.InjectionSignals, 20, 128)

	if se.Summary == "" && se.SuspectedKind == "" && len(se.ObservedEntities) == 0 && len(se.InjectionSignals) == 0 {
		return failClosed()
	}
	return se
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
	IncidentID        string               `json:"incident_id"`
	NodeID            string               `json:"node_id"`
	Category          string               `json:"category,omitempty"`
	Severity          string               `json:"severity,omitempty"`
	Fingerprint       string               `json:"fingerprint,omitempty"`
	InjectionDetected bool                 `json:"injection_detected"`
	PlannedActions    []core.PlannedAction `json:"planned_actions,omitempty"`
	AllowedServices   []string             `json:"allowed_services,omitempty"`
	AllowedIPs        []string             `json:"allowed_ips,omitempty"`
	AllowedPorts      []int                `json:"allowed_ports,omitempty"`
	AllowedPIDs       []int                `json:"allowed_pids,omitempty"`
	AllowedEntities   []string             `json:"allowed_entities,omitempty"`
}

var reSafeLockedFP = regexp.MustCompile(`^[A-Za-z0-9._:@-]{1,96}$`)

// sanitizeLockedFingerprint preserves strictly safe identifier/IP fingerprints
// (e.g. ssh_brute:node-1:198.51.100.77) while stripping and hashing path tails
// (e.g. /tmp/..., /var/www/..., memfd:...) or any attacker-controlled text.
func sanitizeLockedFingerprint(fp string) string {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "/") && !strings.Contains(strings.ToLower(trimmed), "memfd:") && reSafeLockedFP.MatchString(trimmed) {
		return trimmed
	}
	parts := strings.Split(trimmed, ":")
	safePrefix := make([]string, 0, 3)
	for i, p := range parts {
		if i >= 3 {
			break
		}
		if strings.Contains(p, "/") || strings.EqualFold(p, "memfd") || !reSafeLockedFP.MatchString(p) {
			break
		}
		safePrefix = append(safePrefix, p)
	}
	sum := sha256.Sum256([]byte(trimmed))
	hashTag := "sha256:" + hex.EncodeToString(sum[:8])
	if len(safePrefix) > 0 {
		return strings.Join(safePrefix, ":") + ":" + hashTag
	}
	return hashTag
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
		ctxObj.Fingerprint = sanitizeLockedFingerprint(inc.Fingerprint)
	}
	if scope != nil {
		if len(scope.planned) > 0 {
			ctxObj.PlannedActions = scope.planned
		}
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
	diskOnly     bool
	ips          map[string]struct{}
	services     map[string]struct{}
	pids         map[int]struct{}
	ports        map[int]struct{}
	directPIDs   map[int]struct{}
	directPorts  map[int]struct{}
	servicePorts map[string]map[int]struct{}
	cacheTargets map[string]struct{}
}

func newCollectorEvidenceAccumulator() *collectorEvidenceAccumulator {
	return &collectorEvidenceAccumulator{
		ips:          make(map[string]struct{}),
		services:     make(map[string]struct{}),
		pids:         make(map[int]struct{}),
		ports:        make(map[int]struct{}),
		directPIDs:   make(map[int]struct{}),
		directPorts:  make(map[int]struct{}),
		servicePorts: make(map[string]map[int]struct{}),
		cacheTargets: make(map[string]struct{}),
	}
}

// newDiskOnlyEvidenceAccumulator captures ONLY safe_cache_targets from inspect_disk_usage,
// preventing list_services/get_survival from polluting disk_hygiene or survival evidence.
func newDiskOnlyEvidenceAccumulator() *collectorEvidenceAccumulator {
	a := newCollectorEvidenceAccumulator()
	a.diskOnly = true
	return a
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

func (a *collectorEvidenceAccumulator) addDirectPID(pid int) {
	a.addPID(pid)
	if pid > 1 && len(a.directPIDs) < maxHuntEvidenceItems {
		a.directPIDs[pid] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addPort(port int) {
	if port >= 1 && port <= 65535 && len(a.ports) < maxHuntEvidenceItems {
		a.ports[port] = struct{}{}
	}
}

func (a *collectorEvidenceAccumulator) addDirectPort(port int) {
	a.addPort(port)
	if port >= 1 && port <= 65535 && len(a.directPorts) < maxHuntEvidenceItems {
		a.directPorts[port] = struct{}{}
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

	if a.diskOnly && toolName != "inspect_disk_usage" {
		return
	}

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
			a.addDirectPort(px.Port)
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
						a.addDirectPID(pid)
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
						a.addDirectPID(pid)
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

// ToValidationScope returns an actionTargetScope populated from all collector tool outputs
// observed during the workflow so LLM-proposed PlannedActions can be strictly validated
// without dumping bulk inventory into inc.Evidence.
func (a *collectorEvidenceAccumulator) ToValidationScope(source string, approved core.RecommendedAction) *actionTargetScope {
	s := newEmptyActionTargetScope(source, approved)
	if a == nil {
		return s
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for ip := range a.ips {
		s.ips[ip] = struct{}{}
	}
	for svc := range a.services {
		s.services[svc] = struct{}{}
	}
	for pid := range a.pids {
		s.pids[pid] = struct{}{}
	}
	for port := range a.ports {
		s.ports[port] = struct{}{}
	}
	for ck := range a.cacheTargets {
		s.cacheTargets[ck] = struct{}{}
	}
	return s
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

// EncodeFilteredJSON encodes ONLY targets explicitly validated in planned actions plus
// direct finding targets (check_persistence PIDs, check_proxy ports, safe_cache_targets),
// never bulk-vacuuming unrelated host inventory from list_services/list_ports/net_connections/get_survival.
func (a *collectorEvidenceAccumulator) EncodeFilteredJSON(source string, planned []core.PlannedAction) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	ipSet := make(map[string]struct{})
	svcSet := make(map[string]struct{})
	pidSet := make(map[int]struct{})
	portSet := make(map[int]struct{})
	cacheSet := make(map[string]struct{})

	for pid := range a.directPIDs {
		pidSet[pid] = struct{}{}
	}
	for port := range a.directPorts {
		portSet[port] = struct{}{}
	}
	for ck := range a.cacheTargets {
		cacheSet[ck] = struct{}{}
	}

	for _, pa := range planned {
		switch strings.ToLower(strings.TrimSpace(pa.Tool)) {
		case "systemd_action", "docker_action":
			if svc := normalizeServiceToken(pa.Target); svc != "" {
				if _, ok := a.services[svc]; ok {
					svcSet[svc] = struct{}{}
				}
			}
		case "firewall_action":
			if strings.EqualFold(pa.Op, "close_port") {
				if p, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil {
					if _, ok := a.ports[p]; ok {
						portSet[p] = struct{}{}
					}
				}
			} else if ip, ok := normalizeIPToken(pa.Target); ok {
				if _, exists := a.ips[ip]; exists {
					ipSet[ip] = struct{}{}
				}
			}
		case "crowdsec_ban":
			if ip, ok := normalizeIPToken(pa.Target); ok {
				if _, exists := a.ips[ip]; exists {
					ipSet[ip] = struct{}{}
				}
			}
		case "freeze_process", "kill_process", "save_evidence":
			if pid, err := strconv.Atoi(strings.TrimSpace(pa.Target)); err == nil && pid > 1 {
				if _, ok := a.pids[pid]; ok {
					pidSet[pid] = struct{}{}
				}
			}
		case "clean_cache":
			ck := canonicalCacheTargetKey(pa.Op, pa.Target)
			if _, ok := a.cacheTargets[ck]; ok {
				cacheSet[ck] = struct{}{}
			}
		}
	}

	if len(ipSet) == 0 && len(svcSet) == 0 && len(pidSet) == 0 && len(portSet) == 0 && len(cacheSet) == 0 {
		return ""
	}
	ips := sortedMapKeys(ipSet)
	if ips == nil {
		ips = []string{}
	}
	services := sortedMapKeys(svcSet)
	if services == nil {
		services = []string{}
	}
	pids := sortedIntKeys(pidSet)
	if pids == nil {
		pids = []int{}
	}
	ports := sortedIntKeys(portSet)
	if ports == nil {
		ports = []int{}
	}
	return mustMarshalJSON(huntCollectorEvidence{
		Source:           source,
		IPs:              ips,
		Services:         services,
		PIDs:             pids,
		Ports:            ports,
		SafeCacheTargets: sortedMapKeys(cacheSet),
	})
}
