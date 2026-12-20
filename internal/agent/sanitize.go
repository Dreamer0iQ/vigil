package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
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
	reCmdlineJSONField   = regexp.MustCompile(`(?i)"cmdline"\s*:\s*(?:"(?:\\.|[^"\\])*"|null|true|false|-?\d+(?:\.\d+)?|\[[^\]]*\]|\{[^}]*\})`)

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
// explicitly referenced in trusted/sanitized incident metadata (never raw inc.Evidence)
// and enforces per-action operation and forensic-root restrictions.
type actionTargetScope struct {
	approved core.RecommendedAction
	rawLower string
	services map[string]struct{}
	ips      map[string]struct{}
	ports    map[int]struct{}
	pids     map[int]struct{}
	entities map[string]struct{}
}

func buildActionTargetScope(inc *core.Incident, sanitized SanitizedEvidence, approved core.RecommendedAction) *actionTargetScope {
	s := &actionTargetScope{
		approved: approved,
		services: make(map[string]struct{}),
		ips:      make(map[string]struct{}),
		ports:    make(map[int]struct{}),
		pids:     make(map[int]struct{}),
		entities: make(map[string]struct{}),
	}
	var parts []string
	if inc != nil {
		// Strictly exclude raw attacker-controlled inc.Evidence from the target allowlist;
		// only trusted/sanitized incident metadata and Pass-1 facts may populate target scope.
		parts = append(parts, inc.Title, inc.Summary, inc.ProposedPlan, inc.NodeID)
	}
	parts = append(parts, sanitized.Summary)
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
