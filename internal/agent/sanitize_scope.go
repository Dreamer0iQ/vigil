package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"vigil/internal/core"
)

// --- Action target scoping, strict argument validation & PlannedAction enforcement ---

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
