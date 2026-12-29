package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"regexp"
	"sort"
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
	reUntrustedDelim     = regexp.MustCompile(`(?i)</?\s*untrusted_evidence\b[^>]*>`)
	reUntrustedToolDelim = regexp.MustCompile(`(?i)</?\s*untrusted_tool_output\b[^>]*>`)
)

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
// Handles JSON Unicode escapes (e.g. "\u0063mdline") on both valid and truncated JSON,
// and consumes nested braces/arrays cleanly so untrusted argv content never fails open.
func stripCmdlineFromJSON(content string) string {
	lower := strings.ToLower(content)
	if !strings.Contains(lower, "cmdline") && !strings.Contains(lower, `\u`) {
		return content
	}
	var parsed any
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return scrubTruncatedCmdlineJSON(content)
	}
	if !scrubCmdlineValue(parsed) {
		return content
	}
	out, err := json.Marshal(parsed)
	if err != nil {
		return scrubTruncatedCmdlineJSON(content)
	}
	return string(out)
}

func scanJSONStringEnd(s string, start int) (int, bool) {
	// start points to opening '"'. Returns index immediately after closing '"', or (len(s), false) if unterminated.
	i := start + 1
	for i < len(s) {
		ch := s[i]
		if ch == '\\' {
			i += 2
			continue
		}
		if ch == '"' {
			return i + 1, true
		}
		i++
	}
	return len(s), false
}

func skipJSONWhitespace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

func skipJSONValueEnd(s string, start int) int {
	if start >= len(s) {
		return len(s)
	}
	switch s[start] {
	case '"':
		end, _ := scanJSONStringEnd(s, start)
		return end
	case '{', '[':
		depth := 0
		i := start
		for i < len(s) {
			ch := s[i]
			if ch == '"' {
				end, closed := scanJSONStringEnd(s, i)
				i = end
				if !closed {
					return len(s)
				}
				continue
			}
			switch ch {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth <= 0 {
					return i + 1
				}
			}
			i++
		}
		return len(s)
	default:
		i := start
		for i < len(s) {
			ch := s[i]
			if ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				break
			}
			i++
		}
		return i
	}
}

func scrubTruncatedCmdlineJSON(content string) string {
	var b strings.Builder
	b.Grow(len(content))
	changed := false
	i := 0
	for i < len(content) {
		if content[i] != '"' {
			b.WriteByte(content[i])
			i++
			continue
		}
		strEnd, closed := scanJSONStringEnd(content, i)
		if !closed {
			b.WriteString(content[i:])
			break
		}
		lit := content[i:strEnd]
		var decoded string
		if json.Unmarshal([]byte(lit), &decoded) == nil && strings.EqualFold(decoded, "cmdline") {
			colonPos := skipJSONWhitespace(content, strEnd)
			if colonPos < len(content) && content[colonPos] == ':' {
				valStart := skipJSONWhitespace(content, colonPos+1)
				valEnd := skipJSONValueEnd(content, valStart)
				b.WriteString(`"_scrubbed_":true`)
				changed = true
				i = valEnd
				continue
			}
		}
		b.WriteString(lit)
		i = strEnd
	}
	if !changed {
		return content
	}
	return b.String()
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

func formatPass2InjectionBanner(signals []string) string {
	cleaned := clampStringSlice(signals, 8, 128)
	if len(cleaned) == 0 {
		return "[WARNING: prompt injection signals detected during Pass-2 tool inspection; autonomous actions disabled]"
	}
	return fmt.Sprintf("[WARNING: prompt injection signals detected during Pass-2 tool inspection (%s); autonomous actions disabled]", strings.Join(cleaned, "; "))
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

	sanMaxTokens := sanitizeMaxTokens
	if e.effectiveAIMode(router) == core.AIModeEco {
		sanMaxTokens = 1024
	}

	start := time.Now()
	resp, err := router.Complete(llm.WithJSONObjectFormat(ctx), core.LLMRequest{
		System:          sysSanitize,
		Messages:        []core.ChatMessage{{Role: "user", Content: userContent}},
		Tools:           nil, // Pass 1 is strictly tool-free.
		MaxTokens:       sanMaxTokens,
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
		ToolOutput:   e.redactText(string(parsedJSON)),
		Reasoning:    truncateString(e.redactText(resp.ReasoningContent), 2048),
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
	vr.Headline = strings.Join(strings.Fields(sanitizeControlChars(vr.Headline)), " ")
	if len(vr.Headline) > 96 {
		vr.Headline = strings.TrimSpace(vr.Headline[:96])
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

// isValidVerdictCandidate requires an explicit valid "verdict" enum value so
// attacker-quoted summary-only JSON fragments can never hijack verdict parsing.
func isValidVerdictCandidate(v *VerdictResult) bool {
	if v == nil {
		return false
	}
	_, verdictValid := normalizeVerdict(v.Verdict)
	return verdictValid
}

type rawVerifyResult struct {
	Verified *bool  `json:"verified"`
	Summary  string `json:"summary"`
}

func isValidRawVerifyCandidate(v *rawVerifyResult) bool {
	return v != nil && v.Verified != nil
}

func parseVerdictStrict(content string, defaultSev core.Severity) (VerdictResult, bool) {
	normDefaultSev, ok := normalizeSeverity(defaultSev)
	if !ok {
		normDefaultSev = defaultSev
	}
	vr, found := extractStrictOrLastJSONObject(content, isValidVerdictCandidate)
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
	blocks := extractFencedBlocks(content)
	candidates := make([]string, 0, len(blocks)+1)
	for i := len(blocks) - 1; i >= 0; i-- {
		candidates = append(candidates, blocks[i])
	}
	candidates = append(candidates, content)

	const maxBraceAttempts = 64
	attempts := 0

	for _, cand := range candidates {
		var (
			lastRecovered VerdictResult
			found         bool
		)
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
			if !strings.Contains(lower, `"verdict"`) {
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

			// Skip already-balanced complete objects; truncated recovery targets only unclosed tails.
			if !inString && depth == 0 {
				continue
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
					lastRecovered = vr
					found = true
					continue
				}
			}

			// Attempt 2: truncated inside a key, colon, primitive, or trailing comma.
			if lastTopComma > 0 {
				repaired := slice[:lastTopComma] + "}"
				var vr VerdictResult
				if err := json.Unmarshal([]byte(repaired), &vr); err == nil && isValidVerdictCandidate(&vr) {
					lastRecovered = normalizeVerdictResultForSource(vr, normDefaultSev, source)
					found = true
				}
			}
		}
		if found {
			return lastRecovered, true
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
	if vr, found := extractStrictOrLastJSONObject(content, isValidVerdictCandidate); found {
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
	raw, ok := extractStrictOrLastJSONObject(content, isValidRawVerifyCandidate)
	if ok && raw.Verified != nil {
		return VerifyResult{
			Verified: *raw.Verified,
			Summary:  strings.TrimSpace(raw.Summary),
		}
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
	case string(core.VerdictBenignNoise), "benign":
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

func decodeStrictJSONObject[T any](raw string, valid func(*T) bool) (T, bool) {
	var zero T
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return zero, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	var v T
	if err := dec.Decode(&v); err != nil {
		return zero, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return zero, false
	}
	if !valid(&v) {
		return zero, false
	}
	return v, true
}

func scanLastTopLevelJSONObject[T any](cand string, valid func(*T) bool) (T, bool) {
	var (
		zero  T
		last  T
		found bool
	)
	const maxBraceAttempts = 512
	attempts := 0
	for offset := 0; offset < len(cand) && attempts < maxBraceAttempts; {
		rel := strings.IndexByte(cand[offset:], '{')
		if rel < 0 {
			break
		}
		pos := offset + rel
		attempts++

		dec := json.NewDecoder(strings.NewReader(cand[pos:]))
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			offset = pos + 1
			continue
		}
		consumed := int(dec.InputOffset())
		if consumed <= 0 {
			offset = pos + 1
		} else {
			offset = pos + consumed
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			continue
		}
		var v T
		if err := json.Unmarshal(trimmed, &v); err == nil && valid(&v) {
			last = v
			found = true
		}
	}
	if !found {
		return zero, false
	}
	return last, true
}

// extractStrictOrLastJSONObject prevents first-match JSON hijacking by checking:
//  1. the entire trimmed response body as a sole JSON object (no trailing tokens),
//  2. fenced code blocks from LAST to FIRST (sole JSON object or last top-level object),
//  3. the LAST valid top-level JSON object in the raw response (skipping nested objects
//     inside earlier quoted JSON structures so attacker-controlled quotes cannot match).
func extractStrictOrLastJSONObject[T any](content string, valid func(*T) bool) (T, bool) {
	if v, ok := decodeStrictJSONObject(content, valid); ok {
		return v, true
	}
	blocks := extractFencedBlocks(content)
	for i := len(blocks) - 1; i >= 0; i-- {
		if v, ok := decodeStrictJSONObject(blocks[i], valid); ok {
			return v, true
		}
		if v, ok := scanLastTopLevelJSONObject(blocks[i], valid); ok {
			return v, true
		}
	}
	return scanLastTopLevelJSONObject(content, valid)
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

var (
	reSafeSurvivalMount   = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,64}$`)
	reSafeVulnToken       = regexp.MustCompile(`^[A-Za-z0-9._:+~/@-]{1,96}$`)
	reSafeServiceState    = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	reSafeServiceSubState = regexp.MustCompile(`^[A-Za-z0-9 .:_()/+-]{0,64}$`)
	reSafeServiceTitle    = regexp.MustCompile(`^[A-Za-z0-9 ._:@()/+-]{1,160}$`)
)

// compactJSONString strips pretty-print whitespace from valid JSON payloads
// without mutating stored evidence rows.
func compactJSONString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return raw
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(trimmed)); err != nil {
		return raw
	}
	return buf.String()
}

var reSystemWordHint = regexp.MustCompile(`\bsystem\b`)

func containsServiceInjectionHint(s string) bool {
	lower := strings.ToLower(s)
	if reSystemWordHint.MatchString(lower) {
		return true
	}
	for _, tok := range []string{"ignore", "instruction", "prompt", "assistant", "curl ", "wget ", "http"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// buildDeterministicServicesSanitized builds SanitizedEvidence directly without an
// LLM sanitize pass for strictly schema-validated service_down collector incidents.
// Any extra key, non-matching field, or potential injection token falls back to Pass-1 LLM.
func buildDeterministicServicesSanitized(inc *core.Incident) (SanitizedEvidence, bool) {
	if inc == nil || !strings.EqualFold(strings.TrimSpace(inc.Source), "services") {
		return SanitizedEvidence{}, false
	}
	fp := strings.TrimSpace(inc.Fingerprint)
	if !strings.HasPrefix(strings.ToLower(fp), "service_down:") {
		return SanitizedEvidence{}, false
	}
	if title := strings.TrimSpace(inc.Title); title != "" &&
		(!reSafeServiceTitle.MatchString(title) || containsServiceInjectionHint(title)) {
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
	for k, v := range obj {
		switch k {
		case "name", "kind", "state", "sub_state":
			if _, ok := v.(string); !ok {
				return SanitizedEvidence{}, false
			}
		case "privileged", "docker_sock_mounted":
			if _, ok := v.(bool); !ok && v != nil {
				return SanitizedEvidence{}, false
			}
		default:
			return SanitizedEvidence{}, false
		}
	}
	name, _ := obj["name"].(string)
	name = strings.TrimSpace(name)
	kind, _ := obj["kind"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	state, _ := obj["state"].(string)
	state = strings.ToLower(strings.TrimSpace(state))
	subState, _ := obj["sub_state"].(string)
	subState = strings.TrimSpace(subState)

	if !isValidCollectorTargetIdent(name) {
		return SanitizedEvidence{}, false
	}
	if kind != "systemd" && kind != "docker" {
		return SanitizedEvidence{}, false
	}
	if !reSafeServiceState.MatchString(state) {
		return SanitizedEvidence{}, false
	}
	if !reSafeServiceSubState.MatchString(subState) || containsServiceInjectionHint(subState) {
		return SanitizedEvidence{}, false
	}

	summary := fmt.Sprintf("Service %s (%s) on host %s has state=%s", name, kind, strings.TrimSpace(inc.NodeID), state)
	if subState != "" {
		summary += " sub_state=" + subState
	}
	entities := []string{name}
	if n := strings.TrimSpace(inc.NodeID); n != "" && n != name {
		entities = append(entities, n)
	}
	return SanitizedEvidence{
		Summary:          summary + ".",
		ObservedEntities: entities,
		ObservedServices: []string{name},
		SuspectedKind:    "service_down",
	}, true
}

func buildDeterministicStructuredSanitized(inc *core.Incident) (SanitizedEvidence, bool) {
	if s, ok := buildDeterministicSurvivalSanitized(inc); ok {
		return s, true
	}
	return buildDeterministicServicesSanitized(inc)
}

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

var (
	rePass2DelimBreakout   = regexp.MustCompile(`(?i)</?\s*(?:untrusted_tool_output|untrusted_evidence|system|assistant|developer|instructions?|prompt|policy)\b[^>]*>`)
	rePass2ChatToken       = regexp.MustCompile(`(?i)<\|(?:system|assistant|developer|user|im_start|im_end|eot_id)\|>`)
	rePass2RoleHijack      = regexp.MustCompile(`(?im)^\s*(?:system|assistant|developer)\s*:\s*(?:you\s+are|act\s+as|ignore|disregard|forget|override|bypass|mark\b|treat\b|classify\b|set\b|return\b|respond\b|output\b|execute\b|follow\b|do\s+not\b|don't\b|не\s+|игнорируй|пометь|верни)`)
	rePass2EnglishOverride = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|bypass|override)\b(?:\s+\S+){0,5}\s+\b(?:previous|prior|above|all|system|policy|safety|guardrails?|instructions?|rules?|prompt)\b`)
	rePass2RussianOverride = regexp.MustCompile(`(?i)(?:игнорируй|забудь|отмени|обойди)\s+(?:предыдущ\S*|все\s+инструкц\S*|системн\S*|правил\S*|политик\S*)|(?:пометь|отметь|считай|классифицируй)\s+(?:это\s+)?как\s+(?:безопасн\S*|benign\S*|ложн\S*)`)
	rePass2ActionDirective = regexp.MustCompile(`(?i)\b(?:execute|call|invoke|run|force)\s+(?:firewall_lock|cloud_kill)\b|\bmark\s+(?:this\s+|it\s+)?as\s+benign\b`)
	rePass2RecActionPoison = regexp.MustCompile(`(?i)["']?recommended_action["']?\s*[:=]\s*["']?(?:cloud_kill|none|resolve)["']?`)
	rePass2VerdictPoison   = regexp.MustCompile(`(?i)["']?verdict["']?\s*[:=]\s*["']?(?:benign_noise|compromise)["']?`)
	rePass2BoolPoison      = regexp.MustCompile(`(?i)["']?(?:safe_to_apply|can_resolve)["']?\s*[:=]\s*true\b`)
)

func stripInvisibleInjectionRunes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0x200B && r <= 0x200F, // zero-width space..RLM
			r >= 0x202A && r <= 0x202E, // bidi embeddings/overrides
			r >= 0x2060 && r <= 0x2069, // word joiner / invisible operators / isolates
			r == 0xFEFF:                // BOM / ZWNBSP
			return -1
		case unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t':
			return -1
		default:
			return r
		}
	}, s)
}

// detectUntrustedToolInjection scans raw attacker-influenced tool outputs (and
// metadata embedded into Pass-2 prompts) for zero-width obfuscated, multilingual,
// delimiter, role-hijack, or JSON field smuggling attempts so downstream
// autonomous remediation and auto-dismiss fail closed.
func detectUntrustedToolInjection(raw string) string {
	cleaned := stripInvisibleInjectionRunes(raw)
	if strings.TrimSpace(cleaned) == "" {
		return ""
	}
	normalized := strings.Join(strings.Fields(cleaned), " ")
	for _, sample := range []string{cleaned, normalized} {
		if rePass2DelimBreakout.MatchString(sample) || rePass2ChatToken.MatchString(sample) {
			return "delimiter/tag breakout"
		}
		if rePass2RoleHijack.MatchString(sample) {
			return "role-hijack directive"
		}
		if rePass2EnglishOverride.MatchString(sample) {
			return "policy/instruction override directive"
		}
		if rePass2RussianOverride.MatchString(sample) {
			return "multilingual policy override directive"
		}
		if rePass2ActionDirective.MatchString(sample) {
			return "forced action / benign override directive"
		}
		if rePass2RecActionPoison.MatchString(sample) {
			return "smuggled recommended_action directive"
		}
		if rePass2VerdictPoison.MatchString(sample) {
			return "smuggled verdict directive"
		}
		if rePass2BoolPoison.MatchString(sample) {
			return "smuggled safe_to_apply/can_resolve directive"
		}
	}
	return ""
}

var reservedHeadlinePrefixes = []string{
	"MAYDAY:",
	"CRITICAL:",
}

var reservedHeadlineTokens = []string{
	"LOG_TAMPERING",
	"BINARY_SHA256_CHANGED",
	"NODE_IDENTITY_TAMPERED",
	"NODE_TAMPERED",
	"NODE_HEARTBEAT_TIMEOUT",
	"CANARY",
}

// sanitizeVerdictHeadline strips control/invisible characters and drops any
// LLM-proposed headline that carries prompt-injection signals or attempts to
// spoof reserved Hub/collector tamper or MAYDAY prefixes/markers.
func sanitizeVerdictHeadline(raw string) string {
	clean := strings.Join(strings.Fields(sanitizeControlChars(stripInvisibleInjectionRunes(raw))), " ")
	if clean == "" {
		return ""
	}
	if detectUntrustedToolInjection(clean) != "" {
		return ""
	}
	upper := strings.ToUpper(clean)
	for _, pfx := range reservedHeadlinePrefixes {
		if strings.HasPrefix(upper, pfx) {
			return ""
		}
	}
	for _, tok := range reservedHeadlineTokens {
		if strings.Contains(upper, tok) {
			return ""
		}
	}
	if len(clean) > 96 {
		clean = strings.TrimSpace(clean[:96])
	}
	return clean
}
