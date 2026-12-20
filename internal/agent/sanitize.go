package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
)

// --- Dual-pass sanitizer & strict JSON parsing ---

var reUntrustedDelim = regexp.MustCompile(`(?i)</?untrusted_evidence>`)

func escapeUntrustedDelimiters(s string) string {
	return reUntrustedDelim.ReplaceAllStringFunc(s, func(tag string) string {
		return strings.ReplaceAll(strings.ReplaceAll(tag, "<", "&lt;"), ">", "&gt;")
	})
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
	resp, err := router.Complete(ctx, core.LLMRequest{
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
