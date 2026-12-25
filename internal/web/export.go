package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"vigil/internal/core"
)

func (s *Server) redact(input string) string {
	out := defaultRedactSecrets(input)
	if s.deps.RedactorFn != nil {
		out = s.deps.RedactorFn(out)
	}
	return out
}

var (
	reBearer        = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]+`)
	reAPIKey        = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	reSecretPair    = regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password)\s*[=:]\s*["']?)[^\s"',;]{6,}`)
	rePEMBlock      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`)
	reDSNUserinfo   = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|redis|mongodb|amqp|https?)://[^/\s:@]+:)[^/\s@]+(@)`)
	reCLISecretFlag = regexp.MustCompile(`(?i)(--?(?:api[-_]?key|tg[-_]?token|bot[-_]?token|db[-_]?pass(?:word)?|db[-_]?url|web[-_]?token|cloud[-_]?token|token|secret|password)(?:\s*=|\s+)["']?)[^\s"']+`)
)

func defaultRedactSecrets(s string) string {
	if s == "" {
		return s
	}
	s = rePEMBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reDSNUserinfo.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = reBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reAPIKey.ReplaceAllString(s, "[REDACTED_KEY]")
	s = reCLISecretFlag.ReplaceAllString(s, "${1}[REDACTED]")
	s = reSecretPair.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

var exportHTMLTmpl = template.Must(template.New("incident_export").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>vigil incident {{.Incident.ID}}</title>
<style>
:root{color-scheme:dark;--bg:#000;--surface:#0a0a0a;--border:rgba(255,255,255,.1);--text:#ededed;--muted:#888;--crit:#ff4545;--warn:#f5a623;--ok:#22c55e;--info:#0070f3}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:32px 20px}
.mark{font-weight:600;letter-spacing:-.02em;margin-bottom:20px;color:var(--muted)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:18px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 8px;letter-spacing:-.02em}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 10px}
.meta{display:flex;flex-wrap:wrap;gap:12px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;border:1px solid var(--border);font-size:11px;font-weight:500}
pre{margin:8px 0 0;padding:12px;background:#000;border:1px solid var(--border);border-radius:6px;overflow-x:auto;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word}
.step{border-top:1px solid var(--border);padding-top:12px;margin-top:12px}
.step:first-child{border-top:0;padding-top:0;margin-top:0}
</style>
</head>
<body>
<div class="wrap">
  <div class="mark">▲ vigil · Redacted Incident Export · {{.ExportedAt}}</div>
  <div class="card">
    <h1>{{.Incident.Title}}</h1>
    <div class="meta">
      <span class="badge">{{.Incident.Severity}}</span>
      <span class="badge">{{.Incident.Status}}</span>
      <span>ID: {{.Incident.ID}}</span>
      <span>Node: {{.Incident.NodeID}}</span>
      <span>Source: {{.Incident.Source}}</span>
      <span>Verdict: {{.Incident.Verdict}}</span>
      <span>Action: {{.Incident.RecommendedAction}}</span>
    </div>
  </div>
  <div class="card">
    <h2>Summary</h2>
    <div>{{.Incident.Summary}}</div>
  </div>
  {{if .Incident.ProposedPlan}}
  <div class="card">
    <h2>Proposed Plan</h2>
    <pre>{{.Incident.ProposedPlan}}</pre>
  </div>
  {{end}}
  {{if .Incident.Evidence}}
  <div class="card">
    <h2>Evidence</h2>
    <pre>{{.Incident.Evidence}}</pre>
  </div>
  {{end}}
  <div class="card">
    <h2>Agent Steps ({{len .Steps}})</h2>
    {{range .Steps}}
    <div class="step">
      <div class="meta"><span>#{{.StepNum}}</span><span>{{.Phase}}</span>{{if .ToolName}}<span>tool: {{.ToolName}}</span>{{end}}<span>{{.DurationMS}}ms</span><span>${{printf "%.5f" .CostUSD}}</span></div>
      {{if .Reasoning}}<pre>{{.Reasoning}}</pre>{{end}}
      {{if .ToolArgs}}<pre>args: {{.ToolArgs}}</pre>{{end}}
      {{if .ToolOutput}}<pre>output: {{.ToolOutput}}</pre>{{end}}
    </div>
    {{else}}
    <div style="color:var(--muted)">No agent steps recorded.</div>
    {{end}}
  </div>
  <div class="card">
    <h2>Forensic Artifacts ({{len .EvidenceItems}})</h2>
    {{range .EvidenceItems}}
    <div class="step">
      <div class="meta"><span>{{.Kind}}</span><span>{{.Path}}</span></div>
      <div>{{.Summary}}</div>
    </div>
    {{else}}
    <div style="color:var(--muted)">No forensic evidence items recorded.</div>
    {{end}}
  </div>
</div>
</body>
</html>`))

func (s *Server) handleExportIncident(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusNotFound, "incident not found")
		return
	}
	id := r.PathValue("id")
	inc, err := s.deps.Store.GetIncident(r.Context(), id)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeError(w, http.StatusNotFound, "incident not found")
			return
		}
		writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
		return
	}
	steps, _ := s.deps.Store.ListAgentSteps(r.Context(), id)
	evidenceItems, _ := s.deps.Store.ListEvidence(r.Context(), id)

	cleanInc := *inc
	cleanInc.Title = s.redact(cleanInc.Title)
	cleanInc.Summary = s.redact(cleanInc.Summary)
	cleanInc.Evidence = s.redact(cleanInc.Evidence)
	cleanInc.ProposedPlan = s.redact(cleanInc.ProposedPlan)

	cleanSteps := make([]core.AgentStep, len(steps))
	for i, st := range steps {
		st.ToolArgs = s.redact(st.ToolArgs)
		st.ToolOutput = s.redact(st.ToolOutput)
		st.Reasoning = s.redact(st.Reasoning)
		cleanSteps[i] = st
	}
	cleanEv := make([]core.EvidenceItem, len(evidenceItems))
	for i, ev := range evidenceItems {
		ev.Path = s.redact(ev.Path)
		ev.Summary = s.redact(ev.Summary)
		cleanEv[i] = ev
	}

	safeID := sanitizeFilename(cleanInc.ID)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "md"
	}
	exportedAt := time.Now().UTC().Format(time.RFC3339)

	if format == "html" {
		var buf bytes.Buffer
		err := exportHTMLTmpl.Execute(&buf, struct {
			Incident      core.Incident
			Steps         []core.AgentStep
			EvidenceItems []core.EvidenceItem
			ExportedAt    string
		}{
			Incident:      cleanInc,
			Steps:         cleanSteps,
			EvidenceItems: cleanEv,
			ExportedAt:    exportedAt,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "render html export failed")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vigil-incident-%s.html"`, safeID))
		_, _ = w.Write(buf.Bytes())
		return
	}

	var md strings.Builder
	fmt.Fprintf(&md, "# ▲ vigil Incident Report: %s\n\n", sanitizeMarkdownHeading(cleanInc.Title))
	fmt.Fprintf(&md, "- **ID:** %s\n", markdownInlineCode(cleanInc.ID))
	fmt.Fprintf(&md, "- **Node:** %s\n", markdownInlineCode(cleanInc.NodeID))
	fmt.Fprintf(&md, "- **Source:** %s\n", markdownInlineCode(cleanInc.Source))
	fmt.Fprintf(&md, "- **Severity:** %s\n", markdownInlineCode(string(cleanInc.Severity)))
	fmt.Fprintf(&md, "- **Status:** %s\n", markdownInlineCode(cleanInc.Status))
	fmt.Fprintf(&md, "- **Verdict:** %s\n", markdownInlineCode(string(cleanInc.Verdict)))
	fmt.Fprintf(&md, "- **Recommended Action:** %s\n", markdownInlineCode(string(cleanInc.RecommendedAction)))
	fmt.Fprintf(&md, "- **Exported At:** %s\n\n", markdownInlineCode(exportedAt))
	fmt.Fprintf(&md, "## Summary\n\n%s\n\n", cleanInc.Summary)
	if cleanInc.ProposedPlan != "" {
		fmt.Fprintf(&md, "## Proposed Plan\n\n%s\n\n", cleanInc.ProposedPlan)
	}
	if cleanInc.Evidence != "" {
		md.WriteString("## Evidence\n\n")
		writeMarkdownCodeBlock(&md, "", cleanInc.Evidence)
	}
	fmt.Fprintf(&md, "## Agent Steps (%d)\n\n", len(cleanSteps))
	for _, st := range cleanSteps {
		fmt.Fprintf(&md, "### Step %d — %s", st.StepNum, sanitizeMarkdownHeading(st.Phase))
		if st.ToolName != "" {
			fmt.Fprintf(&md, " (%s)", markdownInlineCode(st.ToolName))
		}
		fmt.Fprintf(&md, "\n\nTokens: in=%d out=%d cached=%d | Cost: `$%.5f` | Duration: `%dms`\n\n",
			st.TokensIn, st.TokensOut, st.CachedTokens, st.CostUSD, st.DurationMS)
		if st.Reasoning != "" {
			fmt.Fprintf(&md, "%s\n\n", st.Reasoning)
		}
		if st.ToolArgs != "" {
			md.WriteString("Args:\n")
			writeMarkdownCodeBlock(&md, "json", st.ToolArgs)
		}
		if st.ToolOutput != "" {
			md.WriteString("Output:\n")
			writeMarkdownCodeBlock(&md, "", st.ToolOutput)
		}
	}
	if len(cleanEv) > 0 {
		fmt.Fprintf(&md, "## Forensic Artifacts (%d)\n\n", len(cleanEv))
		for _, ev := range cleanEv {
			fmt.Fprintf(&md, "- **%s** %s: %s\n", sanitizeMarkdownHeading(ev.Kind), markdownInlineCode(ev.Path), ev.Summary)
		}
	}

	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vigil-incident-%s.md"`, safeID))
	_, _ = io.WriteString(w, md.String())
}

func maxBacktickRun(s string) int {
	maxRun := 0
	cur := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	return maxRun
}

// markdownCodeFence returns a CommonMark backtick fence strictly longer than
// any contiguous run of backticks inside content (minimum 3), preventing
// attacker-controlled logs/evidence from breaking out of fenced code blocks.
func markdownCodeFence(content string) string {
	fenceLen := 3
	if longest := maxBacktickRun(content); longest >= fenceLen {
		fenceLen = longest + 1
	}
	return strings.Repeat("`", fenceLen)
}

func writeMarkdownCodeBlock(b *strings.Builder, lang, content string) {
	fence := markdownCodeFence(content)
	b.WriteString(fence)
	b.WriteString(lang)
	b.WriteByte('\n')
	b.WriteString(content)
	if !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(fence)
	b.WriteString("\n\n")
}

func markdownInlineCode(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	delim := strings.Repeat("`", maxBacktickRun(s)+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || (len(s) > 0 && s[0] == ' ' && s[len(s)-1] == ' ') {
		return delim + " " + s + " " + delim
	}
	return delim + s + delim
}

func sanitizeMarkdownHeading(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "report"
	}
	return out
}
