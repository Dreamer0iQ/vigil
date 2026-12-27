package tui

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"vigil/internal/core"
)

// SanitizeTerminalText strips ANSI/VT escape sequences (CSI, OSC, DCS, APC, etc.),
// C0/C1 control runes (preserving '\n' only when allowNewlines is true), and
// Unicode BiDi override/isolate control characters to prevent terminal escape
// injection and confirm-modal UI spoofing.
func SanitizeTerminalText(s string, allowNewlines bool) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = ansi.Strip(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			if allowNewlines {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case r == '\t':
			b.WriteByte(' ')
		case r == '\r':
			// Drop bare CR to prevent line-overwrite spoofing.
		case r >= 0x00 && r <= 0x1F:
			// Drop all remaining C0 control runes.
		case r == 0x7F || (r >= 0x80 && r <= 0x9F):
			// Drop DEL and all C1 control runes.
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F:
			// Drop Unicode BiDi override / isolate / directional mark controls.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Vercel-dark Sentinel palette (crisp obsidian / monochrome zinc + semantic accents).
const (
	colSurface     = lipgloss.Color("#121215")
	colSelected    = lipgloss.Color("#18181B")
	colElevated    = lipgloss.Color("#1F1F23")
	colBorder      = lipgloss.Color("#27272A")
	colBorderFocus = lipgloss.Color("#10B981")
	colBorderWarn  = lipgloss.Color("#F59E0B")
	colBorderCrit  = lipgloss.Color("#EF4444")
	colBorderCyan  = lipgloss.Color("#38BDF8")

	colText     = lipgloss.Color("#FAFAFA")
	colTextSoft = lipgloss.Color("#E4E4E7")
	colMuted    = lipgloss.Color("#A1A1AA")
	colDim      = lipgloss.Color("#71717A")
	colFaint    = lipgloss.Color("#52525B")

	colEmerald   = lipgloss.Color("#10B981")
	colEmeraldBg = lipgloss.Color("#052E16")
	colAmber     = lipgloss.Color("#F59E0B")
	colAmberBg   = lipgloss.Color("#451A03")
	colRed       = lipgloss.Color("#EF4444")
	colRedBg     = lipgloss.Color("#450A0A")
	colCyan      = lipgloss.Color("#38BDF8")
	colCyanBg    = lipgloss.Color("#082F49")
	colViolet    = lipgloss.Color("#A78BFA")
	colNeutralBg = lipgloss.Color("#27272A")
	colBarEmpty  = lipgloss.Color("#27272A")
)

var (
	stBrand     = lipgloss.NewStyle().Foreground(colText).Bold(true)
	stBrandMark = lipgloss.NewStyle().Foreground(colEmerald).Bold(true)
	stText      = lipgloss.NewStyle().Foreground(colText)
	stTextBold  = lipgloss.NewStyle().Foreground(colText).Bold(true)
	stSoft      = lipgloss.NewStyle().Foreground(colTextSoft)
	stMuted     = lipgloss.NewStyle().Foreground(colMuted)
	stDim       = lipgloss.NewStyle().Foreground(colDim)
	stFaint     = lipgloss.NewStyle().Foreground(colFaint)

	stEmerald     = lipgloss.NewStyle().Foreground(colEmerald)
	stEmeraldBold = lipgloss.NewStyle().Foreground(colEmerald).Bold(true)
	stAmber       = lipgloss.NewStyle().Foreground(colAmber)
	stAmberBold   = lipgloss.NewStyle().Foreground(colAmber).Bold(true)
	stRed         = lipgloss.NewStyle().Foreground(colRed)
	stRedBold     = lipgloss.NewStyle().Foreground(colRed).Bold(true)
	stCyan        = lipgloss.NewStyle().Foreground(colCyan)
	stCyanBold    = lipgloss.NewStyle().Foreground(colCyan).Bold(true)
	stViolet      = lipgloss.NewStyle().Foreground(colViolet)

	stTabActive = lipgloss.NewStyle().
			Foreground(colText).
			Background(colSelected).
			Bold(true).
			Padding(0, 1)

	stTabActiveKey = lipgloss.NewStyle().
			Foreground(colEmerald).
			Background(colSelected).
			Bold(true)

	stTabInactive = lipgloss.NewStyle().
			Foreground(colMuted).
			Padding(0, 1)

	stTabInactiveKey = lipgloss.NewStyle().
				Foreground(colDim)

	stPillCrit = lipgloss.NewStyle().
			Foreground(colRed).
			Background(colRedBg).
			Bold(true).
			Padding(0, 1)

	stPillHigh = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FCA5A5")).
			Background(colRedBg).
			Bold(true).
			Padding(0, 1)

	stPillWarn = lipgloss.NewStyle().
			Foreground(colAmber).
			Background(colAmberBg).
			Bold(true).
			Padding(0, 1)

	stPillInfo = lipgloss.NewStyle().
			Foreground(colCyan).
			Background(colCyanBg).
			Padding(0, 1)

	stPillOK = lipgloss.NewStyle().
			Foreground(colEmerald).
			Background(colEmeraldBg).
			Bold(true).
			Padding(0, 1)

	stPillMuted = lipgloss.NewStyle().
			Foreground(colMuted).
			Background(colNeutralBg).
			Padding(0, 1)

	stPausedBadge = lipgloss.NewStyle().
			Foreground(colAmber).
			Background(colAmberBg).
			Bold(true).
			Padding(0, 1)

	stAutoBadge = lipgloss.NewStyle().
			Foreground(colEmerald).
			Background(colEmeraldBg).
			Bold(true).
			Padding(0, 1)

	stModeEcoBadge = lipgloss.NewStyle().
			Foreground(colAmber).
			Background(colAmberBg).
			Bold(true).
			Padding(0, 1)

	stModeBalBadge = lipgloss.NewStyle().
			Foreground(colCyan).
			Background(colCyanBg).
			Bold(true).
			Padding(0, 1)

	stModeDeepBadge = lipgloss.NewStyle().
			Foreground(colViolet).
			Background(colNeutralBg).
			Bold(true).
			Padding(0, 1)

	stKeyCap = lipgloss.NewStyle().
			Foreground(colText).
			Background(colNeutralBg).
			Bold(true)

	stKeyCapEmerald = lipgloss.NewStyle().
			Foreground(colEmerald).
			Background(colEmeraldBg).
			Bold(true)

	stKeyCapAmber = lipgloss.NewStyle().
			Foreground(colAmber).
			Background(colAmberBg).
			Bold(true)

	stKeyCapRed = lipgloss.NewStyle().
			Foreground(colRed).
			Background(colRedBg).
			Bold(true)

	stKeyCapCyan = lipgloss.NewStyle().
			Foreground(colCyan).
			Background(colCyanBg).
			Bold(true)

	stToastOK = lipgloss.NewStyle().
			Foreground(colEmerald).
			Bold(true)

	stToastErr = lipgloss.NewStyle().
			Foreground(colRed).
			Bold(true)
)

// thresholdColor returns emerald (<70%), amber (70-89%), or red (>=90%).
func thresholdColor(pct float64) lipgloss.Color {
	switch {
	case pct >= 90:
		return colRed
	case pct >= 70:
		return colAmber
	default:
		return colEmerald
	}
}

// psiColor returns dim (<5%), amber (5-19.9%), or red (>=20%).
func psiColor(v float64) lipgloss.Color {
	switch {
	case v >= 20:
		return colRed
	case v >= 5:
		return colAmber
	default:
		return colEmerald
	}
}

// renderProgressBar renders a sleek Unicode progress bar ("████████░░ 80%")
// dynamically colored by utilization threshold.
func renderProgressBar(pct float64, barWidth int) string {
	if math.IsNaN(pct) || math.IsInf(pct, 0) {
		pct = 0
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	if barWidth < 4 {
		barWidth = 4
	}
	filled := int(math.Round((pct / 100.0) * float64(barWidth)))
	if filled > barWidth {
		filled = barWidth
	}
	if filled < 0 {
		filled = 0
	}
	empty := barWidth - filled
	col := thresholdColor(pct)
	bar := lipgloss.NewStyle().Foreground(col).Render(strings.Repeat("█", filled)) +
		lipgloss.NewStyle().Foreground(colBarEmpty).Render(strings.Repeat("░", empty))
	pctStr := lipgloss.NewStyle().Foreground(col).Bold(pct >= 90).Render(fmt.Sprintf("%3.0f%%", pct))
	return bar + " " + pctStr
}

// riskBadge renders an incident risk level tag.
func riskBadge(risk string) string {
	r := strings.ToUpper(strings.TrimSpace(SanitizeTerminalText(risk, false)))
	if r == "" {
		return stPillMuted.Render("RISK: N/A")
	}
	switch r {
	case "CRITICAL", "HIGH":
		return stPillCrit.Render("RISK: " + r)
	case "MEDIUM", "MODERATE":
		return stPillWarn.Render("RISK: " + r)
	case "LOW", "SAFE":
		return stPillOK.Render("RISK: " + r)
	default:
		return stPillMuted.Render("RISK: " + truncateDisplay(r, 16))
	}
}

// verdictBadge renders an AI triage verdict badge.
func verdictBadge(v core.VerdictType) string {
	switch v {
	case core.VerdictCompromise:
		return stPillCrit.Render("COMPROMISE")
	case core.VerdictAttack:
		return stPillHigh.Render("ATTACK")
	case core.VerdictOutage:
		return stPillWarn.Render("OUTAGE")
	case core.VerdictMisconfig:
		return stPillWarn.Render("MISCONFIG")
	case core.VerdictVulnRisk:
		return stPillInfo.Render("VULN RISK")
	case core.VerdictBenignNoise:
		return stPillOK.Render("BENIGN")
	default:
		clean := strings.TrimSpace(SanitizeTerminalText(string(v), false))
		if clean == "" {
			return stPillMuted.Render("TRIAGING")
		}
		return stPillMuted.Render(strings.ToUpper(truncateDisplay(clean, 16)))
	}
}

// statusDot renders a semantic live dot for node/service/incident status.
func statusDot(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.NodeStatusOnline, "active", "ok", "resolved", "fixed":
		return stEmerald.Render("●")
	case core.NodeStatusTampered, core.NodeStatusOffline, "failed", "critical", "error":
		return stRed.Render("●")
	case "pressure", "resolving", "degraded", "quarantined", "open":
		return stAmber.Render("●")
	case "muted", "ignored", "accepted", "inactive":
		return stDim.Render("○")
	default:
		return stMuted.Render("○")
	}
}

// kevBadge renders a CISA KEV alert tag.
func kevBadge() string {
	return lipgloss.NewStyle().Foreground(colRed).Background(colRedBg).Bold(true).Render(" KEV ")
}

// exposedBadge renders an internet-exposed service tag.
func exposedBadge() string {
	return lipgloss.NewStyle().Foreground(colAmber).Background(colAmberBg).Bold(true).Render(" EXP ")
}

// isMaydayOrTamperIncident reports whether an incident represents a collector-confirmed
// MAYDAY, canary breach, tamper event, or confirmed compromise that must always remain CRIT.
func isMaydayOrTamperIncident(inc core.Incident) bool {
	verdict := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.Verdict), false)))
	if verdict == string(core.VerdictCompromise) {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.Fingerprint, false)))
	if strings.HasPrefix(fp, "mayday:") || strings.HasPrefix(fp, "canary:") || strings.Contains(fp, "tamper") {
		return true
	}
	title := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.Title, false)))
	if strings.Contains(title, "mayday") || strings.Contains(title, "tamper") {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.Source, false)))
	return strings.Contains(src, "tamper")
}

// effectiveIncidentPriority blends raw detector Severity with AI Verdict and RiskLevel
// into a single unambiguous priority level: "CRIT", "HIGH", "MED", or "LOW".
func effectiveIncidentPriority(inc core.Incident) string {
	if isMaydayOrTamperIncident(inc) {
		return "CRIT"
	}
	verdict := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.Verdict), false)))
	if verdict == string(core.VerdictBenignNoise) {
		return "LOW"
	}

	sev := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.Severity), false)))
	sevScore := 1
	switch sev {
	case "critical":
		sevScore = 4
	case "high":
		sevScore = 3
	case "warn", "warning":
		sevScore = 2
	default:
		sevScore = 1
	}

	risk := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.RiskLevel, false)))
	riskScore := 0
	switch risk {
	case "critical":
		riskScore = 4
	case "high":
		riskScore = 3
	case "medium", "moderate":
		riskScore = 2
	case "low", "safe":
		riskScore = 1
	}

	score := sevScore
	if riskScore > 0 {
		score = int(math.Round(float64(sevScore+riskScore) / 2.0))
	}
	switch {
	case score >= 4:
		return "CRIT"
	case score == 3:
		return "HIGH"
	case score == 2:
		return "MED"
	default:
		return "LOW"
	}
}

// priorityPill renders a single unified priority badge for the Incident Dossier header.
func priorityPill(inc core.Incident) string {
	verdict := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.Verdict), false)))
	switch effectiveIncidentPriority(inc) {
	case "CRIT":
		return stPillCrit.Render("CRIT")
	case "HIGH":
		return stPillHigh.Render("HIGH")
	case "MED":
		return stPillWarn.Render("MED")
	default:
		if verdict == string(core.VerdictBenignNoise) {
			return stPillMuted.Render("LOW")
		}
		return stPillInfo.Render("LOW")
	}
}

// priorityShort renders a compact fixed-width blended priority badge for dense list views.
func priorityShort(inc core.Incident) string {
	verdict := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.Verdict), false)))
	switch effectiveIncidentPriority(inc) {
	case "CRIT":
		return lipgloss.NewStyle().Foreground(colRed).Background(colRedBg).Bold(true).Render(" CRIT ")
	case "HIGH":
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#FCA5A5")).Background(colRedBg).Bold(true).Render(" HIGH ")
	case "MED":
		return lipgloss.NewStyle().Foreground(colAmber).Background(colAmberBg).Bold(true).Render(" MED  ")
	default:
		if verdict == string(core.VerdictBenignNoise) {
			return lipgloss.NewStyle().Foreground(colDim).Background(colNeutralBg).Render(" LOW  ")
		}
		return lipgloss.NewStyle().Foreground(colCyan).Background(colCyanBg).Render(" LOW  ")
	}
}

// priorityToConfirmRisk maps an incident's risk/priority to a Confirm Modal risk string.
func priorityToConfirmRisk(inc core.Incident) string {
	if r := strings.ToUpper(strings.TrimSpace(SanitizeTerminalText(inc.RiskLevel, false))); r != "" {
		return r
	}
	switch effectiveIncidentPriority(inc) {
	case "CRIT":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MED":
		return "MEDIUM"
	default:
		return "LOW"
	}
}

// renderSectionDivider renders a crisp full-width hairline section header like:
// "─── SUMMARY ───────────────────────────────────────────".
func renderSectionDivider(label string, width int, labelStyle lipgloss.Style) string {
	safeLabel := strings.TrimSpace(SanitizeTerminalText(label, false))
	if width < 10 {
		return labelStyle.Render(truncateDisplay(safeLabel, max(width, 4)))
	}
	prefix := "─── "
	suffixSp := " "
	availLabel := width - lipgloss.Width(prefix) - lipgloss.Width(suffixSp) - 2
	if availLabel < 4 {
		availLabel = 4
	}
	safeLabel = truncateDisplay(safeLabel, availLabel)
	used := lipgloss.Width(prefix) + lipgloss.Width(safeLabel) + lipgloss.Width(suffixSp)
	rem := width - used
	if rem < 1 {
		rem = 1
	}
	lineStyle := lipgloss.NewStyle().Foreground(colBorder)
	return lineStyle.Render(prefix) + labelStyle.Render(safeLabel) + lineStyle.Render(suffixSp+strings.Repeat("─", rem))
}

// keyChip renders a clean shortcut pill like "[s] Scan".
func keyChip(key, label string) string {
	return stKeyCap.Render(" "+key+" ") + " " + stMuted.Render(label)
}

// keyChipAccent renders a highlighted action shortcut pill.
func keyChipAccent(key, label string, accent string) string {
	var capStyle lipgloss.Style
	switch accent {
	case "emerald":
		capStyle = stKeyCapEmerald
	case "amber":
		capStyle = stKeyCapAmber
	case "red":
		capStyle = stKeyCapRed
	case "cyan":
		capStyle = stKeyCapCyan
	default:
		capStyle = stKeyCap
	}
	return capStyle.Render(" "+key+" ") + " " + stSoft.Render(label)
}

// renderPanel renders a Vercel-dark rounded-border card of exact outer width and height,
// with a clean title bar and subtle internal hairline divider.
func renderPanel(title, rightMeta, body string, outerW, outerH int, focused bool) string {
	if outerW < 8 {
		outerW = 8
	}
	if outerH < 4 {
		outerH = 4
	}
	innerW := outerW - 2   // left & right border
	contentW := innerW - 2 // horizontal padding (1 each side)
	if contentW < 4 {
		contentW = 4
	}
	innerH := outerH - 2 // top & bottom border
	if innerH < 2 {
		innerH = 2
	}

	borderCol := colBorder
	titleStyle := stMuted.Bold(true)
	if focused {
		borderCol = colBorderFocus
		titleStyle = stTextBold
	}

	// Build 1-line header inside card (always sanitize untrusted panel titles).
	safeTitle := truncateDisplay(title, contentW)
	headerLine := joinLeftRight(titleStyle.Render(safeTitle), rightMeta, contentW)
	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW))

	// Limit body lines so the box height never overflows outerH.
	maxBodyLines := innerH - 2
	if maxBodyLines < 0 {
		maxBodyLines = 0
	}
	bodyLines := strings.Split(body, "\n")
	if len(bodyLines) > maxBodyLines {
		bodyLines = bodyLines[:maxBodyLines]
	}
	clippedBody := strings.Join(bodyLines, "\n")

	var full string
	if maxBodyLines > 0 {
		full = headerLine + "\n" + divider + "\n" + clippedBody
	} else {
		full = headerLine
	}

	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderCol).
		Padding(0, 1).
		Width(innerW).
		Height(innerH).
		MaxWidth(outerW).
		MaxHeight(outerH).
		Render(full)
}

// renderInnerBox renders a compact nested callout box (e.g. Proposed Plan or Protected Dirs).
func renderInnerBox(title, body string, width int, borderCol lipgloss.Color) string {
	if width < 10 {
		width = 10
	}
	innerW := width - 2
	contentW := innerW - 2
	if contentW < 4 {
		contentW = 4
	}
	titleLine := lipgloss.NewStyle().Foreground(borderCol).Bold(true).Render(truncateDisplay(title, contentW))
	wrapped := wrapText(body, contentW)
	content := titleLine
	if strings.TrimSpace(wrapped) != "" {
		content += "\n" + wrapped
	}
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderCol).
		Background(colSurface).
		Padding(0, 1).
		Width(innerW).
		MaxWidth(width).
		Render(content)
}

// joinLeftRight aligns left and right styled strings onto a single line of width w.
func joinLeftRight(left, right string, width int) string {
	if width <= 0 {
		return ""
	}
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	if rw == 0 {
		return left
	}
	if lw+rw+1 <= width {
		gap := width - lw - rw
		return left + strings.Repeat(" ", gap) + right
	}
	// If tight, prioritize keeping left visible and dropping or squeezing gap.
	if lw >= width {
		return left
	}
	return left + " " + right
}

// truncateDisplay sanitizes and truncates an untrusted UTF-8/Cyrillic string
// to fit maxWidth terminal cells.
func truncateDisplay(s string, maxWidth int) string {
	s = strings.TrimSpace(SanitizeTerminalText(s, false))
	if maxWidth <= 0 {
		return ""
	}
	if lipgloss.Width(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return "…"
	}
	var b strings.Builder
	cur := 0
	for _, r := range s {
		rw := lipgloss.Width(string(r))
		if cur+rw > maxWidth-1 {
			break
		}
		b.WriteRune(r)
		cur += rw
	}
	b.WriteRune('…')
	return b.String()
}

// wrapText sanitizes and wraps UTF-8/Cyrillic text cleanly to width cells,
// preserving explicit newlines while stripping all escape/control/BiDi sequences.
func wrapText(text string, width int) string {
	text = SanitizeTerminalText(text, true)
	if width <= 4 {
		return text
	}
	rawLines := strings.Split(text, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		if line == "" {
			out = append(out, "")
			continue
		}
		out = append(out, wrapSingleLine(line, width)...)
	}
	return strings.Join(out, "\n")
}

func wrapSingleLine(line string, width int) []string {
	if lipgloss.Width(line) <= width {
		return []string{line}
	}
	// Preserve leading indentation for structured/plan lines.
	indent := ""
	trimmed := line
	for i, r := range line {
		if r == ' ' {
			indent += " "
			trimmed = line[i+1:]
		} else {
			break
		}
	}
	if lipgloss.Width(indent) >= width/2 {
		indent = ""
		trimmed = strings.TrimLeft(line, " ")
	}
	avail := width - lipgloss.Width(indent)
	if avail < 4 {
		avail = width
		indent = ""
	}

	words := splitWords(trimmed)
	var lines []string
	cur := ""
	curW := 0
	for _, w := range words {
		ww := lipgloss.Width(w)
		if ww > avail {
			if cur != "" {
				lines = append(lines, indent+cur)
				cur = ""
				curW = 0
			}
			chunks := breakLongToken(w, avail)
			for i, c := range chunks {
				if i < len(chunks)-1 {
					lines = append(lines, indent+c)
				} else {
					cur = c
					curW = lipgloss.Width(c)
				}
			}
			continue
		}
		if cur == "" {
			cur = w
			curW = ww
		} else if curW+1+ww <= avail {
			cur += " " + w
			curW += 1 + ww
		} else {
			lines = append(lines, indent+cur)
			cur = w
			curW = ww
		}
	}
	if cur != "" {
		lines = append(lines, indent+cur)
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func splitWords(s string) []string {
	return strings.FieldsFunc(s, unicode.IsSpace)
}

func breakLongToken(tok string, maxW int) []string {
	if maxW <= 1 {
		return []string{tok}
	}
	var out []string
	var cur strings.Builder
	curW := 0
	for _, r := range tok {
		rw := lipgloss.Width(string(r))
		if curW+rw > maxW && cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			curW = 0
		}
		cur.WriteRune(r)
		curW += rw
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// formatAge renders a compact relative timestamp ("just now", "4m", "2h", "3d").
func formatAge(t, now time.Time) string {
	if t.IsZero() {
		return "—"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// formatUptime renders seconds into compact human uptime ("14d 3h", "6h 12m", "42m").
func formatUptime(sec int64) string {
	if sec <= 0 {
		return "—"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh %dm", h, m)
	default:
		return fmt.Sprintf("%dm", m)
	}
}

// formatMB formats megabytes cleanly as MB or GB.
func formatMB(mb float64) string {
	if mb < 0 {
		mb = 0
	}
	switch {
	case mb >= 1024*1024:
		return fmt.Sprintf("%.1f TB", mb/(1024*1024))
	case mb >= 1024:
		return fmt.Sprintf("%.1f GB", mb/1024)
	case mb >= 10:
		return fmt.Sprintf("%.0f MB", mb)
	case mb > 0:
		return fmt.Sprintf("%.1f MB", mb)
	default:
		return "0 MB"
	}
}

// padRight pads a plain string with spaces to exact target display width.
func padRight(s string, width int) string {
	s = truncateDisplay(s, width)
	w := lipgloss.Width(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}

func clampInt(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
