package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"vigil/internal/core"
	"vigil/internal/tui"
)

// Canonical Sentinel Radar terminal glyphs shared across CLI outputs.
const (
	GlyphBrand = "◎"
	GlyphOK    = "✓"
	GlyphDot   = "●"
	GlyphWarn  = "▲"
	GlyphErr   = "✕"
	GlyphArrow = "→"
)

// Styler formats ANSI-aware CLI headings, status badges, and sections.
type Styler struct {
	Color   bool
	AppName string
}

// NewStyler constructs a Styler targeting "vigil" with color auto-detected for w.
func NewStyler(w io.Writer) Styler {
	return NewStylerForApp(w, "vigil")
}

// NewStylerForApp constructs a Styler with an explicit app name and auto-detected color.
func NewStylerForApp(w io.Writer, appName string) Styler {
	if strings.TrimSpace(appName) == "" {
		appName = "vigil"
	}
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return Styler{Color: false, AppName: appName}
	}
	f, ok := w.(*os.File)
	if !ok {
		return Styler{Color: false, AppName: appName}
	}
	fi, err := f.Stat()
	if err != nil {
		return Styler{Color: false, AppName: appName}
	}
	return Styler{Color: (fi.Mode() & os.ModeCharDevice) != 0, AppName: appName}
}

// Wrap wraps text in ANSI SGR code when color output is enabled.
func (s Styler) Wrap(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Styler) Bold(text string) string   { return s.Wrap("1", text) }
func (s Styler) Dim(text string) string    { return s.Wrap("2", text) }
func (s Styler) Green(text string) string  { return s.Wrap("32", text) }
func (s Styler) Yellow(text string) string { return s.Wrap("33", text) }
func (s Styler) Red(text string) string    { return s.Wrap("31", text) }
func (s Styler) Blue(text string) string   { return s.Wrap("34", text) }

// Header prints the branded header line with optional dimmed subtitle.
func (s Styler) Header(w io.Writer, subtitle string) {
	app := strings.TrimSpace(s.AppName)
	if app == "" {
		app = "vigil"
	}
	if subtitle != "" {
		fmt.Fprintf(w, "%s %s  %s\n", s.Bold(GlyphBrand), s.Bold(app), s.Dim(subtitle))
		return
	}
	fmt.Fprintf(w, "%s %s\n", s.Bold(GlyphBrand), s.Bold(app))
}

func (s Styler) OK(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.Green(GlyphOK), fmt.Sprintf(format, args...))
}

func (s Styler) Info(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.Blue(GlyphDot), fmt.Sprintf(format, args...))
}

func (s Styler) Warn(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.Yellow(GlyphWarn), fmt.Sprintf(format, args...))
}

func (s Styler) Fail(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.Red(GlyphErr), fmt.Sprintf(format, args...))
}

func (s Styler) Section(w io.Writer, title string) {
	fmt.Fprintf(w, "\n%s\n", s.Bold(title))
}

// NewTable returns a consistently spaced tabwriter.
func NewTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
}

// HumanBytes formats byte counts into compact B/K/M/G/T units.
func HumanBytes(b uint64) string {
	const (
		kb = 1024.0
		mb = kb * 1024
		gb = mb * 1024
		tb = gb * 1024
	)
	f := float64(b)
	switch {
	case f >= tb:
		return fmt.Sprintf("%.1fT", f/tb)
	case f >= gb:
		return fmt.Sprintf("%.1fG", f/gb)
	case f >= mb:
		return fmt.Sprintf("%.0fM", f/mb)
	case f >= kb:
		return fmt.Sprintf("%.0fK", f/kb)
	default:
		return fmt.Sprintf("%dB", b)
	}
}

// SeverityBadge formats an uppercase styled severity indicator.
func SeverityBadge(s Styler, sev string) string {
	upper := strings.ToUpper(strings.TrimSpace(sev))
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return s.Red(GlyphErr + " " + upper)
	case "high":
		return s.Red(GlyphWarn + " " + upper)
	case "warn", "warning":
		return s.Yellow(GlyphWarn + " " + upper)
	default:
		return s.Dim(GlyphDot + " " + upper)
	}
}

// Truncate collapses newlines and truncates s to at most max runes with "...".
func Truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	runes := []rune(s)
	if max <= 3 || len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}

// CleanTerm strips terminal escape/control sequences from single-line strings.
func CleanTerm(s string) string {
	return tui.SanitizeTerminalText(s, false)
}

// CleanTermMultiline strips dangerous terminal escape sequences while preserving newlines.
func CleanTermMultiline(s string) string {
	return tui.SanitizeTerminalText(s, true)
}

// NonEmptyStr returns the first non-whitespace string in vals.
func NonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// FormatNodeStatus styles a node status string for terminal tables.
func FormatNodeStatus(st Styler, status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case core.NodeStatusOnline:
		return st.Green("online")
	case core.NodeStatusTampered:
		return st.Red("tampered")
	case core.NodeStatusOffline:
		return st.Yellow("offline")
	default:
		return st.Dim(CleanTerm(NonEmptyStr(status, "unknown")))
	}
}

// FormatUptimeShort formats an uptime duration in seconds into compact d/h/m text.
func FormatUptimeShort(sec int64) string {
	if sec <= 0 {
		return "-"
	}
	d := sec / 86400
	h := (sec % 86400) / 3600
	m := (sec % 3600) / 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd%dh", d, h)
	case h > 0:
		return fmt.Sprintf("%dh%dm", h, m)
	default:
		return fmt.Sprintf("%dm", m)
	}
}
