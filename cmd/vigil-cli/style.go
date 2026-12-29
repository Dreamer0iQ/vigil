package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
)

const (
	glyphBrand = "◎"
	glyphOK    = "✓"
	glyphDot   = "●"
	glyphWarn  = "▲"
	glyphErr   = "✕"
	glyphArrow = "→"
)

type styler struct {
	color bool
}

func newStyler(w io.Writer) styler {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return styler{color: false}
	}
	f, ok := w.(*os.File)
	if !ok {
		return styler{color: false}
	}
	fi, err := f.Stat()
	if err != nil {
		return styler{color: false}
	}
	return styler{color: (fi.Mode() & os.ModeCharDevice) != 0}
}

func (s styler) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s styler) bold(text string) string   { return s.wrap("1", text) }
func (s styler) dim(text string) string    { return s.wrap("2", text) }
func (s styler) green(text string) string  { return s.wrap("32", text) }
func (s styler) yellow(text string) string { return s.wrap("33", text) }
func (s styler) red(text string) string    { return s.wrap("31", text) }
func (s styler) blue(text string) string   { return s.wrap("34", text) }

func (s styler) header(w io.Writer, subtitle string) {
	if subtitle != "" {
		fmt.Fprintf(w, "%s %s  %s\n", s.bold(glyphBrand), s.bold("vigil"), s.dim(subtitle))
		return
	}
	fmt.Fprintf(w, "%s %s\n", s.bold(glyphBrand), s.bold("vigil"))
}

func (s styler) ok(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.green(glyphOK), fmt.Sprintf(format, args...))
}

func (s styler) info(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.blue(glyphDot), fmt.Sprintf(format, args...))
}

func (s styler) warn(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.yellow(glyphWarn), fmt.Sprintf(format, args...))
}

func (s styler) fail(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "%s %s\n", s.red(glyphErr), fmt.Sprintf(format, args...))
}

func (s styler) section(w io.Writer, title string) {
	fmt.Fprintf(w, "\n%s\n", s.bold(title))
}

func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
}

func humanBytes(b uint64) string {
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

func severityBadge(s styler, sev string) string {
	upper := strings.ToUpper(strings.TrimSpace(sev))
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return s.red(glyphErr + " " + upper)
	case "high":
		return s.red(glyphWarn + " " + upper)
	case "warn", "warning":
		return s.yellow(glyphWarn + " " + upper)
	default:
		return s.dim(glyphDot + " " + upper)
	}
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	runes := []rune(s)
	if max <= 3 || len(runes) <= max {
		return s
	}
	return string(runes[:max-3]) + "..."
}
