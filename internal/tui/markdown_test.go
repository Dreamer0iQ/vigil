package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
)

func TestMarkdownRendererTablesFormattingAndSanitization(t *testing.T) {
	md := strings.Join([]string{
		"# Fleet Health Report",
		"",
		"## Exposed Services",
		"",
		"Summary with **bold text**, *italic note*, inline `systemctl status nginx`, and [Runbook](https://example.com/ops).",
		"",
		"| Service | Port | Command | Status |",
		"| :--- | :---: | :--- | ---: |",
		"| **nginx** | `443` | `ps aux | grep nginx` | OK |",
		"| `sshd` | 22 | Very long remediation path `/etc/ssh/sshd_config.d/99-hardening.conf` to verify wrapping | WARN |",
		"",
		"### Next Steps",
		"- First bullet with `nft list ruleset`",
		"* Second bullet item",
		"1. Ordered step one",
		"2. Ordered step two",
		"",
		"> Always verify owner SSH session before firewall changes.",
		"",
		"```bash",
		"nft add element inet vigil blocked_v4 { 139.162.187.79 timeout 24h }",
		"```",
		"",
		"---",
	}, "\n")

	const width = 68
	rendered := renderMarkdown(md, width)
	assertOnlySGRAndCleanControls(t, "renderMarkdown", rendered)

	plain := stripANSI(rendered)
	for _, want := range []string{
		"Fleet Health Report",
		"Exposed Services",
		"bold text",
		"italic note",
		"systemctl status nginx",
		"Runbook https://example.com/ops",
		"┌", "┬", "┐", "│", "├", "┼", "┤", "└", "┴", "┘",
		"ps aux | grep nginx",
		"• First bullet",
		"• Second bullet",
		"1. Ordered step one",
		"┃ Always verify owner SSH session",
		"nft add element inet vigil",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("rendered markdown missing %q\n--- RENDERED ---\n%s", want, plain)
		}
	}
	// Raw markdown delimiters should be rendered cleanly, not left raw.
	for _, rawMarker := range []string{"**bold text**", "[Runbook](https://example.com/ops)", "| :--- |"} {
		if strings.Contains(plain, rawMarker) {
			t.Errorf("rendered markdown leaked raw syntax %q\n--- RENDERED ---\n%s", rawMarker, plain)
		}
	}

	// CRITICAL: Every single line (including wide tables!) must fit strictly within maxWidth!
	for idx, line := range strings.Split(rendered, "\n") {
		if lw := lipgloss.Width(line); lw > width {
			t.Errorf("line %d exceeds maxWidth %d (got %d): %q", idx+1, width, lw, stripANSI(line))
		}
	}

	// Ultra-narrow terminal width must degrade gracefully without overflowing or panicking.
	narrow := renderMarkdown(md, 24)
	assertOnlySGRAndCleanControls(t, "renderMarkdown(narrow)", narrow)
	for idx, line := range strings.Split(narrow, "\n") {
		if lw := lipgloss.Width(line); lw > 24 {
			t.Errorf("narrow line %d exceeds width 24 (got %d): %q", idx+1, lw, stripANSI(line))
		}
	}
}

func TestMarkdownTableStripsOSC52AndCSIInjection(t *testing.T) {
	osc52 := "\x1b]52;c;ZXZpbC1jbGlwYm9hcmQ=\x07"
	csi := "\x1b[2J\x1b[1A\x1b[H"
	dcs := "\x1bP1+r544E\x1b\\"
	bidi := "\u202eSPOOF\u202c\u2066\u200f"
	c1 := "\u009b31m\u009d8;;http://evil\u009c"
	poison := osc52 + csi + dcs + bidi + c1

	evilMD := strings.Join([]string{
		"# Title " + poison,
		"",
		"| Host" + poison + " | Action" + poison + " |",
		"| --- | --- |",
		"| `web-1`" + poison + " | **block** " + poison + " |",
		"",
		"```sh",
		"echo " + poison,
		"```",
	}, "\n")

	rendered := renderMarkdown(evilMD, 72)
	assertOnlySGRAndCleanControls(t, "renderMarkdown(evilTable)", rendered, "ZXZpbC1jbGlwYm9hcmQ=", "1+r544E")
	plain := stripANSI(rendered)
	if !strings.Contains(plain, "web-1") || !strings.Contains(plain, "block") {
		t.Fatalf("expected sanitized content to remain readable, got:\n%s", plain)
	}
}

func TestV051InlineMarkdownFormattingEquivalence(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		wantText string
	}{
		{
			name:     "bold_italic_code_and_link",
			in:       "Hello **world**, *italic*, ***both***, `code *not italic*`, and [Vigil](https://example.com/a_(b)).",
			wantText: "Hello world, italic, both, code *not italic*, and Vigil https://example.com/a_(b).",
		},
		{
			name:     "double_backticks_with_inner_spaces_and_single_tick",
			in:       "Use `` `rm -rf` `` safely and keep \\*escaped\\* stars.",
			wantText: "Use `rm -rf` safely and keep *escaped* stars.",
		},
		{
			name:     "nested_bold_with_code",
			in:       "**run `vigil upd` now** and *check **nested** stars*",
			wantText: "run vigil upd now and check nested stars",
		},
		{
			name:     "unclosed_markers_preserved_literally",
			in:       "start *unclosed **also [broken](url ``unfinished",
			wantText: "start *unclosed **also [broken](url ``unfinished",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spans := parseInlineMarkdown(tc.in, stMdBody, false)
			var got strings.Builder
			for _, sp := range spans {
				got.WriteString(sp.text)
			}
			if got.String() != tc.wantText {
				t.Fatalf("rendered text = %q, want %q", got.String(), tc.wantText)
			}
		})
	}
}

func TestV051InlineMarkdownLinearTimeOnPathologicalInputs(t *testing.T) {
	inputs := []struct {
		name string
		s    string
	}{
		{"unclosed_single_stars", strings.Repeat("*a ", 20000)},
		{"unclosed_double_stars", strings.Repeat("**a ", 15000)},
		{"unclosed_triple_stars", strings.Repeat("***a ", 12000)},
		{"unclosed_brackets", strings.Repeat("[", 50000)},
		{"unclosed_backticks", strings.Repeat("`a ", 20000)},
		{"unclosed_links", strings.Repeat("[a](", 15000)},
		{"mixed_unclosed_with_trailing_close", strings.Repeat("**a ", 10000) + "z**"},
		{"deep_nested_stars", strings.Repeat("**", 500) + "leaf" + strings.Repeat("**", 500)},
	}
	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			spans := parseInlineMarkdown(tc.s, stMdBody, false)
			elapsed := time.Since(start)
			if len(spans) == 0 {
				t.Fatal("expected non-empty spans")
			}
			if elapsed > 1*time.Second {
				t.Fatalf("parseInlineMarkdown(%s, len=%d) took %v (>1s under -race, likely super-linear)", tc.name, len(tc.s), elapsed)
			}
		})
	}
}
