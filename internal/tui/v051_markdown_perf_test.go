package tui

import (
	"strings"
	"testing"
	"time"
)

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

func TestV051HeaderUpdateBadgeRendering(t *testing.T) {
	m := NewModel(Options{
		Version:                "v0.5.0",
		UpdateAvailableVersion: "v0.5.1",
	})
	wide := stripANSI(m.renderHeader(120))
	if !strings.Contains(wide, "v0.5.1") || !strings.Contains(wide, "vigil upd") {
		t.Fatalf("expected wide header to show update pill, got:\n%s", wide)
	}
	narrow := stripANSI(m.renderHeader(64))
	if strings.Contains(narrow, "vigil upd") {
		t.Fatalf("narrow header should trim update badge before critical status pills:\n%s", narrow)
	}
}
