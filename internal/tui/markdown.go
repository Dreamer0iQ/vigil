package tui

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
)

// Vercel-dark Markdown typography styles.
var (
	stMdH1              = lipgloss.NewStyle().Foreground(colText).Bold(true)
	stMdH2              = lipgloss.NewStyle().Foreground(colCyan).Bold(true)
	stMdH3              = lipgloss.NewStyle().Foreground(colTextSoft).Bold(true)
	stMdBody            = lipgloss.NewStyle().Foreground(colTextSoft)
	stMdBold            = lipgloss.NewStyle().Foreground(colText).Bold(true)
	stMdItalic          = lipgloss.NewStyle().Foreground(colTextSoft).Italic(true)
	stMdBoldItalic      = lipgloss.NewStyle().Foreground(colText).Bold(true).Italic(true)
	stMdCode            = lipgloss.NewStyle().Foreground(colCyan).Background(colElevated)
	stMdHeaderCode      = lipgloss.NewStyle().Foreground(colCyan).Background(colElevated).Bold(true)
	stMdLinkLabel       = lipgloss.NewStyle().Foreground(colCyan).Underline(true)
	stMdLinkURL         = lipgloss.NewStyle().Foreground(colDim)
	stMdBullet          = lipgloss.NewStyle().Foreground(colEmerald).Bold(true)
	stMdNumber          = lipgloss.NewStyle().Foreground(colCyan).Bold(true)
	stMdQuoteBar        = lipgloss.NewStyle().Foreground(colCyan)
	stMdQuoteText       = lipgloss.NewStyle().Foreground(colMuted).Italic(true)
	stMdCodeBorder      = lipgloss.NewStyle().Foreground(colFaint)
	stMdCodeSurface     = lipgloss.NewStyle().Foreground(colCyan).Background(colSurface)
	stMdRule            = lipgloss.NewStyle().Foreground(colBorder)
	stMdTableBorder     = lipgloss.NewStyle().Foreground(colFaint)
	stMdTableHeaderText = lipgloss.NewStyle().Foreground(colText).Bold(true)
)

type mdSpan struct {
	text  string
	style lipgloss.Style
}

type mdWrappedLine struct {
	rendered string
	width    int
}

type tableAlign int

const (
	alignLeft tableAlign = iota
	alignCenter
	alignRight
)

// renderMarkdown converts untrusted Markdown text into clean Vercel-dark Lipgloss-styled
// terminal output bounded to maxWidth cells. All input is unconditionally sanitized via
// SanitizeTerminalText(raw, true) before parsing so no ANSI/OSC/DCS/BiDi sequence can survive.
func renderMarkdown(raw string, maxWidth int) string {
	clean := SanitizeTerminalText(raw, true)
	if strings.TrimSpace(clean) == "" {
		return ""
	}
	if maxWidth < 4 {
		maxWidth = 4
	}

	lines := strings.Split(clean, "\n")
	out := make([]string, 0, len(lines))

	appendBlank := func() {
		if len(out) > 0 && out[len(out)-1] != "" {
			out = append(out, "")
		}
	}

	for i := 0; i < len(lines); {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		// Blank line
		if trimmed == "" {
			appendBlank()
			i++
			continue
		}

		// Fenced code block (``` or ~~~)
		if fenceChar, fenceLen, lang, ok := parseCodeFenceOpen(trimmed); ok {
			var codeLines []string
			i++
			for i < len(lines) {
				if isCodeFenceClose(strings.TrimSpace(lines[i]), fenceChar, fenceLen) {
					i++
					break
				}
				codeLines = append(codeLines, lines[i])
				i++
			}
			out = append(out, renderCodeBlock(lang, codeLines, maxWidth)...)
			continue
		}

		// Horizontal rule (---, ***, ___)
		if isHorizontalRule(trimmed) {
			out = append(out, stMdRule.Render(strings.Repeat("─", maxWidth)))
			i++
			continue
		}

		// ATX Heading (#, ##, ###, ...)
		if level, title, ok := parseATXHeading(trimmed); ok {
			out = append(out, renderHeading(level, title, maxWidth)...)
			i++
			continue
		}

		// GFM Pipe Table (header row + separator row + body rows)
		if i+1 < len(lines) && isTableHeaderAndSep(lines[i], lines[i+1]) {
			headers := splitTableRow(lines[i])
			aligns := parseTableAlignments(lines[i+1], len(headers))
			i += 2
			var rows [][]string
			for i < len(lines) && isTableBodyRow(lines[i]) {
				rows = append(rows, splitTableRow(lines[i]))
				i++
			}
			out = append(out, renderMarkdownTable(headers, aligns, rows, maxWidth)...)
			continue
		}

		// Blockquote (> ...)
		if strings.HasPrefix(trimmed, ">") {
			var quoteLines []string
			for i < len(lines) {
				qt := strings.TrimSpace(lines[i])
				if !strings.HasPrefix(qt, ">") {
					break
				}
				body := strings.TrimPrefix(qt, ">")
				body = strings.TrimPrefix(body, " ")
				quoteLines = append(quoteLines, body)
				i++
			}
			out = append(out, renderBlockquote(quoteLines, maxWidth)...)
			continue
		}

		// Unordered bullet list (- , * , + )
		if indent, body, ok := parseBulletListItem(line); ok {
			out = append(out, renderBulletItem(indent, body, maxWidth)...)
			i++
			continue
		}

		// Ordered list (1. , 2. , ...)
		if indent, marker, body, ok := parseOrderedListItem(line); ok {
			out = append(out, renderOrderedItem(indent, marker, body, maxWidth)...)
			i++
			continue
		}

		// Standard paragraph line (preserving explicit newlines from structured LLM/plan output)
		spans := parseInlineMarkdown(line, stMdBody, false)
		wrapped := wrapInlineSpans(spans, maxWidth)
		for _, wl := range wrapped {
			out = append(out, wl.rendered)
		}
		i++
	}

	// Trim trailing blank lines cleanly.
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}

// --- Block Parsers & Renderers ---

func parseCodeFenceOpen(trimmed string) (byte, int, string, bool) {
	if len(trimmed) < 3 {
		return 0, 0, "", false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, "", false
	}
	info := strings.TrimSpace(trimmed[n:])
	// Backtick info strings cannot contain backticks (CommonMark spec: prevents inline ```code``` false positive).
	if ch == '`' && strings.ContainsRune(info, '`') {
		return 0, 0, "", false
	}
	return ch, n, info, true
}

func isCodeFenceClose(trimmed string, fenceChar byte, fenceLen int) bool {
	if len(trimmed) < fenceLen {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != fenceChar {
			return false
		}
	}
	return true
}

func renderCodeBlock(lang string, codeLines []string, maxWidth int) []string {
	var out []string
	prefix := "  │ "
	prefixW := 4
	padSides := 2
	if maxWidth < 12 {
		prefix = "│ "
		prefixW = 2
		padSides = 0
	}
	codeW := maxWidth - prefixW - padSides
	if codeW < 2 {
		codeW = 2
	}

	if lang != "" {
		tag := truncateDisplay(lang, max(maxWidth-prefixW, 4))
		out = append(out, stMdCodeBorder.Render(prefix)+stDim.Render(tag))
	}
	if len(codeLines) == 0 {
		out = append(out, stMdCodeBorder.Render(prefix)+stDim.Render(" "))
		return out
	}

	// Compute uniform surface width capped to codeW so fenced blocks look crisp.
	blockW := 0
	wrappedAll := make([]string, 0, len(codeLines))
	for _, cl := range codeLines {
		chunks := wrapCodeLine(cl, codeW)
		for _, ch := range chunks {
			if cw := lipgloss.Width(ch); cw > blockW {
				blockW = cw
			}
			wrappedAll = append(wrappedAll, ch)
		}
	}
	if blockW > codeW {
		blockW = codeW
	}

	for _, ch := range wrappedAll {
		cw := lipgloss.Width(ch)
		pad := blockW - cw
		if pad < 0 {
			pad = 0
		}
		if padSides == 2 {
			out = append(out, stMdCodeBorder.Render(prefix)+stMdCodeSurface.Render(" "+ch+strings.Repeat(" ", pad)+" "))
		} else {
			out = append(out, stMdCodeBorder.Render(prefix)+stMdCodeSurface.Render(ch+strings.Repeat(" ", pad)))
		}
	}
	return out
}

func wrapCodeLine(line string, maxW int) []string {
	if maxW <= 1 || lipgloss.Width(line) <= maxW {
		return []string{line}
	}
	var out []string
	var cur strings.Builder
	curW := 0
	for _, r := range line {
		rw := lipgloss.Width(string(r))
		if curW+rw > maxW && cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			curW = 0
		}
		cur.WriteRune(r)
		curW += rw
	}
	if cur.Len() > 0 || len(out) == 0 {
		out = append(out, cur.String())
	}
	return out
}

func isHorizontalRule(trimmed string) bool {
	if len(trimmed) < 3 {
		return false
	}
	var ch rune
	count := 0
	for _, r := range trimmed {
		if r == ' ' {
			continue
		}
		if r != '-' && r != '*' && r != '_' {
			return false
		}
		if ch == 0 {
			ch = r
		} else if r != ch {
			return false
		}
		count++
	}
	return count >= 3
}

func parseATXHeading(trimmed string) (int, string, bool) {
	if !strings.HasPrefix(trimmed, "#") {
		return 0, "", false
	}
	level := 0
	for level < len(trimmed) && level < 6 && trimmed[level] == '#' {
		level++
	}
	if level == 0 {
		return 0, "", false
	}
	rest := trimmed[level:]
	if rest != "" && rest[0] != ' ' {
		return 0, "", false
	}
	title := strings.TrimSpace(rest)
	// Strip optional closing ATX hashes ("## Title ##").
	title = strings.TrimRight(title, " ")
	if strings.HasSuffix(title, "#") {
		noHash := strings.TrimRight(title, "#")
		if noHash == "" || strings.HasSuffix(noHash, " ") {
			title = strings.TrimSpace(noHash)
		}
	}
	if title == "" {
		return 0, "", false
	}
	return level, title, true
}

func renderHeading(level int, title string, maxWidth int) []string {
	base := stMdH3
	switch level {
	case 1:
		base = stMdH1
	case 2:
		base = stMdH2
	}
	spans := parseInlineMarkdown(title, base, true)
	wrapped := wrapInlineSpans(spans, maxWidth)
	out := make([]string, 0, len(wrapped)+1)
	maxLineW := 0
	for _, wl := range wrapped {
		if wl.width > maxLineW {
			maxLineW = wl.width
		}
		out = append(out, wl.rendered)
	}
	switch level {
	case 1:
		out = append(out, stDim.Render(strings.Repeat("─", maxWidth)))
	case 2:
		ruleW := maxWidth
		if maxLineW > 0 && maxLineW+4 < ruleW {
			ruleW = maxLineW + 4
		}
		out = append(out, stMdRule.Render(strings.Repeat("─", ruleW)))
	}
	return out
}

func renderBlockquote(quoteLines []string, maxWidth int) []string {
	avail := maxWidth - 2
	if avail < 2 {
		avail = 2
	}
	bar := stMdQuoteBar.Render("┃ ")
	var out []string
	for _, ql := range quoteLines {
		if strings.TrimSpace(ql) == "" {
			out = append(out, stMdQuoteBar.Render("┃"))
			continue
		}
		spans := parseInlineMarkdown(ql, stMdQuoteText, false)
		wrapped := wrapInlineSpans(spans, avail)
		for _, wl := range wrapped {
			out = append(out, bar+wl.rendered)
		}
	}
	return out
}

func parseBulletListItem(line string) (int, string, bool) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
	}
	rest := line[spaces:]
	if len(rest) < 2 {
		return 0, "", false
	}
	if (rest[0] == '-' || rest[0] == '*' || rest[0] == '+') && rest[1] == ' ' {
		return spaces, strings.TrimSpace(rest[2:]), true
	}
	return 0, "", false
}

func renderBulletItem(leadingSpaces int, body string, maxWidth int) []string {
	level := leadingSpaces / 2
	if level > 3 {
		level = 3
	}
	indentW := level * 2
	if indentW > maxWidth/3 {
		indentW = 0
	}
	glyph := "• "
	if level > 0 {
		glyph = "◦ "
	}
	avail := maxWidth - indentW - 2
	if avail < 2 {
		avail = 2
	}
	spans := parseInlineMarkdown(body, stMdBody, false)
	wrapped := wrapInlineSpans(spans, avail)
	prefix := strings.Repeat(" ", indentW) + stMdBullet.Render(glyph)
	contPrefix := strings.Repeat(" ", indentW+2)
	out := make([]string, 0, len(wrapped))
	for idx, wl := range wrapped {
		if idx == 0 {
			out = append(out, prefix+wl.rendered)
		} else {
			out = append(out, contPrefix+wl.rendered)
		}
	}
	return out
}

func parseOrderedListItem(line string) (int, string, string, bool) {
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' {
		spaces++
	}
	rest := line[spaces:]
	j := 0
	for j < len(rest) && j < 4 && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == 0 || j+1 >= len(rest) {
		return 0, "", "", false
	}
	if (rest[j] != '.' && rest[j] != ')') || rest[j+1] != ' ' {
		return 0, "", "", false
	}
	marker := rest[:j+1] + " "
	return spaces, marker, strings.TrimSpace(rest[j+2:]), true
}

func renderOrderedItem(leadingSpaces int, marker, body string, maxWidth int) []string {
	level := leadingSpaces / 2
	if level > 3 {
		level = 3
	}
	indentW := level * 2
	markerW := lipgloss.Width(marker)
	if indentW+markerW+4 > maxWidth {
		indentW = 0
	}
	avail := maxWidth - indentW - markerW
	if avail < 2 {
		avail = 2
	}
	spans := parseInlineMarkdown(body, stMdBody, false)
	wrapped := wrapInlineSpans(spans, avail)
	prefix := strings.Repeat(" ", indentW) + stMdNumber.Render(marker)
	contPrefix := strings.Repeat(" ", indentW+markerW)
	out := make([]string, 0, len(wrapped))
	for idx, wl := range wrapped {
		if idx == 0 {
			out = append(out, prefix+wl.rendered)
		} else {
			out = append(out, contPrefix+wl.rendered)
		}
	}
	return out
}

// --- GFM Pipe Table Parser & Renderer ---

func isTableHeaderAndSep(headerLine, sepLine string) bool {
	if !strings.Contains(headerLine, "|") || !strings.Contains(sepLine, "|") {
		return false
	}
	headers := splitTableRow(headerLine)
	seps := splitTableRow(sepLine)
	if len(headers) == 0 || len(seps) == 0 {
		return false
	}
	if len(headers) == 1 && (!strings.HasPrefix(strings.TrimSpace(headerLine), "|") || !strings.HasPrefix(strings.TrimSpace(sepLine), "|")) {
		return false
	}
	for _, cell := range seps {
		if !isTableSepCell(cell) {
			return false
		}
	}
	return true
}

func isTableSepCell(cell string) bool {
	s := strings.TrimSpace(cell)
	if len(s) == 0 {
		return false
	}
	s = strings.TrimPrefix(s, ":")
	s = strings.TrimSuffix(s, ":")
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			return false
		}
	}
	return true
}

func isTableBodyRow(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || !strings.Contains(trimmed, "|") {
		return false
	}
	if _, _, _, ok := parseCodeFenceOpen(trimmed); ok {
		return false
	}
	if _, _, ok := parseATXHeading(trimmed); ok {
		return false
	}
	if isHorizontalRule(trimmed) {
		return false
	}
	return true
}

// splitTableRow splits a GFM pipe-table row into trimmed cell strings while respecting
// escaped pipes (\|) and pipes inside inline backtick spans (`ps aux | grep ssh`).
func splitTableRow(line string) []string {
	s := strings.TrimSpace(line)
	s = strings.TrimPrefix(s, "|")
	if strings.HasSuffix(s, "|") && !strings.HasSuffix(s, `\|`) {
		s = s[:len(s)-1]
	}

	var cells []string
	var cur strings.Builder
	inCode := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && i+1 < len(s) && s[i+1] == '|' && !inCode {
			cur.WriteByte('|')
			i++
			continue
		}
		if ch == '`' {
			inCode = !inCode
			cur.WriteByte(ch)
			continue
		}
		if ch == '|' && !inCode {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

func parseTableAlignments(sepLine string, numCols int) []tableAlign {
	seps := splitTableRow(sepLine)
	aligns := make([]tableAlign, numCols)
	for c := 0; c < numCols && c < len(seps); c++ {
		s := strings.TrimSpace(seps[c])
		left := strings.HasPrefix(s, ":")
		right := strings.HasSuffix(s, ":")
		switch {
		case left && right:
			aligns[c] = alignCenter
		case right:
			aligns[c] = alignRight
		default:
			aligns[c] = alignLeft
		}
	}
	return aligns
}

func renderMarkdownTable(headers []string, aligns []tableAlign, rows [][]string, maxWidth int) []string {
	numCols := len(headers)
	if numCols == 0 {
		return nil
	}

	// Normalize row lengths to numCols.
	normRows := make([][]string, len(rows))
	for r, row := range rows {
		nr := make([]string, numCols)
		for c := 0; c < numCols; c++ {
			if c < len(row) {
				nr[c] = row[c]
			}
		}
		if len(row) > numCols {
			nr[numCols-1] = strings.Join(row[numCols-1:], " | ")
		}
		normRows[r] = nr
	}

	// Parse inline spans for every cell so natural widths reflect styled text (without raw **/`/[]( )).
	hdrSpans := make([][]mdSpan, numCols)
	nat := make([]int, numCols)
	for c, h := range headers {
		hdrSpans[c] = parseInlineMarkdown(h, stMdTableHeaderText, true)
		w := spansDisplayWidth(hdrSpans[c])
		if w < 1 {
			w = 1
		}
		nat[c] = w
	}

	bodySpans := make([][][]mdSpan, len(normRows))
	for r, row := range normRows {
		bodySpans[r] = make([][]mdSpan, numCols)
		for c, cell := range row {
			bodySpans[r][c] = parseInlineMarkdown(cell, stMdBody, false)
			if w := spansDisplayWidth(bodySpans[r][c]); w > nat[c] {
				nat[c] = w
			}
		}
	}

	// Box-drawing table overhead: "│ " + " " per col + trailing "│" = 3*numCols + 1.
	overhead := 3*numCols + 1
	budget := maxWidth - overhead
	if budget < numCols*3 {
		// Gracefully degrade to stacked key-value cards on ultra-narrow terminals so rows never overflow.
		return renderStackedTableFallback(headers, normRows, maxWidth)
	}

	colW := allocateTableColumnWidths(nat, budget)

	// Wrap header and body cells to exact allocated column widths.
	hdrWrapped := make([][]mdWrappedLine, numCols)
	for c := 0; c < numCols; c++ {
		hdrWrapped[c] = wrapInlineSpans(hdrSpans[c], colW[c])
	}

	bodyWrapped := make([][][]mdWrappedLine, len(bodySpans))
	multiLineBody := false
	for r := range bodySpans {
		bodyWrapped[r] = make([][]mdWrappedLine, numCols)
		for c := 0; c < numCols; c++ {
			wl := wrapInlineSpans(bodySpans[r][c], colW[c])
			bodyWrapped[r][c] = wl
			if len(wl) > 1 {
				multiLineBody = true
			}
		}
	}

	topRule := buildTableRule("┌", "┬", "┐", colW)
	midRule := buildTableRule("├", "┼", "┤", colW)
	botRule := buildTableRule("└", "┴", "┘", colW)

	out := make([]string, 0, len(bodyWrapped)*2+4)
	out = append(out, topRule)
	out = append(out, renderTableRowLines(hdrWrapped, colW, aligns)...)
	out = append(out, midRule)
	for r, rowCells := range bodyWrapped {
		if r > 0 && multiLineBody {
			out = append(out, midRule)
		}
		out = append(out, renderTableRowLines(rowCells, colW, aligns)...)
	}
	out = append(out, botRule)
	return out
}

func allocateTableColumnWidths(nat []int, budget int) []int {
	n := len(nat)
	colW := make([]int, n)
	totalNat := 0
	for _, w := range nat {
		totalNat += w
	}
	if totalNat <= budget {
		copy(colW, nat)
		return colW
	}

	// Fair water-filling: give narrow columns their full natural width first,
	// then distribute remaining budget proportionally to wider columns.
	fixed := make([]bool, n)
	remCols := n
	remBudget := budget
	for {
		if remCols == 0 {
			break
		}
		fair := remBudget / remCols
		changed := false
		for c := 0; c < n; c++ {
			if !fixed[c] && nat[c] <= fair {
				colW[c] = nat[c]
				fixed[c] = true
				remBudget -= nat[c]
				remCols--
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	if remCols > 0 {
		minW := 3
		if remBudget/remCols < minW {
			minW = max(remBudget/remCols, 1)
		}
		wideNatSum := 0
		for c := 0; c < n; c++ {
			if !fixed[c] {
				wideNatSum += nat[c]
			}
		}
		used := 0
		for c := 0; c < n; c++ {
			if fixed[c] {
				continue
			}
			w := minW
			if wideNatSum > 0 {
				w = (remBudget * nat[c]) / wideNatSum
			}
			if w < minW {
				w = minW
			}
			if w > nat[c] {
				w = nat[c]
			}
			colW[c] = w
			used += w
		}
		// Trim excess if minW floors pushed sum slightly above remBudget.
		for used > remBudget {
			maxIdx := -1
			for c := 0; c < n; c++ {
				if !fixed[c] && colW[c] > 1 && (maxIdx < 0 || colW[c] > colW[maxIdx]) {
					maxIdx = c
				}
			}
			if maxIdx < 0 {
				break
			}
			colW[maxIdx]--
			used--
		}
		// Distribute remaining slack to columns with largest deficit (nat[c] - colW[c]).
		for used < remBudget {
			best := -1
			bestDef := 0
			for c := 0; c < n; c++ {
				if !fixed[c] {
					def := nat[c] - colW[c]
					if def > bestDef {
						bestDef = def
						best = c
					}
				}
			}
			if best < 0 {
				break
			}
			colW[best]++
			used++
		}
	}

	for c := 0; c < n; c++ {
		if colW[c] < 1 {
			colW[c] = 1
		}
	}
	return colW
}

func buildTableRule(left, mid, right string, colW []int) string {
	var b strings.Builder
	b.WriteString(left)
	for i, w := range colW {
		if i > 0 {
			b.WriteString(mid)
		}
		b.WriteString(strings.Repeat("─", w+2))
	}
	b.WriteString(right)
	return stMdTableBorder.Render(b.String())
}

func renderTableRowLines(cells [][]mdWrappedLine, colW []int, aligns []tableAlign) []string {
	rowH := 1
	for _, lines := range cells {
		if len(lines) > rowH {
			rowH = len(lines)
		}
	}
	vBar := stMdTableBorder.Render("│")
	out := make([]string, 0, rowH)
	for lineIdx := 0; lineIdx < rowH; lineIdx++ {
		var b strings.Builder
		b.WriteString(vBar)
		for c, w := range colW {
			var wl mdWrappedLine
			if lineIdx < len(cells[c]) {
				wl = cells[c][lineIdx]
			}
			pad := w - wl.width
			if pad < 0 {
				pad = 0
			}
			al := alignLeft
			if c < len(aligns) {
				al = aligns[c]
			}
			b.WriteByte(' ')
			switch al {
			case alignRight:
				b.WriteString(strings.Repeat(" ", pad))
				b.WriteString(wl.rendered)
			case alignCenter:
				lp := pad / 2
				rp := pad - lp
				b.WriteString(strings.Repeat(" ", lp))
				b.WriteString(wl.rendered)
				b.WriteString(strings.Repeat(" ", rp))
			default:
				b.WriteString(wl.rendered)
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteByte(' ')
			b.WriteString(vBar)
		}
		out = append(out, b.String())
	}
	return out
}

func renderStackedTableFallback(headers []string, rows [][]string, maxWidth int) []string {
	var out []string
	for r, row := range rows {
		if r > 0 {
			out = append(out, stMdRule.Render(strings.Repeat("─", min(maxWidth, 24))))
		}
		for c, hdr := range headers {
			val := ""
			if c < len(row) {
				val = row[c]
			}
			line := fmt.Sprintf("**%s:** %s", hdr, val)
			for _, wl := range wrapInlineSpans(parseInlineMarkdown(line, stMdBody, false), maxWidth) {
				out = append(out, wl.rendered)
			}
		}
	}
	return out
}

// --- Inline Markdown Parser & Span Wrapper ---

const maxInlineMarkdownDepth = 32

type inlineMarkdownIndex struct {
	codeEnd      []int
	codeTicks    []int
	inCode       []bool
	matchBracket []int
	matchParen   []int
	closeTriple  []int
	closeDouble  []int
	closeSingle  []int
}

func buildInlineMarkdownIndex(s string) *inlineMarkdownIndex {
	n := len(s)
	idx := &inlineMarkdownIndex{}
	hasTick := strings.IndexByte(s, '`') >= 0
	hasLink := strings.IndexByte(s, '[') >= 0 && strings.IndexByte(s, '(') >= 0
	hasStar := strings.IndexByte(s, '*') >= 0
	if !hasTick && !hasLink && !hasStar {
		return idx
	}

	if hasTick {
		idx.codeEnd = make([]int, n)
		idx.codeTicks = make([]int, n)
		needInCode := hasLink || hasStar
		if needInCode {
			idx.inCode = make([]bool, n)
		}

		// Pass 1a: index all maximal contiguous backtick runs by length.
		backtickRunLen := make([]int, n)
		runsByLen := make(map[int][]int)
		for i := 0; i < n; {
			if s[i] == '`' {
				run := 1
				for i+run < n && s[i+run] == '`' {
					run++
				}
				backtickRunLen[i] = run
				runsByLen[run] = append(runsByLen[run], i)
				i += run
				continue
			}
			i++
		}

		// Pass 1b: greedily pair non-escaped opening backtick runs in O(N) using monotonic cursors.
		// Stored positions are 1-based (pos + 1) so zero means unmatched without an init loop.
		cursors := make(map[int]int, len(runsByLen))
		for i := 0; i < n; {
			if s[i] == '\\' && i+1 < n && isMarkdownEscapable(s[i+1]) {
				i += 2
				continue
			}
			if s[i] == '`' && backtickRunLen[i] > 0 {
				k := backtickRunLen[i]
				positions := runsByLen[k]
				cur := cursors[k]
				for cur < len(positions) && positions[cur] <= i {
					cur++
				}
				cursors[k] = cur
				if cur < len(positions) {
					endPos := positions[cur]
					idx.codeEnd[i] = endPos + 1
					idx.codeTicks[i] = k
					spanEnd := endPos + k
					if needInCode {
						for j := i; j < spanEnd; j++ {
							idx.inCode[j] = true
						}
					}
					i = spanEnd
					continue
				}
				i += k
				continue
			}
			i++
		}
	}

	// Pass 2: linear stack matching for [ ... ] and ( ... ), respecting code spans and escapes.
	if hasLink {
		idx.matchBracket = make([]int, n)
		idx.matchParen = make([]int, n)
		var bStack []int
		var pStack []int
		for i := 0; i < n; i++ {
			if idx.inCode != nil && idx.inCode[i] {
				continue
			}
			if s[i] == '\\' && i+1 < n {
				i++
				continue
			}
			switch s[i] {
			case '[':
				bStack = append(bStack, i)
			case ']':
				if len(bStack) > 0 {
					open := bStack[len(bStack)-1]
					bStack = bStack[:len(bStack)-1]
					idx.matchBracket[open] = i + 1
				}
			case '(':
				pStack = append(pStack, i)
			case ')':
				if len(pStack) > 0 {
					open := pStack[len(pStack)-1]
					pStack = pStack[:len(pStack)-1]
					idx.matchParen[open] = i + 1
				}
			}
		}
	}

	// Pass 3: collect sorted candidate closing positions for ***, **, and * in O(N).
	if hasStar {
		for i := 0; i < n; i++ {
			if idx.inCode != nil && idx.inCode[i] {
				continue
			}
			if s[i] == '\\' && i+1 < n {
				i++
				continue
			}
			if s[i] != '*' || i == 0 || s[i-1] == ' ' {
				continue
			}
			if i+3 <= n && s[i:i+3] == "***" {
				idx.closeTriple = append(idx.closeTriple, i)
			}
			if i+2 <= n && s[i:i+2] == "**" {
				idx.closeDouble = append(idx.closeDouble, i)
			}
		}

		// Single-star closers skip paired "**" sequences, matching single "*" delimiters on odd runs.
		for i := 0; i < n; {
			if idx.inCode != nil && idx.inCode[i] {
				i++
				continue
			}
			if s[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			if s[i] == '*' {
				if i+1 < n && (idx.inCode == nil || !idx.inCode[i+1]) && s[i+1] == '*' {
					i += 2
					continue
				}
				if i > 0 && s[i-1] != ' ' {
					idx.closeSingle = append(idx.closeSingle, i)
				}
			}
			i++
		}
	}

	return idx
}

func findNextCandidate(cands []int, minPos, maxEnd, mlen int) int {
	if len(cands) == 0 {
		return -1
	}
	pos := sort.SearchInts(cands, minPos)
	if pos >= len(cands) {
		return -1
	}
	c := cands[pos]
	if c+mlen > maxEnd {
		return -1
	}
	return c
}

func parseInlineMarkdown(s string, base lipgloss.Style, isHeader bool) []mdSpan {
	if s == "" {
		return nil
	}
	idx := buildInlineMarkdownIndex(s)
	return parseInlineMarkdownRange(s, 0, len(s), idx, base, isHeader, 0)
}

func parseInlineMarkdownRange(s string, start, end int, idx *inlineMarkdownIndex, base lipgloss.Style, isHeader bool, depth int) []mdSpan {
	if start >= end {
		return nil
	}
	codeStyle := stMdCode
	if isHeader {
		codeStyle = stMdHeaderCode
	}
	boldStyle := stMdBold
	italicStyle := stMdItalic
	boldItalicStyle := stMdBoldItalic
	if isHeader {
		boldStyle = base.Bold(true)
		italicStyle = base.Italic(true)
		boldItalicStyle = base.Bold(true).Italic(true)
	}

	if depth >= maxInlineMarkdownDepth {
		return []mdSpan{{text: s[start:end], style: base}}
	}

	var spans []mdSpan
	plainStart := -1
	var plainBuf strings.Builder
	useBuf := false
	flushPlain := func(cur int) {
		if useBuf {
			if plainBuf.Len() > 0 {
				spans = append(spans, mdSpan{text: plainBuf.String(), style: base})
				plainBuf.Reset()
			}
			useBuf = false
			plainStart = -1
			return
		}
		if plainStart >= 0 && cur > plainStart {
			spans = append(spans, mdSpan{text: s[plainStart:cur], style: base})
			plainStart = -1
		}
	}
	appendPlainByte := func(pos int, b byte) {
		if useBuf {
			plainBuf.WriteByte(b)
			return
		}
		if plainStart < 0 {
			plainStart = pos
		}
	}
	appendEscapedByte := func(curPos int, b byte) {
		if !useBuf {
			if plainStart >= 0 && curPos > plainStart {
				plainBuf.WriteString(s[plainStart:curPos])
			}
			plainStart = -1
			useBuf = true
		}
		plainBuf.WriteByte(b)
	}

	for i := start; i < end; {
		ch := s[i]

		// Backslash escape for ASCII markdown punctuation
		if ch == '\\' && i+1 < end && isMarkdownEscapable(s[i+1]) {
			appendEscapedByte(i, s[i+1])
			i += 2
			continue
		}

		// Inline code span (`code` or ``code``)
		if ch == '`' {
			if len(idx.codeEnd) > 0 {
				if rawEnd := idx.codeEnd[i]; rawEnd > 0 {
					codeEnd := rawEnd - 1
					ticks := idx.codeTicks[i]
					if codeEnd >= i && codeEnd+ticks <= end {
						flushPlain(i)
						inner := s[i+ticks : codeEnd]
						if len(inner) >= 2 && inner[0] == ' ' && inner[len(inner)-1] == ' ' && strings.TrimSpace(inner) != "" {
							inner = inner[1 : len(inner)-1]
						}
						spans = append(spans, mdSpan{text: inner, style: codeStyle})
						i = codeEnd + ticks
						continue
					}
				}
			}
			// Unclosed backtick run: consume the entire contiguous run in O(1).
			for i < end && s[i] == '`' {
				appendPlainByte(i, '`')
				i++
			}
			continue
		}

		// Markdown link [label](url)
		if ch == '[' && len(idx.matchBracket) > 0 && len(idx.matchParen) > 0 {
			cb := idx.matchBracket[i] - 1
			if cb > i && cb+1 < end && s[cb+1] == '(' {
				cp := idx.matchParen[cb+1] - 1
				if cp > cb+1 && cp < end {
					lbl := strings.TrimSpace(s[i+1 : cb])
					u := strings.TrimSpace(s[cb+2 : cp])
					if lbl != "" {
						flushPlain(i)
						spans = append(spans, mdSpan{text: lbl, style: stMdLinkLabel})
						if u != "" && u != lbl {
							spans = append(spans, mdSpan{text: " ", style: base})
							spans = append(spans, mdSpan{text: u, style: stMdLinkURL})
						}
						i = cp + 1
						continue
					}
				}
			}
		}

		// Bold+Italic ***text***
		if len(idx.closeTriple) > 0 && i+3 <= end && s[i:i+3] == "***" && i+3 < end && s[i+3] != ' ' && s[i+3] != '*' {
			if closePos := findNextCandidate(idx.closeTriple, i+4, end, 3); closePos > i+3 {
				flushPlain(i)
				inner := parseInlineMarkdownRange(s, i+3, closePos, idx, boldItalicStyle, true, depth+1)
				spans = append(spans, inner...)
				i = closePos + 3
				continue
			}
		}

		// Bold **text**
		if len(idx.closeDouble) > 0 && i+2 <= end && s[i:i+2] == "**" && i+2 < end && s[i+2] != ' ' && s[i+2] != '*' {
			if closePos := findNextCandidate(idx.closeDouble, i+3, end, 2); closePos > i+2 {
				flushPlain(i)
				inner := parseInlineMarkdownRange(s, i+2, closePos, idx, boldStyle, isHeader, depth+1)
				spans = append(spans, inner...)
				i = closePos + 2
				continue
			}
		}

		// Italic *text*
		if len(idx.closeSingle) > 0 && ch == '*' && i+1 < end && s[i+1] != ' ' && s[i+1] != '*' {
			if closePos := findNextCandidate(idx.closeSingle, i+2, end, 1); closePos > i+1 {
				flushPlain(i)
				inner := parseInlineMarkdownRange(s, i+1, closePos, idx, italicStyle, isHeader, depth+1)
				spans = append(spans, inner...)
				i = closePos + 1
				continue
			}
		}

		appendPlainByte(i, ch)
		i++
	}
	flushPlain(end)
	return spans
}

func isMarkdownEscapable(b byte) bool {
	switch b {
	case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|', '~', '>':
		return true
	default:
		return false
	}
}

func spansDisplayWidth(spans []mdSpan) int {
	w := 0
	for _, sp := range spans {
		w += lipgloss.Width(sp.text)
	}
	return w
}

type mdToken struct {
	isSpace bool
	pieces  []mdSpan
}

// wrapInlineSpans word-wraps styled spans cleanly into terminal lines whose visual width
// never exceeds maxWidth, keeping ANSI SGR styling balanced per line.
func wrapInlineSpans(spans []mdSpan, maxWidth int) []mdWrappedLine {
	if maxWidth < 1 {
		maxWidth = 1
	}

	// Tokenize spans into whitespace separators and contiguous non-whitespace word clusters.
	var tokens []mdToken
	var curCluster []mdSpan
	flushCluster := func() {
		if len(curCluster) > 0 {
			tokens = append(tokens, mdToken{pieces: curCluster})
			curCluster = nil
		}
	}
	for _, sp := range spans {
		var run strings.Builder
		flushRun := func() {
			if run.Len() > 0 {
				curCluster = append(curCluster, mdSpan{text: run.String(), style: sp.style})
				run.Reset()
			}
		}
		for _, r := range sp.text {
			if unicode.IsSpace(r) {
				flushRun()
				flushCluster()
				if len(tokens) == 0 || !tokens[len(tokens)-1].isSpace {
					tokens = append(tokens, mdToken{isSpace: true})
				}
			} else {
				run.WriteRune(r)
			}
		}
		flushRun()
	}
	flushCluster()

	var out []mdWrappedLine
	var curBuf strings.Builder
	curW := 0
	pendingSpace := false

	flushLine := func() {
		out = append(out, mdWrappedLine{rendered: curBuf.String(), width: curW})
		curBuf.Reset()
		curW = 0
		pendingSpace = false
	}

	for _, tok := range tokens {
		if tok.isSpace {
			if curW > 0 {
				pendingSpace = true
			}
			continue
		}

		clusterW := spansDisplayWidth(tok.pieces)
		needSpace := 0
		if curW > 0 && pendingSpace {
			needSpace = 1
		}

		if curW+needSpace+clusterW <= maxWidth {
			if needSpace == 1 {
				curBuf.WriteByte(' ')
				curW++
			}
			for _, p := range tok.pieces {
				curBuf.WriteString(p.style.Render(p.text))
			}
			curW += clusterW
			pendingSpace = false
			continue
		}

		if curW > 0 {
			flushLine()
		}

		if clusterW <= maxWidth {
			for _, p := range tok.pieces {
				curBuf.WriteString(p.style.Render(p.text))
			}
			curW = clusterW
			pendingSpace = false
			continue
		}

		// Oversized single word/token: break rune-by-rune preserving span styles.
		for _, p := range tok.pieces {
			var seg strings.Builder
			for _, r := range p.text {
				rw := lipgloss.Width(string(r))
				if curW+rw > maxWidth && curW > 0 {
					if seg.Len() > 0 {
						curBuf.WriteString(p.style.Render(seg.String()))
						seg.Reset()
					}
					flushLine()
				}
				seg.WriteRune(r)
				curW += rw
			}
			if seg.Len() > 0 {
				curBuf.WriteString(p.style.Render(seg.String()))
			}
		}
		pendingSpace = false
	}

	if curBuf.Len() > 0 || len(out) == 0 {
		out = append(out, mdWrappedLine{rendered: curBuf.String(), width: curW})
	}
	return out
}
