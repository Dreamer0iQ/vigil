package tui

import (
	"unicode"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// textInput is a lightweight, zero-CGO, UTF-8/Cyrillic-safe single-line input widget
// compatible with Bubble Tea KeyMsg (including bracketed paste & cursor editing).
type textInput struct {
	Prompt           string
	Placeholder      string
	PromptStyle      lipgloss.Style
	TextStyle        lipgloss.Style
	PlaceholderStyle lipgloss.Style
	CharLimit        int
	Width            int

	runes   []rune
	pos     int
	focused bool
}

func newTextInput() textInput {
	return textInput{
		Prompt:           "❯ ",
		PromptStyle:      stEmeraldBold,
		TextStyle:        stText,
		PlaceholderStyle: stDim,
		Width:            48,
	}
}

func (ti *textInput) Focus() tea.Cmd {
	ti.focused = true
	return nil
}

func (ti *textInput) Blur() {
	ti.focused = false
}

func (ti textInput) Focused() bool {
	return ti.focused
}

func (ti textInput) Value() string {
	return string(ti.runes)
}

func (ti *textInput) SetValue(s string) {
	// Strip ANSI/OSC escapes, C0/C1 controls, BiDi controls, and newlines for single-line safety.
	s = SanitizeTerminalText(s, false)
	r := []rune(s)
	if ti.CharLimit > 0 && len(r) > ti.CharLimit {
		r = r[:ti.CharLimit]
	}
	ti.runes = r
	if ti.pos > len(ti.runes) {
		ti.pos = len(ti.runes)
	}
}

func (ti *textInput) Reset() {
	ti.runes = nil
	ti.pos = 0
}

func (ti *textInput) CursorEnd() {
	ti.pos = len(ti.runes)
}

func (ti textInput) Update(msg tea.Msg) (textInput, tea.Cmd) {
	if !ti.focused {
		return ti, nil
	}
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return ti, nil
	}

	switch km.Type {
	case tea.KeyLeft:
		if ti.pos > 0 {
			ti.pos--
		}
	case tea.KeyRight:
		if ti.pos < len(ti.runes) {
			ti.pos++
		}
	case tea.KeyHome, tea.KeyCtrlA:
		ti.pos = 0
	case tea.KeyEnd, tea.KeyCtrlE:
		ti.pos = len(ti.runes)
	case tea.KeyBackspace:
		if ti.pos > 0 && len(ti.runes) > 0 {
			ti.runes = append(ti.runes[:ti.pos-1], ti.runes[ti.pos:]...)
			ti.pos--
		}
	case tea.KeyDelete:
		if ti.pos < len(ti.runes) {
			ti.runes = append(ti.runes[:ti.pos], ti.runes[ti.pos+1:]...)
		}
	case tea.KeyCtrlU:
		if ti.pos > 0 {
			ti.runes = ti.runes[ti.pos:]
			ti.pos = 0
		}
	case tea.KeyCtrlK:
		if ti.pos < len(ti.runes) {
			ti.runes = ti.runes[:ti.pos]
		}
	case tea.KeyCtrlW:
		if ti.pos > 0 {
			i := ti.pos
			for i > 0 && unicode.IsSpace(ti.runes[i-1]) {
				i--
			}
			for i > 0 && !unicode.IsSpace(ti.runes[i-1]) {
				i--
			}
			ti.runes = append(ti.runes[:i], ti.runes[ti.pos:]...)
			ti.pos = i
		}
	case tea.KeySpace:
		ti.insertRunes([]rune{' '})
	case tea.KeyRunes:
		ti.insertRunes(km.Runes)
	}
	return ti, nil
}

func (ti *textInput) insertRunes(in []rune) {
	if len(in) == 0 {
		return
	}
	clean := []rune(SanitizeTerminalText(string(in), false))
	if len(clean) == 0 {
		return
	}
	if ti.CharLimit > 0 {
		avail := ti.CharLimit - len(ti.runes)
		if avail <= 0 {
			return
		}
		if len(clean) > avail {
			clean = clean[:avail]
		}
	}
	next := make([]rune, 0, len(ti.runes)+len(clean))
	next = append(next, ti.runes[:ti.pos]...)
	next = append(next, clean...)
	next = append(next, ti.runes[ti.pos:]...)
	ti.runes = next
	ti.pos += len(clean)
}

func (ti textInput) View() string {
	prompt := ti.PromptStyle.Render(ti.Prompt)
	availW := ti.Width
	if availW < 8 {
		availW = 8
	}

	if len(ti.runes) == 0 {
		ph := truncateDisplay(ti.Placeholder, availW-1)
		if ti.focused {
			cursor := lipgloss.NewStyle().Background(colEmerald).Foreground(colSurface).Render(" ")
			return prompt + cursor + ti.PlaceholderStyle.Render(ph)
		}
		return prompt + ti.PlaceholderStyle.Render(ph)
	}

	// Horizontal windowing around cursor position.
	viewW := availW - 1
	if viewW < 6 {
		viewW = 6
	}
	start := 0
	if ti.pos > viewW {
		start = ti.pos - viewW
	}
	end := len(ti.runes)
	// Trim right side to fit display width.
	curW := 0
	for i := start; i < len(ti.runes); i++ {
		rw := lipgloss.Width(string(ti.runes[i]))
		if curW+rw > viewW {
			end = i
			break
		}
		curW += rw
	}
	if ti.pos > end {
		end = ti.pos
		start = end
		curW = 0
		for start > 0 {
			rw := lipgloss.Width(string(ti.runes[start-1]))
			if curW+rw > viewW {
				break
			}
			start--
			curW += rw
		}
	}

	if !ti.focused {
		return prompt + ti.TextStyle.Render(string(ti.runes[start:end]))
	}

	before := string(ti.runes[start:clampInt(ti.pos, start, end)])
	cursorStyle := lipgloss.NewStyle().Background(colEmerald).Foreground(colSurface).Bold(true)
	if ti.pos < end {
		curChar := string(ti.runes[ti.pos])
		after := string(ti.runes[ti.pos+1 : end])
		return prompt + ti.TextStyle.Render(before) + cursorStyle.Render(curChar) + ti.TextStyle.Render(after)
	}
	return prompt + ti.TextStyle.Render(before) + cursorStyle.Render(" ")
}
