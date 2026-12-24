package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func (m Model) handleAskFocusedKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.askInput.Blur()
		return m, nil
	case "ctrl+n":
		m.askNodeID = m.nextNodeFilter(m.askNodeID)
		return m, nil
	case "pgup":
		m.askVP.HalfPageUp()
		return m, nil
	case "pgdown":
		m.askVP.HalfPageDown()
		return m, nil
	case "enter":
		prompt := strings.TrimSpace(m.askInput.Value())
		if prompt == "" {
			return m, nil
		}
		m.askInput.Reset()
		return m.submitAskPrompt(prompt)
	}

	var cmd tea.Cmd
	m.askInput, cmd = m.askInput.Update(msg)
	return m, cmd
}

func (m Model) handleAskUnfocusedKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "i", "enter", "a":
		cmd := m.askInput.Focus()
		return m, cmd
	case "ctrl+n", "n":
		m.askNodeID = m.nextNodeFilter(m.askNodeID)
		return m, nil
	case "1":
		return m.submitAskPrompt(askQuickPrompts[0].Prompt)
	case "2":
		return m.submitAskPrompt(askQuickPrompts[1].Prompt)
	case "3":
		return m.submitAskPrompt(askQuickPrompts[2].Prompt)
	case "up", "k":
		m.askVP.ScrollUp(2)
		return m, nil
	case "down", "j":
		m.askVP.ScrollDown(2)
		return m, nil
	case "pgup", "ctrl+u":
		m.askVP.HalfPageUp()
		return m, nil
	case "pgdown", "ctrl+d":
		m.askVP.HalfPageDown()
		return m, nil
	case "g":
		m.askVP.GotoTop()
		return m, nil
	case "G":
		m.askVP.GotoBottom()
		return m, nil
	}
	return m, nil
}

func (m Model) submitAskPrompt(prompt string) (tea.Model, tea.Cmd) {
	if m.backend == nil {
		return m, m.setToast("Connect to a hub first ([H])", true)
	}
	if m.askWaiting {
		return m, m.setToast("Waiting for previous AI reply...", false)
	}
	prompt = strings.TrimSpace(SanitizeTerminalText(prompt, false))
	if prompt == "" {
		return m, nil
	}
	nodeID := m.askNodeID
	m.askMessages = append(m.askMessages, askTurn{
		Role:   "user",
		NodeID: nodeID,
		Text:   prompt,
		At:     m.now(),
	})
	m.askWaiting = true
	m.syncAskViewport(true)
	return m, m.askAICmd(nodeID, prompt)
}

func (m Model) askAICmd(nodeID, prompt string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		ans, err := b.Ask(rctx, nodeID, prompt)
		return askDoneMsg{gen: gen, nodeID: nodeID, answer: ans, err: err}
	}
}

func (m *Model) syncAskViewport(scrollBottom bool) {
	w := m.askVP.Width
	if w < 20 {
		w = 20
	}

	if len(m.askMessages) == 0 && !m.askWaiting {
		welcome := stBrandMark.Render("◎") + " " + stTextBold.Render("Vigil SecOps Assistant") + "\n\n" +
			stMuted.Render("Ask questions about your fleet in English or Russian — Vigil inspects live telemetry, logs, ports, services, and CVEs on the target node.\n\n") +
			stSoft.Render("Quick prompts (when input is unfocused, press Esc first):\n") +
			"  " + keyChipAccent("1", "Disk check", "emerald") + "  " +
			keyChipAccent("2", "24h Threats", "amber") + "  " +
			keyChipAccent("3", "Priority KEV patches", "red") + "\n\n" +
			stDim.Render("Tip: Press [Ctrl+N] to switch target node, [i] or [Enter] to start typing, [Esc] to unfocus input.")
		m.askVP.SetContent(wrapTextPreservePrefix(welcome, w))
		m.askVP.GotoTop()
		return
	}

	var blocks []string
	for _, turn := range m.askMessages {
		ts := turn.At.Format("15:04")
		nodeLabel := m.nodeNameByID(turn.NodeID)
		if turn.NodeID == "" {
			nodeLabel = "fleet"
		}
		if turn.Role == "user" {
			hdr := stEmeraldBold.Render("▸ You") + " " + stDim.Render("· "+nodeLabel+" · "+ts)
			body := stText.Render(wrapText(turn.Text, w-2))
			blocks = append(blocks, hdr+"\n"+indentLines(body, "  "))
		} else {
			hdr := stCyanBold.Render("◎ vigil") + " " + stDim.Render("· "+nodeLabel+" · "+ts)
			bodyStyle := stSoft
			if turn.IsErr {
				hdr = stRedBold.Render("◎ vigil (error)") + " " + stDim.Render("· "+ts)
				bodyStyle = stRed
			}
			body := bodyStyle.Render(wrapText(turn.Text, w-2))
			blocks = append(blocks, hdr+"\n"+indentLines(body, "  "))
		}
	}

	if m.askWaiting {
		target := m.nodeNameByID(m.askNodeID)
		if m.askNodeID == "" {
			target = "fleet"
		}
		blocks = append(blocks, stCyan.Render("◎ vigil is investigating "+target+"..."))
	}

	m.askVP.SetContent(strings.Join(blocks, "\n\n"))
	if scrollBottom {
		m.askVP.GotoBottom()
	}
}

func indentLines(s, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}

// wrapTextPreservePrefix returns already-styled welcome text unchanged when narrow wrapping is unnecessary.
func wrapTextPreservePrefix(s string, _ int) string {
	return s
}

func (m Model) renderAsk(w, h int) string {
	// Top quick-prompt & target bar (3 lines: borderless compact bar + divider = 2 lines? Use 3-line rounded card or 2-line strip).
	// Layout:
	//   Top bar (2 lines: target selector + quick prompts)
	//   Middle chat viewport panel (h - 5 lines)
	//   Bottom textinput rounded box (3 lines)
	topH := 2
	inputH := 3
	chatH := h - topH - inputH
	if chatH < 6 {
		chatH = 6
	}

	targetName := m.nodeNameByID(m.askNodeID)
	if m.askNodeID == "" {
		targetName = "Fleet (All)"
	}

	targetChip := stCyanBold.Render("Target: "+truncateDisplay(targetName, 20)) + " " + stDim.Render("[Ctrl+N]")
	modeChip := stEmeraldBold.Render("INPUT FOCUSED") + " " + stDim.Render("([Esc] for quick prompts / tabs)")
	if !m.askInput.Focused() {
		modeChip = stMuted.Render("NAV MODE") + " " + stDim.Render("([i/Enter] type · [1-3] quick prompt)")
	}
	topLine1 := joinLeftRight(targetChip, modeChip, w)

	var qpChips []string
	for _, qp := range askQuickPrompts {
		if m.askInput.Focused() {
			qpChips = append(qpChips, stDim.Render("["+qp.Key+"] "+qp.Label))
		} else {
			accent := "emerald"
			if qp.Key == "2" {
				accent = "amber"
			} else if qp.Key == "3" {
				accent = "red"
			}
			qpChips = append(qpChips, keyChipAccent(qp.Key, qp.Label, accent))
		}
	}
	topLine2 := stDim.Render("Quick: ") + strings.Join(qpChips, "  ")
	topBar := lipgloss.JoinVertical(lipgloss.Left, topLine1, topLine2)

	// Chat panel
	chatRight := stDim.Render(fmt.Sprintf("%d turns · %3.0f%%", len(m.askMessages), m.askVP.ScrollPercent()*100))
	if m.askWaiting {
		chatRight = m.spin.View() + " " + stCyanBold.Render("Investigating...")
	}
	chatPanel := renderPanel("ASK VIGIL AI", chatRight, m.askVP.View(), w, chatH, !m.askInput.Focused())

	// Input box
	inBorder := colBorder
	if m.askInput.Focused() {
		inBorder = colBorderFocus
	}
	inInnerW := w - 2
	if inInnerW < 10 {
		inInnerW = 10
	}
	inputBox := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(inBorder).
		Padding(0, 1).
		Width(inInnerW).
		Height(1).
		MaxWidth(w).
		MaxHeight(inputH).
		Render(m.askInput.View())

	return lipgloss.JoinVertical(lipgloss.Left, topBar, chatPanel, inputBox)
}
