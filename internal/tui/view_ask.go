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
	case "tab":
		m.askInput.Blur()
		return m.switchTab((m.tab + 1) % tabCount)
	case "shift+tab":
		m.askInput.Blur()
		return m.switchTab((m.tab + tabCount - 1) % tabCount)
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
		if m.askWaiting {
			return m, m.setToast("Waiting for previous LLM reply...", false)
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
	case "d":
		return m.submitAskPrompt(askQuickPrompts[0].Prompt)
	case "t":
		return m.submitAskPrompt(askQuickPrompts[1].Prompt)
	case "k":
		return m.submitAskPrompt(askQuickPrompts[2].Prompt)
	case "up":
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
		return m, m.setToast("Waiting for previous LLM reply...", false)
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

	model := m.llmModelName()
	prov := m.llmProviderName()
	responderLabel := "vigil LLM wrapper"
	if model != "" {
		responderLabel = model + " via vigil"
	}

	if len(m.askMessages) == 0 && !m.askWaiting {
		heading := "LLM Wrapper via vigil (unconfigured)"
		if model != "" && prov != "" {
			heading = fmt.Sprintf("%s (%s) via vigil", model, prov)
		} else if model != "" {
			heading = fmt.Sprintf("%s via vigil", model)
		}
		intro := wrapText("Ask questions about your fleet in English or Russian — vigil gathers read-only live telemetry, logs, ports, services, and CVEs on the target node for your configured LLM.", w)
		qpLine := "  " +
			stKeyCapEmerald.Render("[d]") + " " + stSoft.Render("Disk check") + "  " +
			stKeyCapAmber.Render("[t]") + " " + stSoft.Render("24h Threats") + "  " +
			stKeyCapRed.Render("[k]") + " " + stSoft.Render("Priority KEV patches")
		tip := wrapText("Tip: Press [1-6] or [Tab] to switch tabs, [Ctrl+N] to cycle target node, [i] or [Enter] to type, [Esc] to unfocus.", w)

		welcome := stBrandMark.Render("◎") + " " + stTextBold.Render(truncateDisplay(heading, max(w-2, 8))) + "\n\n" +
			stMuted.Render(intro) + "\n\n" +
			stSoft.Render("Quick prompts (when input is unfocused):") + "\n" +
			qpLine + "\n\n" +
			stDim.Render(tip)
		m.askVP.SetContent(welcome)
		m.askVP.GotoTop()
		return
	}

	contentW := w - 2
	if contentW < 12 {
		contentW = 12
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
			body := stText.Render(wrapText(turn.Text, contentW))
			blocks = append(blocks, hdr+"\n"+indentLines(body, "  "))
		} else {
			if turn.IsErr {
				hdr := stRedBold.Render("◎ "+truncateDisplay(responderLabel, max(w-18, 12))+" (error)") + " " + stDim.Render("· "+ts)
				body := stRed.Render(wrapText(turn.Text, contentW))
				blocks = append(blocks, hdr+"\n"+indentLines(body, "  "))
			} else {
				hdr := stCyanBold.Render("◎ "+truncateDisplay(responderLabel, max(w-20, 12))) + " " + stDim.Render("· "+nodeLabel+" · "+ts)
				body := renderMarkdown(turn.Text, contentW)
				blocks = append(blocks, hdr+"\n"+indentLines(body, "  "))
			}
		}
	}

	if m.askWaiting {
		target := m.nodeNameByID(m.askNodeID)
		if m.askNodeID == "" {
			target = "fleet"
		}
		blocks = append(blocks, stCyan.Render("◎ querying "+truncateDisplay(responderLabel, 28)+" on "+target+"..."))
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

func (m Model) renderAsk(w, h int) string {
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
	var modeChip string
	if m.askInput.Focused() {
		if w >= 72 {
			modeChip = stEmeraldBold.Render("INPUT") + " " + stDim.Render("([Tab] switch tab · [Esc] unfocus)")
		} else {
			modeChip = stEmeraldBold.Render("INPUT")
		}
	} else {
		if w >= 76 {
			modeChip = stMuted.Render("NAV") + " " + stDim.Render("([i/Enter] type · [1-6] tabs)")
		} else {
			modeChip = stMuted.Render("NAV")
		}
	}
	if lipgloss.Width(targetChip)+lipgloss.Width(modeChip)+1 > w {
		targetChip = stCyanBold.Render("Target: " + truncateDisplay(targetName, max(w-lipgloss.Width(modeChip)-10, 6)))
	}
	topLine1 := joinLeftRight(targetChip, modeChip, w)

	var qpChips []string
	for _, qp := range askQuickPrompts {
		if m.askInput.Focused() {
			qpChips = append(qpChips, stDim.Render("["+qp.Key+"] "+qp.Label))
		} else {
			var capStyle lipgloss.Style
			switch qp.Key {
			case "d":
				capStyle = stKeyCapEmerald
			case "t":
				capStyle = stKeyCapAmber
			case "k":
				capStyle = stKeyCapRed
			default:
				capStyle = stKeyCap
			}
			qpChips = append(qpChips, capStyle.Render("["+qp.Key+"]")+" "+stSoft.Render(qp.Label))
		}
	}
	topLine2 := stDim.Render("Quick: ") + strings.Join(qpChips, "  ")
	if lipgloss.Width(topLine2) > w {
		compact := "Quick: [d] Disk  [t] Threats  [k] KEV"
		topLine2 = stDim.Render(truncateDisplay(compact, w))
	}
	topBar := lipgloss.JoinVertical(lipgloss.Left, topLine1, topLine2)

	// Chat panel with honest LLM wrapper branding
	chatRight := stDim.Render(fmt.Sprintf("%d turns · %3.0f%%", len(m.askMessages), m.askVP.ScrollPercent()*100))
	if m.askWaiting {
		chatRight = m.spin.View() + " " + stCyanBold.Render("Investigating...")
	}
	chatPanel := renderPanel(m.askPanelTitle(), chatRight, m.askVP.View(), w, chatH, !m.askInput.Focused())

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
