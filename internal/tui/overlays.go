package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

// --- Confirm Modal ---

func (m Model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "n", "N", "esc", "q":
		ret := m.confirm.returnOverlay
		m.overlay = ret
		m.confirm = confirmState{}
		return m, m.setToast("Action cancelled", false)
	case "y", "Y":
		if m.confirm.blocked {
			return m, nil
		}
		c := m.confirm
		m.overlay = c.returnOverlay
		m.confirm = confirmState{}
		return m.executeConfirmedAction(c)
	}
	return m, nil
}

func (m Model) executeConfirmedAction(c confirmState) (tea.Model, tea.Cmd) {
	if c.kind == confirmRemoveHub {
		if m.hubMgr == nil {
			return m, m.setToast("Hub manager not configured", true)
		}
		return m, m.removeHubCmd(c.id)
	}
	if m.backend == nil {
		return m, m.setToast("No hub connected", true)
	}
	switch c.kind {
	case confirmResolveIncident:
		m.busyLabel = "Executing remediation plan..."
		return m, m.resolveIncidentCmd(c.id)
	case confirmTrustIncident:
		m.busyLabel = "Adding trust rule..."
		return m, m.trustIncidentCmd(c.id)
	case confirmExecuteClean:
		m.busyLabel = "Executing safe disk cleanup..."
		return m, m.resolveCleanupCmd(c.id, c.nodeID)
	case confirmUndoAudit:
		m.busyLabel = "Reverting audit action..."
		return m, m.undoAuditCmd(c.id)
	case confirmQuarantineVuln:
		m.busyLabel = "Quarantining vulnerability..."
		return m, m.quarantineVulnCmd(c.id)
	case confirmAcceptVuln:
		m.busyLabel = "Accepting risk for " + SanitizeTerminalText(c.extra, false) + "..."
		return m, m.acceptVulnCmd(c.id, c.extra)
	case confirmPatchVuln:
		m.busyLabel = "Upgrading package " + SanitizeTerminalText(c.extra, false) + "..."
		return m, m.applyVulnPatchCmd(c.id)
	case confirmKillSwitch:
		m.busyLabel = "Updating AI Kill Switch..."
		return m, m.setKillSwitchCmd(c.boolVal)
	case confirmAutonomousMode:
		m.busyLabel = "Updating Autonomous Mode..."
		return m, m.setAutonomousModeCmd(c.boolVal)
	}
	return m, nil
}

func nextAIMode(cur string) string {
	switch strings.ToLower(strings.TrimSpace(cur)) {
	case core.AIModeEco:
		return core.AIModeBalanced
	case core.AIModeBalanced, "":
		return core.AIModeDeep
	default:
		return core.AIModeEco
	}
}

func (m Model) setAIModeCmd(mode string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		mb, ok := b.(AIModeBackend)
		if !ok {
			return aiModeDoneMsg{gen: gen, err: fmt.Errorf("backend does not support AI mode switching")}
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		applied, err := mb.SetAIMode(rctx, mode)
		return aiModeDoneMsg{gen: gen, mode: applied, err: err}
	}
}

func (m Model) setAutonomousModeCmd(enabled bool) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		autoB, ok := b.(AutonomousModeBackend)
		if !ok {
			return autonomousModeDoneMsg{gen: gen, err: fmt.Errorf("backend does not support Autonomous Mode")}
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := autoB.SetAutonomousMode(rctx, enabled)
		return autonomousModeDoneMsg{gen: gen, enabled: res, err: err}
	}
}

func (m Model) setKillSwitchCmd(paused bool) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		res, err := b.SetKillSwitch(rctx, paused)
		return killSwitchDoneMsg{gen: gen, paused: res, err: err}
	}
}

func (m Model) renderConfirmOverlay(w, h int) string {
	maxW := w - 2
	if maxW < 20 {
		maxW = w
	}
	modalW := clampInt(w-4, min(44, maxW), min(74, maxW))
	padH := 2
	if modalW < 44 {
		padH = 1
	}
	contentW := modalW - 2 - (padH * 2)
	if contentW < 12 {
		contentW = 12
	}

	safeRisk := strings.ToUpper(strings.TrimSpace(SanitizeTerminalText(m.confirm.risk, false)))
	borderCol := colBorderWarn
	icon := "▲"
	switch safeRisk {
	case "CRITICAL", "HIGH", "BLOCKED":
		borderCol = colBorderCrit
		icon = "⚠"
	case "LOW", "SAFE":
		borderCol = colBorderFocus
		icon = "◎"
	}

	safeTitle := truncateDisplay(m.confirm.title, contentW-2)
	titleLine := lipgloss.NewStyle().Foreground(borderCol).Bold(true).Render(icon + " " + safeTitle)
	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW))

	var body []string
	body = append(body, titleLine, divider)
	targetW := contentW - 8
	if targetW < 8 {
		targetW = 8
	}
	body = append(body,
		stDim.Render("Target: ")+stTextBold.Render(truncateDisplay(m.confirm.target, targetW)),
		stDim.Render("Risk:   ")+riskBadge(safeRisk),
	)
	if cleanSummary := strings.TrimSpace(SanitizeTerminalText(m.confirm.summary, true)); cleanSummary != "" {
		if h > 14 {
			body = append(body, "")
		}
		sumLines := strings.Split(wrapText(cleanSummary, contentW), "\n")
		maxSum := clampInt(h-12, 2, 6)
		if len(sumLines) > maxSum {
			sumLines = append(sumLines[:maxSum-1], "…")
		}
		body = append(body, stSoft.Render(strings.Join(sumLines, "\n")))
	}
	if cleanPlan := strings.TrimSpace(SanitizeTerminalText(m.confirm.plan, true)); cleanPlan != "" && h >= 14 {
		maxPlanLines := clampInt(h-16, 2, 10)
		planW := contentW - 4
		if planW < 10 {
			planW = 10
		}
		planLines := strings.Split(wrapText(cleanPlan, planW), "\n")
		if len(planLines) > maxPlanLines {
			planLines = append(planLines[:maxPlanLines-1], "…")
		}
		body = append(body, "", renderInnerBox("PROPOSED PLAN", strings.Join(planLines, "\n"), contentW, borderCol))
	}

	confirmAccent := "emerald"
	if borderCol == colBorderCrit {
		confirmAccent = "red"
	} else if borderCol == colBorderWarn {
		confirmAccent = "amber"
	}
	var buttons string
	if m.confirm.blocked {
		buttons = keyChip("Esc / n", "Close")
	} else {
		buttons = keyChipAccent("y", "Confirm", confirmAccent) + "    " + keyChip("n / Esc", "Cancel")
		if lipgloss.Width(buttons) > contentW {
			buttons = keyChipAccent("y", "Confirm", confirmAccent) + " " + keyChip("n", "Cancel")
		}
	}
	if h > 14 {
		body = append(body, "", divider, buttons)
	} else {
		body = append(body, divider, buttons)
	}

	padV := 1
	if h <= 16 {
		padV = 0
	}
	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderCol).
		Background(colSurface).
		Padding(padV, padH).
		Width(modalW - 2).
		MaxWidth(modalW).
		MaxHeight(clampInt(h-2, 6, h)).
		Render(strings.Join(body, "\n"))

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, card)
}

// --- Hub Switcher & Smart Connect Overlay ---

func (m *Model) openHubModal() {
	m.connectCtrl.Cancel()
	m.connectGen++
	m.overlay = overlayHubs
	m.hubModal.connectErr = ""
	m.hubModal.connectStatus = ""
	m.hubModal.connectLogs = nil
	m.hubModal.connecting = false
	m.hubModal.switching = false
	m.refreshHubLists()

	if len(m.hubModal.hubs) == 0 {
		m.enterSmartConnectMode()
	} else {
		m.hubModal.connectMode = false
		m.hubModal.targetInput.Blur()
		m.hubModal.nameInput.Blur()
	}
}

func (m *Model) refreshHubLists() {
	if m.hubMgr == nil {
		m.hubModal.hubs = nil
		m.hubModal.suggestions = nil
		return
	}
	m.hubModal.hubs = m.hubMgr.ListHubs()
	m.hubModal.suggestions = m.hubMgr.DiscoverSSHHosts()
	if len(m.hubModal.hubs) > 0 {
		m.hubModal.selectedHubIdx = clampInt(m.hubModal.selectedHubIdx, 0, len(m.hubModal.hubs)-1)
		for i, h := range m.hubModal.hubs {
			if h.Active {
				m.hubModal.selectedHubIdx = i
				break
			}
		}
	} else {
		m.hubModal.selectedHubIdx = 0
	}
	if len(m.hubModal.suggestions) > 0 {
		m.hubModal.selectedSuggIdx = clampInt(m.hubModal.selectedSuggIdx, 0, len(m.hubModal.suggestions)-1)
	} else {
		m.hubModal.selectedSuggIdx = 0
	}
}

func (m *Model) enterSmartConnectMode() {
	m.hubModal.connectMode = true
	m.hubModal.connectErr = ""
	m.hubModal.connectStatus = ""
	m.hubModal.connectLogs = nil
	m.hubModal.targetInput.Reset()
	m.hubModal.nameInput.Reset()
	if len(m.hubModal.suggestions) > 0 {
		m.hubModal.focus = connectFocusSuggestions
		m.hubModal.targetInput.Blur()
		m.hubModal.nameInput.Blur()
	} else {
		m.hubModal.focus = connectFocusTarget
		m.hubModal.targetInput.Focus()
		m.hubModal.nameInput.Blur()
	}
}

func (m Model) handleHubModalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	// While pairing or switching, Esc cancels the in-flight operation cleanly.
	if m.hubModal.connecting || m.hubModal.switching {
		if k == "esc" {
			m.connectCtrl.Cancel()
			m.connectGen++
			m.hubModal.connecting = false
			m.hubModal.switching = false
			m.hubModal.connectStatus = ""
			m.hubModal.connectErr = "Connection cancelled"
			if m.backend != nil {
				m.overlay = overlayNone
			}
			return m, m.setToast("Hub connection cancelled", false)
		}
		return m, nil
	}

	if m.hubModal.connectMode {
		return m.handleSmartConnectKey(msg)
	}

	// Hub List Mode
	switch k {
	case "esc":
		if m.backend == nil {
			m.streamCtrl.Cancel()
			m.connectCtrl.Cancel()
			return m, tea.Quit
		}
		m.overlay = overlayNone
		return m, nil
	case "q":
		if m.backend == nil {
			m.streamCtrl.Cancel()
			m.connectCtrl.Cancel()
			return m, tea.Quit
		}
		m.overlay = overlayNone
		return m, nil
	case "up", "k":
		if len(m.hubModal.hubs) > 0 && m.hubModal.selectedHubIdx > 0 {
			m.hubModal.selectedHubIdx--
		}
		return m, nil
	case "down", "j":
		if len(m.hubModal.hubs) > 0 && m.hubModal.selectedHubIdx < len(m.hubModal.hubs)-1 {
			m.hubModal.selectedHubIdx++
		}
		return m, nil
	case "+", "c", "a":
		m.enterSmartConnectMode()
		return m, nil
	case "d":
		if m.hubMgr == nil || len(m.hubModal.hubs) == 0 {
			return m, nil
		}
		hub := m.hubModal.hubs[clampInt(m.hubModal.selectedHubIdx, 0, len(m.hubModal.hubs)-1)]
		m.confirm = confirmState{
			kind:          confirmRemoveHub,
			title:         "Remove Saved Hub Profile",
			target:        fmt.Sprintf("%s (%s)", SanitizeTerminalText(hub.Name, false), SanitizeTerminalText(hub.SSHTarget, false)),
			risk:          "HIGH",
			summary:       "Permanently delete this saved Hub profile, including its pinned SSH host-key fingerprint and any cached access token.",
			id:            hub.Name,
			returnOverlay: overlayHubs,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "enter":
		if m.hubMgr == nil || len(m.hubModal.hubs) == 0 {
			m.enterSmartConnectMode()
			return m, nil
		}
		hub := m.hubModal.hubs[clampInt(m.hubModal.selectedHubIdx, 0, len(m.hubModal.hubs)-1)]
		m.connectGen++
		gen := m.connectGen
		opCtx, opCancel := context.WithCancel(m.ctx)
		m.connectCtrl.Replace(opCancel)
		m.hubModal.switching = true
		m.hubModal.connectErr = ""
		m.hubModal.connectStatus = "Switching to " + SanitizeTerminalText(hub.Name, false) + "..."
		return m, m.switchHubCmd(opCtx, gen, hub.Name)
	}
	return m, nil
}

func isValidTUIProfileName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func (m Model) handleSmartConnectKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	switch k {
	case "esc":
		if len(m.hubModal.hubs) > 0 {
			m.hubModal.connectMode = false
			m.hubModal.targetInput.Blur()
			m.hubModal.nameInput.Blur()
			return m, nil
		}
		if m.backend != nil {
			m.overlay = overlayNone
			m.hubModal.targetInput.Blur()
			m.hubModal.nameInput.Blur()
			return m, nil
		}
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		return m, tea.Quit

	case "tab":
		return m.cycleConnectFocus(1)
	case "shift+tab":
		return m.cycleConnectFocus(-1)

	case "enter":
		var target, name string
		if m.hubModal.focus == connectFocusSuggestions && len(m.hubModal.suggestions) > 0 {
			s := m.hubModal.suggestions[clampInt(m.hubModal.selectedSuggIdx, 0, len(m.hubModal.suggestions)-1)]
			// Preserve ~/.ssh/config alias so ResolveSSHHost retains IdentityFile & ProxyJump,
			// and ONLY auto-fill profile Name from validated ~/.ssh/config aliases (never
			// raw known_hosts aliases like "[2001:db8::1]:2222" which fail IsValidProfileName).
			if s.Source == "ssh_config" && strings.TrimSpace(s.Alias) != "" {
				target = strings.TrimSpace(s.Alias)
				if isValidTUIProfileName(target) {
					name = target
				}
			} else {
				target = strings.TrimSpace(s.Target)
				if target == "" {
					target = strings.TrimSpace(s.Alias)
				}
			}
		} else {
			target = strings.TrimSpace(m.hubModal.targetInput.Value())
			name = strings.TrimSpace(m.hubModal.nameInput.Value())
		}
		if target == "" {
			m.hubModal.connectErr = "Enter an SSH target (e.g. root@10.0.0.10 or ~/.ssh/config alias)"
			return m, nil
		}
		if m.hubMgr == nil {
			m.hubModal.connectErr = "Hub manager not configured"
			return m, nil
		}
		m.connectGen++
		gen := m.connectGen
		opCtx, opCancel := context.WithCancel(m.ctx)
		m.connectCtrl.Replace(opCancel)
		m.hubModal.connecting = true
		m.hubModal.connectErr = ""
		m.hubModal.connectStatus = "Dialing " + SanitizeTerminalText(target, false) + " (SSH key-only)..."
		m.hubModal.connectLogs = []string{m.hubModal.connectStatus}
		return m, m.startConnectNewHubCmd(opCtx, gen, target, name)
	}

	// Route navigation or typing based on current focus inside Smart Connect.
	switch m.hubModal.focus {
	case connectFocusSuggestions:
		switch k {
		case "up", "k":
			if len(m.hubModal.suggestions) > 0 && m.hubModal.selectedSuggIdx > 0 {
				m.hubModal.selectedSuggIdx--
			}
		case "down", "j":
			if len(m.hubModal.suggestions) > 0 && m.hubModal.selectedSuggIdx < len(m.hubModal.suggestions)-1 {
				m.hubModal.selectedSuggIdx++
			}
		case "q":
			if m.backend == nil {
				m.streamCtrl.Cancel()
				m.connectCtrl.Cancel()
				return m, tea.Quit
			}
			m.overlay = overlayNone
		}
		return m, nil

	case connectFocusTarget:
		var cmd tea.Cmd
		m.hubModal.targetInput, cmd = m.hubModal.targetInput.Update(msg)
		return m, cmd

	case connectFocusName:
		var cmd tea.Cmd
		m.hubModal.nameInput, cmd = m.hubModal.nameInput.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m Model) cycleConnectFocus(delta int) (tea.Model, tea.Cmd) {
	order := []connectFocus{connectFocusTarget, connectFocusName}
	if len(m.hubModal.suggestions) > 0 {
		order = []connectFocus{connectFocusSuggestions, connectFocusTarget, connectFocusName}
	}
	cur := 0
	for i, f := range order {
		if f == m.hubModal.focus {
			cur = i
			break
		}
	}
	next := (cur + delta + len(order)) % len(order)
	m.hubModal.focus = order[next]

	m.hubModal.targetInput.Blur()
	m.hubModal.nameInput.Blur()
	switch m.hubModal.focus {
	case connectFocusTarget:
		// Pre-fill selected suggestion if empty (preferring SSH config Alias to keep IdentityFile/ProxyJump).
		if strings.TrimSpace(m.hubModal.targetInput.Value()) == "" && len(m.hubModal.suggestions) > 0 {
			s := m.hubModal.suggestions[clampInt(m.hubModal.selectedSuggIdx, 0, len(m.hubModal.suggestions)-1)]
			prefill := strings.TrimSpace(s.Target)
			if s.Source == "ssh_config" && strings.TrimSpace(s.Alias) != "" {
				prefill = strings.TrimSpace(s.Alias)
			} else if prefill == "" {
				prefill = strings.TrimSpace(s.Alias)
			}
			if prefill != "" {
				m.hubModal.targetInput.SetValue(prefill)
				m.hubModal.targetInput.CursorEnd()
			}
		}
		return m, m.hubModal.targetInput.Focus()
	case connectFocusName:
		return m, m.hubModal.nameInput.Focus()
	}
	return m, nil
}

func (m Model) switchHubCmd(opCtx context.Context, gen int, name string) tea.Cmd {
	hm := m.hubMgr
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(opCtx, 25*time.Second)
		defer cancel()
		b, err := hm.SwitchHub(rctx, name)
		return hubSwitchedMsg{gen: gen, backend: b, name: name, err: err}
	}
}

func (m Model) removeHubCmd(name string) tea.Cmd {
	hm := m.hubMgr
	return func() tea.Msg {
		err := hm.RemoveHub(name)
		return hubRemovedMsg{name: name, err: err}
	}
}

func (m Model) startConnectNewHubCmd(opCtx context.Context, gen int, target, name string) tea.Cmd {
	hm := m.hubMgr
	ch := make(chan connectStep, 16)
	go func() {
		defer close(ch)
		rctx, cancel := context.WithTimeout(opCtx, 45*time.Second)
		defer cancel()
		b, err := hm.ConnectNewHub(rctx, target, name, func(status string) {
			select {
			case ch <- connectStep{status: status}:
			case <-rctx.Done():
			default:
			}
		})
		select {
		case ch <- connectStep{done: true, backend: b, name: name, err: err}:
		case <-rctx.Done():
		}
	}()
	return waitConnectStepCmd(opCtx, gen, ch)
}

func (m Model) renderHubOverlay(w, h int) string {
	maxW := w - 2
	if maxW < 20 {
		maxW = w
	}
	modalW := clampInt(w-4, min(48, maxW), min(78, maxW))
	padH := 2
	if modalW < 46 {
		padH = 1
	}
	contentW := modalW - 2 - (padH * 2)
	if contentW < 12 {
		contentW = 12
	}

	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW))
	var lines []string

	if !m.hubModal.connectMode {
		// Saved Hubs Switcher
		hdr := joinLeftRight(
			stBrandMark.Render("◎")+" "+stTextBold.Render("HUB SWITCHER"),
			stEmerald.Render("ssh-key only"),
			contentW,
		)
		lines = append(lines, hdr, divider)

		if m.hubModal.switching {
			lines = append(lines, "", m.spin.View()+" "+stCyanBold.Render(truncateDisplay(m.hubModal.connectStatus, contentW-3)))
		} else if len(m.hubModal.hubs) == 0 {
			lines = append(lines, "", stMuted.Render("No saved remote hubs yet."))
			lines = append(lines, stDim.Render(truncateDisplay("Press [+] to Smart Connect to a Linux Hub over SSH key.", contentW)))
		} else {
			maxHubs := clampInt(h-14, 2, 10)
			for i, hub := range m.hubModal.hubs {
				if i >= maxHubs {
					lines = append(lines, stDim.Render(fmt.Sprintf("  … +%d more", len(m.hubModal.hubs)-maxHubs)))
					break
				}
				sel := i == m.hubModal.selectedHubIdx
				prefix := "  "
				if sel {
					prefix = stEmeraldBold.Render("▎ ")
				}
				dot := stDim.Render("○")
				if hub.Active {
					dot = stEmerald.Render("●")
				}
				mode := SanitizeTerminalText(hub.TokenMode, false)
				if mode == "" {
					mode = "dynamic"
				}
				nameMax := 20
				targetMax := 26
				if contentW < 46 {
					nameMax = 12
					targetMax = 14
				}
				leftPart := prefix + dot + " " + stTextBold.Render(truncateDisplay(hub.Name, nameMax))
				if contentW >= 40 {
					leftPart += " " + stMuted.Render(truncateDisplay(hub.SSHTarget, targetMax))
				}
				rightPart := ""
				if contentW >= 50 {
					rightPart = stDim.Render("token:" + truncateDisplay(mode, 10))
				}
				row := joinLeftRight(leftPart, rightPart, contentW)
				if sel {
					row = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(row)
				}
				lines = append(lines, row)
			}
		}

		if m.hubModal.connectErr != "" {
			lines = append(lines, "", stRed.Render("✗ "+wrapText(m.hubModal.connectErr, max(contentW-2, 10))))
		}

		escHint := "Close"
		if m.backend == nil {
			escHint = "Quit"
		}
		footer := keyChipAccent("Enter", "Connect", "emerald") + "  " +
			keyChipAccent("+", "Smart Connect", "amber") + "  " +
			keyChip("d", "Remove") + "  " +
			keyChip("Esc", escHint)
		if lipgloss.Width(footer) > contentW {
			footer = keyChipAccent("⏎", "Go", "emerald") + " " +
				keyChipAccent("+", "New", "amber") + " " +
				keyChip("d", "Del") + " " +
				keyChip("Esc", escHint)
		}
		if h > 14 {
			lines = append(lines, "", divider, footer)
		} else {
			lines = append(lines, divider, footer)
		}
	} else {
		// Smart Connect Mode
		hdrRight := ""
		if contentW >= 44 {
			hdrRight = stDim.Render("zero passwords")
		}
		hdr := joinLeftRight(
			stBrandMark.Render("◎")+" "+stTextBold.Render(truncateDisplay("SMART CONNECT · SSH KEY-ONLY", contentW-lipgloss.Width(hdrRight)-3)),
			hdrRight,
			contentW,
		)
		lines = append(lines, hdr, divider)

		if m.hubModal.connecting {
			lines = append(lines, "", m.spin.View()+" "+stCyanBold.Render(truncateDisplay(m.hubModal.connectStatus, contentW-3)), "")
			for _, logLine := range m.hubModal.connectLogs {
				lines = append(lines, "  "+stDim.Render("• "+truncateDisplay(logLine, max(contentW-4, 8))))
			}
		} else {
			// Discovered ~/.ssh/config & known_hosts suggestions
			suggLabel := truncateDisplay("DISCOVERED SSH HOSTS (~/.ssh/config & known_hosts)", contentW)
			suggTitle := stMuted.Bold(true).Render(suggLabel)
			if m.hubModal.focus == connectFocusSuggestions {
				suggTitle = stEmeraldBold.Render("▸ " + truncateDisplay("DISCOVERED SSH HOSTS (~/.ssh/config & known_hosts)", contentW-2))
			}
			lines = append(lines, suggTitle)

			if len(m.hubModal.suggestions) == 0 {
				lines = append(lines, stDim.Render(truncateDisplay("  No SSH config hosts discovered — enter user@host below.", contentW)))
			} else {
				maxSugg := clampInt(h-19, 2, 6)
				for i, s := range m.hubModal.suggestions {
					if i >= maxSugg {
						lines = append(lines, stDim.Render(fmt.Sprintf("  … +%d more hosts", len(m.hubModal.suggestions)-maxSugg)))
						break
					}
					sel := m.hubModal.focus == connectFocusSuggestions && i == m.hubModal.selectedSuggIdx
					prefix := "  "
					if sel {
						prefix = stEmeraldBold.Render("▎ ")
					}
					label := s.Alias
					if label == "" {
						label = s.Target
					}
					rightSrc := ""
					if contentW >= 44 {
						rightSrc = stDim.Render(truncateDisplay(s.Source, 12))
					}
					targetTxt := ""
					if contentW >= 48 && s.Target != "" && s.Target != label {
						targetTxt = " " + stMuted.Render(truncateDisplay(s.Target, 22))
					}
					labelMax := 20
					if contentW < 40 {
						labelMax = contentW - 4
					}
					row := joinLeftRight(prefix+stTextBold.Render(truncateDisplay(label, labelMax))+targetTxt, rightSrc, contentW)
					if sel {
						row = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(row)
					}
					lines = append(lines, row)
				}
			}

			if h > 16 {
				lines = append(lines, "")
			}
			customTitle := stMuted.Bold(true).Render("CUSTOM SSH TARGET")
			if m.hubModal.focus == connectFocusTarget || m.hubModal.focus == connectFocusName {
				customTitle = stEmeraldBold.Render("▸ CUSTOM SSH TARGET")
			}
			lines = append(lines, customTitle)

			tBorder := colBorder
			if m.hubModal.focus == connectFocusTarget {
				tBorder = colBorderFocus
			}
			nBorder := colBorder
			if m.hubModal.focus == connectFocusName {
				nBorder = colBorderFocus
			}
			boxW := contentW - 2
			if boxW < 10 {
				boxW = 10
			}
			lines = append(lines,
				lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(tBorder).Padding(0, 1).Width(boxW).MaxWidth(contentW).Render(m.hubModal.targetInput.View()),
				lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(nBorder).Padding(0, 1).Width(boxW).MaxWidth(contentW).Render(m.hubModal.nameInput.View()),
			)
		}

		if m.hubModal.connectErr != "" {
			lines = append(lines, stRed.Render("✗ "+wrapText(m.hubModal.connectErr, max(contentW-2, 10))))
		}

		backLabel := "Back"
		if len(m.hubModal.hubs) == 0 && m.backend == nil {
			backLabel = "Quit"
		}
		footer := keyChipAccent("Enter", "Pair & Connect", "emerald") + "  " +
			keyChip("Tab", "Switch Field") + "  " +
			keyChip("Esc", backLabel)
		if lipgloss.Width(footer) > contentW {
			footer = keyChipAccent("⏎", "Pair", "emerald") + " " +
				keyChip("Tab", "Next") + " " +
				keyChip("Esc", backLabel)
		}
		lines = append(lines, divider, footer)
	}

	padV := 1
	if h <= 16 {
		padV = 0
	}
	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorderFocus).
		Background(colSurface).
		Padding(padV, padH).
		Width(modalW - 2).
		MaxWidth(modalW).
		MaxHeight(clampInt(h-2, 8, h)).
		Render(strings.Join(lines, "\n"))

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, card)
}

// --- Help Modal ---

func (m Model) renderHelpOverlay(w, h int) string {
	maxW := w - 2
	if maxW < 20 {
		maxW = w
	}
	modalW := clampInt(w-4, min(48, maxW), min(96, maxW))
	padH := 2
	if modalW < 46 {
		padH = 1
	}
	contentW := modalW - 2 - (padH * 2)
	if contentW < 12 {
		contentW = 12
	}

	hdrRight := ""
	if contentW >= 44 {
		hdrRight = stDim.Render("Esc / ? to close")
	}
	hdr := joinLeftRight(
		stBrandMark.Render("◎")+" "+stTextBold.Render(truncateDisplay("VIGIL TUI · KEYBOARD SHORTCUTS", contentW-lipgloss.Width(hdrRight)-3)),
		hdrRight,
		contentW,
	)
	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW))

	twoCol := contentW >= 68
	colW := contentW
	if twoCol {
		colW = (contentW - 2) / 2
	}
	keyW := 8
	descW := colW - keyW - 4
	if descW < 10 {
		descW = 10
	}
	row := func(key, desc string) string {
		return stKeyCap.Render(" "+padRight(key, keyW)+" ") + " " + stSoft.Render(truncateDisplay(desc, descW))
	}

	colA := strings.Join([]string{
		stEmeraldBold.Render("GLOBAL"),
		row("1 - 6", "Switch tabs (Overview..Cron)"),
		row("Tab / ]", "Next / previous tab"),
		row("↑ / ↓", "Move selection (j / k)"),
		row("/", "Ask LLM about selected node"),
		row("H", "Hub Switcher & Smart Connect"),
		row("A", "Toggle Autonomous Sentinel Mode"),
		row("M", "Cycle AI mode (eco/bal/deep)"),
		row("P", "Toggle LLM Kill Switch"),
		row("R", "Refresh fleet telemetry"),
		row("?", "Toggle Help overlay"),
		row("q / Q", "Quit (Q on Vulns tab)"),
		"",
		stEmeraldBold.Render("[1] OVERVIEW"),
		row("s / c", "Node scan / Smart Clean"),
		row("h / ⏎", "Threat Hunt / Node alerts"),
		"",
		stAmberBold.Render("[6] CRON & TIMERS"),
		row("f / n", "All/Suspicious / Node"),
		row("PgUp/r", "Scroll detail / Refresh"),
	}, "\n")

	colB := strings.Join([]string{
		stCyanBold.Render("[2] INCIDENTS & AUDIT"),
		row("⏎ / a", "Approve & Resolve (confirm)"),
		row("g", "Analyze incident with LLM"),
		row("m / T", "Mute / Add Trust rule"),
		row("t / u", "Agent Trace / Undo audit"),
		row("f / n", "Filter cycle / Node"),
		row("PgUp/Dn", "Scroll dossier (J / K)"),
		"",
		stAmberBold.Render("[3] VULNS & [4] CLEANUP"),
		row("k / n", "KEV+Exposed / Node filter"),
		row("f", "Fix/Patch pkg (dry-run + AI)"),
		row("S", "Rescan OSV + CISA KEV"),
		row("q / x", "Quarantine / Accept risk"),
		row("r / ⏎", "Analyze disk / Execute plan"),
		"",
		stViolet.Bold(true).Render("[5] ASK"),
		row("⏎ / Esc", "Send / Unfocus input"),
		row("Tab", "Unfocus & switch tab"),
		row("d/t/k", "Quick prompts / ^N Node"),
	}, "\n")

	var body string
	if twoCol {
		left := lipgloss.NewStyle().Width(colW).Render(colA)
		right := lipgloss.NewStyle().Width(contentW - colW - 2).Render(colB)
		body = lipgloss.JoinHorizontal(lipgloss.Top, left, "  ", right)
	} else {
		body = colA + "\n\n" + colB
	}

	padV := 1
	if h <= 24 {
		padV = 0
	}
	full := strings.Join([]string{
		hdr,
		divider,
		body,
		divider,
		stDim.Render(truncateDisplay("All mutating remediations require explicit [y] Confirm Modal approval.", contentW)),
	}, "\n")

	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colBorderCyan).
		Background(colSurface).
		Padding(padV, padH).
		Width(modalW - 2).
		MaxWidth(modalW).
		MaxHeight(clampInt(h-2, 8, h)).
		Render(full)

	return lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, card)
}
