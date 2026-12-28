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

func (m Model) handleOverviewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	ns := m.nodes()
	if len(ns) > 0 {
		m.selectedNodeIdx = clampInt(m.selectedNodeIdx, 0, len(ns)-1)
	} else {
		m.selectedNodeIdx = 0
	}
	switch msg.String() {
	case "up", "k":
		if len(ns) > 0 && m.selectedNodeIdx > 0 {
			m.selectedNodeIdx--
			if sel, ok := m.selectedNode(); ok {
				m.cleanNodeID = sel.ID
				return m, m.fetchNodeContextCmd(sel.ID)
			}
		}
	case "down", "j":
		if len(ns) > 0 && m.selectedNodeIdx < len(ns)-1 {
			m.selectedNodeIdx++
			if sel, ok := m.selectedNode(); ok {
				m.cleanNodeID = sel.ID
				return m, m.fetchNodeContextCmd(sel.ID)
			}
		}
	case "enter":
		if sel, ok := m.selectedNode(); ok {
			m.incidentFilterNode = sel.ID
			m.selectedIncidentIdx = 0
			m.activeIncidentID = ""
			return m.switchTab(TabIncidents)
		}
	case "r":
		if m.backend != nil {
			cmds := []tea.Cmd{
				m.setToast("Syncing fleet telemetry...", false),
				m.fetchOverviewCmd(),
				m.fetchCronJobsCmd(""),
			}
			if sel, ok := m.selectedNode(); ok {
				cmds = append(cmds, m.fetchNodeContextCmd(sel.ID))
			}
			return m, tea.Batch(cmds...)
		}
	case "s":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedNode()
		if !ok {
			return m, m.setToast("No node selected", true)
		}
		safeName := SanitizeTerminalText(sel.Name, false)
		m.busyLabel = "Scanning " + safeName + "..."
		return m, m.triggerScanCmd(sel.ID, safeName)
	case "c":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedNode()
		if !ok {
			return m, m.setToast("No node selected", true)
		}
		m.cleanNodeID = sel.ID
		m.tab = TabCleanup
		m.cleanRunning = true
		m.busyLabel = "Analyzing disk on " + SanitizeTerminalText(sel.Name, false) + "..."
		return m, m.triggerCleanCmd(sel.ID)
	case "h":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedNode()
		if !ok {
			return m, m.setToast("No node selected", true)
		}
		m.busyLabel = "Threat hunting on " + SanitizeTerminalText(sel.Name, false) + "..."
		return m, m.triggerHuntCmd(sel.ID)
	}
	return m, nil
}

func (m Model) triggerScanCmd(nodeID, nodeName string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		err := b.TriggerScan(rctx, nodeID)
		if err != nil {
			return actionDoneMsg{gen: gen, toast: "Scan failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:              gen,
			toast:            "Scan triggered on " + nodeName,
			refreshOverview:  true,
			refreshIncidents: true,
			refreshVulns:     true,
			refreshCron:      true,
		}
	}
}

func (m Model) triggerHuntCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 95*time.Second)
		defer cancel()
		inc, err := b.TriggerHunt(rctx, nodeID)
		return huntDoneMsg{gen: gen, nodeID: nodeID, inc: inc, err: err}
	}
}

func (m Model) renderOverview(w, h int) string {
	if m.isWide() {
		leftW := (w * 52) / 100
		rightW := w - leftW
		left := m.renderFleetListPanel(leftW, h)
		right := m.renderNodeInspectorPanel(rightW, h)
		return lipgloss.JoinHorizontal(lipgloss.Top, left, right)
	}
	// Compact stacked layout for 80 <= w < 104
	topH := (h * 45) / 100
	if topH < 7 {
		topH = 7
	}
	botH := h - topH
	if botH < 7 {
		botH = 7
	}
	top := m.renderFleetListPanel(w, topH)
	bot := m.renderNodeInspectorPanel(w, botH)
	return lipgloss.JoinVertical(lipgloss.Left, top, bot)
}

func (m Model) renderFleetListPanel(outerW, outerH int) string {
	ns := m.nodes()
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	online := 0
	for _, n := range ns {
		if n.Status == core.NodeStatusOnline {
			online++
		}
	}
	rightMeta := stDim.Render(fmt.Sprintf("%d/%d online", online, len(ns)))
	if len(ns) > 0 && online == len(ns) {
		rightMeta = stEmerald.Render(fmt.Sprintf("%d/%d online", online, len(ns)))
	} else if len(ns) > 0 && online < len(ns) {
		rightMeta = stAmber.Render(fmt.Sprintf("%d/%d online", online, len(ns)))
	}
	if model := m.llmModelName(); model != "" && outerW >= 58 {
		maxModelW := min(22, contentW-lipgloss.Width(rightMeta)-22)
		if maxModelW >= 8 {
			rightMeta = stDim.Render("LLM:"+truncateDisplay(model, maxModelW)) + " " + stFaint.Render("·") + " " + rightMeta
		}
	}

	if m.backend == nil {
		empty := stMuted.Render("No Vigil Hub connected.\n\n") +
			stDim.Render("Press ") + stKeyCapEmerald.Render(" H ") + stDim.Render(" to open Hub Switcher & SSH Smart Connect.")
		return renderPanel("FLEET NODES", stDim.Render("disconnected"), empty, outerW, outerH, true)
	}
	if m.loadingOverview && len(ns) == 0 {
		loading := m.spin.View() + " " + stMuted.Render("Fetching fleet telemetry from Hub...")
		return renderPanel("FLEET NODES", stDim.Render("syncing"), loading, outerW, outerH, true)
	}
	if len(ns) == 0 {
		empty := stMuted.Render("No nodes registered on this Hub yet.\n") +
			stDim.Render("Enroll nodes with `vigil setup` or press [r] to refresh.")
		return renderPanel("FLEET NODES", rightMeta, empty, outerW, outerH, true)
	}

	// Each node card uses 2 lines (name+status+badges, then CPU/MEM/DSK bars) + optional 1 blank line if roomy.
	linesPerNode := 2
	if bodyH >= len(ns)*3 && bodyH >= 12 {
		linesPerNode = 3
	}
	maxVisible := bodyH / linesPerNode
	if maxVisible < 1 {
		maxVisible = 1
	}
	startIdx := 0
	if m.selectedNodeIdx >= maxVisible {
		startIdx = m.selectedNodeIdx - maxVisible + 1
	}
	endIdx := startIdx + maxVisible
	if endIdx > len(ns) {
		endIdx = len(ns)
	}

	// Calculate bar width based on available pane width.
	// Format: "  CPU ██████░░  42%  MEM ████░░░░  55%  DSK ███████░  81%"
	barW := 8
	if contentW < 56 {
		barW = 5
	} else if contentW >= 68 {
		barW = 10
	}

	var rows []string
	for i := startIdx; i < endIdx; i++ {
		n := ns[i]
		selected := i == m.selectedNodeIdx

		prefix := "  "
		nameStyle := stSoft.Bold(true)
		if selected {
			prefix = stEmeraldBold.Render("▎ ")
			nameStyle = stTextBold
		}

		// Right-side alert & uptime badges on Line 1.
		var badges []string
		if n.OpenCrit > 0 {
			badges = append(badges, stRedBold.Render(fmt.Sprintf("%d CRIT", n.OpenCrit)))
		} else if n.OpenIncidents > 0 {
			badges = append(badges, stAmber.Render(fmt.Sprintf("%d alert", n.OpenIncidents)))
		}
		if n.OpenKEV > 0 {
			badges = append(badges, kevBadge())
		}
		if n.UptimeSec > 0 {
			badges = append(badges, stDim.Render("up "+formatUptime(n.UptimeSec)))
		}
		rightInfo := strings.Join(badges, " ")
		if rightInfo == "" {
			rightInfo = stEmerald.Render("healthy")
		}

		nameMaxW := contentW - lipgloss.Width(rightInfo) - 6
		if nameMaxW < 10 {
			nameMaxW = 10
		}
		displayName := n.Name
		if displayName == "" {
			displayName = n.ID
		}
		leftInfo := prefix + statusDot(n.Status) + " " + nameStyle.Render(truncateDisplay(displayName, nameMaxW))
		line1 := joinLeftRight(leftInfo, rightInfo, contentW)

		// Line 2: CPU / MEM / DSK bars
		metricsLine := "  " +
			stDim.Render("CPU ") + renderProgressBar(n.CPUPct, barW) + "  " +
			stDim.Render("MEM ") + renderProgressBar(n.MemUsedPct, barW) + "  " +
			stDim.Render("DSK ") + renderProgressBar(n.DiskPct, barW)

		if selected {
			line1 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(line1)
			metricsLine = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(metricsLine)
		}

		rows = append(rows, line1, metricsLine)
		if linesPerNode == 3 && i < endIdx-1 {
			rows = append(rows, "")
		}
	}

	if len(ns) > maxVisible {
		rightMeta = stDim.Render(fmt.Sprintf("%d/%d · %d-%d/%d", online, len(ns), startIdx+1, endIdx, len(ns)))
	}

	return renderPanel("FLEET NODES", rightMeta, strings.Join(rows, "\n"), outerW, outerH, true)
}

func (m Model) renderNodeInspectorPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	sel, ok := m.selectedNode()
	if !ok {
		return renderPanel("NODE INSPECTOR", stDim.Render("none"), stDim.Render("Select a node to inspect live telemetry, ports, services, and actions."), outerW, outerH, false)
	}

	displayName := SanitizeTerminalText(sel.Name, false)
	if displayName == "" {
		displayName = SanitizeTerminalText(sel.ID, false)
	}
	rightMeta := statusDot(sel.Status) + " " + stTextBold.Render(truncateDisplay(displayName, 22)) + " " + stDim.Render(truncateDisplay(sel.Status, 14))

	barW := 14
	if contentW < 52 {
		barW = 8
	} else if contentW >= 66 {
		barW = 18
	}

	var lines []string

	// Section 1: Telemetry & PSI Pressure
	psiCPU := lipgloss.NewStyle().Foreground(psiColor(sel.PSICPUSome10)).Render(fmt.Sprintf("PSI %.1f%%", sel.PSICPUSome10))
	psiMem := lipgloss.NewStyle().Foreground(psiColor(sel.PSIMemSome10)).Render(fmt.Sprintf("PSI %.1f%%", sel.PSIMemSome10))
	psiIO := lipgloss.NewStyle().Foreground(psiColor(sel.PSIIOFull10)).Render(fmt.Sprintf("IO %.1f%%", sel.PSIIOFull10))

	lines = append(lines,
		joinLeftRight(
			stDim.Render("CPU  ")+renderProgressBar(sel.CPUPct, barW),
			stMuted.Render(fmt.Sprintf("Load1 %.2f", sel.Load1))+" "+stFaint.Render("·")+" "+psiCPU,
			contentW,
		),
		joinLeftRight(
			stDim.Render("MEM  ")+renderProgressBar(sel.MemUsedPct, barW),
			stMuted.Render(fmt.Sprintf("%s free / %s", formatMB(sel.MemAvailMB), formatMB(sel.MemTotalMB)))+" "+stFaint.Render("·")+" "+psiMem,
			contentW,
		),
		joinLeftRight(
			stDim.Render("DISK ")+renderProgressBar(sel.DiskPct, barW),
			stMuted.Render(formatMB(sel.DiskFreeMB)+" free")+" "+stFaint.Render("·")+" "+psiIO,
			contentW,
		),
	)

	// Section 2: Network Exposure & Services Summary
	ports := m.portsByNode[sel.ID]
	svcs := m.servicesByNode[sel.ID]

	pubPorts := make([]core.PortExposure, 0)
	proxyWarnings := 0
	for _, p := range ports {
		if p.Public {
			pubPorts = append(pubPorts, p)
		}
		if p.OpenProxy || p.LoopbackSSRF {
			proxyWarnings++
		}
	}

	activeSvcs, failedSvcs := 0, 0
	var failedNames []string
	for _, s := range svcs {
		if s.Active && s.Healthy {
			activeSvcs++
		} else if !s.Active || strings.EqualFold(s.State, "failed") || !s.Healthy {
			failedSvcs++
			if len(failedNames) < 2 {
				failedNames = append(failedNames, SanitizeTerminalText(s.Name, false))
			}
		}
	}

	if bodyH >= 9 {
		lines = append(lines, "")
		lines = append(lines, stMuted.Bold(true).Render("EXPOSURE & SERVICES"))
	}

	portSummary := fmt.Sprintf("%d public / %d listening", len(pubPorts), len(ports))
	if len(ports) == 0 {
		portSummary = "no listening sockets reported"
	}
	if proxyWarnings > 0 {
		portSummary += "  " + stRedBold.Render(fmt.Sprintf("▲ %d proxy/SSRF", proxyWarnings))
	}
	lines = append(lines, stDim.Render("Ports    ")+stSoft.Render(portSummary))

	if len(pubPorts) > 0 && bodyH >= 12 {
		avail := contentW - 9
		if avail < 12 {
			avail = 12
		}
		var chips []string
		used := 0
		for i, p := range pubPorts {
			proc := p.ProcessName
			if proc == "" {
				proc = p.Service
			}
			tag := fmt.Sprintf(":%d/%s", p.Port, truncateDisplay(p.Proto, 8))
			if proc != "" {
				tag += " " + truncateDisplay(proc, 12)
			}
			var rendered string
			if p.OpenProxy || p.LoopbackSSRF {
				rendered = stRed.Render(tag)
			} else {
				rendered = stCyan.Render(tag)
			}
			rw := lipgloss.Width(rendered)
			sepW := 0
			if len(chips) > 0 {
				sepW = 2
			}
			if i >= 4 || (len(chips) > 0 && used+sepW+rw+6 > avail) {
				rem := len(pubPorts) - i
				if rem > 0 {
					chips = append(chips, stDim.Render(fmt.Sprintf("+%d", rem)))
				}
				break
			}
			chips = append(chips, rendered)
			used += sepW + rw
		}
		lines = append(lines, "         "+strings.Join(chips, "  "))
	}

	svcSummary := stEmerald.Render(fmt.Sprintf("%d active", activeSvcs))
	if failedSvcs > 0 {
		svcSummary += stFaint.Render(" · ") + stRedBold.Render(fmt.Sprintf("%d failed", failedSvcs))
		if len(failedNames) > 0 {
			fnBudget := contentW - 28
			if fnBudget >= 10 {
				svcSummary += stDim.Render(" (" + truncateDisplay(strings.Join(failedNames, ", "), fnBudget) + ")")
			}
		}
	} else if len(svcs) == 0 {
		svcSummary = stDim.Render("no services reported")
	} else {
		svcSummary += stDim.Render(" · 0 failed")
	}
	lines = append(lines, stDim.Render("Services ")+svcSummary)

	cronTotal, cronSusp := m.cronCountsForNode(sel.ID)
	var cronSummary string
	switch {
	case m.cronUnsupported:
		cronSummary = stDim.Render("unavailable (upgrade Hub)")
	case cronSusp > 0:
		cronSummary = stSoft.Render(fmt.Sprintf("%d jobs ", cronTotal)) + stRedBold.Render(fmt.Sprintf("(%d suspicious)", cronSusp))
	case cronTotal == 0:
		cronSummary = stDim.Render("0 jobs")
	default:
		cronSummary = stSoft.Render(fmt.Sprintf("%d jobs", cronTotal))
	}
	lines = append(lines, stDim.Render("Cron: ")+cronSummary)

	// Section 3: Open Alerts on this node
	nodeIncs := m.openIncidentsForNode(sel.ID)
	if bodyH >= 11 {
		lines = append(lines, "")
		alertHeader := stMuted.Bold(true).Render("OPEN ALERTS ON NODE")
		if len(nodeIncs) > 0 {
			alertHeader = joinLeftRight(alertHeader, stDim.Render("[Enter] open queue"), contentW)
		}
		lines = append(lines, alertHeader)

		if len(nodeIncs) == 0 {
			lines = append(lines, stEmerald.Render(truncateDisplay("✓ No open incidents on "+displayName, contentW)))
		} else {
			maxAlerts := bodyH - len(lines) - 3
			if maxAlerts < 1 {
				maxAlerts = 1
			}
			if maxAlerts > 4 {
				maxAlerts = 4
			}
			for i := 0; i < len(nodeIncs) && i < maxAlerts; i++ {
				inc := nodeIncs[i]
				age := formatAge(inc.CreatedAt, m.now())
				titleW := contentW - 14 - lipgloss.Width(age)
				if titleW < 10 {
					titleW = 10
				}
				row := joinLeftRight(
					priorityShort(inc)+" "+stSoft.Render(truncateDisplay(humanizeIncidentTitle(inc), titleW)),
					stDim.Render(age),
					contentW,
				)
				lines = append(lines, row)
			}
		}
	}

	// Reserve bottom 2 lines for clean Action Bar inside the Inspector pane.
	actionBar := keyChipAccent("s", "Scan", "emerald") + "  " +
		keyChipAccent("c", "Smart Clean", "amber") + "  " +
		keyChip("h", "Threat Hunt") + "  " +
		keyChip("/", "Ask")
	if lipgloss.Width(actionBar) > contentW {
		actionBar = keyChipAccent("s", "Scan", "emerald") + " " +
			keyChipAccent("c", "Clean", "amber") + " " +
			keyChip("h", "Hunt") + " " +
			keyChip("/", "Ask")
	}

	maxContentLines := bodyH - 2
	if maxContentLines < 1 {
		maxContentLines = 1
	}
	if len(lines) > maxContentLines {
		lines = lines[:maxContentLines]
	}
	for len(lines) < maxContentLines {
		lines = append(lines, "")
	}
	lines = append(lines, lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW)))
	lines = append(lines, actionBar)

	return renderPanel("NODE INSPECTOR", rightMeta, strings.Join(lines, "\n"), outerW, outerH, false)
}

func (m Model) openIncidentsForNode(nodeID string) []core.Incident {
	src := m.incidents
	if m.overviewIncidentsLoaded {
		src = m.overviewIncidents
	}
	var out []core.Incident
	for _, inc := range src {
		if inc.NodeID != nodeID {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(inc.Status))
		if (status == core.IncidentStatusOpen || status == core.IncidentStatusResolving) && inc.Verdict != core.VerdictBenignNoise {
			out = append(out, inc)
		}
	}
	return out
}
