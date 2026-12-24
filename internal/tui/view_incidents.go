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

func (m Model) filteredIncidents() []core.Incident {
	out := make([]core.Incident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		if m.incidentFilterStatus != "" && inc.Status != m.incidentFilterStatus {
			if !(m.incidentFilterStatus == core.IncidentStatusOpen && inc.Status == core.IncidentStatusResolving) {
				continue
			}
		}
		if m.incidentFilterNode != "" && inc.NodeID != m.incidentFilterNode {
			continue
		}
		out = append(out, inc)
	}
	return out
}

func (m Model) selectedIncident() (core.Incident, bool) {
	items := m.filteredIncidents()
	if len(items) == 0 {
		return core.Incident{}, false
	}
	idx := clampInt(m.selectedIncidentIdx, 0, len(items)-1)
	return items[idx], true
}

func (m Model) handleIncidentsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	items := m.filteredIncidents()
	if len(items) > 0 {
		m.selectedIncidentIdx = clampInt(m.selectedIncidentIdx, 0, len(items)-1)
	} else {
		m.selectedIncidentIdx = 0
	}
	switch msg.String() {
	case "up", "k":
		if len(items) > 0 && m.selectedIncidentIdx > 0 {
			m.selectedIncidentIdx--
			sel := items[m.selectedIncidentIdx]
			m.activeIncidentID = sel.ID
			m.syncIncidentViewport(true)
			return m, m.fetchIncidentDetailCmd(sel.ID)
		}
	case "down", "j":
		if len(items) > 0 && m.selectedIncidentIdx < len(items)-1 {
			m.selectedIncidentIdx++
			sel := items[m.selectedIncidentIdx]
			m.activeIncidentID = sel.ID
			m.syncIncidentViewport(true)
			return m, m.fetchIncidentDetailCmd(sel.ID)
		}
	case "pgup", "ctrl+u", "K":
		m.incidentVP.HalfPageUp()
		return m, nil
	case "pgdown", "ctrl+d", "J":
		m.incidentVP.HalfPageDown()
		return m, nil
	case "f":
		if m.incidentFilterStatus == core.IncidentStatusOpen {
			m.incidentFilterStatus = ""
		} else {
			m.incidentFilterStatus = core.IncidentStatusOpen
		}
		m.selectedIncidentIdx = 0
		m.syncIncidentViewport(true)
		return m, m.fetchIncidentsCmd()
	case "n":
		m.incidentFilterNode = m.nextNodeFilter(m.incidentFilterNode)
		m.selectedIncidentIdx = 0
		m.syncIncidentViewport(true)
		return m, m.fetchIncidentsCmd()
	case "t":
		m.showTrace = !m.showTrace
		m.syncIncidentViewport(false)
		if m.showTrace {
			if sel, ok := m.selectedIncident(); ok {
				return m, m.fetchIncidentDetailCmd(sel.ID)
			}
		}
		return m, nil
	case "enter", "a":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedIncident()
		if !ok {
			return m, m.setToast("No incident selected", true)
		}
		if detail, exists := m.incidentDetails[sel.ID]; exists && detail != nil {
			sel = detail.Incident
		}
		if !sel.CanResolve {
			return m, m.setToast("Incident has no executable remediation plan", true)
		}
		plan := strings.TrimSpace(sel.ProposedPlan)
		if plan == "" {
			plan = "Execute recommended action (" + SanitizeTerminalText(string(sel.RecommendedAction), false) + ") with automatic rollback snapshot."
		}
		m.confirm = confirmState{
			kind:    confirmResolveIncident,
			title:   "Approve & Resolve Incident",
			target:  fmt.Sprintf("%s (%s)", SanitizeTerminalText(sel.Title, false), m.nodeNameByID(sel.NodeID)),
			risk:    strings.ToUpper(strings.TrimSpace(SanitizeTerminalText(sel.RiskLevel, false))),
			summary: sel.Summary,
			plan:    plan,
			id:      sel.ID,
			nodeID:  sel.NodeID,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "m":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedIncident()
		if !ok {
			return m, m.setToast("No incident selected", true)
		}
		m.busyLabel = "Muting incident..."
		return m, m.muteIncidentCmd(sel.ID)
	case "T":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		sel, ok := m.selectedIncident()
		if !ok {
			return m, m.setToast("No incident selected", true)
		}
		m.confirm = confirmState{
			kind:    confirmTrustIncident,
			title:   "Trust & Suppress Incident",
			target:  fmt.Sprintf("%s (%s)", SanitizeTerminalText(sel.Title, false), m.nodeNameByID(sel.NodeID)),
			risk:    "MEDIUM",
			summary: "Create a persistent trust rule for this behavior and close the incident as ignored. Future matching events will be suppressed.",
			plan:    fmt.Sprintf("Add trust rule derived from incident %s (%s) on %s.", SanitizeTerminalText(sel.ID, false), SanitizeTerminalText(sel.Source, false), m.nodeNameByID(sel.NodeID)),
			id:      sel.ID,
			nodeID:  sel.NodeID,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "u":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		prefInc, prefNode := "", ""
		if sel, ok := m.selectedIncident(); ok {
			prefInc = sel.ID
			prefNode = sel.NodeID
		}
		act, ok := m.latestUndoableAction(prefInc, prefNode)
		if !ok {
			return m, m.setToast("No reversible audit action available to undo", true)
		}
		m.confirm = confirmState{
			kind:    confirmUndoAudit,
			title:   "Undo Remediation Action",
			target:  fmt.Sprintf("%s → %s (%s)", act.ActionType, act.Target, m.nodeNameByID(act.NodeID)),
			risk:    "MEDIUM",
			summary: fmt.Sprintf("Revert action %s applied %s ago using its stored rollback snapshot.", act.ID, formatAge(act.CreatedAt, m.now())),
			plan:    fmt.Sprintf("Restore pre-action state for %s on node %s.", act.Target, m.nodeNameByID(act.NodeID)),
			id:      act.ID,
			nodeID:  act.NodeID,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "r":
		if m.backend != nil {
			cmds := []tea.Cmd{
				m.setToast("Refreshing incidents & audit log...", false),
				m.fetchIncidentsCmd(),
				m.fetchAuditCmd(),
			}
			if sel, ok := m.selectedIncident(); ok {
				cmds = append(cmds, m.fetchIncidentDetailCmd(sel.ID))
			}
			return m, tea.Batch(cmds...)
		}
	}
	return m, nil
}

func (m Model) nextNodeFilter(current string) string {
	ns := m.nodes()
	if len(ns) == 0 {
		return ""
	}
	if current == "" {
		return ns[0].ID
	}
	for i, n := range ns {
		if n.ID == current {
			if i+1 < len(ns) {
				return ns[i+1].ID
			}
			return ""
		}
	}
	return ""
}

func (m Model) resolveIncidentCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		out, err := b.ResolveIncident(rctx, id)
		if err != nil {
			return actionDoneMsg{gen: gen, toast: "Resolve failed: " + err.Error(), isErr: true}
		}
		msg := "Incident resolved"
		if strings.TrimSpace(out) != "" {
			msg = truncateDisplay(out, 44)
		}
		return actionDoneMsg{
			gen:              gen,
			toast:            msg,
			refreshOverview:  true,
			refreshIncidents: true,
			refreshAudit:     true,
		}
	}
}

func (m Model) muteIncidentCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := b.MuteIncident(rctx, id); err != nil {
			return actionDoneMsg{gen: gen, toast: "Mute failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:              gen,
			toast:            "Incident muted",
			refreshOverview:  true,
			refreshIncidents: true,
		}
	}
}

func (m Model) trustIncidentCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := b.TrustIncident(rctx, id); err != nil {
			return actionDoneMsg{gen: gen, toast: "Trust failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:              gen,
			toast:            "Added trust rule & closed incident",
			refreshOverview:  true,
			refreshIncidents: true,
		}
	}
}

func (m Model) undoAuditCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := b.UndoAudit(rctx, id); err != nil {
			return actionDoneMsg{gen: gen, toast: "Undo failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:              gen,
			toast:            "Reverted audit action " + id,
			refreshOverview:  true,
			refreshIncidents: true,
			refreshAudit:     true,
		}
	}
}

func (m *Model) syncIncidentViewport(resetTop bool) {
	sel, ok := m.selectedIncident()
	if !ok {
		m.incidentVP.SetContent(stDim.Render("No incident selected.\n\nPress [f] to toggle Open/All incidents or [n] to change node filter."))
		if resetTop {
			m.incidentVP.GotoTop()
		}
		return
	}

	var steps []core.AgentStep
	if detail, exists := m.incidentDetails[sel.ID]; exists && detail != nil {
		sel = detail.Incident
		steps = detail.Steps
	}

	w := m.incidentVP.Width
	if w < 20 {
		w = 20
	}

	var sections []string

	// Title + metadata badges
	sections = append(sections, stTextBold.Render(wrapText(sel.Title, w)))
	badges := []string{
		severityPill(sel.Severity),
		verdictBadge(sel.Verdict),
		riskBadge(sel.RiskLevel),
		stPillMuted.Render(strings.ToUpper(truncateDisplay(sel.Status, 16))),
	}
	sections = append(sections, strings.Join(badges, " "))
	metaText := fmt.Sprintf(
		"Node: %s  ·  Source: %s  ·  ID: %s  ·  Age: %s",
		m.nodeNameByID(sel.NodeID),
		SanitizeTerminalText(sel.Source, false),
		SanitizeTerminalText(sel.ID, false),
		formatAge(sel.CreatedAt, m.now()),
	)
	metaLine := stDim.Render(wrapText(metaText, w))
	sections = append(sections, metaLine)

	// Summary
	if strings.TrimSpace(sel.Summary) != "" {
		sections = append(sections, "", stMuted.Bold(true).Render("SUMMARY"))
		sections = append(sections, stSoft.Render(wrapText(strings.TrimSpace(sel.Summary), w)))
	}

	// Boxed Proposed Plan
	if strings.TrimSpace(sel.ProposedPlan) != "" {
		planCol := colEmerald
		if strings.EqualFold(sel.RiskLevel, "high") || strings.EqualFold(sel.RiskLevel, "critical") {
			planCol = colAmber
		}
		planTitle := "PROPOSED REMEDIATION PLAN"
		if sel.CanResolve {
			planTitle += "  ·  READY [Enter/a]"
		}
		sections = append(sections, "", renderInnerBox(planTitle, strings.TrimSpace(sel.ProposedPlan), w, planCol))
	} else if sel.RecommendedAction != "" && sel.RecommendedAction != core.ActionNone {
		sections = append(sections, "", renderInnerBox("RECOMMENDED ACTION", string(sel.RecommendedAction), w, colCyan))
	}

	// Reversible Audit Action indicator
	if act, hasUndo := m.latestUndoableAction(sel.ID, sel.NodeID); hasUndo {
		undoHint := fmt.Sprintf(
			"↺ Reversible audit action: %s on %s (%s ago) — press [u] to undo",
			SanitizeTerminalText(act.ActionType, false),
			SanitizeTerminalText(act.Target, false),
			formatAge(act.CreatedAt, m.now()),
		)
		sections = append(sections, "", stDim.Render(wrapText(undoHint, w)))
	}

	// Agent Trace toggle section
	if m.showTrace {
		sections = append(sections, "", stCyanBold.Render(fmt.Sprintf("AGENT INVESTIGATION TRACE (%d steps)", len(steps))))
		if len(steps) == 0 {
			sections = append(sections, stDim.Render("No agent investigation steps recorded for this incident."))
		} else {
			for _, st := range steps {
				safePhase := SanitizeTerminalText(string(st.Phase), false)
				safeTool := SanitizeTerminalText(st.ToolName, false)
				stepHdr := fmt.Sprintf("#%d [%s] %s", st.StepNum, safePhase, safeTool)
				if safeTool == "" {
					stepHdr = fmt.Sprintf("#%d [%s] reasoning", st.StepNum, safePhase)
				}
				stats := fmt.Sprintf("%dms · %d→%d tok", st.DurationMS, st.TokensIn, st.TokensOut)
				if st.CostUSD > 0 {
					stats += fmt.Sprintf(" · $%.4f", st.CostUSD)
				}
				sections = append(sections, stEmeraldBold.Render(truncateDisplay(stepHdr, max(w-lipgloss.Width(stats)-2, 10)))+"  "+stDim.Render(stats))
				if strings.TrimSpace(st.Reasoning) != "" {
					sections = append(sections, stViolet.Render("  ▸ "+wrapText(strings.TrimSpace(st.Reasoning), w-4)))
				}
				if strings.TrimSpace(st.ToolArgs) != "" && st.ToolArgs != "{}" {
					sections = append(sections, stDim.Render("  args: "+truncateDisplay(st.ToolArgs, w-8)))
				}
				if strings.TrimSpace(st.ToolOutput) != "" {
					outSnippet := truncateDisplay(st.ToolOutput, (w-8)*2)
					sections = append(sections, stMuted.Render("  out:  "+wrapText(outSnippet, w-8)))
				}
			}
		}
	} else if strings.TrimSpace(sel.Evidence) != "" {
		sections = append(sections, "", stMuted.Bold(true).Render("EVIDENCE"))
		sections = append(sections, stDim.Render(wrapText(strings.TrimSpace(sel.Evidence), w)))
	}

	m.incidentVP.SetContent(strings.Join(sections, "\n"))
	if resetTop {
		m.incidentVP.GotoTop()
	}
}

func (m Model) renderIncidents(w, h int) string {
	if m.isWide() {
		leftW := (w * 42) / 100
		rightW := w - leftW
		left := m.renderIncidentListPanel(leftW, h)
		right := m.renderIncidentDossierPanel(rightW, h)
		return lipgloss.JoinHorizontal(lipgloss.Top, left, right)
	}
	topH := (h * 40) / 100
	if topH < 6 {
		topH = 6
	}
	botH := h - topH
	if botH < 8 {
		botH = 8
	}
	top := m.renderIncidentListPanel(w, topH)
	bot := m.renderIncidentDossierPanel(w, botH)
	return lipgloss.JoinVertical(lipgloss.Left, top, bot)
}

func (m Model) renderIncidentListPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	statusLabel := "Open"
	if m.incidentFilterStatus == "" {
		statusLabel = "All"
	}
	nodeLabel := m.nodeNameByID(m.incidentFilterNode)
	rightMeta := stCyan.Render("[f] "+statusLabel) + " " + stDim.Render("·") + " " + stMuted.Render("[n] "+truncateDisplay(nodeLabel, 12))

	items := m.filteredIncidents()
	if len(items) == 0 {
		empty := stEmerald.Render("✓ No incidents match filter (") +
			stMuted.Render(statusLabel+" / "+nodeLabel) + stEmerald.Render(").\n\n") +
			stDim.Render("Press [f] to view all statuses or [n] to switch node filter.")
		return renderPanel("INCIDENTS", rightMeta, empty, outerW, outerH, true)
	}

	linesPerItem := 2
	maxVisible := bodyH / linesPerItem
	if maxVisible < 1 {
		maxVisible = 1
	}
	selIdx := clampInt(m.selectedIncidentIdx, 0, len(items)-1)
	startIdx := 0
	if selIdx >= maxVisible {
		startIdx = selIdx - maxVisible + 1
	}
	endIdx := startIdx + maxVisible
	if endIdx > len(items) {
		endIdx = len(items)
	}

	var rows []string
	for i := startIdx; i < endIdx; i++ {
		inc := items[i]
		selected := i == selIdx

		prefix := "  "
		titleStyle := stSoft
		if selected {
			prefix = stEmeraldBold.Render("▎ ")
			titleStyle = stTextBold
		}

		age := formatAge(inc.CreatedAt, m.now())
		sev := severityShort(inc.Severity)
		titleMaxW := contentW - lipgloss.Width(sev) - lipgloss.Width(age) - 5
		if titleMaxW < 8 {
			titleMaxW = 8
		}
		l1 := joinLeftRight(
			prefix+sev+" "+titleStyle.Render(truncateDisplay(inc.Title, titleMaxW)),
			stDim.Render(age),
			contentW,
		)

		verdictText := string(inc.Verdict)
		if verdictText == "" {
			verdictText = "triaging"
		}
		sub := fmt.Sprintf("%s · %s · %s", m.nodeNameByID(inc.NodeID), verdictText, inc.Status)
		rightTag := ""
		if inc.CanResolve && inc.Status == core.IncidentStatusOpen {
			rightTag = stEmerald.Render("⚡ fix")
		}
		l2 := joinLeftRight(
			"  "+stDim.Render(truncateDisplay(sub, contentW-10)),
			rightTag,
			contentW,
		)

		if selected {
			l1 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l1)
			l2 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l2)
		}
		rows = append(rows, l1, l2)
	}

	return renderPanel(fmt.Sprintf("INCIDENTS (%d)", len(items)), rightMeta, strings.Join(rows, "\n"), outerW, outerH, true)
}

func (m Model) renderIncidentDossierPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 3 {
		bodyH = 3
	}

	stepCount := 0
	if sel, ok := m.selectedIncident(); ok {
		if d, exists := m.incidentDetails[sel.ID]; exists && d != nil {
			stepCount = len(d.Steps)
		}
	}

	traceTag := stMuted.Render(fmt.Sprintf("[t] Trace (%d)", stepCount))
	if m.showTrace {
		traceTag = stCyanBold.Render(fmt.Sprintf("[t] Trace ON (%d)", stepCount))
	}
	scrollPct := fmt.Sprintf("%3.0f%%", m.incidentVP.ScrollPercent()*100)
	rightMeta := traceTag + " " + stDim.Render(scrollPct)

	// Build viewport content + bottom action strip.
	vpLines := strings.Split(m.incidentVP.View(), "\n")
	maxVP := bodyH - 2
	if maxVP < 1 {
		maxVP = 1
	}
	if len(vpLines) > maxVP {
		vpLines = vpLines[:maxVP]
	}
	for len(vpLines) < maxVP {
		vpLines = append(vpLines, "")
	}

	actionBar := keyChipAccent("Enter/a", "Resolve", "emerald") + "  " +
		keyChip("m", "Mute") + "  " +
		keyChip("T", "Trust") + "  " +
		keyChip("t", "Trace") + "  " +
		keyChipAccent("u", "Undo", "amber")
	if lipgloss.Width(actionBar) > contentW {
		actionBar = keyChipAccent("a", "Resolve", "emerald") + " " +
			keyChip("m", "Mute") + " " +
			keyChip("T", "Trust") + " " +
			keyChip("t", "Trace") + " " +
			keyChipAccent("u", "Undo", "amber")
	}

	body := strings.Join(vpLines, "\n") + "\n" +
		lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW)) + "\n" +
		actionBar

	return renderPanel("INCIDENT DOSSIER", rightMeta, body, outerW, outerH, false)
}
