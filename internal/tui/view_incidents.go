package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

func nextIncidentFilterStatus(cur string) string {
	switch cur {
	case incidentFilterActionable:
		return incidentFilterOpenAll
	case incidentFilterOpenAll:
		return incidentFilterResolved
	case incidentFilterResolved:
		return incidentFilterAll
	default:
		return incidentFilterActionable
	}
}

func incidentFilterLabel(status string) string {
	switch status {
	case incidentFilterActionable:
		return "Actionable"
	case incidentFilterOpenAll:
		return "Open (all)"
	case incidentFilterResolved:
		return "Resolved"
	case incidentFilterAll:
		return "All"
	default:
		return SanitizeTerminalText(status, false)
	}
}

// incidentIsResolvable reports whether an incident can be resolved/contained from the TUI:
// any open incident with CanResolve == true OR a concrete automated RecommendedAction
// (not empty/"none"/"manual"/"ignore"), enabling one-key containment or remediation.
// Threat Hunt reports with no validated PlannedActions require manual operator execution
// even if legacy rows carry recommended_action="resolve".
func incidentIsResolvable(inc core.Incident) bool {
	st := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.Status, false)))
	if st != core.IncidentStatusOpen {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(inc.Source, false)))
	act := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(inc.RecommendedAction), false)))
	if src == "threat_hunt" && len(inc.PlannedActions) == 0 {
		switch act {
		case "", string(core.ActionResolve), string(core.ActionManual), string(core.ActionNone), "ignore":
			return false
		}
	}
	if inc.CanResolve {
		return true
	}
	return act != "" && act != string(core.ActionNone) && act != string(core.ActionManual) && act != "ignore"
}

// humanizeIncidentTitle rewrites raw collector/legacy incident titles (such as raw
// MAYDAY path/PID dumps or generic "Threat Hunt: <node>") into concise human-readable
// headlines while preserving already-clear titles untouched.
func humanizeIncidentTitle(inc core.Incident) string {
	raw := strings.TrimSpace(SanitizeTerminalText(inc.Title, false))
	if raw == "" {
		if inc.Source != "" {
			return SanitizeTerminalText(inc.Source, false) + " alert"
		}
		return "Security incident"
	}
	lower := strings.ToLower(raw)
	src := strings.ToLower(strings.TrimSpace(inc.Source))

	if strings.HasPrefix(lower, "mayday:") || strings.Contains(lower, " accessed (") {
		targetLabel := "Protected file"
		switch {
		case strings.Contains(lower, "config.yaml") || strings.Contains(lower, "/etc/vigil"):
			targetLabel = "Vigil config"
		case strings.Contains(lower, "vigil.env") || strings.Contains(lower, ".env"):
			targetLabel = "Env secrets file"
		case strings.Contains(lower, "ephemeral_web_token"):
			targetLabel = "Web session token"
		case strings.Contains(lower, ".key") || strings.Contains(lower, ".pem") || strings.Contains(lower, "/keys/"):
			targetLabel = "Private key"
		case strings.Contains(lower, "canary"):
			targetLabel = "Canary file"
		}

		verb := "accessed"
		switch {
		case strings.Contains(lower, "modified") || strings.Contains(lower, "written"):
			verb = "modified"
		case strings.Contains(lower, "deleted") || strings.Contains(lower, "removed"):
			verb = "deleted"
		case strings.TrimSpace(inc.Evidence) != "":
			var evMap map[string]any
			if err := json.Unmarshal([]byte(inc.Evidence), &evMap); err == nil {
				if acc, ok := evMap["access"].(string); ok {
					accLower := strings.ToLower(strings.TrimSpace(acc))
					if accLower == "write" || accLower == "modify" {
						verb = "modified"
					} else if accLower == "delete" || accLower == "unlink" {
						verb = "deleted"
					}
				}
			}
		}

		proc := ""
		if idx := strings.LastIndex(raw, " by PID "); idx >= 0 {
			tail := raw[idx+len(" by PID "):]
			if open := strings.IndexByte(tail, '('); open >= 0 {
				if closeIdx := strings.IndexByte(tail[open+1:], ')'); closeIdx >= 0 {
					cand := strings.TrimSpace(tail[open+1 : open+1+closeIdx])
					if cand != "" && !strings.EqualFold(cand, "unknown") {
						proc = cand
					}
				}
			}
		}
		if proc != "" {
			return fmt.Sprintf("%s %s by %s", targetLabel, verb, proc)
		}
		if strings.Contains(lower, "by pid") {
			return fmt.Sprintf("%s %s", targetLabel, verb)
		}
	}

	if src == "threat_hunt" && strings.HasPrefix(lower, "threat hunt:") {
		node := strings.TrimSpace(raw[len("threat hunt:"):])
		if node == "" {
			node = strings.TrimSpace(inc.NodeID)
		}
		switch inc.Verdict {
		case core.VerdictBenignNoise:
			if node != "" {
				return fmt.Sprintf("Host cleanliness check clean (%s)", node)
			}
			return "Host cleanliness check clean"
		case core.VerdictCompromise, core.VerdictAttack:
			if node != "" {
				return fmt.Sprintf("Active threat hunt alert (%s)", node)
			}
			return "Active threat hunt alert"
		case core.VerdictMisconfig:
			if strings.Contains(strings.ToLower(inc.Summary), "hygiene") || strings.Contains(strings.ToLower(inc.Summary), "hardening") || strings.Contains(strings.ToLower(inc.Summary), "sshd") {
				if node != "" {
					return fmt.Sprintf("Host hardening findings (%s)", node)
				}
				return "Host hardening findings"
			}
			if node != "" {
				return fmt.Sprintf("Security hygiene report (%s)", node)
			}
			return "Security hygiene report"
		default:
			if node != "" {
				return fmt.Sprintf("Threat hunt report (%s)", node)
			}
			return "Threat hunt report"
		}
	}

	return raw
}

func (m Model) filteredIncidents() []core.Incident {
	out := make([]core.Incident, 0, len(m.incidents))
	for _, inc := range m.incidents {
		switch m.incidentFilterStatus {
		case incidentFilterActionable:
			if inc.Status != core.IncidentStatusOpen && inc.Status != core.IncidentStatusResolving {
				continue
			}
			if inc.Verdict == core.VerdictBenignNoise {
				continue
			}
		case incidentFilterOpenAll:
			if inc.Status != core.IncidentStatusOpen && inc.Status != core.IncidentStatusResolving {
				continue
			}
		case incidentFilterResolved:
			if inc.Status != core.IncidentStatusResolved && inc.Status != core.IncidentStatusContained {
				continue
			}
		case incidentFilterAll:
			// Include all statuses.
		default:
			if inc.Status != m.incidentFilterStatus {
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
		m.incidentFilterStatus = nextIncidentFilterStatus(m.incidentFilterStatus)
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
	case "g":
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
		if sel.Status != core.IncidentStatusOpen && sel.Status != core.IncidentStatusResolving {
			return m, m.setToast("Only open incidents can be analyzed", true)
		}
		if m.analyzingIncidentID != "" {
			return m, m.setToast("LLM analysis already running...", false)
		}
		llmLabel := m.shortLLMDisplayName()
		if llmLabel == "" {
			llmLabel = "LLM"
		}
		m.analyzingIncidentID = sel.ID
		m.busyLabel = fmt.Sprintf("Analyzing with %s...", llmLabel)
		return m, tea.Batch(
			m.setToast(fmt.Sprintf("Analyzing %s with %s...", truncateDisplay(sel.Title, 24), llmLabel), false),
			m.analyzeIncidentCmd(sel.ID),
		)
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
		if !incidentIsResolvable(sel) {
			if strings.EqualFold(strings.TrimSpace(string(sel.RecommendedAction)), string(core.ActionManual)) {
				return m, m.setToast("Manual review required — no automated plan ([m] mute, [T] trust)", true)
			}
			return m, m.setToast("Incident has no executable remediation plan (press [g] to analyze)", true)
		}
		safeAct := SanitizeTerminalText(string(sel.RecommendedAction), false)
		targetHint := extractIncidentTargetHint(sel)
		plan := strings.TrimSpace(sel.ProposedPlan)
		if plan == "" {
			switch sel.RecommendedAction {
			case core.ActionContain:
				if targetHint != "" {
					plan = fmt.Sprintf("Contain %s (firewall_action block_ip / crowdsec_ban) with automatic rollback snapshot & anti-lockout guard.", targetHint)
				} else {
					plan = "Execute containment action (block attacker IP / isolate threat) with automatic rollback snapshot & anti-lockout guard."
				}
			default:
				if targetHint != "" {
					plan = fmt.Sprintf("Execute recommended action (%s) on %s with automatic rollback snapshot.", safeAct, targetHint)
				} else {
					plan = fmt.Sprintf("Execute recommended action (%s) with automatic rollback snapshot.", safeAct)
				}
			}
		}
		modalTitle := "Approve & Resolve Incident"
		if sel.RecommendedAction == core.ActionContain {
			modalTitle = "Approve & Contain / Ban"
		}
		targetText := fmt.Sprintf("%s (%s)", SanitizeTerminalText(sel.Title, false), m.nodeNameByID(sel.NodeID))
		if targetHint != "" && !strings.Contains(targetText, targetHint) {
			targetText += " · " + targetHint
		}
		m.confirm = confirmState{
			kind:    confirmResolveIncident,
			title:   modalTitle,
			target:  targetText,
			risk:    priorityToConfirmRisk(sel),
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
			return m, m.setToast("No reversible remediation action available to undo", true)
		}
		m.confirm = confirmState{
			kind:    confirmUndoAudit,
			title:   "Undo Remediation Action",
			target:  fmt.Sprintf("%s → %s (%s)", SanitizeTerminalText(act.ActionType, false), SanitizeTerminalText(act.Target, false), m.nodeNameByID(act.NodeID)),
			risk:    "MEDIUM",
			summary: fmt.Sprintf("Revert action %s applied %s ago using its stored rollback snapshot.", SanitizeTerminalText(act.ID, false), formatAge(act.CreatedAt, m.now())),
			plan:    fmt.Sprintf("Restore pre-action state for %s on node %s.", SanitizeTerminalText(act.Target, false), m.nodeNameByID(act.NodeID)),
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

func (m Model) analyzeIncidentCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		inc, err := b.AnalyzeIncident(rctx, id)
		return analyzeDoneMsg{gen: gen, id: id, inc: inc, err: err}
	}
}

func (m Model) resolveIncidentCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		out, err := b.ResolveIncident(rctx, id)
		if err != nil {
			return actionDoneMsg{
				gen:              gen,
				toast:            "Resolve failed: " + err.Error(),
				isErr:            true,
				refreshOverview:  true,
				refreshIncidents: true,
			}
		}
		msg := "Incident resolved"
		if strings.TrimSpace(out) != "" {
			msg = truncateDisplay(out, 44)
		}
		return actionDoneMsg{
			gen:                gen,
			toast:              msg,
			resolvedIncidentID: id,
			refreshOverview:    true,
			refreshIncidents:   true,
			refreshAudit:       true,
		}
	}
}

func (m Model) resolveCleanupCmd(id, nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		out, err := b.ResolveIncident(rctx, id)
		if err != nil {
			return actionDoneMsg{
				gen:              gen,
				toast:            "Cleanup failed: " + err.Error(),
				isErr:            true,
				refreshOverview:  true,
				refreshIncidents: true,
			}
		}
		msg := "Safe cleanup executed"
		if strings.TrimSpace(out) != "" {
			msg = truncateDisplay(out, 44)
		}
		return actionDoneMsg{
			gen:                 gen,
			toast:               msg,
			resolvedIncidentID:  id,
			resolvedCleanNodeID: nodeID,
			refreshOverview:     true,
			refreshIncidents:    true,
			refreshAudit:        true,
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
		m.incidentVP.SetContent(stDim.Render("No incident selected.\n\nPress [f] to cycle Actionable / Open / Resolved / All or [n] to change node filter."))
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

	// Title + unified blended priority / verdict / status badges (no clashing [HIGH] [RISK: LOW])
	displayTitle := humanizeIncidentTitle(sel)
	rawTitle := strings.TrimSpace(SanitizeTerminalText(sel.Title, false))
	sections = append(sections, stTextBold.Render(wrapText(displayTitle, w)))
	badges := []string{
		priorityPill(sel),
		verdictBadge(sel.Verdict),
		stPillMuted.Render(strings.ToUpper(truncateDisplay(sel.Status, 16))),
	}
	sections = append(sections, strings.Join(badges, " "))

	// Subtle metadata line including raw Detector severity & Model risk for power users
	detSev := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(string(sel.Severity), false)))
	if detSev == "" {
		detSev = "info"
	}
	modelRisk := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(sel.RiskLevel, false)))
	metaParts := []string{
		"Node: " + m.nodeNameByID(sel.NodeID),
		"Source: " + SanitizeTerminalText(sel.Source, false),
		"Detector: " + detSev,
	}
	if modelRisk != "" {
		metaParts = append(metaParts, "Model risk: "+modelRisk)
	}
	metaParts = append(metaParts,
		"Age: "+formatAge(sel.CreatedAt, m.now()),
		"ID: "+SanitizeTerminalText(sel.ID, false),
	)
	metaLine := stDim.Render(wrapText(strings.Join(metaParts, " · "), w))
	sections = append(sections, metaLine)
	if rawTitle != "" && rawTitle != displayTitle {
		sections = append(sections, stDim.Render(wrapText("Original: "+rawTitle, w)))
	}

	// Summary (Markdown-rendered under full-width hairline section divider)
	if strings.TrimSpace(sel.Summary) != "" {
		sections = append(sections, "", renderSectionDivider("SUMMARY", w, stMuted.Bold(true)))
		sections = append(sections, renderMarkdown(strings.TrimSpace(sel.Summary), w))
	}

	// Proposed Remediation Plan / Recommended Action (Markdown-rendered under crisp section divider)
	resolvable := incidentIsResolvable(sel)
	if strings.TrimSpace(sel.ProposedPlan) != "" {
		planLabelStyle := stEmeraldBold
		if strings.EqualFold(sel.RiskLevel, "high") || strings.EqualFold(sel.RiskLevel, "critical") {
			planLabelStyle = stAmberBold
		}
		planHeader := "REMEDIATION PLAN"
		if resolvable {
			planHeader += " · READY [Enter/a]"
		}
		sections = append(sections, "", renderSectionDivider(planHeader, w, planLabelStyle))
		sections = append(sections, renderMarkdown(strings.TrimSpace(sel.ProposedPlan), w))
	} else if sel.RecommendedAction != "" && sel.RecommendedAction != core.ActionNone {
		recHeader := "RECOMMENDED ACTION"
		if resolvable {
			recHeader += " · READY [Enter/a]"
		}
		sections = append(sections, "", renderSectionDivider(recHeader, w, stCyanBold))
		actStr := SanitizeTerminalText(string(sel.RecommendedAction), false)
		targetHint := extractIncidentTargetHint(sel)
		var recBody string
		if sel.RecommendedAction == core.ActionContain && targetHint != "" {
			recBody = fmt.Sprintf("**%s** target `%s` (press `[Enter]` or `[a]` to confirm, or `[g]` for live LLM analysis)", actStr, targetHint)
		} else if resolvable {
			recBody = fmt.Sprintf("**%s** (press `[Enter]` or `[a]` to execute with rollback snapshot, or `[g]` for live LLM plan)", actStr)
		} else {
			recBody = fmt.Sprintf("**%s**", actStr)
		}
		sections = append(sections, renderMarkdown(recBody, w))
	}

	// Reversible Audit Action indicator (ONLY for this incident or real node remediation actions)
	if act, hasUndo := m.latestUndoableActionForDossier(sel.ID, sel.NodeID); hasUndo {
		undoHint := fmt.Sprintf(
			"↺ Reversible audit action: %s on %s (%s ago) — press [u] to undo",
			SanitizeTerminalText(act.ActionType, false),
			SanitizeTerminalText(act.Target, false),
			formatAge(act.CreatedAt, m.now()),
		)
		sections = append(sections, "", stDim.Render(wrapText(undoHint, w)))
	}

	// Agent Trace toggle section or clean aligned Key-Value Evidence
	if m.showTrace {
		sections = append(sections, "", renderSectionDivider(fmt.Sprintf("AGENT INVESTIGATION TRACE (%d steps)", len(steps)), w, stCyanBold))
		if len(steps) == 0 {
			sections = append(sections, stDim.Render("No agent investigation steps recorded for this incident. Press [g] to run live LLM analysis."))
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
		sections = append(sections, "", renderSectionDivider("EVIDENCE", w, stMuted.Bold(true)))
		sections = append(sections, renderEvidence(sel.Evidence, w))
	}

	m.incidentVP.SetContent(strings.Join(sections, "\n"))
	if resetTop {
		m.incidentVP.GotoTop()
	}
}

// renderEvidence formats JSON object evidence as a clean aligned key-value table
// (falling back cleanly to sanitized wrapped text for non-JSON or non-object payloads).
func renderEvidence(raw string, width int) string {
	clean := strings.TrimSpace(SanitizeTerminalText(raw, true))
	if clean == "" {
		return ""
	}
	if width < 10 {
		width = 10
	}

	if strings.HasPrefix(clean, "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(clean), &obj); err == nil && len(obj) > 0 {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)

			keyColW := 4
			maxKeyCap := min(24, width/3)
			if maxKeyCap < 6 {
				maxKeyCap = 6
			}
			for _, k := range keys {
				kw := lipgloss.Width(SanitizeTerminalText(k, false))
				if kw > keyColW {
					keyColW = kw
				}
			}
			if keyColW > maxKeyCap {
				keyColW = maxKeyCap
			}

			valColW := width - keyColW - 2
			lines := make([]string, 0, len(keys))
			for _, k := range keys {
				safeKey := SanitizeTerminalText(k, false)
				valStr := formatEvidenceValue(obj[k])
				if valColW < 8 {
					lines = append(lines, stMuted.Render(safeKey+": ")+stSoft.Render(wrapText(valStr, max(width-lipgloss.Width(safeKey)-2, 6))))
					continue
				}
				valWrapped := strings.Split(wrapText(valStr, valColW), "\n")
				for idx, vl := range valWrapped {
					if idx == 0 {
						lines = append(lines, stDim.Render(padRight(safeKey, keyColW))+"  "+stSoft.Render(vl))
					} else {
						lines = append(lines, strings.Repeat(" ", keyColW+2)+stSoft.Render(vl))
					}
				}
			}
			return strings.Join(lines, "\n")
		}
	}

	return stDim.Render(wrapText(clean, width))
}

func formatEvidenceValue(v any) string {
	switch tv := v.(type) {
	case nil:
		return "—"
	case string:
		return SanitizeTerminalText(tv, false)
	case bool:
		if tv {
			return "true"
		}
		return "false"
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) && math.Trunc(tv) == tv && math.Abs(tv) < 1e15 {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case []any:
		if len(tv) == 0 {
			return "[]"
		}
		parts := make([]string, 0, len(tv))
		allScalar := true
		for _, item := range tv {
			switch item.(type) {
			case string, float64, bool, nil:
				parts = append(parts, formatEvidenceValue(item))
			default:
				allScalar = false
			}
		}
		if allScalar {
			return strings.Join(parts, ", ")
		}
		b, err := json.Marshal(tv)
		if err != nil {
			return SanitizeTerminalText(fmt.Sprint(tv), false)
		}
		return SanitizeTerminalText(string(b), false)
	case map[string]any:
		if len(tv) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, SanitizeTerminalText(k, false)+"="+formatEvidenceValue(tv[k]))
		}
		return strings.Join(parts, ", ")
	default:
		return SanitizeTerminalText(fmt.Sprint(tv), false)
	}
}

// extractIncidentTargetHint extracts a clean IP/service target hint from incident Evidence JSON
// or Fingerprint (e.g. ssh_brute:<node>:<ip>) for Confirm Modal clarity.
func extractIncidentTargetHint(inc core.Incident) string {
	raw := strings.TrimSpace(SanitizeTerminalText(inc.Evidence, true))
	if strings.HasPrefix(raw, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(raw), &obj) == nil && len(obj) > 0 {
			for _, k := range []string{"ip", "src_ip", "attacker_ip", "remote_ip", "target", "unit", "service"} {
				if v, ok := obj[k]; ok {
					s := strings.TrimSpace(formatEvidenceValue(v))
					if s != "" && s != "—" {
						return s
					}
				}
			}
		}
	}
	fp := strings.TrimSpace(SanitizeTerminalText(inc.Fingerprint, false))
	if idx := strings.LastIndex(fp, ":"); idx >= 0 && idx+1 < len(fp) {
		tail := strings.TrimSpace(fp[idx+1:])
		if _, err := netip.ParseAddr(tail); err == nil {
			return tail
		}
	}
	return ""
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

	statusLabel := incidentFilterLabel(m.incidentFilterStatus)
	nodeLabel := m.nodeNameByID(m.incidentFilterNode)
	rightMeta := stCyan.Render("[f] "+statusLabel) + " " + stDim.Render("·") + " " + stMuted.Render("[n] "+truncateDisplay(nodeLabel, 12))

	items := m.filteredIncidents()
	if len(items) == 0 {
		empty := stEmerald.Render("✓ No incidents match filter (") +
			stMuted.Render(statusLabel+" / "+nodeLabel) + stEmerald.Render(").\n\n") +
			stDim.Render("Press [f] to cycle Actionable / Open / Resolved / All, or [n] to switch node.")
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
		prio := priorityShort(inc)
		titleMaxW := contentW - lipgloss.Width(prio) - lipgloss.Width(age) - 5
		if titleMaxW < 8 {
			titleMaxW = 8
		}
		l1 := joinLeftRight(
			prefix+prio+" "+titleStyle.Render(truncateDisplay(humanizeIncidentTitle(inc), titleMaxW)),
			stDim.Render(age),
			contentW,
		)

		verdictText := string(inc.Verdict)
		if verdictText == "" {
			verdictText = "triaging"
		}
		sub := fmt.Sprintf("%s · %s · %s", m.nodeNameByID(inc.NodeID), verdictText, inc.Status)
		rightTag := ""
		if incidentIsResolvable(inc) {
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

	var sel core.Incident
	hasSel := false
	stepCount := 0
	if s, ok := m.selectedIncident(); ok {
		hasSel = true
		sel = s
		if d, exists := m.incidentDetails[s.ID]; exists && d != nil {
			sel = d.Incident
			stepCount = len(d.Steps)
		}
	}

	traceTag := stMuted.Render(fmt.Sprintf("[t] Trace (%d)", stepCount))
	if m.showTrace {
		traceTag = stCyanBold.Render(fmt.Sprintf("[t] Trace ON (%d)", stepCount))
	}
	scrollPct := fmt.Sprintf("%3.0f%%", m.incidentVP.ScrollPercent()*100)
	rightMeta := traceTag + " " + stDim.Render(scrollPct)
	if m.analyzingIncidentID != "" {
		rightMeta = m.spin.View() + " " + stCyanBold.Render("Analyzing...") + " " + stDim.Render(scrollPct)
	}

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

	resolveLabel := "Resolve"
	if hasSel && sel.RecommendedAction == core.ActionContain {
		resolveLabel = "Resolve / Ban"
	}
	analyzeLabel := "Analyze"
	if llmName := m.shortLLMDisplayName(); llmName != "" {
		analyzeLabel = "Analyze (" + llmName + ")"
	}
	isOpen := hasSel && (sel.Status == core.IncidentStatusOpen || sel.Status == core.IncidentStatusResolving)

	var actionBar string
	if isOpen {
		candidates := []string{
			keyChipAccent("Enter/a", resolveLabel, "emerald") + " " +
				keyChipAccent("g", analyzeLabel, "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChip("T", "Trust") + " " +
				keyChip("t", "Trace") + " " +
				keyChipAccent("u", "Undo", "amber"),
			keyChipAccent("Enter/a", resolveLabel, "emerald") + " " +
				keyChipAccent("g", analyzeLabel, "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChip("T", "Trust") + " " +
				keyChipAccent("u", "Undo", "amber"),
			keyChipAccent("a", resolveLabel, "emerald") + " " +
				keyChipAccent("g", analyzeLabel, "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChip("T", "Trust") + " " +
				keyChipAccent("u", "Undo", "amber"),
			keyChipAccent("Enter/a", resolveLabel, "emerald") + " " +
				keyChipAccent("g", "Analyze", "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChip("T", "Trust") + " " +
				keyChipAccent("u", "Undo", "amber"),
			keyChipAccent("a", "Resolve", "emerald") + " " +
				keyChipAccent("g", "Analyze", "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChip("T", "Trust") + " " +
				keyChipAccent("u", "Undo", "amber"),
			keyChipAccent("a", "Fix", "emerald") + " " +
				keyChipAccent("g", "LLM", "cyan") + " " +
				keyChip("m", "Mute") + " " +
				keyChipAccent("u", "Undo", "amber"),
			stKeyCapEmerald.Render(" a ") + " " + stKeyCapCyan.Render(" g ") + " " + stKeyCap.Render(" m ") + " " + stKeyCapAmber.Render(" u "),
		}
		actionBar = candidates[len(candidates)-1]
		for _, cand := range candidates {
			if lipgloss.Width(cand) <= contentW {
				actionBar = cand
				break
			}
		}
	} else {
		candidates := []string{
			keyChip("t", "Trace") + "  " +
				keyChip("m", "Mute") + "  " +
				keyChip("T", "Trust") + "  " +
				keyChipAccent("u", "Undo", "amber"),
			keyChip("t", "Trace") + " " +
				keyChip("m", "Mute") + " " +
				keyChipAccent("u", "Undo", "amber"),
			stKeyCap.Render(" t ") + " " + stKeyCap.Render(" m ") + " " + stKeyCapAmber.Render(" u "),
		}
		actionBar = candidates[len(candidates)-1]
		for _, cand := range candidates {
			if lipgloss.Width(cand) <= contentW {
				actionBar = cand
				break
			}
		}
	}

	body := strings.Join(vpLines, "\n") + "\n" +
		lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW)) + "\n" +
		actionBar

	return renderPanel("INCIDENT DOSSIER", rightMeta, body, outerW, outerH, false)
}
