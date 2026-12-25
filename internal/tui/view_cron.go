package tui

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

var (
	reCronBearer        = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._\-]+`)
	reCronAPIKey        = regexp.MustCompile(`(?i)\b(sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})`)
	reCronSecretPair    = regexp.MustCompile(`(?i)((?:api[_-]?key|token|secret|password|passwd)\s*[=:]\s*["']?)[^\s"',;]{6,}`)
	reCronPEMBlock      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`)
	reCronDSNUserinfo   = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|redis|mongodb|amqp|https?)://[^/\s:@]+:)[^/\s@]+(@)`)
	reCronCLISecretFlag = regexp.MustCompile(`(?i)(--?(?:api[-_]?key|tg[-_]?token|bot[-_]?token|db[-_]?pass(?:word)?|db[-_]?url|web[-_]?token|cloud[-_]?token|token|secret|password|passwd)(?:\s*=|\s+)["']?)[^\s"']+`)
)

// redactCronCommand applies defense-in-depth redaction for inline secrets in
// scheduled commands on top of server/collector-side redaction.
func redactCronCommand(s string) string {
	if s == "" {
		return ""
	}
	s = reCronPEMBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reCronDSNUserinfo.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = reCronBearer.ReplaceAllString(s, "${1}[REDACTED]")
	s = reCronAPIKey.ReplaceAllString(s, "[REDACTED_KEY]")
	s = reCronCLISecretFlag.ReplaceAllString(s, "${1}[REDACTED]")
	s = reCronSecretPair.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

// sanitizeCronJob strips ANSI/VT escape sequences, C0/C1 controls, and BiDi
// spoof characters from every string field in a CronJob.
func sanitizeCronJob(j core.CronJob) core.CronJob {
	return core.CronJob{
		NodeID:     strings.TrimSpace(SanitizeTerminalText(j.NodeID, false)),
		Kind:       strings.TrimSpace(SanitizeTerminalText(j.Kind, false)),
		Source:     strings.TrimSpace(SanitizeTerminalText(j.Source, false)),
		Schedule:   strings.TrimSpace(SanitizeTerminalText(j.Schedule, false)),
		User:       strings.TrimSpace(SanitizeTerminalText(j.User, false)),
		Command:    strings.TrimSpace(SanitizeTerminalText(j.Command, true)),
		FilePath:   strings.TrimSpace(SanitizeTerminalText(j.FilePath, false)),
		NextRun:    strings.TrimSpace(SanitizeTerminalText(j.NextRun, false)),
		Suspicious: j.Suspicious,
		RiskReason: strings.TrimSpace(SanitizeTerminalText(j.RiskReason, true)),
	}
}

func isTimerKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(SanitizeTerminalText(kind, false)))
	return k == "timer" || strings.Contains(k, "timer")
}

func cronKindDisplay(kind string) string {
	if isTimerKind(kind) {
		return "systemd timer"
	}
	clean := strings.TrimSpace(SanitizeTerminalText(kind, false))
	if clean == "" || strings.EqualFold(clean, "cron") {
		return "cron"
	}
	return clean
}

func cronRowBadge(j core.CronJob) string {
	if j.Suspicious {
		return lipgloss.NewStyle().Foreground(colRed).Background(colRedBg).Bold(true).Render("[RISK]")
	}
	if isTimerKind(j.Kind) {
		return lipgloss.NewStyle().Foreground(colMuted).Background(colNeutralBg).Render("[TMR]")
	}
	return lipgloss.NewStyle().Foreground(colMuted).Background(colNeutralBg).Render("[CRON]")
}

func isCronNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, core.ErrNotFound) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "http 404") || strings.Contains(low, "404 not found")
}

func (m Model) cronJobsForCurrentNodeFilter() []core.CronJob {
	out := make([]core.CronJob, 0, len(m.cronJobs))
	for _, j := range m.cronJobs {
		if m.cronFilterNode != "" && j.NodeID != m.cronFilterNode {
			continue
		}
		out = append(out, j)
	}
	return out
}

func (m Model) filteredCronJobs() []core.CronJob {
	base := m.cronJobsForCurrentNodeFilter()
	out := make([]core.CronJob, 0, len(base))
	for _, j := range base {
		if m.cronFilterSuspiciousOnly && !j.Suspicious {
			continue
		}
		out = append(out, j)
	}
	// Prioritize suspicious jobs first, then stable deterministic ordering by node/kind/source/schedule.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Suspicious != out[j].Suspicious {
			return out[i].Suspicious
		}
		if out[i].NodeID != out[j].NodeID {
			return out[i].NodeID < out[j].NodeID
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Schedule != out[j].Schedule {
			return out[i].Schedule < out[j].Schedule
		}
		return out[i].Command < out[j].Command
	})
	return out
}

func (m Model) selectedCronJob() (core.CronJob, bool) {
	items := m.filteredCronJobs()
	if len(items) == 0 {
		return core.CronJob{}, false
	}
	idx := clampInt(m.selectedCronIdx, 0, len(items)-1)
	return items[idx], true
}

func (m Model) suspiciousCronCount() int {
	c := 0
	if len(m.cronByNode) > 0 {
		for _, jobs := range m.cronByNode {
			for _, j := range jobs {
				if j.Suspicious {
					c++
				}
			}
		}
		return c
	}
	for _, j := range m.cronJobs {
		if j.Suspicious {
			c++
		}
	}
	return c
}

func (m Model) cronCountsForNode(nodeID string) (total, suspicious int) {
	jobs := m.cronByNode[nodeID]
	for _, j := range jobs {
		total++
		if j.Suspicious {
			suspicious++
		}
	}
	return total, suspicious
}

func (m Model) isMultiNodeCron() bool {
	if len(m.nodes()) > 1 {
		return true
	}
	seen := ""
	for _, j := range m.cronJobs {
		nid := strings.TrimSpace(j.NodeID)
		if nid == "" {
			continue
		}
		if seen == "" {
			seen = nid
		} else if seen != nid {
			return true
		}
	}
	return false
}

func (m Model) handleCronKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	items := m.filteredCronJobs()
	if len(items) > 0 {
		m.selectedCronIdx = clampInt(m.selectedCronIdx, 0, len(items)-1)
	} else {
		m.selectedCronIdx = 0
	}

	switch msg.String() {
	case "up", "k":
		if len(items) > 0 && m.selectedCronIdx > 0 {
			m.selectedCronIdx--
			m.syncCronViewport(true)
		}
		return m, nil
	case "down", "j":
		if len(items) > 0 && m.selectedCronIdx < len(items)-1 {
			m.selectedCronIdx++
			m.syncCronViewport(true)
		}
		return m, nil
	case "pgup", "ctrl+u", "K":
		m.cronVP.HalfPageUp()
		return m, nil
	case "pgdown", "ctrl+d", "J":
		m.cronVP.HalfPageDown()
		return m, nil
	case "f":
		m.cronFilterSuspiciousOnly = !m.cronFilterSuspiciousOnly
		m.selectedCronIdx = 0
		m.syncCronViewport(true)
		return m, nil
	case "n":
		m.cronFilterNode = m.nextNodeFilter(m.cronFilterNode)
		m.selectedCronIdx = 0
		m.syncCronViewport(true)
		if m.backend != nil {
			return m, m.fetchCronJobsCmd(m.cronFilterNode)
		}
		return m, nil
	case "r":
		if m.backend != nil {
			return m, tea.Batch(
				m.setToast("Refreshing cron jobs & systemd timers...", false),
				m.fetchCronJobsCmd(m.cronFilterNode),
			)
		}
	}
	return m, nil
}

func (m *Model) syncCronViewport(resetTop bool) {
	w := m.cronVP.Width
	if w < 20 {
		w = 20
	}

	if m.backend == nil {
		m.cronVP.SetContent(stDim.Render("No hub connected.\n\nPress [H] to connect to a Vigil Hub."))
		if resetTop {
			m.cronVP.GotoTop()
		}
		return
	}

	if m.cronUnsupported {
		msg := stAmberBold.Render("Cron inventory unavailable on this Hub (HTTP 404)") + "\n\n" +
			stMuted.Render(wrapText("This remote Hub does not expose GET /api/cron yet. Upgrade the Hub daemon to v0.5.0+ to inspect cron jobs and systemd timers across your fleet.", w))
		m.cronVP.SetContent(msg)
		if resetTop {
			m.cronVP.GotoTop()
		}
		return
	}

	rawSel, ok := m.selectedCronJob()
	if !ok {
		if m.cronFilterSuspiciousOnly {
			m.cronVP.SetContent(stEmerald.Render("✓ No suspicious cron jobs or timers.\n\n") +
				stDim.Render(wrapText("Press [f] to view all scheduled jobs or [n] to change node filter.", w)))
		} else {
			m.cronVP.SetContent(stDim.Render(wrapText("No cron job or systemd timer selected.\n\nPress [n] to cycle node filter or [r] to refresh.", w)))
		}
		if resetTop {
			m.cronVP.GotoTop()
		}
		return
	}

	sel := sanitizeCronJob(rawSel)
	kindLabel := cronKindDisplay(sel.Kind)

	var sections []string

	// Title + badges header
	title := sel.Source
	if title == "" {
		title = sel.FilePath
	}
	if title == "" {
		title = "Scheduled Job"
	}
	sections = append(sections, stTextBold.Render(wrapText(title, w)))

	var badges []string
	if sel.Suspicious {
		badges = append(badges, cronRowBadge(sel))
	} else {
		badges = append(badges, stPillOK.Render("NORMAL"))
	}
	if isTimerKind(sel.Kind) {
		badges = append(badges, stPillMuted.Render("SYSTEMD TIMER"))
	} else {
		badges = append(badges, stPillMuted.Render("CRON"))
	}
	sections = append(sections, strings.Join(badges, " "))

	// ─── SCHEDULE ───
	sections = append(sections, "", renderSectionDivider("SCHEDULE", w, stMuted.Bold(true)))

	nodeLabel := m.nodeNameByID(sel.NodeID)
	if sel.NodeID == "" {
		nodeLabel = "—"
	}
	valOrDash := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "—"
		}
		return s
	}

	kvRows := []struct {
		key string
		val string
	}{
		{"Node", nodeLabel},
		{"Kind", kindLabel},
		{"Source", valOrDash(sel.Source)},
		{"FilePath", valOrDash(sel.FilePath)},
		{"Schedule", valOrDash(sel.Schedule)},
	}
	if sel.NextRun != "" || isTimerKind(sel.Kind) {
		kvRows = append(kvRows, struct{ key, val string }{"NextRun", valOrDash(sel.NextRun)})
	}
	kvRows = append(kvRows, struct{ key, val string }{"User", valOrDash(sel.User)})

	const keyColW = 8
	valColW := w - keyColW - 2
	for _, kv := range kvRows {
		if valColW < 8 {
			sections = append(sections, stDim.Render(kv.key+": ")+stSoft.Render(wrapText(kv.val, max(w-len(kv.key)-2, 6))))
			continue
		}
		wrapped := strings.Split(wrapText(kv.val, valColW), "\n")
		for idx, line := range wrapped {
			if idx == 0 {
				sections = append(sections, stDim.Render(padRight(kv.key, keyColW))+"  "+stSoft.Render(line))
			} else {
				sections = append(sections, strings.Repeat(" ", keyColW+2)+stSoft.Render(line))
			}
		}
	}

	// ─── COMMAND ───
	sections = append(sections, "", renderSectionDivider("COMMAND", w, stCyanBold))
	cmdText := redactCronCommand(sel.Command)
	if strings.TrimSpace(cmdText) == "" {
		sections = append(sections, stDim.Render("—"))
	} else {
		sections = append(sections, stText.Render(wrapText(cmdText, w)))
	}

	// ─── RISK ANALYSIS ─── (only when suspicious)
	if sel.Suspicious {
		sections = append(sections, "", renderSectionDivider("RISK ANALYSIS", w, stRedBold))
		reason := strings.TrimSpace(sel.RiskReason)
		if reason == "" {
			reason = "Suspicious scheduled command flagged by Vigil cron collector."
		}
		sections = append(sections, stRedBold.Render(wrapText(reason, w)))
	}

	m.cronVP.SetContent(strings.Join(sections, "\n"))
	if resetTop {
		m.cronVP.GotoTop()
	}
}

func (m Model) renderCron(w, h int) string {
	showFilterBar := h >= 10
	paneH := h
	var filterBar string
	if showFilterBar {
		filterBar = m.renderCronFilterBar(w)
		paneH = h - 1
	}

	var panes string
	if m.isWide() {
		leftW := (w * 45) / 100
		rightW := w - leftW
		left := m.renderCronListPanel(leftW, paneH)
		right := m.renderCronInspectorPanel(rightW, paneH)
		panes = lipgloss.JoinHorizontal(lipgloss.Top, left, right)
	} else {
		topH := (paneH * 42) / 100
		if topH < 4 {
			topH = 4
		}
		botH := paneH - topH
		if botH < 4 {
			botH = 4
			topH = paneH - botH
			if topH < 4 {
				topH = 4
			}
		}
		top := m.renderCronListPanel(w, topH)
		bot := m.renderCronInspectorPanel(w, botH)
		panes = lipgloss.JoinVertical(lipgloss.Left, top, bot)
	}

	if showFilterBar {
		return lipgloss.JoinVertical(lipgloss.Left, filterBar, panes)
	}
	return panes
}

func (m Model) renderCronFilterBar(w int) string {
	nodeJobs := m.cronJobsForCurrentNodeFilter()
	totalJobs := len(nodeJobs)
	suspJobs := 0
	for _, j := range nodeJobs {
		if j.Suspicious {
			suspJobs++
		}
	}

	var filterChip string
	if m.cronFilterSuspiciousOnly {
		filterChip = stKeyCapRed.Render("[f]") + " " + stMuted.Render("Filter: ") + stRedBold.Render("Suspicious")
	} else {
		filterChip = stKeyCap.Render("[f]") + " " + stMuted.Render("Filter: ") + stTextBold.Render("All")
	}

	nodeName := m.nodeNameByID(m.cronFilterNode)
	var countsRight string
	if m.cronUnsupported {
		countsRight = stAmber.Render("Hub upgrade needed (404)")
	} else if suspJobs > 0 {
		countsRight = stSoft.Render(fmt.Sprintf("%d jobs", totalJobs)) + stFaint.Render(" · ") + stRedBold.Render(fmt.Sprintf("%d suspicious", suspJobs))
	} else {
		countsRight = stDim.Render(fmt.Sprintf("%d jobs · 0 suspicious", totalJobs))
	}

	nodeMax := 16
	if w < 90 {
		nodeMax = 10
	}
	nodeChip := stKeyCap.Render("[n]") + " " + stMuted.Render("Node: ") + stSoft.Render(truncateDisplay(nodeName, nodeMax))
	left := filterChip + "  " + nodeChip

	if lipgloss.Width(left)+lipgloss.Width(countsRight)+2 > w {
		nodeChip = stDim.Render("[n] " + truncateDisplay(nodeName, 8))
		if m.cronFilterSuspiciousOnly {
			filterChip = stRedBold.Render("[f] Suspicious")
		} else {
			filterChip = stMuted.Render("[f] All")
		}
		left = filterChip + " " + nodeChip
	}
	if lipgloss.Width(left)+lipgloss.Width(countsRight)+1 > w {
		return truncateDisplay(fmt.Sprintf("[f] %s · [n] %s · %d jobs (%d susp)",
			map[bool]string{true: "Suspicious", false: "All"}[m.cronFilterSuspiciousOnly],
			nodeName, totalJobs, suspJobs), w)
	}
	return joinLeftRight(left, countsRight, w)
}

func (m Model) renderCronListPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	items := m.filteredCronJobs()
	title := fmt.Sprintf("CRON & TIMERS (%d)", len(items))
	rightMeta := stDim.Render("scheduled")
	if m.cronFilterSuspiciousOnly {
		rightMeta = stRedBold.Render("suspicious only")
	}

	if m.backend == nil {
		empty := stMuted.Render("No Vigil Hub connected.\n\n") +
			stDim.Render("Press ") + stKeyCapEmerald.Render(" H ") + stDim.Render(" to open Hub Switcher & SSH Smart Connect.")
		return renderPanel("CRON & TIMERS", stDim.Render("disconnected"), empty, outerW, outerH, true)
	}
	if m.cronUnsupported {
		empty := stAmber.Render("Cron & systemd timer API not found (HTTP 404).\n\n") +
			stDim.Render(wrapText("Upgrade your Vigil Hub to v0.5.0+ to enable GET /api/cron.", contentW))
		return renderPanel("CRON & TIMERS", stAmber.Render("upgrade Hub"), empty, outerW, outerH, true)
	}
	if m.loadingCron && len(m.cronJobs) == 0 {
		loading := m.spin.View() + " " + stMuted.Render("Fetching cron jobs & systemd timers...")
		return renderPanel("CRON & TIMERS", stDim.Render("syncing"), loading, outerW, outerH, true)
	}
	if len(items) == 0 {
		var empty string
		if m.cronFilterSuspiciousOnly {
			empty = stEmerald.Render("✓ No suspicious cron jobs or timers.\n\n") +
				stDim.Render(wrapText("Press [f] to show all jobs, [n] to cycle node, or [r] to refresh.", contentW))
		} else {
			empty = stMuted.Render("No cron jobs or systemd timers reported.\n\n") +
				stDim.Render(wrapText("Press [n] to cycle node or [r] to refresh.", contentW))
		}
		return renderPanel(title, rightMeta, empty, outerW, outerH, true)
	}

	multiNode := m.isMultiNodeCron()
	linesPerItem := 2
	maxVisible := bodyH / linesPerItem
	if maxVisible < 1 {
		maxVisible = 1
	}
	selIdx := clampInt(m.selectedCronIdx, 0, len(items)-1)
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
		j := sanitizeCronJob(items[i])
		selected := i == selIdx

		prefix := "  "
		schedStyle := stSoft
		cmdStyle := stDim
		if selected {
			prefix = stEmeraldBold.Render("▎ ")
			schedStyle = stTextBold
			cmdStyle = stMuted
		}

		badge := cronRowBadge(j)
		userLabel := j.User
		if userLabel == "" {
			userLabel = "—"
		}
		rightText := userLabel
		if multiNode && j.NodeID != "" {
			rightText = userLabel + " · " + m.nodeNameByID(j.NodeID)
		}

		maxRightW := contentW / 2
		if maxRightW < 8 {
			maxRightW = 8
		}
		rightTrunc := truncateDisplay(rightText, maxRightW)
		rightStyled := stDim.Render(rightTrunc)

		schedMaxW := contentW - lipgloss.Width(prefix) - lipgloss.Width(badge) - lipgloss.Width(rightStyled) - 2
		if schedMaxW < 6 {
			rightStyled = ""
			schedMaxW = contentW - lipgloss.Width(prefix) - lipgloss.Width(badge) - 1
			if schedMaxW < 4 {
				schedMaxW = 4
			}
		}

		schedText := j.Schedule
		if schedText == "" {
			schedText = "—"
		}
		l1 := joinLeftRight(
			prefix+badge+" "+schedStyle.Render(truncateDisplay(schedText, schedMaxW)),
			rightStyled,
			contentW,
		)

		cmdText := redactCronCommand(j.Command)
		if cmdText == "" {
			cmdText = j.Source
		}
		if cmdText == "" {
			cmdText = "—"
		}
		l2 := "  " + cmdStyle.Render(truncateDisplay(cmdText, max(contentW-2, 4)))

		if selected {
			l1 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l1)
			l2 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l2)
		}
		rows = append(rows, l1, l2)
	}

	if len(items) > maxVisible {
		rightMeta = stDim.Render(fmt.Sprintf("%d-%d/%d", startIdx+1, endIdx, len(items)))
	}

	return renderPanel(title, rightMeta, strings.Join(rows, "\n"), outerW, outerH, true)
}

func (m Model) renderCronInspectorPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 16 {
		contentW = 16
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	scrollPct := fmt.Sprintf("%3.0f%%", m.cronVP.ScrollPercent()*100)
	rightMeta := stDim.Render(scrollPct)
	if sel, ok := m.selectedCronJob(); ok {
		if sel.Suspicious {
			rightMeta = stRedBold.Render("[RISK]") + " " + stDim.Render(scrollPct)
		} else {
			rightMeta = stMuted.Render(cronKindDisplay(sel.Kind)) + " " + stDim.Render(scrollPct)
		}
	}

	vpLines := strings.Split(m.cronVP.View(), "\n")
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

	filterLbl := "Suspicious"
	if m.cronFilterSuspiciousOnly {
		filterLbl = "Show All"
	}
	candidates := []string{
		keyChip("f", filterLbl) + "  " +
			keyChip("n", "Node") + "  " +
			keyChip("PgUp/Dn", "Scroll") + "  " +
			keyChipAccent("r", "Refresh", "emerald"),
		keyChip("f", filterLbl) + " " +
			keyChip("n", "Node") + " " +
			keyChipAccent("r", "Refresh", "emerald"),
		stKeyCap.Render(" f ") + " " + stKeyCap.Render(" n ") + " " + stKeyCapEmerald.Render(" r "),
	}
	actionBar := candidates[len(candidates)-1]
	for _, cand := range candidates {
		if lipgloss.Width(cand) <= contentW {
			actionBar = cand
			break
		}
	}

	var body string
	if bodyH >= 3 {
		body = strings.Join(vpLines, "\n") + "\n" +
			lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW)) + "\n" +
			actionBar
	} else {
		body = strings.Join(vpLines, "\n")
	}

	return renderPanel("CRON INSPECTOR", rightMeta, body, outerW, outerH, false)
}
