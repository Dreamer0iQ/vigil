package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

func (m Model) filteredVulns() []core.VulnFinding {
	out := make([]core.VulnFinding, 0, len(m.vulns))
	for _, v := range m.vulns {
		if m.vulnFilterNode != "" && v.NodeID != m.vulnFilterNode {
			continue
		}
		if m.vulnKEVExposedOnly && !v.KEV && !v.Exposed {
			continue
		}
		out = append(out, v)
	}
	// Prioritize CISA KEV first, then internet-exposed, then CVSS descending, then CVE ascending.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if out[i].Exposed != out[j].Exposed {
			return out[i].Exposed
		}
		if out[i].CVSS != out[j].CVSS {
			return out[i].CVSS > out[j].CVSS
		}
		return out[i].CVE < out[j].CVE
	})
	return out
}

func (m Model) selectedVuln() (core.VulnFinding, bool) {
	items := m.filteredVulns()
	if len(items) == 0 {
		return core.VulnFinding{}, false
	}
	idx := clampInt(m.selectedVulnIdx, 0, len(items)-1)
	return items[idx], true
}

func (m Model) handleVulnsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	items := m.filteredVulns()
	if len(items) > 0 {
		m.selectedVulnIdx = clampInt(m.selectedVulnIdx, 0, len(items)-1)
	} else {
		m.selectedVulnIdx = 0
	}
	switch msg.String() {
	case "up", "k":
		if msg.String() == "k" {
			// 'k' toggles KEV/Exposed-only filter on Vulns tab; Up arrow navigates up.
			m.vulnKEVExposedOnly = !m.vulnKEVExposedOnly
			m.selectedVulnIdx = 0
			return m, nil
		}
		if len(items) > 0 && m.selectedVulnIdx > 0 {
			m.selectedVulnIdx--
		}
	case "down", "j":
		if len(items) > 0 && m.selectedVulnIdx < len(items)-1 {
			m.selectedVulnIdx++
		}
	case "K":
		if len(items) > 0 && m.selectedVulnIdx > 0 {
			m.selectedVulnIdx--
		}
	case "n":
		m.vulnFilterNode = m.nextNodeFilter(m.vulnFilterNode)
		m.selectedVulnIdx = 0
		return m, m.fetchVulnsCmd()
	case "S":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		targetNode := m.vulnFilterNode
		if targetNode == "" {
			if sel, ok := m.selectedNode(); ok {
				targetNode = sel.ID
			}
		}
		m.scanningVulns = true
		m.busyLabel = "Scanning OSV + KEV on " + m.nodeNameByID(targetNode) + "..."
		return m, m.scanVulnsCmd(targetNode)
	case "q":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		v, ok := m.selectedVuln()
		if !ok {
			return m, m.setToast("No vulnerability selected", true)
		}
		svcLabel := SanitizeTerminalText(v.Service, false)
		if strings.TrimSpace(svcLabel) == "" {
			return m, m.setToast("Cannot quarantine: no linked service (use [x] Accept instead)", true)
		}
		risk := "HIGH"
		if v.KEV || v.CVSS >= 9.0 {
			risk = "CRITICAL"
		}
		safeCVE := SanitizeTerminalText(v.CVE, false)
		safePkg := SanitizeTerminalText(v.Pkg, false)
		safeVer := SanitizeTerminalText(v.Version, false)
		plan := fmt.Sprintf("Quarantine vulnerable workload %s (%s %s) on %s and mark %s as quarantined.",
			svcLabel, safePkg, safeVer, m.nodeNameByID(v.NodeID), safeCVE)
		if v.PatchAvailable && v.PatchVersion != "" {
			plan += fmt.Sprintf(" Patch available: upgrade %s → %s.", safePkg, SanitizeTerminalText(v.PatchVersion, false))
		}
		m.confirm = confirmState{
			kind:    confirmQuarantineVuln,
			title:   "Quarantine Vulnerability",
			target:  fmt.Sprintf("%s · %s@%s (%s)", safeCVE, safePkg, safeVer, m.nodeNameByID(v.NodeID)),
			risk:    risk,
			summary: v.Summary,
			plan:    plan,
			id:      v.ID,
			nodeID:  v.NodeID,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "x":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		v, ok := m.selectedVuln()
		if !ok {
			return m, m.setToast("No vulnerability selected", true)
		}
		risk := "MEDIUM"
		if v.KEV || v.Exposed || v.CVSS >= 7.0 {
			risk = "HIGH"
		}
		safeCVE := SanitizeTerminalText(v.CVE, false)
		safePkg := SanitizeTerminalText(v.Pkg, false)
		safeVer := SanitizeTerminalText(v.Version, false)
		m.confirm = confirmState{
			kind:    confirmAcceptVuln,
			title:   "Accept Vulnerability Risk",
			target:  fmt.Sprintf("%s · %s@%s (%s)", safeCVE, safePkg, safeVer, m.nodeNameByID(v.NodeID)),
			risk:    risk,
			summary: fmt.Sprintf("Accept risk and suppress alerts for %s on %s for 30 days.", safeCVE, m.nodeNameByID(v.NodeID)),
			plan:    fmt.Sprintf("Mark %s (%s@%s) as accepted risk for 30d.", safeCVE, safePkg, safeVer),
			id:      v.ID,
			nodeID:  v.NodeID,
			extra:   safeCVE,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "f":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		v, ok := m.selectedVuln()
		if !ok {
			return m, m.setToast("No vulnerability selected", true)
		}
		if v.Status != "" && v.Status != core.VulnStatusOpen {
			return m, m.setToast("Vulnerability is already "+SanitizeTerminalText(v.Status, false), false)
		}
		m.busyLabel = "Running dry-run & AI safety check for " + SanitizeTerminalText(v.Pkg, false) + "..."
		return m, m.planVulnPatchCmd(v.ID)
	case "r":
		if m.backend != nil {
			return m, tea.Batch(
				m.setToast("Refreshing vulnerability inventory...", false),
				m.fetchVulnsCmd(),
			)
		}
	}
	return m, nil
}

func (m Model) scanVulnsCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if err := b.ScanVulns(rctx, nodeID); err != nil {
			return actionDoneMsg{gen: gen, toast: "Vuln rescan failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:             gen,
			toast:           "Vulnerability scan completed",
			refreshOverview: true,
			refreshVulns:    true,
		}
	}
}

func (m Model) quarantineVulnCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := b.QuarantineVuln(rctx, id); err != nil {
			return actionDoneMsg{gen: gen, toast: "Quarantine failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:             gen,
			toast:           "Vulnerability quarantined",
			refreshOverview: true,
			refreshVulns:    true,
			refreshAudit:    true,
		}
	}
}

func (m Model) acceptVulnCmd(id, cve string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := b.AcceptVuln(rctx, id); err != nil {
			return actionDoneMsg{gen: gen, toast: "Accept risk failed: " + err.Error(), isErr: true}
		}
		return actionDoneMsg{
			gen:             gen,
			toast:           "Accepted risk for " + cve,
			refreshOverview: true,
			refreshVulns:    true,
		}
	}
}

func (m Model) planVulnPatchCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		pb, ok := b.(VulnPatchBackend)
		if !ok {
			return vulnPatchPlanDoneMsg{gen: gen, id: id, err: fmt.Errorf("hub backend does not support package patch pre-flight")}
		}
		rctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		plan, err := pb.PlanVulnPatch(rctx, id)
		return vulnPatchPlanDoneMsg{gen: gen, id: id, plan: plan, err: err}
	}
}

func (m Model) applyVulnPatchCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		pb, ok := b.(VulnPatchBackend)
		if !ok {
			return actionDoneMsg{gen: gen, toast: "Hub backend does not support package patching", isErr: true}
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		res, err := pb.ApplyVulnPatch(rctx, id)
		if err != nil {
			return actionDoneMsg{gen: gen, toast: "Patch failed: " + err.Error(), isErr: true}
		}
		toast := fmt.Sprintf("Patched %s", res.Package)
		if res.FixedCount > 0 {
			toast = fmt.Sprintf("Patched %s (%d CVE(s) fixed)", res.Package, res.FixedCount)
		}
		if res.PostCheckSummary != "" {
			toast += " — " + res.PostCheckSummary
		}
		return actionDoneMsg{
			gen:             gen,
			toast:           toast,
			isErr:           !res.PostCheckOK,
			refreshOverview: true,
			refreshVulns:    true,
			refreshAudit:    true,
		}
	}
}

func (m Model) renderVulns(w, h int) string {
	detailH := 9
	if h < 18 {
		detailH = 7
	}
	tableH := h - detailH
	if tableH < 7 {
		tableH = 7
		detailH = h - tableH
		if detailH < 5 {
			detailH = 5
		}
	}

	top := m.renderVulnTablePanel(w, tableH)
	bot := m.renderVulnDetailPanel(w, detailH)
	return lipgloss.JoinVertical(lipgloss.Left, top, bot)
}

func (m Model) renderVulnTablePanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 20 {
		contentW = 20
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	items := m.filteredVulns()
	kevCount, expCount := 0, 0
	for _, v := range items {
		if v.KEV {
			kevCount++
		}
		if v.Exposed {
			expCount++
		}
	}

	filterTag := stMuted.Render("[k] All")
	if m.vulnKEVExposedOnly {
		filterTag = stRedBold.Render("[k] KEV+Exposed")
	}
	nodeTag := stMuted.Render("[n] " + truncateDisplay(m.nodeNameByID(m.vulnFilterNode), 12))
	stats := fmt.Sprintf("%d KEV · %d Exp · %d shown", kevCount, expCount, len(items))
	rightMeta := filterTag + " " + stFaint.Render("·") + " " + nodeTag
	if outerW >= 104 {
		rightMeta = stDim.Render(stats) + " " + stFaint.Render("·") + " " + rightMeta
	}

	if len(items) == 0 {
		empty := stEmerald.Render("✓ No vulnerabilities match current filters.\n\n") +
			stDim.Render("Press [k] to show all CVEs, [n] to cycle node, or [S] to trigger an OSV + CISA KEV rescan.")
		return renderPanel("VULNERABILITIES · OSV + CISA KEV", rightMeta, empty, outerW, outerH, true)
	}

	// Responsive column layout.
	wide := contentW >= 100
	var headerRow string
	if wide {
		headerRow = stDim.Render(fmt.Sprintf("  %-11s %-17s %5s  %-24s %-16s %-13s %-13s %s",
			"FLAGS", "CVE", "CVSS", "PACKAGE", "PATCH", "NODE", "SERVICE", "STATUS"))
	} else {
		headerRow = stDim.Render(fmt.Sprintf("  %-9s %-16s %5s  %-20s %-12s %s",
			"FLAGS", "CVE", "CVSS", "PACKAGE", "PATCH", "STATUS"))
	}

	maxRows := bodyH - 1
	if maxRows < 1 {
		maxRows = 1
	}
	selIdx := clampInt(m.selectedVulnIdx, 0, len(items)-1)
	startIdx := 0
	if selIdx >= maxRows {
		startIdx = selIdx - maxRows + 1
	}
	endIdx := startIdx + maxRows
	if endIdx > len(items) {
		endIdx = len(items)
	}

	lines := []string{headerRow}
	for i := startIdx; i < endIdx; i++ {
		v := items[i]
		selected := i == selIdx

		prefix := "  "
		if selected {
			prefix = stEmeraldBold.Render("▎ ")
		}

		// Flags cell
		var flagsRaw string
		var flagsStyled string
		switch {
		case v.KEV && v.Exposed:
			flagsRaw = "KEV EXP"
			flagsStyled = stRedBold.Render("KEV") + " " + stAmberBold.Render("EXP")
		case v.KEV:
			flagsRaw = "KEV"
			flagsStyled = stRedBold.Render("KEV")
		case v.Exposed:
			flagsRaw = "EXPOSED"
			flagsStyled = stAmber.Render("EXPOSED")
		default:
			flagsRaw = "—"
			flagsStyled = stDim.Render("—")
		}

		cvssStyle := stMuted
		switch {
		case v.CVSS >= 9.0:
			cvssStyle = stRedBold
		case v.CVSS >= 7.0:
			cvssStyle = stAmberBold
		case v.CVSS >= 4.0:
			cvssStyle = stSoft
		}
		cvssStr := cvssStyle.Render(fmt.Sprintf("%5.1f", v.CVSS))

		pkgText := v.Pkg
		if v.Version != "" {
			pkgText += "@" + v.Version
		}
		patchText := "none"
		patchStyle := stDim
		if v.PatchAvailable && v.PatchVersion != "" {
			patchText = "→ " + v.PatchVersion
			patchStyle = stEmerald
		} else if v.PatchAvailable {
			patchText = "available"
			patchStyle = stEmerald
		}

		statusStyle := stAmber
		switch v.Status {
		case core.VulnStatusFixed:
			statusStyle = stEmerald
		case core.VulnStatusQuarantined:
			statusStyle = stCyan
		case core.VulnStatusAccepted:
			statusStyle = stDim
		}

		var row string
		if wide {
			flagPad := strings.Repeat(" ", clampInt(11-lipgloss.Width(flagsRaw), 0, 11))
			row = prefix +
				flagsStyled + flagPad + " " +
				stTextBold.Render(padRight(v.CVE, 17)) + " " +
				cvssStr + "  " +
				stSoft.Render(padRight(pkgText, 24)) + " " +
				patchStyle.Render(padRight(patchText, 16)) + " " +
				stMuted.Render(padRight(m.nodeNameByID(v.NodeID), 13)) + " " +
				stDim.Render(padRight(v.Service, 13)) + " " +
				statusStyle.Render(truncateDisplay(v.Status, 11))
		} else {
			flagPad := strings.Repeat(" ", clampInt(9-lipgloss.Width(flagsRaw), 0, 9))
			row = prefix +
				flagsStyled + flagPad + " " +
				stTextBold.Render(padRight(v.CVE, 16)) + " " +
				cvssStr + "  " +
				stSoft.Render(padRight(pkgText, 20)) + " " +
				patchStyle.Render(padRight(patchText, 12)) + " " +
				statusStyle.Render(truncateDisplay(v.Status, 10))
		}

		if selected {
			row = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(row)
		}
		lines = append(lines, row)
	}

	return renderPanel("VULNERABILITIES · OSV + CISA KEV", rightMeta, strings.Join(lines, "\n"), outerW, outerH, true)
}

func (m Model) renderVulnDetailPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 20 {
		contentW = 20
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	v, ok := m.selectedVuln()
	if !ok {
		return renderPanel("CVE DETAIL", stDim.Render("none"), stDim.Render("Select a vulnerability row to inspect package, patch version, service exposure, and remediation options."), outerW, outerH, false)
	}

	var badgeList []string
	if v.KEV {
		badgeList = append(badgeList, kevBadge())
	}
	if v.Exposed {
		badgeList = append(badgeList, exposedBadge())
	}
	badgeList = append(badgeList, stPillMuted.Render(fmt.Sprintf("CVSS %.1f", v.CVSS)))
	badgeList = append(badgeList, stPillMuted.Render(strings.ToUpper(truncateDisplay(v.Status, 14))))

	patchInfo := stDim.Render("no upstream patch yet")
	if v.PatchAvailable && v.PatchVersion != "" {
		patchInfo = stEmeraldBold.Render("patch → " + truncateDisplay(v.PatchVersion, 24))
	} else if v.PatchAvailable {
		patchInfo = stEmerald.Render("patch available")
	}

	eco := v.Ecosystem
	if eco == "" {
		eco = "os"
	}
	svc := v.Service
	if svc == "" {
		svc = "—"
	}

	segs := []string{
		stDim.Render("Pkg: ") + stTextBold.Render(truncateDisplay(v.Pkg+" "+v.Version, 28)),
		patchInfo,
		stDim.Render("Service: ") + stSoft.Render(truncateDisplay(svc, 18)),
		stDim.Render("Node: ") + stSoft.Render(truncateDisplay(m.nodeNameByID(v.NodeID), 16)),
		stDim.Render("Eco: ") + stMuted.Render(truncateDisplay(eco, 16)),
	}
	sep := stFaint.Render("  ·  ")
	sepW := lipgloss.Width(sep)
	metaLine := segs[0]
	usedW := lipgloss.Width(metaLine)
	for _, seg := range segs[1:] {
		sw := lipgloss.Width(seg)
		if usedW+sepW+sw > contentW {
			break
		}
		metaLine += sep + seg
		usedW += sepW + sw
	}

	summary := strings.TrimSpace(v.Summary)
	if summary == "" {
		summary = "No upstream advisory description provided."
	}

	lines := []string{metaLine}

	summaryLines := strings.Split(wrapText(summary, contentW), "\n")
	maxSummary := bodyH - 3
	if maxSummary < 1 {
		maxSummary = 1
	}
	for i := 0; i < len(summaryLines) && i < maxSummary; i++ {
		lines = append(lines, stMuted.Render(summaryLines[i]))
	}
	for len(lines) < bodyH-2 {
		lines = append(lines, "")
	}

	fixChip := keyChip("f", "Fix/Patch")
	if v.Status == core.VulnStatusOpen && v.PatchAvailable {
		fixChip = keyChipAccent("f", "Fix/Patch", "emerald")
	}
	actionBar := fixChip + "  " +
		keyChipAccent("q", "Quarantine", "red") + "  " +
		keyChip("x", "Accept Risk") + "  " +
		keyChipAccent("S", "Rescan Vulns", "emerald") + "  " +
		keyChip("k", "Toggle KEV/Exposed")
	if lipgloss.Width(actionBar) > contentW {
		fixShort := keyChip("f", "Fix")
		if v.Status == core.VulnStatusOpen && v.PatchAvailable {
			fixShort = keyChipAccent("f", "Fix", "emerald")
		}
		actionBar = fixShort + " " +
			keyChipAccent("q", "Quarantine", "red") + " " +
			keyChip("x", "Accept") + " " +
			keyChipAccent("S", "Rescan", "emerald")
	}

	lines = append(lines, lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", contentW)))
	lines = append(lines, actionBar)

	return renderPanel("CVE DETAIL · "+SanitizeTerminalText(v.CVE, false), strings.Join(badgeList, " "), strings.Join(lines, "\n"), outerW, outerH, false)
}
