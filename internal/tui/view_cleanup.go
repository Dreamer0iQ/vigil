package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

func (m Model) handleCleanupKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	nodeID := m.activeCleanNodeID()
	report := m.cleanReports[nodeID]
	if report != nil && len(report.Candidates) > 0 {
		m.cleanSelectedCand = clampInt(m.cleanSelectedCand, 0, len(report.Candidates)-1)
	} else {
		m.cleanSelectedCand = 0
	}

	switch msg.String() {
	case "n":
		ns := m.nodes()
		if len(ns) > 0 {
			nextIdx := 0
			for i, n := range ns {
				if n.ID == nodeID {
					nextIdx = (i + 1) % len(ns)
					break
				}
			}
			m.cleanNodeID = ns[nextIdx].ID
			m.cleanSelectedCand = 0
		}
		return m, nil
	case "up", "k":
		if report != nil && len(report.Candidates) > 0 && m.cleanSelectedCand > 0 {
			m.cleanSelectedCand--
		}
		return m, nil
	case "down", "j":
		if report != nil && len(report.Candidates) > 0 && m.cleanSelectedCand < len(report.Candidates)-1 {
			m.cleanSelectedCand++
		}
		return m, nil
	case "r":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		if nodeID == "" {
			return m, m.setToast("No node available for cleanup analysis", true)
		}
		if m.cleanRunning {
			return m, nil
		}
		m.cleanRunning = true
		m.busyLabel = "Analyzing disk hygiene on " + m.nodeNameByID(nodeID) + "..."
		return m, m.triggerCleanCmd(nodeID)
	case "enter":
		if m.backend == nil {
			return m, m.setToast("No hub connected ([H])", true)
		}
		if report == nil {
			return m, m.setToast("Run [r] Smart Cleanup analysis first", true)
		}
		if !report.CanResolve || report.IncidentID == "" {
			return m, m.setToast("No executable safe cleanup plan available", true)
		}

		// Build clear target breakdown showing exact MB & targets in Confirm Modal.
		var targetLines []string
		safeCount := 0
		for _, c := range report.Candidates {
			if c.Safe {
				safeCount++
				targetLines = append(targetLines, fmt.Sprintf("• [%s] %s (%s)",
					SanitizeTerminalText(c.Category, false),
					SanitizeTerminalText(c.Target, false),
					formatMB(c.ReclaimableMB),
				))
			}
		}
		planText := strings.TrimSpace(SanitizeTerminalText(report.ProposedPlan, true))
		if len(targetLines) > 0 {
			if planText != "" {
				planText += "\n\nSafe targets:\n" + strings.Join(targetLines, "\n")
			} else {
				planText = "Safe targets:\n" + strings.Join(targetLines, "\n")
			}
		}

		safeMount := SanitizeTerminalText(report.Mount, false)
		summary := fmt.Sprintf(
			"Reclaim %s across %d safe targets on %s (%s). Protected data directories will NOT be touched.",
			formatMB(report.TotalReclaimMB), safeCount, m.nodeNameByID(nodeID), safeMount,
		)
		m.confirm = confirmState{
			kind:    confirmExecuteClean,
			title:   "Execute Safe Disk Cleanup",
			target:  fmt.Sprintf("%s (%s) · Reclaim %s", m.nodeNameByID(nodeID), safeMount, formatMB(report.TotalReclaimMB)),
			risk:    "LOW",
			summary: summary,
			plan:    planText,
			id:      report.IncidentID,
			nodeID:  nodeID,
		}
		m.overlay = overlayConfirm
		return m, nil
	}
	return m, nil
}

func (m Model) triggerCleanCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 95*time.Second)
		defer cancel()
		report, err := b.TriggerClean(rctx, nodeID)
		return cleanDoneMsg{gen: gen, nodeID: nodeID, report: report, err: err}
	}
}

func (m Model) renderCleanup(w, h int) string {
	// Top gauge card (5 lines tall) + split body below.
	gaugeH := 5
	bodyH := h - gaugeH
	if bodyH < 8 {
		bodyH = 8
	}

	top := m.renderCleanupGaugeCard(w, gaugeH)

	if m.isWide() {
		leftW := (w * 56) / 100
		rightW := w - leftW
		left := m.renderCleanupCandidatesPanel(leftW, bodyH)
		right := m.renderCleanupPlanPanel(rightW, bodyH)
		return lipgloss.JoinVertical(lipgloss.Left, top, lipgloss.JoinHorizontal(lipgloss.Top, left, right))
	}

	candH := bodyH / 2
	if candH < 5 {
		candH = 5
	}
	planH := bodyH - candH
	if planH < 5 {
		planH = 5
	}
	cand := m.renderCleanupCandidatesPanel(w, candH)
	plan := m.renderCleanupPlanPanel(w, planH)
	return lipgloss.JoinVertical(lipgloss.Left, top, cand, plan)
}

func (m Model) renderCleanupGaugeCard(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 20 {
		contentW = 20
	}
	nodeID := m.activeCleanNodeID()
	nodeName := m.nodeNameByID(nodeID)
	nodeRow, hasNode := m.cleanNodeRow()
	report := m.cleanReports[nodeID]

	mount := "/"
	usedPct := 0.0
	freeMB := 0.0
	if hasNode {
		usedPct = nodeRow.DiskPct
		freeMB = nodeRow.DiskFreeMB
	}
	if report != nil {
		if report.Mount != "" {
			mount = report.Mount
		}
		if report.DiskUsedPct > 0 {
			usedPct = report.DiskUsedPct
		}
		if report.DiskFreeMB > 0 {
			freeMB = report.DiskFreeMB
		}
	}

	rightMeta := keyChip("n", "Node: "+truncateDisplay(nodeName, 16))
	if m.cleanRunning {
		rightMeta = m.spin.View() + " " + stCyanBold.Render("Analyzing "+truncateDisplay(nodeName, 14)+"...")
	} else if report != nil && report.CanResolve {
		rightMeta = stEmeraldBold.Render("Reclaimable: "+formatMB(report.TotalReclaimMB)) + "  " + rightMeta
	} else if report != nil && report.Executed {
		rightMeta = stEmeraldBold.Render("✓ Cleaned") + "  " + rightMeta
	}

	var actionRight string
	if m.cleanRunning {
		actionRight = stCyan.Render("Running scan...")
	} else if report != nil && report.CanResolve {
		if contentW >= 96 {
			actionRight = keyChipAccent("r", "Re-analyze", "emerald") + "  " + keyChipAccent("Enter", "Execute Safe Plan", "amber")
		} else {
			actionRight = keyChipAccent("r", "Scan", "emerald") + " " + keyChipAccent("Enter", "Execute", "amber")
		}
	} else {
		if contentW >= 90 {
			actionRight = keyChipAccent("r", "Run Smart Cleanup", "emerald")
		} else {
			actionRight = keyChipAccent("r", "Analyze", "emerald")
		}
	}

	mountPrefix := "Mount " + truncateDisplay(mount, 20) + " "
	freeSuffix := "  " + formatMB(freeMB) + " free"
	barBudget := contentW - lipgloss.Width(actionRight) - lipgloss.Width(mountPrefix) - lipgloss.Width(freeSuffix) - 8
	barW := clampInt(barBudget, 6, 36)
	gaugeLeft := stMuted.Bold(true).Render(mountPrefix) + renderProgressBar(usedPct, barW) +
		stSoft.Render(freeSuffix)

	bodyLine := joinLeftRight(gaugeLeft, actionRight, contentW)
	return renderPanel("SMART DISK & CACHE HYGIENE", rightMeta, bodyLine, outerW, outerH, false)
}

func (m Model) renderCleanupCandidatesPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 20 {
		contentW = 20
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	nodeID := m.activeCleanNodeID()
	report := m.cleanReports[nodeID]

	if m.cleanRunning {
		body := m.spin.View() + " " + stCyan.Render("Inspecting systemd journals, package caches, dangling container layers, and /tmp...") + "\n\n" +
			stDim.Render("Read-only analysis phase — zero files are deleted until you review & confirm.")
		return renderPanel("RECLAIMABLE CANDIDATES", stCyan.Render("scanning"), body, outerW, outerH, true)
	}

	if report == nil {
		body := stSoft.Render("No cleanup analysis run for "+m.nodeNameByID(nodeID)+" yet.\n\n") +
			stMuted.Render("Smart Cleanup inspects safe cache targets:\n") +
			stDim.Render("  • systemd journald archives\n  • apt / yum / apk package caches\n  • Docker build cache & dangling layers\n  • rotated logs & stale temp files\n\n") +
			stEmerald.Render("Press [r] to run a read-only analysis.")
		return renderPanel("RECLAIMABLE CANDIDATES", stDim.Render("[r] analyze"), body, outerW, outerH, true)
	}

	rightMeta := stEmeraldBold.Render(fmt.Sprintf("%d targets · %s reclaimable", len(report.Candidates), formatMB(report.TotalReclaimMB)))
	if len(report.Candidates) == 0 {
		if report.Executed {
			body := stEmeraldBold.Render("✓ Safe disk cleanup executed — approved cache targets cleared.\n\n") +
				stDim.Render("Live data directories, active containers, and open files were untouched.\n\n") +
				stEmerald.Render("Press [r] to run a fresh disk hygiene scan.")
			return renderPanel("RECLAIMABLE CANDIDATES", stEmeraldBold.Render("cleaned · [r] rescan"), body, outerW, outerH, true)
		}
		return renderPanel("RECLAIMABLE CANDIDATES", rightMeta, stEmerald.Render("✓ Disk hygiene looks clean — no large safe cache candidates found."), outerW, outerH, true)
	}

	linesPerItem := 2
	maxVisible := bodyH / linesPerItem
	if maxVisible < 1 {
		maxVisible = 1
	}
	selIdx := clampInt(m.cleanSelectedCand, 0, len(report.Candidates)-1)
	startIdx := 0
	if selIdx >= maxVisible {
		startIdx = selIdx - maxVisible + 1
	}
	endIdx := startIdx + maxVisible
	if endIdx > len(report.Candidates) {
		endIdx = len(report.Candidates)
	}

	var rows []string
	for i := startIdx; i < endIdx; i++ {
		c := report.Candidates[i]
		selected := i == selIdx

		prefix := "  "
		if selected {
			prefix = stEmeraldBold.Render("▎ ")
		}

		badge := stPillAmberCompact()
		if c.Safe {
			badge = stPillSafeCompact()
		}

		sizeStr := stEmeraldBold.Render(formatMB(c.ReclaimableMB))
		if !c.Safe {
			sizeStr = stAmberBold.Render(formatMB(c.ReclaimableMB))
		}

		safeCat := truncateDisplay(c.Category, 18)
		targetMaxW := contentW - lipgloss.Width(badge) - lipgloss.Width(sizeStr) - lipgloss.Width(safeCat) - 8
		if targetMaxW < 10 {
			targetMaxW = 10
		}
		l1 := joinLeftRight(
			prefix+badge+" "+stCyan.Render(safeCat)+" "+stTextBold.Render(truncateDisplay(c.Target, targetMaxW)),
			sizeStr,
			contentW,
		)
		l2 := "    " + stDim.Render(truncateDisplay(c.Reason, contentW-4))

		if selected {
			l1 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l1)
			l2 = lipgloss.NewStyle().Background(colSelected).Width(contentW).Render(l2)
		}
		rows = append(rows, l1, l2)
	}

	return renderPanel("RECLAIMABLE CANDIDATES", rightMeta, strings.Join(rows, "\n"), outerW, outerH, true)
}

func stPillSafeCompact() string {
	return lipgloss.NewStyle().Foreground(colEmerald).Background(colEmeraldBg).Bold(true).Render(" SAFE ")
}

func stPillAmberCompact() string {
	return lipgloss.NewStyle().Foreground(colAmber).Background(colAmberBg).Bold(true).Render(" REVIEW ")
}

func (m Model) renderCleanupPlanPanel(outerW, outerH int) string {
	contentW := outerW - 4
	if contentW < 20 {
		contentW = 20
	}
	bodyH := outerH - 4
	if bodyH < 2 {
		bodyH = 2
	}

	nodeID := m.activeCleanNodeID()
	report := m.cleanReports[nodeID]

	var lines []string
	var protected []string
	rightMeta := stDim.Render("read-only")
	if report != nil {
		protected = report.ProtectedDirs
		if report.IncidentID != "" {
			rightMeta = stMuted.Render("plan " + truncateDisplay(report.IncidentID, 18))
		}
	}
	if len(protected) == 0 {
		protected = []string{"/var/lib/postgresql", "/var/lib/mysql", "/home", "/etc", "/root"}
	}

	// Compact mode for short stacked panes (e.g. 80x24): avoid clipping nested borders.
	if bodyH < 10 {
		var compact []string
		if report != nil {
			if strings.TrimSpace(report.Summary) != "" {
				compact = append(compact, stSoft.Render(truncateDisplay(report.Summary, contentW)))
			}
			if strings.TrimSpace(report.ProposedPlan) != "" {
				compact = append(compact, stEmerald.Render("Plan: ")+stMuted.Render(truncateDisplay(report.ProposedPlan, contentW-6)))
			}
		} else {
			compact = append(compact, stDim.Render("Press [r] to run read-only disk hygiene analysis."))
		}
		compact = append(compact, stAmberBold.Render("🛡 PROTECTED DATA DIRECTORIES: ")+stDim.Render(truncateDisplay(strings.Join(protected, ", "), max(contentW-31, 8))))
		if len(compact) > bodyH {
			compact = compact[:bodyH]
		}
		return renderPanel("CLEANUP PLAN & SAFEGUARDS", rightMeta, strings.Join(compact, "\n"), outerW, outerH, false)
	}

	if report != nil {
		if strings.TrimSpace(report.Summary) != "" {
			lines = append(lines, stMuted.Bold(true).Render("ANALYSIS SUMMARY"))
			lines = append(lines, stSoft.Render(wrapText(strings.TrimSpace(report.Summary), contentW)))
			lines = append(lines, "")
		}
		if strings.TrimSpace(report.ProposedPlan) != "" {
			planTitle := "SAFE CLEANUP PLAN"
			if report.CanResolve {
				planTitle += " · [Enter] Execute"
			} else if report.Executed {
				planTitle = "EXECUTED CLEANUP PLAN"
			}
			lines = append(lines, renderInnerBox(planTitle, strings.TrimSpace(report.ProposedPlan), contentW, colEmerald))
			lines = append(lines, "")
		}
	} else {
		lines = append(lines, stDim.Render("Run [r] Smart Cleanup to generate a verified, rollback-safe disk reclamation plan."), "")
	}

	protLines := make([]string, 0, len(protected))
	for _, p := range protected {
		protLines = append(protLines, "• "+SanitizeTerminalText(p, false))
	}
	lines = append(lines, renderInnerBox("🛡 PROTECTED DATA DIRECTORIES (NEVER TOUCHED)", strings.Join(protLines, "\n"), contentW, colAmber))

	// Split multi-line strings so renderPanel can cleanly bound height.
	flat := strings.Split(strings.Join(lines, "\n"), "\n")
	if len(flat) > bodyH {
		flat = flat[:bodyH]
	}

	return renderPanel("CLEANUP PLAN & SAFEGUARDS", rightMeta, strings.Join(flat, "\n"), outerW, outerH, false)
}
