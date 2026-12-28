package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"vigil/internal/core"
)

func (m *Model) sseDebounceWindow() time.Duration {
	if m.sseDebounce > 0 {
		return m.sseDebounce
	}
	return sseDebounceInterval
}

func (m *Model) dispatchOverviewCoalesced() tea.Cmd {
	if m.backend == nil || m.inFlightOverview {
		return nil
	}
	m.inFlightOverview = true
	return m.fetchOverviewCmd()
}

func (m *Model) dispatchOverviewIncidentsCoalesced() tea.Cmd {
	if m.backend == nil || m.inFlightOverviewIncidents {
		return nil
	}
	m.inFlightOverviewIncidents = true
	return m.fetchOverviewIncidentsCmd()
}

func (m *Model) dispatchIncidentsCoalesced() tea.Cmd {
	if m.backend == nil || m.inFlightIncidents {
		return nil
	}
	m.inFlightIncidents = true
	return m.fetchIncidentsCmd()
}

func (m *Model) dispatchVulnsCoalesced() tea.Cmd {
	if m.backend == nil || m.inFlightVulns {
		return nil
	}
	m.inFlightVulns = true
	return m.fetchVulnsCmd()
}

func (m *Model) dispatchAuditCoalesced() tea.Cmd {
	if m.backend == nil || m.inFlightAudit {
		return nil
	}
	m.inFlightAudit = true
	return m.fetchAuditCmd()
}

func (m *Model) dispatchCronJobsCoalesced(nodeID string) tea.Cmd {
	if m.backend == nil || m.inFlightCron {
		return nil
	}
	m.inFlightCron = true
	return m.fetchCronJobsCmd(nodeID)
}

func (m *Model) dispatchNodeContextCoalesced(nodeID string) tea.Cmd {
	if m.backend == nil || nodeID == "" || m.inFlightNodeCtx == nodeID {
		return nil
	}
	m.inFlightNodeCtx = nodeID
	return m.fetchNodeContextCmd(nodeID)
}

func (m *Model) dispatchIncidentDetailCoalesced(id string) tea.Cmd {
	if m.backend == nil || id == "" || m.inFlightIncDetail == id {
		return nil
	}
	m.inFlightIncDetail = id
	return m.fetchIncidentDetailCmd(id)
}

func (m *Model) hasDirtySSERefresh() bool {
	return m.sseDirtyOverview || m.sseDirtyIncidents || m.sseDirtyVulns ||
		m.sseDirtyAudit || m.sseDirtyCron || m.sseDirtyIncID != "" || m.sseDirtyNodeID != ""
}

func (m *Model) flushDirtySSERefreshes(now time.Time) []tea.Cmd {
	if m.backend == nil {
		return nil
	}
	var cmds []tea.Cmd
	dispatchedAny := false

	if m.sseDirtyOverview && !m.inFlightOverview {
		m.sseDirtyOverview = false
		if c := m.dispatchOverviewCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyIncidents && !m.inFlightIncidents {
		m.sseDirtyIncidents = false
		if c := m.dispatchIncidentsCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
		if c := m.dispatchOverviewIncidentsCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	} else if m.sseDirtyOverview && !m.inFlightOverviewIncidents {
		if c := m.dispatchOverviewIncidentsCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyVulns && !m.inFlightVulns {
		m.sseDirtyVulns = false
		if c := m.dispatchVulnsCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyAudit && !m.inFlightAudit {
		m.sseDirtyAudit = false
		if c := m.dispatchAuditCoalesced(); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyCron && !m.inFlightCron {
		m.sseDirtyCron = false
		nodeID := ""
		if m.tab == TabCron {
			nodeID = m.cronFilterNode
		}
		if c := m.dispatchCronJobsCoalesced(nodeID); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyIncID != "" && m.inFlightIncDetail != m.sseDirtyIncID {
		id := m.sseDirtyIncID
		m.sseDirtyIncID = ""
		if c := m.dispatchIncidentDetailCoalesced(id); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}
	if m.sseDirtyNodeID != "" && m.inFlightNodeCtx != m.sseDirtyNodeID {
		nid := m.sseDirtyNodeID
		m.sseDirtyNodeID = ""
		if c := m.dispatchNodeContextCoalesced(nid); c != nil {
			cmds = append(cmds, c)
			dispatchedAny = true
		}
	}

	if dispatchedAny {
		m.lastSSERefreshAt = now
	}
	if m.hasDirtySSERefresh() && !m.sseFlushScheduled {
		m.sseFlushScheduled = true
		cmds = append(cmds, scheduleSSEFlush(m.streamGen, m.sseDebounceWindow()))
	}
	return cmds
}

func (m *Model) scheduleOrFlushSSERefresh() []tea.Cmd {
	now := m.now()
	win := m.sseDebounceWindow()
	if m.lastSSERefreshAt.IsZero() || now.Sub(m.lastSSERefreshAt) >= win {
		return m.flushDirtySSERefreshes(now)
	}
	if !m.sseFlushScheduled {
		m.sseFlushScheduled = true
		wait := win - now.Sub(m.lastSSERefreshAt)
		if wait < 10*time.Millisecond {
			wait = 10 * time.Millisecond
		}
		return []tea.Cmd{scheduleSSEFlush(m.streamGen, wait)}
	}
	return nil
}

func scheduleSSEFlush(gen int, delay time.Duration) tea.Cmd {
	return tea.Tick(delay, func(time.Time) tea.Msg {
		return sseFlushMsg{gen: gen}
	})
}

// Update handles all Bubble Tea messages, keyboard shortcuts, overlays, and async results.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.resizeViewports()
		m.syncIncidentViewport(false)
		m.syncAskViewport(false)
		m.syncCronViewport(false)
		return m, nil

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd

	case pollTickMsg:
		cmds = append(cmds, schedulePollTick())
		if m.backend != nil && m.overlay == overlayNone {
			if c := m.dispatchOverviewCoalesced(); c != nil {
				cmds = append(cmds, c)
			}
			if m.tab == TabIncidents {
				if c := m.dispatchIncidentsCoalesced(); c != nil {
					cmds = append(cmds, c)
				}
				if c := m.dispatchOverviewIncidentsCoalesced(); c != nil {
					cmds = append(cmds, c)
				}
				if c := m.dispatchAuditCoalesced(); c != nil {
					cmds = append(cmds, c)
				}
			} else if m.tab == TabOverview {
				if c := m.dispatchOverviewIncidentsCoalesced(); c != nil {
					cmds = append(cmds, c)
				}
				if !m.cronUnsupported {
					if c := m.dispatchCronJobsCoalesced(""); c != nil {
						cmds = append(cmds, c)
					}
				}
			} else if m.tab == TabVulns {
				if c := m.dispatchVulnsCoalesced(); c != nil {
					cmds = append(cmds, c)
				}
			} else if m.tab == TabCron && !m.cronUnsupported {
				if c := m.dispatchCronJobsCoalesced(m.cronFilterNode); c != nil {
					cmds = append(cmds, c)
				}
			}
		}
		return m, tea.Batch(cmds...)

	case toastClearMsg:
		if msg.seq == m.toastSeq {
			m.toastText = ""
			m.toastErr = false
		}
		return m, nil

	case overviewLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightOverview = false
		m.loadingOverview = false
		if msg.err != nil {
			m.lastErr = SanitizeTerminalText(msg.err.Error(), false)
			cmds = append(cmds, m.setToast("Overview sync failed: "+m.lastErr, true))
			return m, tea.Batch(cmds...)
		}
		m.lastErr = ""
		m.overview = msg.snap
		m.syncAskBranding()
		if msg.snap != nil && !msg.snap.UpdatedAt.IsZero() {
			m.lastSyncAt = msg.snap.UpdatedAt
		} else {
			m.lastSyncAt = m.now()
		}
		if len(m.nodes()) > 0 {
			m.selectedNodeIdx = clampInt(m.selectedNodeIdx, 0, len(m.nodes())-1)
			if m.cleanNodeID == "" {
				m.cleanNodeID = m.nodes()[m.selectedNodeIdx].ID
			}
			if sel, ok := m.selectedNode(); ok {
				if _, hasPorts := m.portsByNode[sel.ID]; !hasPorts {
					if c := m.dispatchNodeContextCoalesced(sel.ID); c != nil {
						cmds = append(cmds, c)
					}
				}
			}
		}
		return m, tea.Batch(cmds...)

	case nodeContextLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		if m.inFlightNodeCtx == msg.nodeID {
			m.inFlightNodeCtx = ""
		}
		if m.loadingNodeDetail == msg.nodeID {
			m.loadingNodeDetail = ""
		}
		if msg.err == nil {
			m.portsByNode[msg.nodeID] = msg.ports
			m.servicesByNode[msg.nodeID] = msg.services
		}
		return m, nil

	case overviewIncidentsLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightOverviewIncidents = false
		if msg.err == nil {
			m.overviewIncidents = msg.items
			m.overviewIncidentsLoaded = true
		}
		return m, nil

	case incidentsLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightIncidents = false
		if msg.err != nil {
			// Clamp selection against currently filtered items even on fetch errors.
			if filtered := m.filteredIncidents(); len(filtered) > 0 {
				m.selectedIncidentIdx = clampInt(m.selectedIncidentIdx, 0, len(filtered)-1)
			} else {
				m.selectedIncidentIdx = 0
			}
			return m, m.setToast("Incidents load failed: "+msg.err.Error(), true)
		}
		m.incidents = msg.items
		filtered := m.filteredIncidents()
		if len(filtered) > 0 {
			m.selectedIncidentIdx = clampInt(m.selectedIncidentIdx, 0, len(filtered)-1)
			sel := filtered[m.selectedIncidentIdx]
			reset := sel.ID != m.activeIncidentID
			m.activeIncidentID = sel.ID
			m.syncIncidentViewport(reset)
			if c := m.dispatchIncidentDetailCoalesced(sel.ID); c != nil {
				cmds = append(cmds, c)
			}
		} else {
			m.selectedIncidentIdx = 0
			m.activeIncidentID = ""
			m.syncIncidentViewport(true)
		}
		return m, tea.Batch(cmds...)

	case incidentDetailLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		if m.inFlightIncDetail == msg.id {
			m.inFlightIncDetail = ""
		}
		if msg.err == nil && msg.detail != nil {
			m.incidentDetails[msg.id] = msg.detail
			if msg.id == m.activeIncidentID {
				m.syncIncidentViewport(false)
			}
		}
		return m, nil

	case vulnsLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightVulns = false
		m.scanningVulns = false
		if msg.err != nil {
			if filtered := m.filteredVulns(); len(filtered) > 0 {
				m.selectedVulnIdx = clampInt(m.selectedVulnIdx, 0, len(filtered)-1)
			} else {
				m.selectedVulnIdx = 0
			}
			return m, m.setToast("Vulns load failed: "+msg.err.Error(), true)
		}
		m.vulns = msg.items
		filtered := m.filteredVulns()
		if len(filtered) > 0 {
			m.selectedVulnIdx = clampInt(m.selectedVulnIdx, 0, len(filtered)-1)
		} else {
			m.selectedVulnIdx = 0
		}
		return m, nil

	case auditLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightAudit = false
		if msg.err == nil {
			m.auditActions = msg.items
			if m.tab == TabIncidents {
				m.syncIncidentViewport(false)
			}
		}
		return m, nil

	case cronJobsLoadedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.inFlightCron = false
		m.loadingCron = false
		if msg.err != nil {
			if isCronNotFoundErr(msg.err) {
				// Non-fatal graceful degradation when connected to an older Hub without /api/cron.
				m.cronUnsupported = true
				m.cronLoaded = false
				m.cronJobs = nil
				m.cronByNode = make(map[string][]core.CronJob)
				m.selectedCronIdx = 0
				m.syncCronViewport(true)
				return m, nil
			}
			if filtered := m.filteredCronJobs(); len(filtered) > 0 {
				m.selectedCronIdx = clampInt(m.selectedCronIdx, 0, len(filtered)-1)
			} else {
				m.selectedCronIdx = 0
			}
			m.syncCronViewport(false)
			return m, m.setToast("Cron load failed: "+msg.err.Error(), true)
		}
		m.cronUnsupported = false
		m.cronLoaded = true
		if msg.nodeID == "" {
			byNode := make(map[string][]core.CronJob)
			for _, j := range msg.items {
				byNode[j.NodeID] = append(byNode[j.NodeID], j)
			}
			m.cronByNode = byNode
		} else {
			m.cronByNode[msg.nodeID] = append([]core.CronJob(nil), msg.items...)
		}
		if msg.nodeID == "" || msg.nodeID == m.cronFilterNode {
			m.cronJobs = append([]core.CronJob(nil), msg.items...)
		}
		if filtered := m.filteredCronJobs(); len(filtered) > 0 {
			m.selectedCronIdx = clampInt(m.selectedCronIdx, 0, len(filtered)-1)
		} else {
			m.selectedCronIdx = 0
		}
		m.syncCronViewport(false)
		return m, nil

	case actionDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		m.scanningVulns = false
		if !msg.isErr && (msg.resolvedIncidentID != "" || msg.resolvedCleanNodeID != "") {
			for nid, rep := range m.cleanReports {
				if rep == nil {
					continue
				}
				if (msg.resolvedIncidentID != "" && rep.IncidentID == msg.resolvedIncidentID) ||
					(msg.resolvedCleanNodeID != "" && (rep.NodeID == msg.resolvedCleanNodeID || nid == msg.resolvedCleanNodeID)) {
					rep.CanResolve = false
					rep.Executed = true
					rep.Candidates = nil
					rep.TotalReclaimMB = 0
					rep.DiskUsedPct = 0
					rep.DiskFreeMB = 0
				}
			}
			m.cleanSelectedCand = 0
		}
		cmds = append(cmds, m.setToast(msg.toast, msg.isErr))
		if msg.refreshOverview {
			cmds = append(cmds, m.fetchOverviewCmd())
			if !msg.refreshIncidents {
				cmds = append(cmds, m.fetchOverviewIncidentsCmd())
			}
		}
		if msg.refreshIncidents {
			cmds = append(cmds, m.fetchIncidentsCmd(), m.fetchOverviewIncidentsCmd())
		}
		if msg.refreshVulns {
			cmds = append(cmds, m.fetchVulnsCmd())
		}
		if msg.refreshAudit {
			cmds = append(cmds, m.fetchAuditCmd())
		}
		if msg.refreshCron && !m.cronUnsupported {
			cmds = append(cmds, m.fetchCronJobsCmd(""))
		}
		return m, tea.Batch(cmds...)

	case analyzeDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.analyzingIncidentID = ""
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Analyze failed: "+msg.err.Error(), true)
		}
		if msg.inc != nil {
			updated := *msg.inc
			found := false
			for i := range m.incidents {
				if m.incidents[i].ID == updated.ID {
					m.incidents[i] = updated
					found = true
					break
				}
			}
			if !found && msg.id != "" {
				for i := range m.incidents {
					if m.incidents[i].ID == msg.id {
						m.incidents[i] = updated
						break
					}
				}
			}
			for i := range m.overviewIncidents {
				if m.overviewIncidents[i].ID == updated.ID {
					m.overviewIncidents[i] = updated
					break
				}
			}
			var existingSteps []core.AgentStep
			if prev, ok := m.incidentDetails[updated.ID]; ok && prev != nil {
				existingSteps = prev.Steps
			}
			m.incidentDetails[updated.ID] = &IncidentDetail{
				Incident: updated,
				Steps:    existingSteps,
			}
			m.syncIncidentViewport(false)
			cmds = append(cmds,
				m.setToast("Analysis complete: "+truncateDisplay(updated.Title, 30), false),
				m.fetchIncidentDetailCmd(updated.ID),
				m.fetchIncidentsCmd(),
				m.fetchOverviewIncidentsCmd(),
				m.fetchOverviewCmd(),
			)
		} else {
			cmds = append(cmds,
				m.setToast("Analysis complete", false),
				m.fetchIncidentsCmd(),
				m.fetchOverviewIncidentsCmd(),
				m.fetchOverviewCmd(),
			)
		}
		return m, tea.Batch(cmds...)

	case huntDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Threat hunt failed: "+msg.err.Error(), true)
		}
		if msg.inc != nil {
			cmds = append(cmds, m.setToast("Threat hunt found: "+truncateDisplay(msg.inc.Title, 44), false))
			cmds = append(cmds, m.fetchOverviewCmd(), m.fetchIncidentsCmd(), m.fetchOverviewIncidentsCmd())
		} else {
			cmds = append(cmds, m.setToast("Threat hunt clean on "+m.nodeNameByID(msg.nodeID), false))
			cmds = append(cmds, m.fetchOverviewCmd())
		}
		return m, tea.Batch(cmds...)

	case cleanDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.cleanRunning = false
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Smart cleanup failed: "+msg.err.Error(), true)
		}
		if msg.report != nil {
			nodeID := msg.report.NodeID
			if nodeID == "" {
				nodeID = msg.nodeID
			}
			m.cleanReports[nodeID] = msg.report
			m.cleanSelectedCand = 0
			cmds = append(cmds, m.setToast(
				fmt.Sprintf("Cleanup ready: %s reclaimable on %s", formatMB(msg.report.TotalReclaimMB), m.nodeNameByID(nodeID)),
				false,
			))
			cmds = append(cmds, m.fetchOverviewCmd(), m.fetchIncidentsCmd(), m.fetchOverviewIncidentsCmd())
		}
		return m, tea.Batch(cmds...)

	case askDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.askWaiting = false
		if msg.err != nil {
			m.askMessages = append(m.askMessages, askTurn{
				Role:   "vigil",
				NodeID: msg.nodeID,
				Text:   "Error: " + msg.err.Error(),
				At:     m.now(),
				IsErr:  true,
			})
			cmds = append(cmds, m.setToast("Ask error: "+msg.err.Error(), true))
		} else {
			m.askMessages = append(m.askMessages, askTurn{
				Role:   "vigil",
				NodeID: msg.nodeID,
				Text:   strings.TrimSpace(msg.answer),
				At:     m.now(),
			})
		}
		m.syncAskViewport(true)
		return m, tea.Batch(cmds...)

	case killSwitchDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Kill switch failed: "+msg.err.Error(), true)
		}
		if m.overview != nil {
			m.overview.Hub.Paused = msg.paused
		}
		if msg.paused {
			cmds = append(cmds, m.setToast("AI Kill Switch ENGAGED (autonomous AI paused)", false))
		} else {
			cmds = append(cmds, m.setToast("AI Kill Switch RELEASED (AI triage resumed)", false))
		}
		cmds = append(cmds, m.fetchOverviewCmd())
		return m, tea.Batch(cmds...)

	case autonomousModeDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Autonomous mode update failed: "+msg.err.Error(), true)
		}
		if m.overview != nil {
			m.overview.Hub.AutonomousMode = msg.enabled
		}
		if msg.enabled {
			cmds = append(cmds, m.setToast("Autonomous Sentinel Mode ENABLED", false))
		} else {
			cmds = append(cmds, m.setToast("Autonomous Sentinel Mode DISABLED (Supervised)", false))
		}
		cmds = append(cmds, m.fetchOverviewCmd(), m.fetchAuditCmd())
		return m, tea.Batch(cmds...)

	case aiModeDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("AI mode update failed: "+msg.err.Error(), true)
		}
		if m.overview != nil {
			m.overview.Hub.AIMode = msg.mode
		}
		var desc string
		switch msg.mode {
		case core.AIModeEco:
			desc = "AI Mode: ECO (min spend, Protected Core + Clean AI)"
		case core.AIModeDeep:
			desc = "AI Mode: DEEP (full LLM + deep thinking)"
		default:
			desc = "AI Mode: BALANCED (optimal AI, thinking on security)"
		}
		cmds = append(cmds, m.setToast(desc, false), m.fetchOverviewCmd(), m.fetchAuditCmd())
		return m, tea.Batch(cmds...)

	case vulnPatchPlanDoneMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.busyLabel = ""
		if msg.err != nil {
			return m, m.setToast("Patch check failed: "+msg.err.Error(), true)
		}
		if msg.plan == nil {
			return m, m.setToast("No patch plan returned", true)
		}
		p := msg.plan
		risk := strings.ToUpper(strings.TrimSpace(p.RiskLevel))
		if risk == "" {
			risk = "MEDIUM"
		}
		srcTag := "[Tier-0]"
		if strings.EqualFold(p.AnalyzedBy, "llm") {
			srcTag = "[AI]"
		}
		verRange := SanitizeTerminalText(p.Package, false)
		if p.CurrentVersion != "" && p.TargetVersion != "" {
			verRange += " " + SanitizeTerminalText(p.CurrentVersion, false) + " -> " + SanitizeTerminalText(p.TargetVersion, false)
		} else if p.TargetVersion != "" {
			verRange += " -> " + SanitizeTerminalText(p.TargetVersion, false)
		}
		cveCount := len(p.AffectedCVEs)
		if cveCount == 0 {
			cveCount = 1
		}
		target := fmt.Sprintf("%s (%s) · %d CVE(s)", verRange, m.nodeNameByID(p.NodeID), cveCount)

		var planLines []string
		if len(p.ResolvedPackages) > 0 {
			planLines = append(planLines, "Packages: "+strings.Join(p.ResolvedPackages, ", "))
		}
		if len(p.AffectedServices) > 0 {
			planLines = append(planLines, "Services: "+strings.Join(p.AffectedServices, ", "))
		}
		if p.RequiresReboot {
			planLines = append(planLines, "Reboot required: automatic upgrade disabled")
		} else if p.RequiresRestart {
			planLines = append(planLines, "Notice: linked services may need restart after upgrade")
		}
		for _, r := range p.BreakingRisks {
			if strings.TrimSpace(r) != "" {
				planLines = append(planLines, "Risk: "+r)
			}
		}
		for _, s := range p.PostCheckSteps {
			if strings.TrimSpace(s) != "" {
				planLines = append(planLines, "Post-check: "+s)
			}
		}

		title := "Fix / Patch Package"
		if !p.CanPatch {
			title = "Package Patch Blocked / Manual"
			risk = "BLOCKED"
		} else if !p.SafeToApply && risk != "HIGH" {
			risk = "HIGH"
		}
		m.confirm = confirmState{
			kind:    confirmPatchVuln,
			title:   title,
			target:  target,
			risk:    risk,
			summary: strings.TrimSpace(srcTag + " " + p.Summary),
			plan:    strings.Join(planLines, "\n"),
			id:      p.VulnID,
			nodeID:  p.NodeID,
			extra:   p.Package,
			blocked: !p.CanPatch,
		}
		m.overlay = overlayConfirm
		return m, nil

	case streamStartedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		if msg.err != nil || msg.ch == nil {
			m.liveConnected = false
			if m.backend != nil {
				m.streamReconnectAttempt++
				return m, m.scheduleStreamReconnectCmd(msg.gen, m.streamReconnectAttempt)
			}
			return m, nil
		}
		m.liveConnected = true
		m.streamReconnectAttempt = 0
		return m, waitStreamCmd(m.ctx, m.streamGen, msg.ch)

	case streamEventMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.liveConnected = true
		m.streamReconnectAttempt = 0
		m.sseCount++
		m.lastSyncAt = m.now()
		cmds = append(cmds, waitStreamCmd(m.ctx, m.streamGen, msg.ch))

		// Coalesce/debounce SSE-triggered refreshes to prevent HTTP fan-out storms.
		m.sseDirtyOverview = true
		evType := strings.ToLower(msg.ev.Type)
		switch {
		case strings.Contains(evType, "vuln"):
			m.sseDirtyVulns = true
		case strings.Contains(evType, "cron") || strings.Contains(evType, "timer") || strings.Contains(evType, "snapshot"):
			if !m.cronUnsupported {
				m.sseDirtyCron = true
			}
		case strings.Contains(evType, "audit") || strings.Contains(evType, "action") || strings.Contains(evType, "autonomy") || strings.Contains(evType, "ai_mode"):
			m.sseDirtyAudit = true
			m.sseDirtyIncidents = true
		default:
			m.sseDirtyIncidents = true
			if msg.ev.IncidentID != "" && msg.ev.IncidentID == m.activeIncidentID {
				m.sseDirtyIncID = msg.ev.IncidentID
			}
			if m.tab == TabVulns {
				m.sseDirtyVulns = true
			}
			if m.tab == TabCron && !m.cronUnsupported {
				m.sseDirtyCron = true
			}
		}
		if msg.ev.NodeID != "" {
			if sel, ok := m.selectedNode(); ok && sel.ID == msg.ev.NodeID {
				m.sseDirtyNodeID = sel.ID
			}
		}
		cmds = append(cmds, m.scheduleOrFlushSSERefresh()...)
		return m, tea.Batch(cmds...)

	case sseFlushMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.sseFlushScheduled = false
		cmds = append(cmds, m.flushDirtySSERefreshes(m.now())...)
		return m, tea.Batch(cmds...)

	case streamClosedMsg:
		if msg.gen != m.streamGen {
			return m, nil
		}
		m.liveConnected = false
		if m.backend != nil {
			m.streamReconnectAttempt++
			return m, m.scheduleStreamReconnectCmd(msg.gen, m.streamReconnectAttempt)
		}
		return m, nil

	case streamReconnectMsg:
		if msg.gen != m.streamGen || m.backend == nil || m.liveConnected {
			return m, nil
		}
		return m, m.startStreamCmd()

	case hubSwitchedMsg:
		if msg.gen != m.connectGen {
			return m, nil
		}
		m.hubModal.switching = false
		if msg.err != nil {
			m.hubModal.connectErr = SanitizeTerminalText(msg.err.Error(), false)
			return m, m.setToast("Hub switch failed: "+m.hubModal.connectErr, true)
		}
		if msg.backend == nil {
			m.hubModal.connectErr = "hub switch returned no backend"
			return m, m.setToast("Hub switch failed: no backend returned", true)
		}
		m.resetForNewBackend(msg.backend)
		m.overlay = overlayNone
		cmds = append(cmds, m.setToast("Connected to hub "+SanitizeTerminalText(msg.name, false), false))
		cmds = append(cmds, m.bootstrapBackendCmds()...)
		return m, tea.Batch(cmds...)

	case hubConnectStepMsg:
		if msg.gen != m.connectGen {
			return m, nil
		}
		if !msg.step.done {
			if cleanStatus := strings.TrimSpace(SanitizeTerminalText(msg.step.status, false)); cleanStatus != "" {
				m.hubModal.connectStatus = cleanStatus
				m.hubModal.connectLogs = append(m.hubModal.connectLogs, cleanStatus)
				if len(m.hubModal.connectLogs) > 5 {
					m.hubModal.connectLogs = m.hubModal.connectLogs[len(m.hubModal.connectLogs)-5:]
				}
			}
			return m, waitConnectStepCmd(m.ctx, msg.gen, msg.ch)
		}
		m.hubModal.connecting = false
		if msg.step.err != nil {
			m.hubModal.connectErr = SanitizeTerminalText(msg.step.err.Error(), false)
			m.hubModal.connectStatus = ""
			return m, m.setToast("Connect failed: "+m.hubModal.connectErr, true)
		}
		if msg.step.backend == nil {
			m.hubModal.connectErr = "connection completed without a live backend"
			m.hubModal.connectStatus = ""
			return m, m.setToast("Connect failed: no backend returned", true)
		}
		m.resetForNewBackend(msg.step.backend)
		m.overlay = overlayNone
		hubLabel := SanitizeTerminalText(msg.step.name, false)
		if hubLabel == "" {
			hubLabel = SanitizeTerminalText(msg.step.backend.Meta().Name, false)
		}
		if hubLabel == "" {
			hubLabel = "remote hub"
		}
		cmds = append(cmds, m.setToast("Paired & connected to "+hubLabel, false))
		cmds = append(cmds, m.bootstrapBackendCmds()...)
		return m, tea.Batch(cmds...)

	case hubRemovedMsg:
		if msg.err != nil {
			m.hubModal.connectErr = SanitizeTerminalText(msg.err.Error(), false)
			if m.backend == nil {
				m.overlay = overlayHubs
			}
			return m, m.setToast("Remove failed: "+m.hubModal.connectErr, true)
		}
		m.refreshHubLists()
		if len(m.hubModal.hubs) == 0 && m.overlay == overlayHubs {
			m.enterSmartConnectMode()
		}
		return m, m.setToast("Removed saved hub "+SanitizeTerminalText(msg.name, false), false)

	case tea.KeyMsg:
		return m.handleKey(msg)
	}

	return m, nil
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	// Ctrl+C always quits cleanly from anywhere.
	if k == "ctrl+c" {
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		return m, tea.Quit
	}

	// Active overlay always intercepts keys first.
	switch m.overlay {
	case overlayConfirm:
		return m.handleConfirmKey(msg)
	case overlayHubs:
		return m.handleHubModalKey(msg)
	case overlayHelp:
		switch k {
		case "?", "esc", "q", "enter":
			m.overlay = overlayNone
		}
		return m, nil
	}

	// When Ask textinput is focused, route typing directly into it.
	if m.tab == TabAsk && m.askInput.Focused() {
		return m.handleAskFocusedKey(msg)
	}

	// Tab-specific priority keys that intentionally shadow global keys:
	// On Vulns tab, lowercase 'q' quarantines the selected CVE (opens Confirm Modal); 'Q' quits.
	if m.tab == TabVulns && k == "q" {
		return m.handleVulnsKey(msg)
	}

	// Global navigation & utility shortcuts.
	switch k {
	case "q", "Q":
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		return m, tea.Quit
	case "?":
		m.overlay = overlayHelp
		return m, nil
	case "H":
		m.openHubModal()
		return m, nil
	case "P":
		if m.backend == nil {
			return m, m.setToast("Connect to a hub first ([H])", true)
		}
		nextPaused := !m.hubMeta().Paused
		title := "Engage AI Kill Switch"
		risk := "HIGH"
		summary := "Pause all autonomous AI triage, threat hunting, and remediation across this hub. Passive $0 telemetry stays active."
		if !nextPaused {
			title = "Release AI Kill Switch"
			risk = "MEDIUM"
			summary = "Resume AI triage and operator-approved remediations on this hub."
		}
		m.confirm = confirmState{
			kind:    confirmKillSwitch,
			title:   title,
			target:  m.hubMeta().Name,
			risk:    risk,
			summary: summary,
			boolVal: nextPaused,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "A":
		if m.backend == nil {
			return m, m.setToast("Connect to a hub first ([H])", true)
		}
		if _, ok := m.backend.(AutonomousModeBackend); !ok {
			return m, m.setToast("Connected hub does not support Autonomous Mode toggle", true)
		}
		nextAuto := !m.hubMeta().AutonomousMode
		title := "Enable Autonomous Sentinel Mode"
		risk := "MEDIUM"
		summary := "Allow vigil to automatically remediate verified incidents (with PolicyGuard anti-lockout & 24h Undo), auto-close non-sensitive benign noise, and contain/cloud-lock confirmed MAYDAY compromises. Press [P] at any time to pause."
		if !nextAuto {
			title = "Disable Autonomous Sentinel Mode"
			risk = "LOW"
			summary = "Return to Supervised mode where mutating actions and MAYDAY interventions require operator confirmation."
		}
		m.confirm = confirmState{
			kind:    confirmAutonomousMode,
			title:   title,
			target:  m.hubMeta().Name,
			risk:    risk,
			summary: summary,
			boolVal: nextAuto,
		}
		m.overlay = overlayConfirm
		return m, nil
	case "M":
		if m.backend == nil {
			return m, m.setToast("Connect to a hub first ([H])", true)
		}
		if _, ok := m.backend.(AIModeBackend); !ok {
			return m, m.setToast("Connected hub does not support AI mode switching", true)
		}
		next := nextAIMode(m.hubMeta().AIMode)
		m.busyLabel = "Updating AI mode (" + next + ")..."
		return m, m.setAIModeCmd(next)
	case "/":
		return m.jumpToAskForSelectedNode()
	case "1", "f1":
		return m.switchTab(TabOverview)
	case "2", "f2":
		return m.switchTab(TabIncidents)
	case "3", "f3":
		return m.switchTab(TabVulns)
	case "4", "f4":
		return m.switchTab(TabCleanup)
	case "5", "f5":
		return m.switchTab(TabAsk)
	case "6", "f6":
		return m.switchTab(TabCron)
	case "tab", "]":
		return m.switchTab((m.tab + 1) % tabCount)
	case "shift+tab", "[":
		return m.switchTab((m.tab + tabCount - 1) % tabCount)
	case "R":
		if m.backend != nil {
			cronNode := ""
			if m.tab == TabCron {
				cronNode = m.cronFilterNode
			}
			return m, tea.Batch(
				m.setToast("Refreshing fleet telemetry...", false),
				m.fetchOverviewCmd(),
				m.fetchOverviewIncidentsCmd(),
				m.fetchIncidentsCmd(),
				m.fetchVulnsCmd(),
				m.fetchAuditCmd(),
				m.fetchCronJobsCmd(cronNode),
			)
		}
		return m, nil
	}

	// Delegate remaining keys to the active tab.
	switch m.tab {
	case TabOverview:
		return m.handleOverviewKey(msg)
	case TabIncidents:
		return m.handleIncidentsKey(msg)
	case TabVulns:
		return m.handleVulnsKey(msg)
	case TabCleanup:
		return m.handleCleanupKey(msg)
	case TabAsk:
		return m.handleAskUnfocusedKey(msg)
	case TabCron:
		return m.handleCronKey(msg)
	}
	return m, nil
}

func (m Model) switchTab(target Tab) (tea.Model, tea.Cmd) {
	if target < TabOverview || target >= tabCount {
		target = TabOverview
	}
	m.tab = target
	var cmds []tea.Cmd
	if target != TabAsk {
		m.askInput.Blur()
	}
	switch target {
	case TabOverview:
		if m.backend != nil {
			cmds = append(cmds, m.fetchOverviewCmd(), m.fetchOverviewIncidentsCmd())
			if sel, ok := m.selectedNode(); ok {
				cmds = append(cmds, m.fetchNodeContextCmd(sel.ID))
			}
			if !m.cronLoaded && !m.cronUnsupported {
				cmds = append(cmds, m.fetchCronJobsCmd(""))
			}
		}
	case TabIncidents:
		if m.backend != nil {
			cmds = append(cmds, m.fetchIncidentsCmd(), m.fetchOverviewIncidentsCmd(), m.fetchAuditCmd())
		}
		m.syncIncidentViewport(false)
	case TabVulns:
		if m.backend != nil {
			cmds = append(cmds, m.fetchVulnsCmd())
		}
	case TabCleanup:
		if m.cleanNodeID == "" {
			if sel, ok := m.selectedNode(); ok {
				m.cleanNodeID = sel.ID
			}
		}
	case TabAsk:
		m.syncAskViewport(false)
	case TabCron:
		if m.backend != nil {
			cmds = append(cmds, m.fetchCronJobsCmd(m.cronFilterNode))
		}
		m.syncCronViewport(false)
	}
	return m, tea.Batch(cmds...)
}

func (m Model) jumpToAskForSelectedNode() (tea.Model, tea.Cmd) {
	if sel, ok := m.selectedNode(); ok {
		m.askNodeID = sel.ID
	}
	m.tab = TabAsk
	cmd := m.askInput.Focus()
	m.syncAskViewport(false)
	return m, cmd
}
