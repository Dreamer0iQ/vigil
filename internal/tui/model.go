package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultWidth        = 120
	defaultHeight       = 36
	pollInterval        = 15 * time.Second
	toastDuration       = 4500 * time.Millisecond
	sseDebounceInterval = 500 * time.Millisecond
)

const (
	incidentFilterActionable = "actionable"
	incidentFilterOpenAll    = "open"
	incidentFilterResolved   = "resolved"
	incidentFilterAll        = ""
)

var askQuickPrompts = []quickPrompt{
	{
		Key:    "d",
		Label:  "Disk check",
		Prompt: "Analyze disk usage on this host and list safe cache/log cleanup opportunities without touching user or database data.",
	},
	{
		Key:    "t",
		Label:  "24h Threats",
		Prompt: "Summarize security alerts, suspicious logins, anomalous processes, and threats observed over the last 24 hours.",
	},
	{
		Key:    "k",
		Label:  "Priority KEV patches",
		Prompt: "List the highest-priority CISA KEV and internet-exposed CVEs to patch first, with exact remediation steps.",
	},
}

// Model implements tea.Model for the Vigil Sentinel TUI.
type Model struct {
	ctx                    context.Context
	backend                Backend
	hubMgr                 HubManager
	version                string
	updateAvailableVersion string
	tab                    Tab
	width                  int
	height                 int
	nowFn                  func() time.Time
	streamCtrl             *streamControl
	streamGen              int
	connectCtrl            *streamControl
	connectGen             int

	// Live / sync status & SSE refresh coalescing
	liveConnected             bool
	sseCount                  int
	loadingOverview           bool
	lastSyncAt                time.Time
	lastErr                   string
	sseDebounce               time.Duration
	lastSSERefreshAt          time.Time
	sseFlushScheduled         bool
	sseDirtyOverview          bool
	sseDirtyIncidents         bool
	sseDirtyVulns             bool
	sseDirtyAudit             bool
	sseDirtyCron              bool
	sseDirtyIncID             string
	sseDirtyNodeID            string
	inFlightOverview          bool
	inFlightOverviewIncidents bool
	inFlightIncidents         bool
	inFlightVulns             bool
	inFlightAudit             bool
	inFlightCron              bool
	inFlightNodeCtx           string
	inFlightIncDetail         string
	streamReconnectAttempt    int
	streamReconnectDelay      func(int) time.Duration

	// Fleet / Overview
	overview                *OverviewSnapshot
	overviewIncidents       []core.Incident
	overviewIncidentsLoaded bool
	selectedNodeIdx         int
	portsByNode             map[string][]core.PortExposure
	servicesByNode          map[string][]core.ServiceStatus
	loadingNodeDetail       string

	// Incidents
	incidents            []core.Incident
	incidentFilterStatus string // "actionable", "open", "resolved", or "" (all)
	incidentFilterNode   string // "" (all) or nodeID
	selectedIncidentIdx  int
	incidentDetails      map[string]*IncidentDetail
	activeIncidentID     string
	analyzingIncidentID  string
	showTrace            bool
	incidentVP           viewport.Model
	auditActions         []core.ActionRecord

	// Vulns
	vulns              []core.VulnFinding
	vulnKEVExposedOnly bool
	vulnFilterNode     string
	selectedVulnIdx    int
	scanningVulns      bool

	// Cleanup
	cleanNodeID       string
	cleanReports      map[string]*CleanReport
	cleanRunning      bool
	cleanSelectedCand int

	// Ask
	askNodeID   string
	askMessages []askTurn
	askInput    textInput
	askVP       viewport.Model
	askWaiting  bool

	// Cron & Systemd Timers
	cronJobs                 []core.CronJob
	cronByNode               map[string][]core.CronJob
	cronFilterSuspiciousOnly bool
	cronFilterNode           string
	selectedCronIdx          int
	cronVP                   viewport.Model
	loadingCron              bool
	cronUnsupported          bool
	cronLoaded               bool

	// Shared widgets & notifications
	spin      spinner.Model
	busyLabel string
	toastText string
	toastErr  bool
	toastSeq  int

	// Overlays
	overlay  overlayKind
	confirm  confirmState
	hubModal hubModalState
}

// NewModel creates a ready-to-run Vigil TUI model for interactive use or unit testing.
func NewModel(opts Options) Model {
	sp := spinner.New(
		spinner.WithSpinner(spinner.MiniDot),
		spinner.WithStyle(lipgloss.NewStyle().Foreground(colEmerald)),
	)

	askIn := newTextInput()
	askIn.Prompt = "❯ "
	askIn.Placeholder = "Ask LLM via vigil (English / Russian)... (Enter sends, Tab switches tabs, Esc unfocuses)"
	askIn.PromptStyle = stEmeraldBold
	askIn.TextStyle = stText
	askIn.PlaceholderStyle = stDim
	askIn.CharLimit = 2000
	askIn.Width = 60

	targetIn := newTextInput()
	targetIn.Prompt = "ssh ❯ "
	targetIn.Placeholder = "user@host[:port] or ~/.ssh/config alias"
	targetIn.PromptStyle = stEmeraldBold
	targetIn.TextStyle = stText
	targetIn.PlaceholderStyle = stDim
	targetIn.CharLimit = 256
	targetIn.Width = 44

	nameIn := newTextInput()
	nameIn.Prompt = "name ❯ "
	nameIn.Placeholder = "optional hub name (auto-detected if blank)"
	nameIn.PromptStyle = stCyan
	nameIn.TextStyle = stText
	nameIn.PlaceholderStyle = stDim
	nameIn.CharLimit = 64
	nameIn.Width = 44

	initTab := opts.InitialTab
	if initTab < TabOverview || initTab >= tabCount {
		initTab = TabOverview
	}

	m := Model{
		ctx:                    context.Background(),
		backend:                opts.Backend,
		hubMgr:                 opts.HubManager,
		version:                opts.Version,
		updateAvailableVersion: opts.UpdateAvailableVersion,
		tab:                    initTab,
		width:                  defaultWidth,
		height:                 defaultHeight,
		nowFn:                  time.Now,
		streamCtrl:             &streamControl{},
		connectCtrl:            &streamControl{},
		sseDebounce:            sseDebounceInterval,
		portsByNode:            make(map[string][]core.PortExposure),
		servicesByNode:         make(map[string][]core.ServiceStatus),
		incidentFilterStatus:   incidentFilterActionable,
		incidentDetails:        make(map[string]*IncidentDetail),
		incidentVP:             viewport.New(60, 20),
		cleanReports:           make(map[string]*CleanReport),
		askInput:               askIn,
		askVP:                  viewport.New(80, 16),
		cronByNode:             make(map[string][]core.CronJob),
		cronVP:                 viewport.New(60, 20),
		spin:                   sp,
		hubModal: hubModalState{
			targetInput: targetIn,
			nameInput:   nameIn,
		},
	}

	if initTab == TabAsk && opts.Backend != nil {
		m.askInput.Focus()
	}

	if opts.Backend == nil {
		m.openHubModal()
	}

	m.resizeViewports()
	m.syncAskBranding()
	m.syncAskViewport(false)
	m.syncCronViewport(false)
	return m
}

// Run launches the interactive full-screen Vigil TUI until the user quits or ctx is canceled.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m := NewModel(opts)
	m.ctx = ctx

	p := tea.NewProgram(
		m,
		tea.WithAltScreen(),
		tea.WithContext(ctx),
	)
	finalModel, err := p.Run()
	if fm, ok := finalModel.(Model); ok {
		fm.streamCtrl.Cancel()
		fm.connectCtrl.Cancel()
	}
	return err
}

// Init kicks off initial data fetching, SSE subscription, spinner, and fallback poll ticker.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{
		m.spin.Tick,
		schedulePollTick(),
	}
	if m.backend != nil {
		cmds = append(cmds, m.bootstrapBackendCmds()...)
	}
	return tea.Batch(cmds...)
}

func (m Model) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m Model) isWide() bool {
	return m.width >= 104
}

func (m Model) workspaceHeight() int {
	h := m.height - 4 // 3-line header (brand, tabs, divider) + 1-line footer
	if h < 8 {
		return 8
	}
	return h
}

func (m Model) hubMeta() HubMeta {
	if m.overview != nil && (m.overview.Hub.Name != "" || m.overview.Hub.SSHTarget != "" || m.overview.Hub.Version != "" || m.overview.Hub.LLMModel != "") {
		return m.overview.Hub
	}
	if m.backend != nil {
		return m.backend.Meta()
	}
	return HubMeta{
		Name:      "no hub",
		AuthLabel: "disconnected",
		Version:   m.version,
	}
}

func (m Model) llmModelName() string {
	return strings.TrimSpace(SanitizeTerminalText(m.hubMeta().LLMModel, false))
}

func (m Model) llmProviderName() string {
	return strings.TrimSpace(SanitizeTerminalText(m.hubMeta().LLMProvider, false))
}

func (m Model) shortLLMDisplayName() string {
	model := m.llmModelName()
	if model == "" {
		return ""
	}
	low := strings.ToLower(model)
	switch {
	case strings.Contains(low, "deepseek"):
		return "DeepSeek"
	case strings.Contains(low, "claude"):
		return "Claude"
	case strings.Contains(low, "gpt"):
		return "GPT"
	case strings.Contains(low, "gemini"):
		return "Gemini"
	case strings.Contains(low, "qwen"):
		return "Qwen"
	case strings.Contains(low, "llama"):
		return "Llama"
	case strings.Contains(low, "mistral"):
		return "Mistral"
	case strings.Contains(low, "grok"):
		return "Grok"
	default:
		// Strip provider prefix like "openai/foo" and keep concise label.
		if idx := strings.LastIndex(model, "/"); idx >= 0 && idx+1 < len(model) {
			model = model[idx+1:]
		}
		return truncateDisplay(model, 14)
	}
}

func (m Model) askPanelTitle() string {
	model := m.llmModelName()
	prov := m.llmProviderName()
	if model == "" {
		return "ASK · LLM wrapper (unconfigured)"
	}
	if prov != "" {
		return fmt.Sprintf("ASK · %s (%s) via vigil", model, prov)
	}
	return fmt.Sprintf("ASK · %s via vigil", model)
}

func (m *Model) syncAskBranding() {
	model := m.llmModelName()
	if model != "" {
		m.askInput.Placeholder = fmt.Sprintf("Ask %s via vigil (English / Russian)... (Enter sends, Tab switches tabs, Esc unfocuses)", model)
	} else {
		m.askInput.Placeholder = "Ask LLM via vigil (English / Russian)... (Enter sends, Tab switches tabs, Esc unfocuses)"
	}
	if len(m.askMessages) == 0 && !m.askWaiting {
		m.syncAskViewport(false)
	}
}

func (m Model) nodes() []NodeRow {
	if m.overview == nil {
		return nil
	}
	return m.overview.Nodes
}

func (m Model) selectedNode() (NodeRow, bool) {
	ns := m.nodes()
	if len(ns) == 0 {
		return NodeRow{}, false
	}
	idx := clampInt(m.selectedNodeIdx, 0, len(ns)-1)
	return ns[idx], true
}

func (m Model) nodeNameByID(id string) string {
	if id == "" {
		return "all"
	}
	for _, n := range m.nodes() {
		if n.ID == id {
			if n.Name != "" {
				return SanitizeTerminalText(n.Name, false)
			}
			return SanitizeTerminalText(n.ID, false)
		}
	}
	return SanitizeTerminalText(id, false)
}

func (m Model) activeCleanNodeID() string {
	if m.cleanNodeID != "" {
		return m.cleanNodeID
	}
	if n, ok := m.selectedNode(); ok {
		return n.ID
	}
	return ""
}

func (m Model) cleanNodeRow() (NodeRow, bool) {
	id := m.activeCleanNodeID()
	for _, n := range m.nodes() {
		if n.ID == id {
			return n, true
		}
	}
	return m.selectedNode()
}

func (m *Model) resetForNewBackend(b Backend) {
	m.streamCtrl.Cancel()
	m.streamGen++
	m.backend = b
	m.liveConnected = false
	m.sseCount = 0
	m.lastSSERefreshAt = time.Time{}
	m.sseFlushScheduled = false
	m.sseDirtyOverview = false
	m.sseDirtyIncidents = false
	m.sseDirtyVulns = false
	m.sseDirtyAudit = false
	m.sseDirtyCron = false
	m.sseDirtyIncID = ""
	m.sseDirtyNodeID = ""
	m.inFlightOverview = false
	m.inFlightOverviewIncidents = false
	m.inFlightIncidents = false
	m.inFlightVulns = false
	m.inFlightAudit = false
	m.inFlightCron = false
	m.inFlightNodeCtx = ""
	m.inFlightIncDetail = ""
	m.streamReconnectAttempt = 0
	m.overview = nil
	m.overviewIncidents = nil
	m.overviewIncidentsLoaded = false
	m.selectedNodeIdx = 0
	m.portsByNode = make(map[string][]core.PortExposure)
	m.servicesByNode = make(map[string][]core.ServiceStatus)
	m.incidents = nil
	m.incidentDetails = make(map[string]*IncidentDetail)
	m.selectedIncidentIdx = 0
	m.activeIncidentID = ""
	m.analyzingIncidentID = ""
	m.auditActions = nil
	m.vulns = nil
	m.selectedVulnIdx = 0
	m.cleanNodeID = ""
	m.cleanReports = make(map[string]*CleanReport)
	m.cleanRunning = false
	m.askNodeID = ""
	m.askMessages = nil
	m.askWaiting = false
	m.askInput.Reset()
	m.askInput.Blur()
	m.cronJobs = nil
	m.cronByNode = make(map[string][]core.CronJob)
	m.cronFilterNode = ""
	m.selectedCronIdx = 0
	m.loadingCron = false
	m.cronUnsupported = false
	m.cronLoaded = false
	m.lastErr = ""
	m.busyLabel = ""
	m.syncAskBranding()
	m.syncIncidentViewport(true)
	m.syncAskViewport(true)
	m.syncCronViewport(true)
}

func (m *Model) bootstrapBackendCmds() []tea.Cmd {
	if m.backend == nil {
		return nil
	}
	m.loadingOverview = true
	m.loadingCron = true
	m.inFlightOverview = true
	m.inFlightOverviewIncidents = true
	m.inFlightIncidents = true
	m.inFlightVulns = true
	m.inFlightAudit = true
	m.inFlightCron = true
	return []tea.Cmd{
		m.fetchOverviewCmd(),
		m.fetchOverviewIncidentsCmd(),
		m.fetchIncidentsCmd(),
		m.fetchVulnsCmd(),
		m.fetchAuditCmd(),
		m.fetchCronJobsCmd(""),
		m.startStreamCmd(),
	}
}

func (m *Model) setToast(text string, isErr bool) tea.Cmd {
	m.toastSeq++
	m.toastText = SanitizeTerminalText(text, false)
	m.toastErr = isErr
	seq := m.toastSeq
	return tea.Tick(toastDuration, func(time.Time) tea.Msg {
		return toastClearMsg{seq: seq}
	})
}

func (m *Model) resizeViewports() {
	wsH := m.workspaceHeight()

	// Incident dossier viewport dimensions.
	var incW, incH int
	if m.isWide() {
		leftW := (m.width * 42) / 100
		rightW := m.width - leftW
		incW = rightW - 4
		incH = wsH - 6 // panel border(2) + header(2) + action bar(2)
	} else {
		topH := (wsH * 40) / 100
		if topH < 6 {
			topH = 6
		}
		botH := wsH - topH
		incW = m.width - 4
		incH = botH - 6
	}
	if incW < 20 {
		incW = 20
	}
	if incH < 4 {
		incH = 4
	}
	m.incidentVP.Width = incW
	m.incidentVP.Height = incH

	// Cron inspector viewport dimensions.
	cronPaneH := wsH
	if wsH >= 10 {
		cronPaneH = wsH - 1 // 1-line header filter bar
	}
	var cronW, cronH int
	if m.isWide() {
		leftW := (m.width * 45) / 100
		rightW := m.width - leftW
		cronW = rightW - 4
		cronH = cronPaneH - 6
	} else {
		topH := (cronPaneH * 42) / 100
		if topH < 4 {
			topH = 4
		}
		botH := cronPaneH - topH
		if botH < 4 {
			botH = 4
		}
		cronW = m.width - 4
		cronH = botH - 6
	}
	if cronW < 20 {
		cronW = 20
	}
	if cronH < 2 {
		cronH = 2
	}
	m.cronVP.Width = cronW
	m.cronVP.Height = cronH

	// Ask AI viewport & input dimensions.
	askW := m.width - 4
	if askW < 20 {
		askW = 20
	}
	askH := wsH - 9 // top context bar(3) + panel border(2)+header(2) + input box(3) - overlap
	if askH < 4 {
		askH = 4
	}
	m.askVP.Width = askW
	m.askVP.Height = askH
	inW := m.width - 10
	if inW < 16 {
		inW = 16
	}
	m.askInput.Width = inW

	// Hub Smart Connect inputs (cap cleanly for narrow terminals down to 40x12).
	effW := m.width
	if effW < 40 {
		effW = 40
	}
	maxModalW := effW - 2
	modalW := clampInt(effW-4, min(48, maxModalW), min(78, maxModalW))
	hubInW := clampInt(modalW-16, 12, 54)
	m.hubModal.targetInput.Width = hubInW
	m.hubModal.nameInput.Width = hubInW
}

// --- Top-Level View Renderer ---

// View renders the complete Sentinel Terminal UI frame.
func (m Model) View() string {
	w := m.width
	h := m.height
	if w < 40 {
		w = 40
	}
	if h < 12 {
		h = 12
	}

	header := m.renderHeader(w)
	var body string
	switch m.tab {
	case TabOverview:
		body = m.renderOverview(w, m.workspaceHeight())
	case TabIncidents:
		body = m.renderIncidents(w, m.workspaceHeight())
	case TabVulns:
		body = m.renderVulns(w, m.workspaceHeight())
	case TabCleanup:
		body = m.renderCleanup(w, m.workspaceHeight())
	case TabAsk:
		body = m.renderAsk(w, m.workspaceHeight())
	case TabCron:
		body = m.renderCron(w, m.workspaceHeight())
	}
	footer := m.renderFooter(w)

	base := lipgloss.JoinVertical(lipgloss.Left, header, body, footer)

	switch m.overlay {
	case overlayConfirm:
		return m.renderConfirmOverlay(w, h)
	case overlayHubs:
		return m.renderHubOverlay(w, h)
	case overlayHelp:
		return m.renderHelpOverlay(w, h)
	default:
		return base
	}
}

func (m Model) renderHeader(w int) string {
	meta := m.hubMeta()

	// Line 1: ◎ vigil · <hub-name> (ssh-key ✓ user@host) · ● LIVE [· ⏸ PAUSED] · Nodes X/Y · Alerts N · AI $X/$Y
	brand := stBrandMark.Render("◎") + " " + stBrand.Render("vigil")
	hubName := strings.TrimSpace(SanitizeTerminalText(meta.Name, false))
	if hubName == "" {
		hubName = "local"
	}
	authPart := truncateDisplay(meta.AuthLabel, 18)
	targetPart := truncateDisplay(meta.SSHTarget, 32)
	var connLabel string
	switch {
	case authPart != "" && targetPart != "":
		connLabel = stEmerald.Render(authPart) + " " + stDim.Render(targetPart)
	case authPart != "":
		connLabel = stEmerald.Render(authPart)
	case targetPart != "":
		connLabel = stDim.Render(targetPart)
	}
	hubMax := 20
	if w < 56 {
		hubMax = 10
	}
	left := brand + stFaint.Render(" · ") + stTextBold.Render(truncateDisplay(hubName, hubMax))
	if connLabel != "" && w >= 92 {
		left += " " + stDim.Render("(") + connLabel + stDim.Render(")")
	} else if authPart != "" && w >= 72 {
		left += " " + stEmerald.Render(authPart)
	}

	var rightParts []string
	// Connection status pill (highest priority)
	switch {
	case m.backend == nil:
		rightParts = append(rightParts, stRedBold.Render("✕ NO HUB"))
	case m.liveConnected:
		rightParts = append(rightParts, stEmeraldBold.Render("● LIVE"))
	case m.backend.Connected():
		rightParts = append(rightParts, stAmber.Render("◌ SYNC"))
	default:
		rightParts = append(rightParts, stRed.Render("● OFFLINE"))
	}

	// Kill switch and Autonomous Sentinel Mode badges prioritized right after connection status.
	if meta.Paused {
		rightParts = append(rightParts, stPausedBadge.Render("⏸ PAUSED"))
	}
	if meta.AutonomousMode {
		rightParts = append(rightParts, stAutoBadge.Render("⚡ AUTO"))
	}
	if m.backend != nil && (w >= 76 || meta.AIMode != "") {
		switch strings.ToLower(strings.TrimSpace(meta.AIMode)) {
		case core.AIModeEco:
			rightParts = append(rightParts, stModeEcoBadge.Render("ECO"))
		case core.AIModeDeep:
			rightParts = append(rightParts, stModeDeepBadge.Render("DEEP"))
		default:
			rightParts = append(rightParts, stModeBalBadge.Render("BAL"))
		}
	}

	// Fleet node count
	onlineCount := 0
	totalNodes := len(m.nodes())
	for _, n := range m.nodes() {
		if n.Status == core.NodeStatusOnline {
			onlineCount++
		}
	}
	nodeColor := stEmerald
	if totalNodes == 0 {
		nodeColor = stDim
	} else if onlineCount < totalNodes {
		nodeColor = stAmber
	}
	rightParts = append(rightParts, stMuted.Render("Nodes ")+nodeColor.Render(fmt.Sprintf("%d/%d", onlineCount, totalNodes)))

	// Actionable alerts count (excludes benign_noise when known)
	actionableInc, openCrit := m.actionableAlertCounts()
	if openCrit > 0 {
		rightParts = append(rightParts, stRedBold.Render(fmt.Sprintf("Alerts %d (%d CRIT)", actionableInc, openCrit)))
	} else if actionableInc > 0 {
		rightParts = append(rightParts, stAmberBold.Render(fmt.Sprintf("Alerts %d actionable", actionableInc)))
	} else {
		rightParts = append(rightParts, stDim.Render("Alerts 0"))
	}

	// LLM Spend / Budget
	if w >= 88 && (meta.DailyBudgetUSD > 0 || meta.DailySpendUSD > 0) {
		spendStr := fmt.Sprintf("LLM $%.2f/$%.2f", meta.DailySpendUSD, meta.DailyBudgetUSD)
		spendStyle := stCyan
		if meta.DailyBudgetUSD > 0 && meta.DailySpendUSD/meta.DailyBudgetUSD >= 0.85 {
			spendStyle = stAmberBold
		}
		rightParts = append(rightParts, spendStyle.Render(spendStr))
	}

	// Passive release notification pill (trimmed first on narrow terminals).
	updVer := strings.TrimSpace(SanitizeTerminalText(m.updateAvailableVersion, false))
	if updVer == "" && meta.UpdateAvailable {
		updVer = strings.TrimSpace(SanitizeTerminalText(meta.LatestVersion, false))
	}
	if updVer != "" && w >= 100 {
		rightParts = append(rightParts, stAmber.Render("↑ "+truncateDisplay(updVer, 14)+" · vigil upd"))
	}

	sep := stFaint.Render(" · ")
	right := strings.Join(rightParts, sep)
	// If line 1 is too wide for narrow terminals, trim least urgent segments gracefully.
	for lipgloss.Width(left)+lipgloss.Width(right)+2 > w && len(rightParts) > 2 {
		rightParts = rightParts[:len(rightParts)-1]
		right = strings.Join(rightParts, sep)
	}
	line1 := joinLeftRight(left, right, w)

	// Line 2: Tab strip + right-aligned [H] Hubs [?] Help (responsive across 40..144+ cols)
	tabDefs := []struct {
		t     Tab
		num   string
		label string
		short string
		badge int
	}{
		{TabOverview, "1", "Overview", "Ov", 0},
		{TabIncidents, "2", "Incidents", "Inc", actionableInc},
		{TabVulns, "3", "Vulns", "Vln", m.openVulnsCount()},
		{TabCleanup, "4", "Cleanup", "Cln", 0},
		{TabAsk, "5", "Ask", "Ask", 0},
		{TabCron, "6", "Cron", "Crn", m.suspiciousCronCount()},
	}
	buildTabStrip := func(padded, showBadges, shortLabels bool) string {
		tabs := make([]string, 0, len(tabDefs))
		actStyle := stTabActive
		inactStyle := stTabInactive
		if !padded {
			actStyle = stTabActive.Padding(0, 0)
			inactStyle = stTabInactive.Padding(0, 0)
		}
		for _, td := range tabDefs {
			label := td.label
			if shortLabels {
				label = td.short
			} else if showBadges && td.badge > 0 {
				label = fmt.Sprintf("%s %d", td.label, td.badge)
			}
			keyStr := "[" + td.num + "]"
			sp := " "
			if shortLabels {
				sp = ""
			}
			if m.tab == td.t {
				tabs = append(tabs, actStyle.Render(stTabActiveKey.Render(keyStr)+sp+label))
			} else {
				tabs = append(tabs, inactStyle.Render(stTabInactiveKey.Render(keyStr)+sp+label))
			}
		}
		return strings.Join(tabs, " ")
	}

	fullRight := stKeyCap.Render(" H ") + " " + stMuted.Render("Hubs") + "  " +
		stKeyCap.Render(" ? ") + " " + stMuted.Render("Help")
	compactRight := stDim.Render("[H] [?]")

	tabStrip := buildTabStrip(true, w >= 104, false)
	rightActions := fullRight
	if lipgloss.Width(tabStrip)+lipgloss.Width(rightActions)+2 > w {
		rightActions = compactRight
	}
	if lipgloss.Width(tabStrip)+lipgloss.Width(rightActions)+1 > w {
		// Drop horizontal tab padding while preserving full labels ([1] Overview .. [6] Cron) at 80 cols.
		tabStrip = buildTabStrip(false, false, false)
	}
	if lipgloss.Width(tabStrip)+lipgloss.Width(rightActions)+1 > w {
		// Ultra-narrow terminal (e.g. 40 cols): compact short tab labels.
		tabStrip = buildTabStrip(false, false, true)
		if lipgloss.Width(tabStrip)+lipgloss.Width(rightActions)+1 > w {
			rightActions = ""
		}
	}
	line2 := joinLeftRight(tabStrip, rightActions, w)
	divider := lipgloss.NewStyle().Foreground(colBorder).Render(strings.Repeat("─", w))

	return lipgloss.JoinVertical(lipgloss.Left, line1, line2, divider)
}

func (m Model) actionableAlertCounts() (actionable, crit int) {
	// If we have an unfiltered fleet incident list loaded, compute exact actionable & CRIT counts
	// excluding benign_noise (while honoring larger server-side overview counts when truncated).
	src := m.incidents
	useLocalList := m.incidentFilterNode == "" && m.incidentFilterStatus != incidentFilterResolved && len(m.incidents) > 0
	if m.overviewIncidentsLoaded {
		src = m.overviewIncidents
		useLocalList = len(src) > 0
	}
	if useLocalList {
		openSeen := 0
		benignSeen := 0
		actSeen := 0
		critSeen := 0
		for _, inc := range src {
			if inc.Status != core.IncidentStatusOpen && inc.Status != core.IncidentStatusResolving {
				continue
			}
			openSeen++
			if inc.Verdict == core.VerdictBenignNoise {
				benignSeen++
				continue
			}
			actSeen++
			if effectiveIncidentPriority(inc) == "CRIT" {
				critSeen++
			}
		}
		if m.overview != nil && m.overview.HasActionableCounts && m.overview.OpenIncidents > openSeen {
			return m.overview.ActionableIncidents, m.overview.ActionableCritical
		}
		if m.overview != nil && m.overview.OpenIncidents > openSeen {
			act := m.overview.OpenIncidents - benignSeen
			if act < actSeen {
				act = actSeen
			}
			return act, max(m.overview.OpenCritical, critSeen)
		}
		return actSeen, critSeen
	}
	if m.overview != nil {
		if m.overview.HasActionableCounts {
			return m.overview.ActionableIncidents, m.overview.ActionableCritical
		}
		return m.overview.OpenIncidents, m.overview.OpenCritical
	}
	return 0, 0
}

func (m Model) openVulnsCount() int {
	if m.overview != nil && m.overview.OpenVulns > 0 {
		return m.overview.OpenVulns
	}
	c := 0
	for _, v := range m.vulns {
		if v.Status == core.VulnStatusOpen || v.Status == "" {
			c++
		}
	}
	return c
}

func (m Model) renderFooter(w int) string {
	var hints string
	switch m.tab {
	case TabOverview:
		hints = "↑/↓ Node · s Scan · c Clean · h Hunt · / Ask · A Auto · M Mode · P Pause · r Refresh · q Quit"
	case TabIncidents:
		hints = "↑/↓ Select · Enter/a Resolve · g Analyze · m Mute · T Trust · t Trace · u Undo · f Filter · n Node · q Quit"
	case TabVulns:
		hints = "↑/↓ Select · k KEV/Exp · n Node · S Rescan · q Quarantine · x Accept · Q Quit"
	case TabCleanup:
		hints = "n Node · r Analyze · Enter Execute Safe Plan · ↑/↓ Candidates · q Quit"
	case TabAsk:
		hints = "1-6/Tab Switch Tab · i/Enter Type · Esc Unfocus · d/t/k Quick · ↑/↓ Scroll · q Quit"
	case TabCron:
		hints = "↑/↓ Select · f All/Suspicious · n Node · PgUp/Dn Scroll · r Refresh · q Quit"
	}

	var right string
	switch {
	case m.busyLabel != "":
		right = m.spin.View() + " " + stCyan.Render(truncateDisplay(m.busyLabel, 38))
	case m.cleanRunning:
		right = m.spin.View() + " " + stCyan.Render("Analyzing disk hygiene...")
	case m.askWaiting:
		llmLbl := m.shortLLMDisplayName()
		if llmLbl == "" {
			llmLbl = "LLM"
		}
		right = m.spin.View() + " " + stCyan.Render(llmLbl+" investigating...")
	case m.toastText != "":
		if m.toastErr {
			right = stToastErr.Render("✗ " + truncateDisplay(m.toastText, 44))
		} else {
			right = stToastOK.Render("✓ " + truncateDisplay(m.toastText, 44))
		}
	case !m.lastSyncAt.IsZero():
		right = stDim.Render("Synced " + m.lastSyncAt.Format("15:04:05"))
	default:
		right = stDim.Render("Ready")
	}

	availHints := w - lipgloss.Width(right) - 3
	if availHints < 12 {
		availHints = 12
	}
	left := stDim.Render(truncateDisplay(hints, availHints))
	return joinLeftRight(left, right, w)
}

// isRealRemediationAction reports whether an audit ActionType is a real reversible
// remediation action (excluding non-reversible or administrative actions).
func isRealRemediationAction(actionType string) bool {
	if policy.IsNonReversibleActionType(actionType) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(SanitizeTerminalText(actionType, false))) {
	case "firewall_action", "firewall_block", "block_ip", "nft_ban", "ban_ip",
		"crowdsec_ban", "systemd_action", "disable_service",
		"docker_action", "freeze_process":
		return true
	default:
		return false
	}
}

func (m Model) activeUndoCandidates() []core.ActionRecord {
	now := m.now()
	candidates := make([]core.ActionRecord, 0, len(m.auditActions))
	for _, a := range m.auditActions {
		if a.Status != core.ActionStatusApplied {
			continue
		}
		if policy.IsNonReversibleActionType(a.ActionType) {
			continue
		}
		if a.UndoExpiresAt == nil || !now.Before(*a.UndoExpiresAt) {
			continue
		}
		candidates = append(candidates, a)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].CreatedAt.After(candidates[j].CreatedAt)
	})
	return candidates
}

// latestUndoableActionForDossier finds a reversible audit action relevant to the currently
// inspected Incident Dossier: either explicitly linked to this incident (act.IncidentID == sel.ID)
// OR a real node-level remediation action (firewall_action, crowdsec_ban, systemd_action,
// docker_action, freeze_process). Administrative actions like node_repin / node_unquarantine
// are NEVER shown inside unrelated incident cards.
func (m Model) latestUndoableActionForDossier(incidentID, nodeID string) (core.ActionRecord, bool) {
	candidates := m.activeUndoCandidates()
	if len(candidates) == 0 {
		return core.ActionRecord{}, false
	}
	if incidentID != "" {
		for _, a := range candidates {
			if a.IncidentID == incidentID {
				return a, true
			}
		}
	}
	for _, a := range candidates {
		if !isRealRemediationAction(a.ActionType) {
			continue
		}
		if a.IncidentID != "" && a.IncidentID != incidentID {
			continue
		}
		if nodeID != "" && a.NodeID != "" && a.NodeID != nodeID {
			continue
		}
		return a, true
	}
	return core.ActionRecord{}, false
}

// latestUndoableAction finds the best reversible remediation action for the [u] Undo shortcut.
func (m Model) latestUndoableAction(preferIncidentID, preferNodeID string) (core.ActionRecord, bool) {
	if act, ok := m.latestUndoableActionForDossier(preferIncidentID, preferNodeID); ok {
		return act, true
	}
	candidates := m.activeUndoCandidates()
	if preferNodeID != "" {
		for _, a := range candidates {
			if isRealRemediationAction(a.ActionType) && a.NodeID == preferNodeID {
				return a, true
			}
		}
	}
	for _, a := range candidates {
		if isRealRemediationAction(a.ActionType) {
			return a, true
		}
	}
	return core.ActionRecord{}, false
}
