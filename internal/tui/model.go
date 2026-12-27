package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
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

type overlayKind int

const (
	overlayNone overlayKind = iota
	overlayConfirm
	overlayHubs
	overlayHelp
)

type confirmKind int

const (
	confirmNone confirmKind = iota
	confirmResolveIncident
	confirmTrustIncident
	confirmUndoAudit
	confirmQuarantineVuln
	confirmAcceptVuln
	confirmExecuteClean
	confirmKillSwitch
	confirmAutonomousMode
	confirmRemoveHub
)

type confirmState struct {
	kind          confirmKind
	title         string
	target        string
	risk          string
	summary       string
	plan          string
	id            string
	nodeID        string
	extra         string
	boolVal       bool
	returnOverlay overlayKind
}

type connectFocus int

const (
	connectFocusSuggestions connectFocus = iota
	connectFocusTarget
	connectFocusName
)

type hubModalState struct {
	hubs            []SavedHub
	selectedHubIdx  int
	suggestions     []SSHHostSuggestion
	selectedSuggIdx int
	connectMode     bool
	focus           connectFocus
	targetInput     textInput
	nameInput       textInput
	connecting      bool
	connectStatus   string
	connectLogs     []string
	connectErr      string
	switching       bool
}

type askTurn struct {
	Role   string // "user" or "vigil"
	NodeID string
	Text   string
	At     time.Time
	IsErr  bool
}

type quickPrompt struct {
	Key    string
	Label  string
	Prompt string
}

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

// streamControl stores cancellation state safely across value copies of Model.
type streamControl struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (sc *streamControl) Replace(cancel context.CancelFunc) {
	if sc == nil {
		if cancel != nil {
			cancel()
		}
		return
	}
	sc.mu.Lock()
	prev := sc.cancel
	sc.cancel = cancel
	sc.mu.Unlock()
	if prev != nil {
		prev()
	}
}

func (sc *streamControl) Cancel() {
	if sc == nil {
		return
	}
	sc.mu.Lock()
	prev := sc.cancel
	sc.cancel = nil
	sc.mu.Unlock()
	if prev != nil {
		prev()
	}
}

// --- Bubble Tea Messages ---

type overviewLoadedMsg struct {
	gen  int
	snap *OverviewSnapshot
	err  error
}

type nodeContextLoadedMsg struct {
	gen      int
	nodeID   string
	ports    []core.PortExposure
	services []core.ServiceStatus
	err      error
}

type incidentsLoadedMsg struct {
	gen   int
	items []core.Incident
	err   error
}

type incidentDetailLoadedMsg struct {
	gen    int
	id     string
	detail *IncidentDetail
	err    error
}

type vulnsLoadedMsg struct {
	gen   int
	items []core.VulnFinding
	err   error
}

type auditLoadedMsg struct {
	gen   int
	items []core.ActionRecord
	err   error
}

type cronJobsLoadedMsg struct {
	gen    int
	nodeID string
	items  []core.CronJob
	err    error
}

type actionDoneMsg struct {
	gen                 int
	toast               string
	isErr               bool
	resolvedIncidentID  string
	resolvedCleanNodeID string
	refreshOverview     bool
	refreshIncidents    bool
	refreshVulns        bool
	refreshAudit        bool
	refreshCron         bool
}

type analyzeDoneMsg struct {
	gen int
	id  string
	inc *core.Incident
	err error
}

type huntDoneMsg struct {
	gen    int
	nodeID string
	inc    *core.Incident
	err    error
}

type cleanDoneMsg struct {
	gen    int
	nodeID string
	report *CleanReport
	err    error
}

type askDoneMsg struct {
	gen    int
	nodeID string
	answer string
	err    error
}

type killSwitchDoneMsg struct {
	gen    int
	paused bool
	err    error
}

type autonomousModeDoneMsg struct {
	gen     int
	enabled bool
	err     error
}

type aiModeDoneMsg struct {
	gen  int
	mode string
	err  error
}

type streamStartedMsg struct {
	gen int
	ch  <-chan StreamUpdate
	err error
}

type streamEventMsg struct {
	gen int
	ev  StreamUpdate
	ch  <-chan StreamUpdate
}

type streamClosedMsg struct {
	gen int
}

type streamReconnectMsg struct {
	gen int
}

type overviewIncidentsLoadedMsg struct {
	gen   int
	items []core.Incident
	err   error
}

type sseFlushMsg struct {
	gen int
}

type pollTickMsg struct {
	t time.Time
}

type toastClearMsg struct {
	seq int
}

type hubSwitchedMsg struct {
	gen     int
	backend Backend
	name    string
	err     error
}

type connectStep struct {
	status  string
	done    bool
	backend Backend
	name    string
	err     error
}

type hubConnectStepMsg struct {
	gen  int
	step connectStep
	ch   <-chan connectStep
}

type hubRemovedMsg struct {
	name string
	err  error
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

// --- Async Commands ---

func schedulePollTick() tea.Cmd {
	return tea.Tick(pollInterval, func(t time.Time) tea.Msg {
		return pollTickMsg{t: t}
	})
}

func (m Model) fetchOverviewCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		snap, err := b.FetchOverview(rctx)
		return overviewLoadedMsg{gen: gen, snap: snap, err: err}
	}
}

func (m Model) fetchNodeContextCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil || nodeID == "" {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		ports, errP := b.FetchPorts(rctx, nodeID)
		svcs, errS := b.FetchServices(rctx, nodeID)
		err := errP
		if err == nil {
			err = errS
		}
		return nodeContextLoadedMsg{
			gen:      gen,
			nodeID:   nodeID,
			ports:    ports,
			services: svcs,
			err:      err,
		}
	}
}

func (m Model) fetchOverviewIncidentsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchIncidents(rctx, "", "")
		return overviewIncidentsLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchIncidentsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	status := ""
	switch m.incidentFilterStatus {
	case incidentFilterActionable, incidentFilterOpenAll:
		status = core.IncidentStatusOpen
	case incidentFilterResolved, incidentFilterAll:
		status = ""
	default:
		status = m.incidentFilterStatus
	}
	nodeID := m.incidentFilterNode
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchIncidents(rctx, nodeID, status)
		return incidentsLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchIncidentDetailCmd(id string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil || id == "" {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		detail, err := b.FetchIncidentDetail(rctx, id)
		return incidentDetailLoadedMsg{gen: gen, id: id, detail: detail, err: err}
	}
}

func (m Model) fetchVulnsCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	nodeID := m.vulnFilterNode
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchVulns(rctx, nodeID)
		return vulnsLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchAuditCmd() tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.FetchAudit(rctx)
		return auditLoadedMsg{gen: gen, items: items, err: err}
	}
}

func (m Model) fetchCronJobsCmd(nodeID string) tea.Cmd {
	b := m.backend
	ctx := m.ctx
	gen := m.streamGen
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		rctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		items, err := b.ListCronJobs(rctx, nodeID)
		return cronJobsLoadedMsg{gen: gen, nodeID: nodeID, items: items, err: err}
	}
}

func defaultStreamReconnectDelay(attempt int) time.Duration {
	if attempt <= 0 {
		attempt = 1
	}
	shift := attempt - 1
	if shift > 4 {
		shift = 4
	}
	d := 2 * time.Second << shift
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func (m Model) scheduleStreamReconnectCmd(gen, attempt int) tea.Cmd {
	delay := defaultStreamReconnectDelay(attempt)
	if m.streamReconnectDelay != nil {
		delay = m.streamReconnectDelay(attempt)
	}
	if delay <= 0 {
		delay = 10 * time.Millisecond
	}
	return tea.Tick(delay, func(time.Time) tea.Msg {
		return streamReconnectMsg{gen: gen}
	})
}

func (m Model) startStreamCmd() tea.Cmd {
	b := m.backend
	parentCtx := m.ctx
	gen := m.streamGen
	ctrl := m.streamCtrl
	if b == nil {
		return nil
	}
	return func() tea.Msg {
		sctx, cancel := context.WithCancel(parentCtx)
		ctrl.Replace(cancel)
		ch, err := b.Subscribe(sctx)
		if err != nil {
			ctrl.Cancel()
			return streamStartedMsg{gen: gen, err: err}
		}
		return streamStartedMsg{gen: gen, ch: ch}
	}
}

func waitStreamCmd(ctx context.Context, gen int, ch <-chan StreamUpdate) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return streamClosedMsg{gen: gen}
		case ev, ok := <-ch:
			if !ok {
				return streamClosedMsg{gen: gen}
			}
			return streamEventMsg{gen: gen, ev: ev, ch: ch}
		}
	}
}

func waitConnectStepCmd(ctx context.Context, gen int, ch <-chan connectStep) tea.Cmd {
	return func() tea.Msg {
		select {
		case <-ctx.Done():
			return hubConnectStepMsg{gen: gen, step: connectStep{done: true, err: ctx.Err()}, ch: ch}
		case step, ok := <-ch:
			if !ok {
				return hubConnectStepMsg{
					gen:  gen,
					step: connectStep{done: true, err: errors.New("connection closed unexpectedly")},
					ch:   ch,
				}
			}
			return hubConnectStepMsg{gen: gen, step: step, ch: ch}
		}
	}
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
