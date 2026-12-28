package tui

import (
	"context"
	"sync"
	"time"

	"vigil/internal/core"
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
	confirmPatchVuln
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
	blocked       bool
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

type vulnPatchPlanDoneMsg struct {
	gen  int
	id   string
	plan *core.VulnPatchPlan
	err  error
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
