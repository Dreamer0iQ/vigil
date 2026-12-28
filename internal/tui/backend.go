// Package tui implements the cross-platform Vercel-dark Sentinel Terminal UI
// for vigil. It is strictly decoupled from transport implementations via the
// Backend and HubManager interfaces so it compiles cleanly with CGO_ENABLED=0
// across linux, darwin, and windows.
package tui

import (
	"context"
	"time"

	"vigil/internal/core"
)

// Tab identifies one of the six primary workspaces in the Vigil TUI.
type Tab int

const (
	TabOverview Tab = iota
	TabIncidents
	TabVulns
	TabCleanup
	TabAsk
	TabCron
)

// tabCount is the total number of top-level tabs.
const tabCount = 6

// String returns the human-readable label for a Tab.
func (t Tab) String() string {
	switch t {
	case TabOverview:
		return "Overview"
	case TabIncidents:
		return "Incidents"
	case TabVulns:
		return "Vulns"
	case TabCleanup:
		return "Cleanup"
	case TabAsk:
		return "Ask"
	case TabCron:
		return "Cron"
	default:
		return "Overview"
	}
}

// HubMeta describes the currently connected Vigil Hub and its global status.
type HubMeta struct {
	Name            string
	SSHTarget       string
	AuthLabel       string // e.g. "ssh-key ✓"
	Version         string
	LatestVersion   string
	UpdateAvailable bool
	Role            string
	Paused          bool
	AutonomousMode  bool
	AIMode          string
	DailySpendUSD   float64
	DailyBudgetUSD  float64
	LLMProvider     string
	LLMModel        string
}

// NodeRow summarizes a single managed Linux node for fleet views and inspectors.
type NodeRow struct {
	ID            string
	Name          string
	Status        string
	CPUPct        float64
	MemAvailMB    float64
	MemTotalMB    float64
	MemUsedPct    float64
	DiskPct       float64
	DiskFreeMB    float64
	Load1         float64
	PSICPUSome10  float64
	PSIMemSome10  float64
	PSIIOFull10   float64
	UptimeSec     int64
	OpenIncidents int
	OpenCrit      int
	OpenVulns     int
	OpenKEV       int
}

// OverviewSnapshot holds the fleet-wide summary returned by Backend.FetchOverview.
type OverviewSnapshot struct {
	Hub                 HubMeta
	Nodes               []NodeRow
	OpenIncidents       int
	OpenCritical        int
	HasActionableCounts bool
	ActionableIncidents int
	ActionableCritical  int
	OpenVulns           int
	OpenKEV             int
	UpdatedAt           time.Time
}

// IncidentDetail pairs an Incident with its chronological AI agent investigation steps.
type IncidentDetail struct {
	Incident core.Incident
	Steps    []core.AgentStep
}

// CleanCandidate represents a single disk hygiene target discovered on a node.
type CleanCandidate struct {
	Category      string
	Target        string
	ReclaimableMB float64
	Safe          bool
	Reason        string
}

// CleanReport summarizes a Smart Disk & Cache Hygiene analysis for a node.
type CleanReport struct {
	NodeID         string
	Mount          string
	DiskUsedPct    float64
	DiskFreeMB     float64
	TotalReclaimMB float64
	Summary        string
	ProposedPlan   string
	IncidentID     string
	CanResolve     bool
	Executed       bool
	Candidates     []CleanCandidate
	ProtectedDirs  []string
}

// SavedHub describes a saved remote hub profile for the Hub Switcher overlay.
type SavedHub struct {
	Name      string
	SSHTarget string
	Active    bool
	TokenMode string
}

// SSHHostSuggestion represents a host discovered from ~/.ssh/config or known_hosts.
type SSHHostSuggestion struct {
	Alias  string
	Target string
	Source string
}

// StreamUpdate represents a real-time Server-Sent Event pushed from the Hub.
type StreamUpdate struct {
	Type       string
	NodeID     string
	IncidentID string
}

// Backend is the transport-agnostic interface used by the TUI to query and control a Vigil Hub.
type Backend interface {
	Meta() HubMeta
	Connected() bool
	FetchOverview(ctx context.Context) (*OverviewSnapshot, error)
	FetchIncidents(ctx context.Context, nodeID, status string) ([]core.Incident, error)
	FetchIncidentDetail(ctx context.Context, id string) (*IncidentDetail, error)
	AnalyzeIncident(ctx context.Context, id string) (*core.Incident, error)
	ResolveIncident(ctx context.Context, id string) (string, error)
	MuteIncident(ctx context.Context, id string) error
	TrustIncident(ctx context.Context, id string) error
	FetchVulns(ctx context.Context, nodeID string) ([]core.VulnFinding, error)
	ScanVulns(ctx context.Context, nodeID string) error
	QuarantineVuln(ctx context.Context, id string) error
	AcceptVuln(ctx context.Context, id string) error
	FetchPorts(ctx context.Context, nodeID string) ([]core.PortExposure, error)
	FetchServices(ctx context.Context, nodeID string) ([]core.ServiceStatus, error)
	ListCronJobs(ctx context.Context, nodeID string) ([]core.CronJob, error)
	FetchAudit(ctx context.Context) ([]core.ActionRecord, error)
	UndoAudit(ctx context.Context, id string) error
	TriggerScan(ctx context.Context, nodeID string) error
	TriggerHunt(ctx context.Context, nodeID string) (*core.Incident, error)
	TriggerClean(ctx context.Context, nodeID string) (*CleanReport, error)
	Ask(ctx context.Context, nodeID, prompt string) (string, error)
	SetKillSwitch(ctx context.Context, paused bool) (bool, error)
	Subscribe(ctx context.Context) (<-chan StreamUpdate, error)
}

// AutonomousModeBackend is an optional Backend extension for toggling
// opt-in Autonomous Sentinel Mode.
type AutonomousModeBackend interface {
	SetAutonomousMode(ctx context.Context, enabled bool) (bool, error)
}

// AIModeBackend is an optional Backend extension for cycling or setting
// the AI coverage & depth mode ("eco", "balanced", "deep").
type AIModeBackend interface {
	SetAIMode(ctx context.Context, mode string) (string, error)
}

// VulnPatchBackend is an optional Backend extension providing read-only pre-flight
// dry-run + AI break-risk checks and confirmed OS package upgrades for CVEs.
type VulnPatchBackend interface {
	PlanVulnPatch(ctx context.Context, id string) (*core.VulnPatchPlan, error)
	ApplyVulnPatch(ctx context.Context, id string) (*core.VulnPatchResult, error)
}

// HubManager is an optional interface enabling in-TUI hub switching and SSH Smart Connect.
type HubManager interface {
	ListHubs() []SavedHub
	DiscoverSSHHosts() []SSHHostSuggestion
	SwitchHub(ctx context.Context, name string) (Backend, error)
	ConnectNewHub(ctx context.Context, target, name string, onStatus func(string)) (Backend, error)
	RemoveHub(name string) error
}

// Options configures a Vigil TUI session.
type Options struct {
	Backend                Backend
	HubManager             HubManager
	InitialTab             Tab
	Version                string
	UpdateAvailableVersion string
}
