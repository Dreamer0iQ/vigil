// Package core defines the shared domain types, enums, sentinel errors,
// and subsystem interfaces for vigil.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ErrNotFound is returned by Store implementations when a requested record does not exist.
var ErrNotFound = errors.New("not found")

// Role defines the operating topology of a vigil instance.
type Role string

const (
	RoleSolo Role = "solo"
	RoleHub  Role = "hub"
	RoleNode Role = "node"
)

// Severity classifies incident and signal urgency.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarn     Severity = "warn"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// VerdictType represents the AI triage classification for an incident.
type VerdictType string

const (
	VerdictBenignNoise VerdictType = "benign_noise"
	VerdictMisconfig   VerdictType = "misconfig"
	VerdictOutage      VerdictType = "outage"
	VerdictAttack      VerdictType = "attack"
	VerdictCompromise  VerdictType = "compromise"
	VerdictVulnRisk    VerdictType = "vuln_risk"
)

// RecommendedAction identifies the suggested remediation step for an incident.
type RecommendedAction string

const (
	ActionNone           RecommendedAction = "none"
	ActionResolve        RecommendedAction = "resolve"
	ActionContain        RecommendedAction = "contain"
	ActionDisableService RecommendedAction = "disable_service"
	ActionFreeze         RecommendedAction = "freeze"
	ActionCloudKill      RecommendedAction = "cloud_kill"
	ActionManual         RecommendedAction = "manual"
)

// ToolMode distinguishes read-only investigation tools from mutating action tools.
type ToolMode string

const (
	ToolModeReadOnly ToolMode = "readonly"
	ToolModeAction   ToolMode = "action"
)

// SurvivalStatus summarizes host resource pressure health.
type SurvivalStatus string

const (
	SurvivalOK       SurvivalStatus = "ok"
	SurvivalPressure SurvivalStatus = "pressure"
	SurvivalCritical SurvivalStatus = "critical"
)

// DeployPhase tracks deployment lifecycle state to suppress transient noise.
type DeployPhase string

const (
	DeployNormal    DeployPhase = "normal"
	DeployDeploying DeployPhase = "deploying"
	DeploySettling  DeployPhase = "settling"
)

// Canonical status and phase string constants.
const (
	IncidentStatusOpen      = "open"
	IncidentStatusResolving = "resolving"
	IncidentStatusResolved  = "resolved"
	IncidentStatusContained = "contained"
	IncidentStatusMuted     = "muted"
	IncidentStatusIgnored   = "ignored"

	VulnStatusOpen        = "open"
	VulnStatusQuarantined = "quarantined"
	VulnStatusAccepted    = "accepted"
	VulnStatusFixed       = "fixed"

	ActionStatusApplied      = "applied"
	ActionStatusConfirmed    = "confirmed"
	ActionStatusUndone       = "undone"
	ActionStatusAutoReverted = "auto_reverted"
	ActionStatusFailed       = "failed"

	NodeStatusOnline   = "online"
	NodeStatusOffline  = "offline"
	NodeStatusTampered = "tampered"

	ServiceKindSystemd = "systemd"
	ServiceKindDocker  = "docker"

	PhaseSanitize = "sanitize"
	PhaseTriage   = "triage"
	PhaseHunt     = "hunt"
	PhaseVuln     = "vuln"
	PhaseResolve  = "resolve"
	PhaseVerify   = "verify"
	PhaseChat     = "chat"
)

// PSIStats holds Linux Pressure Stall Information averages.
type PSIStats struct {
	SomeAvg10 float64 `json:"some_avg10"`
	SomeAvg60 float64 `json:"some_avg60"`
	FullAvg10 float64 `json:"full_avg10"`
	FullAvg60 float64 `json:"full_avg60"`
}

// PSISet groups CPU, memory, and IO PSI readings.
type PSISet struct {
	CPU PSIStats `json:"cpu"`
	Mem PSIStats `json:"mem"`
	IO  PSIStats `json:"io"`
}

// ProcessUsage captures per-process resource consumption and protection flags.
type ProcessUsage struct {
	PID           int     `json:"pid"`
	Name          string  `json:"name"`
	Cmdline       string  `json:"cmdline"`
	User          string  `json:"user"`
	CPUPct        float64 `json:"cpu_pct"`
	RSSBytes      uint64  `json:"rss_bytes"`
	ReadBps       uint64  `json:"read_bps"`
	WriteBps      uint64  `json:"write_bps"`
	IsInteractive bool    `json:"is_interactive"`
	IsProtected   bool    `json:"is_protected"`
}

// SurvivalMetrics is a point-in-time host health and saturation snapshot.
type SurvivalMetrics struct {
	NodeID          string         `json:"node_id"`
	Timestamp       time.Time      `json:"timestamp"`
	PSI             PSISet         `json:"psi"`
	Load1           float64        `json:"load1"`
	Load5           float64        `json:"load5"`
	Load15          float64        `json:"load15"`
	NProc           int            `json:"nproc"`
	CPUPct          float64        `json:"cpu_pct"`
	IOWaitPct       float64        `json:"iowait_pct"`
	StealPct        float64        `json:"steal_pct"`
	MemTotalBytes   uint64         `json:"mem_total_bytes"`
	MemAvailBytes   uint64         `json:"mem_avail_bytes"`
	SwapTotalBytes  uint64         `json:"swap_total_bytes"`
	SwapUsedBytes   uint64         `json:"swap_used_bytes"`
	SwapInPerSec    float64        `json:"swap_in_per_sec"`
	SwapOutPerSec   float64        `json:"swap_out_per_sec"`
	OOMKillsRecent  int            `json:"oom_kills_recent"`
	MemLeakMBPerMin float64        `json:"mem_leak_mb_per_min"`
	ETAOMMMin       float64        `json:"eta_oom_min"`
	DiskTotalBytes  uint64         `json:"disk_total_bytes"`
	DiskFreeBytes   uint64         `json:"disk_free_bytes"`
	DiskPct         float64        `json:"disk_pct"`
	DiskETAFullDays float64        `json:"disk_eta_full_days"`
	InodesTotal     uint64         `json:"inodes_total"`
	InodesUsed      uint64         `json:"inodes_used"`
	InodesPct       float64        `json:"inodes_pct"`
	FileNR          int64          `json:"file_nr"`
	FileMax         int64          `json:"file_max"`
	ConntrackCount  int64          `json:"conntrack_count"`
	ConntrackMax    int64          `json:"conntrack_max"`
	TopCPU          []ProcessUsage `json:"top_cpu,omitempty"`
	TopMem          []ProcessUsage `json:"top_mem,omitempty"`
	TopIO           []ProcessUsage `json:"top_io,omitempty"`
	Status          SurvivalStatus `json:"status"`
}

// PortExposure describes a listening socket and associated proxy/risk indicators.
type PortExposure struct {
	Proto         string   `json:"proto"`
	LocalAddr     string   `json:"local_addr"`
	Port          int      `json:"port"`
	Public        bool     `json:"public"`
	PID           int      `json:"pid"`
	ProcessName   string   `json:"process_name"`
	User          string   `json:"user"`
	Service       string   `json:"service"`
	CWD           string   `json:"cwd"`
	IsProxy       bool     `json:"is_proxy"`
	ProxyFanOut   int      `json:"proxy_fan_out"`
	OpenProxy     bool     `json:"open_proxy"`
	LoopbackSSRF  bool     `json:"loopback_ssrf"`
	BinaryAgeDays float64  `json:"binary_age_days"`
	Warnings      []string `json:"warnings,omitempty"`
}

// ServiceStatus describes a systemd unit or Docker container monitored by vigil.
type ServiceStatus struct {
	Name              string    `json:"name"`
	Kind              string    `json:"kind"` // systemd or docker
	State             string    `json:"state"`
	SubState          string    `json:"sub_state"`
	Active            bool      `json:"active"`
	Healthy           bool      `json:"healthy"`
	Restarts          int       `json:"restarts"`
	User              string    `json:"user"`
	WorkingDir        string    `json:"working_dir"`
	Privileged        bool      `json:"privileged"`
	DockerSockMounted bool      `json:"docker_sock_mounted"`
	Image             string    `json:"image,omitempty"`
	StartedAt         time.Time `json:"started_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// VulnFinding represents a vulnerability detected in an installed package or image.
type VulnFinding struct {
	ID             string    `json:"id"`
	NodeID         string    `json:"node_id"`
	CVE            string    `json:"cve"`
	KEV            bool      `json:"kev"`
	CVSS           float64   `json:"cvss"`
	Pkg            string    `json:"pkg"`
	Version        string    `json:"version"`
	Ecosystem      string    `json:"ecosystem"`
	Service        string    `json:"service"`
	Exposed        bool      `json:"exposed"`
	PatchAvailable bool      `json:"patch_available"`
	PatchVersion   string    `json:"patch_version"`
	Summary        string    `json:"summary"`
	Status         string    `json:"status"` // open, quarantined, accepted, fixed
	DetectedAt     time.Time `json:"detected_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// PlannedAction defines a structured, collector-validated remediation step
// approved by an operator and enforced during PhaseResolve.
type PlannedAction struct {
	Tool   string         `json:"tool"`
	Op     string         `json:"op,omitempty"`
	Target string         `json:"target,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

// Incident is a deduplicated security or operational event tracked through triage and resolution.
type Incident struct {
	ID                string            `json:"id"`
	NodeID            string            `json:"node_id"`
	Source            string            `json:"source"`
	Title             string            `json:"title"`
	Severity          Severity          `json:"severity"`
	Verdict           VerdictType       `json:"verdict"`
	Summary           string            `json:"summary"`
	Evidence          string            `json:"evidence"`
	CanResolve        bool              `json:"can_resolve"`
	RecommendedAction RecommendedAction `json:"recommended_action"`
	ProposedPlan      string            `json:"proposed_plan"`
	PlannedActions    []PlannedAction   `json:"planned_actions,omitempty"`
	RiskLevel         string            `json:"risk_level"`
	Status            string            `json:"status"` // open, resolving, resolved, contained, muted, ignored
	TGMessageID       int64             `json:"tg_message_id"`
	Fingerprint       string            `json:"fingerprint"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// IncidentFilter narrows queries against Store.ListIncidents.
type IncidentFilter struct {
	NodeID   string   `json:"node_id,omitempty"`
	Status   string   `json:"status,omitempty"`
	Severity Severity `json:"severity,omitempty"`
	Source   string   `json:"source,omitempty"`
	Limit    int      `json:"limit,omitempty"`
	Offset   int      `json:"offset,omitempty"`
}

// AgentStep records a single reasoning or tool-execution step in an AI investigation.
type AgentStep struct {
	ID           string    `json:"id"`
	IncidentID   string    `json:"incident_id"`
	StepNum      int       `json:"step_num"`
	Phase        string    `json:"phase"` // sanitize, triage, hunt, vuln, resolve, verify, chat
	ToolName     string    `json:"tool_name"`
	ToolArgs     string    `json:"tool_args"`
	ToolOutput   string    `json:"tool_output"`
	Reasoning    string    `json:"reasoning"`
	TokensIn     int       `json:"tokens_in"`
	TokensOut    int       `json:"tokens_out"`
	CachedTokens int       `json:"cached_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	DurationMS   int64     `json:"duration_ms"`
	CreatedAt    time.Time `json:"created_at"`
}

// ActionRecord audits a mutating remediation action along with rollback snapshot metadata.
type ActionRecord struct {
	ID               string     `json:"id"`
	IncidentID       string     `json:"incident_id"`
	NodeID           string     `json:"node_id"`
	ActionType       string     `json:"action_type"`
	Target           string     `json:"target"`
	ParamsJSON       string     `json:"params_json"`
	SnapshotJSON     string     `json:"snapshot_json"`
	Status           string     `json:"status"` // applied, confirmed, undone, auto_reverted, failed
	DeadmanExpiresAt *time.Time `json:"deadman_expires_at,omitempty"`
	UndoExpiresAt    *time.Time `json:"undo_expires_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

// TrustRule suppresses known-good signals or targets until an optional expiry.
type TrustRule struct {
	ID        string     `json:"id"`
	Scope     string     `json:"scope"`
	MatchExpr string     `json:"match_expr"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// Baseline stores learned host/service baseline JSON blobs keyed by identifier.
type Baseline struct {
	Key       string    `json:"key"`
	ValueJSON string    `json:"value_json"`
	UpdatedAt time.Time `json:"updated_at"`
}

// NodeInfo tracks a managed node's identity, heartbeat, integrity chain head, and cloud binding.
type NodeInfo struct {
	ID                  string     `json:"id"`
	Name                string     `json:"name"`
	PubKeyFP            string     `json:"pubkey_fp"`
	Status              string     `json:"status"` // online, offline, tampered
	LastHeartbeat       time.Time  `json:"last_heartbeat"`
	LastSeq             int64      `json:"last_seq"`
	LastHash            string     `json:"last_hash"`
	BinarySHA256        string     `json:"binary_sha256"`
	PendingBinarySHA256 string     `json:"pending_binary_sha256,omitempty"`
	PendingBinaryUntil  *time.Time `json:"pending_binary_until,omitempty"`
	RemoteAddr          string     `json:"remote_addr"`
	CloudProvider       string     `json:"cloud_provider"`
	CloudInstanceID     string     `json:"cloud_instance_id"`
	BootID              string     `json:"boot_id"`
	UptimeSec           int64      `json:"uptime_sec"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// SignedEvent is an entry in the append-only, hash-chained, signed event log.
type SignedEvent struct {
	Seq         int64     `json:"seq"`
	NodeID      string    `json:"node_id"`
	EventType   string    `json:"event_type"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
	Signature   string    `json:"signature"`
	PayloadJSON string    `json:"payload_json"`
	TS          time.Time `json:"ts"`
}

// EvidenceItem references collected forensic artifacts tied to an incident.
type EvidenceItem struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	NodeID     string    `json:"node_id"`
	Kind       string    `json:"kind"`
	Path       string    `json:"path"`
	Summary    string    `json:"summary"`
	CreatedAt  time.Time `json:"created_at"`
}

// ToolSpec describes a callable agent tool and its JSON Schema parameters.
type ToolSpec struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Mode           ToolMode        `json:"mode"`
	ParametersJSON json.RawMessage `json:"parameters_json"`
}

// ToolCall represents an LLM-requested tool invocation.
type ToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolResult holds the outcome of executing a ToolCall.
type ToolResult struct {
	CallID     string `json:"call_id"`
	Name       string `json:"name"`
	Content    string `json:"content"`
	IsError    bool   `json:"is_error"`
	DurationMS int64  `json:"duration_ms"`
}

// LLMUsage records token and cost accounting for a single LLM call.
type LLMUsage struct {
	ID           string    `json:"id"`
	Date         string    `json:"date"` // YYYY-MM-DD (UTC)
	Provider     string    `json:"provider"`
	Model        string    `json:"model"`
	Tier         string    `json:"tier"`
	TokensIn     int       `json:"tokens_in"`
	TokensOut    int       `json:"tokens_out"`
	CachedTokens int       `json:"cached_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	Task         string    `json:"task"`
	CreatedAt    time.Time `json:"created_at"`
}

// DailySpend aggregates LLM token usage and cost for a single UTC date.
type DailySpend struct {
	Date         string  `json:"date"`
	TotalUSD     float64 `json:"total_usd"`
	TokensIn     int     `json:"tokens_in"`
	TokensOut    int     `json:"tokens_out"`
	CachedTokens int     `json:"cached_tokens"`
	Calls        int     `json:"calls"`
}

// ChatMessage is a provider-agnostic conversation message for LLM calls.
type ChatMessage struct {
	Role             string     `json:"role"`
	Content          string     `json:"content"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string     `json:"tool_call_id,omitempty"`
	Name             string     `json:"name,omitempty"`
}

// LLMRequest carries a single completion request to an LLMClient.
type LLMRequest struct {
	Model           string        `json:"model"`
	System          string        `json:"system"`
	Messages        []ChatMessage `json:"messages"`
	Tools           []ToolSpec    `json:"tools,omitempty"`
	MaxTokens       int           `json:"max_tokens,omitempty"`
	Temperature     float64       `json:"temperature,omitempty"`
	DisableThinking bool          `json:"disable_thinking,omitempty"`
}

// LLMResponse holds a completed LLM generation and usage metrics.
type LLMResponse struct {
	Content          string     `json:"content"`
	ReasoningContent string     `json:"reasoning_content,omitempty"`
	ToolCalls        []ToolCall `json:"tool_calls,omitempty"`
	TokensIn         int        `json:"tokens_in"`
	TokensOut        int        `json:"tokens_out"`
	CachedTokens     int        `json:"cached_tokens"`
	CostUSD          float64    `json:"cost_usd"`
	Model            string     `json:"model"`
	Provider         string     `json:"provider"`
	FinishReason     string     `json:"finish_reason"`
}

// BusEvent is published on the internal EventBus for reactive subsystems and UI streaming.
type BusEvent struct {
	Type       string    `json:"type"`
	NodeID     string    `json:"node_id,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	Payload    any       `json:"payload,omitempty"`
	TS         time.Time `json:"ts"`
}

// CommandRequest is sent from Hub to a Node to invoke a remote action.
type CommandRequest struct {
	ID         string         `json:"id"`
	NodeID     string         `json:"node_id"`
	Action     string         `json:"action"`
	Params     map[string]any `json:"params,omitempty"`
	IncidentID string         `json:"incident_id,omitempty"`
	TimeoutSec int            `json:"timeout_sec,omitempty"`
}

// CommandResponse carries the result of a remote CommandRequest.
type CommandResponse struct {
	ID           string        `json:"id"`
	OK           bool          `json:"ok"`
	Output       string        `json:"output"`
	Error        string        `json:"error,omitempty"`
	ActionRecord *ActionRecord `json:"action_record,omitempty"`
}

// Signal is a raw detection emitted by a Collector prior to incident correlation.
type Signal struct {
	Source         string         `json:"source"`
	NodeID         string         `json:"node_id"`
	Fingerprint    string         `json:"fingerprint"`
	Title          string         `json:"title"`
	Severity       Severity       `json:"severity"`
	RawData        map[string]any `json:"raw_data,omitempty"`
	ForceImmediate bool           `json:"force_immediate,omitempty"`
	TS             time.Time      `json:"ts"`
}

// AI coverage & depth modes governing routine LLM triage vs Protected Security Core.
const (
	AIModeEco      = "eco"
	AIModeBalanced = "balanced"
	AIModeDeep     = "deep"
)

// ProviderStatus reports the current LLM provider configuration, budget, and connectivity.
type ProviderStatus struct {
	Preset         string  `json:"preset"`
	BaseURL        string  `json:"base_url"`
	Model          string  `json:"model"`
	AIMode         string  `json:"ai_mode,omitempty"`
	Tier2Model     string  `json:"tier2_model"`
	DailyBudgetUSD float64 `json:"daily_budget_usd"`
	TodaySpendUSD  float64 `json:"today_spend_usd"`
	CacheHitPct    float64 `json:"cache_hit_pct"`
	HasAPIKey      bool    `json:"has_api_key"`
	OK             bool    `json:"ok"`
	Message        string  `json:"message"`
	CircuitOpen    bool    `json:"circuit_open,omitempty"`
	CircuitReason  string  `json:"circuit_reason,omitempty"`
	BudgetExceeded bool    `json:"budget_exceeded,omitempty"`
}

// CronJob describes a scheduled cron entry or systemd timer discovered on a node.
type CronJob struct {
	NodeID     string `json:"node_id"`
	Kind       string `json:"kind"` // "cron" or "timer"
	Source     string `json:"source"`
	Schedule   string `json:"schedule"`
	User       string `json:"user"`
	Command    string `json:"command"`
	FilePath   string `json:"file_path,omitempty"`
	NextRun    string `json:"next_run,omitempty"`
	Suspicious bool   `json:"suspicious"`
	RiskReason string `json:"risk_reason,omitempty"`
}

// NodeSnapshot captures the latest collected services, listening ports, and scheduled jobs for a node.
type NodeSnapshot struct {
	NodeID      string          `json:"node_id"`
	Services    []ServiceStatus `json:"services"`
	Ports       []PortExposure  `json:"ports"`
	CronJobs    []CronJob       `json:"cron_jobs,omitempty"`
	CollectedAt time.Time       `json:"collected_at"`
}

// RetentionPolicy defines per-table age cutoffs (in days) for Store.PruneOldData.
// Non-positive values disable pruning for the corresponding table.
type RetentionPolicy struct {
	MetricsDays           int `json:"metrics_days"`
	AgentStepsDays        int `json:"agent_steps_days"`
	LLMUsageDays          int `json:"llm_usage_days"`
	ResolvedIncidentsDays int `json:"resolved_incidents_days"`
}

// PruneStats reports the number of rows removed per table by Store.PruneOldData.
type PruneStats struct {
	Metrics           int64 `json:"metrics"`
	AgentSteps        int64 `json:"agent_steps"`
	LLMUsage          int64 `json:"llm_usage"`
	ResolvedIncidents int64 `json:"resolved_incidents"`
	ExpiredTrustRules int64 `json:"expired_trust_rules,omitempty"`
}

// Total returns the total number of pruned rows across all tables.
func (p PruneStats) Total() int64 {
	return p.Metrics + p.AgentSteps + p.LLMUsage + p.ResolvedIncidents + p.ExpiredTrustRules
}

// BaselineStore defines persistent key-value storage for collector baselines.
type BaselineStore interface {
	SetBaseline(ctx context.Context, key, valueJSON string) error
	GetBaseline(ctx context.Context, key string) (*Baseline, error)
	ListBaselines(ctx context.Context, prefix string) ([]Baseline, error)
	DeleteBaseline(ctx context.Context, key string) error
}

// Store defines persistent storage operations across all vigil domain tables.
type Store interface {
	// Health
	Ping(ctx context.Context) error

	// Incidents
	SaveIncident(ctx context.Context, inc *Incident) error
	UpsertSignalIncident(ctx context.Context, inc *Incident) (saved *Incident, isNew bool, err error)
	GetIncident(ctx context.Context, id string) (*Incident, error)
	GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*Incident, error)
	ListIncidents(ctx context.Context, filter IncidentFilter) ([]Incident, error)
	CountIncidentsByStatus(ctx context.Context) (map[string]int, error)
	CountOpenCriticalIncidents(ctx context.Context) (int, error)
	UpdateIncidentStatus(ctx context.Context, id, status string) error
	DeleteIncident(ctx context.Context, id string) error

	// Agent steps
	SaveAgentStep(ctx context.Context, step *AgentStep) error
	ListAgentSteps(ctx context.Context, incidentID string) ([]AgentStep, error)

	// Audit actions
	SaveAction(ctx context.Context, rec *ActionRecord) error
	GetAction(ctx context.Context, id string) (*ActionRecord, error)
	ListActions(ctx context.Context, incidentID, nodeID string, limit int) ([]ActionRecord, error)
	ListExpiredDeadmanActions(ctx context.Context, now time.Time) ([]ActionRecord, error)
	ListExpiredDeadmanActionsForNode(ctx context.Context, nodeID string, now time.Time) ([]ActionRecord, error)
	UpdateActionStatus(ctx context.Context, id, status string) error

	// Trust rules
	SaveTrustRule(ctx context.Context, rule *TrustRule) error
	GetTrustRule(ctx context.Context, id string) (*TrustRule, error)
	ListTrustRules(ctx context.Context, scope string) ([]TrustRule, error)
	DeleteTrustRule(ctx context.Context, id string) error
	IsTrusted(ctx context.Context, scope, value string) (bool, error)

	// Baselines
	BaselineStore

	// Vulnerabilities
	UpsertVuln(ctx context.Context, v *VulnFinding) error
	UpsertVulnsBatch(ctx context.Context, vulns []VulnFinding) error
	GetVuln(ctx context.Context, id string) (*VulnFinding, error)
	ListVulns(ctx context.Context, nodeID, status string) ([]VulnFinding, error)
	// CountOpenVulnsBySeverity aggregates open vulnerabilities into counts keyed by
	// "open", "kev", "actionable", "critical", "high", "medium", and "low".
	CountOpenVulnsBySeverity(ctx context.Context) (map[string]int, error)
	UpdateVulnStatus(ctx context.Context, id, status string) error
	DeleteVuln(ctx context.Context, id string) error

	// Nodes
	UpsertNode(ctx context.Context, node *NodeInfo) error
	GetNode(ctx context.Context, id string) (*NodeInfo, error)
	ListNodes(ctx context.Context) ([]NodeInfo, error)
	SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error
	DeleteNode(ctx context.Context, id string) error

	// Node snapshots
	SaveNodeSnapshot(ctx context.Context, snap *NodeSnapshot) error
	GetNodeSnapshot(ctx context.Context, nodeID string) (*NodeSnapshot, error)
	ListLatestNodeSnapshots(ctx context.Context) (map[string]NodeSnapshot, error)

	// Append-only signed event chain
	AppendSignedEvent(ctx context.Context, ev *SignedEvent) error
	ListSignedEvents(ctx context.Context, nodeID string, afterSeq int64, limit int) ([]SignedEvent, error)
	GetLastSignedEvent(ctx context.Context, nodeID string) (*SignedEvent, error)

	// LLM usage & budget tracking
	RecordLLMUsage(ctx context.Context, usage *LLMUsage) error
	GetDailySpend(ctx context.Context, date string) (*DailySpend, error)
	ListLLMUsage(ctx context.Context, date string, limit int) ([]LLMUsage, error)

	// Forensic evidence
	SaveEvidence(ctx context.Context, ev *EvidenceItem) error
	ListEvidence(ctx context.Context, incidentID string) ([]EvidenceItem, error)
	DeleteEvidence(ctx context.Context, id string) error

	// Survival metrics history
	SaveMetrics(ctx context.Context, m *SurvivalMetrics) error
	ListMetrics(ctx context.Context, nodeID string, since time.Time, limit int) ([]SurvivalMetrics, error)
	LatestMetricsAllNodes(ctx context.Context) (map[string]SurvivalMetrics, error)

	// Retention / pruning
	PruneOldData(ctx context.Context, policy RetentionPolicy) (PruneStats, error)

	Close() error
}

// EventBus broadcasts internal events without blocking publishers.
type EventBus interface {
	Publish(ev BusEvent)
	Subscribe(buffer int) (<-chan BusEvent, func())
}

// Collector periodically gathers host or service signals.
type Collector interface {
	Name() string
	Interval() time.Duration
	Collect(ctx context.Context) ([]Signal, error)
}

// LLMClient abstracts an OpenAI-compatible chat completion provider.
type LLMClient interface {
	Chat(ctx context.Context, req LLMRequest) (*LLMResponse, error)
	TestConnection(ctx context.Context) error
	ProviderName() string
	ModelName() string
}

// AgentEngine orchestrates AI triage, threat hunting, vulnerability assessment, and resolution.
type AgentEngine interface {
	TriageIncident(ctx context.Context, inc *Incident) (*Incident, error)
	RunThreatHunt(ctx context.Context, nodeID string) (*Incident, error)
	AnalyzeDiskHygiene(ctx context.Context, nodeID string) (*Incident, error)
	AssessVulns(ctx context.Context, nodeID string, vulns []VulnFinding) (*Incident, error)
	ExecuteResolve(ctx context.Context, inc *Incident, approvedAction RecommendedAction) (*Incident, error)
	AskChat(ctx context.Context, nodeID, prompt string) (string, error)
	CancelAll()
	SetPaused(paused bool)
	IsPaused() bool
}

// VulnPatchAssessor is an optional AgentEngine extension performing pre-flight
// break-risk evaluation for a simulated OS package upgrade.
type VulnPatchAssessor interface {
	AssessVulnPatch(ctx context.Context, v VulnFinding, affectedCVEs []string, sim *VulnPatchSimulation) (*VulnPatchPlan, error)
}

// Tool is a single capability exposed to the AI agent.
type Tool interface {
	Spec() ToolSpec
	Execute(ctx context.Context, args json.RawMessage) (string, error)
}

// ToolRegistry manages registered tools and enforces read-only vs action mode.
type ToolRegistry interface {
	Register(t Tool)
	Get(name string) (Tool, bool)
	List(mode ToolMode) []ToolSpec
	ListAll() []ToolSpec
	Execute(ctx context.Context, call ToolCall, allowAction bool) ToolResult
}

// PolicyGuard enforces safety invariants on automated and approved actions.
type PolicyGuard interface {
	CheckAction(action, target string, params map[string]any) error
	IsOwnerIP(ip string) bool
	WhitelistOwnerIP(ip string, ttl time.Duration, reason string)
	IsProtectedProcess(pid int, name string, isInteractive bool) bool
	CanAutoFreeze(pid int, procName string, isInteractive bool) bool
}

// CloudController performs out-of-band containment via a cloud provider API.
type CloudController interface {
	FirewallLock(ctx context.Context, node NodeInfo) error
	Snapshot(ctx context.Context, node NodeInfo) (string, error)
	PowerOff(ctx context.Context, node NodeInfo) error
	Suspend(ctx context.Context, node NodeInfo) error
	ProviderName() string
}

// HubDispatcher routes remote commands to connected nodes and manages enrollment.
type HubDispatcher interface {
	DispatchCommand(ctx context.Context, nodeID string, req CommandRequest) (*CommandResponse, error)
	ListNodes() []NodeInfo
	CreateJoinToken(name string) (string, error)
}

// Notifier delivers incident alerts and status messages to operators.
type Notifier interface {
	NotifyIncident(ctx context.Context, inc *Incident) error
	NotifyText(ctx context.Context, text string) error
}

// IncidentAtomicStore is an optional Store extension providing targeted atomic
// updates and compare-and-swap transitions for incidents without full-row clobbering.
type IncidentAtomicStore interface {
	UpdateIncidentTGMessageID(ctx context.Context, id string, msgID int) error
	ClaimIncidentForResolve(ctx context.Context, id string) (bool, error)
	ResetOrphanedResolvingIncidents(ctx context.Context) (int64, error)
	SaveTriageResult(ctx context.Context, inc Incident) error
	ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]Incident, error)
}

// IncidentTriageCASStore is an optional Store extension that distinguishes
// triage writes (allowed only on 'open' incidents) from resolving-phase
// summary annotations (allowed only on 'resolving' incidents).
type IncidentTriageCASStore interface {
	SaveTriageResultIfOpen(ctx context.Context, inc Incident) (bool, error)
	SaveResolvingSummary(ctx context.Context, id, summary string, updatedAt time.Time) (bool, error)
}

// IncidentTitleUpdater is an optional Store extension that updates an active
// ('open' or 'resolving') incident's display title without clobbering status,
// severity, triage, or closed incidents.
type IncidentTitleUpdater interface {
	UpdateActiveIncidentTitle(ctx context.Context, id, title string) error
}

// VulnSyncStore is an optional Store extension that atomically upserts and
// reconciles a node's vulnerability inventory in a single transaction.
type VulnSyncStore interface {
	SyncNodeVulns(ctx context.Context, nodeID string, findings []VulnFinding, complete bool) (int64, error)
}

// FingerprintResolverStore is an optional Store extension resolving active
// incidents whose fingerprint starts with a given prefix.
type FingerprintResolverStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

// HeartbeatTouchStore is an optional Store extension performing lightweight
// heartbeat timestamp and uptime updates without full-row node rewrites.
type HeartbeatTouchStore interface {
	TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error
}

// CloudUnlocker is an optional CloudController extension that reverses a
// prior FirewallLock using the saved pre-lock snapshot JSON.
type CloudUnlocker interface {
	FirewallUnlock(ctx context.Context, instanceID, snapshotJSON string) error
}

// TrustRuleAtomicStore is an optional Store extension that atomically persists
// a TrustRule and updates the corresponding incident or vulnerability status
// inside a single database transaction.
type TrustRuleAtomicStore interface {
	SaveTrustRuleAndUpdateIncident(ctx context.Context, rule *TrustRule, incidentID, newStatus string) error
	SaveTrustRuleAndUpdateVuln(ctx context.Context, rule *TrustRule, vulnID, newStatus string) error
}

// ValidateTrustRuleMatchExpr rejects empty, universal-CIDR ("0.0.0.0/0", "::/0"),
// or overly broad wildcard expressions (such as "*", "a*", "?a", "*.*", "/*")
// that could silently suppress broad classes of security alerts.
func ValidateTrustRuleMatchExpr(expr string) error {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return fmt.Errorf("match_expr cannot be empty")
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil && pfx.Bits() == 0 {
		return fmt.Errorf("match_expr cannot match universal CIDR %q", trimmed)
	}
	if strings.ContainsAny(trimmed, "*?[") {
		alnum := 0
		inClass := false
		for _, r := range trimmed {
			if r == '[' {
				inClass = true
				continue
			}
			if r == ']' && inClass {
				inClass = false
				continue
			}
			if inClass {
				continue
			}
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				alnum++
			}
		}
		if alnum < 4 {
			return fmt.Errorf("match_expr %q is too broad: wildcard patterns require at least 4 literal alphanumeric characters", trimmed)
		}
	}
	return nil
}

// VulnPatchSimulation captures the deterministic, read-only package manager
// dry-run and service blast-radius assessment produced by simulate_package_patch.
type VulnPatchSimulation struct {
	Package           string            `json:"package"`
	PackageManager    string            `json:"package_manager,omitempty"`
	ResolvedPackages  []string          `json:"resolved_packages,omitempty"`
	InstalledVersions map[string]string `json:"installed_versions,omitempty"`
	CandidateVersions map[string]string `json:"candidate_versions,omitempty"`
	UpgradedPackages  []string          `json:"upgraded_packages,omitempty"`
	NewlyInstalled    []string          `json:"newly_installed,omitempty"`
	RemovedPackages   []string          `json:"removed_packages,omitempty"`
	ReverseDeps       []string          `json:"reverse_deps,omitempty"`
	AffectedServices  []string          `json:"affected_services,omitempty"`
	CanPatch          bool              `json:"can_patch"`
	AlreadyLatest     bool              `json:"already_latest,omitempty"`
	CacheMayBeStale   bool              `json:"cache_may_be_stale,omitempty"`
	IsKernel          bool              `json:"is_kernel,omitempty"`
	RequiresRestart   bool              `json:"requires_restart,omitempty"`
	RequiresReboot    bool              `json:"requires_reboot,omitempty"`
	MajorVersionJump  bool              `json:"major_version_jump,omitempty"`
	BlockReason       string            `json:"block_reason,omitempty"`
	BreakingRisks     []string          `json:"breaking_risks,omitempty"`
	DryRunExcerpt     string            `json:"dry_run_excerpt,omitempty"`
}

// VulnPatchPlan is the combined pre-flight patch assessment returned to operators
// before confirming an automated OS package upgrade.
type VulnPatchPlan struct {
	VulnID           string   `json:"vuln_id"`
	NodeID           string   `json:"node_id"`
	CVE              string   `json:"cve"`
	Package          string   `json:"package"`
	CurrentVersion   string   `json:"current_version,omitempty"`
	TargetVersion    string   `json:"target_version,omitempty"`
	Ecosystem        string   `json:"ecosystem,omitempty"`
	Service          string   `json:"service,omitempty"`
	AffectedVulnIDs  []string `json:"affected_vuln_ids,omitempty"`
	AffectedCVEs     []string `json:"affected_cves,omitempty"`
	CanPatch         bool     `json:"can_patch"`
	SafeToApply      bool     `json:"safe_to_apply"`
	RiskLevel        string   `json:"risk_level"`  // low, medium, high, blocked
	Verdict          string   `json:"verdict"`     // safe_patch, caution_restart, high_risk, reboot_required, not_patchable, already_patched
	AnalyzedBy       string   `json:"analyzed_by"` // llm, deterministic
	PackageManager   string   `json:"package_manager,omitempty"`
	ResolvedPackages []string `json:"resolved_packages,omitempty"`
	UpgradedPackages []string `json:"upgraded_packages,omitempty"`
	RemovedPackages  []string `json:"removed_packages,omitempty"`
	ReverseDeps      []string `json:"reverse_deps,omitempty"`
	AffectedServices []string `json:"affected_services,omitempty"`
	RequiresRestart  bool     `json:"requires_restart,omitempty"`
	RequiresReboot   bool     `json:"requires_reboot,omitempty"`
	MajorVersionJump bool     `json:"major_version_jump,omitempty"`
	Summary          string   `json:"summary"`
	BreakingRisks    []string `json:"breaking_risks,omitempty"`
	PostCheckSteps   []string `json:"post_check_steps,omitempty"`
	DryRunExcerpt    string   `json:"dry_run_excerpt,omitempty"`
}

// VulnPatchResult describes the outcome of a confirmed package upgrade and
// post-patch health/vulnerability verification.
type VulnPatchResult struct {
	OK               bool     `json:"ok"`
	VulnID           string   `json:"vuln_id"`
	NodeID           string   `json:"node_id"`
	Package          string   `json:"package"`
	PackageManager   string   `json:"package_manager,omitempty"`
	ResolvedPackages []string `json:"resolved_packages,omitempty"`
	Upgraded         bool     `json:"upgraded"`
	ActionID         string   `json:"action_id,omitempty"`
	FixedVulnIDs     []string `json:"fixed_vuln_ids,omitempty"`
	FixedCount       int      `json:"fixed_count"`
	PostCheckOK      bool     `json:"post_check_ok"`
	PostCheckSummary string   `json:"post_check_summary"`
	AuditWarning     string   `json:"audit_warning,omitempty"`
	Output           string   `json:"output,omitempty"`
}
