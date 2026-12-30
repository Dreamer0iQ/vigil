package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/remote"
	"vigil/internal/tui"
)

const (
	mibDivisor                = 1024.0 * 1024.0
	maxOverviewMetricsNodes   = 16
	remoteStreamChannelBuffer = 32
)

var (
	reCleanPlanLine    = regexp.MustCompile(`(?i)clean_cache\s+op=([^\s]+)\s+target=([^\s]+)(?:\s+\(([0-9]+(?:\.[0-9]+)?)\s*MiB\))?`)
	reProtectedDirLine = regexp.MustCompile(`^\s*-\s+(/[^\s(]+)(?:\s+\(([0-9]+(?:\.[0-9]+)?)\s*MiB\))?`)
	reSummaryDiskPct   = regexp.MustCompile(`(?i)Disk\s*\(([^)]+)\)\s*(?:is\s+at\s+)?([0-9]+(?:\.[0-9]+)?)%`)
	reSummaryReclaimMB = regexp.MustCompile(`(?i)Found\s+([0-9]+(?:\.[0-9]+)?)\s*MiB`)
)

// RemoteBackend adapts *remote.Client to the transport-agnostic tui.Backend interface.
type RemoteBackend struct {
	client *remote.Client

	mu       sync.RWMutex
	lastMeta tui.HubMeta
}

// NewRemoteBackend wraps an active remote.Client as a tui.Backend.
func NewRemoteBackend(client *remote.Client) *RemoteBackend {
	prof := client.Profile()
	name := prof.Name
	if name == "" {
		name = prof.SSHAlias
	}
	if name == "" {
		name = prof.SSHHost
	}
	return &RemoteBackend{
		client: client,
		lastMeta: tui.HubMeta{
			Name:      name,
			SSHTarget: prof.SSHTarget(),
			AuthLabel: "ssh-key ✓",
			Version:   prof.LastHubVersion,
		},
	}
}

func (b *RemoteBackend) Meta() tui.HubMeta {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.lastMeta
}

func (b *RemoteBackend) Connected() bool {
	return b != nil && b.client != nil && b.client.Connected()
}

func (b *RemoteBackend) FetchOverview(ctx context.Context) (*tui.OverviewSnapshot, error) {
	ov, err := b.client.Overview(ctx)
	if err != nil {
		return nil, err
	}

	var (
		nodes      []remote.NodeOverview
		openIncs   []core.Incident
		openIncsOK bool
		openVulns  []core.VulnFinding
		wg         sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		if n, nErr := b.client.Nodes(ctx); nErr == nil {
			nodes = n
		}
	}()
	go func() {
		defer wg.Done()
		if incs, iErr := b.client.Incidents(ctx, "", core.IncidentStatusOpen, 200); iErr == nil {
			openIncs = incs
			openIncsOK = true
		}
	}()
	go func() {
		defer wg.Done()
		if vs, vErr := b.client.Vulns(ctx, "", core.VulnStatusOpen); vErr == nil {
			openVulns = vs
		}
	}()
	wg.Wait()

	// Fetch latest survival metrics for remote enrolled nodes (bounded concurrency).
	nodeMetrics := make(map[string]core.SurvivalMetrics, len(nodes))
	var metricsMu sync.Mutex
	var metricsWG sync.WaitGroup
	fetched := 0
	for _, n := range nodes {
		id := strings.TrimSpace(n.ID)
		if id == "" || strings.EqualFold(id, ov.NodeName) || fetched >= maxOverviewMetricsNodes {
			continue
		}
		fetched++
		metricsWG.Add(1)
		go func(nodeID string) {
			defer metricsWG.Done()
			mCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			hist, hErr := b.client.MetricsHistory(mCtx, nodeID, 60, 1)
			if hErr == nil && len(hist) > 0 {
				metricsMu.Lock()
				nodeMetrics[nodeID] = hist[len(hist)-1]
				metricsMu.Unlock()
			}
		}(id)
	}
	metricsWG.Wait()

	incByNode := make(map[string]int)
	critByNode := make(map[string]int)
	actionableTotal := 0
	actionableCrit := 0
	benignOpen := 0
	for _, inc := range openIncs {
		if inc.Verdict == core.VerdictBenignNoise {
			benignOpen++
			continue
		}
		actionableTotal++
		nid := strings.TrimSpace(inc.NodeID)
		if nid == "" {
			nid = ov.NodeName
		}
		incByNode[nid]++
		if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
			actionableCrit++
		}
		if inc.Severity == core.SeverityCritical || inc.Severity == core.SeverityHigh {
			critByNode[nid]++
		}
	}

	vulnByNode := make(map[string]int)
	kevByNode := make(map[string]int)
	for _, v := range openVulns {
		if v.Status != "" && v.Status != core.VulnStatusOpen {
			continue
		}
		nid := strings.TrimSpace(v.NodeID)
		if nid == "" {
			nid = ov.NodeName
		}
		vulnByNode[nid]++
		if v.KEV {
			kevByNode[nid]++
		}
	}

	rows := make([]tui.NodeRow, 0, len(nodes)+1)
	seen := make(map[string]int, len(nodes)+1)

	hubNodeID := strings.TrimSpace(ov.NodeName)
	if hubNodeID != "" {
		row := nodeRowFromSurvival(hubNodeID, hubNodeID, core.NodeStatusOnline, 0, ov.Survival)
		row.OpenIncidents = incByNode[hubNodeID]
		row.OpenCrit = critByNode[hubNodeID]
		row.OpenVulns = vulnByNode[hubNodeID]
		row.OpenKEV = kevByNode[hubNodeID]
		seen[strings.ToLower(hubNodeID)] = len(rows)
		rows = append(rows, row)
	}

	for _, n := range nodes {
		id := strings.TrimSpace(n.ID)
		name := strings.TrimSpace(n.Name)
		if id == "" {
			id = name
		}
		if name == "" {
			name = id
		}
		if id == "" {
			continue
		}
		status := strings.TrimSpace(n.Status)
		if status == "" {
			status = core.NodeStatusOnline
		}

		if idx, exists := seen[strings.ToLower(id)]; exists {
			if n.UptimeSec > 0 && rows[idx].UptimeSec == 0 {
				rows[idx].UptimeSec = n.UptimeSec
			}
			if status != "" {
				rows[idx].Status = status
			}
			continue
		}

		m := nodeMetrics[id]
		row := nodeRowFromSurvival(id, name, status, n.UptimeSec, m)
		row.OpenIncidents = incByNode[id]
		row.OpenCrit = critByNode[id]
		row.OpenVulns = vulnByNode[id]
		row.OpenKEV = kevByNode[id]
		seen[strings.ToLower(id)] = len(rows)
		rows = append(rows, row)
	}

	prof := b.client.Profile()
	hubName := prof.Name
	if hubName == "" {
		hubName = ov.NodeName
	}
	version := strings.TrimSpace(ov.Version)
	if version == "" {
		version = prof.LastHubVersion
	}
	meta := tui.HubMeta{
		Name:            hubName,
		SSHTarget:       prof.SSHTarget(),
		AuthLabel:       "ssh-key ✓",
		Version:         version,
		LatestVersion:   remote.SanitizeRemoteText(ov.LatestVersion),
		UpdateAvailable: ov.UpdateAvailable,
		Role:            string(ov.Role),
		Paused:          ov.Paused,
		AutonomousMode:  ov.AutonomousMode,
		AIMode:          ov.AIMode,
		DailySpendUSD:   ov.DailySpendUSD,
		DailyBudgetUSD:  ov.DailyBudgetUSD,
		LLMProvider:     strings.TrimSpace(ov.LLMProvider),
		LLMModel:        strings.TrimSpace(ov.LLMModel),
	}

	b.mu.Lock()
	b.lastMeta = meta
	b.mu.Unlock()

	snap := &tui.OverviewSnapshot{
		Hub:           meta,
		Nodes:         rows,
		OpenIncidents: ov.ActiveIncidents,
		OpenCritical:  ov.CriticalIncidents,
		OpenVulns:     ov.OpenVulns,
		OpenKEV:       ov.KEVVulns,
		UpdatedAt:     time.Now().UTC(),
	}
	if openIncsOK {
		snap.HasActionableCounts = true
		if ov.ActiveIncidents > len(openIncs) {
			act := ov.ActiveIncidents - benignOpen
			if act < actionableTotal {
				act = actionableTotal
			}
			snap.ActionableIncidents = act
			snap.ActionableCritical = max(ov.CriticalIncidents, actionableCrit)
		} else {
			snap.ActionableIncidents = actionableTotal
			snap.ActionableCritical = actionableCrit
		}
	}
	return snap, nil
}

func nodeRowFromSurvival(id, name, status string, uptimeSec int64, m core.SurvivalMetrics) tui.NodeRow {
	memAvailMB := float64(m.MemAvailBytes) / mibDivisor
	memTotalMB := float64(m.MemTotalBytes) / mibDivisor
	memUsedPct := 0.0
	if m.MemTotalBytes > 0 && m.MemAvailBytes <= m.MemTotalBytes {
		memUsedPct = float64(m.MemTotalBytes-m.MemAvailBytes) * 100.0 / float64(m.MemTotalBytes)
	}
	diskFreeMB := float64(m.DiskFreeBytes) / mibDivisor
	return tui.NodeRow{
		ID:           id,
		Name:         name,
		Status:       status,
		CPUPct:       m.CPUPct,
		MemAvailMB:   memAvailMB,
		MemTotalMB:   memTotalMB,
		MemUsedPct:   memUsedPct,
		DiskPct:      m.DiskPct,
		DiskFreeMB:   diskFreeMB,
		Load1:        m.Load1,
		PSICPUSome10: m.PSI.CPU.SomeAvg10,
		PSIMemSome10: m.PSI.Mem.SomeAvg10,
		PSIIOFull10:  m.PSI.IO.FullAvg10,
		UptimeSec:    uptimeSec,
	}
}

func (b *RemoteBackend) FetchIncidents(ctx context.Context, nodeID, status string) ([]core.Incident, error) {
	return b.client.Incidents(ctx, nodeID, status, 200)
}

func (b *RemoteBackend) FetchIncidentDetail(ctx context.Context, id string) (*tui.IncidentDetail, error) {
	det, err := b.client.IncidentDetail(ctx, id)
	if err != nil {
		return nil, err
	}
	return &tui.IncidentDetail{
		Incident: det.Incident,
		Steps:    det.AgentSteps,
	}, nil
}

func (b *RemoteBackend) AnalyzeIncident(ctx context.Context, id string) (*core.Incident, error) {
	return b.client.AnalyzeIncident(ctx, id)
}

func extractResolveFailureReason(summary string) string {
	s := strings.TrimSpace(summary)
	if s == "" {
		return ""
	}
	if start := strings.LastIndexByte(s, '['); start >= 0 {
		if end := strings.LastIndexByte(s[start:], ']'); end > 1 {
			reason := strings.TrimSpace(s[start+1 : start+end])
			if reason != "" {
				return Truncate(CleanTerm(reason), 160)
			}
		}
	}
	return ""
}

func (b *RemoteBackend) ResolveIncident(ctx context.Context, id string) (string, error) {
	resp, err := b.client.ResolveIncident(ctx, id)
	if err != nil {
		return "", err
	}
	status := strings.ToLower(strings.TrimSpace(resp.Status))
	if status == "" && resp.Incident != nil {
		status = strings.ToLower(strings.TrimSpace(resp.Incident.Status))
	}
	if status == core.IncidentStatusOpen {
		summary := ""
		if resp.Incident != nil {
			summary = resp.Incident.Summary
		}
		if reason := extractResolveFailureReason(summary); reason != "" {
			return "", fmt.Errorf("not resolved (still open): %s", reason)
		}
		return "", errors.New("incident remained open after resolve attempt")
	}
	if strings.TrimSpace(resp.Message) != "" {
		return resp.Message, nil
	}
	if resp.Status != "" {
		return fmt.Sprintf("incident %s %s", resp.ID, resp.Status), nil
	}
	return fmt.Sprintf("incident %s resolved", id), nil
}

func (b *RemoteBackend) MuteIncident(ctx context.Context, id string) error {
	return b.client.MuteIncident(ctx, id)
}

func (b *RemoteBackend) TrustIncident(ctx context.Context, id string) error {
	return b.client.TrustIncident(ctx, id)
}

func (b *RemoteBackend) FetchVulns(ctx context.Context, nodeID string) ([]core.VulnFinding, error) {
	return b.client.Vulns(ctx, nodeID, "")
}

func (b *RemoteBackend) ScanVulns(ctx context.Context, nodeID string) error {
	return b.client.ScanVulns(ctx, nodeID)
}

func (b *RemoteBackend) QuarantineVuln(ctx context.Context, id string) error {
	return b.client.QuarantineVuln(ctx, id)
}

func (b *RemoteBackend) AcceptVuln(ctx context.Context, id string) error {
	return b.client.AcceptVuln(ctx, id, 30, "accepted via vigil TUI")
}

func (b *RemoteBackend) PlanVulnPatch(ctx context.Context, id string) (*core.VulnPatchPlan, error) {
	return b.client.PlanVulnPatch(ctx, id)
}

func (b *RemoteBackend) ApplyVulnPatch(ctx context.Context, id string) (*core.VulnPatchResult, error) {
	return b.client.ApplyVulnPatch(ctx, id)
}

func (b *RemoteBackend) FetchPorts(ctx context.Context, nodeID string) ([]core.PortExposure, error) {
	return b.client.Ports(ctx, nodeID)
}

func (b *RemoteBackend) FetchServices(ctx context.Context, nodeID string) ([]core.ServiceStatus, error) {
	return b.client.Services(ctx, nodeID)
}

func (b *RemoteBackend) ListCronJobs(ctx context.Context, nodeID string) ([]core.CronJob, error) {
	resp, err := b.client.ListCronJobs(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return resp.CronJobs, nil
}

func (b *RemoteBackend) FetchAudit(ctx context.Context) ([]core.ActionRecord, error) {
	return b.client.AuditActions(ctx, 100)
}

func (b *RemoteBackend) UndoAudit(ctx context.Context, id string) error {
	return b.client.UndoAudit(ctx, id)
}

func (b *RemoteBackend) TriggerScan(ctx context.Context, nodeID string) error {
	return b.client.TriggerScan(ctx, nodeID)
}

func (b *RemoteBackend) TriggerHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	return b.client.TriggerHunt(ctx, nodeID)
}

func (b *RemoteBackend) TriggerClean(ctx context.Context, nodeID string) (*tui.CleanReport, error) {
	inc, err := b.client.TriggerClean(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	return buildCleanReportWithEnrichment(ctx, b.client, inc, nodeID), nil
}

func (b *RemoteBackend) Ask(ctx context.Context, nodeID, prompt string) (string, error) {
	return b.client.Ask(ctx, nodeID, prompt)
}

func (b *RemoteBackend) SetKillSwitch(ctx context.Context, paused bool) (bool, error) {
	res, err := b.client.SetKillSwitch(ctx, paused)
	if err != nil {
		return false, err
	}
	b.mu.Lock()
	b.lastMeta.Paused = res
	b.mu.Unlock()
	return res, nil
}

func (b *RemoteBackend) SetAutonomousMode(ctx context.Context, enabled bool) (bool, error) {
	res, err := b.client.SetAutonomousMode(ctx, enabled)
	if err != nil {
		return false, err
	}
	b.mu.Lock()
	b.lastMeta.AutonomousMode = res
	b.mu.Unlock()
	return res, nil
}

func (b *RemoteBackend) SetAIMode(ctx context.Context, mode string) (string, error) {
	res, err := b.client.SetAIMode(ctx, mode)
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	b.lastMeta.AIMode = res
	b.mu.Unlock()
	return res, nil
}

// Overridable backoff parameters for tests.
var (
	RemoteStreamInitialBackoff = 2 * time.Second
	RemoteStreamMaxBackoff     = 30 * time.Second
	RemoteReconnectTimeout     = 20 * time.Second
)

func (b *RemoteBackend) Subscribe(ctx context.Context) (<-chan tui.StreamUpdate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ch := make(chan tui.StreamUpdate, remoteStreamChannelBuffer)
	initResult := make(chan error, 1)
	var initOnce sync.Once
	markReady := func() {
		initOnce.Do(func() {
			initResult <- nil
		})
	}
	failInit := func(err error) {
		initOnce.Do(func() {
			if err == nil {
				err = errors.New("SSE stream closed before becoming ready")
			}
			initResult <- err
		})
	}

	go func() {
		defer close(ch)
		initBackoff := RemoteStreamInitialBackoff
		if initBackoff <= 0 {
			initBackoff = 100 * time.Millisecond
		}
		maxBackoff := RemoteStreamMaxBackoff
		if maxBackoff < initBackoff {
			maxBackoff = initBackoff
		}
		backoff := initBackoff
		everReady := false

		for {
			if ctx.Err() != nil {
				if !everReady {
					failInit(ctx.Err())
				}
				return
			}

			err := b.client.Stream(ctx, func(ev remote.StreamEvent) {
				backoff = initBackoff
				everReady = true
				markReady()
				// Skip the initial synthetic "ready" frame sent immediately upon HTTP 200
				// so the TUI marks LIVE without triggering a redundant startup refresh burst.
				if strings.EqualFold(strings.TrimSpace(ev.Type), "ready") {
					return
				}
				upd := tui.StreamUpdate{
					Type:       tui.SanitizeTerminalText(ev.Type, false),
					NodeID:     tui.SanitizeTerminalText(ev.NodeID, false),
					IncidentID: tui.SanitizeTerminalText(ev.IncidentID, false),
				}
				select {
				case ch <- upd:
				case <-ctx.Done():
				default:
				}
			})

			if ctx.Err() != nil {
				if !everReady {
					failInit(ctx.Err())
				}
				return
			}

			// Fail closed on initial connection failure so TUI never displays false LIVE status.
			if !everReady {
				failInit(err)
				return
			}

			// Wait before reconnecting/re-subscribing with exponential backoff.
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < maxBackoff {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}

			// If the SSH tunnel dropped, actively re-establish it via Client.Reconnect instead
			// of abandoning the subscription permanently.
			if errors.Is(err, remote.ErrNotConnected) || !b.Connected() {
				rTimeout := RemoteReconnectTimeout
				if rTimeout <= 0 {
					rTimeout = 20 * time.Second
				}
				rCtx, rCancel := context.WithTimeout(ctx, rTimeout)
				recErr := b.client.Reconnect(rCtx)
				rCancel()
				if ctx.Err() != nil {
					return
				}
				if errors.Is(recErr, remote.ErrNotConnected) {
					// Underlying client was explicitly closed (hub switched or TUI exiting).
					return
				}
				if recErr != nil {
					continue
				}
				backoff = initBackoff
			}
		}
	}()

	select {
	case err := <-initResult:
		if err != nil {
			return nil, err
		}
		return ch, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func buildCleanReportWithEnrichment(ctx context.Context, client *remote.Client, inc *core.Incident, fallbackNodeID string) *tui.CleanReport {
	rep := ParseCleanEvidence(inc, fallbackNodeID)
	if client == nil {
		return rep
	}

	// If the incident evidence only recorded safe_cache_targets, inspect agent steps for
	// raw inspect_disk_usage JSON output so filesystem/free_bytes/protected dirs populate.
	if inc != nil && inc.ID != "" && (len(rep.Candidates) == 0 || rep.DiskFreeMB == 0) {
		dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if det, err := client.IncidentDetail(dCtx, inc.ID); err == nil && det != nil {
			for i := len(det.AgentSteps) - 1; i >= 0; i-- {
				step := det.AgentSteps[i]
				if step.ToolName == "inspect_disk_usage" && strings.TrimSpace(step.ToolOutput) != "" {
					MergeCleanJSON(rep, step.ToolOutput)
					break
				}
			}
		}
		cancel()
	}

	// Fill missing live disk stats from node metrics or overview best-effort.
	if rep.DiskUsedPct == 0 && rep.DiskFreeMB == 0 {
		mCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		if hist, err := client.MetricsHistory(mCtx, rep.NodeID, 30, 1); err == nil && len(hist) > 0 {
			m := hist[len(hist)-1]
			rep.DiskUsedPct = m.DiskPct
			rep.DiskFreeMB = float64(m.DiskFreeBytes) / mibDivisor
		} else if ov, oErr := client.Overview(mCtx); oErr == nil && ov != nil {
			rep.DiskUsedPct = ov.Survival.DiskPct
			rep.DiskFreeMB = float64(ov.Survival.DiskFreeBytes) / mibDivisor
		}
		cancel()
	}

	return rep
}

// ParseCleanEvidence decodes disk_hygiene evidence JSON (both DiskHygieneReport
// payloads, flat/wrapped disk_hygiene objects, and huntCollectorEvidence
// safe_cache_targets) with graceful fallback to inc.Summary and inc.ProposedPlan.
func ParseCleanEvidence(inc *core.Incident, fallbackNodeID string) *tui.CleanReport {
	rep := &tui.CleanReport{
		NodeID: strings.TrimSpace(fallbackNodeID),
		Mount:  "/",
	}
	if inc == nil {
		return rep
	}
	if nid := strings.TrimSpace(inc.NodeID); nid != "" {
		rep.NodeID = nid
	}
	rep.IncidentID = strings.TrimSpace(inc.ID)
	rep.Summary = strings.TrimSpace(inc.Summary)
	rep.ProposedPlan = strings.TrimSpace(inc.ProposedPlan)
	rep.CanResolve = inc.CanResolve

	if rawEv := strings.TrimSpace(inc.Evidence); rawEv != "" {
		MergeCleanJSON(rep, rawEv)
	}

	// Graceful fallback: extract candidates and protected dirs from ProposedPlan if needed.
	mergeCleanFromPlan(rep, rep.ProposedPlan)
	mergeCleanFromSummary(rep, rep.Summary)

	if rep.TotalReclaimMB == 0 && len(rep.Candidates) > 0 {
		sum := 0.0
		for _, c := range rep.Candidates {
			if c.ReclaimableMB > 0 {
				sum += c.ReclaimableMB
			}
		}
		rep.TotalReclaimMB = math.Round(sum*10) / 10
	}

	if rep.Mount == "" {
		rep.Mount = "/"
	}
	return rep
}

type cleanEvidencePayload struct {
	DiskHygiene           *cleanEvidencePayload `json:"disk_hygiene,omitempty"`
	Filesystem            *cleanFilesystemJSON  `json:"filesystem,omitempty"`
	Mount                 string                `json:"mount,omitempty"`
	UsedPct               float64               `json:"used_pct,omitempty"`
	FreeBytes             uint64                `json:"free_bytes,omitempty"`
	ReclaimableTotalBytes int64                 `json:"reclaimable_total_bytes,omitempty"`
	TotalReclaimableBytes int64                 `json:"total_reclaimable_bytes,omitempty"`
	Candidates            []cleanCandidateJSON  `json:"candidates,omitempty"`
	ProtectedDataDirs     []json.RawMessage     `json:"protected_data_dirs,omitempty"`
	SafeCacheTargets      []string              `json:"safe_cache_targets,omitempty"`
}

type cleanFilesystemJSON struct {
	Mount      string  `json:"mount"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	UsedPct    float64 `json:"used_pct"`
}

type cleanCandidateJSON struct {
	Op            string  `json:"op"`
	Category      string  `json:"category"`
	Target        string  `json:"target"`
	SizeBytes     int64   `json:"size_bytes"`
	ReclaimableMB float64 `json:"reclaimable_mb"`
	Safety        string  `json:"safety"`
	Safe          *bool   `json:"safe"`
	Description   string  `json:"description"`
	Reason        string  `json:"reason"`
}

// MergeCleanJSON parses raw JSON disk-hygiene output into rep.
func MergeCleanJSON(rep *tui.CleanReport, raw string) {
	var payload cleanEvidencePayload
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &payload); err != nil {
		return
	}
	if payload.DiskHygiene != nil {
		applyCleanPayload(rep, payload.DiskHygiene)
	}
	applyCleanPayload(rep, &payload)
}

func applyCleanPayload(rep *tui.CleanReport, p *cleanEvidencePayload) {
	if p == nil {
		return
	}
	if p.Filesystem != nil {
		if m := strings.TrimSpace(p.Filesystem.Mount); m != "" {
			rep.Mount = m
		}
		if p.Filesystem.UsedPct > 0 {
			rep.DiskUsedPct = p.Filesystem.UsedPct
		}
		if p.Filesystem.FreeBytes > 0 {
			rep.DiskFreeMB = float64(p.Filesystem.FreeBytes) / mibDivisor
		}
	}
	if m := strings.TrimSpace(p.Mount); m != "" {
		rep.Mount = m
	}
	if p.UsedPct > 0 {
		rep.DiskUsedPct = p.UsedPct
	}
	if p.FreeBytes > 0 {
		rep.DiskFreeMB = float64(p.FreeBytes) / mibDivisor
	}

	reclaimBytes := p.ReclaimableTotalBytes
	if reclaimBytes == 0 {
		reclaimBytes = p.TotalReclaimableBytes
	}
	if reclaimBytes > 0 {
		rep.TotalReclaimMB = float64(reclaimBytes) / mibDivisor
	}

	if len(p.Candidates) > 0 {
		existing := make(map[string]int, len(rep.Candidates))
		for i, c := range rep.Candidates {
			existing[strings.ToLower(c.Category)+":"+c.Target] = i
		}
		for _, c := range p.Candidates {
			cat := strings.TrimSpace(c.Category)
			if cat == "" {
				cat = strings.TrimSpace(c.Op)
			}
			target := strings.TrimSpace(c.Target)
			if cat == "" && target == "" {
				continue
			}
			mb := c.ReclaimableMB
			if mb == 0 && c.SizeBytes > 0 {
				mb = float64(c.SizeBytes) / mibDivisor
			}
			reason := strings.TrimSpace(c.Reason)
			if reason == "" {
				reason = strings.TrimSpace(c.Description)
			}
			safe := classifyCandidateSafety(c.Safe, c.Safety, reason)
			cand := tui.CleanCandidate{
				Category:      cat,
				Target:        target,
				ReclaimableMB: mb,
				Safe:          safe,
				Reason:        reason,
			}
			key := strings.ToLower(cat) + ":" + target
			if idx, ok := existing[key]; ok {
				rep.Candidates[idx] = cand
			} else {
				existing[key] = len(rep.Candidates)
				rep.Candidates = append(rep.Candidates, cand)
			}
		}
	}

	if len(p.SafeCacheTargets) > 0 && len(rep.Candidates) == 0 {
		for _, entry := range p.SafeCacheTargets {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			cat, target, hasSep := strings.Cut(entry, "|")
			if !hasSep {
				cat, target, hasSep = strings.Cut(entry, ":")
			}
			if !hasSep {
				cat = "cache"
				target = entry
			}
			rep.Candidates = append(rep.Candidates, tui.CleanCandidate{
				Category: strings.TrimSpace(cat),
				Target:   strings.TrimSpace(target),
				Safe:     true,
			})
		}
	}

	if len(p.ProtectedDataDirs) > 0 {
		seenProt := make(map[string]struct{}, len(rep.ProtectedDirs))
		for _, d := range rep.ProtectedDirs {
			seenProt[d] = struct{}{}
		}
		for _, rawDir := range p.ProtectedDataDirs {
			var label string
			var asStr string
			if err := json.Unmarshal(rawDir, &asStr); err == nil && strings.TrimSpace(asStr) != "" {
				label = strings.TrimSpace(asStr)
			} else {
				var obj struct {
					Path      string `json:"path"`
					SizeBytes int64  `json:"size_bytes"`
				}
				if err := json.Unmarshal(rawDir, &obj); err == nil && strings.TrimSpace(obj.Path) != "" {
					if obj.SizeBytes > 0 {
						label = fmt.Sprintf("%s (%s)", strings.TrimSpace(obj.Path), HumanBytes(uint64(obj.SizeBytes)))
					} else {
						label = strings.TrimSpace(obj.Path)
					}
				}
			}
			if label == "" {
				continue
			}
			if _, dup := seenProt[label]; !dup {
				seenProt[label] = struct{}{}
				rep.ProtectedDirs = append(rep.ProtectedDirs, label)
			}
		}
	}
}

func classifyCandidateSafety(explicit *bool, safetyLabel, reason string) bool {
	if explicit != nil {
		return *explicit
	}
	lowSafety := strings.ToLower(strings.TrimSpace(safetyLabel))
	lowReason := strings.ToLower(strings.TrimSpace(reason))
	if strings.Contains(lowReason, "confirm before deleting") || strings.Contains(lowSafety, "review") || strings.Contains(lowSafety, "caution") {
		return false
	}
	if lowSafety == "" || lowSafety == "safe" || strings.HasPrefix(lowSafety, "safe_") {
		return true
	}
	return false
}

func mergeCleanFromPlan(rep *tui.CleanReport, plan string) {
	if strings.TrimSpace(plan) == "" {
		return
	}
	existing := make(map[string]int, len(rep.Candidates))
	for i, c := range rep.Candidates {
		existing[strings.ToLower(c.Category)+":"+c.Target] = i
	}
	seenProt := make(map[string]struct{}, len(rep.ProtectedDirs))
	for _, d := range rep.ProtectedDirs {
		seenProt[d] = struct{}{}
	}

	inProtected := false
	for _, line := range strings.Split(plan, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "protected") {
			inProtected = true
			continue
		}
		if m := reCleanPlanLine.FindStringSubmatch(trimmed); len(m) >= 3 {
			op := strings.TrimSpace(m[1])
			target := strings.TrimSpace(m[2])
			mb := 0.0
			if len(m) >= 4 && m[3] != "" {
				mb, _ = strconv.ParseFloat(m[3], 64)
			}
			key := strings.ToLower(op) + ":" + target
			if idx, ok := existing[key]; ok {
				if rep.Candidates[idx].ReclaimableMB == 0 && mb > 0 {
					rep.Candidates[idx].ReclaimableMB = mb
				}
			} else {
				existing[key] = len(rep.Candidates)
				rep.Candidates = append(rep.Candidates, tui.CleanCandidate{
					Category:      op,
					Target:        target,
					ReclaimableMB: mb,
					Safe:          true,
				})
			}
			continue
		}
		if inProtected {
			if m := reProtectedDirLine.FindStringSubmatch(trimmed); len(m) >= 2 {
				path := strings.TrimSpace(m[1])
				label := path
				if len(m) >= 3 && m[2] != "" {
					label = fmt.Sprintf("%s (%s MiB)", path, m[2])
				}
				if _, dup := seenProt[label]; !dup {
					seenProt[label] = struct{}{}
					rep.ProtectedDirs = append(rep.ProtectedDirs, label)
				}
			}
		}
	}
}

func mergeCleanFromSummary(rep *tui.CleanReport, summary string) {
	if strings.TrimSpace(summary) == "" {
		return
	}
	if rep.DiskUsedPct == 0 {
		if m := reSummaryDiskPct.FindStringSubmatch(summary); len(m) == 3 {
			if rep.Mount == "" || rep.Mount == "/" {
				if mount := strings.TrimSpace(m[1]); mount != "" {
					rep.Mount = mount
				}
			}
			if pct, err := strconv.ParseFloat(m[2], 64); err == nil {
				rep.DiskUsedPct = pct
			}
		}
	}
	if rep.TotalReclaimMB == 0 {
		if m := reSummaryReclaimMB.FindStringSubmatch(summary); len(m) == 2 {
			if mb, err := strconv.ParseFloat(m[1], 64); err == nil {
				rep.TotalReclaimMB = mb
			}
		}
	}
}

// RemoteHubManager implements tui.HubManager backed by remote.RemotesConfig,
// remote.DiscoverSSHHosts, and remote.ProbeAndPair, while tracking the active
// *remote.Client so SSH tunnels are cleanly closed on hub switch and TUI exit.
type RemoteHubManager struct {
	mu           sync.Mutex
	appName      string
	remotesPath  string
	dialOpts     remote.DialOptions
	activeClient *remote.Client
}

// NewRemoteHubManager constructs a RemoteHubManager defaulting hints to "vigil".
func NewRemoteHubManager(remotesPath string, dialOpts remote.DialOptions) *RemoteHubManager {
	return NewRemoteHubManagerForApp("vigil", remotesPath, dialOpts)
}

// NewRemoteHubManagerForApp constructs a RemoteHubManager using appName in CLI hints.
func NewRemoteHubManagerForApp(appName, remotesPath string, dialOpts remote.DialOptions) *RemoteHubManager {
	if strings.TrimSpace(appName) == "" {
		appName = "vigil"
	}
	return &RemoteHubManager{
		appName:     appName,
		remotesPath: remotesPath,
		dialOpts:    dialOpts,
	}
}

func (m *RemoteHubManager) SetActiveClient(c *remote.Client) {
	m.mu.Lock()
	prev := m.activeClient
	m.activeClient = c
	m.mu.Unlock()
	if prev != nil && prev != c {
		_ = prev.Close()
	}
}

func (m *RemoteHubManager) Close() error {
	m.mu.Lock()
	prev := m.activeClient
	m.activeClient = nil
	m.mu.Unlock()
	if prev != nil {
		return prev.Close()
	}
	return nil
}

func (m *RemoteHubManager) ListHubs() []tui.SavedHub {
	m.mu.Lock()
	cfg, err := remote.LoadRemotes(m.remotesPath)
	m.mu.Unlock()
	if err != nil || cfg == nil {
		return nil
	}
	profiles := cfg.List()
	out := make([]tui.SavedHub, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, tui.SavedHub{
			Name:      tui.SanitizeTerminalText(p.Name, false),
			SSHTarget: tui.SanitizeTerminalText(p.SSHTarget(), false),
			Active:    p.Name == cfg.Active,
			TokenMode: tui.SanitizeTerminalText(p.TokenMode, false),
		})
	}
	return out
}

func (m *RemoteHubManager) DiscoverSSHHosts() []tui.SSHHostSuggestion {
	hosts := remote.DiscoverSSHHosts()
	out := make([]tui.SSHHostSuggestion, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, tui.SSHHostSuggestion{
			Alias:  tui.SanitizeTerminalText(h.Alias, false),
			Target: tui.SanitizeTerminalText(h.Target(), false),
			Source: h.Source,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source == remote.HostSourceSSHConfig
		}
		return out[i].Alias < out[j].Alias
	})
	return out
}

func (m *RemoteHubManager) SwitchHub(ctx context.Context, name string) (tui.Backend, error) {
	m.mu.Lock()
	cfg, err := remote.LoadRemotes(m.remotesPath)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	prof, err := cfg.Resolve(name)
	if err != nil {
		return nil, err
	}
	cli, err := remote.NewClient(ctx, *prof, m.dialOpts)
	if err != nil {
		return nil, wrapTUIDialError(m.appName, err, prof.SSHTarget())
	}

	m.mu.Lock()
	if latestCfg, lErr := remote.LoadRemotes(m.remotesPath); lErr == nil && latestCfg != nil {
		if latestCfg.SetActive(prof.Name) == nil {
			_ = remote.SaveRemotes(m.remotesPath, latestCfg)
		}
	}
	prev := m.activeClient
	m.activeClient = cli
	m.mu.Unlock()
	if prev != nil && prev != cli {
		_ = prev.Close()
	}

	return NewRemoteBackend(cli), nil
}

func (m *RemoteHubManager) ConnectNewHub(ctx context.Context, target, name string, onStatus func(string)) (tui.Backend, error) {
	var safeOnStatus func(string)
	if onStatus != nil {
		safeOnStatus = func(msg string) {
			onStatus(tui.SanitizeTerminalText(msg, false))
		}
	}
	prof, _, err := remote.ProbeAndPair(ctx, remote.PairOptions{
		Target:             target,
		Name:               name,
		Timeout:            m.dialOpts.Timeout,
		KnownHostsPath:     m.dialOpts.KnownHostsPath,
		DisableSSHAgent:    m.dialOpts.DisableSSHAgent,
		DisableDefaultKeys: m.dialOpts.DisableDefaultKeys,
		PassphraseFn:       m.dialOpts.PassphraseFn,
		TrustHostKeyFn:     m.dialOpts.TrustHostKeyFn,
		OnStatus:           safeOnStatus,
	})
	if err != nil {
		return nil, wrapTUIDialError(m.appName, err, target)
	}

	m.mu.Lock()
	cfg, err := remote.LoadRemotes(m.remotesPath)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if strings.TrimSpace(name) != "" {
		if cErr := remote.CheckProfileConflict(cfg, prof.Name, prof.SSHHost, prof.SSHPort, prof.HostKeyFP); cErr != nil {
			m.mu.Unlock()
			return nil, cErr
		}
	} else {
		prof.Name = remote.EnsureUniqueProfileName(cfg, prof.Name, prof.SSHHost, prof.SSHPort, prof.HostKeyFP)
	}
	if err := cfg.AddOrUpdate(*prof); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	_ = cfg.SetActive(prof.Name)
	if err := remote.SaveRemotes(m.remotesPath, cfg); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	m.mu.Unlock()

	if safeOnStatus != nil {
		safeOnStatus(fmt.Sprintf("Opening live Hub session to %s...", prof.Name))
	}
	cli, err := remote.NewClient(ctx, *prof, m.dialOpts)
	if err != nil {
		return nil, wrapTUIDialError(m.appName, err, prof.SSHTarget())
	}

	m.SetActiveClient(cli)
	return NewRemoteBackend(cli), nil
}

func (m *RemoteHubManager) RemoveHub(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, err := remote.LoadRemotes(m.remotesPath)
	if err != nil {
		return err
	}
	if err := cfg.Remove(name); err != nil {
		return err
	}
	return remote.SaveRemotes(m.remotesPath, cfg)
}

func wrapTUIDialError(appName string, err error, target string) error {
	if err == nil {
		return nil
	}
	if strings.TrimSpace(appName) == "" {
		appName = "vigil"
	}
	switch {
	case errors.Is(err, remote.ErrUnknownHostKey):
		return fmt.Errorf("%w — run '%s connect %s' in terminal to verify & trust host key", err, appName, strings.TrimSpace(target))
	case errors.Is(err, remote.ErrPassphraseRequired):
		return fmt.Errorf("%w — add key to ssh-agent or run '%s connect %s' in terminal", err, appName, strings.TrimSpace(target))
	case errors.Is(err, remote.ErrTokenUnavailable):
		return fmt.Errorf("%w — run '%s connect %s' in terminal to enter a Hub access token", err, appName, strings.TrimSpace(target))
	default:
		return err
	}
}
