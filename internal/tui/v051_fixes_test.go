package tui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"vigil/internal/core"
)

type v051CaptureHubManager struct {
	mu            sync.Mutex
	connectTarget string
	connectName   string
	suggestions   []SSHHostSuggestion
	nextBackend   Backend
}

func (h *v051CaptureHubManager) ListHubs() []SavedHub                  { return nil }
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

func TestV051_TUI_IncidentsOverviewIsolationAskResetUndoVulnCleanAndSSEReconnect(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// B13: Overview must keep unfiltered open+resolving incidents even when Incidents tab is filtered to resolved!
	m, fb, _ := bootstrapTestModel(t, 144, 44)
	fb.mu.Lock()
	fb.incidents = append(fb.incidents, core.Incident{
		ID:        "inc-resolving-node1",
		NodeID:    "hub-de-1",
		Source:    "intrusion",
		Title:     "Resolving intrusion on hub",
		Severity:  core.SeverityCritical,
		Verdict:   core.VerdictCompromise,
		Status:    core.IncidentStatusResolving,
		CreatedAt: now,
	})
	fb.mu.Unlock()
	m = drainCmd(m, m.fetchOverviewIncidentsCmd(), 10)

	// Switch to Incidents and filter status -> Resolved, node -> msk-node-1.
	m, cmd := pressKey(m, "2")
	m = drainCmd(m, cmd, 10)
	m, cmd = pressKey(m, "f") // -> OpenAll
	m = drainCmd(m, cmd, 10)
	m, cmd = pressKey(m, "f") // -> Resolved
	m = drainCmd(m, cmd, 10)
	if m.incidentFilterStatus != incidentFilterResolved {
		t.Fatalf("expected incidentFilterResolved, got %q", m.incidentFilterStatus)
	}

	// Switch back to Overview: both open and resolving incidents for hub-de-1 MUST remain visible!
	m, cmd = pressKey(m, "1")
	m = drainCmd(m, cmd, 10)
	ovIncs := m.openIncidentsForNode("hub-de-1")
	hasResolving := false
	for _, inc := range ovIncs {
		if inc.ID == "inc-resolving-node1" {
			hasResolving = true
		}
	}
	if !hasResolving {
		t.Fatalf("Overview openIncidentsForNode dropped resolving/filtered incidents: %+v", ovIncs)
	}

	// B8: Vuln with empty Service MUST NOT open quarantine confirm modal on 'q'.
	fb.mu.Lock()
	fb.vulns = append([]core.VulnFinding{{
		ID:      "v-nosvc",
		NodeID:  "hub-de-1",
		CVE:     "CVE-2026-8888",
		KEV:     true,
		Exposed: true,
		CVSS:    9.9,
		Pkg:     "linux-libc-dev",
		Version: "6.8.0",
		Service: "",
		Status:  core.VulnStatusOpen,
	}}, fb.vulns...)
	fb.mu.Unlock()
	m, cmd = pressKey(m, "3") // Vulns
	m = drainCmd(m, cmd, 10)
	foundNoSvc := false
	for i, fv := range m.filteredVulns() {
		if fv.ID == "v-nosvc" {
			m.selectedVulnIdx = i
			foundNoSvc = true
			break
		}
	}
	if !foundNoSvc {
		t.Fatal("expected v-nosvc in filteredVulns")
	}
	m, _ = pressKey(m, "q")
	if m.overlay == overlayConfirm {
		t.Fatal("expected 'q' on vuln with empty Service NOT to open confirmQuarantineVuln modal")
	}
	if !strings.Contains(m.toastText, "no linked service") {
		t.Fatalf("expected no linked service toast, got %q", m.toastText)
	}

	// B9: activeUndoCandidates MUST reject confirmed, expired, non-reversible, and vuln_quarantine!
	realNow := m.now()
	pastUndo := realNow.Add(-time.Minute)
	futureUndo := realNow.Add(12 * time.Hour)
	m.auditActions = []core.ActionRecord{
		{ID: "a-conf", NodeID: "hub-de-1", ActionType: "firewall_action", Status: core.ActionStatusConfirmed, UndoExpiresAt: &futureUndo, CreatedAt: realNow},
		{ID: "a-vq", NodeID: "hub-de-1", ActionType: "vuln_quarantine", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo, CreatedAt: realNow},
		{ID: "a-exp", NodeID: "hub-de-1", ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &pastUndo, CreatedAt: realNow.Add(-25 * time.Hour)},
		{ID: "a-noexp", NodeID: "hub-de-1", ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: nil, CreatedAt: realNow},
	}
	if cands := m.activeUndoCandidates(); len(cands) != 0 {
		t.Fatalf("expected 0 undoable candidates for confirmed/vuln_quarantine/expired/nil, got %+v", cands)
	}
	if isRealRemediationAction("vuln_quarantine") {
		t.Fatal("expected isRealRemediationAction(vuln_quarantine) = false")
	}

	// B14: Ask must preserve prompt in input when askWaiting == true, and reset history on Hub switch!
	m, cmd = pressKey(m, "5") // TabAsk
	m = drainCmd(m, cmd, 10)
	m, _ = pressKey(m, "i") // focus askInput
	m.askInput.SetValue("why is cpu high?")
	m.askWaiting = true
	rawAsk, _ := m.handleAskFocusedKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = rawAsk.(Model)
	if m.askInput.Value() != "why is cpu high?" {
		t.Fatalf("Ask wiped typed prompt while busy: got %q", m.askInput.Value())
	}
	m.askMessages = append(m.askMessages, askTurn{Role: "user", Text: "old hub secret question"})
	fb2 := newFakeBackend("other-hub")
	m.resetForNewBackend(fb2)
	if len(m.askMessages) != 0 || m.askInput.Value() != "" {
		t.Fatalf("resetForNewBackend leaked prior Ask state: msgs=%d input=%q", len(m.askMessages), m.askInput.Value())
	}

	// B15-1: Cleanup execution sets CanResolve=false, Executed=true, clears stale candidates & pre-clean disk stats.
	m.cleanNodeID = "hub-de-1"
	m.cleanReports["hub-de-1"] = &CleanReport{
		NodeID:         "hub-de-1",
		Mount:          "/",
		IncidentID:     "inc-clean-1",
		DiskUsedPct:    99.8,
		DiskFreeMB:     21,
		TotalReclaimMB: 152,
		CanResolve:     true,
		ProposedPlan:   "- clean_cache op=docker_builder_prune target=docker:build_cache (152.0 MiB)",
		Candidates: []CleanCandidate{
			{Category: "docker_builder_prune", Target: "docker:build_cache", ReclaimableMB: 152, Safe: true},
		},
	}
	rawM, _ := m.Update(actionDoneMsg{
		gen:                 m.streamGen,
		toast:               "Safe cleanup executed",
		resolvedIncidentID:  "inc-clean-1",
		resolvedCleanNodeID: "hub-de-1",
	})
	m = rawM.(Model)
	rep := m.cleanReports["hub-de-1"]
	if rep.CanResolve || !rep.Executed || len(rep.Candidates) != 0 || rep.TotalReclaimMB != 0 || rep.DiskUsedPct != 0 || rep.DiskFreeMB != 0 {
		t.Fatalf("expected Cleanup report reset after execution, got %+v", rep)
	}
	m.tab = TabCleanup
	cleanView := stripANSI(m.View())
	for _, want := range []string{"Cleaned", "cleaned · [r] rescan", "Safe disk cleanup executed"} {
		if !strings.Contains(cleanView, want) {
			t.Fatalf("expected %q in post-cleanup view:\n%s", want, cleanView)
		}
	}

	// B15-2: SSE streamClosedMsg schedules exponential backoff reconnect -> restarts stream.
	m.streamReconnectDelay = func(int) time.Duration { return 5 * time.Millisecond }
	m.liveConnected = true
	rawClosed, reconnCmd := m.Update(streamClosedMsg{gen: m.streamGen})
	m = rawClosed.(Model)
	if m.liveConnected || m.streamReconnectAttempt != 1 || reconnCmd == nil {
		t.Fatalf("expected liveConnected=false, attempt=1, non-nil reconnect cmd; got live=%v attempt=%d cmd=%v",
			m.liveConnected, m.streamReconnectAttempt, reconnCmd != nil)
	}
	rawReconn, startCmd := m.Update(streamReconnectMsg{gen: m.streamGen})
	m = rawReconn.(Model)
	if startCmd == nil {
		t.Fatal("expected streamReconnectMsg to return startStreamCmd")
	}
}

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
