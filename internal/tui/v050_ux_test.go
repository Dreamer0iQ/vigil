package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"vigil/internal/core"
)

func TestMarkdownRendererTablesFormattingAndSanitization(t *testing.T) {
	md := strings.Join([]string{
		"# Fleet Health Report",
		"",
		"## Exposed Services",
		"",
		"Summary with **bold text**, *italic note*, inline `systemctl status nginx`, and [Runbook](https://example.com/ops).",
		"",
		"| Service | Port | Command | Status |",
		"| :--- | :---: | :--- | ---: |",
		"| **nginx** | `443` | `ps aux | grep nginx` | OK |",
		"| `sshd` | 22 | Very long remediation path `/etc/ssh/sshd_config.d/99-hardening.conf` to verify wrapping | WARN |",
		"",
		"### Next Steps",
		"- First bullet with `nft list ruleset`",
		"* Second bullet item",
		"1. Ordered step one",
		"2. Ordered step two",
		"",
		"> Always verify owner SSH session before firewall changes.",
		"",
		"```bash",
		"nft add element inet vigil blocked_v4 { 139.162.187.79 timeout 24h }",
		"```",
		"",
		"---",
	}, "\n")

	const width = 68
	rendered := renderMarkdown(md, width)
	assertOnlySGRAndCleanControls(t, "renderMarkdown", rendered)

	plain := stripANSI(rendered)
	for _, want := range []string{
		"Fleet Health Report",
		"Exposed Services",
		"bold text",
		"italic note",
		"systemctl status nginx",
		"Runbook https://example.com/ops",
		"┌", "┬", "┐", "│", "├", "┼", "┤", "└", "┴", "┘",
		"ps aux | grep nginx",
		"• First bullet",
		"• Second bullet",
		"1. Ordered step one",
		"┃ Always verify owner SSH session",
		"nft add element inet vigil",
	} {
		if !strings.Contains(plain, want) {
			t.Errorf("rendered markdown missing %q\n--- RENDERED ---\n%s", want, plain)
		}
	}
	// Raw markdown delimiters should be rendered cleanly, not left raw.
	for _, rawMarker := range []string{"**bold text**", "[Runbook](https://example.com/ops)", "| :--- |"} {
		if strings.Contains(plain, rawMarker) {
			t.Errorf("rendered markdown leaked raw syntax %q\n--- RENDERED ---\n%s", rawMarker, plain)
		}
	}

	// CRITICAL: Every single line (including wide tables!) must fit strictly within maxWidth!
	for idx, line := range strings.Split(rendered, "\n") {
		if lw := lipgloss.Width(line); lw > width {
			t.Errorf("line %d exceeds maxWidth %d (got %d): %q", idx+1, width, lw, stripANSI(line))
		}
	}

	// Ultra-narrow terminal width must degrade gracefully without overflowing or panicking.
	narrow := renderMarkdown(md, 24)
	assertOnlySGRAndCleanControls(t, "renderMarkdown(narrow)", narrow)
	for idx, line := range strings.Split(narrow, "\n") {
		if lw := lipgloss.Width(line); lw > 24 {
			t.Errorf("narrow line %d exceeds width 24 (got %d): %q", idx+1, lw, stripANSI(line))
		}
	}
}

func TestMarkdownTableStripsOSC52AndCSIInjection(t *testing.T) {
	osc52 := "\x1b]52;c;ZXZpbC1jbGlwYm9hcmQ=\x07"
	csi := "\x1b[2J\x1b[1A\x1b[H"
	dcs := "\x1bP1+r544E\x1b\\"
	bidi := "\u202eSPOOF\u202c\u2066\u200f"
	c1 := "\u009b31m\u009d8;;http://evil\u009c"
	poison := osc52 + csi + dcs + bidi + c1

	evilMD := strings.Join([]string{
		"# Title " + poison,
		"",
		"| Host" + poison + " | Action" + poison + " |",
		"| --- | --- |",
		"| `web-1`" + poison + " | **block** " + poison + " |",
		"",
		"```sh",
		"echo " + poison,
		"```",
	}, "\n")

	rendered := renderMarkdown(evilMD, 72)
	assertOnlySGRAndCleanControls(t, "renderMarkdown(evilTable)", rendered, "ZXZpbC1jbGlwYm9hcmQ=", "1+r544E")
	plain := stripANSI(rendered)
	if !strings.Contains(plain, "web-1") || !strings.Contains(plain, "block") {
		t.Fatalf("expected sanitized content to remain readable, got:\n%s", plain)
	}
}

func TestTab5NavigationQuickPromptsAndHonestBranding(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 128, 36)

	// Switch to Tab 5 (Ask) — input starts unfocused.
	var cmd tea.Cmd
	m, cmd = pressKey(m, "5")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabAsk || m.askInput.Focused() {
		t.Fatalf("expected TabAsk unfocused via '5', got tab=%v focused=%v", m.tab, m.askInput.Focused())
	}

	view := stripANSI(m.View())
	// Verify honest branding: [5] Ask (NOT Ask AI), LLM $ (NOT AI $), model + provider header, d/t/k bar, footer hint.
	for _, want := range []string{
		"[5] Ask",
		"[6] Cron",
		"LLM $0.42/$5.00",
		"ASK · deepseek-v4.1-flash-fast (opencode) via vigil",
		"Quick: [d] Disk check  [t] 24h Threats  [k] Priority KEV patches",
		"1-6/Tab Switch Tab · i/Enter Type · Esc Unfocus · d/t/k Quick · ↑/↓ Scroll · q Quit",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("Tab 5 view missing %q\n--- VIEW ---\n%s", want, view)
		}
	}
	if strings.Contains(view, "Ask AI") || strings.Contains(view, "ASK VIGIL AI") || strings.Contains(view, "AI $") {
		t.Errorf("Tab 5 view must not contain hype branding ('Ask AI' / 'ASK VIGIL AI' / 'AI $'):\n%s", view)
	}

	// Keys 1-6 when unfocused MUST ALWAYS switch tabs (NEVER trigger quick prompts!).
	for _, tc := range []struct {
		key  string
		want Tab
	}{
		{"1", TabOverview},
		{"5", TabAsk},
		{"2", TabIncidents},
		{"5", TabAsk},
		{"3", TabVulns},
		{"5", TabAsk},
		{"4", TabCleanup},
		{"5", TabAsk},
		{"6", TabCron},
		{"5", TabAsk},
	} {
		m, cmd = pressKey(m, tc.key)
		m = drainCmd(m, cmd, 5)
		if m.tab != tc.want {
			t.Fatalf("key %q from TabAsk unfocused: got tab %v, want %v", tc.key, m.tab, tc.want)
		}
	}
	if len(fb.askCalls) != 0 {
		t.Fatalf("numeric keys 1-6 must NEVER fire Ask quick prompts, got %+v", fb.askCalls)
	}

	// Unfocused d / t / k MUST fire the 3 quick prompts!
	for idx, tc := range []struct {
		key      string
		wantSub  string
		labelMsg string
	}{
		{"d", "disk usage", "Disk check"},
		{"t", "24 hours", "24h Threats"},
		{"k", "CISA KEV", "Priority KEV patches"},
	} {
		m, cmd = pressKey(m, tc.key)
		m = drainCmd(m, cmd, 10)
		if len(fb.askCalls) != idx+1 {
			t.Fatalf("quick prompt %q (%s) did not call Ask; calls=%+v", tc.key, tc.labelMsg, fb.askCalls)
		}
		if !strings.Contains(fb.askCalls[idx].prompt, tc.wantSub) {
			t.Errorf("quick prompt %q sent %q, expected substring %q", tc.key, fb.askCalls[idx].prompt, tc.wantSub)
		}
	}

	// Focus input with 'i', then verify Tab unfocuses AND switches to TabCron (never trapped!),
	// and a subsequent Tab wraps cleanly from TabCron back to TabOverview!
	m, _ = pressKey(m, "i")
	if !m.askInput.Focused() {
		t.Fatal("expected askInput focused on 'i'")
	}
	m, cmd = pressKey(m, "tab")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabCron || m.askInput.Focused() {
		t.Fatalf("expected Tab while focused in Ask to unfocus & switch to TabCron, got tab=%v focused=%v", m.tab, m.askInput.Focused())
	}
	m, cmd = pressKey(m, "tab")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabOverview {
		t.Fatalf("expected Tab from TabCron to wrap to TabOverview, got tab=%v", m.tab)
	}

	// Jump back to Ask with '/' (focused), then Shift+Tab MUST unfocus AND switch to TabCleanup!
	m, cmd = pressKey(m, "/")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabAsk || !m.askInput.Focused() {
		t.Fatalf("expected focused TabAsk via '/', got tab=%v focused=%v", m.tab, m.askInput.Focused())
	}
	m, cmd = pressKey(m, "shift+tab")
	m = drainCmd(m, cmd, 5)
	if m.tab != TabCleanup || m.askInput.Focused() {
		t.Fatalf("expected Shift+Tab while focused in Ask to unfocus & switch to TabCleanup, got tab=%v focused=%v", m.tab, m.askInput.Focused())
	}

	// Verify Esc unfocuses WITHOUT switching tabs.
	m, cmd = pressKey(m, "/")
	m = drainCmd(m, cmd, 5)
	m, _ = pressKey(m, "esc")
	if m.tab != TabAsk || m.askInput.Focused() {
		t.Fatalf("expected Esc to stay on TabAsk unfocused, got tab=%v focused=%v", m.tab, m.askInput.Focused())
	}

	// Verify Markdown pipe tables inside assistant replies render cleanly in Tab 5 viewport!
	next, _ := m.Update(askDoneMsg{
		gen:    m.streamGen,
		nodeID: "hub-de-1",
		answer: "## Disk Breakdown\n\n| Mount | Used | Free |\n| --- | ---: | ---: |\n| `/` | **91%** | `3.8 GB` |\n",
	})
	m = next.(Model)
	mdView := stripANSI(m.View())
	for _, want := range []string{"Disk Breakdown", "┌", "│", "┘", "91%", "3.8 GB"} {
		if !strings.Contains(mdView, want) {
			t.Errorf("Tab 5 Ask Markdown reply missing %q\n--- VIEW ---\n%s", want, mdView)
		}
	}
	assertOnlySGRAndCleanControls(t, "Tab5AskMarkdownTable", m.View())

	// Verify unconfigured model fallback title & placeholder.
	fb.mu.Lock()
	fb.meta.LLMModel = ""
	fb.meta.LLMProvider = ""
	fb.overview.Hub = fb.meta
	fb.mu.Unlock()
	m = drainCmd(m, m.fetchOverviewCmd(), 5)
	if got := m.askPanelTitle(); got != "ASK · LLM wrapper (unconfigured)" {
		t.Fatalf("unconfigured askPanelTitle = %q, want %q", got, "ASK · LLM wrapper (unconfigured)")
	}
}

func TestEffectiveIncidentPriorityBlending(t *testing.T) {
	cases := []struct {
		name string
		inc  core.Incident
		want string
	}{
		{
			name: "HIGH detector + LOW model risk blends to MED",
			inc:  core.Incident{Severity: core.SeverityHigh, RiskLevel: "low", Verdict: core.VerdictAttack},
			want: "MED",
		},
		{
			name: "WARN detector + MEDIUM model risk stays MED",
			inc:  core.Incident{Severity: core.SeverityWarn, RiskLevel: "medium", Verdict: core.VerdictMisconfig},
			want: "MED",
		},
		{
			name: "HIGH detector + HIGH model risk stays HIGH",
			inc:  core.Incident{Severity: core.SeverityHigh, RiskLevel: "high", Verdict: core.VerdictAttack},
			want: "HIGH",
		},
		{
			name: "CRIT detector + HIGH model risk stays CRIT",
			inc:  core.Incident{Severity: core.SeverityCritical, RiskLevel: "high", Verdict: core.VerdictAttack},
			want: "CRIT",
		},
		{
			name: "MAYDAY fingerprint always stays CRIT even with low risk",
			inc:  core.Incident{Fingerprint: "mayday:n1:/etc/vigil/vigil.env:42", Severity: core.SeverityHigh, RiskLevel: "low", Verdict: core.VerdictBenignNoise},
			want: "CRIT",
		},
		{
			name: "Tamper title always stays CRIT",
			inc:  core.Incident{Title: "Binary tamper detected", Severity: core.SeverityWarn, RiskLevel: "low"},
			want: "CRIT",
		},
		{
			name: "VerdictCompromise always stays CRIT",
			inc:  core.Incident{Severity: core.SeverityWarn, RiskLevel: "low", Verdict: core.VerdictCompromise},
			want: "CRIT",
		},
		{
			name: "VerdictBenignNoise always becomes LOW",
			inc:  core.Incident{Severity: core.SeverityHigh, RiskLevel: "high", Verdict: core.VerdictBenignNoise},
			want: "LOW",
		},
		{
			name: "Empty RiskLevel keeps Severity directly",
			inc:  core.Incident{Severity: core.SeverityHigh, RiskLevel: ""},
			want: "HIGH",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveIncidentPriority(tc.inc); got != tc.want {
				t.Fatalf("effectiveIncidentPriority(%+v) = %q, want %q", tc.inc, got, tc.want)
			}
		})
	}
}

func TestIncidentsActionableFilterAnalyzeTier0ContainEvidenceAndUndoScoping(t *testing.T) {
	m, fb, _ := bootstrapTestModel(t, 144, 44)
	now := time.Now()

	// Seed realistic incidents:
	// 1) Tier-0 SSH brute-force (CanResolve=false, RecommendedAction=contain, JSON evidence, HIGH+LOW -> MED)
	// 2) Open benign_noise alert (MUST be hidden by default Actionable filter!)
	// 3) Resolved/contained incident (visible under Resolved & All)
	sshBrute := core.Incident{
		ID:                "inc-ssh-tier0",
		NodeID:            "hub-de-1",
		Source:            "intrusion",
		Title:             "SSH brute-force from 139.162.187.79",
		Fingerprint:       "ssh_brute:hub-de-1:139.162.187.79",
		Severity:          core.SeverityHigh,
		Verdict:           core.VerdictAttack,
		RiskLevel:         "low",
		Summary:           "Detected **51 failed SSH logins** from `139.162.187.79` within 5 minutes.",
		Evidence:          `{"hits": 51, "ip": "139.162.187.79", "window_sec": 300}`,
		CanResolve:        false, // Tier-0 without LLM plan yet!
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
		CreatedAt:         now.Add(-4 * time.Minute),
	}
	benignOpen := core.Incident{
		ID:        "inc-benign-open",
		NodeID:    "hub-de-1",
		Source:    "systemd",
		Title:     "Routine certbot renewal timer",
		Severity:  core.SeverityWarn,
		Verdict:   core.VerdictBenignNoise,
		RiskLevel: "low",
		Status:    core.IncidentStatusOpen,
		CreatedAt: now.Add(-10 * time.Minute),
	}
	containedInc := core.Incident{
		ID:        "inc-contained",
		NodeID:    "msk-node-1",
		Source:    "intrusion",
		Title:     "Auto-banned brute force IP",
		Severity:  core.SeverityHigh,
		Verdict:   core.VerdictAttack,
		Status:    core.IncidentStatusContained,
		CreatedAt: now.Add(-1 * time.Hour),
	}

	// Put ONLY unrelated admin actions (node_repin, node_unquarantine) in audit log!
	fb.mu.Lock()
	fb.incidents = []core.Incident{sshBrute, benignOpen, containedInc}
	fb.details = map[string]*IncidentDetail{
		"inc-ssh-tier0": {Incident: sshBrute},
	}
	fb.audit = []core.ActionRecord{
		{
			ID:         "act-repin",
			IncidentID: "",
			NodeID:     "hub-de-1",
			ActionType: "node_repin",
			Target:     "hub-de-1",
			Status:     core.ActionStatusApplied,
			CreatedAt:  now.Add(-2 * time.Minute),
		},
		{
			ID:         "act-unq",
			IncidentID: "",
			NodeID:     "hub-de-1",
			ActionType: "node_unquarantine",
			Target:     "hub-de-1",
			Status:     core.ActionStatusApplied,
			CreatedAt:  now.Add(-1 * time.Minute),
		},
	}
	fb.overview.OpenIncidents = 2
	fb.overview.OpenCritical = 0
	fb.mu.Unlock()

	// Switch to Tab 2 (Incidents) and refresh.
	var cmd tea.Cmd
	m, cmd = pressKey(m, "2")
	m = drainCmd(m, cmd, 15)

	// 1. Default filter MUST be Actionable and hide benign_noise!
	if m.incidentFilterStatus != incidentFilterActionable {
		t.Fatalf("expected default filter Actionable, got %q", m.incidentFilterStatus)
	}
	filtered := m.filteredIncidents()
	if len(filtered) != 1 || filtered[0].ID != "inc-ssh-tier0" {
		t.Fatalf("Actionable filter should hide benign_noise & contained; got %+v", filtered)
	}

	view := stripANSI(m.View())
	// Header shows actionable count ("Alerts 1 actionable"), no clashing RISK: LOW badge,
	// blended MED priority, metadata Detector/Model risk, hairline section dividers, aligned key-value Evidence,
	// [g] Analyze (DeepSeek) button, [Enter/a] Resolve / Ban button, and NO node_repin/node_unquarantine undo banner!
	for _, want := range []string{
		"Alerts 1 actionable",
		"[f] Actionable",
		"MED",
		"ATTACK",
		"Detector: high · Model risk: low",
		"─── SUMMARY ─",
		"─── RECOMMENDED ACTION",
		"─── EVIDENCE ─",
		"hits",
		"51",
		"139.162.187.79",
		"window_sec",
		"300",
		"Resolve / Ban",
		"Analyze (DeepSeek)",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("Incidents view missing %q\n--- VIEW ---\n%s", want, view)
		}
	}
	for _, unwanted := range []string{
		"RISK: LOW",
		`{"hits":`,
		"node_repin",
		"node_unquarantine",
		"↺ Reversible audit action",
	} {
		if strings.Contains(view, unwanted) {
			t.Errorf("Incidents view must NOT contain %q\n--- VIEW ---\n%s", unwanted, view)
		}
	}

	// Pressing 'u' must refuse to undo node_repin / node_unquarantine!
	m, _ = pressKey(m, "u")
	if m.overlay == overlayConfirm {
		t.Fatalf("pressing 'u' must NOT offer to undo node_repin/node_unquarantine")
	}

	// 2. Tier-0 RecommendedAction == contain MUST open Confirm Modal on Enter/a (even when CanResolve==false)!
	m, _ = pressKey(m, "enter")
	if m.overlay != overlayConfirm || m.confirm.kind != confirmResolveIncident {
		t.Fatalf("expected Tier-0 contain incident to open confirmResolveIncident on Enter, got overlay=%v kind=%v", m.overlay, m.confirm.kind)
	}
	modalPlain := stripANSI(m.View())
	if !strings.Contains(modalPlain, "139.162.187.79") || !strings.Contains(modalPlain, "Approve & Contain / Ban") {
		t.Fatalf("Tier-0 contain Confirm Modal missing target IP/title:\n%s", modalPlain)
	}
	m, cmd = pressKey(m, "y")
	m = drainCmd(m, cmd, 10)
	if len(fb.resolvedIDs) != 1 || fb.resolvedIDs[0] != "inc-ssh-tier0" {
		t.Fatalf("expected ResolveIncident(inc-ssh-tier0), got %v", fb.resolvedIDs)
	}

	// 3. Pressing 'g' MUST call Backend.AnalyzeIncident and refresh dossier with returned Markdown plan!
	fb.mu.Lock()
	fb.analyzeResult = &core.Incident{
		ID:                "inc-ssh-tier0",
		NodeID:            "hub-de-1",
		Source:            "intrusion",
		Title:             "SSH brute-force from 139.162.187.79",
		Severity:          core.SeverityHigh,
		Verdict:           core.VerdictAttack,
		RiskLevel:         "high",
		Summary:           "Confirmed credential stuffing from **139.162.187.79**.",
		Evidence:          `{"hits": 51, "ip": "139.162.187.79", "window_sec": 300}`,
		CanResolve:        true,
		RecommendedAction: core.ActionContain,
		ProposedPlan:      "1. Ban `139.162.187.79` via `crowdsec_ban` for **4h**\n2. Keep owner SSH allowlisted",
		Status:            core.IncidentStatusOpen,
		CreatedAt:         now.Add(-4 * time.Minute),
	}
	fb.mu.Unlock()

	m, cmd = pressKey(m, "g")
	m = drainCmd(m, cmd, 15)
	if len(fb.analyzedIDs) != 1 || fb.analyzedIDs[0] != "inc-ssh-tier0" {
		t.Fatalf("expected AnalyzeIncident(inc-ssh-tier0) on 'g', got %v", fb.analyzedIDs)
	}
	afterAnalyze := stripANSI(m.View())
	if !strings.Contains(afterAnalyze, "─── REMEDIATION PLAN") || !strings.Contains(afterAnalyze, "crowdsec_ban") {
		t.Fatalf("dossier did not refresh with live LLM remediation plan:\n%s", afterAnalyze)
	}

	// 4. Verify [f] cycles Actionable -> Open (all) -> Resolved -> All -> Actionable!
	m, cmd = pressKey(m, "f") // -> Open (all)
	m = drainCmd(m, cmd, 10)
	if m.incidentFilterStatus != incidentFilterOpenAll || len(m.filteredIncidents()) != 2 {
		t.Fatalf("expected Open (all) with 2 incidents (including benign), got status=%q count=%d", m.incidentFilterStatus, len(m.filteredIncidents()))
	}
	m, cmd = pressKey(m, "f") // -> Resolved (includes contained!)
	m = drainCmd(m, cmd, 10)
	if m.incidentFilterStatus != incidentFilterResolved || len(m.filteredIncidents()) != 1 || m.filteredIncidents()[0].ID != "inc-contained" {
		t.Fatalf("expected Resolved with 1 contained incident, got status=%q items=%+v", m.incidentFilterStatus, m.filteredIncidents())
	}
	m, cmd = pressKey(m, "f") // -> All
	m = drainCmd(m, cmd, 10)
	if m.incidentFilterStatus != incidentFilterAll || len(m.filteredIncidents()) != 3 {
		t.Fatalf("expected All with 3 incidents, got status=%q count=%d", m.incidentFilterStatus, len(m.filteredIncidents()))
	}
	m, cmd = pressKey(m, "f") // -> back to Actionable
	m = drainCmd(m, cmd, 10)
	if m.incidentFilterStatus != incidentFilterActionable || len(m.filteredIncidents()) != 1 {
		t.Fatalf("expected cycle back to Actionable (1 item), got status=%q count=%d", m.incidentFilterStatus, len(m.filteredIncidents()))
	}

	// 5. Real remediation action (firewall_action) DOES show Undo banner inside dossier!
	undoExp := now.Add(24 * time.Hour)
	fb.mu.Lock()
	fb.audit = append(fb.audit, core.ActionRecord{
		ID:            "act-fw-1",
		IncidentID:    "",
		NodeID:        "hub-de-1",
		ActionType:    "firewall_action",
		Target:        "139.162.187.79",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     now,
	})
	fb.mu.Unlock()
	m = drainCmd(m, m.fetchAuditCmd(), 10)
	withUndoView := stripANSI(m.View())
	if !strings.Contains(withUndoView, "↺ Reversible audit action: firewall_action on 139.162.187.79") {
		t.Fatalf("expected real firewall_action undo banner to show, got:\n%s", withUndoView)
	}
}
