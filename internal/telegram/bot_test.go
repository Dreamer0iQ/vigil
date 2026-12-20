package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

// recordedCall captures a single HTTP call made to the mock Telegram Bot API.
type recordedCall struct {
	Method string
	Body   map[string]any
}

// mockTGServer provides a thread-safe httptest Telegram Bot API mock.
type mockTGServer struct {
	t        *testing.T
	server   *httptest.Server
	mu       sync.Mutex
	calls    []recordedCall
	nextMsg  int64
	updates  []Update
	editErr  *APIError
	tokenStr string
}

func newMockTGServer(t *testing.T, token string) *mockTGServer {
	t.Helper()
	m := &mockTGServer{
		t:        t,
		nextMsg:  100,
		tokenStr: token,
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockTGServer) handle(w http.ResponseWriter, r *http.Request) {
	prefix := "/bot" + m.tokenStr + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, "bad token", http.StatusNotFound)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, prefix)
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}

	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{Method: method, Body: body})
	switch method {
	case "getMe":
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"id": 42, "is_bot": true, "username": "vigil_test_bot"}})
	case "getUpdates":
		upds := m.updates
		m.updates = nil
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "result": upds})
	case "sendMessage":
		m.nextMsg++
		mid := m.nextMsg
		chatID, _ := body["chat_id"].(float64)
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": mid, "chat": map[string]any{"id": int64(chatID)}}})
	case "editMessageText":
		errResp := m.editErr
		mid, _ := body["message_id"].(float64)
		chatID, _ := body["chat_id"].(float64)
		m.mu.Unlock()
		if errResp != nil {
			writeJSON(w, map[string]any{"ok": false, "error_code": errResp.Code, "description": errResp.Description})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": int64(mid), "chat": map[string]any{"id": int64(chatID)}}})
	case "answerCallbackQuery":
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": true, "result": true})
	default:
		m.mu.Unlock()
		writeJSON(w, map[string]any{"ok": false, "error_code": 404, "description": "unknown method"})
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (m *mockTGServer) getCalls(method string) []recordedCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []recordedCall
	for _, c := range m.calls {
		if method == "" || c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func (m *mockTGServer) enqueueUpdates(upds ...Update) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updates = append(m.updates, upds...)
}

func (m *mockTGServer) resetCalls() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = nil
}

// --- Minimal in-memory fakes for core interfaces ---

type fakeStore struct {
	core.Store
	mu        sync.Mutex
	incidents map[string]*core.Incident
	actions   map[string]*core.ActionRecord
	trust     []*core.TrustRule
	vulns     []core.VulnFinding
	spend     map[string]*core.DailySpend
	steps     map[string][]core.AgentStep
	evidence  map[string][]core.EvidenceItem
	metrics   []core.SurvivalMetrics
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		incidents: make(map[string]*core.Incident),
		actions:   make(map[string]*core.ActionRecord),
		spend:     make(map[string]*core.DailySpend),
		steps:     make(map[string][]core.AgentStep),
		evidence:  make(map[string][]core.EvidenceItem),
	}
}

func (s *fakeStore) SaveIncident(_ context.Context, inc *core.Incident) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *inc
	s.incidents[inc.ID] = &cp
	return nil
}

func (s *fakeStore) GetIncident(_ context.Context, id string) (*core.Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := *inc
	return &cp, nil
}

func (s *fakeStore) ListIncidents(_ context.Context, f core.IncidentFilter) ([]core.Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.Incident
	for _, inc := range s.incidents {
		if f.Status != "" && inc.Status != f.Status {
			continue
		}
		out = append(out, *inc)
	}
	return out, nil
}

func (s *fakeStore) UpdateIncidentStatus(_ context.Context, id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.Status = status
	return nil
}

func (s *fakeStore) SaveTrustRule(_ context.Context, r *core.TrustRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *r
	s.trust = append(s.trust, &cp)
	return nil
}

func (s *fakeStore) UpdateActionStatus(_ context.Context, id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.actions[id]
	if !ok {
		return core.ErrNotFound
	}
	rec.Status = status
	return nil
}

func (s *fakeStore) ListVulns(_ context.Context, _, _ string) ([]core.VulnFinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.VulnFinding(nil), s.vulns...), nil
}

func (s *fakeStore) GetDailySpend(_ context.Context, date string) (*core.DailySpend, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.spend[date]
	if !ok {
		return &core.DailySpend{Date: date}, nil
	}
	cp := *sp
	return &cp, nil
}

func (s *fakeStore) ListAgentSteps(_ context.Context, incID string) ([]core.AgentStep, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.AgentStep(nil), s.steps[incID]...), nil
}

func (s *fakeStore) ListEvidence(_ context.Context, incID string) ([]core.EvidenceItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.EvidenceItem(nil), s.evidence[incID]...), nil
}

func (s *fakeStore) ListMetrics(_ context.Context, _ string, _ time.Time, limit int) ([]core.SurvivalMetrics, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.metrics) == 0 {
		return nil, nil
	}
	if limit > 0 && len(s.metrics) > limit {
		return s.metrics[:limit], nil
	}
	return append([]core.SurvivalMetrics(nil), s.metrics...), nil
}

type fakeAgent struct {
	mu             sync.Mutex
	resolvedIDs    []string
	resolvedActs   []core.RecommendedAction
	huntNode       string
	huntResult     *core.Incident
	askPrompts     []string
	askReply       string
	canceled       bool
	paused         bool
	resolveErr     error
	resolveHandler func(inc *core.Incident, act core.RecommendedAction) (*core.Incident, error)
}

func (a *fakeAgent) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}

func (a *fakeAgent) RunThreatHunt(_ context.Context, nodeID string) (*core.Incident, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.huntNode = nodeID
	return a.huntResult, nil
}

func (a *fakeAgent) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}

func (a *fakeAgent) ExecuteResolve(_ context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.resolvedIDs = append(a.resolvedIDs, inc.ID)
	a.resolvedActs = append(a.resolvedActs, act)
	if a.resolveErr != nil {
		return nil, a.resolveErr
	}
	if a.resolveHandler != nil {
		return a.resolveHandler(inc, act)
	}
	cp := *inc
	cp.Status = core.IncidentStatusResolved
	return &cp, nil
}

func (a *fakeAgent) AskChat(_ context.Context, _, prompt string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.askPrompts = append(a.askPrompts, prompt)
	return a.askReply, nil
}

func (a *fakeAgent) CancelAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.canceled = true
}

func (a *fakeAgent) SetPaused(p bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.paused = p
}

func (a *fakeAgent) IsPaused() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.paused
}

type fakeHub struct {
	mu       sync.Mutex
	lastName string
	token    string
	err      error
}

func (h *fakeHub) DispatchCommand(_ context.Context, _ string, _ core.CommandRequest) (*core.CommandResponse, error) {
	return nil, errors.New("unused")
}

func (h *fakeHub) ListNodes() []core.NodeInfo { return nil }

func (h *fakeHub) CreateJoinToken(name string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastName = name
	if h.err != nil {
		return "", h.err
	}
	return h.token, nil
}

// --- Tests ---

func newTestBot(t *testing.T, srv *mockTGServer, store *fakeStore, agent *fakeAgent, hub *fakeHub, cbs Callbacks, fixedNow time.Time) *Bot {
	t.Helper()
	client := NewClient(srv.tokenStr, WithBaseURL(srv.server.URL))
	return New(Options{
		Config: config.TelegramConfig{
			BotToken:        srv.tokenStr,
			AllowedChatIDs:  []int64{1001},
			QuietHoursStart: 22,
			QuietHoursEnd:   7,
			DigestHourUTC:   8,
		},
		Client:         client,
		Store:          store,
		Agent:          agent,
		Hub:            hub,
		Callbacks:      cbs,
		HubURL:         "https://hub.example.com:8443",
		HubFingerprint: "SHA256:test-hub-fp",
		NodeID:         "prod-1",
		DailyBudget:    2.50,
		Logger:         log.New(io.Discard, "", 0),
		Now:            func() time.Time { return fixedNow },
		PollTimeout:    1,
	})
}

func TestUnauthorizedChatIgnored(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	agent := &fakeAgent{askReply: "should not send"}
	bot := newTestBot(t, srv, newFakeStore(), agent, nil, Callbacks{}, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	// Unauthorized text message
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			Chat:      Chat{ID: 9999},
			Text:      "/status",
		},
	})
	// Unauthorized callback query
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-unauth",
			Message: &Message{MessageID: 5, Chat: Chat{ID: 8888}},
			Data:    "act:resolve:inc-1",
		},
	})

	if calls := srv.getCalls("sendMessage"); len(calls) != 0 {
		t.Fatalf("expected 0 sendMessage calls for unauthorized chats, got %d", len(calls))
	}
	if calls := srv.getCalls("answerCallbackQuery"); len(calls) != 0 {
		t.Fatalf("expected 0 answerCallbackQuery calls for unauthorized chats, got %d", len(calls))
	}
	if len(agent.resolvedIDs) != 0 || len(agent.askPrompts) != 0 {
		t.Fatalf("agent should not be invoked for unauthorized chats")
	}
}

func TestNotifyIncidentHTMLAndInPlaceEdit(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	store := newFakeStore()
	daytime := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	bot := newTestBot(t, srv, store, nil, nil, Callbacks{}, daytime)

	inc := &core.Incident{
		ID:                "inc-42",
		NodeID:            "web-1",
		Source:            "intrusion",
		Title:             "Suspicious <script> & curl",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		Summary:           "Found a < b && c > d",
		Evidence:          "GET /admin?a=1&b=2 <evil>",
		CanResolve:        true,
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
	}
	if err := store.SaveIncident(context.Background(), inc); err != nil {
		t.Fatal(err)
	}

	// First send -> sendMessage
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident send: %v", err)
	}
	if inc.TGMessageID != 101 {
		t.Fatalf("expected TGMessageID=101, got %d", inc.TGMessageID)
	}
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage, got %d", len(sends))
	}
	text, _ := sends[0].Body["text"].(string)
	if !strings.Contains(text, "&lt;script&gt; &amp; curl") || !strings.Contains(text, "&lt;evil&gt;") {
		t.Fatalf("expected HTML-escaped content, got: %s", text)
	}
	if strings.Contains(text, "<script>") {
		t.Fatalf("raw HTML tag leaked into message: %s", text)
	}

	// Verify buttons include resolve, contain, cloudlock, cloudoff, inspect, trust, mute and all <= 64 bytes
	kb := BuildIncidentKeyboard(inc)
	found := map[string]bool{}
	for _, row := range kb.InlineKeyboard {
		for _, btn := range row {
			if len(btn.CallbackData) > MaxCallbackDataBytes {
				t.Fatalf("callback_data exceeds 64 bytes (%d): %q", len(btn.CallbackData), btn.CallbackData)
			}
			found[btn.CallbackData] = true
		}
	}
	for _, want := range []string{
		"act:resolve:inc-42",
		"act:contain:inc-42",
		"act:cloudlock:web-1",
		"act:cloudoff:web-1",
		"act:inspect:inc-42",
		"act:trust:inc-42",
		"act:mute:inc-42",
	} {
		if !found[want] {
			t.Errorf("missing expected button callback_data %q in %v", want, found)
		}
	}

	// Second notify with TGMessageID persisted -> editMessageText (in-place grouping)
	inc.Summary = "Updated triage summary"
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident edit: %v", err)
	}
	edits := srv.getCalls("editMessageText")
	if len(edits) != 1 {
		t.Fatalf("expected 1 editMessageText, got %d", len(edits))
	}
	if int64(edits[0].Body["message_id"].(float64)) != 101 {
		t.Fatalf("expected edit for message_id=101, got %v", edits[0].Body["message_id"])
	}
}

func TestQuietHoursAndCriticalPierce(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	night := time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC) // inside 22..7
	bot := newTestBot(t, srv, newFakeStore(), nil, nil, Callbacks{}, night)

	warnInc := &core.Incident{ID: "inc-w", NodeID: "n1", Title: "Minor warn", Severity: core.SeverityWarn, Status: core.IncidentStatusOpen}
	if err := bot.NotifyIncident(context.Background(), warnInc); err != nil {
		t.Fatal(err)
	}
	if len(srv.getCalls("sendMessage")) != 0 {
		t.Fatalf("expected non-critical alert to be suppressed during quiet hours")
	}

	critInc := &core.Incident{ID: "inc-c", NodeID: "n1", Title: "Breach", Severity: core.SeverityCritical, Verdict: core.VerdictCompromise, Status: core.IncidentStatusOpen}
	if err := bot.NotifyIncident(context.Background(), critInc); err != nil {
		t.Fatal(err)
	}
	if len(srv.getCalls("sendMessage")) != 1 {
		t.Fatalf("expected critical/compromise alert to pierce quiet hours")
	}
}

func TestCallbacksResolveTrustMuteUndoCloudLock(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	store := newFakeStore()
	agent := &fakeAgent{}

	var (
		trustedDays int
		undoneID    string
		lockedNode  string
		bannedIP    string
	)
	cbs := Callbacks{
		OnTrust: func(_ context.Context, inc *core.Incident, days int) error {
			trustedDays = days
			return nil
		},
		OnUndo: func(_ context.Context, actionID string) (string, error) {
			undoneID = actionID
			return "rolled back firewall rule", nil
		},
		OnCloudLock: func(_ context.Context, nodeID string) (string, error) {
			lockedNode = nodeID
			return "firewall locked", nil
		},
		OnBanIP: func(_ context.Context, ip, _ string) error {
			bannedIP = ip
			return nil
		},
	}

	bot := newTestBot(t, srv, store, agent, nil, cbs, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	inc := &core.Incident{ID: "inc-9", NodeID: "node-a", Title: "Test inc", Severity: core.SeverityHigh, Fingerprint: "fp-9", Status: core.IncidentStatusOpen, TGMessageID: 101}
	_ = store.SaveIncident(context.Background(), inc)
	store.actions["act-77"] = &core.ActionRecord{ID: "act-77", Status: core.ActionStatusApplied}

	dataCases := []string{
		"act:resolve:inc-9",
		"act:trust:inc-9",
		"act:mute:inc-9",
		"act:undo:act-77",
		"act:cloudlock:node-a",
		"act:keep:act-77",
		"act:notme:2001:db8::42",
	}
	for i, d := range dataCases {
		bot.HandleUpdate(context.Background(), Update{
			UpdateID: int64(i + 1),
			CallbackQuery: &CallbackQuery{
				ID:      "cb-" + d,
				Message: &Message{MessageID: 101, Chat: Chat{ID: 1001}},
				Data:    d,
			},
		})
	}

	if len(agent.resolvedIDs) != 1 || agent.resolvedIDs[0] != "inc-9" || agent.resolvedActs[0] != core.ActionResolve {
		t.Fatalf("resolve callback did not trigger ExecuteResolve: ids=%v acts=%v", agent.resolvedIDs, agent.resolvedActs)
	}
	if trustedDays != 30 {
		t.Fatalf("expected trust callback with 30 days, got %d", trustedDays)
	}
	muted, _ := store.GetIncident(context.Background(), "inc-9")
	if muted.Status != core.IncidentStatusMuted {
		t.Fatalf("expected incident status muted, got %q", muted.Status)
	}
	if undoneID != "act-77" {
		t.Fatalf("expected undo actionID=act-77, got %q", undoneID)
	}
	if lockedNode != "node-a" {
		t.Fatalf("expected cloudlock node=node-a, got %q", lockedNode)
	}
	if store.actions["act-77"].Status != core.ActionStatusConfirmed {
		t.Fatalf("expected keep callback to confirm act-77, got %q", store.actions["act-77"].Status)
	}
	if bannedIP != "2001:db8::42" {
		t.Fatalf("expected IPv6 notme callback to pass full IP, got %q", bannedIP)
	}
	if answers := srv.getCalls("answerCallbackQuery"); len(answers) != len(dataCases) {
		t.Fatalf("expected %d answerCallbackQuery calls, got %d", len(dataCases), len(answers))
	}
}

func TestCommandsAndFreeTextChat(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	store := newFakeStore()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	today := now.Format("2006-01-02")

	store.spend[today] = &core.DailySpend{
		Date:         today,
		TotalUSD:     0.425,
		TokensIn:     10000,
		TokensOut:    2000,
		CachedTokens: 6500,
		Calls:        12,
	}
	store.vulns = []core.VulnFinding{
		{ID: "v1", CVE: "CVE-2026-1111", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0.1", Service: "nginx", Exposed: true, Status: core.VulnStatusOpen},
		{ID: "v2", CVE: "CVE-2026-2222", KEV: false, CVSS: 5.5, Pkg: "curl", Version: "8.0.0", Service: "cron", Exposed: false, Status: core.VulnStatusQuarantined},
	}
	agent := &fakeAgent{
		huntResult: &core.Incident{ID: "hunt-1", NodeID: "prod-1", Title: "Clean hunt", Severity: core.SeverityInfo, Status: core.IncidentStatusOpen},
		askReply:   "Everything looks healthy <ok>.",
	}
	hub := &fakeHub{token: "join-tok-xyz"}
	cbs := Callbacks{
		OnGetSurvival: func(_ context.Context) (*core.SurvivalMetrics, error) {
			return &core.SurvivalMetrics{
				NodeID:         "prod-1",
				Status:         core.SurvivalOK,
				PSI:            core.PSISet{CPU: core.PSIStats{SomeAvg10: 1.2}, Mem: core.PSIStats{SomeAvg10: 0.4}, IO: core.PSIStats{SomeAvg10: 2.1}},
				CPUPct:         23.5,
				Load1:          0.85,
				NProc:          4,
				StealPct:       0.3,
				MemTotalBytes:  8 << 30,
				MemAvailBytes:  5 << 30,
				DiskTotalBytes: 100 << 30,
				DiskFreeBytes:  60 << 30,
				DiskPct:        40,
				InodesPct:      12,
				ConntrackCount: 150,
				ConntrackMax:   65536,
				TopCPU:         []core.ProcessUsage{{PID: 123, Name: "nginx", CPUPct: 12.1}},
			}, nil
		},
	}

	bot := newTestBot(t, srv, store, agent, hub, cbs, now)

	sendCmd := func(text string) string {
		srv.resetCalls()
		bot.HandleUpdate(context.Background(), Update{
			UpdateID: 1,
			Message:  &Message{MessageID: 1, Chat: Chat{ID: 1001}, Text: text},
		})
		sends := srv.getCalls("sendMessage")
		if len(sends) != 1 {
			t.Fatalf("command %q: expected 1 sendMessage, got %d", text, len(sends))
		}
		out, _ := sends[0].Body["text"].(string)
		return out
	}

	// /status
	out := sendCmd("/status")
	if !strings.Contains(out, "PSI avg10") || !strings.Contains(out, "nginx") || !strings.Contains(out, "Conntrack: 150 / 65536") {
		t.Fatalf("unexpected /status output: %s", out)
	}

	// /hunt
	out = sendCmd("/hunt")
	if agent.huntNode != "prod-1" || !strings.Contains(out, "Clean hunt") {
		t.Fatalf("unexpected /hunt result node=%q out=%s", agent.huntNode, out)
	}

	// /addnode
	out = sendCmd("/addnode edge-1")
	if hub.lastName != "edge-1" ||
		!strings.Contains(out, "--join https://hub.example.com:8443 --token join-tok-xyz --node-name edge-1 --hub-fp SHA256:test-hub-fp") ||
		!strings.Contains(out, "Dreamer0iQ/vigil/main/scripts/install.sh") {
		t.Fatalf("unexpected /addnode output: %s", out)
	}

	// /cost
	out = sendCmd("/cost")
	if !strings.Contains(out, "$0.4250") || !strings.Contains(out, "$2.50") || !strings.Contains(out, "65.0%") {
		t.Fatalf("unexpected /cost output: %s", out)
	}

	// /vulns
	out = sendCmd("/vulns")
	if !strings.Contains(out, "CVE-2026-1111") || !strings.Contains(out, "exposed: 1") {
		t.Fatalf("unexpected /vulns output: %s", out)
	}

	// /ask
	out = sendCmd("/ask why is cpu high?")
	if !strings.Contains(out, "&lt;ok&gt;") {
		t.Fatalf("expected HTML-escaped /ask response, got: %s", out)
	}

	// Free-text chat routed to AskChat
	out = sendCmd("what happened overnight?")
	if len(agent.askPrompts) != 2 || agent.askPrompts[1] != "what happened overnight?" {
		t.Fatalf("expected free text to route to AskChat, got prompts=%v", agent.askPrompts)
	}

	// /stop
	out = sendCmd("/stop")
	if !agent.canceled || !agent.IsPaused() || !strings.Contains(out, "паузу") {
		t.Fatalf("expected /stop to cancel and pause agent: canceled=%v paused=%v out=%s", agent.canceled, agent.IsPaused(), out)
	}

	// Daily digest
	srv.resetCalls()
	if err := bot.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("SendDailyDigest failed: %v", err)
	}
	if sends := srv.getCalls("sendMessage"); len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "Daily Digest") {
		t.Fatalf("expected daily digest message, got %v", sends)
	}
}

func TestWaitForChatID(t *testing.T) {
	srv := newMockTGServer(t, "setup-token")
	srv.enqueueUpdates(
		Update{
			UpdateID: 10,
			Message:  &Message{MessageID: 1, Chat: Chat{ID: 111, Username: "other"}, Text: "hello"},
		},
		Update{
			UpdateID: 11,
			Message:  &Message{MessageID: 2, Chat: Chat{ID: 777888, Username: "owner_dev"}, Text: "/start@vigil_bot"},
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client := NewClient("setup-token", WithBaseURL(srv.server.URL))
	chatID, label, err := WaitForChatIDWithClient(ctx, client)
	if err != nil {
		t.Fatalf("WaitForChatIDWithClient error: %v", err)
	}
	if chatID != 777888 {
		t.Fatalf("expected chatID=777888, got %d", chatID)
	}
	if label != "@owner_dev" {
		t.Fatalf("expected label=@owner_dev, got %q", label)
	}
}

func TestCallbackDataMaxLength(t *testing.T) {
	longID := strings.Repeat("x", 120)
	got := callbackData("resolve", longID)
	if len(got) > MaxCallbackDataBytes {
		t.Fatalf("expected callback_data <= %d bytes, got %d", MaxCallbackDataBytes, len(got))
	}
	if !strings.HasPrefix(got, "act:resolve:") {
		t.Fatalf("expected prefix act:resolve:, got %q", got)
	}
}

func TestTokenRedactedOnError(t *testing.T) {
	secret := "123456:SUPERSECRET_TOKEN"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"ok": false, "error_code": 401, "description": "bad token " + secret})
	}))
	defer srv.Close()

	client := NewClient(secret, WithBaseURL(srv.URL))
	_, err := client.GetMe(context.Background())
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("token leaked in error message: %v", err)
	}
}

func TestOnConfirmTamperAlertAndLongNodeCallback(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	var confirmedID string
	var lockedNode string
	cbs := Callbacks{
		OnConfirm: func(_ context.Context, actionID string) error {
			confirmedID = actionID
			return nil
		},
		OnCloudLock: func(_ context.Context, nodeID string) (string, error) {
			lockedNode = nodeID
			return "locked", nil
		},
	}

	bot := newTestBot(t, srv, newFakeStore(), nil, &fakeHub{token: "t1"}, cbs, time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC))

	// OnConfirm is invoked by act:keep: (disarming Dead-Man's Switch).
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-keep",
			Message: &Message{MessageID: 1, Chat: Chat{ID: 1001}},
			Data:    "act:keep:act-dm-1",
		},
	})
	if confirmedID != "act-dm-1" {
		t.Fatalf("OnConfirm got %q, want act-dm-1", confirmedID)
	}

	// NotifyTamperAlert sends Cloud Lock & Snap+Off buttons even during quiet hours,
	// and preserves long node IDs via short alias map instead of truncating.
	longNodeID := "prod-eu-west-very-long-node-identifier-exceeding-fifty-bytes-0123456789"
	srv.resetCalls()
	if err := bot.NotifyTamperAlert(context.Background(), longNodeID, "MAYDAY", "etc/vigil modified"); err != nil {
		t.Fatalf("NotifyTamperAlert: %v", err)
	}
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 tamper sendMessage, got %d", len(sends))
	}
	rm, _ := sends[0].Body["reply_markup"].(map[string]any)
	rows, _ := rm["inline_keyboard"].([]any)
	if len(rows) != 1 {
		t.Fatalf("expected 1 keyboard row, got %+v", rm)
	}
	btns, _ := rows[0].([]any)
	if len(btns) != 2 {
		t.Fatalf("expected 2 cloud buttons, got %+v", btns)
	}
	lockBtn, _ := btns[0].(map[string]any)
	lockData, _ := lockBtn["callback_data"].(string)
	if len(lockData) > MaxCallbackDataBytes {
		t.Fatalf("lock callback_data too long: %d bytes", len(lockData))
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-lock",
			Message: &Message{MessageID: 2, Chat: Chat{ID: 1001}},
			Data:    lockData,
		},
	})
	if lockedNode != longNodeID {
		t.Fatalf("expected full long nodeID %q, got %q", longNodeID, lockedNode)
	}

	// Unknown short alias is rejected cleanly.
	lockedNode = ""
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 3,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-stale",
			Message: &Message{MessageID: 2, Chat: Chat{ID: 1001}},
			Data:    "act:cloudlock:#deadbeef0000",
		},
	})
	if lockedNode != "" {
		t.Fatalf("expected stale short alias to be rejected, got %q", lockedNode)
	}

	// Empty HubURL refuses to print literal "<hub-url>".
	noURLBot := New(Options{
		Config: config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Hub:    &fakeHub{token: "t1"},
		Logger: log.New(io.Discard, "", 0),
	})
	srv.resetCalls()
	noURLBot.HandleUpdate(context.Background(), Update{
		UpdateID: 4,
		Message:  &Message{MessageID: 3, Chat: Chat{ID: 1001}, Text: "/addnode edge-2"},
	})
	sends = srv.getCalls("sendMessage")
	if len(sends) != 1 || strings.Contains(sends[0].Body["text"].(string), "<hub-url>") {
		t.Fatalf("expected clear error when HubURL unset, got %+v", sends)
	}
}
