package telegram

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/store"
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
		reqOffset := int64(0)
		if v, ok := body["offset"].(float64); ok {
			reqOffset = int64(v)
		}
		if reqOffset == -1 {
			if len(m.updates) > 1 {
				m.updates = m.updates[len(m.updates)-1:]
			}
			upds := append([]Update(nil), m.updates...)
			m.mu.Unlock()
			writeJSON(w, map[string]any{"ok": true, "result": upds})
			return
		}
		if reqOffset > 0 {
			kept := m.updates[:0]
			for _, u := range m.updates {
				if u.UpdateID >= reqOffset {
					kept = append(kept, u)
				}
			}
			m.updates = kept
		}
		upds := append([]Update(nil), m.updates...)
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
	case "answerCallbackQuery", "setMyCommands", "sendChatAction":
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

func (m *mockTGServer) pendingUpdatesCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.updates)
}

func (m *mockTGServer) resetCalls() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = nil
}

func privateMsg(chatID, msgID int64, text string) *Message {
	return &Message{
		MessageID: msgID,
		From:      &User{ID: chatID, Username: "owner"},
		Chat:      Chat{ID: chatID, Type: "private"},
		Text:      text,
	}
}

func privateCB(cbID string, chatID, msgID int64, data string) *CallbackQuery {
	return &CallbackQuery{
		ID:      cbID,
		From:    User{ID: chatID, Username: "owner"},
		Message: &Message{MessageID: msgID, Chat: Chat{ID: chatID, Type: "private"}},
		Data:    data,
	}
}

func extractPromptCallbacks(t *testing.T, send recordedCall) (confirmData, cancelData string) {
	t.Helper()
	rm, ok := send.Body["reply_markup"].(map[string]any)
	if !ok {
		t.Fatalf("missing reply_markup in prompt sendMessage: %+v", send.Body)
	}
	rows, ok := rm["inline_keyboard"].([]any)
	if !ok || len(rows) == 0 {
		t.Fatalf("missing inline_keyboard rows: %+v", rm)
	}
	btns, ok := rows[0].([]any)
	if !ok || len(btns) < 2 {
		t.Fatalf("expected >= 2 buttons in prompt row, got %+v", rows[0])
	}
	b0, _ := btns[0].(map[string]any)
	b1, _ := btns[1].(map[string]any)
	confirmData, _ = b0["callback_data"].(string)
	cancelData, _ = b1["callback_data"].(string)
	if confirmData == "" || cancelData == "" {
		t.Fatalf("missing callback_data in prompt buttons: %+v", btns)
	}
	return confirmData, cancelData
}

// --- Minimal in-memory fakes for core interfaces ---

type fakeStore struct {
	core.Store
	mu           sync.Mutex
	incidents    map[string]*core.Incident
	actions      map[string]*core.ActionRecord
	trust        []*core.TrustRule
	vulns        []core.VulnFinding
	spend        map[string]*core.DailySpend
	steps        map[string][]core.AgentStep
	evidence     map[string][]core.EvidenceItem
	metrics      []core.SurvivalMetrics
	baselines    map[string]core.Baseline
	saveTrustErr error
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		incidents: make(map[string]*core.Incident),
		actions:   make(map[string]*core.ActionRecord),
		spend:     make(map[string]*core.DailySpend),
		steps:     make(map[string][]core.AgentStep),
		evidence:  make(map[string][]core.EvidenceItem),
		baselines: make(map[string]core.Baseline),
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
	if s.saveTrustErr != nil {
		return s.saveTrustErr
	}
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

func (s *fakeStore) SetBaseline(_ context.Context, key, valueJSON string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baselines == nil {
		s.baselines = make(map[string]core.Baseline)
	}
	s.baselines[key] = core.Baseline{Key: key, ValueJSON: valueJSON, UpdatedAt: time.Now().UTC()}
	return nil
}

func (s *fakeStore) GetBaseline(_ context.Context, key string) (*core.Baseline, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.baselines[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := b
	return &cp, nil
}

func (s *fakeStore) ListBaselines(_ context.Context, prefix string) ([]core.Baseline, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []core.Baseline
	for k, v := range s.baselines {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (s *fakeStore) DeleteBaseline(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.baselines, key)
	return nil
}

type fakeAgent struct {
	mu             sync.Mutex
	resolvedIDs    []string
	resolvedActs   []core.RecommendedAction
	huntNode       string
	huntResult     *core.Incident
	huntHandler    func(ctx context.Context, nodeID string) (*core.Incident, error)
	askNodes       []string
	askPrompts     []string
	askReply       string
	canceled       bool
	paused         bool
	stopOrder      []string
	onCancel       func()
	resolveErr     error
	resolveHandler func(inc *core.Incident, act core.RecommendedAction) (*core.Incident, error)
}

func (a *fakeAgent) TriageIncident(_ context.Context, inc *core.Incident) (*core.Incident, error) {
	return inc, nil
}

func (a *fakeAgent) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	a.mu.Lock()
	a.huntNode = nodeID
	h := a.huntHandler
	res := a.huntResult
	a.mu.Unlock()
	if h != nil {
		return h(ctx, nodeID)
	}
	return res, nil
}

func (a *fakeAgent) AssessVulns(_ context.Context, _ string, _ []core.VulnFinding) (*core.Incident, error) {
	return nil, nil
}

func (a *fakeAgent) AnalyzeDiskHygiene(_ context.Context, _ string) (*core.Incident, error) {
	return nil, nil
}

func (a *fakeAgent) ExecuteResolve(_ context.Context, inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
	a.mu.Lock()
	a.resolvedIDs = append(a.resolvedIDs, inc.ID)
	a.resolvedActs = append(a.resolvedActs, act)
	rErr := a.resolveErr
	h := a.resolveHandler
	a.mu.Unlock()
	if rErr != nil {
		return nil, rErr
	}
	if h != nil {
		return h(inc, act)
	}
	cp := *inc
	cp.Status = core.IncidentStatusResolved
	return &cp, nil
}

func (a *fakeAgent) AskChat(_ context.Context, nodeID, prompt string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.askNodes = append(a.askNodes, nodeID)
	a.askPrompts = append(a.askPrompts, prompt)
	return a.askReply, nil
}

func (a *fakeAgent) CancelAll() {
	a.mu.Lock()
	a.canceled = true
	a.stopOrder = append(a.stopOrder, "cancel_all")
	cb := a.onCancel
	a.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (a *fakeAgent) SetPaused(p bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.paused = p
	if p {
		a.stopOrder = append(a.stopOrder, "set_paused")
	}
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

func newTestBot(t *testing.T, srv *mockTGServer, st core.Store, agent *fakeAgent, hub *fakeHub, cbs Callbacks, fixedNow time.Time) *Bot {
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
		Store:          st,
		Agent:          agent,
		Hub:            hub,
		Callbacks:      cbs,
		HubURL:         "https://hub.example.com:8443",
		HubFingerprint: "SHA256:test-hub-fp",
		NodeID:         "prod-1",
		DailyBudget:    2.50,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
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
	if !strings.Contains(text, "&lt;script&gt; &amp; curl") || !strings.Contains(text, "Found a &lt; b &amp;&amp; c &gt; d") {
		t.Fatalf("expected HTML-escaped content, got: %s", text)
	}
	if strings.Contains(text, "<script>") || strings.Contains(text, "<evil>") || strings.Contains(text, "&lt;evil&gt;") {
		t.Fatalf("raw HTML or evidence JSON leaked into message: %s", text)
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
	_ = store.SaveIncident(context.Background(), &core.Incident{ID: "inc-9", NodeID: "node-a", Title: "Test inc resolve", Severity: core.SeverityHigh, Fingerprint: "fp-9", Status: core.IncidentStatusOpen, TGMessageID: 101})
	_ = store.SaveIncident(context.Background(), &core.Incident{ID: "inc-10", NodeID: "node-a", Title: "Test inc trust", Severity: core.SeverityHigh, Fingerprint: "fp-10", Status: core.IncidentStatusOpen, TGMessageID: 102})
	_ = store.SaveIncident(context.Background(), &core.Incident{ID: "inc-11", NodeID: "node-a", Title: "Test inc mute", Severity: core.SeverityHigh, Fingerprint: "fp-11", Status: core.IncidentStatusOpen, TGMessageID: 103})
	store.actions["act-77"] = &core.ActionRecord{ID: "act-77", Status: core.ActionStatusApplied}

	dataCases := []string{
		"act:resolve:inc-9",
		"act:trust:inc-10",
		"act:mute:inc-11",
		"act:undo:act-77",
		"act:cloudlock:node-a",
	}
	for i, d := range dataCases {
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      int64(i + 1),
			CallbackQuery: privateCB("cb-"+d, 1001, 101, d),
		})
	}
	// Extract single-use cryptographic confirmation nonce from cloudlock prompt.
	sends := srv.getCalls("sendMessage")
	if len(sends) == 0 {
		t.Fatal("expected cloudlock confirmation prompt sendMessage")
	}
	confirmData, _ := extractPromptCallbacks(t, sends[len(sends)-1])

	followUpCases := []string{
		confirmData,
		"act:keep:act-77",
		"act:notme:2001:db8::42",
	}
	for i, d := range followUpCases {
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      int64(len(dataCases) + i + 1),
			CallbackQuery: privateCB("cb-f-"+d, 1001, 101, d),
		})
	}

	if len(agent.resolvedIDs) != 1 || agent.resolvedIDs[0] != "inc-9" || agent.resolvedActs[0] != core.ActionResolve {
		t.Fatalf("resolve callback did not trigger ExecuteResolve: ids=%v acts=%v", agent.resolvedIDs, agent.resolvedActs)
	}
	if trustedDays != 30 {
		t.Fatalf("expected trust callback with 30 days, got %d", trustedDays)
	}
	muted, _ := store.GetIncident(context.Background(), "inc-11")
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
	totalCBs := len(dataCases) + len(followUpCases)
	if answers := srv.getCalls("answerCallbackQuery"); len(answers) != totalCBs {
		t.Fatalf("expected %d answerCallbackQuery calls, got %d", totalCBs, len(answers))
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
			Message:  privateMsg(1001, 1, text),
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
	_ = sendCmd("what happened overnight?")
	if len(agent.askPrompts) != 2 || agent.askPrompts[1] != "what happened overnight?" {
		t.Fatalf("expected free text to route to AskChat, got prompts=%v", agent.askPrompts)
	}

	// /stop
	out = sendCmd("/stop")
	if !agent.canceled || !agent.IsPaused() || !strings.Contains(strings.ToLower(out), "paused") {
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
	nowUnix := time.Now().Unix()

	// Pre-setup backlog /start from an attacker must be drained and ignored.
	srv.enqueueUpdates(
		Update{
			UpdateID: 10,
			Message: &Message{
				MessageID: 1,
				From:      &User{ID: 666, Username: "attacker"},
				Chat:      Chat{ID: 666, Type: "private", Username: "attacker"},
				Date:      nowUnix - 60,
				Text:      "/start",
			},
		},
	)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client := NewClient("setup-token", WithBaseURL(srv.server.URL))
	go func() {
		// Wait until backlog drain (offset=-1) has occurred, then enqueue fresh updates.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if len(srv.getCalls("getUpdates")) >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		srv.enqueueUpdates(
			Update{
				UpdateID: 11,
				Message: &Message{
					MessageID: 2,
					From:      &User{ID: 111, Username: "other"},
					Chat:      Chat{ID: 111, Type: "private", Username: "other"},
					Date:      time.Now().Unix(),
					Text:      "hello",
				},
			},
			Update{
				UpdateID: 12,
				Message: &Message{
					MessageID: 3,
					From:      &User{ID: 777888, Username: "owner_dev"},
					Chat:      Chat{ID: 777888, Type: "private", Username: "owner_dev"},
					Date:      time.Now().Unix(),
					Text:      "/start@vigil_bot",
				},
			},
		)
	}()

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
	if srv.pendingUpdatesCount() != 0 {
		t.Fatalf("expected offset ack to drain matched update, pending=%d", srv.pendingUpdatesCount())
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
		UpdateID:      1,
		CallbackQuery: privateCB("cb-keep", 1001, 1, "act:keep:act-dm-1"),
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
		UpdateID:      2,
		CallbackQuery: privateCB("cb-lock", 1001, 2, lockData),
	})
	if lockedNode != "" {
		t.Fatalf("first cloudlock tap must prompt for confirmation, got lockedNode=%q", lockedNode)
	}
	confirmSends := srv.getCalls("sendMessage")
	if len(confirmSends) < 2 {
		t.Fatalf("expected confirmation prompt sendMessage, got %d", len(confirmSends))
	}
	confirmData, _ := extractPromptCallbacks(t, confirmSends[len(confirmSends)-1])
	if len(confirmData) > MaxCallbackDataBytes {
		t.Fatalf("confirm callback_data too long: %d bytes", len(confirmData))
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-lock-confirm", 1001, 3, confirmData),
	})
	if lockedNode != longNodeID {
		t.Fatalf("expected full long nodeID %q, got %q", longNodeID, lockedNode)
	}

	// Unknown short alias is rejected cleanly.
	lockedNode = ""
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-stale", 1001, 2, "act:cloudlock:#deadbeef0000"),
	})
	if lockedNode != "" {
		t.Fatalf("expected stale short alias to be rejected, got %q", lockedNode)
	}

	// Empty HubURL refuses to print literal "<hub-url>".
	noURLBot := New(Options{
		Config: config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Hub:    &fakeHub{token: "t1"},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv.resetCalls()
	noURLBot.HandleUpdate(context.Background(), Update{
		UpdateID: 4,
		Message:  privateMsg(1001, 3, "/addnode edge-2"),
	})
	sends = srv.getCalls("sendMessage")
	if len(sends) != 1 || strings.Contains(sends[0].Body["text"].(string), "<hub-url>") {
		t.Fatalf("expected clear error when HubURL unset, got %+v", sends)
	}
}

func TestBotRunStopPreemptsSlowCommandsAndSetsPausedBeforeCancel(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	huntStarted := make(chan struct{})
	huntCanceled := make(chan struct{})
	var cancelOnce sync.Once

	agent := &fakeAgent{
		huntHandler: func(ctx context.Context, _ string) (*core.Incident, error) {
			close(huntStarted)
			select {
			case <-huntCanceled:
				return nil, context.Canceled
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
		onCancel: func() {
			cancelOnce.Do(func() { close(huntCanceled) })
		},
	}
	bot := newTestBot(t, srv, newFakeStore(), agent, nil, Callbacks{}, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- bot.Run(ctx)
	}()

	// Enqueue slow /hunt first; it must run in worker pool without blocking getUpdates.
	srv.enqueueUpdates(Update{
		UpdateID: 1,
		Message:  privateMsg(1001, 1, "/hunt"),
	})
	select {
	case <-huntStarted:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for /hunt to start in worker pool")
	}

	// While /hunt is blocked, /stop must be fetched and executed immediately.
	srv.enqueueUpdates(Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 2, "/stop"),
	})
	select {
	case <-huntCanceled:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("/stop was blocked by in-flight /hunt")
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Bot.Run did not shut down cleanly after ctx cancel")
	}

	agent.mu.Lock()
	order := append([]string(nil), agent.stopOrder...)
	agent.mu.Unlock()
	if len(order) < 2 || order[0] != "set_paused" || order[1] != "cancel_all" {
		t.Fatalf("expected SetPaused(true) before CancelAll(), got order=%v", order)
	}
}

func TestTruncateHTMLAndPlainTextFallbackAndListCaps(t *testing.T) {
	// 1) TruncateHTML preserves entities and closes open tags within maxRunes.
	longHTML := "<b>Alert</b>\n<pre>" + strings.Repeat("&lt;script&gt;", 500) + "</pre>"
	trunc := TruncateHTML(longHTML, 120)
	if utf8.RuneCountInString(trunc) > 120 {
		t.Fatalf("TruncateHTML exceeded 120 runes: got %d", utf8.RuneCountInString(trunc))
	}
	if !strings.HasSuffix(trunc, "…</pre>") {
		t.Fatalf("expected TruncateHTML to close <pre> tag after ellipsis, got: %q", trunc)
	}
	// Verify no truncated entity right before ellipsis.
	beforeEllipsis := strings.TrimSuffix(trunc, "…</pre>")
	if idx := strings.LastIndexByte(beforeEllipsis, '&'); idx >= 0 {
		if !strings.Contains(beforeEllipsis[idx:], ";") {
			t.Fatalf("TruncateHTML split an HTML entity: %q", beforeEllipsis[idx:])
		}
	}

	// 2) SendMessage & EditMessageText fall back to plain text on 400 "can't parse entities".
	var sendCalls, editCalls atomic.Int32
	var fallbackSendMode, fallbackEditMode string
	fallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		pm, _ := body["parse_mode"].(string)
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			if sendCalls.Add(1) == 1 && pm == ParseModeHTML {
				writeJSON(w, map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: can't parse entities: Can't find end tag"})
				return
			}
			fallbackSendMode = pm
			writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": 77, "chat": map[string]any{"id": 1001}}})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/editMessageText") {
			if editCalls.Add(1) == 1 && pm == ParseModeHTML {
				writeJSON(w, map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: can't parse entities: Unexpected end tag"})
				return
			}
			fallbackEditMode = pm
			writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": 77, "chat": map[string]any{"id": 1001}}})
			return
		}
	}))
	defer fallbackSrv.Close()

	c := NewClient("tok", WithBaseURL(fallbackSrv.URL))
	if msg, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1001, Text: "<b>broken", ParseMode: ParseModeHTML}); err != nil || msg.MessageID != 77 {
		t.Fatalf("SendMessage fallback failed: msg=%+v err=%v", msg, err)
	}
	if sendCalls.Load() != 2 || fallbackSendMode != "" {
		t.Fatalf("expected plain-text SendMessage fallback, calls=%d mode=%q", sendCalls.Load(), fallbackSendMode)
	}
	if msg, err := c.EditMessageText(context.Background(), EditMessageTextRequest{ChatID: 1001, MessageID: 77, Text: "<b>broken", ParseMode: ParseModeHTML}); err != nil || msg.MessageID != 77 {
		t.Fatalf("EditMessageText fallback failed: msg=%+v err=%v", msg, err)
	}
	if editCalls.Load() != 2 || fallbackEditMode != "" {
		t.Fatalf("expected plain-text EditMessageText fallback, calls=%d mode=%q", editCalls.Load(), fallbackEditMode)
	}

	// 3) formatPortsSummary caps output to 25 items with overflow summary.
	var ports []core.PortExposure
	for i := 0; i < 40; i++ {
		ports = append(ports, core.PortExposure{Proto: "tcp", Port: 8000 + i, Public: true, ProcessName: "svc", LocalAddr: "0.0.0.0"})
	}
	portsOut := formatPortsSummary(ports, "en")
	if !strings.Contains(portsOut, "… and 15 more") {
		t.Fatalf("expected formatPortsSummary(en) to cap at 25 with overflow note, got: %s", portsOut)
	}
	portsOutRU := formatPortsSummary(ports, "ru")
	if !strings.Contains(portsOutRU, "… и ещё 15") {
		t.Fatalf("expected formatPortsSummary(ru) to cap at 25 with Russian overflow note, got: %s", portsOutRU)
	}

	// 4) cbInspect caps forensic evidence items to 10 with overflow summary.
	tgSrv := newMockTGServer(t, "secret-token")
	st := newFakeStore()
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-ev", NodeID: "n1", Title: "t", Status: core.IncidentStatusOpen})
	for i := 0; i < 15; i++ {
		st.evidence["inc-ev"] = append(st.evidence["inc-ev"], core.EvidenceItem{
			Kind: "file", Path: fmt.Sprintf("/tmp/e%d", i), Summary: "artifact",
		})
	}
	bot := newTestBot(t, tgSrv, st, nil, nil, Callbacks{}, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      1,
		CallbackQuery: privateCB("cb-insp", 1001, 10, "act:inspect:inc-ev"),
	})
	sends := tgSrv.getCalls("sendMessage")
	if len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "… and 5 more") {
		t.Fatalf("expected cbInspect to cap evidence at 10 with overflow note, got: %+v", sends)
	}
}

func TestMultiChatTGMessageIDNoCrossChatCorruption(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	st := newFakeStore()
	bot := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srv.tokenStr,
			AllowedChatIDs: []int64{1001, 2002},
		},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Store:  st,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) },
	})

	// Simulate restart: b.msgIDs is empty, but inc.TGMessageID (555) was persisted from chat 1001.
	inc := &core.Incident{
		ID:          "inc-multi",
		NodeID:      "n1",
		Title:       "Alert",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		TGMessageID: 555,
	}
	_ = st.SaveIncident(context.Background(), inc)

	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident: %v", err)
	}

	edits := srv.getCalls("editMessageText")
	sends := srv.getCalls("sendMessage")
	if len(edits) != 1 || int64(edits[0].Body["chat_id"].(float64)) != 1001 || int64(edits[0].Body["message_id"].(float64)) != 555 {
		t.Fatalf("expected editMessageText ONLY on primary chat 1001 msg 555, got edits=%+v", edits)
	}
	if len(sends) != 1 || int64(sends[0].Body["chat_id"].(float64)) != 2002 {
		t.Fatalf("expected sendMessage on secondary chat 2002 (no cross-chat msgID reuse), got sends=%+v", sends)
	}
	if inc.TGMessageID != 555 {
		t.Fatalf("inc.TGMessageID corrupted to %d, want 555", inc.TGMessageID)
	}
}

func TestCallbackImmediateAnswerStatusGuardAndDedup(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	st := newFakeStore()
	resolveEntered := make(chan struct{})
	releaseResolve := make(chan struct{})
	var resolveCount atomic.Int32

	agent := &fakeAgent{
		resolveHandler: func(inc *core.Incident, act core.RecommendedAction) (*core.Incident, error) {
			resolveCount.Add(1)
			close(resolveEntered)
			<-releaseResolve
			cp := *inc
			cp.Status = core.IncidentStatusResolved
			return &cp, nil
		},
	}

	lockEntered := make(chan struct{})
	releaseLock := make(chan struct{})
	var lockCount atomic.Int32
	var offCount atomic.Int32
	cbs := Callbacks{
		OnCloudLock: func(_ context.Context, _ string) (string, error) {
			lockCount.Add(1)
			close(lockEntered)
			<-releaseLock
			return "locked", nil
		},
		OnCloudSnapOff: func(_ context.Context, _ string) (string, error) {
			offCount.Add(1)
			return "powered off", nil
		},
	}

	bot := newTestBot(t, srv, st, agent, nil, cbs, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	_ = st.SaveIncident(context.Background(), &core.Incident{
		ID: "inc-open", NodeID: "n1", Title: "open", Status: core.IncidentStatusOpen,
	})

	// 1) cbResolve must answerCallbackQuery immediately BEFORE ExecuteResolve completes,
	// and concurrent duplicate resolve/contain callbacks must be dropped.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      1,
			CallbackQuery: privateCB("cb-res-1", 1001, 1, "act:resolve:inc-open"),
		})
	}()

	select {
	case <-resolveEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("ExecuteResolve did not start")
	}

	// answerCallbackQuery must ALREADY have been sent before ExecuteResolve finishes!
	if answers := srv.getCalls("answerCallbackQuery"); len(answers) != 1 {
		close(releaseResolve)
		t.Fatalf("expected immediate answerCallbackQuery before ExecuteResolve finishes, got %d", len(answers))
	}

	// Concurrent duplicate resolve and concurrent contain on same incident must be deduplicated.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      2,
		CallbackQuery: privateCB("cb-res-dup", 1001, 1, "act:resolve:inc-open"),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-contain-dup", 1001, 1, "act:contain:inc-open"),
	})

	close(releaseResolve)
	wg.Wait()

	if resolveCount.Load() != 1 {
		t.Fatalf("expected exactly 1 ExecuteResolve call under concurrent duplicate taps, got %d", resolveCount.Load())
	}

	// 2) Incidents already resolving/resolved/contained/ignored/muted must be rejected by cbResolve.
	for _, status := range []string{
		core.IncidentStatusResolving,
		core.IncidentStatusResolved,
		core.IncidentStatusContained,
		core.IncidentStatusIgnored,
		core.IncidentStatusMuted,
	} {
		id := "inc-" + status
		_ = st.SaveIncident(context.Background(), &core.Incident{ID: id, NodeID: "n1", Status: status})
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      10,
			CallbackQuery: privateCB("cb-"+status, 1001, 2, "act:resolve:"+id),
		})
	}
	if resolveCount.Load() != 1 {
		t.Fatalf("cbResolve ran on closed/resolving incident: total calls=%d, want 1", resolveCount.Load())
	}

	// 3) Direct confirm_cloudlock / confirm_cloudoff with NO preceding prompt (nil cloudConfirms map)
	// MUST FAIL CLOSED and never invoke OnCloudLock or OnCloudSnapOff!
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      18,
		CallbackQuery: privateCB("cb-lock-unprompted", 1001, 3, "act:confirm_cloudlock:node-x"),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      19,
		CallbackQuery: privateCB("cb-off-unprompted", 1001, 3, "act:confirm_cloudoff:node-x"),
	})
	if lockCount.Load() != 0 || offCount.Load() != 0 {
		t.Fatalf("expected unprompted cloud confirms to FAIL CLOSED, got lockCount=%d offCount=%d", lockCount.Load(), offCount.Load())
	}

	// 4) After a legitimate 2-step prompt, concurrent duplicate confirm_cloudlock taps
	// must be deduplicated AND replaying the consumed nonce afterward must fail closed.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      20,
		CallbackQuery: privateCB("cb-lock-prompt", 1001, 3, "act:cloudlock:node-x"),
	})
	promptSends := srv.getCalls("sendMessage")
	if len(promptSends) != 1 {
		t.Fatalf("expected 1 confirmation prompt sendMessage, got %d", len(promptSends))
	}
	confirmData, _ := extractPromptCallbacks(t, promptSends[0])

	wg.Add(1)
	go func() {
		defer wg.Done()
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      21,
			CallbackQuery: privateCB("cb-lock-1", 1001, 4, confirmData),
		})
	}()
	select {
	case <-lockEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnCloudLock did not start")
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      22,
		CallbackQuery: privateCB("cb-lock-dup", 1001, 4, confirmData),
	})
	close(releaseLock)
	wg.Wait()
	if lockCount.Load() != 1 {
		t.Fatalf("expected exactly 1 OnCloudLock call under concurrent duplicate taps, got %d", lockCount.Load())
	}
	// Replay of the same single-use nonce after completion must FAIL CLOSED.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      23,
		CallbackQuery: privateCB("cb-lock-replay", 1001, 4, confirmData),
	})
	if lockCount.Load() != 1 {
		t.Fatalf("expected replayed cloudlock nonce to fail closed, got lockCount=%d", lockCount.Load())
	}
}

func TestClientRateLimit429RetryAfter(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			writeJSON(w, map[string]any{
				"ok":          false,
				"error_code":  429,
				"description": "Too Many Requests: retry after 2",
				"parameters":  map[string]any{"retry_after": 2},
			})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": 99, "chat": map[string]any{"id": 1001}}})
	}))
	defer srv.Close()

	var sleeps []time.Duration
	c := NewClient("tok", WithBaseURL(srv.URL))
	c.sleepFn = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return nil
	}

	msg, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1001, Text: "storm alert"})
	if err != nil {
		t.Fatalf("expected 429 retry to succeed, got %v", err)
	}
	if msg.MessageID != 99 || attempts.Load() != 3 {
		t.Fatalf("got msg=%+v attempts=%d, want id=99 attempts=3", msg, attempts.Load())
	}
	if len(sleeps) != 2 || sleeps[0] != 2*time.Second || sleeps[1] != 2*time.Second {
		t.Fatalf("expected two 2s retry_after sleeps, got %v", sleeps)
	}

	// Verify context cancellation aborts 429 retry wait immediately.
	ctx, cancel := context.WithCancel(context.Background())
	c2 := NewClient("tok", WithBaseURL(srv.URL))
	attempts.Store(0)
	c2.sleepFn = func(sctx context.Context, _ time.Duration) error {
		cancel()
		return sctx.Err()
	}
	if _, err := c2.SendMessage(ctx, SendMessageRequest{ChatID: 1001, Text: "cancel me"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during 429 backoff, got %v", err)
	}
}

func TestHuntCommandAttachesInlineKeyboard(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")
	st := newFakeStore()
	huntInc := &core.Incident{
		ID:                "inc-hunt-crit",
		NodeID:            "prod-1",
		Title:             "Backdoor detected",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		RecommendedAction: core.ActionContain,
		Status:            core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(context.Background(), huntInc)
	agent := &fakeAgent{huntResult: huntInc}
	bot := newTestBot(t, srv, st, agent, nil, Callbacks{}, time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC))

	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message:  privateMsg(1001, 1, "/hunt"),
	})

	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage for /hunt, got %d", len(sends))
	}
	rm, ok := sends[0].Body["reply_markup"].(map[string]any)
	if !ok || rm["inline_keyboard"] == nil {
		t.Fatalf("expected /hunt finding to include inline keyboard reply_markup, got %#v", sends[0].Body["reply_markup"])
	}
	persisted, _ := st.GetIncident(context.Background(), "inc-hunt-crit")
	if persisted.TGMessageID == 0 {
		t.Fatal("expected /hunt to persist TGMessageID for in-place follow-up edits")
	}
}

func hasCyrillic(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Cyrillic) {
			return true
		}
	}
	return false
}

func TestI18nEnglishDefaultAndRussianMode(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	inc := &core.Incident{
		ID:                "inc-i18n",
		NodeID:            "web-1",
		Source:            "intrusion",
		Title:             "SSH brute force",
		Severity:          core.SeverityCritical,
		Verdict:           core.VerdictCompromise,
		Summary:           "Multiple failed logins",
		ProposedPlan:      "Block source IP",
		Evidence:          "Failed password from 203.0.113.5",
		CanResolve:        true,
		RecommendedAction: core.ActionContain,
		RiskLevel:         "high",
		Status:            core.IncidentStatusOpen,
	}

	// 1) Default English ("en" / empty): ZERO Cyrillic across every command, alert card, button, digest, and callback!
	srvEN := newMockTGServer(t, "tok-en")
	stEN := newFakeStore()
	_ = stEN.SaveIncident(context.Background(), inc)
	stEN.spend[now.Format("2006-01-02")] = &core.DailySpend{Date: now.Format("2006-01-02"), TotalUSD: 0.12, Calls: 3, TokensIn: 1000, CachedTokens: 500, TokensOut: 200}
	stEN.vulns = []core.VulnFinding{{ID: "v1", CVE: "CVE-2026-9999", KEV: true, CVSS: 9.8, Pkg: "openssl", Version: "3.0", Service: "nginx", Exposed: true, Status: core.VulnStatusOpen}}
	botEN := newTestBot(t, srvEN, stEN, &fakeAgent{askReply: "all clear"}, &fakeHub{token: "tok"}, Callbacks{
		OnScan:         func(context.Context) (string, error) { return "", nil },
		OnDeployWindow: func(context.Context, string, time.Duration) error { return nil },
		OnUndo:         func(context.Context, string) (string, error) { return "", nil },
		OnUnban:        func(context.Context, string) (string, error) { return "", nil },
		OnGetPorts:     func(context.Context) ([]core.PortExposure, error) { return nil, nil },
		OnGetServices:  func(context.Context) ([]core.ServiceStatus, error) { return nil, nil },
		OnCloudLock:    func(context.Context, string) (string, error) { return "", nil },
		OnCloudSnapOff: func(context.Context, string) (string, error) { return "", nil },
		OnBanIP:        func(context.Context, string, string) error { return nil },
	}, now)

	for _, cmd := range []string{"/help", "/status", "/scan", "/hunt", "/vulns", "/ports", "/services", "/deploy", "/deploy clear", "/deploy 48h", "/work", "/addnode edge-1", "/undo a1", "/unban 1.2.3.4", "/cost", "/ask", "/clean", "/stop", "/resume", "/unknown"} {
		botEN.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, cmd)})
	}
	if err := botEN.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("EN NotifyIncident: %v", err)
	}
	exp := now.Add(5 * time.Minute)
	if err := botEN.NotifyDeadmanAction(context.Background(), &core.ActionRecord{ID: "act-1", NodeID: "web-1", ActionType: "firewall_action", Target: "203.0.113.5", DeadmanExpiresAt: &exp}); err != nil {
		t.Fatalf("EN NotifyDeadmanAction: %v", err)
	}
	if err := botEN.NotifyOwnerSSHLogin(context.Background(), "web-1", "root", "203.0.113.9", "SHA256:abc"); err != nil {
		t.Fatalf("EN NotifyOwnerSSHLogin: %v", err)
	}
	if err := botEN.NotifyTamperAlert(context.Background(), "web-1", "", "tamper detected"); err != nil {
		t.Fatalf("EN NotifyTamperAlert: %v", err)
	}
	if err := botEN.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("EN SendDailyDigest: %v", err)
	}
	for _, cbData := range []string{"act:inspect:inc-i18n", "act:keep:act-1", "act:undo:act-1", "act:cloudlock:web-1", "act:cloudoff:web-1", "act:notme:203.0.113.9", "act:badverb:x", "bad"} {
		botEN.HandleUpdate(context.Background(), Update{UpdateID: 2, CallbackQuery: privateCB("cb", 1001, 1, cbData)})
	}

	for _, call := range srvEN.getCalls("") {
		if text, _ := call.Body["text"].(string); hasCyrillic(text) {
			t.Errorf("EN mode leaked Cyrillic in %s text: %q", call.Method, text)
		}
		if rm, ok := call.Body["reply_markup"].(map[string]any); ok {
			raw, _ := json.Marshal(rm)
			if hasCyrillic(string(raw)) {
				t.Errorf("EN mode leaked Cyrillic in %s reply_markup: %s", call.Method, string(raw))
			}
		}
	}

	// Verify EN owner SSH button is "🚨 Not me!", not Russian.
	sshKB := BuildOwnerSSHKeyboard("203.0.113.9")
	if sshKB.InlineKeyboard[0][0].Text != "🚨 Not me!" {
		t.Errorf("EN owner SSH button = %q, want %q", sshKB.InlineKeyboard[0][0].Text, "🚨 Not me!")
	}

	// 2) Russian mode ("ru"): clean Russian labels, /help, alert card, digest, and inline buttons.
	srvRU := newMockTGServer(t, "tok-ru")
	stRU := newFakeStore()
	incRU := *inc
	incRU.TGMessageID = 0
	_ = stRU.SaveIncident(context.Background(), &incRU)
	stRU.spend[now.Format("2006-01-02")] = &core.DailySpend{Date: now.Format("2006-01-02"), TotalUSD: 0.12, Calls: 3}
	botRU := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srvRU.tokenStr,
			AllowedChatIDs: []int64{1001},
			Lang:           "ru",
		},
		Client:      NewClient(srvRU.tokenStr, WithBaseURL(srvRU.server.URL)),
		Store:       stRU,
		Agent:       &fakeAgent{},
		DailyBudget: 2.0,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         func() time.Time { return now },
	})

	cardRU := FormatIncidentMessageForLang(&incRU, "ru")
	for _, want := range []string{"Узел:", "Источник:", "Критичность:", "Статус:", "План:"} {
		if !strings.Contains(cardRU, want) {
			t.Errorf("RU incident card missing %q:\n%s", want, cardRU)
		}
	}
	if strings.Contains(cardRU, "Доказательства:") {
		t.Errorf("RU incident card should omit raw Evidence JSON block:\n%s", cardRU)
	}
	kbRU := BuildIncidentKeyboardForLang(&incRU, "ru")
	rawKBRU, _ := json.Marshal(kbRU)
	for _, want := range []string{"🛠 Исправить", "🔒 Изолировать", "🔍 Подробнее", "✅ Доверять 30д", "🔇 Тишина 24ч"} {
		if !strings.Contains(string(rawKBRU), want) {
			t.Errorf("RU incident keyboard missing %q: %s", want, string(rawKBRU))
		}
	}
	sshKBRU := BuildOwnerSSHKeyboardForLang("203.0.113.9", "ru")
	if sshKBRU.InlineKeyboard[0][0].Text != "🚨 Это не я!" {
		t.Errorf("RU owner SSH button = %q, want %q", sshKBRU.InlineKeyboard[0][0].Text, "🚨 Это не я!")
	}
	srvRU.resetCalls()
	botRU.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/help")})
	helpSends := srvRU.getCalls("sendMessage")
	if len(helpSends) != 1 || !strings.Contains(helpSends[0].Body["text"].(string), "команды управления") {
		t.Fatalf("expected Russian /help output, got %+v", helpSends)
	}
	srvRU.resetCalls()
	if err := botRU.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("RU SendDailyDigest: %v", err)
	}
	digestSends := srvRU.getCalls("sendMessage")
	if len(digestSends) != 1 || !strings.Contains(digestSends[0].Body["text"].(string), "Ежедневная сводка Vigil") {
		t.Fatalf("expected Russian digest output, got %+v", digestSends)
	}
}

func TestBoundedMsgIDsAndShortIDsEviction(t *testing.T) {
	srv := newMockTGServer(t, "tok-bound")
	bot := newTestBot(t, srv, newFakeStore(), nil, nil, Callbacks{}, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	total := maxTrackedEntries + 50
	for i := 0; i < total; i++ {
		bot.recordMessageID(fmt.Sprintf("inc-%04d", i), 1001, int64(i+1))
		longArg := fmt.Sprintf("very-long-target-identifier-exceeding-sixty-four-bytes-%04d-%s", i, strings.Repeat("a", 40))
		_ = bot.callbackData("resolve", longArg)
	}

	bot.mu.Lock()
	msgCount := len(bot.msgIDs)
	shortCount := len(bot.shortIDs)
	_, oldestMsgExists := bot.msgIDs["inc-0000"]
	_, newestMsgExists := bot.msgIDs[fmt.Sprintf("inc-%04d", total-1)]
	bot.mu.Unlock()

	if msgCount != maxTrackedEntries {
		t.Fatalf("msgIDs len = %d, want capped at %d", msgCount, maxTrackedEntries)
	}
	if shortCount != maxTrackedEntries {
		t.Fatalf("shortIDs len = %d, want capped at %d", shortCount, maxTrackedEntries)
	}
	if oldestMsgExists {
		t.Error("expected oldest msgIDs entry (inc-0000) to be evicted")
	}
	if !newestMsgExists {
		t.Error("expected newest msgIDs entry to remain present")
	}

	oldestLongArg := fmt.Sprintf("very-long-target-identifier-exceeding-sixty-four-bytes-%04d-%s", 0, strings.Repeat("a", 40))
	if _, ok := bot.resolveCallbackTarget(shortCallbackToken(oldestLongArg)); ok {
		t.Error("expected oldest shortIDs entry to be evicted")
	}
	newestLongArg := fmt.Sprintf("very-long-target-identifier-exceeding-sixty-four-bytes-%04d-%s", total-1, strings.Repeat("a", 40))
	if got, ok := bot.resolveCallbackTarget(shortCallbackToken(newestLongArg)); !ok || got != newestLongArg {
		t.Fatalf("expected newest shortIDs entry to resolve, got (%q, %v)", got, ok)
	}
}

type fakeBudgetRouter struct {
	mu     sync.RWMutex
	budget float64
}

func (f *fakeBudgetRouter) Status(_ context.Context) core.ProviderStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return core.ProviderStatus{DailyBudgetUSD: f.budget}
}

func TestDynamicDailyBudgetFromRouterStatus(t *testing.T) {
	srv := newMockTGServer(t, "tok-budget")
	st := newFakeStore()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	today := now.Format("2006-01-02")
	st.spend[today] = &core.DailySpend{Date: today, TotalUSD: 1.25, Calls: 5, TokensIn: 1000, CachedTokens: 500, TokensOut: 200}

	liveRouter := &fakeBudgetRouter{budget: 7.50}
	bot := New(Options{
		Config:      config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
		Client:      NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Store:       st,
		Router:      liveRouter,
		DailyBudget: 2.00, // stale startup value
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         func() time.Time { return now },
	})

	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/cost")})
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "$7.50") {
		t.Fatalf("expected /cost to show live router budget $7.50, got %+v", sends)
	}

	// Simulate live hot-reload of daily budget and verify digest reflects new value immediately.
	liveRouter.mu.Lock()
	liveRouter.budget = 12.00
	liveRouter.mu.Unlock()

	srv.resetCalls()
	if err := bot.SendDailyDigest(context.Background()); err != nil {
		t.Fatalf("SendDailyDigest: %v", err)
	}
	sends = srv.getCalls("sendMessage")
	if len(sends) != 1 || !strings.Contains(sends[0].Body["text"].(string), "$12.00") {
		t.Fatalf("expected SendDailyDigest to show hot-reloaded budget $12.00, got %+v", sends)
	}
}

func TestMultiNodeHuntAskAndPerChatHistoryIsolation(t *testing.T) {
	// 1) Multi-node /hunt [node] and /ask [@node] <question>
	srv := newMockTGServer(t, "tok-multi")
	st := newFakeStore()
	fa := &fakeAgent{
		huntResult: &core.Incident{ID: "hunt-msk", NodeID: "msk-node-1", Title: "Hunt ok", Severity: core.SeverityInfo, Status: core.IncidentStatusOpen},
		askReply:   "disk is 91% full on /var/log",
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	bot := newTestBot(t, srv, st, fa, nil, Callbacks{}, now)

	// /hunt msk-node-1 routes to msk-node-1
	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/hunt msk-node-1")})
	if fa.huntNode != "msk-node-1" {
		t.Fatalf("/hunt msk-node-1 routed to %q, want msk-node-1", fa.huntNode)
	}
	// /hunt @eu-node-2 also strips optional @ prefix
	bot.HandleUpdate(context.Background(), Update{UpdateID: 2, Message: privateMsg(1001, 2, "/hunt @eu-node-2")})
	if fa.huntNode != "eu-node-2" {
		t.Fatalf("/hunt @eu-node-2 routed to %q, want eu-node-2", fa.huntNode)
	}
	// /hunt without arg defaults to b.nodeID ("prod-1")
	bot.HandleUpdate(context.Background(), Update{UpdateID: 3, Message: privateMsg(1001, 3, "/hunt")})
	if fa.huntNode != "prod-1" {
		t.Fatalf("/hunt default routed to %q, want prod-1", fa.huntNode)
	}

	// /ask @msk-node-1 why is disk full?
	bot.HandleUpdate(context.Background(), Update{UpdateID: 4, Message: privateMsg(1001, 4, "/ask @msk-node-1 why is disk full?")})
	// /ask without @node defaults to b.nodeID ("prod-1")
	bot.HandleUpdate(context.Background(), Update{UpdateID: 5, Message: privateMsg(1001, 5, "/ask check cpu")})
	// /ask @msk-node-1 without question returns usage hint without calling AskChat
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{UpdateID: 6, Message: privateMsg(1001, 6, "/ask @msk-node-1")})
	usageSends := srv.getCalls("sendMessage")
	if len(usageSends) != 1 || !strings.Contains(usageSends[0].Body["text"].(string), "Usage:") {
		t.Fatalf("expected usage hint for /ask @node without question, got %+v", usageSends)
	}

	if len(fa.askNodes) != 2 || fa.askNodes[0] != "msk-node-1" || fa.askNodes[1] != "prod-1" {
		t.Fatalf("askNodes = %v, want [msk-node-1 prod-1]", fa.askNodes)
	}
	if len(fa.askPrompts) != 2 || fa.askPrompts[0] != "why is disk full?" || fa.askPrompts[1] != "check cpu" {
		t.Fatalf("askPrompts = %v, want [why is disk full?, check cpu]", fa.askPrompts)
	}

	// 2) End-to-end per-chat /ask history isolation via real agent.Engine + agent.WithChatScope.
	var mu sync.Mutex
	var llmCalls [][]map[string]any
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rawMsgs, _ := body["messages"].([]any)
		msgs := make([]map[string]any, 0, len(rawMsgs))
		for _, item := range rawMsgs {
			if m, ok := item.(map[string]any); ok {
				msgs = append(msgs, m)
			}
		}
		mu.Lock()
		llmCalls = append(llmCalls, msgs)
		idx := len(llmCalls)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ans-%d"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, idx)
	}))
	defer llmSrv.Close()

	memStore := store.NewMemoryStore()
	defer memStore.Close()
	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: llmSrv.URL, Model: "m"}, memStore)
	realEng := agent.New(router, nil, memStore, bus.New())

	srvChat := newMockTGServer(t, "tok-chat-iso")
	botIso := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srvChat.tokenStr,
			AllowedChatIDs: []int64{1001, 2002},
		},
		Client: NewClient(srvChat.tokenStr, WithBaseURL(srvChat.server.URL)),
		Store:  memStore,
		Agent:  realEng,
		NodeID: "prod-1",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	// Chat 1001 asks on @msk-node-1
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 10, Message: privateMsg(1001, 1, "/ask @msk-node-1 secret-alpha")})
	// Chat 2002 asks on the SAME @msk-node-1 — must NOT see Chat 1001's history
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 11, Message: privateMsg(2002, 2, "/ask @msk-node-1 question-beta")})
	// Chat 1001 follows up on @msk-node-1 — MUST see its own history
	botIso.HandleUpdate(context.Background(), Update{UpdateID: 12, Message: privateMsg(1001, 3, "/ask @msk-node-1 followup-alpha")})

	mu.Lock()
	defer mu.Unlock()
	if len(llmCalls) != 3 {
		t.Fatalf("expected 3 LLM calls, got %d", len(llmCalls))
	}
	if len(llmCalls[1]) != 2 {
		t.Fatalf("chat 2002 should have isolated history (2 msgs), got %d: %+v", len(llmCalls[1]), llmCalls[1])
	}
	if len(llmCalls[2]) != 4 {
		t.Fatalf("chat 1001 follow-up should keep its own history (4 msgs), got %d: %+v", len(llmCalls[2]), llmCalls[2])
	}
}

func TestRussianStatusZeroLeakedEnglishLabels(t *testing.T) {
	srv := newMockTGServer(t, "tok-ru-status")
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	bot := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srv.tokenStr,
			AllowedChatIDs: []int64{1001},
			Lang:           "ru",
		},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		NodeID: "msk-1",
		Callbacks: Callbacks{
			OnGetSurvival: func(context.Context) (*core.SurvivalMetrics, error) {
				return &core.SurvivalMetrics{
					NodeID:          "msk-1",
					Status:          core.SurvivalPressure,
					CPUPct:          64.2,
					Load1:           2.1,
					Load5:           1.8,
					Load15:          1.5,
					NProc:           4,
					MemTotalBytes:   8 * 1024 * 1024 * 1024,
					MemAvailBytes:   1536 * 1024 * 1024,
					MemLeakMBPerMin: 12.5,
					ETAOMMMin:       45,
					DiskPct:         88.5,
					DiskFreeBytes:   10 * 1024 * 1024 * 1024,
					DiskETAFullDays: 3.5,
					InodesPct:       41.2,
					ConntrackCount:  1200,
					ConntrackMax:    65536,
					FileNR:          4096,
					FileMax:         100000,
				}, nil
			},
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, "/status")})
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 sendMessage for /status, got %d", len(sends))
	}
	text, _ := sends[0].Body["text"].(string)

	for _, want := range []string{"Статус узла:", "Свободно ОЗУ:", "ГБ", "утечка +12.5 МБ/мин", "до OOM ~45 мин", "Диск:", "свободно 10.0 ГБ", "до заполнения ~3.5 дн", "Иноды: 41.2%", "Файлы:"} {
		if !strings.Contains(text, want) {
			t.Errorf("Russian /status missing localized %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"leak", "ETA OOM", "Inodes", " GB"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("Russian /status leaked English label %q:\n%s", forbidden, text)
		}
	}
}

type fakeHubWithTLS struct {
	fakeHub
	tlsFP string
}

func (f *fakeHubWithTLS) TLSFingerprint() string { return f.tlsFP }

func writeTestCACert(t *testing.T, path string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "vigil-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func TestAddNodeParityWithSudoAndTLSFingerprint(t *testing.T) {
	srv := newMockTGServer(t, "secret-token")

	runAddNode := func(opts Options) string {
		srv.resetCalls()
		opts.Config = config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}}
		opts.Client = NewClient(srv.tokenStr, WithBaseURL(srv.server.URL))
		opts.HubURL = "wss://hub.example.com:8443"
		opts.HubFingerprint = "SHA256:hub-ed25519-fp"
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		if opts.Hub == nil {
			opts.Hub = &fakeHub{token: "join-tok-42"}
		}
		b := New(opts)
		b.HandleUpdate(context.Background(), Update{
			UpdateID: 1,
			Message:  privateMsg(1001, 1, "/addnode prod-eu-1"),
		})
		sends := srv.getCalls("sendMessage")
		if len(sends) != 1 {
			t.Fatalf("expected 1 sendMessage, got %d", len(sends))
		}
		text, _ := sends[0].Body["text"].(string)
		return text
	}

	const wantPrefix = "curl -fsSL https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh | sudo sh -s -- --join wss://hub.example.com:8443 --token join-tok-42 --node-name prod-eu-1 --hub-fp SHA256:hub-ed25519-fp"

	t.Run("explicit_HubTLSFingerprint_option", func(t *testing.T) {
		out := runAddNode(Options{
			HubTLSFingerprint: "SHA256:ca-pin-explicit",
		})
		want := wantPrefix + " --tls-fp SHA256:ca-pin-explicit"
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output:\n%s", want, out)
		}
	})

	t.Run("ca_crt_file_and_dir_and_tls_crt_sibling", func(t *testing.T) {
		dir := t.TempDir()
		caPath := filepath.Join(dir, "ca.crt")
		tlsPath := filepath.Join(dir, "tls.crt")
		wantFP := writeTestCACert(t, caPath)
		// Write a distinct leaf cert to tls.crt to verify sibling ca.crt is preferred.
		_ = writeTestCACert(t, tlsPath)

		for _, tc := range []struct {
			name string
			path string
		}{
			{"direct_ca_crt", caPath},
			{"tls_dir", dir},
			{"tls_crt_prefers_sibling_ca_crt", tlsPath},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := runAddNode(Options{HubTLSCertPath: tc.path})
				want := wantPrefix + " --tls-fp " + wantFP
				if !strings.Contains(out, want) {
					t.Fatalf("expected %q in output:\n%s", want, out)
				}
			})
		}
	})

	t.Run("callback_and_hub_interface_fallback", func(t *testing.T) {
		outCB := runAddNode(Options{
			Callbacks: Callbacks{
				OnGetHubTLSFingerprint: func() string { return "SHA256:from-callback" },
			},
		})
		if !strings.Contains(outCB, wantPrefix+" --tls-fp SHA256:from-callback") {
			t.Fatalf("callback TLS FP missing:\n%s", outCB)
		}

		outHub := runAddNode(Options{
			Hub: &fakeHubWithTLS{
				fakeHub: fakeHub{token: "join-tok-42"},
				tlsFP:   "SHA256:from-hub-iface",
			},
		})
		if !strings.Contains(outHub, wantPrefix+" --tls-fp SHA256:from-hub-iface") {
			t.Fatalf("hub interface TLS FP missing:\n%s", outHub)
		}
	})

	t.Run("omits_tls_fp_when_unavailable_but_keeps_sudo", func(t *testing.T) {
		out := runAddNode(Options{})
		if !strings.Contains(out, wantPrefix) {
			t.Fatalf("expected sudo sh -s -- join command:\n%s", out)
		}
		if strings.Contains(out, "--tls-fp") {
			t.Fatalf("unexpected --tls-fp when no CA pin is configured:\n%s", out)
		}
	})
}
