package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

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
