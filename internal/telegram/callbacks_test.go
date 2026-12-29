package telegram

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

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

func TestBotNotMeNodeScopedCallbackAndInvalidRejection(t *testing.T) {
	var (
		mu       sync.Mutex
		answered []string
		sentText []string
		markups  []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if strings.HasSuffix(r.URL.Path, "/answerCallbackQuery") {
			txt, _ := body["text"].(string)
			answered = append(answered, txt)
		} else if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			txt, _ := body["text"].(string)
			sentText = append(sentText, txt)
			if rm, ok := body["reply_markup"]; ok {
				raw, _ := json.Marshal(rm)
				markups = append(markups, string(raw))
			}
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	}))
	defer srv.Close()

	var (
		calledNode string
		calledIP   string
		localCalls int
	)
	bot := New(Options{
		Config: config.TelegramConfig{BotToken: "tok-notme", AllowedChatIDs: []int64{1001}},
		Client: NewClient("tok-notme", WithBaseURL(srv.URL)),
		NodeID: "hub-main",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Callbacks: Callbacks{
			OnBanIP: func(_ context.Context, _ string, _ string) error {
				localCalls++
				return nil
			},
			OnBanIPOnNode: func(_ context.Context, nodeID, ip, _ string) error {
				calledNode = nodeID
				calledIP = ip
				return nil
			},
		},
	})

	ctx := context.Background()
	if err := bot.NotifyOwnerSSHLogin(ctx, "edge-remote-1", "root", "203.0.113.55", "SHA256:keyfp"); err != nil {
		t.Fatalf("NotifyOwnerSSHLogin: %v", err)
	}

	mu.Lock()
	var markupJSON string
	if len(markups) == 1 {
		markupJSON = markups[0]
	}
	mu.Unlock()

	if !strings.Contains(markupJSON, "act:notme:edge-remote-1|203.0.113.55") {
		t.Fatalf("expected node-scoped callback data in keyboard, got %s", markupJSON)
	}

	// Clicking the encoded callback MUST route to edge-remote-1, NOT hub-main, and NOT call legacy OnBanIP.
	bot.HandleUpdate(ctx, Update{
		UpdateID: 1,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-1",
			From:    User{ID: 1001},
			Message: &Message{MessageID: 1, Chat: Chat{ID: 1001, Type: "private"}},
			Data:    "act:notme:edge-remote-1|203.0.113.55",
		},
	})
	if calledNode != "edge-remote-1" || calledIP != "203.0.113.55" {
		t.Fatalf("OnBanIPOnNode got (%q, %q), want (edge-remote-1, 203.0.113.55)", calledNode, calledIP)
	}
	if localCalls != 0 {
		t.Fatalf("expected legacy OnBanIP not called when OnBanIPOnNode is wired, got %d", localCalls)
	}

	// Malformed CIDR / garbage IP in notme callback MUST be rejected before OnBanIPOnNode.
	calledNode, calledIP = "", ""
	bot.HandleUpdate(ctx, Update{
		UpdateID: 2,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-2",
			From:    User{ID: 1001},
			Message: &Message{MessageID: 1, Chat: Chat{ID: 1001, Type: "private"}},
			Data:    "act:notme:edge-remote-1|203.0.113.0/24",
		},
	})
	if calledNode != "" || calledIP != "" {
		t.Fatalf("invalid CIDR target should have been rejected, got (%q, %q)", calledNode, calledIP)
	}

	// Legacy callback without node| prefix falls back cleanly to bot local nodeID.
	bot.HandleUpdate(ctx, Update{
		UpdateID: 3,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-3",
			From:    User{ID: 1001},
			Message: &Message{MessageID: 1, Chat: Chat{ID: 1001, Type: "private"}},
			Data:    "act:notme:198.51.100.77",
		},
	})
	if calledNode != "hub-main" || calledIP != "198.51.100.77" {
		t.Fatalf("legacy notme got (%q, %q), want (hub-main, 198.51.100.77)", calledNode, calledIP)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sentText) < 2 || !strings.Contains(sentText[1], "edge-remote-1") {
		t.Fatalf("expected confirmation message naming target node edge-remote-1, got %v", sentText)
	}
	if len(answered) < 3 {
		t.Fatalf("expected 3 answered callbacks, got %v", answered)
	}
}
