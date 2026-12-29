package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

// atomicFakeStore wraps fakeStore and implements core.IncidentAtomicStore
// so tests can verify narrow TGMessageID updates and CAS resolve claiming.
type atomicFakeStore struct {
	*fakeStore
	updateTGCalls atomic.Int32
	saveIncCalls  atomic.Int32
	claimCalls    atomic.Int32
	claimErr      error
}

var _ core.IncidentAtomicStore = (*atomicFakeStore)(nil)

func newAtomicFakeStore() *atomicFakeStore {
	return &atomicFakeStore{fakeStore: newFakeStore()}
}

func (s *atomicFakeStore) SaveIncident(ctx context.Context, inc *core.Incident) error {
	s.saveIncCalls.Add(1)
	return s.fakeStore.SaveIncident(ctx, inc)
}

func (s *atomicFakeStore) UpdateIncidentTGMessageID(_ context.Context, id string, msgID int) error {
	s.updateTGCalls.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.TGMessageID = int64(msgID)
	return nil
}

func (s *atomicFakeStore) ClaimIncidentForResolve(_ context.Context, id string) (bool, error) {
	s.claimCalls.Add(1)
	if s.claimErr != nil {
		return false, s.claimErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[id]
	if !ok {
		return false, core.ErrNotFound
	}
	if inc.Status != core.IncidentStatusOpen {
		return false, nil
	}
	inc.Status = core.IncidentStatusResolving
	return true, nil
}

func (s *atomicFakeStore) ResetOrphanedResolvingIncidents(_ context.Context) (int64, error) {
	return 0, nil
}

func (s *atomicFakeStore) SaveTriageResult(_ context.Context, _ core.Incident) error {
	return nil
}

func (s *atomicFakeStore) ListActiveTamperIncidents(_ context.Context, _ string, _ []string) ([]core.Incident, error) {
	return nil, nil
}

func TestCloudOffAndConcurrentCloudLockOffSharedLock(t *testing.T) {
	srv := newMockTGServer(t, "tok-cloud")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	lockEntered := make(chan struct{})
	releaseLock := make(chan struct{})
	var lockCalls, offCalls atomic.Int32
	var offNode string

	cbs := Callbacks{
		OnCloudLock: func(_ context.Context, nodeID string) (string, error) {
			lockCalls.Add(1)
			close(lockEntered)
			<-releaseLock
			return "locked " + nodeID, nil
		},
		OnCloudSnapOff: func(_ context.Context, nodeID string) (string, error) {
			offCalls.Add(1)
			offNode = nodeID
			return "snap-42 powered off", nil
		},
	}

	bot := newTestBot(t, srv, newFakeStore(), nil, nil, cbs, now)
	bot.now = func() time.Time { return now }

	// 1. Unprompted confirm_cloudoff must FAIL CLOSED.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      1,
		CallbackQuery: privateCB("cb-unprompted-off", 1001, 10, "act:confirm_cloudoff:node-z"),
	})
	if offCalls.Load() != 0 {
		t.Fatalf("expected unprompted confirm_cloudoff to fail closed, got %d calls", offCalls.Load())
	}

	// 2. Prompt cloudoff, verify wrong verb with that nonce fails closed, then confirm with right verb.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      2,
		CallbackQuery: privateCB("cb-off-prompt", 1001, 10, "act:cloudoff:node-z"),
	})
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 prompt sendMessage, got %d", len(sends))
	}
	confirmOffData, cancelOffData := extractPromptCallbacks(t, sends[0])
	if !strings.HasPrefix(confirmOffData, "act:confirm_cloudoff:") {
		t.Fatalf("unexpected confirmOffData: %q", confirmOffData)
	}
	offNonce := strings.TrimPrefix(confirmOffData, "act:confirm_cloudoff:")

	// Attempting to replay a cloudoff nonce against confirm_cloudlock must FAIL CLOSED.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-wrong-verb", 1001, 11, "act:confirm_cloudlock:"+offNonce),
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected verb-mismatch nonce to fail closed, got lockCalls=%d", lockCalls.Load())
	}

	// Confirming cloudoff with the valid nonce succeeds once.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      4,
		CallbackQuery: privateCB("cb-off-confirm", 1001, 11, confirmOffData),
	})
	if offCalls.Load() != 1 || offNode != "node-z" {
		t.Fatalf("expected OnCloudSnapOff(node-z) once, got calls=%d node=%q", offCalls.Load(), offNode)
	}

	// Replaying the same cloudoff nonce or canceling afterward must FAIL CLOSED.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      5,
		CallbackQuery: privateCB("cb-off-replay", 1001, 11, confirmOffData),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      6,
		CallbackQuery: privateCB("cb-off-cancel", 1001, 11, cancelOffData),
	})
	if offCalls.Load() != 1 {
		t.Fatalf("expected replayed confirm_cloudoff to fail closed, got %d", offCalls.Load())
	}

	// 3. Shared "cloud-action:<nodeID>" lock prevents concurrent cloudlock + cloudoff on the same node!
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      7,
		CallbackQuery: privateCB("cb-p-lock", 1001, 12, "act:cloudlock:node-shared"),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      8,
		CallbackQuery: privateCB("cb-p-off", 1001, 13, "act:cloudoff:node-shared"),
	})
	pSends := srv.getCalls("sendMessage")
	if len(pSends) != 2 {
		t.Fatalf("expected 2 prompt messages, got %d", len(pSends))
	}
	lockConfirm, _ := extractPromptCallbacks(t, pSends[0])
	offConfirm, _ := extractPromptCallbacks(t, pSends[1])

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		bot.HandleUpdate(context.Background(), Update{
			UpdateID:      9,
			CallbackQuery: privateCB("cb-run-lock", 1001, 14, lockConfirm),
		})
	}()
	select {
	case <-lockEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnCloudLock did not start")
	}

	// While cloudlock is running on node-shared, confirm_cloudoff on node-shared must be blocked!
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      10,
		CallbackQuery: privateCB("cb-run-off-concurrent", 1001, 15, offConfirm),
	})
	close(releaseLock)
	wg.Wait()

	if lockCalls.Load() != 1 {
		t.Fatalf("expected lockCalls=1, got %d", lockCalls.Load())
	}
	if offCalls.Load() != 1 {
		t.Fatalf("expected concurrent cloudoff on same node to be blocked by shared cloud-action lock, got offCalls=%d", offCalls.Load())
	}

	// 4. cloudConfirms map is strictly capped at maxCloudConfirmEntries (512).
	for i := 0; i < maxCloudConfirmEntries+40; i++ {
		if _, err := bot.recordCloudConfirmPrompt("confirm_cloudlock", fmt.Sprintf("node-%d", i), 1001); err != nil {
			t.Fatalf("recordCloudConfirmPrompt(%d): %v", i, err)
		}
	}
	bot.mu.Lock()
	nPending := len(bot.cloudConfirms)
	bot.mu.Unlock()
	if nPending > maxCloudConfirmEntries {
		t.Fatalf("cloudConfirms len = %d, want <= %d", nPending, maxCloudConfirmEntries)
	}
}

func TestShortIDHashPrefixLRUAndStorePersistence(t *testing.T) {
	srv := newMockTGServer(t, "tok-short")
	st := newFakeStore()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	bot1 := newTestBot(t, srv, st, nil, nil, Callbacks{}, now)

	// 1. Short target starting with '#' MUST still be aliased so resolveCallbackTarget doesn't mistake it for an expired alias.
	cbData := bot1.callbackData("cloudlock", "#edge-node")
	rawArg := strings.TrimPrefix(cbData, "act:cloudlock:")
	if rawArg == "#edge-node" {
		t.Fatalf("expected '#'-prefixed target to be aliased, got raw %q", cbData)
	}
	resolved, ok := bot1.resolveCallbackTarget(rawArg)
	if !ok || resolved != "#edge-node" {
		t.Fatalf("resolveCallbackTarget(%q) = (%q, %v), want (#edge-node, true)", rawArg, resolved, ok)
	}

	// 2. Persisted short alias survives Bot restart (brand-new Bot sharing same Store).
	longNode := "prod-eu-central-very-long-fqdn-exceeding-sixty-four-bytes-1234567890.internal"
	longCB := bot1.callbackData("cloudlock", longNode)
	longAlias := strings.TrimPrefix(longCB, "act:cloudlock:")
	bot2 := newTestBot(t, srv, st, nil, nil, Callbacks{}, now)
	gotAfterRestart, ok := bot2.resolveCallbackTarget(longAlias)
	if !ok || gotAfterRestart != longNode {
		t.Fatalf("short alias did not survive restart via Store: got (%q, %v), want (%q, true)", gotAfterRestart, ok, longNode)
	}

	// 3. LRU refresh on lookup keeps accessed entry alive while evicting the least-recently-used one.
	botLRU := newTestBot(t, srv, newFakeStore(), nil, nil, Callbacks{}, now)
	firstArg := "long-lru-item-0000-" + strings.Repeat("x", 60)
	secondArg := "long-lru-item-0001-" + strings.Repeat("y", 60)
	firstTok := strings.TrimPrefix(botLRU.callbackData("resolve", firstArg), "act:resolve:")
	secondTok := strings.TrimPrefix(botLRU.callbackData("resolve", secondArg), "act:resolve:")
	for i := 2; i < maxTrackedEntries; i++ {
		_ = botLRU.callbackData("resolve", fmt.Sprintf("long-lru-item-%04d-%s", i, strings.Repeat("z", 55)))
	}
	// Access firstTok so it becomes MRU; secondTok is now the oldest (LRU).
	if got, ok := botLRU.resolveCallbackTarget(firstTok); !ok || got != firstArg {
		t.Fatalf("expected firstTok to resolve before overflow, got (%q, %v)", got, ok)
	}
	// Trigger 1 eviction.
	_ = botLRU.callbackData("resolve", "long-lru-overflow-"+strings.Repeat("w", 60))

	if _, ok := botLRU.resolveCallbackTarget(secondTok); ok {
		t.Fatal("expected unaccessed LRU entry secondTok to be evicted")
	}
	if got, ok := botLRU.resolveCallbackTarget(firstTok); !ok || got != firstArg {
		t.Fatalf("expected recently accessed firstTok to remain cached, got (%q, %v)", got, ok)
	}
}

func TestWaitForPairedChatIDAndTakeoverDefenses(t *testing.T) {
	nonce1, err := GeneratePairingNonce()
	if err != nil || len(nonce1) != 32 {
		t.Fatalf("GeneratePairingNonce() = (%q, %v), want 32-char hex", nonce1, err)
	}
	nonce2, err := GeneratePairingNonce()
	if err != nil || nonce1 == nonce2 {
		t.Fatalf("expected unique cryptographic nonces, got %q == %q (err=%v)", nonce1, nonce2, err)
	}

	srv := newMockTGServer(t, "pair-tok")
	client := NewClient("pair-tok", WithBaseURL(srv.server.URL))
	fixedNow := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	client.nowFn = func() time.Time { return fixedNow }

	// Empty nonce must fail closed immediately.
	if _, _, err := WaitForPairedChatIDWithClient(context.Background(), client, "   "); err == nil {
		t.Fatal("expected empty pairing nonce to be rejected")
	}

	// Pre-setup backlog update with the exact nonce must STILL be drained and ignored.
	srv.enqueueUpdates(Update{
		UpdateID: 50,
		Message: &Message{
			MessageID: 1,
			From:      &User{ID: 666, Username: "backlog_attacker"},
			Chat:      Chat{ID: 666, Type: "private", Username: "backlog_attacker"},
			Date:      fixedNow.Unix(),
			Text:      "/start " + nonce1,
		},
	})

	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if len(srv.getCalls("getUpdates")) >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Enqueue adversarial updates followed by the legitimate paired owner /start.
		srv.enqueueUpdates(
			// Group chat with valid nonce -> must be rejected.
			Update{
				UpdateID: 51,
				Message: &Message{
					MessageID: 2,
					From:      &User{ID: 101, Username: "group_user"},
					Chat:      Chat{ID: -100123, Type: "supergroup", Title: "Ops"},
					Date:      fixedNow.Unix(),
					Text:      "/start " + nonce1,
				},
			},
			// Bot sender -> must be rejected.
			Update{
				UpdateID: 52,
				Message: &Message{
					MessageID: 3,
					From:      &User{ID: 102, IsBot: true, Username: "evil_bot"},
					Chat:      Chat{ID: 102, Type: "private"},
					Date:      fixedNow.Unix(),
					Text:      "/start " + nonce1,
				},
			},
			// Nil From -> must be rejected.
			Update{
				UpdateID: 53,
				Message: &Message{
					MessageID: 4,
					From:      nil,
					Chat:      Chat{ID: 103, Type: "private"},
					Date:      fixedNow.Unix(),
					Text:      "/start " + nonce1,
				},
			},
			// Stale Date -> must be rejected.
			Update{
				UpdateID: 54,
				Message: &Message{
					MessageID: 5,
					From:      &User{ID: 104, Username: "stale_user"},
					Chat:      Chat{ID: 104, Type: "private"},
					Date:      fixedNow.Unix() - 10,
					Text:      "/start " + nonce1,
				},
			},
			// Missing nonce -> must be rejected.
			Update{
				UpdateID: 55,
				Message: &Message{
					MessageID: 6,
					From:      &User{ID: 105, Username: "no_nonce"},
					Chat:      Chat{ID: 105, Type: "private"},
					Date:      fixedNow.Unix(),
					Text:      "/start",
				},
			},
			// Wrong nonce -> must be rejected.
			Update{
				UpdateID: 56,
				Message: &Message{
					MessageID: 7,
					From:      &User{ID: 106, Username: "wrong_nonce"},
					Chat:      Chat{ID: 106, Type: "private"},
					Date:      fixedNow.Unix(),
					Text:      "/start deadbeef",
				},
			},
			// Legitimate owner with exact nonce -> must succeed!
			Update{
				UpdateID: 57,
				Message: &Message{
					MessageID: 8,
					From:      &User{ID: 888999, Username: "real_owner"},
					Chat:      Chat{ID: 888999, Type: "private", Username: "real_owner"},
					Date:      fixedNow.Unix(),
					Text:      "/start " + nonce1,
				},
			},
		)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	chatID, label, err := WaitForPairedChatIDWithClient(ctx, client, nonce1)
	if err != nil {
		t.Fatalf("WaitForPairedChatIDWithClient: %v", err)
	}
	if chatID != 888999 || label != "@real_owner" {
		t.Fatalf("got (%d, %q), want (888999, @real_owner)", chatID, label)
	}
	if srv.pendingUpdatesCount() != 0 {
		t.Fatalf("expected offset ack before return to clear pending updates, got %d", srv.pendingUpdatesCount())
	}
}

func TestAuthHardeningAllowedUsersGroupsAndOtherBotCommands(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// 1. Group chat WITHOUT AllowedUserIDs must FAIL CLOSED for both messages and callbacks.
	srvNoUsers := newMockTGServer(t, "tok-group-closed")
	agClosed := &fakeAgent{askReply: "nope"}
	botGroupClosed := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srvNoUsers.tokenStr,
			AllowedChatIDs: []int64{-100555},
		},
		Client: NewClient(srvNoUsers.tokenStr, WithBaseURL(srvNoUsers.server.URL)),
		Store:  newFakeStore(),
		Agent:  agClosed,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})
	botGroupClosed.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/stop",
		},
	})
	botGroupClosed.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-grp-closed",
			From:    User{ID: 5001, Username: "alice"},
			Message: &Message{MessageID: 2, Chat: Chat{ID: -100555, Type: "supergroup"}},
			Data:    "act:inspect:inc-1",
		},
	})
	if agClosed.IsPaused() || len(srvNoUsers.getCalls("sendMessage")) != 0 || len(srvNoUsers.getCalls("answerCallbackQuery")) != 0 {
		t.Fatal("expected group chat without AllowedUserIDs to fail closed")
	}

	// 2. Group chat WITH AllowedUserIDs: enforces From.ID, !IsBot, !nil, @other_bot rejection,
	// group mention/reply gating, and per-user AskChat scope tg:<chatID>:<fromID>.
	srvGrp := newMockTGServer(t, "tok-group-auth")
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
		_, _ = fmt.Fprintf(w, `{"model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"reply-%d"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, idx)
	}))
	defer llmSrv.Close()

	memStore := store.NewMemoryStore()
	defer memStore.Close()
	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", BaseURL: llmSrv.URL, Model: "m"}, memStore)
	realEng := agent.New(router, nil, memStore, bus.New())

	botGrp := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srvGrp.tokenStr,
			AllowedChatIDs: []int64{-100555},
			AllowedUserIDs: []int64{5001, 5002},
		},
		Client: NewClient(srvGrp.tokenStr, WithBaseURL(srvGrp.server.URL)),
		Store:  memStore,
		Agent:  realEng,
		NodeID: "prod-1",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	// Unauthorized user 9999 in allowed group -> dropped.
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 1,
			From:      &User{ID: 9999, Username: "rogue"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/stop",
		},
	})
	// Bot account (even with allowlisted ID 5001) -> dropped.
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		Message: &Message{
			MessageID: 2,
			From:      &User{ID: 5001, IsBot: true, Username: "webhook_bot"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/stop",
		},
	})
	// Nil From -> dropped.
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 3,
		Message: &Message{
			MessageID: 3,
			From:      nil,
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/stop",
		},
	})
	// Command addressed to @other_bot -> ignored (agent NOT paused, no reply).
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 4,
		Message: &Message{
			MessageID: 4,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/stop@other_bot",
		},
	})
	// Plain text in group WITHOUT mentioning or replying to bot -> ignored (0 LLM calls).
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 5,
		Message: &Message{
			MessageID: 5,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "hey team did anyone deploy?",
		},
	})
	if realEng.IsPaused() || len(srvGrp.getCalls("sendMessage")) != 0 {
		t.Fatalf("expected unauthorized/other_bot/unmentioned group messages to be ignored, paused=%v sends=%d", realEng.IsPaused(), len(srvGrp.getCalls("sendMessage")))
	}

	// Command addressed to our own bot (@vigil_test_bot from mock getMe) -> accepted!
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 6,
		Message: &Message{
			MessageID: 6,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "/help@vigil_test_bot",
		},
	})
	if len(srvGrp.getCalls("sendMessage")) != 1 {
		t.Fatalf("expected /help@vigil_test_bot to succeed, got %d sends", len(srvGrp.getCalls("sendMessage")))
	}

	// Plain text mentioning @vigil_test_bot by user 5001 -> routed to AskChat.
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 7,
		Message: &Message{
			MessageID: 7,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "@vigil_test_bot why is cpu high?",
		},
	})
	// Plain text replying to bot (ID 42) by user 5002 in the SAME group -> isolated history!
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 8,
		Message: &Message{
			MessageID: 8,
			From:      &User{ID: 5002, Username: "bob"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "check memory usage",
			ReplyToMessage: &Message{
				MessageID: 6,
				From:      &User{ID: 42, IsBot: true, Username: "vigil_test_bot"},
			},
		},
	})
	// Follow-up by user 5001 -> must see user 5001's history (4 messages), not user 5002's!
	botGrp.HandleUpdate(context.Background(), Update{
		UpdateID: 9,
		Message: &Message{
			MessageID: 9,
			From:      &User{ID: 5001, Username: "alice"},
			Chat:      Chat{ID: -100555, Type: "supergroup"},
			Text:      "@vigil_test_bot follow up on cpu",
		},
	})

	mu.Lock()
	if len(llmCalls) != 3 {
		mu.Unlock()
		t.Fatalf("expected 3 LLM calls for group mention/reply, got %d", len(llmCalls))
	}
	if len(llmCalls[1]) != 2 {
		mu.Unlock()
		t.Fatalf("user 5002 in same group should have isolated history (2 msgs), got %d", len(llmCalls[1]))
	}
	if len(llmCalls[2]) != 4 {
		mu.Unlock()
		t.Fatalf("user 5001 follow-up should retain own history (4 msgs), got %d", len(llmCalls[2]))
	}
	mu.Unlock()

	// 3. Bot.Run poll loop rejects From == nil even in a private chat.
	srvPoll := newMockTGServer(t, "tok-poll-from")
	agPoll := &fakeAgent{}
	botPoll := newTestBot(t, srvPoll, newFakeStore(), agPoll, nil, Callbacks{}, now)
	if botPoll.isUpdateAllowed(Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 1, From: nil, Chat: Chat{ID: 1001, Type: "private"}, Text: "/stop"},
	}) {
		t.Fatal("expected Bot.Run isUpdateAllowed to drop From == nil even in private chat")
	}
	if botPoll.isStopUpdate(context.Background(), Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 2, "/stop@other_bot"),
	}) {
		t.Fatal("expected isStopUpdate to reject /stop@other_bot")
	}
}

func TestPersistedOffsetDestructivePreAckAndStaleMessageDrop(t *testing.T) {
	srv := newMockTGServer(t, "tok-offset")
	st := newFakeStore()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// Pre-persist last_update_id = 100 in Store.
	if err := st.SetBaseline(context.Background(), telegramOffsetBaselineKey, "100"); err != nil {
		t.Fatal(err)
	}

	stopHandled := make(chan struct{})
	var stopPreAcked atomic.Bool
	ag := &fakeAgent{
		onCancel: func() {
			// Verify getUpdates already confirmed offset >= 102 BEFORE /stop executed!
			for _, c := range srv.getCalls("getUpdates") {
				if off, ok := c.Body["offset"].(float64); ok && int64(off) >= 102 {
					stopPreAcked.Store(true)
					break
				}
			}
			select {
			case <-stopHandled:
			default:
				close(stopHandled)
			}
		},
	}

	bot := newTestBot(t, srv, st, ag, nil, Callbacks{}, now)

	// Enqueue:
	// - Update 99 (already before persisted offset 101 -> never delivered)
	// - Update 101: stale /help (10 minutes old -> must be dropped!)
	// - Update 102: fresh /stop (must be pre-acked before CancelAll runs!)
	srv.enqueueUpdates(
		Update{
			UpdateID: 99,
			Message: &Message{
				MessageID: 1,
				From:      &User{ID: 1001},
				Chat:      Chat{ID: 1001, Type: "private"},
				Date:      now.Unix(),
				Text:      "/help",
			},
		},
		Update{
			UpdateID: 101,
			Message: &Message{
				MessageID: 2,
				From:      &User{ID: 1001},
				Chat:      Chat{ID: 1001, Type: "private"},
				Date:      now.Add(-10 * time.Minute).Unix(),
				Text:      "/help",
			},
		},
		Update{
			UpdateID: 102,
			Message: &Message{
				MessageID: 3,
				From:      &User{ID: 1001},
				Chat:      Chat{ID: 1001, Type: "private"},
				Date:      now.Add(-30 * time.Second).Unix(),
				Text:      "/stop",
			},
		},
	)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- bot.Run(ctx)
	}()

	select {
	case <-stopHandled:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for fresh /stop")
	}
	cancel()
	<-runDone

	if !stopPreAcked.Load() {
		t.Fatal("expected /stop offset to be pre-acked via getUpdates BEFORE CancelAll executed")
	}
	bl, err := st.GetBaseline(context.Background(), telegramOffsetBaselineKey)
	if err != nil || bl == nil || bl.ValueJSON != "102" {
		t.Fatalf("expected persisted telegram:last_update_id=102, got bl=%+v err=%v", bl, err)
	}
	// Stale /help (update 101) and old /help (update 99) must NOT have triggered help messages.
	for _, s := range srv.getCalls("sendMessage") {
		txt, _ := s.Body["text"].(string)
		if strings.Contains(txt, "Control Commands") {
			t.Fatalf("stale or pre-offset /help was unexpectedly executed: %s", txt)
		}
	}
	// Direct HandleUpdate must also drop stale messages > 5m old.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 103,
		Message: &Message{
			MessageID: 4,
			From:      &User{ID: 1001},
			Chat:      Chat{ID: 1001, Type: "private"},
			Date:      now.Add(-6 * time.Minute).Unix(),
			Text:      "/help",
		},
	})
	if len(srv.getCalls("sendMessage")) != 0 {
		t.Fatal("expected direct HandleUpdate to drop stale message older than 5m")
	}
}

func TestIncidentAtomicStoreTGMessageIDAndClaimCASAndDisable(t *testing.T) {
	srv := newMockTGServer(t, "tok-atomic")
	st := newAtomicFakeStore()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// 1. NotifyIncident uses narrow UpdateIncidentTGMessageID instead of full-row SaveIncident,
	// so concurrent status updates (e.g. Web UI resolving the incident) are NEVER clobbered back to "open"!
	inc := &core.Incident{
		ID:       "inc-atomic-1",
		NodeID:   "web-1",
		Title:    "High CPU",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(context.Background(), inc)
	st.saveIncCalls.Store(0)

	// Simulate Web UI resolving inc-atomic-1 while NotifyIncident holds a stale open copy.
	_ = st.UpdateIncidentStatus(context.Background(), inc.ID, core.IncidentStatusResolved)
	staleCopy := *inc
	staleCopy.Status = core.IncidentStatusOpen

	bot := newTestBot(t, srv, st, nil, nil, Callbacks{}, now)
	if err := bot.NotifyIncident(context.Background(), &staleCopy); err != nil {
		t.Fatalf("NotifyIncident: %v", err)
	}
	if st.updateTGCalls.Load() != 1 || st.saveIncCalls.Load() != 0 {
		t.Fatalf("expected UpdateIncidentTGMessageID=1 and SaveIncident=0, got update=%d save=%d", st.updateTGCalls.Load(), st.saveIncCalls.Load())
	}
	stored, _ := st.GetIncident(context.Background(), inc.ID)
	if stored.Status != core.IncidentStatusResolved {
		t.Fatalf("NotifyIncident clobbered resolved status back to %q", stored.Status)
	}
	if stored.TGMessageID == 0 {
		t.Fatal("expected TGMessageID to be persisted")
	}

	// 2. Concurrent NotifyIncident calls for the same inc.ID are serialized (1 sendMessage + 1 editMessageText, not 2 sends!).
	srv.resetCalls()
	concInc := &core.Incident{ID: "inc-conc", NodeID: "web-1", Title: "Burst", Severity: core.SeverityHigh, Status: core.IncidentStatusOpen}
	_ = st.SaveIncident(context.Background(), concInc)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cp := *concInc
			_ = bot.NotifyIncident(context.Background(), &cp)
		}()
	}
	wg.Wait()
	if sends := srv.getCalls("sendMessage"); len(sends) != 1 {
		t.Fatalf("expected per-incident lock to prevent duplicate cards (1 sendMessage), got %d", len(sends))
	}

	// 3. cbResolve uses ClaimIncidentForResolve CAS and reverts to open on ExecuteResolve error.
	ag := &fakeAgent{resolveErr: errors.New("llm timeout")}
	bot2 := newTestBot(t, srv, st, ag, nil, Callbacks{}, now)
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-cas-fail", NodeID: "web-1", Status: core.IncidentStatusOpen})
	bot2.HandleUpdate(context.Background(), Update{
		UpdateID:      1,
		CallbackQuery: privateCB("cb-cas-fail", 1001, 10, "act:resolve:inc-cas-fail"),
	})
	afterErr, _ := st.GetIncident(context.Background(), "inc-cas-fail")
	if afterErr.Status != core.IncidentStatusOpen {
		t.Fatalf("expected failed ExecuteResolve to revert claimed resolving status to open, got %q", afterErr.Status)
	}
	if st.claimCalls.Load() != 1 {
		t.Fatalf("expected ClaimIncidentForResolve called once, got %d", st.claimCalls.Load())
	}

	// 4. cbDisable with OnDisableService callback: claims via CAS, executes once, rejects closed/second tap!
	var disableCalls atomic.Int32
	botDisable := newTestBot(t, srv, st, ag, nil, Callbacks{
		OnDisableService: func(_ context.Context, inc *core.Incident) (string, error) {
			disableCalls.Add(1)
			return "disabled nginx.service", nil
		},
	}, now)
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-dis-1", NodeID: "web-1", Status: core.IncidentStatusOpen})
	botDisable.HandleUpdate(context.Background(), Update{
		UpdateID:      2,
		CallbackQuery: privateCB("cb-dis-1", 1001, 11, "act:disable:inc-dis-1"),
	})
	botDisable.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-dis-2", 1001, 11, "act:disable:inc-dis-1"),
	})
	if disableCalls.Load() != 1 {
		t.Fatalf("expected OnDisableService called once (second rejected as closed), got %d", disableCalls.Load())
	}
	disStored, _ := st.GetIncident(context.Background(), "inc-dis-1")
	if disStored.Status != core.IncidentStatusResolved {
		t.Fatalf("expected inc-dis-1 status resolved after disable, got %q", disStored.Status)
	}

	// 5. cbDisable without OnDisableService delegates to cbResolve(ActionDisableService).
	agOK := &fakeAgent{}
	botDisResolve := newTestBot(t, srv, st, agOK, nil, Callbacks{}, now)
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-dis-agent", NodeID: "web-1", Status: core.IncidentStatusOpen})
	botDisResolve.HandleUpdate(context.Background(), Update{
		UpdateID:      4,
		CallbackQuery: privateCB("cb-dis-ag", 1001, 12, "act:disable:inc-dis-agent"),
	})
	if len(agOK.resolvedIDs) != 1 || agOK.resolvedActs[0] != core.ActionDisableService {
		t.Fatalf("expected cbDisable fallback to ExecuteResolve(ActionDisableService), got ids=%v acts=%v", agOK.resolvedIDs, agOK.resolvedActs)
	}
}

func TestCbTrustCbMuteClosedGuardsErrorsBusAndMultiChatEdit(t *testing.T) {
	srv := newMockTGServer(t, "tok-trust-mute")
	st := newFakeStore()
	evBus := bus.New()
	subCh, unsub := evBus.Subscribe(8)
	defer unsub()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	bot := New(Options{
		Config: config.TelegramConfig{
			BotToken:       srv.tokenStr,
			AllowedChatIDs: []int64{1001, 2002},
		},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Store:  st,
		Bus:    evBus,
		NodeID: "hub-prod-9",
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	// 1. Closed incidents (resolved/contained/resolving/ignored/muted) must be rejected by cbTrust and cbMute.
	for _, status := range []string{
		core.IncidentStatusResolved,
		core.IncidentStatusContained,
		core.IncidentStatusResolving,
		core.IncidentStatusIgnored,
		core.IncidentStatusMuted,
	} {
		id := "inc-closed-" + status
		_ = st.SaveIncident(context.Background(), &core.Incident{ID: id, NodeID: "n1", Fingerprint: "fp-" + status, Status: status})
		bot.HandleUpdate(context.Background(), Update{UpdateID: 1, CallbackQuery: privateCB("cb-t-"+status, 1001, 10, "act:trust:"+id)})
		bot.HandleUpdate(context.Background(), Update{UpdateID: 2, CallbackQuery: privateCB("cb-m-"+status, 1001, 10, "act:mute:"+id)})
	}
	if len(st.trust) != 0 {
		t.Fatalf("expected 0 trust rules created for closed incidents, got %d", len(st.trust))
	}

	// 2. cbMute checks SaveTrustRule error: must NOT mark muted or report success on DB error!
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-mute-err", NodeID: "n1", Fingerprint: "fp-err", Status: core.IncidentStatusOpen})
	st.saveTrustErr = errors.New("disk full")
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{UpdateID: 3, CallbackQuery: privateCB("cb-m-err", 1001, 10, "act:mute:inc-mute-err")})
	st.saveTrustErr = nil

	stillOpen, _ := st.GetIncident(context.Background(), "inc-mute-err")
	if stillOpen.Status != core.IncidentStatusOpen {
		t.Fatalf("expected inc-mute-err to remain open when SaveTrustRule fails, got %q", stillOpen.Status)
	}
	answers := srv.getCalls("answerCallbackQuery")
	if len(answers) != 1 || answers[0].Body["text"] != enStrings.CbMuteErrorToast {
		t.Fatalf("expected CbMuteErrorToast on SaveTrustRule failure, got %+v", answers)
	}

	// 3. Successful cbMute from secondary chat 2002 (while primary inc.TGMessageID == 0)
	// must publish incident_updated on bus, edit msg 777 in chat 2002, and NOT send a new card to chat 1001!
	_ = st.SaveIncident(context.Background(), &core.Incident{ID: "inc-mute-ok", NodeID: "n1", Fingerprint: "fp-ok", Status: core.IncidentStatusOpen, TGMessageID: 0})
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      4,
		CallbackQuery: privateCB("cb-m-ok", 2002, 777, "act:mute:inc-mute-ok"),
	})
	select {
	case ev := <-subCh:
		if ev.Type != "incident_updated" || ev.IncidentID != "inc-mute-ok" {
			t.Fatalf("unexpected bus event from cbMute: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("expected cbMute to publish incident_updated event on bus")
	}
	edits := srv.getCalls("editMessageText")
	if len(edits) != 1 || int64(edits[0].Body["chat_id"].(float64)) != 2002 || int64(edits[0].Body["message_id"].(float64)) != 777 {
		t.Fatalf("expected secondary chat msg 777 edited on cbMute, got edits=%+v", edits)
	}
	if sends := srv.getCalls("sendMessage"); len(sends) != 0 {
		t.Fatalf("expected 0 new sendMessage cards to primary chat on mute, got %+v", sends)
	}
}

func TestBotNodeIDFallbackPanicRecoveryAndActionDeadline(t *testing.T) {
	srv := newMockTGServer(t, "tok-node-panic")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// 1. Empty inc.NodeID / empty tamper nodeID uses bot.nodeID ("hub-prod-9") instead of hardcoded "local".
	bot := New(Options{
		Config: config.TelegramConfig{BotToken: srv.tokenStr, AllowedChatIDs: []int64{1001}},
		Client: NewClient(srv.tokenStr, WithBaseURL(srv.server.URL)),
		Store:  newFakeStore(),
		NodeID: "hub-prod-9",
		Callbacks: Callbacks{
			OnScan: func(_ context.Context) (string, error) {
				panic("simulated handler panic")
			},
			OnUndo: func(ctx context.Context, _ string) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			},
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:    func() time.Time { return now },
	})

	if err := bot.NotifyIncident(context.Background(), &core.Incident{
		ID:       "inc-nonode",
		NodeID:   "",
		Title:    "Crit",
		Severity: core.SeverityCritical,
		Status:   core.IncidentStatusOpen,
	}); err != nil {
		t.Fatalf("NotifyIncident: %v", err)
	}
	if err := bot.NotifyTamperAlert(context.Background(), "", "Tamper", "file changed"); err != nil {
		t.Fatalf("NotifyTamperAlert: %v", err)
	}
	sends := srv.getCalls("sendMessage")
	if len(sends) != 2 {
		t.Fatalf("expected 2 sendMessage calls, got %d", len(sends))
	}
	for i, s := range sends {
		raw, _ := json.Marshal(s.Body["reply_markup"])
		if !strings.Contains(string(raw), "act:cloudlock:hub-prod-9") {
			t.Fatalf("send[%d] expected b.nodeID 'hub-prod-9' instead of 'local', got %s", i, string(raw))
		}
	}

	// 2. Panic inside handler is recovered cleanly without crashing.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message:  privateMsg(1001, 1, "/scan"),
	})

	// 3. Per-action deadline cancels hung handler.
	bot.actionTimeout = 50 * time.Millisecond
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 2, "/undo act-hang"),
	})
	deadlineSends := srv.getCalls("sendMessage")
	if len(deadlineSends) != 1 || !strings.Contains(strings.ToLower(deadlineSends[0].Body["text"].(string)), "deadline") {
		t.Fatalf("expected action deadline error reply, got %+v", deadlineSends)
	}
}

func TestDeployWorkDurationCapClearCriticalEscalationAndCleanQuietHours(t *testing.T) {
	srv := newMockTGServer(t, "tok-ops")
	st := newFakeStore()
	night := time.Date(2026, 12, 22, 23, 30, 0, 0, time.UTC) // inside quiet hours 22..7
	day := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	type winCall struct {
		mode string
		dur  time.Duration
	}
	var calls []winCall
	cbs := Callbacks{
		OnDeployWindow: func(_ context.Context, mode string, dur time.Duration) error {
			calls = append(calls, winCall{mode: mode, dur: dur})
			return nil
		},
	}
	cleanAg := &diskCleanFakeAgent{}
	bot := newTestBot(t, srv, st, &cleanAg.fakeAgent, nil, cbs, day)
	bot.agent = cleanAg

	// 1. /deploy & /work reject >24h and <=0, accept <=24h, and accept clear/off/stop (+ node-scoped clear).
	for _, bad := range []string{"/deploy 25h", "/work 87600h", "/deploy 0s", "/work -5m", "/deploy nope"} {
		bot.HandleUpdate(context.Background(), Update{UpdateID: 1, Message: privateMsg(1001, 1, bad)})
	}
	if len(calls) != 0 {
		t.Fatalf("expected invalid/over-cap deploy/work durations rejected, got calls=%+v", calls)
	}
	for _, good := range []string{"/deploy 24h", "/deploy clear", "/work off", "/deploy stop edge-2"} {
		bot.HandleUpdate(context.Background(), Update{UpdateID: 2, Message: privateMsg(1001, 2, good)})
	}
	if len(calls) != 4 ||
		calls[0] != (winCall{"deploy", 24 * time.Hour}) ||
		calls[1] != (winCall{"clear", 0}) ||
		calls[2] != (winCall{"clear", 0}) ||
		calls[3] != (winCall{"clear:edge-2", 0}) {
		t.Fatalf("unexpected OnDeployWindow calls: %+v", calls)
	}

	// 2. Severity escalation warn -> critical sends a NEW loud message (DisableNotification=false, NO edit),
	// and subsequent update to the critical card edits the new message in place.
	srv.resetCalls()
	inc := &core.Incident{
		ID:       "inc-esc",
		NodeID:   "prod-1",
		Title:    "Disk filling",
		Severity: core.SeverityWarn,
		Status:   core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(context.Background(), inc)
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident warn: %v", err)
	}
	firstMsgID := inc.TGMessageID
	sends := srv.getCalls("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("expected 1 warn sendMessage, got %d", len(sends))
	}
	if quiet, _ := sends[0].Body["disable_notification"].(bool); !quiet {
		t.Fatal("expected initial warn card to be quiet")
	}

	// Escalate to critical: MUST send a NEW loud message instead of silent edit!
	srv.resetCalls()
	inc.Severity = core.SeverityCritical
	inc.Title = "OOM kill imminent"
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident critical escalation: %v", err)
	}
	if edits := srv.getCalls("editMessageText"); len(edits) != 0 {
		t.Fatalf("expected escalation to send NEW message instead of editing, got %d edits", len(edits))
	}
	escSends := srv.getCalls("sendMessage")
	if len(escSends) != 1 {
		t.Fatalf("expected 1 new loud sendMessage on critical escalation, got %d", len(escSends))
	}
	if quiet, _ := escSends[0].Body["disable_notification"].(bool); quiet {
		t.Fatal("expected escalated critical message to have disable_notification=false")
	}
	if inc.TGMessageID == firstMsgID {
		t.Fatalf("expected TGMessageID updated to new loud card, still %d", inc.TGMessageID)
	}

	// Subsequent update to already-critical card edits in place.
	srv.resetCalls()
	inc.Summary = "Updated details"
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident follow-up edit: %v", err)
	}
	if len(srv.getCalls("editMessageText")) != 1 || len(srv.getCalls("sendMessage")) != 0 {
		t.Fatalf("expected follow-up on critical card to edit in place")
	}

	// 3. "message can't be edited" is recognized by IsMessageNotFound and falls back to SendMessage.
	srv.resetCalls()
	srv.mu.Lock()
	srv.editErr = &APIError{Code: 400, Description: "Bad Request: message can't be edited"}
	srv.mu.Unlock()
	if err := bot.NotifyIncident(context.Background(), inc); err != nil {
		t.Fatalf("NotifyIncident edit fallback: %v", err)
	}
	srv.mu.Lock()
	srv.editErr = nil
	srv.mu.Unlock()
	if len(srv.getCalls("sendMessage")) != 1 {
		t.Fatalf("expected fallback sendMessage on 'message can't be edited', got %d", len(srv.getCalls("sendMessage")))
	}

	// 4. /clean during quiet hours replies directly to chatID (NOT dropped by quiet hours!).
	bot.now = func() time.Time { return night }
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 9,
		Message:  privateMsg(1001, 9, "/clean"),
	})
	cleanSends := srv.getCalls("sendMessage")
	if len(cleanSends) != 1 || !strings.Contains(cleanSends[0].Body["text"].(string), "Disk hygiene report") {
		t.Fatalf("expected /clean during quiet hours to reply directly, got %+v", cleanSends)
	}
}

func TestUTF16TruncationTooLongRetryStripHTMLAndI18nEscaping(t *testing.T) {
	// 1. UTF-16 code unit counting: 3000 astral emojis (U+1F6A8) = 3000 Go runes, but 6000 UTF-16 units!
	astral := strings.Repeat("🚨", 3000)
	truncPlain := TruncateRunes(astral, MaxMessageRunes)
	if got := utf16Len(truncPlain); got > MaxMessageRunes {
		t.Fatalf("TruncateRunes exceeded %d UTF-16 units: got %d", MaxMessageRunes, got)
	}
	if !strings.HasSuffix(truncPlain, "…") {
		t.Fatalf("expected TruncateRunes to truncate astral string")
	}

	htmlAstral := "<b>" + astral + "</b>"
	truncHTML := TruncateHTML(htmlAstral, MaxMessageRunes)
	if got := utf16Len(truncHTML); got > MaxMessageRunes {
		t.Fatalf("TruncateHTML exceeded %d UTF-16 units: got %d", MaxMessageRunes, got)
	}
	if !strings.HasSuffix(truncHTML, "…</b>") {
		t.Fatalf("expected TruncateHTML to close <b> tag cleanly, got suffix %q", truncHTML[len(truncHTML)-12:])
	}

	// 2. stripHTMLTags preserves trailing text after unclosed '<' and math comparisons, while stripping valid closed tags.
	cases := []struct {
		in   string
		want string
	}{
		{"<b>alert</b> text", "alert text"},
		{"hello <unclosed tag text", "hello <unclosed tag text"},
		{"a < b && c > d", "a < b && c > d"},
		{`<a href="https://example.com">link</a> &amp; <pre>x < y</pre>`, `link & x < y`},
		{"<b>broken", "broken"},
	}
	for _, tc := range cases {
		if got := stripHTMLTags(tc.in); got != tc.want {
			t.Errorf("stripHTMLTags(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// 3. SendMessage and EditMessageText retry re-truncated on HTTP 400 "message is too long".
	var sendAttempts, editAttempts atomic.Int32
	var sendLens, editLens []int
	tooLongSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		txt, _ := body["text"].(string)
		uLen := utf16Len(txt)
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			sendLens = append(sendLens, uLen)
			if sendAttempts.Add(1) == 1 {
				writeJSON(w, map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: message is too long"})
				return
			}
			writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": 88, "chat": map[string]any{"id": 1001}}})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/editMessageText") {
			editLens = append(editLens, uLen)
			if editAttempts.Add(1) == 1 {
				writeJSON(w, map[string]any{"ok": false, "error_code": 400, "description": "Bad Request: message is too long"})
				return
			}
			writeJSON(w, map[string]any{"ok": true, "result": map[string]any{"message_id": 88, "chat": map[string]any{"id": 1001}}})
			return
		}
	}))
	defer tooLongSrv.Close()

	c := NewClient("tok", WithBaseURL(tooLongSrv.URL))
	bigHTML := "<b>" + strings.Repeat("a", 4000) + "</b>"
	if msg, err := c.SendMessage(context.Background(), SendMessageRequest{ChatID: 1001, Text: bigHTML, ParseMode: ParseModeHTML}); err != nil || msg.MessageID != 88 {
		t.Fatalf("SendMessage too-long retry failed: msg=%+v err=%v", msg, err)
	}
	if sendAttempts.Load() != 2 || len(sendLens) != 2 || sendLens[1] > fallbackTooLongMaxUnits {
		t.Fatalf("expected re-truncated SendMessage retry <= %d UTF-16 units, attempts=%d lens=%v", fallbackTooLongMaxUnits, sendAttempts.Load(), sendLens)
	}
	if msg, err := c.EditMessageText(context.Background(), EditMessageTextRequest{ChatID: 1001, MessageID: 88, Text: bigHTML, ParseMode: ParseModeHTML}); err != nil || msg.MessageID != 88 {
		t.Fatalf("EditMessageText too-long retry failed: msg=%+v err=%v", msg, err)
	}
	if editAttempts.Load() != 2 || len(editLens) != 2 || editLens[1] > fallbackTooLongMaxUnits {
		t.Fatalf("expected re-truncated EditMessageText retry <= %d UTF-16 units, attempts=%d lens=%v", fallbackTooLongMaxUnits, editAttempts.Load(), editLens)
	}

	// 4. i18n help text has no unescaped ampersands (e.g. /clean line uses &amp;).
	helpEN := enStrings.helpText()
	if strings.Contains(helpEN, " & ") {
		t.Fatalf("found unescaped '&' in EN help text:\n%s", helpEN)
	}
	if !strings.Contains(helpEN, "disk usage &amp; safe reclaimable caches") {
		t.Fatalf("expected escaped &amp; in /clean help line:\n%s", helpEN)
	}
}

func TestTelegramClientRefusesRedirectsToProtectBotToken(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	client := NewClient("123456:REDIRECT_SECRET_TOKEN", WithBaseURL(redirSrv.URL))
	if client.httpClient == nil || client.httpClient.CheckRedirect == nil {
		t.Fatal("expected NewClient default HTTP client to install CheckRedirect")
	}
	if _, err := client.GetMe(context.Background()); err == nil {
		t.Fatal("expected error when Telegram API endpoint returns 302 redirect")
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("client followed HTTP redirect (%d hits to redirect target); bot token could leak", got)
	}
}

func TestRedactTokenHandlesURLEncodedColonVariants(t *testing.T) {
	tok := "123456789:ABCdef_XYZ-0123456789"
	raw := "failed calling https://api.telegram.org/bot123456789:ABCdef_XYZ-0123456789/getMe"
	upper := "failed calling https://api.telegram.org/bot123456789%3AABCdef_XYZ-0123456789/getMe"
	lower := "failed calling https://api.telegram.org/bot123456789%3aABCdef_XYZ-0123456789/getMe"

	for name, input := range map[string]string{
		"raw":       raw,
		"upper_%3A": upper,
		"lower_%3a": lower,
	} {
		out := redactToken(input, tok)
		if strings.Contains(out, "ABCdef_XYZ") || strings.Contains(out, "123456789") {
			t.Fatalf("%s: redactToken failed to redact bot token: %q", name, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("%s: expected [REDACTED] marker in %q", name, out)
		}
	}
}

func TestSanitizeErrTextAndTelegramErrorRepliesRedactSecretsAndURLs(t *testing.T) {
	botTok := "987654321:BotSecretToken_AlphaBeta123"
	rawErr := &url.Error{
		Op:  "Post",
		URL: "https://user:DBPASS_SECRET@hooks.example.com/bot987654321%3ABotSecretToken_AlphaBeta123/send?api_key=QUERY_SECRET",
		Err: fmt.Errorf("upstream denied: Authorization: Bearer sk-or-v1-1234567890abcdef1234567890abcdef token=%s", botTok),
	}

	got := sanitizeErrTextWithTokens(rawErr, botTok)
	for _, leak := range []string{"DBPASS_SECRET", "QUERY_SECRET", "BotSecretToken_AlphaBeta123", "sk-or-v1-1234567890abcdef1234567890abcdef"} {
		if strings.Contains(got, leak) {
			t.Fatalf("sanitizeErrTextWithTokens leaked %q in %q", leak, got)
		}
	}

	// End-to-end command and callback error replies must never leak secrets to Telegram chats.
	srv := newMockTGServer(t, botTok)
	secretErr := &url.Error{
		Op:  "Get",
		URL: "https://admin:SUPER_URL_PASS@internal.example.com/v1/secret?token=LEAK_QUERY_VAL",
		Err: errors.New("failed with bot987654321%3aBotSecretToken_AlphaBeta123 and sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"),
	}
	st := newFakeStore()
	inc := &core.Incident{
		ID:       "inc-err-1",
		NodeID:   "local",
		Source:   "services",
		Title:    "nginx down",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(context.Background(), inc)

	cbs := Callbacks{
		OnScan: func(context.Context) (string, error) {
			return "", secretErr
		},
		OnUndo: func(context.Context, string) (string, error) {
			return "", secretErr
		},
	}
	bot := newTestBot(t, srv, st, nil, nil, cbs, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))

	// Trigger command error (/scan).
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message: &Message{
			MessageID: 10,
			Date:      time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC).Unix(),
			Chat:      Chat{ID: 1001, Type: "private"},
			From:      &User{ID: 1001, Username: "op"},
			Text:      "/scan",
		},
	})

	// Trigger callback error (act:undo:act-1).
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      2,
		CallbackQuery: privateCB("cb-undo-err", 1001, 20, "act:undo:act-1"),
	})

	calls := srv.getCalls("sendMessage")
	if len(calls) < 2 {
		t.Fatalf("expected at least 2 error sendMessage calls, got %d", len(calls))
	}
	for i, c := range calls {
		text, _ := c.Body["text"].(string)
		for _, leak := range []string{"SUPER_URL_PASS", "LEAK_QUERY_VAL", "BotSecretToken_AlphaBeta123", "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"} {
			if strings.Contains(text, leak) {
				t.Fatalf("Telegram sendMessage[%d] leaked %q: %q", i, leak, text)
			}
		}
	}
}

func TestTelegramClientDefaultNetguardBlocksSSRFAndIgnoresProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	// Default NewClient (api.telegram.org) blocks SSRF targets and ignores ambient proxy env vars.
	defClient := NewClient("123456:SECRET_TOK")
	for _, blockedURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:1/",
		"http://10.0.0.1:80/",
	} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, blockedURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = defClient.httpClient.Do(req)
		if !errors.Is(err, netguard.ErrBlockedIP) {
			t.Fatalf("default Telegram client request to %s = %v, want netguard.ErrBlockedIP", blockedURL, err)
		}
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("Telegram default HTTP client honored HTTP_PROXY (%d hits)", proxyHits.Load())
	}

	// Non-loopback WithBaseURL still refuses private/metadata IPs.
	imdsClient := NewClient("123456:SECRET_TOK", WithBaseURL("http://169.254.169.254"))
	if _, err := imdsClient.GetMe(context.Background()); err == nil || !strings.Contains(err.Error(), netguard.ErrBlockedIP.Error()) {
		t.Fatalf("WithBaseURL(IMDS) = %v, want %q", err, netguard.ErrBlockedIP.Error())
	}
}
