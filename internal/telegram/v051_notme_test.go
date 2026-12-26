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
	"testing"

	"vigil/internal/config"
)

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
