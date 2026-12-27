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

func TestBotAutoCommandAuthorizedLocalizedAndHelp(t *testing.T) {
	var (
		mu       sync.Mutex
		sentText []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			if txt, ok := body["text"].(string); ok {
				sentText = append(sentText, txt)
			}
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	}))
	defer srv.Close()

	enabled := false
	setCalls := 0
	var history []bool
	aiMode := "balanced"
	var aiModeHistory []string

	newBot := func(lang string) *Bot {
		return New(Options{
			Config: config.TelegramConfig{BotToken: "tok-auto", AllowedChatIDs: []int64{1001}, Lang: lang},
			Client: NewClient("tok-auto", WithBaseURL(srv.URL)),
			NodeID: "hub-de-1",
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Callbacks: Callbacks{
				OnGetAutonomousMode: func() bool { return enabled },
				OnSetAutonomousMode: func(_ context.Context, next bool) error {
					setCalls++
					enabled = next
					history = append(history, next)
					return nil
				},
				OnGetAIMode: func() string { return aiMode },
				OnSetAIMode: func(_ context.Context, mode string) error {
					aiMode = mode
					aiModeHistory = append(aiModeHistory, mode)
					return nil
				},
			},
		})
	}

	ctx := context.Background()
	botEN := newBot("en")

	// Unauthorized chat ignored.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 1,
		Message:  privateMsg(9999, 1, "/auto on"),
	})
	if setCalls != 0 || len(sentText) != 0 {
		t.Fatalf("unauthorized /auto call must be ignored cleanly")
	}

	// Status OFF.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 2, "/auto status"),
	})
	// Turn ON.
	botEN.HandleUpdate(ctx, Update{
		UpdateID: 3,
		Message:  privateMsg(1001, 3, "/auto on"),
	})
	// RU status + /help.
	botRU := newBot("ru")
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 4,
		Message:  privateMsg(1001, 4, "/autonomous"),
	})
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 5,
		Message:  privateMsg(1001, 5, "/auto off"),
	})
	botRU.HandleUpdate(ctx, Update{
		UpdateID: 6,
		Message:  privateMsg(1001, 6, "/help"),
	})

	mu.Lock()
	defer mu.Unlock()
	if len(sentText) != 5 {
		t.Fatalf("expected 5 sent messages, got %d: %+v", len(sentText), sentText)
	}
	if !strings.Contains(sentText[0], "OFF (Supervised)") {
		t.Fatalf("expected EN status OFF, got %q", sentText[0])
	}
	if !strings.Contains(sentText[1], "ENABLED") || len(history) != 2 || !history[0] {
		t.Fatalf("expected EN /auto on to enable mode, sent=%q history=%v", sentText[1], history)
	}
	if !strings.Contains(sentText[2], "ВКЛ") {
		t.Fatalf("expected RU status ON, got %q", sentText[2])
	}
	if !strings.Contains(sentText[3], "ВЫКЛЮЧЁН") || enabled || setCalls != 2 || history[1] {
		t.Fatalf("expected RU /auto off to disable mode, sent=%q enabled=%v calls=%d history=%v", sentText[3], enabled, setCalls, history)
	}
	if !strings.Contains(sentText[4], "/auto [status|on|off]") {
		t.Fatalf("expected /help to document /auto command, got %q", sentText[4])
	}
	if !strings.Contains(sentText[4], "/mode [status|eco|balanced|deep]") {
		t.Fatalf("expected /help to document /mode command, got %q", sentText[4])
	}

	// Test /mode EN + RU + invalid usage.
	mu.Unlock()
	botEN.HandleUpdate(ctx, Update{UpdateID: 7, Message: privateMsg(1001, 7, "/mode status")})
	botEN.HandleUpdate(ctx, Update{UpdateID: 8, Message: privateMsg(1001, 8, "/mode eco")})
	botRU.HandleUpdate(ctx, Update{UpdateID: 9, Message: privateMsg(1001, 9, "/aimode deep")})
	botEN.HandleUpdate(ctx, Update{UpdateID: 10, Message: privateMsg(1001, 10, "/mode turbo")})
	mu.Lock()
	if len(sentText) != 9 {
		t.Fatalf("expected 9 total sent messages, got %d: %+v", len(sentText), sentText)
	}
	if !strings.Contains(sentText[5], "BALANCED") || !strings.Contains(sentText[6], "ECO") || !strings.Contains(sentText[7], "DEEP") || !strings.Contains(sentText[8], "/mode [status|eco|balanced|deep]") {
		t.Fatalf("unexpected /mode replies: %+v", sentText[5:])
	}
	if len(aiModeHistory) != 2 || aiModeHistory[0] != "eco" || aiModeHistory[1] != "deep" {
		t.Fatalf("aiModeHistory = %v, want [eco deep]", aiModeHistory)
	}
}
