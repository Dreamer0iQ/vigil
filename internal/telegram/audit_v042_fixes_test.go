package telegram

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
)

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
