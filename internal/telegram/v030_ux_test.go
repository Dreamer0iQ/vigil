package telegram

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/core"
)

type diskCleanFakeAgent struct {
	fakeAgent
	cleanCalled atomic.Int32
	paused      atomic.Bool
}

func (a *diskCleanFakeAgent) AnalyzeDiskHygiene(_ context.Context, nodeID string) (*core.Incident, error) {
	a.cleanCalled.Add(1)
	return &core.Incident{
		ID:           "inc-clean-1",
		NodeID:       nodeID,
		Source:       "disk_hygiene",
		Title:        "Disk hygiene report",
		Severity:     core.SeverityInfo,
		Status:       core.IncidentStatusOpen,
		Summary:      "500 MiB reclaimable APT cache.",
		ProposedPlan: "clean_cache apt_clean",
	}, nil
}

func (a *diskCleanFakeAgent) SetPaused(p bool) { a.paused.Store(p) }
func (a *diskCleanFakeAgent) IsPaused() bool   { return a.paused.Load() }

func TestTelegramV030CommandsQuietNotifyAndCloudGating(t *testing.T) {
	srv := newMockTGServer(t, "test-tok-v030")
	store := newFakeStore()
	agent := &diskCleanFakeAgent{}
	agent.paused.Store(true)

	var lockCalls atomic.Int32
	cbs := Callbacks{
		HasCloudControl: func(nodeID string) bool {
			return nodeID == "cloud-node"
		},
		OnCloudLock: func(_ context.Context, _ string) (string, error) {
			lockCalls.Add(1)
			return "locked", nil
		},
	}
	bot := newTestBot(t, srv, store, &agent.fakeAgent, nil, cbs, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	bot.agent = agent

	// 1. Bot.Run registers localized commands via setMyCommands.
	runCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	_ = bot.Run(runCtx)
	if calls := srv.getCalls("setMyCommands"); len(calls) == 0 {
		t.Fatalf("expected setMyCommands called during Bot.Run")
	}

	// 2. /resume unpauses agent.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 1,
		Message:  &Message{MessageID: 10, Chat: Chat{ID: 1001}, Text: "/resume"},
	})
	if agent.IsPaused() {
		t.Fatalf("expected /resume to unpause agent")
	}

	// 3. /clean sends typing chat action and calls AnalyzeDiskHygiene.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		Message:  &Message{MessageID: 11, Chat: Chat{ID: 1001}, Text: "/clean"},
	})
	if agent.cleanCalled.Load() != 1 {
		t.Fatalf("expected /clean to call AnalyzeDiskHygiene once, got %d", agent.cleanCalled.Load())
	}
	if typing := srv.getCalls("sendChatAction"); len(typing) == 0 {
		t.Fatalf("expected sendChatAction(typing) on /clean")
	}

	// 4. NotifyIncident sets disable_notification=true for warn (non-compromise) and false for critical.
	srv.resetCalls()
	warnInc := &core.Incident{
		ID:       "inc-warn-1",
		NodeID:   "local-node",
		Title:    "Minor warning",
		Severity: core.SeverityWarn,
		Verdict:  core.VerdictBenignNoise,
		Status:   core.IncidentStatusOpen,
	}
	if err := bot.NotifyIncident(context.Background(), warnInc); err != nil {
		t.Fatalf("NotifyIncident warn: %v", err)
	}
	critInc := &core.Incident{
		ID:       "inc-crit-1",
		NodeID:   "cloud-node",
		Title:    "Critical compromise",
		Severity: core.SeverityCritical,
		Verdict:  core.VerdictCompromise,
		Status:   core.IncidentStatusOpen,
	}
	if err := bot.NotifyIncident(context.Background(), critInc); err != nil {
		t.Fatalf("NotifyIncident crit: %v", err)
	}

	sends := srv.getCalls("sendMessage")
	if len(sends) != 2 {
		t.Fatalf("expected 2 sendMessage calls, got %d", len(sends))
	}
	if quiet, _ := sends[0].Body["disable_notification"].(bool); !quiet {
		t.Fatalf("expected warn (non-compromise) incident sent silently, body=%+v", sends[0].Body)
	}
	if quiet, _ := sends[1].Body["disable_notification"].(bool); quiet {
		t.Fatalf("expected critical compromise incident sent loudly, body=%+v", sends[1].Body)
	}

	// 5. Cloud buttons omitted for local-node (HasCloudControl=false) and included for cloud-node (=true).
	rawWarnKB, _ := json.Marshal(sends[0].Body["reply_markup"])
	if strings.Contains(string(rawWarnKB), "act:cloudlock:") || strings.Contains(string(rawWarnKB), "act:cloudoff:") {
		t.Fatalf("expected cloud buttons omitted when HasCloudControl=false: %s", string(rawWarnKB))
	}
	rawCritKB, _ := json.Marshal(sends[1].Body["reply_markup"])
	if !strings.Contains(string(rawCritKB), "act:cloudlock:cloud-node") || !strings.Contains(string(rawCritKB), "act:cloudoff:cloud-node") {
		t.Fatalf("expected cloud buttons included when HasCloudControl=true: %s", string(rawCritKB))
	}

	// 6. 2-step cloudlock confirm + cancel_cloud does not invoke OnCloudLock.
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 3,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-lock-prompt",
			Message: &Message{MessageID: 55, Chat: Chat{ID: 1001}},
			Data:    "act:cloudlock:cloud-node",
		},
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected first cloudlock tap to prompt confirmation only")
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 4,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-lock-cancel",
			Message: &Message{MessageID: 55, Chat: Chat{ID: 1001}},
			Data:    "act:cancel_cloud:cloud-node",
		},
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected cancel_cloud not to invoke OnCloudLock")
	}

	// 7. NotifyTamperAlert respects HasCloudControl.
	srv.resetCalls()
	if err := bot.NotifyTamperAlert(context.Background(), "local-node", "Tamper", "binary changed"); err != nil {
		t.Fatal(err)
	}
	if err := bot.NotifyTamperAlert(context.Background(), "cloud-node", "Tamper", "binary changed"); err != nil {
		t.Fatal(err)
	}
	tSends := srv.getCalls("sendMessage")
	if len(tSends) != 2 {
		t.Fatalf("expected 2 tamper alerts, got %d", len(tSends))
	}
	if tSends[0].Body["reply_markup"] != nil {
		t.Fatalf("expected tamper alert cloud buttons omitted for local-node, got %+v", tSends[0].Body["reply_markup"])
	}
	if tSends[1].Body["reply_markup"] == nil {
		t.Fatalf("expected tamper alert cloud buttons included for cloud-node")
	}

	// 8. cmdHunt respects HasCloudControl.
	srv.resetCalls()
	agent.huntResult = &core.Incident{
		ID:       "inc-hunt-local",
		NodeID:   "local-node",
		Title:    "Hunt finding",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 5,
		Message:  &Message{MessageID: 12, Chat: Chat{ID: 1001}, Text: "/hunt"},
	})
	huntSends := srv.getCalls("sendMessage")
	if len(huntSends) != 1 {
		t.Fatalf("expected 1 hunt sendMessage, got %d", len(huntSends))
	}
	rawHuntKB, _ := json.Marshal(huntSends[0].Body["reply_markup"])
	if strings.Contains(string(rawHuntKB), "act:cloudlock:") || strings.Contains(string(rawHuntKB), "act:cloudoff:") {
		t.Fatalf("expected cmdHunt cloud buttons omitted for local-node: %s", string(rawHuntKB))
	}

	// 9. isEmergencyCallbackUpdate covers confirm_cloudlock & confirm_cloudoff.
	for _, d := range []string{"act:confirm_cloudlock:node-1", "act:confirm_cloudoff:node-1"} {
		upd := Update{CallbackQuery: &CallbackQuery{Data: d}}
		if !isEmergencyCallbackUpdate(upd) {
			t.Fatalf("expected isEmergencyCallbackUpdate(%q) = true", d)
		}
	}

	// 10. Confirming cloudlock clears inline buttons via editMessageText.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 6,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-lock-prompt-2",
			Message: &Message{MessageID: 77, Chat: Chat{ID: 1001}},
			Data:    "act:cloudlock:cloud-node",
		},
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 7,
		CallbackQuery: &CallbackQuery{
			ID:      "cb-lock-confirm-2",
			Message: &Message{MessageID: 78, Chat: Chat{ID: 1001}},
			Data:    "act:confirm_cloudlock:cloud-node",
		},
	})
	if lockCalls.Load() != 1 {
		t.Fatalf("expected OnCloudLock invoked once after confirm, got %d", lockCalls.Load())
	}
	if edits := srv.getCalls("editMessageText"); len(edits) == 0 {
		t.Fatalf("expected editMessageText to clear confirm buttons on confirm_cloudlock")
	}
}
