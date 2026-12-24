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
	var offCalls atomic.Int32
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	cbs := Callbacks{
		HasCloudControl: func(nodeID string) bool {
			return nodeID == "cloud-node"
		},
		OnCloudLock: func(_ context.Context, _ string) (string, error) {
			lockCalls.Add(1)
			return "locked", nil
		},
		OnCloudSnapOff: func(_ context.Context, _ string) (string, error) {
			offCalls.Add(1)
			return "snap-and-off", nil
		},
	}
	bot := newTestBot(t, srv, store, &agent.fakeAgent, nil, cbs, now)
	bot.agent = agent
	bot.now = func() time.Time { return now }

	// 1. Bot.Run registers localized commands via setMyCommands (and mockTGServer accepts it).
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
		Message:  privateMsg(1001, 10, "/resume"),
	})
	if agent.IsPaused() {
		t.Fatalf("expected /resume to unpause agent")
	}

	// 3. /clean sends typing chat action and calls AnalyzeDiskHygiene.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID: 2,
		Message:  privateMsg(1001, 11, "/clean"),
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

	// 6. 2-step cloudlock confirm + cancel_cloud invalidates nonce so clicking confirm afterward FAILS CLOSED.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      3,
		CallbackQuery: privateCB("cb-lock-prompt", 1001, 55, "act:cloudlock:cloud-node"),
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected first cloudlock tap to prompt confirmation only")
	}
	promptSends := srv.getCalls("sendMessage")
	if len(promptSends) != 1 {
		t.Fatalf("expected 1 prompt sendMessage, got %d", len(promptSends))
	}
	confirmLockData, cancelLockData := extractPromptCallbacks(t, promptSends[0])
	if !strings.HasPrefix(confirmLockData, "act:confirm_cloudlock:") || confirmLockData == "act:confirm_cloudlock:cloud-node" {
		t.Fatalf("expected nonce-bound confirm_cloudlock callback_data, got %q", confirmLockData)
	}
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      4,
		CallbackQuery: privateCB("cb-lock-cancel", 1001, 56, cancelLockData),
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected cancel_cloud not to invoke OnCloudLock")
	}
	// Re-clicking Confirm after Cancel MUST FAIL CLOSED!
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      5,
		CallbackQuery: privateCB("cb-lock-confirm-after-cancel", 1001, 56, confirmLockData),
	})
	if lockCalls.Load() != 0 {
		t.Fatalf("expected confirm_cloudlock after Cancel to FAIL CLOSED, got %d calls", lockCalls.Load())
	}

	// 6b. Expired (>5m TTL) confirm_cloudlock AND confirm_cloudoff MUST FAIL CLOSED!
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      6,
		CallbackQuery: privateCB("cb-lock-prompt-exp", 1001, 57, "act:cloudlock:cloud-node"),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      7,
		CallbackQuery: privateCB("cb-off-prompt-exp", 1001, 58, "act:cloudoff:cloud-node"),
	})
	expPrompts := srv.getCalls("sendMessage")
	if len(expPrompts) != 2 {
		t.Fatalf("expected 2 confirmation prompts, got %d", len(expPrompts))
	}
	expLockConfirm, _ := extractPromptCallbacks(t, expPrompts[0])
	expOffConfirm, _ := extractPromptCallbacks(t, expPrompts[1])

	// Advance clock past 5m TTL.
	now = now.Add(5*time.Minute + time.Second)
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      8,
		CallbackQuery: privateCB("cb-lock-expired", 1001, 59, expLockConfirm),
	})
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      9,
		CallbackQuery: privateCB("cb-off-expired", 1001, 60, expOffConfirm),
	})
	if lockCalls.Load() != 0 || offCalls.Load() != 0 {
		t.Fatalf("expected expired cloud confirmations to FAIL CLOSED, got lock=%d off=%d", lockCalls.Load(), offCalls.Load())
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
		UpdateID: 10,
		Message:  privateMsg(1001, 12, "/hunt"),
	})
	huntSends := srv.getCalls("sendMessage")
	if len(huntSends) != 1 {
		t.Fatalf("expected 1 hunt sendMessage, got %d", len(huntSends))
	}
	rawHuntKB, _ := json.Marshal(huntSends[0].Body["reply_markup"])
	if strings.Contains(string(rawHuntKB), "act:cloudlock:") || strings.Contains(string(rawHuntKB), "act:cloudoff:") {
		t.Fatalf("expected cmdHunt cloud buttons omitted for local-node: %s", string(rawHuntKB))
	}

	// 9. isEmergencyCallbackUpdate covers cloud controls, cancel_cloud, keep, undo, and notme.
	for _, d := range []string{
		"act:confirm_cloudlock:node-1",
		"act:confirm_cloudoff:node-1",
		"act:cancel_cloud:node-1",
		"act:keep:act-1",
		"act:undo:act-1",
		"act:notme:1.2.3.4",
	} {
		upd := Update{CallbackQuery: &CallbackQuery{Data: d}}
		if !isEmergencyCallbackUpdate(upd) {
			t.Fatalf("expected isEmergencyCallbackUpdate(%q) = true", d)
		}
	}

	// 10. Confirming cloudlock clears inline buttons via editMessageText and is strictly single-use.
	srv.resetCalls()
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      11,
		CallbackQuery: privateCB("cb-lock-prompt-2", 1001, 77, "act:cloudlock:cloud-node"),
	})
	p2Sends := srv.getCalls("sendMessage")
	if len(p2Sends) != 1 {
		t.Fatalf("expected 1 prompt sendMessage, got %d", len(p2Sends))
	}
	freshConfirm, _ := extractPromptCallbacks(t, p2Sends[0])
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      12,
		CallbackQuery: privateCB("cb-lock-confirm-2", 1001, 78, freshConfirm),
	})
	if lockCalls.Load() != 1 {
		t.Fatalf("expected OnCloudLock invoked once after confirm, got %d", lockCalls.Load())
	}
	if edits := srv.getCalls("editMessageText"); len(edits) == 0 {
		t.Fatalf("expected editMessageText to clear confirm buttons on confirm_cloudlock")
	}
	// Second click on same nonce MUST FAIL CLOSED (single-use).
	bot.HandleUpdate(context.Background(), Update{
		UpdateID:      13,
		CallbackQuery: privateCB("cb-lock-replay-2", 1001, 78, freshConfirm),
	})
	if lockCalls.Load() != 1 {
		t.Fatalf("expected replayed confirm_cloudlock nonce to fail closed, got %d", lockCalls.Load())
	}
}
