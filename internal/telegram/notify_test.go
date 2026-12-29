package telegram

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"vigil/internal/config"
	"vigil/internal/core"
)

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
