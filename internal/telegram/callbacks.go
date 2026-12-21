package telegram

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"vigil/internal/core"
)

func (b *Bot) callbackData(verb, arg string) string {
	prefix := "act:" + verb + ":"
	if len(prefix)+len(arg) <= MaxCallbackDataBytes {
		return prefix + arg
	}
	tok := shortCallbackToken(arg)
	b.mu.Lock()
	if _, exists := b.shortIDs[tok]; !exists {
		b.shortIDOrder = append(b.shortIDOrder, tok)
	}
	b.shortIDs[tok] = arg
	for len(b.shortIDs) > maxTrackedEntries && len(b.shortIDOrder) > 0 {
		oldest := b.shortIDOrder[0]
		b.shortIDOrder = b.shortIDOrder[1:]
		delete(b.shortIDs, oldest)
	}
	b.mu.Unlock()
	b.logger.Debug("telegram: registered short callback alias", "alias", tok, "verb", verb, "target_len", len(arg))
	return prefix + tok
}

func (b *Bot) resolveCallbackTarget(target string) (string, bool) {
	if !strings.HasPrefix(target, "#") {
		return target, true
	}
	b.mu.Lock()
	full, ok := b.shortIDs[target]
	b.mu.Unlock()
	if !ok || full == "" {
		return "", false
	}
	return full, true
}

func (b *Bot) acquireInFlight(key string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inFlight == nil {
		b.inFlight = make(map[string]struct{})
	}
	if _, exists := b.inFlight[key]; exists {
		return false
	}
	b.inFlight[key] = struct{}{}
	return true
}

func (b *Bot) releaseInFlight(key string) {
	b.mu.Lock()
	delete(b.inFlight, key)
	b.mu.Unlock()
}

func isDedupCallbackVerb(verb string) bool {
	switch verb {
	case "resolve", "contain", "freeze", "disable", "confirm_cloudlock", "confirm_cloudoff", "undo", "notme":
		return true
	default:
		return false
	}
}

func (b *Bot) handleCallback(ctx context.Context, cb *CallbackQuery) {
	if cb.Message == nil {
		b.logger.Warn("telegram: dropped callback query without message", "callback_id", cb.ID)
		return
	}
	chatID := cb.Message.Chat.ID
	if !b.isAllowed(chatID) {
		b.logger.Warn("telegram: dropped unauthorized callback", "chat_id", chatID)
		return
	}

	ui := b.ui()
	parts := strings.SplitN(cb.Data, ":", 3)
	if len(parts) != 3 || parts[0] != "act" {
		b.answerCallback(ctx, cb.ID, ui.CbUnknownAction, false)
		return
	}
	verb, rawTarget := parts[1], parts[2]
	target, ok := b.resolveCallbackTarget(rawTarget)
	if !ok {
		b.logger.Warn("telegram: rejected unknown or expired short callback alias", "alias", rawTarget, "verb", verb)
		b.answerCallback(ctx, cb.ID, ui.CbButtonExpired, true)
		return
	}

	if isDedupCallbackVerb(verb) {
		key := verb + ":" + target
		if !b.acquireInFlight(key) {
			b.answerCallback(ctx, cb.ID, ui.CbActionInProgress, false)
			return
		}
		defer b.releaseInFlight(key)
	}

	switch verb {
	case "resolve":
		b.cbResolve(ctx, cb, target, core.ActionResolve, ui.CbActionLabelResolve)
	case "contain":
		b.cbResolve(ctx, cb, target, core.ActionContain, ui.CbActionLabelContain)
	case "freeze":
		b.cbResolve(ctx, cb, target, core.ActionFreeze, ui.CbActionLabelFreeze)
	case "disable":
		b.cbDisable(ctx, cb, target)
	case "keep":
		b.cbKeep(ctx, cb, target)
	case "undo":
		b.cbUndo(ctx, cb, target)
	case "trust":
		b.cbTrust(ctx, cb, target)
	case "inspect":
		b.cbInspect(ctx, cb, target)
	case "mute":
		b.cbMute(ctx, cb, target)
	case "cloudlock":
		b.cbCloudConfirmPrompt(ctx, cb, "confirm_cloudlock", target)
	case "cloudoff":
		b.cbCloudConfirmPrompt(ctx, cb, "confirm_cloudoff", target)
	case "confirm_cloudlock":
		b.cbCloudLock(ctx, cb, target)
	case "confirm_cloudoff":
		b.cbCloudOff(ctx, cb, target)
	case "cancel_cloud":
		b.cbCloudCancel(ctx, cb, target)
	case "notme":
		b.cbNotMe(ctx, cb, target)
	default:
		b.answerCallback(ctx, cb.ID, ui.CbUnsupportedAction, false)
	}
}

func (b *Bot) loadIncident(ctx context.Context, id string) (*core.Incident, error) {
	if b.store == nil {
		return nil, errors.New("store not configured")
	}
	return b.store.GetIncident(ctx, id)
}

func isIncidentActionClosed(status string) bool {
	switch status {
	case core.IncidentStatusResolving, core.IncidentStatusResolved, core.IncidentStatusContained:
		return true
	default:
		return false
	}
}

func (b *Bot) cbResolve(ctx context.Context, cb *CallbackQuery, incID string, action core.RecommendedAction, label string) {
	ui := b.ui()
	if b.agent == nil {
		b.answerCallback(ctx, cb.ID, ui.AgentNotWired, true)
		return
	}
	incKey := "incident-action:" + incID
	if !b.acquireInFlight(incKey) {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
		return
	}
	defer b.releaseInFlight(incKey)

	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if isIncidentActionClosed(inc.Status) {
		b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
		return
	}

	// Acknowledge callback immediately before potentially slow multi-turn remediation.
	b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbRunningFmt, label), false)

	stopTyping := b.startTyping(ctx, cb.Message.Chat.ID)
	updated, err := b.agent.ExecuteResolve(ctx, inc, action)
	stopTyping()
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("⚠️ <b>%s %s:</b> %s", EscapeHTML(label), FormatCode(incID), EscapeHTML(err.Error())))
		return
	}
	if updated != nil {
		_ = b.NotifyIncident(ctx, updated)
	}
}

func (b *Bot) cbDisable(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	if b.callbacks.OnDisableService != nil {
		incKey := "incident-action:" + incID
		if !b.acquireInFlight(incKey) {
			b.answerCallback(ctx, cb.ID, ui.CbIncidentBusy, false)
			return
		}
		defer b.releaseInFlight(incKey)

		inc, err := b.loadIncident(ctx, incID)
		if err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
			return
		}
		if isIncidentActionClosed(inc.Status) {
			b.answerCallback(ctx, cb.ID, fmt.Sprintf(ui.CbIncidentStatusFmt, inc.Status), true)
			return
		}
		b.answerCallback(ctx, cb.ID, ui.CbDisableRunning, false)
		res, err := b.callbacks.OnDisableService(ctx, inc)
		if err != nil {
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbDisableErrorPrefix)+EscapeHTML(err.Error()))
			return
		}
		if res != "" {
			b.replyHTML(ctx, cb.Message.Chat.ID, "⛔ "+EscapeHTML(res))
		}
		return
	}
	b.cbResolve(ctx, cb, incID, core.ActionDisableService, ui.CbActionLabelDisable)
}

func (b *Bot) cbKeep(ctx context.Context, cb *CallbackQuery, actionID string) {
	ui := b.ui()
	if b.callbacks.OnConfirm != nil {
		if err := b.callbacks.OnConfirm(ctx, actionID); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbConfirmErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbConfirmErrorPrefix)+EscapeHTML(err.Error()))
			return
		}
		b.answerCallback(ctx, cb.ID, ui.CbConfirmedToast, false)
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf(ui.CbConfirmedMsgFmt, FormatCode(actionID)))
		return
	}
	if b.store == nil {
		b.answerCallback(ctx, cb.ID, ui.StoreUnavailable, true)
		return
	}
	if err := b.store.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbConfirmErrorToast, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbConfirmedToast, false)
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf(ui.CbConfirmedMsgFmt, FormatCode(actionID)))
}

func (b *Bot) cbUndo(ctx context.Context, cb *CallbackQuery, actionID string) {
	ui := b.ui()
	if b.callbacks.OnUndo == nil {
		b.answerCallback(ctx, cb.ID, ui.CbUndoNotWired, true)
		return
	}
	res, err := b.callbacks.OnUndo(ctx, actionID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbUndoErrorToast, true)
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbUndoErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbUndoDoneToast, false)
	if res == "" {
		res = ui.UndoDefaultDone
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("↩️ <b>%s %s:</b> %s", EscapeHTML(ui.UndoHeader), FormatCode(actionID), EscapeHTML(res)))
}

func (b *Bot) cbTrust(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if b.callbacks.OnTrust != nil {
		if err := b.callbacks.OnTrust(ctx, inc, defaultTrustDays); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbTrustErrorToast, true)
			b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbTrustErrorPrefix)+EscapeHTML(err.Error()))
			return
		}
		if inc.Status != core.IncidentStatusIgnored && inc.Status != core.IncidentStatusMuted && b.store != nil {
			if reloaded, err := b.store.GetIncident(ctx, inc.ID); err == nil && reloaded != nil {
				inc = reloaded
			}
		}
	} else if b.store != nil {
		exp := b.now().UTC().Add(time.Duration(defaultTrustDays) * 24 * time.Hour)
		matchExpr := inc.Fingerprint
		if matchExpr == "" {
			matchExpr = inc.ID
		}
		rule := &core.TrustRule{
			ID:        fmt.Sprintf("trust-%s-%d", inc.ID, b.now().Unix()),
			Scope:     "fingerprint",
			MatchExpr: matchExpr,
			Note:      "trusted 30d via telegram",
			ExpiresAt: &exp,
			CreatedAt: b.now().UTC(),
		}
		if err := b.store.SaveTrustRule(ctx, rule); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbTrustSaveErrorToast, true)
			return
		}
		_ = b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusIgnored)
		inc.Status = core.IncidentStatusIgnored
	}
	b.answerCallback(ctx, cb.ID, ui.CbTrusted30dToast, false)
	_ = b.NotifyIncident(ctx, inc)
}

func (b *Bot) cbInspect(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbInspectSentToast, false)

	var sb strings.Builder
	fmt.Fprintf(&sb, ui.CbInspectHeaderFmt, FormatCode(inc.ID))
	fmt.Fprintf(&sb, "<b>%s</b>\n", EscapeHTML(inc.Title))
	fmt.Fprintf(&sb, "%s: %s | %s: %s | %s: %s\n",
		EscapeHTML(ui.LabelNode), FormatCode(inc.NodeID),
		EscapeHTML(ui.LabelSource), FormatCode(inc.Source),
		EscapeHTML(ui.LabelStatus), FormatCode(inc.Status))
	if inc.Evidence != "" {
		fmt.Fprintf(&sb, "\n<b>%s:</b>\n%s\n", EscapeHTML(ui.LabelEvidence), FormatPre(TruncateRunes(inc.Evidence, 1200)))
	}
	if b.store != nil {
		if steps, err := b.store.ListAgentSteps(ctx, inc.ID); err == nil && len(steps) > 0 {
			fmt.Fprintf(&sb, "\n<b>%s:</b>\n", EscapeHTML(ui.CbInspectStepsHeader))
			maxSteps := len(steps)
			if maxSteps > 8 {
				maxSteps = 8
			}
			for i := 0; i < maxSteps; i++ {
				st := steps[i]
				fmt.Fprintf(&sb, "%d. [%s] %s", st.StepNum, EscapeHTML(st.Phase), FormatCode(st.ToolName))
				if st.Reasoning != "" {
					fmt.Fprintf(&sb, " — %s", EscapeHTML(TruncateRunes(st.Reasoning, 160)))
				}
				sb.WriteByte('\n')
			}
			if len(steps) > maxSteps {
				sb.WriteString(ui.andMore(len(steps) - maxSteps))
				sb.WriteByte('\n')
			}
		}
		if items, err := b.store.ListEvidence(ctx, inc.ID); err == nil && len(items) > 0 {
			fmt.Fprintf(&sb, "\n<b>%s:</b>\n", EscapeHTML(ui.CbInspectForensicHdr))
			maxItems := len(items)
			if maxItems > 10 {
				maxItems = 10
			}
			for i := 0; i < maxItems; i++ {
				it := items[i]
				fmt.Fprintf(&sb, "• %s (%s): %s\n", FormatCode(it.Kind), FormatCode(it.Path), EscapeHTML(TruncateRunes(it.Summary, 140)))
			}
			if len(items) > maxItems {
				sb.WriteString(ui.andMore(len(items) - maxItems))
				sb.WriteByte('\n')
			}
		}
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, sb.String())
}

func (b *Bot) cbMute(ctx context.Context, cb *CallbackQuery, incID string) {
	ui := b.ui()
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbIncidentNotFound, true)
		return
	}
	if b.store != nil {
		if err := b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusMuted); err != nil {
			b.answerCallback(ctx, cb.ID, ui.CbMuteErrorToast, true)
			return
		}
		exp := b.now().UTC().Add(defaultMuteDuration)
		matchExpr := inc.Fingerprint
		if matchExpr == "" {
			matchExpr = inc.ID
		}
		_ = b.store.SaveTrustRule(ctx, &core.TrustRule{
			ID:        fmt.Sprintf("mute-%s-%d", inc.ID, b.now().Unix()),
			Scope:     "fingerprint",
			MatchExpr: matchExpr,
			Note:      "muted 24h via telegram",
			ExpiresAt: &exp,
			CreatedAt: b.now().UTC(),
		})
	}
	inc.Status = core.IncidentStatusMuted
	b.answerCallback(ctx, cb.ID, ui.CbMuted24hToast, false)
	_ = b.NotifyIncident(ctx, inc)
}

const cloudConfirmTTL = 5 * time.Minute

func (b *Bot) recordCloudConfirmPrompt(confirmVerb, nodeID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cloudConfirmAt == nil {
		b.cloudConfirmAt = make(map[string]time.Time)
	}
	b.cloudConfirmAt[confirmVerb+":"+nodeID] = b.now()
}

func (b *Bot) consumeCloudConfirmPrompt(confirmVerb, nodeID string) (expired bool) {
	key := confirmVerb + ":" + nodeID
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cloudConfirmAt == nil {
		return false
	}
	ts, ok := b.cloudConfirmAt[key]
	if !ok {
		return false
	}
	delete(b.cloudConfirmAt, key)
	return b.now().Sub(ts) > cloudConfirmTTL
}

func (b *Bot) cbCloudConfirmPrompt(ctx context.Context, cb *CallbackQuery, confirmVerb, nodeID string) {
	ui := b.ui()
	b.answerCallback(ctx, cb.ID, "", false)
	b.recordCloudConfirmPrompt(confirmVerb, nodeID)
	actionLabel := ui.BtnCloudLock
	if confirmVerb == "confirm_cloudoff" {
		actionLabel = ui.BtnSnapOff
	}
	confirmText := fmt.Sprintf("⚠️ Confirm %s on %s? (expires in 5m)", EscapeHTML(actionLabel), FormatCode(nodeID))
	btnConfirm := "⚠️ Confirm"
	btnCancel := "Cancel"
	if b.lang == "ru" {
		confirmText = fmt.Sprintf("⚠️ Подтвердить «%s» для узла %s? (5 мин)", EscapeHTML(actionLabel), FormatCode(nodeID))
		btnConfirm = "⚠️ Подтвердить"
		btnCancel = "Отмена"
	}
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: btnConfirm, CallbackData: b.callbackData(confirmVerb, nodeID)},
				{Text: btnCancel, CallbackData: b.callbackData("cancel_cloud", nodeID)},
			},
		},
	}
	_, _ = b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                cb.Message.Chat.ID,
		Text:                  confirmText,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	})
}

func (b *Bot) cbCloudCancel(ctx context.Context, cb *CallbackQuery, nodeID string) {
	b.consumeCloudConfirmPrompt("confirm_cloudlock", nodeID)
	b.consumeCloudConfirmPrompt("confirm_cloudoff", nodeID)
	msg := "Cancelled"
	if b.lang == "ru" {
		msg = "Отменено"
	}
	b.answerCallback(ctx, cb.ID, msg, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("%s (%s).", EscapeHTML(msg), FormatCode(nodeID)),
		ParseMode: ParseModeHTML,
	})
}

func (b *Bot) cbCloudLock(ctx context.Context, cb *CallbackQuery, nodeID string) {
	ui := b.ui()
	if b.consumeCloudConfirmPrompt("confirm_cloudlock", nodeID) {
		msg := "Confirmation expired — tap Cloud Lock again."
		if b.lang == "ru" {
			msg = "Срок подтверждения истёк — нажмите кнопку снова."
		}
		b.answerCallback(ctx, cb.ID, msg, true)
		_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:    cb.Message.Chat.ID,
			MessageID: cb.Message.MessageID,
			Text:      EscapeHTML(msg),
			ParseMode: ParseModeHTML,
		})
		return
	}
	if b.callbacks.OnCloudLock == nil {
		b.answerCallback(ctx, cb.ID, ui.CbCloudLockNotWired, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbCloudLockRunning, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("⏳ %s (%s)…", EscapeHTML(ui.CbCloudLockRunning), FormatCode(nodeID)),
		ParseMode: ParseModeHTML,
	})
	res, err := b.callbacks.OnCloudLock(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbCloudLockErrPrefix)+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = ui.CbCloudLockDefaultOK
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("🔌 <b>%s (%s):</b> %s", EscapeHTML(ui.CbCloudLockLabel), FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbCloudOff(ctx context.Context, cb *CallbackQuery, nodeID string) {
	ui := b.ui()
	if b.consumeCloudConfirmPrompt("confirm_cloudoff", nodeID) {
		msg := "Confirmation expired — tap Snap+Off again."
		if b.lang == "ru" {
			msg = "Срок подтверждения истёк — нажмите кнопку снова."
		}
		b.answerCallback(ctx, cb.ID, msg, true)
		_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
			ChatID:    cb.Message.Chat.ID,
			MessageID: cb.Message.MessageID,
			Text:      EscapeHTML(msg),
			ParseMode: ParseModeHTML,
		})
		return
	}
	if b.callbacks.OnCloudSnapOff == nil {
		b.answerCallback(ctx, cb.ID, ui.CbCloudOffNotWired, true)
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbCloudOffRunning, false)
	_, _ = b.client.EditMessageText(ctx, EditMessageTextRequest{
		ChatID:    cb.Message.Chat.ID,
		MessageID: cb.Message.MessageID,
		Text:      fmt.Sprintf("⏳ %s (%s)…", EscapeHTML(ui.CbCloudOffRunning), FormatCode(nodeID)),
		ParseMode: ParseModeHTML,
	})
	res, err := b.callbacks.OnCloudSnapOff(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbCloudOffErrPrefix)+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = ui.CbCloudOffDefaultOK
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("❄️ <b>%s (%s):</b> %s", EscapeHTML(ui.CbCloudOffLabel), FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbNotMe(ctx context.Context, cb *CallbackQuery, ip string) {
	ui := b.ui()
	if b.callbacks.OnBanIP == nil {
		b.answerCallback(ctx, cb.ID, ui.CbNotMeNotWired, true)
		return
	}
	if err := b.callbacks.OnBanIP(ctx, ip, "owner clicked 'not me' in telegram"); err != nil {
		b.answerCallback(ctx, cb.ID, ui.CbNotMeErrorToast, true)
		b.replyHTML(ctx, cb.Message.Chat.ID, EscapeHTML(ui.CbNotMeErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, ui.CbNotMeDoneToast, false)
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf(ui.CbNotMeBannedMsgFmt, FormatCode(ip)))
}
