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
	b.shortIDs[tok] = arg
	b.mu.Unlock()
	b.logger.Printf("telegram: registered short callback alias %s for verb=%q target_len=%d", tok, verb, len(arg))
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
	case "resolve", "contain", "freeze", "disable", "cloudlock", "cloudoff", "undo", "notme":
		return true
	default:
		return false
	}
}

func (b *Bot) handleCallback(ctx context.Context, cb *CallbackQuery) {
	if cb.Message == nil {
		b.logger.Printf("telegram: dropped callback query without message id=%s", cb.ID)
		return
	}
	chatID := cb.Message.Chat.ID
	if !b.isAllowed(chatID) {
		b.logger.Printf("telegram: dropped unauthorized callback from chat_id=%d", chatID)
		return
	}

	parts := strings.SplitN(cb.Data, ":", 3)
	if len(parts) != 3 || parts[0] != "act" {
		b.answerCallback(ctx, cb.ID, "Неизвестное действие", false)
		return
	}
	verb, rawTarget := parts[1], parts[2]
	target, ok := b.resolveCallbackTarget(rawTarget)
	if !ok {
		b.logger.Printf("telegram: rejected unknown/expired short callback alias %q for verb=%q", rawTarget, verb)
		b.answerCallback(ctx, cb.ID, "Кнопка устарела — откройте карточку заново", true)
		return
	}

	if isDedupCallbackVerb(verb) {
		key := verb + ":" + target
		if !b.acquireInFlight(key) {
			b.answerCallback(ctx, cb.ID, "Действие уже выполняется", false)
			return
		}
		defer b.releaseInFlight(key)
	}

	switch verb {
	case "resolve":
		b.cbResolve(ctx, cb, target, core.ActionResolve, "Resolve")
	case "contain":
		b.cbResolve(ctx, cb, target, core.ActionContain, "Contain")
	case "freeze":
		b.cbResolve(ctx, cb, target, core.ActionFreeze, "Freeze")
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
		b.cbCloudLock(ctx, cb, target)
	case "cloudoff":
		b.cbCloudOff(ctx, cb, target)
	case "notme":
		b.cbNotMe(ctx, cb, target)
	default:
		b.answerCallback(ctx, cb.ID, "Неподдерживаемое действие", false)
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
	if b.agent == nil {
		b.answerCallback(ctx, cb.ID, "AI-агент не подключен", true)
		return
	}
	incKey := "incident-action:" + incID
	if !b.acquireInFlight(incKey) {
		b.answerCallback(ctx, cb.ID, "По этому инциденту уже выполняется действие", false)
		return
	}
	defer b.releaseInFlight(incKey)

	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	if isIncidentActionClosed(inc.Status) {
		b.answerCallback(ctx, cb.ID, "Инцидент уже в статусе "+inc.Status, true)
		return
	}

	// Acknowledge callback immediately before potentially slow multi-turn remediation.
	b.answerCallback(ctx, cb.ID, label+": выполняется…", false)

	updated, err := b.agent.ExecuteResolve(ctx, inc, action)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("⚠️ <b>%s %s:</b> %s", label, FormatCode(incID), EscapeHTML(err.Error())))
		return
	}
	if updated != nil {
		_ = b.NotifyIncident(ctx, updated)
	}
}

func (b *Bot) cbDisable(ctx context.Context, cb *CallbackQuery, incID string) {
	if b.callbacks.OnDisableService != nil {
		incKey := "incident-action:" + incID
		if !b.acquireInFlight(incKey) {
			b.answerCallback(ctx, cb.ID, "По этому инциденту уже выполняется действие", false)
			return
		}
		defer b.releaseInFlight(incKey)

		inc, err := b.loadIncident(ctx, incID)
		if err != nil {
			b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
			return
		}
		if isIncidentActionClosed(inc.Status) {
			b.answerCallback(ctx, cb.ID, "Инцидент уже в статусе "+inc.Status, true)
			return
		}
		b.answerCallback(ctx, cb.ID, "Отключение сервиса: выполняется…", false)
		res, err := b.callbacks.OnDisableService(ctx, inc)
		if err != nil {
			b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Disable error: "+EscapeHTML(err.Error()))
			return
		}
		if res != "" {
			b.replyHTML(ctx, cb.Message.Chat.ID, "⛔ "+EscapeHTML(res))
		}
		return
	}
	b.cbResolve(ctx, cb, incID, core.ActionDisableService, "Disable")
}

func (b *Bot) cbKeep(ctx context.Context, cb *CallbackQuery, actionID string) {
	if b.callbacks.OnConfirm != nil {
		if err := b.callbacks.OnConfirm(ctx, actionID); err != nil {
			b.answerCallback(ctx, cb.ID, "Ошибка подтверждения", true)
			b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Confirm error: "+EscapeHTML(err.Error()))
			return
		}
		b.answerCallback(ctx, cb.ID, "Изменение подтверждено", false)
		b.replyHTML(ctx, cb.Message.Chat.ID, "✅ Изменение "+FormatCode(actionID)+" подтверждено (Dead-Man's Switch снят).")
		return
	}
	if b.store == nil {
		b.answerCallback(ctx, cb.ID, "Хранилище недоступно", true)
		return
	}
	if err := b.store.UpdateActionStatus(ctx, actionID, core.ActionStatusConfirmed); err != nil {
		b.answerCallback(ctx, cb.ID, "Ошибка подтверждения", true)
		return
	}
	b.answerCallback(ctx, cb.ID, "Изменение подтверждено", false)
	b.replyHTML(ctx, cb.Message.Chat.ID, "✅ Изменение "+FormatCode(actionID)+" подтверждено (Dead-Man's Switch снят).")
}

func (b *Bot) cbUndo(ctx context.Context, cb *CallbackQuery, actionID string) {
	if b.callbacks.OnUndo == nil {
		b.answerCallback(ctx, cb.ID, "Откат не подключен", true)
		return
	}
	res, err := b.callbacks.OnUndo(ctx, actionID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Ошибка отката", true)
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Undo error: "+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, "Откат выполнен", false)
	if res == "" {
		res = "Действие отменено."
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("↩️ <b>Undo %s:</b> %s", FormatCode(actionID), EscapeHTML(res)))
}

func (b *Bot) cbTrust(ctx context.Context, cb *CallbackQuery, incID string) {
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	if b.callbacks.OnTrust != nil {
		if err := b.callbacks.OnTrust(ctx, inc, defaultTrustDays); err != nil {
			b.answerCallback(ctx, cb.ID, "Ошибка trust", true)
			b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Trust error: "+EscapeHTML(err.Error()))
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
			b.answerCallback(ctx, cb.ID, "Ошибка сохранения trust", true)
			return
		}
		_ = b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusIgnored)
		inc.Status = core.IncidentStatusIgnored
	}
	b.answerCallback(ctx, cb.ID, "Добавлено в доверенные на 30 дней", false)
	_ = b.NotifyIncident(ctx, inc)
}

func (b *Bot) cbInspect(ctx context.Context, cb *CallbackQuery, incID string) {
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	b.answerCallback(ctx, cb.ID, "Подробности отправлены", false)

	var sb strings.Builder
	fmt.Fprintf(&sb, "🔍 <b>Inspect %s</b>\n", FormatCode(inc.ID))
	fmt.Fprintf(&sb, "<b>%s</b>\n", EscapeHTML(inc.Title))
	fmt.Fprintf(&sb, "Node: %s | Source: %s | Status: %s\n",
		FormatCode(inc.NodeID), FormatCode(inc.Source), FormatCode(inc.Status))
	if inc.Evidence != "" {
		fmt.Fprintf(&sb, "\n<b>Evidence:</b>\n%s\n", FormatPre(TruncateRunes(inc.Evidence, 1200)))
	}
	if b.store != nil {
		if steps, err := b.store.ListAgentSteps(ctx, inc.ID); err == nil && len(steps) > 0 {
			sb.WriteString("\n<b>Agent Steps:</b>\n")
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
				fmt.Fprintf(&sb, "… и ещё %d\n", len(steps)-maxSteps)
			}
		}
		if items, err := b.store.ListEvidence(ctx, inc.ID); err == nil && len(items) > 0 {
			sb.WriteString("\n<b>Forensic Evidence:</b>\n")
			maxItems := len(items)
			if maxItems > 10 {
				maxItems = 10
			}
			for i := 0; i < maxItems; i++ {
				it := items[i]
				fmt.Fprintf(&sb, "• %s (%s): %s\n", FormatCode(it.Kind), FormatCode(it.Path), EscapeHTML(TruncateRunes(it.Summary, 140)))
			}
			if len(items) > maxItems {
				fmt.Fprintf(&sb, "… и ещё %d\n", len(items)-maxItems)
			}
		}
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, sb.String())
}

func (b *Bot) cbMute(ctx context.Context, cb *CallbackQuery, incID string) {
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	if b.store != nil {
		if err := b.store.UpdateIncidentStatus(ctx, inc.ID, core.IncidentStatusMuted); err != nil {
			b.answerCallback(ctx, cb.ID, "Ошибка mute", true)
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
	b.answerCallback(ctx, cb.ID, "Приглушено на 24ч", false)
	_ = b.NotifyIncident(ctx, inc)
}

func (b *Bot) cbCloudLock(ctx context.Context, cb *CallbackQuery, nodeID string) {
	if b.callbacks.OnCloudLock == nil {
		b.answerCallback(ctx, cb.ID, "Cloud Lock не подключен", true)
		return
	}
	b.answerCallback(ctx, cb.ID, "Cloud Lock: выполняется…", false)
	res, err := b.callbacks.OnCloudLock(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Cloud Lock error: "+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = "Сетевая изоляция включена."
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("🔌 <b>Cloud Lock (%s):</b> %s", FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbCloudOff(ctx context.Context, cb *CallbackQuery, nodeID string) {
	if b.callbacks.OnCloudSnapOff == nil {
		b.answerCallback(ctx, cb.ID, "Cloud Snap+Off не подключен", true)
		return
	}
	b.answerCallback(ctx, cb.ID, "Snap+Off: выполняется…", false)
	res, err := b.callbacks.OnCloudSnapOff(ctx, nodeID)
	if err != nil {
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Snap+Off error: "+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = "Снимок создан, сервер выключен."
	}
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("❄️ <b>Snap+Off (%s):</b> %s", FormatCode(nodeID), EscapeHTML(res)))
}

func (b *Bot) cbNotMe(ctx context.Context, cb *CallbackQuery, ip string) {
	if b.callbacks.OnBanIP == nil {
		b.answerCallback(ctx, cb.ID, "Блокировка IP не подключена", true)
		return
	}
	if err := b.callbacks.OnBanIP(ctx, ip, "owner clicked 'not me' in telegram"); err != nil {
		b.answerCallback(ctx, cb.ID, "Ошибка бана IP", true)
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Ban IP error: "+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, "IP заблокирован", false)
	b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("🚨 IP %s заблокирован по сигналу «Это не я!».", FormatCode(ip)))
}
