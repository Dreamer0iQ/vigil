package telegram

import (
	"context"
	"fmt"
	"strings"
	"time"

	"vigil/internal/core"
)

func (b *Bot) handleMessage(ctx context.Context, msg *Message) {
	chatID := msg.Chat.ID
	if !b.isAllowed(chatID) {
		b.logger.Printf("telegram: dropped unauthorized message from chat_id=%d", chatID)
		return
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	if strings.HasPrefix(text, "/") {
		b.handleCommand(ctx, chatID, text)
		return
	}
	b.handleAsk(ctx, chatID, text)
}

func (b *Bot) handleCommand(ctx context.Context, chatID int64, raw string) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return
	}
	cmd := strings.ToLower(fields[0])
	if idx := strings.IndexByte(cmd, '@'); idx >= 0 {
		cmd = cmd[:idx]
	}
	argStr := strings.TrimSpace(strings.TrimPrefix(raw, fields[0]))

	switch cmd {
	case "/start", "/help":
		b.replyHTML(ctx, chatID, formatHelpText())
	case "/status":
		b.cmdStatus(ctx, chatID)
	case "/scan":
		b.cmdScan(ctx, chatID)
	case "/hunt":
		b.cmdHunt(ctx, chatID)
	case "/vulns":
		b.cmdVulns(ctx, chatID)
	case "/ports":
		b.cmdPorts(ctx, chatID)
	case "/services":
		b.cmdServices(ctx, chatID)
	case "/deploy":
		b.cmdDeployWindow(ctx, chatID, "deploy", argStr, defaultDeployDuration)
	case "/work":
		b.cmdDeployWindow(ctx, chatID, "work", argStr, defaultWorkDuration)
	case "/addnode":
		b.cmdAddNode(ctx, chatID, argStr)
	case "/undo":
		b.cmdUndo(ctx, chatID, argStr)
	case "/unban":
		b.cmdUnban(ctx, chatID, argStr)
	case "/cost":
		b.cmdCost(ctx, chatID)
	case "/ask":
		if argStr == "" {
			b.replyHTML(ctx, chatID, "Использование: "+FormatCode("/ask <вопрос>"))
			return
		}
		b.handleAsk(ctx, chatID, argStr)
	case "/stop":
		b.cmdStop(ctx, chatID)
	default:
		b.replyHTML(ctx, chatID, "Неизвестная команда "+FormatCode(cmd)+". Список: /help")
	}
}

func (b *Bot) cmdStatus(ctx context.Context, chatID int64) {
	m := b.fetchSurvival(ctx)
	if m == nil {
		b.replyHTML(ctx, chatID, "Метрики пока недоступны.")
		return
	}
	b.replyHTML(ctx, chatID, formatSurvivalMetrics(m))
}

func (b *Bot) cmdScan(ctx context.Context, chatID int64) {
	if b.callbacks.OnScan == nil {
		b.replyHTML(ctx, chatID, "Обработчик сканирования не подключен.")
		return
	}
	res, err := b.callbacks.OnScan(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка сканирования: "+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = "Детерминированное сканирование завершено."
	}
	b.replyHTML(ctx, chatID, "🔎 <b>Scan:</b> "+EscapeHTML(res))
}

func (b *Bot) cmdHunt(ctx context.Context, chatID int64) {
	if b.agent == nil {
		b.replyHTML(ctx, chatID, "AI-агент не подключен.")
		return
	}
	inc, err := b.agent.RunThreatHunt(ctx, b.nodeID)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка threat hunt: "+EscapeHTML(err.Error()))
		return
	}
	if inc == nil {
		b.replyHTML(ctx, chatID, "✅ Threat hunt завершён: подозрительной активности не найдено.")
		return
	}
	text := FormatIncidentMessage(inc)
	markup := buildIncidentKeyboardWith(inc, b.callbackData)
	msg, err := b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                chatID,
		Text:                  text,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	})
	if err != nil {
		b.logger.Printf("telegram: send hunt incident %s to chat %d failed: %v", inc.ID, chatID, err)
		return
	}
	if msg != nil && msg.MessageID != 0 {
		b.recordMessageID(inc.ID, chatID, msg.MessageID)
		if b.isPrimaryChat(chatID) && inc.TGMessageID != msg.MessageID {
			inc.TGMessageID = msg.MessageID
			if b.store != nil && inc.ID != "" {
				if saveErr := b.store.SaveIncident(ctx, inc); saveErr != nil {
					b.logger.Printf("telegram: persist hunt TGMessageID for %s failed: %v", inc.ID, saveErr)
				}
			}
		}
	}
}

func (b *Bot) cmdVulns(ctx context.Context, chatID int64) {
	if b.store == nil {
		b.replyHTML(ctx, chatID, "Хранилище недоступно.")
		return
	}
	vulns, err := b.store.ListVulns(ctx, "", "")
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка чтения уязвимостей: "+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatVulnsSummary(vulns))
}

func (b *Bot) cmdPorts(ctx context.Context, chatID int64) {
	if b.callbacks.OnGetPorts == nil {
		b.replyHTML(ctx, chatID, "Коллектор портов не подключен.")
		return
	}
	ports, err := b.callbacks.OnGetPorts(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка получения портов: "+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatPortsSummary(ports))
}

func (b *Bot) cmdServices(ctx context.Context, chatID int64) {
	if b.callbacks.OnGetServices == nil {
		b.replyHTML(ctx, chatID, "Коллектор сервисов не подключен.")
		return
	}
	services, err := b.callbacks.OnGetServices(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка получения сервисов: "+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatServicesSummary(services))
}

func (b *Bot) cmdDeployWindow(ctx context.Context, chatID int64, mode, durArg string, fallback time.Duration) {
	if b.callbacks.OnDeployWindow == nil {
		b.replyHTML(ctx, chatID, "Режим окна обслуживания не подключен.")
		return
	}
	dur := fallback
	if durArg != "" {
		parsed, err := time.ParseDuration(strings.Fields(durArg)[0])
		if err != nil || parsed <= 0 {
			b.replyHTML(ctx, chatID, "Некорректная длительность. Пример: "+FormatCode("/"+mode+" 45m"))
			return
		}
		dur = parsed
	}
	if err := b.callbacks.OnDeployWindow(ctx, mode, dur); err != nil {
		b.replyHTML(ctx, chatID, "Не удалось включить окно: "+EscapeHTML(err.Error()))
		return
	}
	label := "Deploy Quiet Mode"
	if mode == "work" {
		label = "Work Window"
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("🛠 <b>%s</b> активирован на %s.", label, FormatCode(dur.String())))
}

func (b *Bot) cmdAddNode(ctx context.Context, chatID int64, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		b.replyHTML(ctx, chatID, "Использование: "+FormatCode("/addnode <name>"))
		return
	}
	if b.hub == nil {
		b.replyHTML(ctx, chatID, "Режим Hub не активен.")
		return
	}
	if b.hubURL == "" {
		b.replyHTML(ctx, chatID, "URL хаба не настроен (укажите <code>hub.url</code> в конфиге), чтобы сформировать рабочую команду подключения ноды.")
		return
	}
	tok, err := b.hub.CreateJoinToken(name)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка создания токена: "+EscapeHTML(err.Error()))
		return
	}
	cmd := fmt.Sprintf("curl -fsSL %s | sh -s -- --join %s --token %s --node-name %s",
		installScriptURL,
		shellSafeArg(b.hubURL),
		shellSafeArg(tok),
		shellSafeArg(name),
	)
	if b.hubFP != "" {
		cmd += " --hub-fp " + shellSafeArg(b.hubFP)
	}
	msg := fmt.Sprintf("🧩 <b>Подключение ноды %s</b>\nВыполните на сервере:\n%s",
		FormatCode(name), FormatPre(cmd))
	b.replyHTML(ctx, chatID, msg)
}

func shellSafeArg(s string) string {
	safe := len(s) > 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/' || c == '@' || c == '+' || c == '=') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func (b *Bot) cmdUndo(ctx context.Context, chatID int64, actionID string) {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		b.replyHTML(ctx, chatID, "Использование: "+FormatCode("/undo <actionID>"))
		return
	}
	if b.callbacks.OnUndo == nil {
		b.replyHTML(ctx, chatID, "Обработчик отката не подключен.")
		return
	}
	res, err := b.callbacks.OnUndo(ctx, actionID)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка отката: "+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = "Действие отменено."
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("↩️ <b>Undo %s:</b> %s", FormatCode(actionID), EscapeHTML(res)))
}

func (b *Bot) cmdUnban(ctx context.Context, chatID int64, ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		b.replyHTML(ctx, chatID, "Использование: "+FormatCode("/unban <ip>"))
		return
	}
	if b.callbacks.OnUnban == nil {
		b.replyHTML(ctx, chatID, "Обработчик разбана не подключен.")
		return
	}
	res, err := b.callbacks.OnUnban(ctx, ip)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка разбана: "+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = "IP разблокирован."
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("🟢 <b>Unban %s:</b> %s", FormatCode(ip), EscapeHTML(res)))
}

func (b *Bot) cmdCost(ctx context.Context, chatID int64) {
	if b.store == nil {
		b.replyHTML(ctx, chatID, "Хранилище недоступно.")
		return
	}
	today := b.now().UTC().Format("2006-01-02")
	spend, err := b.store.GetDailySpend(ctx, today)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка чтения расходов: "+EscapeHTML(err.Error()))
		return
	}
	if spend == nil {
		spend = &core.DailySpend{Date: today}
	}
	pct := cacheHitPct(spend)
	msg := fmt.Sprintf("💰 <b>LLM Spend (%s UTC)</b>\nРасход: <b>$%.4f</b> / $%.2f\nВызовов: %d\nТокены: in=%d, cached=%d (<b>%.1f%%</b>), out=%d",
		EscapeHTML(today), spend.TotalUSD, b.dailyBudget, spend.Calls,
		spend.TokensIn, spend.CachedTokens, pct, spend.TokensOut)
	b.replyHTML(ctx, chatID, msg)
}

func (b *Bot) cmdStop(ctx context.Context, chatID int64) {
	if b.agent == nil {
		b.replyHTML(ctx, chatID, "AI-агент не подключен.")
		return
	}
	b.agent.SetPaused(true)
	b.agent.CancelAll()
	b.replyHTML(ctx, chatID, "🛑 Все задачи агента остановлены, агент поставлен на паузу.")
}

func (b *Bot) handleAsk(ctx context.Context, chatID int64, prompt string) {
	if b.agent == nil {
		b.replyHTML(ctx, chatID, "AI-агент не подключен.")
		return
	}
	answer, err := b.agent.AskChat(ctx, b.nodeID, prompt)
	if err != nil {
		b.replyHTML(ctx, chatID, "Ошибка AI-ответа: "+EscapeHTML(err.Error()))
		return
	}
	if strings.TrimSpace(answer) == "" {
		answer = "(пустой ответ)"
	}
	b.replyHTML(ctx, chatID, EscapeHTML(answer))
}
