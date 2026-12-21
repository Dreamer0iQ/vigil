package telegram

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"vigil/internal/agent"
	"vigil/internal/core"
)

func (b *Bot) handleMessage(ctx context.Context, msg *Message) {
	chatID := msg.Chat.ID
	if !b.isAllowed(chatID) {
		b.logger.Warn("telegram: dropped unauthorized message", "chat_id", chatID)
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

	ui := b.ui()
	switch cmd {
	case "/start", "/help":
		b.replyHTML(ctx, chatID, formatHelpText(b.lang))
	case "/status":
		b.cmdStatus(ctx, chatID)
	case "/scan":
		b.cmdScan(ctx, chatID)
	case "/hunt":
		b.cmdHunt(ctx, chatID, argStr)
	case "/clean":
		b.cmdClean(ctx, chatID, argStr)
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
			b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode(ui.AskArgPlaceholder))
			return
		}
		b.handleAsk(ctx, chatID, argStr)
	case "/stop":
		b.cmdStop(ctx, chatID)
	case "/resume":
		b.cmdResume(ctx, chatID)
	default:
		b.replyHTML(ctx, chatID, fmt.Sprintf(ui.UnknownCmdFmt, FormatCode(cmd)))
	}
}

func (b *Bot) cmdStatus(ctx context.Context, chatID int64) {
	m := b.fetchSurvival(ctx)
	if m == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(b.ui().StatusNoMetrics))
		return
	}
	b.replyHTML(ctx, chatID, formatSurvivalMetrics(m, b.lang))
}

func (b *Bot) cmdScan(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.callbacks.OnScan == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ScanNotWired))
		return
	}
	res, err := b.callbacks.OnScan(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ScanErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = ui.ScanDefaultDone
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("🔎 <b>%s:</b> %s", EscapeHTML(ui.ScanHeader), EscapeHTML(res)))
}

func (b *Bot) cmdHunt(ctx context.Context, chatID int64, targetArg string) {
	ui := b.ui()
	if b.agent == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AgentNotWired))
		return
	}
	targetNode := b.nodeID
	if fields := strings.Fields(strings.TrimSpace(targetArg)); len(fields) > 0 {
		if candidate := strings.TrimPrefix(fields[0], "@"); candidate != "" {
			targetNode = candidate
		}
	}
	stopTyping := b.startTyping(ctx, chatID)
	inc, err := b.agent.RunThreatHunt(ctx, targetNode)
	stopTyping()
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.HuntErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if inc == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.HuntClean))
		return
	}
	text := FormatIncidentMessageForLang(inc, b.lang)
	markup := buildIncidentKeyboardWithCloud(inc, b.lang, b.callbackData, b.hasCloudControl(inc.NodeID))
	msg, err := b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                chatID,
		Text:                  text,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	})
	if err != nil {
		b.logger.Warn("telegram: send hunt incident failed", "incident_id", inc.ID, "chat_id", chatID, "err", err)
		return
	}
	if msg != nil && msg.MessageID != 0 {
		b.recordMessageID(inc.ID, chatID, msg.MessageID)
		if b.isPrimaryChat(chatID) && inc.TGMessageID != msg.MessageID {
			inc.TGMessageID = msg.MessageID
			if b.store != nil && inc.ID != "" {
				if saveErr := b.store.SaveIncident(ctx, inc); saveErr != nil {
					b.logger.Warn("telegram: persist hunt TGMessageID failed", "incident_id", inc.ID, "err", saveErr)
				}
			}
		}
	}
}

func (b *Bot) cmdVulns(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.store == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.StoreUnavailable))
		return
	}
	vulns, err := b.store.ListVulns(ctx, "", "")
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.VulnsErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatVulnsSummary(vulns, b.lang))
}

func (b *Bot) cmdPorts(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.callbacks.OnGetPorts == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.PortsNotWired))
		return
	}
	ports, err := b.callbacks.OnGetPorts(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.PortsErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatPortsSummary(ports, b.lang))
}

func (b *Bot) cmdServices(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.callbacks.OnGetServices == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ServicesNotWired))
		return
	}
	services, err := b.callbacks.OnGetServices(ctx)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ServicesErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	b.replyHTML(ctx, chatID, formatServicesSummary(services, b.lang))
}

func (b *Bot) cmdDeployWindow(ctx context.Context, chatID int64, mode, durArg string, fallback time.Duration) {
	ui := b.ui()
	if b.callbacks.OnDeployWindow == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowNotWired))
		return
	}
	dur := fallback
	if durArg != "" {
		parsed, err := time.ParseDuration(strings.Fields(durArg)[0])
		if err != nil || parsed <= 0 {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowBadDuration)+FormatCode("/"+mode+" 45m"))
			return
		}
		dur = parsed
	}
	if err := b.callbacks.OnDeployWindow(ctx, mode, dur); err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	label := ui.WindowDeployLabel
	if mode == "work" {
		label = ui.WindowWorkLabel
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf(ui.WindowActivatedFmt, EscapeHTML(label), FormatCode(dur.String())))
}

func (b *Bot) cmdAddNode(ctx context.Context, chatID int64, name string) {
	ui := b.ui()
	name = strings.TrimSpace(name)
	if name == "" {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode(ui.AddNodeArgPlaceholder))
		return
	}
	if b.hub == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.HubNotActive))
		return
	}
	if b.hubURL == "" {
		b.replyHTML(ctx, chatID, ui.HubURLUnset)
		return
	}
	tok, err := b.hub.CreateJoinToken(name)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AddNodeTokenErrPrefix)+EscapeHTML(err.Error()))
		return
	}
	cmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- --join %s --token %s --node-name %s",
		installScriptURL,
		shellSafeArg(b.hubURL),
		shellSafeArg(tok),
		shellSafeArg(name),
	)
	if b.hubFP != "" {
		cmd += " --hub-fp " + shellSafeArg(b.hubFP)
	}
	if tlsFP := b.resolveHubTLSFingerprint(); tlsFP != "" {
		cmd += " --tls-fp " + shellSafeArg(tlsFP)
	}
	msg := fmt.Sprintf(ui.AddNodeHeaderFmt, FormatCode(name), FormatPre(cmd))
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
	ui := b.ui()
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode(ui.UndoArgPlaceholder))
		return
	}
	if b.callbacks.OnUndo == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UndoNotWired))
		return
	}
	res, err := b.callbacks.OnUndo(ctx, actionID)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UndoErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = ui.UndoDefaultDone
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("↩️ <b>%s %s:</b> %s", EscapeHTML(ui.UndoHeader), FormatCode(actionID), EscapeHTML(res)))
}

func (b *Bot) cmdUnban(ctx context.Context, chatID int64, ip string) {
	ui := b.ui()
	ip = strings.TrimSpace(ip)
	if ip == "" {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode(ui.UnbanArgPlaceholder))
		return
	}
	if b.callbacks.OnUnban == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UnbanNotWired))
		return
	}
	res, err := b.callbacks.OnUnban(ctx, ip)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UnbanErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if res == "" {
		res = ui.UnbanDefaultDone
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("🟢 <b>%s %s:</b> %s", EscapeHTML(ui.UnbanHeader), FormatCode(ip), EscapeHTML(res)))
}

func (b *Bot) cmdCost(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.store == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.StoreUnavailable))
		return
	}
	today := b.now().UTC().Format("2006-01-02")
	spend, err := b.store.GetDailySpend(ctx, today)
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.CostErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if spend == nil {
		spend = &core.DailySpend{Date: today}
	}
	pct := cacheHitPct(spend)
	budget := b.currentDailyBudget(ctx)
	msg := fmt.Sprintf(ui.CostCardFmt,
		EscapeHTML(today), spend.TotalUSD, budget, spend.Calls,
		spend.TokensIn, spend.CachedTokens, pct, spend.TokensOut)
	b.replyHTML(ctx, chatID, msg)
}

func (b *Bot) cmdStop(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.agent == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AgentNotWired))
		return
	}
	b.agent.SetPaused(true)
	b.agent.CancelAll()
	b.replyHTML(ctx, chatID, EscapeHTML(ui.StopConfirmed))
}

func (b *Bot) cmdResume(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.agent == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AgentNotWired))
		return
	}
	b.agent.SetPaused(false)
	if b.lang == "ru" {
		b.replyHTML(ctx, chatID, "▶️ <b>Агент возобновлён</b> — триаж и автодействия снова активны.")
		return
	}
	b.replyHTML(ctx, chatID, "▶️ <b>Agent resumed</b> — triage and approved actions are active again.")
}

func (b *Bot) cmdClean(ctx context.Context, chatID int64, targetArg string) {
	ui := b.ui()
	if b.agent == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AgentNotWired))
		return
	}
	targetNode := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(targetArg), "@"))
	if targetNode == "" {
		targetNode = b.nodeID
	}
	stopTyping := b.startTyping(ctx, chatID)
	inc, err := b.agent.AnalyzeDiskHygiene(ctx, targetNode)
	stopTyping()
	if err != nil {
		prefix := "Disk analysis failed: "
		if b.lang == "ru" {
			prefix = "Ошибка анализа диска: "
		}
		b.replyHTML(ctx, chatID, EscapeHTML(prefix)+EscapeHTML(err.Error()))
		return
	}
	if inc == nil {
		msg := "Disk check completed: no reclaimable caches found."
		if b.lang == "ru" {
			msg = "Проверка диска завершена: безопасных кешей для очистки не найдено."
		}
		b.replyHTML(ctx, chatID, EscapeHTML(msg))
		return
	}
	_ = b.NotifyIncident(ctx, inc)
}

func parseAskTarget(rawPrompt, defaultNode string) (nodeID, question string) {
	trimmed := strings.TrimSpace(rawPrompt)
	if !strings.HasPrefix(trimmed, "@") {
		return defaultNode, trimmed
	}
	idx := strings.IndexFunc(trimmed, unicode.IsSpace)
	if idx < 0 {
		// Only "@node" with no question text.
		candidate := strings.TrimPrefix(trimmed, "@")
		if candidate == "" {
			return defaultNode, trimmed
		}
		return candidate, ""
	}
	candidate := strings.TrimPrefix(trimmed[:idx], "@")
	if candidate == "" {
		return defaultNode, trimmed
	}
	return candidate, strings.TrimSpace(trimmed[idx:])
}

func (b *Bot) handleAsk(ctx context.Context, chatID int64, prompt string) {
	ui := b.ui()
	if b.agent == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AgentNotWired))
		return
	}
	targetNode, question := parseAskTarget(prompt, b.nodeID)
	if strings.TrimSpace(question) == "" {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode(ui.AskArgPlaceholder))
		return
	}
	stopTyping := b.startTyping(ctx, chatID)
	askCtx := agent.WithChatScope(ctx, fmt.Sprintf("tg:%d", chatID))
	answer, err := b.agent.AskChat(askCtx, targetNode, question)
	stopTyping()
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AskErrorPrefix)+EscapeHTML(err.Error()))
		return
	}
	if strings.TrimSpace(answer) == "" {
		answer = ui.AskEmptyAnswer
	}
	b.replyHTML(ctx, chatID, EscapeHTML(answer))
}
