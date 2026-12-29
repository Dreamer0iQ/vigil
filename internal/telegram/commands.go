package telegram

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"vigil/internal/agent"
	"vigil/internal/config"
	"vigil/internal/core"
)

var reValidSemverTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`)

func installScriptURLForVersion(ver string) string {
	ref := "main"
	trimmed := strings.TrimSpace(ver)
	if trimmed != "" && trimmed != "dev" && reValidSemverTag.MatchString(trimmed) {
		ref = trimmed
	}
	return fmt.Sprintf(installScriptBaseURL, ref)
}

func (b *Bot) handleMessage(ctx context.Context, msg *Message) {
	if !b.isMessageAuthorized(msg, false) {
		b.logUnauthorizedUpdate(Update{Message: msg})
		return
	}
	if b.isMessageStale(msg) {
		b.logger.Warn("telegram: dropped stale message", "chat_id", msg.Chat.ID, "date", msg.Date)
		return
	}
	chatID := msg.Chat.ID
	var fromID int64
	if msg.From != nil && msg.From.ID != 0 {
		fromID = msg.From.ID
	} else if msg.Chat.Type == "private" && msg.Chat.ID > 0 {
		fromID = msg.Chat.ID
	}
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	if strings.HasPrefix(text, "/") {
		b.handleCommand(ctx, chatID, fromID, text)
		return
	}
	if msg.Chat.Type != "private" {
		botID, botUsername := b.ensureBotIdentity(ctx)
		isReplyToBot := msg.ReplyToMessage != nil && msg.ReplyToMessage.From != nil &&
			((botID != 0 && msg.ReplyToMessage.From.ID == botID) ||
				(botUsername != "" && strings.EqualFold(msg.ReplyToMessage.From.Username, botUsername)))
		mentioned, stripped := stripBotMention(text, botUsername)
		if !isReplyToBot && !mentioned {
			return
		}
		if mentioned {
			text = strings.TrimSpace(stripped)
			if text == "" {
				return
			}
		}
	}
	b.handleAsk(ctx, chatID, fromID, text)
}

func isUsernameChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
}

func stripBotMention(text, botUsername string) (bool, string) {
	botUsername = strings.TrimPrefix(strings.TrimSpace(botUsername), "@")
	if botUsername == "" {
		return false, text
	}
	needle := "@" + botUsername
	var out strings.Builder
	matched := false
	pos := 0
	for pos < len(text) {
		rel := strings.IndexByte(text[pos:], '@')
		if rel < 0 {
			out.WriteString(text[pos:])
			break
		}
		start := pos + rel
		end := start + len(needle)
		if end <= len(text) && strings.EqualFold(text[start:end], needle) {
			leftOK := start == 0
			if !leftOK {
				prevRune, _ := utf8.DecodeLastRuneInString(text[:start])
				leftOK = !isUsernameChar(prevRune)
			}
			rightOK := end == len(text)
			if !rightOK {
				nextRune, _ := utf8.DecodeRuneInString(text[end:])
				rightOK = !isUsernameChar(nextRune)
			}
			if leftOK && rightOK {
				matched = true
				out.WriteString(text[pos:start])
				if end < len(text) && (text[end] == ',' || text[end] == ':') {
					end++
				}
				pos = end
				continue
			}
		}
		out.WriteString(text[pos : start+1])
		pos = start + 1
	}
	if !matched {
		return false, text
	}
	return true, strings.Join(strings.Fields(out.String()), " ")
}

func (b *Bot) handleCommand(ctx context.Context, chatID, fromID int64, raw string) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return
	}
	cmd, forUs := b.parseCommandTarget(ctx, fields[0])
	if !forUs {
		return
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
		b.handleAsk(ctx, chatID, fromID, argStr)
	case "/stop":
		b.cmdStop(ctx, chatID)
	case "/resume":
		b.cmdResume(ctx, chatID)
	case "/auto", "/autonomous":
		b.cmdAutonomous(ctx, chatID, argStr)
	case "/mode", "/aimode":
		b.cmdAIMode(ctx, chatID, argStr)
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ScanErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if res == "" {
		res = ui.ScanDefaultDone
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf("🔎 <b>%s:</b> %s", EscapeHTML(ui.ScanHeader), EscapeHTML(res)))
}

func (b *Bot) sendIncidentDirect(ctx context.Context, chatID int64, inc *core.Incident, logAction string) {
	effectiveNodeID := resolveDefaultNodeID(inc.NodeID, b.nodeID)
	text := FormatIncidentMessageForLang(inc, b.lang)
	markup := buildIncidentKeyboardWithOptions(inc, b.lang, b.callbackData, b.hasCloudControl(ctx, effectiveNodeID), b.nodeID)
	msg, err := b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                chatID,
		Text:                  text,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
		ReplyMarkup:           markup,
	})
	if err != nil {
		b.logger.Warn("telegram: send "+logAction+" incident failed", "incident_id", inc.ID, "chat_id", chatID, "err", err)
		return
	}
	if msg != nil && msg.MessageID != 0 {
		b.recordMessageID(inc.ID, chatID, msg.MessageID)
		b.recordMessageLoud(inc.ID, piercesQuietHours(inc))
		if b.isPrimaryChat(chatID) && inc.TGMessageID != msg.MessageID {
			inc.TGMessageID = msg.MessageID
			b.persistTGMessageID(ctx, inc, msg.MessageID)
		}
	}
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.HuntErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if inc == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.HuntClean))
		return
	}
	b.sendIncidentDirect(ctx, chatID, inc, "hunt")
}

func (b *Bot) cmdVulns(ctx context.Context, chatID int64) {
	ui := b.ui()
	if b.store == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.StoreUnavailable))
		return
	}
	vulns, err := b.store.ListVulns(ctx, "", "")
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.VulnsErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.PortsErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ServicesErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
	label := ui.WindowDeployLabel
	if mode == "work" {
		label = ui.WindowWorkLabel
	}

	fields := strings.Fields(strings.TrimSpace(durArg))
	if len(fields) > 0 {
		first := strings.ToLower(fields[0])
		if first == "clear" || first == "off" || first == "stop" {
			clearMode := "clear"
			targetNode := ""
			if len(fields) >= 2 {
				if candidate := strings.TrimPrefix(strings.TrimSpace(fields[1]), "@"); candidate != "" {
					clearMode = "clear:" + candidate
					targetNode = candidate
				}
			}
			if err := b.callbacks.OnDeployWindow(ctx, clearMode, 0); err != nil {
				b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
				return
			}
			if targetNode != "" {
				b.replyHTML(ctx, chatID, fmt.Sprintf(ui.WindowNodeClearedFmt, EscapeHTML(label), FormatCode(targetNode)))
				return
			}
			b.replyHTML(ctx, chatID, fmt.Sprintf(ui.WindowClearedFmt, EscapeHTML(label)))
			return
		}
	}

	dur := fallback
	if len(fields) > 0 {
		parsed, err := time.ParseDuration(fields[0])
		if err != nil || parsed <= 0 {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowBadDuration)+FormatCode("/"+mode+" 45m"))
			return
		}
		if parsed > maxDeployWindowDuration {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowMaxDuration)+FormatCode("/"+mode+" 4h"))
			return
		}
		dur = parsed
	}
	if err := b.callbacks.OnDeployWindow(ctx, mode, dur); err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.WindowErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AddNodeTokenErrPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	cmd := fmt.Sprintf("curl -fsSL %s | sudo sh -s -- --join %s --token %s --node-name %s",
		installScriptURLForVersion(b.buildVersion),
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UndoErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UnbanErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.CostErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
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
	b.replyHTML(ctx, chatID, ui.ResumeConfirmed)
}

func (b *Bot) cmdAutonomous(ctx context.Context, chatID int64, argStr string) {
	ui := b.ui()
	trimmed := strings.ToLower(strings.TrimSpace(argStr))
	switch trimmed {
	case "", "status":
		if b.callbacks.OnGetAutonomousMode == nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.AutoNotWired))
			return
		}
		if b.callbacks.OnGetAutonomousMode() {
			b.replyHTML(ctx, chatID, ui.AutoStatusOn)
		} else {
			b.replyHTML(ctx, chatID, ui.AutoStatusOff)
		}
	case "on", "enable", "enabled", "1", "true":
		if b.callbacks.OnSetAutonomousMode == nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.AutoNotWired))
			return
		}
		if err := b.callbacks.OnSetAutonomousMode(ctx, true); err != nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.AutoErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
		b.replyHTML(ctx, chatID, ui.AutoEnabledMsg)
	case "off", "disable", "disabled", "0", "false":
		if b.callbacks.OnSetAutonomousMode == nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.AutoNotWired))
			return
		}
		if err := b.callbacks.OnSetAutonomousMode(ctx, false); err != nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.AutoErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
			return
		}
		b.replyHTML(ctx, chatID, ui.AutoDisabledMsg)
	default:
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode("/auto [status|on|off]"))
	}
}

func (b *Bot) cmdAIMode(ctx context.Context, chatID int64, argStr string) {
	ui := b.ui()
	arg := strings.ToLower(strings.TrimSpace(argStr))
	if arg == "" || arg == "status" {
		if b.callbacks.OnGetAIMode == nil {
			b.replyHTML(ctx, chatID, EscapeHTML(ui.ModeNotWired))
			return
		}
		cur, ok := config.NormalizeAIMode(b.callbacks.OnGetAIMode())
		if !ok {
			cur = core.AIModeBalanced
		}
		b.replyHTML(ctx, chatID, fmt.Sprintf(ui.ModeStatusFmt, EscapeHTML(strings.ToUpper(cur)), EscapeHTML(aiModeDesc(ui, cur))))
		return
	}
	target, ok := config.NormalizeAIMode(arg)
	if !ok {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.UsagePrefix)+FormatCode("/mode [status|eco|balanced|deep]"))
		return
	}
	if b.callbacks.OnSetAIMode == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ModeNotWired))
		return
	}
	if err := b.callbacks.OnSetAIMode(ctx, target); err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.ModeErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	b.replyHTML(ctx, chatID, fmt.Sprintf(ui.ModeUpdatedFmt, EscapeHTML(strings.ToUpper(target)), EscapeHTML(aiModeDesc(ui, target))))
}

func aiModeDesc(ui langStrings, mode string) string {
	switch mode {
	case core.AIModeEco:
		return ui.ModeDescEco
	case core.AIModeDeep:
		return ui.ModeDescDeep
	default:
		return ui.ModeDescBalanced
	}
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
		b.replyHTML(ctx, chatID, EscapeHTML(ui.CleanErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if inc == nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.CleanEmpty))
		return
	}
	b.sendIncidentDirect(ctx, chatID, inc, "clean")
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

func (b *Bot) handleAsk(ctx context.Context, chatID, fromID int64, prompt string) {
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
	scope := fmt.Sprintf("tg:%d", chatID)
	if fromID != 0 {
		scope = fmt.Sprintf("tg:%d:%d", chatID, fromID)
	}
	askCtx := agent.WithChatScope(ctx, scope)
	answer, err := b.agent.AskChat(askCtx, targetNode, question)
	stopTyping()
	if err != nil {
		b.replyHTML(ctx, chatID, EscapeHTML(ui.AskErrorPrefix)+EscapeHTML(b.sanitizeErrText(err)))
		return
	}
	if strings.TrimSpace(answer) == "" {
		answer = ui.AskEmptyAnswer
	}
	b.replyHTML(ctx, chatID, EscapeHTML(answer))
}
