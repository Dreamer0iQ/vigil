package telegram

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

const (
	defaultPollTimeoutSec = 25
	defaultDeployDuration = 30 * time.Minute
	defaultWorkDuration   = 2 * time.Hour
	defaultTrustDays      = 30
	defaultMuteDuration   = 24 * time.Hour
	installScriptURL      = "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"
)

// Callbacks provides optional hooks keeping the telegram package decoupled from
// collectors, policy enforcement, and cloud controllers.
type Callbacks struct {
	OnScan           func(ctx context.Context) (string, error)
	OnDeployWindow   func(ctx context.Context, mode string, dur time.Duration) error
	OnUndo           func(ctx context.Context, actionID string) (string, error)
	OnConfirm        func(ctx context.Context, actionID string) error
	OnUnban          func(ctx context.Context, ip string) (string, error)
	OnTrust          func(ctx context.Context, inc *core.Incident, days int) error
	OnBanIP          func(ctx context.Context, ip string, reason string) error
	OnGetSurvival    func(ctx context.Context) (*core.SurvivalMetrics, error)
	OnGetPorts       func(ctx context.Context) ([]core.PortExposure, error)
	OnGetServices    func(ctx context.Context) ([]core.ServiceStatus, error)
	OnDisableService func(ctx context.Context, inc *core.Incident) (string, error)
	OnCloudLock      func(ctx context.Context, nodeID string) (string, error)
	OnCloudSnapOff   func(ctx context.Context, nodeID string) (string, error)
}

// Options configures a Bot instance.
type Options struct {
	Config         config.TelegramConfig
	Client         *Client
	Store          core.Store
	Agent          core.AgentEngine
	Hub            core.HubDispatcher
	Bus            core.EventBus
	Callbacks      Callbacks
	HubURL         string
	HubFingerprint string
	NodeID         string
	DailyBudget    float64
	Logger         *log.Logger
	Now            func() time.Time
	PollTimeout    int
}

// Bot implements core.Notifier and an interactive Telegram long-polling bot.
type Bot struct {
	cfg         config.TelegramConfig
	client      *Client
	store       core.Store
	agent       core.AgentEngine
	hub         core.HubDispatcher
	bus         core.EventBus
	callbacks   Callbacks
	hubURL      string
	hubFP       string
	nodeID      string
	dailyBudget float64
	logger      *log.Logger
	now         func() time.Time
	pollTimeout int

	allowed map[int64]struct{}

	mu       sync.Mutex
	msgIDs   map[string]map[int64]int64 // incidentID -> chatID -> messageID
	shortIDs map[string]string          // "#<hash>" -> full target ID
}

var _ core.Notifier = (*Bot)(nil)

// New creates a Bot configured from opts.
func New(opts Options) *Bot {
	client := opts.Client
	if client == nil {
		client = NewClient(opts.Config.BotToken)
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	pollTimeout := opts.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultPollTimeoutSec
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}

	allowed := make(map[int64]struct{}, len(opts.Config.AllowedChatIDs))
	for _, id := range opts.Config.AllowedChatIDs {
		allowed[id] = struct{}{}
	}

	return &Bot{
		cfg:         opts.Config,
		client:      client,
		store:       opts.Store,
		agent:       opts.Agent,
		hub:         opts.Hub,
		bus:         opts.Bus,
		callbacks:   opts.Callbacks,
		hubURL:      strings.TrimRight(strings.TrimSpace(opts.HubURL), "/"),
		hubFP:       strings.TrimSpace(opts.HubFingerprint),
		nodeID:      nodeID,
		dailyBudget: opts.DailyBudget,
		logger:      logger,
		now:         nowFn,
		pollTimeout: pollTimeout,
		allowed:     allowed,
		msgIDs:      make(map[string]map[int64]int64),
		shortIDs:    make(map[string]string),
	}
}

// isAllowed enforces a fail-closed whitelist against configured AllowedChatIDs.
func (b *Bot) isAllowed(chatID int64) bool {
	if len(b.allowed) == 0 {
		return false
	}
	_, ok := b.allowed[chatID]
	return ok
}

// isQuietHours returns true when now (UTC) falls inside [QuietHoursStart, QuietHoursEnd).
// Quiet hours are disabled when start == end.
func (b *Bot) isQuietHours(now time.Time) bool {
	start := b.cfg.QuietHoursStart
	end := b.cfg.QuietHoursEnd
	if start == end {
		return false
	}
	start = ((start % 24) + 24) % 24
	end = ((end % 24) + 24) % 24
	if start == end {
		return false
	}
	h := now.UTC().Hour()
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end
}

func piercesQuietHours(inc *core.Incident) bool {
	return inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise
}

// NotifyIncident sends or updates (in-place) an incident alert card for all allowed chats.
// If inc.TGMessageID is non-zero, editMessageText is called instead of sendMessage.
func (b *Bot) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if inc == nil {
		return errors.New("incident is nil")
	}
	if len(b.allowed) == 0 {
		return nil
	}

	isNewMessage := inc.TGMessageID == 0
	if isNewMessage {
		if inc.Status == core.IncidentStatusMuted || inc.Status == core.IncidentStatusIgnored {
			return nil
		}
		if b.isQuietHours(b.now()) && !piercesQuietHours(inc) {
			b.logger.Printf("telegram: suppressing non-critical alert %s during quiet hours", inc.ID)
			return nil
		}
	}

	text := FormatIncidentMessage(inc)
	markup := buildIncidentKeyboardWith(inc, b.callbackData)

	var firstErr error
	var primaryMsgID int64
	disableNotif := b.isQuietHours(b.now()) && !piercesQuietHours(inc)

	for _, chatID := range b.cfg.AllowedChatIDs {
		targetMsgID := b.lookupMessageID(inc, chatID)
		if targetMsgID != 0 {
			_, err := b.client.EditMessageText(ctx, EditMessageTextRequest{
				ChatID:                chatID,
				MessageID:             targetMsgID,
				Text:                  text,
				ParseMode:             ParseModeHTML,
				DisableWebPagePreview: true,
				ReplyMarkup:           markup,
			})
			if err == nil || IsNotModified(err) {
				b.recordMessageID(inc.ID, chatID, targetMsgID)
				if primaryMsgID == 0 {
					primaryMsgID = targetMsgID
				}
				continue
			}
			if !IsMessageNotFound(err) {
				b.logger.Printf("telegram: edit incident %s for chat %d failed: %v", inc.ID, chatID, err)
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			// Message was deleted on Telegram; fall through to send a fresh card.
		}

		msg, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  text,
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
			DisableNotification:   disableNotif,
			ReplyMarkup:           markup,
		})
		if err != nil {
			b.logger.Printf("telegram: send incident %s to chat %d failed: %v", inc.ID, chatID, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if msg != nil && msg.MessageID != 0 {
			b.recordMessageID(inc.ID, chatID, msg.MessageID)
			if primaryMsgID == 0 {
				primaryMsgID = msg.MessageID
			}
		}
	}

	if primaryMsgID != 0 && inc.TGMessageID != primaryMsgID {
		inc.TGMessageID = primaryMsgID
		if b.store != nil && inc.ID != "" {
			if err := b.store.SaveIncident(ctx, inc); err != nil {
				b.logger.Printf("telegram: persist TGMessageID for %s failed: %v", inc.ID, err)
			}
		}
	}
	return firstErr
}

func (b *Bot) lookupMessageID(inc *core.Incident, chatID int64) int64 {
	b.mu.Lock()
	if byChat, ok := b.msgIDs[inc.ID]; ok {
		if mid, ok := byChat[chatID]; ok && mid != 0 {
			b.mu.Unlock()
			return mid
		}
	}
	b.mu.Unlock()
	if inc.TGMessageID != 0 {
		return inc.TGMessageID
	}
	return 0
}

func (b *Bot) recordMessageID(incID string, chatID, msgID int64) {
	if incID == "" || msgID == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.msgIDs[incID]; !ok {
		b.msgIDs[incID] = make(map[int64]int64)
	}
	b.msgIDs[incID][chatID] = msgID
}

// NotifyText sends a pre-formatted HTML message to all allowed chats.
func (b *Bot) NotifyText(ctx context.Context, text string) error {
	if len(b.allowed) == 0 {
		return nil
	}
	var firstErr error
	for _, chatID := range b.cfg.AllowedChatIDs {
		_, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  text,
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
		})
		if err != nil {
			b.logger.Printf("telegram: send text to chat %d failed: %v", chatID, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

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

// NotifyTamperAlert sends a high-priority tamper/MAYDAY alert with Cloud Lock and Snap+Off inline buttons.
// It always pierces quiet hours.
func (b *Bot) NotifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	if len(b.allowed) == 0 {
		return nil
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = b.nodeID
	}
	if strings.TrimSpace(title) == "" {
		title = "TAMPER / MAYDAY ALERT"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "🚨 <b>%s</b>\n", EscapeHTML(TruncateRunes(title, 200)))
	fmt.Fprintf(&sb, "Node: %s", FormatCode(nodeID))
	if strings.TrimSpace(summary) != "" {
		fmt.Fprintf(&sb, "\n\n%s", EscapeHTML(TruncateRunes(summary, 1200)))
	}
	markup := buildTamperCloudKeyboardWith(nodeID, b.callbackData)
	var firstErr error
	for _, chatID := range b.cfg.AllowedChatIDs {
		if _, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  sb.String(),
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}); err != nil {
			b.logger.Printf("telegram: send tamper alert for %s to chat %d failed: %v", nodeID, chatID, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// NotifyDeadmanAction sends an interactive Dead-Man's Switch confirmation card.
func (b *Bot) NotifyDeadmanAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec == nil || len(b.allowed) == 0 {
		return nil
	}
	var sb strings.Builder
	sb.WriteString("⏱ <b>Подтвердите изменение (Dead-Man's Switch)</b>\n")
	fmt.Fprintf(&sb, "Action: %s | Target: %s\n", FormatCode(rec.ActionType), FormatCode(rec.Target))
	fmt.Fprintf(&sb, "ID: %s | Node: %s", FormatCode(rec.ID), FormatCode(rec.NodeID))
	if rec.DeadmanExpiresAt != nil {
		fmt.Fprintf(&sb, "\nАвто-откат: %s UTC", EscapeHTML(rec.DeadmanExpiresAt.UTC().Format("15:04:05")))
	}
	markup := buildDeadmanKeyboardWith(rec.ID, b.callbackData)
	var firstErr error
	for _, chatID := range b.cfg.AllowedChatIDs {
		if _, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  sb.String(),
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// NotifyOwnerSSHLogin alerts the owner about an SSH login from a new IP with a panic ban button.
func (b *Bot) NotifyOwnerSSHLogin(ctx context.Context, nodeID, user, ip, fingerprint string) error {
	if len(b.allowed) == 0 {
		return nil
	}
	var sb strings.Builder
	sb.WriteString("🔑 <b>Новый SSH-вход владельца</b>\n")
	fmt.Fprintf(&sb, "Node: %s | User: %s\n", FormatCode(nodeID), FormatCode(user))
	fmt.Fprintf(&sb, "IP: %s", FormatCode(ip))
	if fingerprint != "" {
		fmt.Fprintf(&sb, "\nKey: %s", FormatCode(fingerprint))
	}
	markup := BuildOwnerSSHKeyboard(ip)
	var firstErr error
	for _, chatID := range b.cfg.AllowedChatIDs {
		if _, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  sb.String(),
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// SendDailyDigest compiles and sends the daily summary (open incidents, vulns, LLM spend, disk trend).
func (b *Bot) SendDailyDigest(ctx context.Context) error {
	var sb strings.Builder
	now := b.now().UTC()
	fmt.Fprintf(&sb, "📊 <b>Vigil Daily Digest</b> (%s UTC)\n", EscapeHTML(now.Format("2006-01-02")))

	if b.store != nil {
		if incs, err := b.store.ListIncidents(ctx, core.IncidentFilter{Status: core.IncidentStatusOpen, Limit: 200}); err == nil {
			crit, high := 0, 0
			for _, inc := range incs {
				switch inc.Severity {
				case core.SeverityCritical:
					crit++
				case core.SeverityHigh:
					high++
				}
			}
			fmt.Fprintf(&sb, "\n<b>Инциденты (open):</b> %d (critical: %d, high: %d)\n", len(incs), crit, high)
		}

		if vulns, err := b.store.ListVulns(ctx, "", ""); err == nil {
			openExp, openLoc, quar, kev := 0, 0, 0, 0
			for _, v := range vulns {
				switch v.Status {
				case core.VulnStatusOpen:
					if v.Exposed {
						openExp++
					} else {
						openLoc++
					}
					if v.KEV {
						kev++
					}
				case core.VulnStatusQuarantined:
					quar++
				}
			}
			fmt.Fprintf(&sb, "<b>Уязвимости:</b> open=%d (exposed: %d, local: %d, KEV: %d), quarantined=%d\n",
				openExp+openLoc, openExp, openLoc, kev, quar)
		}

		if spend, err := b.store.GetDailySpend(ctx, now.Format("2006-01-02")); err == nil && spend != nil {
			fmt.Fprintf(&sb, "<b>LLM расходы:</b> $%.4f / $%.2f (cache hit: %.1f%%, calls: %d)\n",
				spend.TotalUSD, b.dailyBudget, cacheHitPct(spend), spend.Calls)
		}
	}

	if m := b.fetchSurvival(ctx); m != nil {
		fmt.Fprintf(&sb, "<b>Диск:</b> %.1f%% (free %.1f GB", m.DiskPct, bytesToGB(m.DiskFreeBytes))
		if m.DiskETAFullDays > 0 {
			fmt.Fprintf(&sb, ", ETA full: %.1f дн", m.DiskETAFullDays)
		}
		sb.WriteString(")\n")
		fmt.Fprintf(&sb, "<b>RAM avail:</b> %.1f / %.1f GB", bytesToGB(m.MemAvailBytes), bytesToGB(m.MemTotalBytes))
		if m.MemLeakMBPerMin > 0 {
			fmt.Fprintf(&sb, " (leak +%.1f MB/min)", m.MemLeakMBPerMin)
		}
		sb.WriteByte('\n')
	}

	return b.NotifyText(ctx, sb.String())
}

// Run starts the long-polling loop until ctx is canceled.
func (b *Bot) Run(ctx context.Context) error {
	var offset int64
	backoff := time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		updates, err := b.client.GetUpdates(ctx, offset, b.pollTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			b.logger.Printf("telegram: getUpdates error (retry in %s): %v", backoff, err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = time.Second

		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			b.HandleUpdate(ctx, upd)
		}
	}
}

// HandleUpdate processes a single incoming Telegram Update with whitelist enforcement.
func (b *Bot) HandleUpdate(ctx context.Context, upd Update) {
	if upd.CallbackQuery != nil {
		b.handleCallback(ctx, upd.CallbackQuery)
		return
	}
	if upd.Message != nil {
		b.handleMessage(ctx, upd.Message)
	}
}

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
	b.replyHTML(ctx, chatID, FormatIncidentMessage(inc))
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
	b.agent.CancelAll()
	b.agent.SetPaused(true)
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

func (b *Bot) cbResolve(ctx context.Context, cb *CallbackQuery, incID string, action core.RecommendedAction, label string) {
	if b.agent == nil {
		b.answerCallback(ctx, cb.ID, "AI-агент не подключен", true)
		return
	}
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	updated, err := b.agent.ExecuteResolve(ctx, inc, action)
	if err != nil {
		b.answerCallback(ctx, cb.ID, label+" ошибка", true)
		b.replyHTML(ctx, cb.Message.Chat.ID, fmt.Sprintf("⚠️ <b>%s %s:</b> %s", label, FormatCode(incID), EscapeHTML(err.Error())))
		return
	}
	b.answerCallback(ctx, cb.ID, label+" выполнено", false)
	if updated != nil {
		_ = b.NotifyIncident(ctx, updated)
	}
}

func (b *Bot) cbDisable(ctx context.Context, cb *CallbackQuery, incID string) {
	inc, err := b.loadIncident(ctx, incID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Инцидент не найден", true)
		return
	}
	if b.callbacks.OnDisableService != nil {
		res, err := b.callbacks.OnDisableService(ctx, inc)
		if err != nil {
			b.answerCallback(ctx, cb.ID, "Ошибка отключения сервиса", true)
			b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Disable error: "+EscapeHTML(err.Error()))
			return
		}
		b.answerCallback(ctx, cb.ID, "Сервис отключен", false)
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
		}
		if items, err := b.store.ListEvidence(ctx, inc.ID); err == nil && len(items) > 0 {
			sb.WriteString("\n<b>Forensic Evidence:</b>\n")
			for _, it := range items {
				fmt.Fprintf(&sb, "• %s (%s): %s\n", FormatCode(it.Kind), FormatCode(it.Path), EscapeHTML(TruncateRunes(it.Summary, 140)))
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
	res, err := b.callbacks.OnCloudLock(ctx, nodeID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Ошибка Cloud Lock", true)
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Cloud Lock error: "+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, "Cloud Lock выполнен", false)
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
	res, err := b.callbacks.OnCloudSnapOff(ctx, nodeID)
	if err != nil {
		b.answerCallback(ctx, cb.ID, "Ошибка Snap+Off", true)
		b.replyHTML(ctx, cb.Message.Chat.ID, "⚠️ Snap+Off error: "+EscapeHTML(err.Error()))
		return
	}
	b.answerCallback(ctx, cb.ID, "Snap+Off выполнен", false)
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

func (b *Bot) answerCallback(ctx context.Context, id, text string, showAlert bool) {
	if err := b.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
		CallbackQueryID: id,
		Text:            text,
		ShowAlert:       showAlert,
	}); err != nil {
		b.logger.Printf("telegram: answerCallbackQuery failed: %v", err)
	}
}

func (b *Bot) replyHTML(ctx context.Context, chatID int64, text string) {
	if _, err := b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                chatID,
		Text:                  text,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
	}); err != nil {
		b.logger.Printf("telegram: reply to chat %d failed: %v", chatID, err)
	}
}

func (b *Bot) fetchSurvival(ctx context.Context) *core.SurvivalMetrics {
	if b.callbacks.OnGetSurvival != nil {
		if m, err := b.callbacks.OnGetSurvival(ctx); err == nil && m != nil {
			return m
		}
	}
	if b.store != nil {
		if list, err := b.store.ListMetrics(ctx, b.nodeID, time.Time{}, 1); err == nil && len(list) > 0 {
			return &list[0]
		}
	}
	return nil
}

// BuildIncidentKeyboard creates context-appropriate inline buttons for an incident.
// Every callback_data value is guaranteed <= 64 bytes.
func BuildIncidentKeyboard(inc *core.Incident) *InlineKeyboardMarkup {
	return buildIncidentKeyboardWith(inc, callbackData)
}

func buildIncidentKeyboardWith(inc *core.Incident, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	if inc == nil {
		return nil
	}
	var rows [][]InlineKeyboardButton

	isClosed := inc.Status == core.IncidentStatusResolved ||
		inc.Status == core.IncidentStatusContained ||
		inc.Status == core.IncidentStatusIgnored ||
		inc.Status == core.IncidentStatusMuted

	if !isClosed {
		var primary []InlineKeyboardButton
		if inc.CanResolve || inc.RecommendedAction == core.ActionResolve {
			primary = append(primary, InlineKeyboardButton{
				Text:         "🛠 Resolve",
				CallbackData: cbFn("resolve", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionContain ||
			inc.Verdict == core.VerdictAttack ||
			inc.Verdict == core.VerdictCompromise {
			primary = append(primary, InlineKeyboardButton{
				Text:         "🔒 Contain",
				CallbackData: cbFn("contain", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionDisableService {
			primary = append(primary, InlineKeyboardButton{
				Text:         "⛔ Disable",
				CallbackData: cbFn("disable", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionFreeze {
			primary = append(primary, InlineKeyboardButton{
				Text:         "🧊 Freeze",
				CallbackData: cbFn("freeze", inc.ID),
			})
		}
		if len(primary) > 0 {
			rows = append(rows, primary)
		}

		if inc.Verdict == core.VerdictCompromise ||
			inc.RecommendedAction == core.ActionCloudKill ||
			inc.Severity == core.SeverityCritical {
			nodeID := inc.NodeID
			if nodeID == "" {
				nodeID = "local"
			}
			rows = append(rows, []InlineKeyboardButton{
				{Text: "🔌 Cloud Lock", CallbackData: cbFn("cloudlock", nodeID)},
				{Text: "❄️ Snap+Off", CallbackData: cbFn("cloudoff", nodeID)},
			})
		}
	}

	secondary := []InlineKeyboardButton{
		{Text: "🔍 Inspect", CallbackData: cbFn("inspect", inc.ID)},
	}
	if !isClosed {
		secondary = append(secondary,
			InlineKeyboardButton{Text: "✅ Trust 30d", CallbackData: cbFn("trust", inc.ID)},
			InlineKeyboardButton{Text: "🔇 Mute 24h", CallbackData: cbFn("mute", inc.ID)},
		)
	}
	rows = append(rows, secondary)

	return &InlineKeyboardMarkup{InlineKeyboard: rows}
}

// BuildDeadmanKeyboard creates confirmation and undo buttons for a Dead-Man's Switch action.
func BuildDeadmanKeyboard(actionID string) *InlineKeyboardMarkup {
	return buildDeadmanKeyboardWith(actionID, callbackData)
}

func buildDeadmanKeyboardWith(actionID string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "✅ Keep Change", CallbackData: cbFn("keep", actionID)},
				{Text: "↩️ Undo 24h", CallbackData: cbFn("undo", actionID)},
			},
		},
	}
}

// BuildTamperCloudKeyboard creates out-of-band cloud kill-switch buttons for tamper/MAYDAY alerts.
func BuildTamperCloudKeyboard(nodeID string) *InlineKeyboardMarkup {
	return buildTamperCloudKeyboardWith(nodeID, callbackData)
}

func buildTamperCloudKeyboardWith(nodeID string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "🔌 Cloud Lock", CallbackData: cbFn("cloudlock", nodeID)},
				{Text: "❄️ Snap+Off", CallbackData: cbFn("cloudoff", nodeID)},
			},
		},
	}
}

// BuildOwnerSSHKeyboard creates the panic button for an SSH login from an unfamiliar IP.
func BuildOwnerSSHKeyboard(ip string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "🚨 Это не я!", CallbackData: callbackData("notme", ip)},
			},
		},
	}
}

// FormatIncidentMessage renders an HTML-safe alert card for an incident.
func FormatIncidentMessage(inc *core.Incident) string {
	var sb strings.Builder
	badge := severityBadge(inc.Severity)
	fmt.Fprintf(&sb, "%s <b>%s</b>\n", badge, EscapeHTML(TruncateRunes(inc.Title, 200)))
	fmt.Fprintf(&sb, "ID: %s | Node: %s | Source: %s\n",
		FormatCode(inc.ID), FormatCode(inc.NodeID), FormatCode(inc.Source))
	fmt.Fprintf(&sb, "Severity: <b>%s</b> | Status: %s",
		EscapeHTML(string(inc.Severity)), FormatCode(inc.Status))
	if inc.Verdict != "" {
		fmt.Fprintf(&sb, " | Verdict: %s", FormatCode(string(inc.Verdict)))
	}
	if inc.RiskLevel != "" {
		fmt.Fprintf(&sb, " | Risk: %s", EscapeHTML(inc.RiskLevel))
	}
	sb.WriteByte('\n')

	if inc.Summary != "" {
		fmt.Fprintf(&sb, "\n%s\n", EscapeHTML(TruncateRunes(inc.Summary, 1000)))
	}
	if inc.ProposedPlan != "" {
		fmt.Fprintf(&sb, "\n<b>План:</b> %s\n", EscapeHTML(TruncateRunes(inc.ProposedPlan, 600)))
	}
	if inc.Evidence != "" {
		fmt.Fprintf(&sb, "\n<b>Доказательства:</b>\n%s", FormatPre(TruncateRunes(inc.Evidence, 800)))
	}
	return sb.String()
}

func severityBadge(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical:
		return "🔴"
	case core.SeverityHigh:
		return "🟠"
	case core.SeverityWarn:
		return "🟡"
	default:
		return "🔵"
	}
}

func formatHelpText() string {
	return strings.Join([]string{
		"<b>Vigil — команды управления</b>",
		"/status — метрики выживания (PSI, CPU, RAM, диск, Top Offenders)",
		"/scan — немедленное детерминированное сканирование",
		"/hunt — запустить AI Threat Hunt",
		"/vulns — сводка CVE и KEV (exposed vs local)",
		"/ports — публичные порты и предупреждения proxy/SSRF",
		"/services — статус systemd/docker сервисов",
		"/deploy [dur] — Deploy Quiet Mode (по умолчанию 30m)",
		"/work [dur] — Work Window (по умолчанию 2h)",
		"/addnode &lt;name&gt; — получить команду подключения ноды",
		"/undo &lt;actionID&gt; — откатить действие",
		"/unban &lt;ip&gt; — разблокировать IP",
		"/cost — расходы LLM за сегодня и % cache hit",
		"/ask &lt;question&gt; — вопрос AI-агенту (или просто напишите текст)",
		"/stop — остановить задачи и поставить агента на паузу",
	}, "\n")
}

func formatSurvivalMetrics(m *core.SurvivalMetrics) string {
	var sb strings.Builder
	badge := "🟢"
	switch m.Status {
	case core.SurvivalCritical:
		badge = "🔴"
	case core.SurvivalPressure:
		badge = "🟡"
	}
	fmt.Fprintf(&sb, "%s <b>Host Status: %s</b> (%s)\n",
		badge, EscapeHTML(string(m.Status)), FormatCode(m.NodeID))
	fmt.Fprintf(&sb, "PSI avg10: CPU=%.1f/%.1f%% | Mem=%.1f/%.1f%% | IO=%.1f/%.1f%%\n",
		m.PSI.CPU.SomeAvg10, m.PSI.CPU.FullAvg10,
		m.PSI.Mem.SomeAvg10, m.PSI.Mem.FullAvg10,
		m.PSI.IO.SomeAvg10, m.PSI.IO.FullAvg10)
	fmt.Fprintf(&sb, "CPU: %.1f%% | Load: %.2f/%.2f/%.2f (nproc=%d) | Steal: %.1f%% | IOwait: %.1f%%\n",
		m.CPUPct, m.Load1, m.Load5, m.Load15, m.NProc, m.StealPct, m.IOWaitPct)
	fmt.Fprintf(&sb, "RAM avail: %.1f / %.1f GB", bytesToGB(m.MemAvailBytes), bytesToGB(m.MemTotalBytes))
	if m.MemLeakMBPerMin > 0 {
		fmt.Fprintf(&sb, " (leak +%.1f MB/min", m.MemLeakMBPerMin)
		if m.ETAOMMMin > 0 {
			fmt.Fprintf(&sb, ", ETA OOM %.0fm", m.ETAOMMMin)
		}
		sb.WriteByte(')')
	}
	sb.WriteByte('\n')
	fmt.Fprintf(&sb, "Disk: %.1f%% (free %.1f GB", m.DiskPct, bytesToGB(m.DiskFreeBytes))
	if m.DiskETAFullDays > 0 {
		fmt.Fprintf(&sb, ", ETA %.1fd", m.DiskETAFullDays)
	}
	fmt.Fprintf(&sb, ") | Inodes: %.1f%%\n", m.InodesPct)
	fmt.Fprintf(&sb, "Conntrack: %d / %d | Files: %d / %d\n",
		m.ConntrackCount, m.ConntrackMax, m.FileNR, m.FileMax)

	appendTopOffenders(&sb, "Top CPU", m.TopCPU, func(p core.ProcessUsage) string {
		return fmt.Sprintf("%.1f%%", p.CPUPct)
	})
	appendTopOffenders(&sb, "Top Mem", m.TopMem, func(p core.ProcessUsage) string {
		return fmt.Sprintf("%.0fMB", float64(p.RSSBytes)/(1024*1024))
	})
	appendTopOffenders(&sb, "Top IO", m.TopIO, func(p core.ProcessUsage) string {
		return fmt.Sprintf("R:%d/W:%d B/s", p.ReadBps, p.WriteBps)
	})
	return sb.String()
}

func appendTopOffenders(sb *strings.Builder, label string, list []core.ProcessUsage, metric func(core.ProcessUsage) string) {
	if len(list) == 0 {
		return
	}
	fmt.Fprintf(sb, "\n<b>%s:</b>\n", EscapeHTML(label))
	limit := len(list)
	if limit > 3 {
		limit = 3
	}
	for i := 0; i < limit; i++ {
		p := list[i]
		fmt.Fprintf(sb, "• %s (pid %d): %s\n", FormatCode(p.Name), p.PID, EscapeHTML(metric(p)))
	}
}

func formatVulnsSummary(vulns []core.VulnFinding) string {
	var openExp, openLoc, quarExp, quarLoc, kevOpen int
	var top []core.VulnFinding
	for _, v := range vulns {
		switch v.Status {
		case core.VulnStatusOpen:
			if v.Exposed {
				openExp++
			} else {
				openLoc++
			}
			if v.KEV {
				kevOpen++
			}
			top = append(top, v)
		case core.VulnStatusQuarantined:
			if v.Exposed {
				quarExp++
			} else {
				quarLoc++
			}
		}
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].KEV != top[j].KEV {
			return top[i].KEV
		}
		if top[i].Exposed != top[j].Exposed {
			return top[i].Exposed
		}
		return top[i].CVSS > top[j].CVSS
	})

	var sb strings.Builder
	sb.WriteString("🛡 <b>Уязвимости (CVE / KEV)</b>\n")
	fmt.Fprintf(&sb, "Open: <b>%d</b> (exposed: %d, local: %d, KEV: %d)\n",
		openExp+openLoc, openExp, openLoc, kevOpen)
	fmt.Fprintf(&sb, "Quarantined: <b>%d</b> (exposed: %d, local: %d)\n",
		quarExp+quarLoc, quarExp, quarLoc)
	if len(top) > 0 {
		sb.WriteString("\n<b>Приоритетные:</b>\n")
		limit := len(top)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			v := top[i]
			scope := "local"
			if v.Exposed {
				scope = "EXPOSED"
			}
			kev := ""
			if v.KEV {
				kev = " [KEV]"
			}
			fmt.Fprintf(&sb, "• %s %s (%.1f) %s@%s — %s%s\n",
				FormatCode(v.CVE), scope, v.CVSS,
				EscapeHTML(v.Pkg), EscapeHTML(v.Version), EscapeHTML(v.Service), kev)
		}
	}
	return sb.String()
}

func formatPortsSummary(ports []core.PortExposure) string {
	var sb strings.Builder
	sb.WriteString("🌐 <b>Публичные порты</b>\n")
	count := 0
	for _, p := range ports {
		if !p.Public && !p.OpenProxy && !p.LoopbackSSRF && len(p.Warnings) == 0 {
			continue
		}
		count++
		scope := "local"
		if p.Public {
			scope = "PUBLIC"
		}
		fmt.Fprintf(&sb, "• %s %s/%d %s (%s)", scope, EscapeHTML(p.Proto), p.Port,
			FormatCode(p.ProcessName), EscapeHTML(p.LocalAddr))
		var flags []string
		if p.OpenProxy {
			flags = append(flags, "⚠️OPEN_PROXY")
		}
		if p.LoopbackSSRF {
			flags = append(flags, "⚠️LOOPBACK_SSRF")
		}
		for _, w := range p.Warnings {
			flags = append(flags, w)
		}
		if len(flags) > 0 {
			fmt.Fprintf(&sb, " — %s", EscapeHTML(strings.Join(flags, ", ")))
		}
		sb.WriteByte('\n')
	}
	if count == 0 {
		sb.WriteString("Публичных портов и предупреждений proxy/SSRF нет.")
	}
	return sb.String()
}

func formatServicesSummary(services []core.ServiceStatus) string {
	if len(services) == 0 {
		return "Сервисы не обнаружены."
	}
	var sb strings.Builder
	sb.WriteString("⚙️ <b>Сервисы</b>\n")
	limit := len(services)
	if limit > 30 {
		limit = 30
	}
	for i := 0; i < limit; i++ {
		s := services[i]
		icon := "🟢"
		if !s.Active || !s.Healthy {
			icon = "🔴"
		}
		fmt.Fprintf(&sb, "%s %s [%s] %s", icon, FormatCode(s.Name), EscapeHTML(s.Kind), EscapeHTML(s.State))
		if s.Restarts > 0 {
			fmt.Fprintf(&sb, " (restarts: %d)", s.Restarts)
		}
		if s.Privileged {
			sb.WriteString(" ⚠️priv")
		}
		if s.DockerSockMounted {
			sb.WriteString(" ⚠️docker.sock")
		}
		sb.WriteByte('\n')
	}
	if len(services) > limit {
		fmt.Fprintf(&sb, "… и ещё %d", len(services)-limit)
	}
	return sb.String()
}

func cacheHitPct(spend *core.DailySpend) float64 {
	if spend == nil || spend.TokensIn <= 0 {
		return 0
	}
	pct := float64(spend.CachedTokens) * 100.0 / float64(spend.TokensIn)
	if pct > 100 {
		pct = 100
	}
	return pct
}

func bytesToGB(b uint64) float64 {
	return float64(b) / (1024 * 1024 * 1024)
}
