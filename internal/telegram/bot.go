package telegram

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/llm"
)

const (
	defaultPollTimeoutSec      = 25
	defaultDeployDuration      = 30 * time.Minute
	defaultWorkDuration        = 2 * time.Hour
	defaultTrustDays           = 30
	defaultMuteDuration        = 24 * time.Hour
	defaultWorkerPoolSize      = 8
	defaultWorkerQueueSize     = 64
	defaultPriorityConcurrency = 4
	maxTrackedEntries          = 2000
	installScriptURL           = "https://raw.githubusercontent.com/Dreamer0iQ/vigil/main/scripts/install.sh"
)

// BudgetStatusProvider provides live LLM provider status (e.g. *llm.Router) so
// Telegram commands and digests reflect hot-reloaded daily budget changes.
type BudgetStatusProvider interface {
	Status(ctx context.Context) core.ProviderStatus
}

// Callbacks provides optional hooks keeping the telegram package decoupled from
// collectors, policy enforcement, and cloud controllers.
type Callbacks struct {
	OnScan                 func(ctx context.Context) (string, error)
	OnDeployWindow         func(ctx context.Context, mode string, dur time.Duration) error
	OnUndo                 func(ctx context.Context, actionID string) (string, error)
	OnConfirm              func(ctx context.Context, actionID string) error
	OnUnban                func(ctx context.Context, ip string) (string, error)
	OnTrust                func(ctx context.Context, inc *core.Incident, days int) error
	OnBanIP                func(ctx context.Context, ip string, reason string) error
	OnGetSurvival          func(ctx context.Context) (*core.SurvivalMetrics, error)
	OnGetPorts             func(ctx context.Context) ([]core.PortExposure, error)
	OnGetServices          func(ctx context.Context) ([]core.ServiceStatus, error)
	OnDisableService       func(ctx context.Context, inc *core.Incident) (string, error)
	OnCloudLock            func(ctx context.Context, nodeID string) (string, error)
	OnCloudSnapOff         func(ctx context.Context, nodeID string) (string, error)
	HasCloudControl        func(nodeID string) bool
	OnGetHubTLSFingerprint func() string
}

// Options configures a Bot instance.
type Options struct {
	Config            config.TelegramConfig
	Client            *Client
	Store             core.Store
	Agent             core.AgentEngine
	Router            BudgetStatusProvider
	Hub               core.HubDispatcher
	Bus               core.EventBus
	Callbacks         Callbacks
	HubURL            string
	HubFingerprint    string
	HubTLSFingerprint string
	HubTLSCertPath    string
	NodeID            string
	DailyBudget       float64
	Logger            *slog.Logger
	Now               func() time.Time
	PollTimeout       int
}

// Bot implements core.Notifier and an interactive Telegram long-polling bot.
type Bot struct {
	cfg            config.TelegramConfig
	lang           string
	client         *Client
	store          core.Store
	agent          core.AgentEngine
	router         BudgetStatusProvider
	hub            core.HubDispatcher
	bus            core.EventBus
	callbacks      Callbacks
	hubURL         string
	hubFP          string
	hubTLSFP       string
	hubTLSCertPath string
	nodeID         string
	dailyBudget    float64
	logger         *slog.Logger
	now            func() time.Time
	pollTimeout    int

	allowed map[int64]struct{}

	mu             sync.Mutex
	msgIDs         map[string]map[int64]int64 // incidentID -> chatID -> messageID
	msgIDOrder     []string                   // FIFO insertion order for msgIDs eviction
	shortIDs       map[string]string          // "#<hash>" -> full target ID
	shortIDOrder   []string                   // FIFO insertion order for shortIDs eviction
	inFlight       map[string]struct{}        // active callback dedup keys
	cloudConfirmAt map[string]time.Time       // pending cloud confirm prompt timestamps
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
		logger = slog.Default()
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
		cfg:            opts.Config,
		lang:           config.NormalizeLang(opts.Config.Lang),
		client:         client,
		store:          opts.Store,
		agent:          opts.Agent,
		router:         opts.Router,
		hub:            opts.Hub,
		bus:            opts.Bus,
		callbacks:      opts.Callbacks,
		hubURL:         strings.TrimRight(strings.TrimSpace(opts.HubURL), "/"),
		hubFP:          strings.TrimSpace(opts.HubFingerprint),
		hubTLSFP:       strings.TrimSpace(opts.HubTLSFingerprint),
		hubTLSCertPath: strings.TrimSpace(opts.HubTLSCertPath),
		nodeID:         nodeID,
		dailyBudget:    opts.DailyBudget,
		logger:         logger,
		now:            nowFn,
		pollTimeout:    pollTimeout,
		allowed:        allowed,
		msgIDs:         make(map[string]map[int64]int64),
		shortIDs:       make(map[string]string),
		inFlight:       make(map[string]struct{}),
	}
}

// resolveHubTLSFingerprint returns the canonical Hub Auto-TLS CA SHA-256 fingerprint
// ("SHA256:<hex>") when configured explicitly, provided by callback/Hub, or readable
// from a configured ca.crt/tls.crt path.
func (b *Bot) resolveHubTLSFingerprint() string {
	if fp := strings.TrimSpace(b.hubTLSFP); fp != "" {
		return fp
	}
	if b.callbacks.OnGetHubTLSFingerprint != nil {
		if fp := strings.TrimSpace(b.callbacks.OnGetHubTLSFingerprint()); fp != "" {
			return fp
		}
	}
	if p, ok := b.hub.(interface{ TLSFingerprint() string }); ok {
		if fp := strings.TrimSpace(p.TLSFingerprint()); fp != "" {
			return fp
		}
	}
	if certPath := strings.TrimSpace(b.hubTLSCertPath); certPath != "" {
		if fp, err := readCertSHA256Fingerprint(certPath); err == nil && fp != "" {
			return fp
		}
	}
	return ""
}

func readCertSHA256Fingerprint(certPath string) (string, error) {
	p := strings.TrimSpace(certPath)
	if p == "" {
		return "", nil
	}
	if st, err := os.Stat(p); err == nil && st.IsDir() {
		p = filepath.Join(p, "ca.crt")
	} else if filepath.Base(p) == "tls.crt" {
		caSibling := filepath.Join(filepath.Dir(p), "ca.crt")
		if _, caErr := os.Stat(caSibling); caErr == nil {
			p = caSibling
		}
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(cert.Raw)
		return "SHA256:" + hex.EncodeToString(sum[:]), nil
	}
	return "", fmt.Errorf("no PEM certificate found in %s", p)
}

// currentDailyBudget reads the live DailyBudgetUSD from Router.Status() when available,
// falling back to the static Options.DailyBudget value.
func (b *Bot) currentDailyBudget(ctx context.Context) float64 {
	if b.router != nil {
		if st := b.router.Status(ctx); st.DailyBudgetUSD > 0 {
			return st.DailyBudgetUSD
		}
	}
	if b.agent != nil {
		if rp, ok := b.agent.(interface{ Router() *llm.Router }); ok {
			if r := rp.Router(); r != nil {
				if st := r.Status(ctx); st.DailyBudgetUSD > 0 {
					return st.DailyBudgetUSD
				}
			}
		}
	}
	return b.dailyBudget
}

// isAllowed enforces a fail-closed whitelist against configured AllowedChatIDs.
func (b *Bot) isAllowed(chatID int64) bool {
	if len(b.allowed) == 0 {
		return false
	}
	_, ok := b.allowed[chatID]
	return ok
}

func (b *Bot) isPrimaryChat(chatID int64) bool {
	return len(b.cfg.AllowedChatIDs) > 0 && b.cfg.AllowedChatIDs[0] == chatID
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
			b.logger.Info("telegram: suppressing non-critical alert during quiet hours", "incident_id", inc.ID)
			return nil
		}
	}

	showCloud := b.callbacks.HasCloudControl == nil || b.callbacks.HasCloudControl(inc.NodeID)
	text := FormatIncidentMessageForLang(inc, b.lang)
	markup := buildIncidentKeyboardWithCloud(inc, b.lang, b.callbackData, showCloud)

	var firstErr error
	var primaryMsgID int64
	isLowSev := (inc.Severity == core.SeverityInfo || inc.Severity == core.SeverityWarn) && inc.Verdict != core.VerdictCompromise
	disableNotif := isLowSev || (b.isQuietHours(b.now()) && !piercesQuietHours(inc))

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
				if b.isPrimaryChat(chatID) {
					primaryMsgID = targetMsgID
				}
				continue
			}
			if !IsMessageNotFound(err) {
				b.logger.Warn("telegram: edit incident failed", "incident_id", inc.ID, "chat_id", chatID, "err", err)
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
			b.logger.Warn("telegram: send incident failed", "incident_id", inc.ID, "chat_id", chatID, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if msg != nil && msg.MessageID != 0 {
			b.recordMessageID(inc.ID, chatID, msg.MessageID)
			if b.isPrimaryChat(chatID) {
				primaryMsgID = msg.MessageID
			}
		}
	}

	if primaryMsgID != 0 && inc.TGMessageID != primaryMsgID {
		inc.TGMessageID = primaryMsgID
		if b.store != nil && inc.ID != "" {
			if err := b.store.SaveIncident(ctx, inc); err != nil {
				b.logger.Warn("telegram: persist TGMessageID failed", "incident_id", inc.ID, "err", err)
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
	if inc.TGMessageID != 0 && b.isPrimaryChat(chatID) {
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
		b.msgIDOrder = append(b.msgIDOrder, incID)
		for len(b.msgIDs) > maxTrackedEntries && len(b.msgIDOrder) > 0 {
			oldest := b.msgIDOrder[0]
			b.msgIDOrder = b.msgIDOrder[1:]
			delete(b.msgIDs, oldest)
		}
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
			b.logger.Warn("telegram: send text failed", "chat_id", chatID, "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// NotifyTamperAlert sends a high-priority tamper/MAYDAY alert with Cloud Lock and Snap+Off inline buttons.
// It always pierces quiet hours.
func (b *Bot) NotifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	if len(b.allowed) == 0 {
		return nil
	}
	ui := b.ui()
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = b.nodeID
	}
	if strings.TrimSpace(title) == "" {
		title = ui.TamperDefaultTitle
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "🚨 <b>%s</b>\n", EscapeHTML(TruncateRunes(title, 200)))
	fmt.Fprintf(&sb, "%s: %s", EscapeHTML(ui.LabelNode), FormatCode(nodeID))
	if strings.TrimSpace(summary) != "" {
		fmt.Fprintf(&sb, "\n\n%s", EscapeHTML(TruncateRunes(summary, 1200)))
	}
	var markup *InlineKeyboardMarkup
	if b.hasCloudControl(nodeID) {
		markup = buildTamperCloudKeyboardWith(nodeID, b.lang, b.callbackData)
	}
	var firstErr error
	for _, chatID := range b.cfg.AllowedChatIDs {
		if _, err := b.client.SendMessage(ctx, SendMessageRequest{
			ChatID:                chatID,
			Text:                  sb.String(),
			ParseMode:             ParseModeHTML,
			DisableWebPagePreview: true,
			ReplyMarkup:           markup,
		}); err != nil {
			b.logger.Warn("telegram: send tamper alert failed", "node_id", nodeID, "chat_id", chatID, "err", err)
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
	ui := b.ui()
	var sb strings.Builder
	fmt.Fprintf(&sb, "⏱ <b>%s</b>\n", EscapeHTML(ui.DeadmanTitle))
	fmt.Fprintf(&sb, "%s: %s | %s: %s\n", EscapeHTML(ui.DeadmanAction), FormatCode(rec.ActionType), EscapeHTML(ui.DeadmanTarget), FormatCode(rec.Target))
	fmt.Fprintf(&sb, "%s: %s | %s: %s", EscapeHTML(ui.LabelID), FormatCode(rec.ID), EscapeHTML(ui.LabelNode), FormatCode(rec.NodeID))
	if rec.DeadmanExpiresAt != nil {
		fmt.Fprintf(&sb, "\n%s: %s UTC", EscapeHTML(ui.DeadmanAutoRevert), EscapeHTML(rec.DeadmanExpiresAt.UTC().Format("15:04:05")))
	}
	markup := buildDeadmanKeyboardWith(rec.ID, b.lang, b.callbackData)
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
	ui := b.ui()
	var sb strings.Builder
	fmt.Fprintf(&sb, "🔑 <b>%s</b>\n", EscapeHTML(ui.OwnerSSHTitle))
	fmt.Fprintf(&sb, "%s: %s | %s: %s\n", EscapeHTML(ui.LabelNode), FormatCode(nodeID), EscapeHTML(ui.OwnerSSHUser), FormatCode(user))
	fmt.Fprintf(&sb, "IP: %s", FormatCode(ip))
	if fingerprint != "" {
		fmt.Fprintf(&sb, "\n%s: %s", EscapeHTML(ui.OwnerSSHKey), FormatCode(fingerprint))
	}
	markup := buildOwnerSSHKeyboardWith(ip, b.lang, b.callbackData)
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

func (b *Bot) hasCloudControl(nodeID string) bool {
	return b.callbacks.HasCloudControl == nil || b.callbacks.HasCloudControl(nodeID)
}

func (b *Bot) sendTyping(ctx context.Context, chatID int64) {
	if b.client == nil || chatID == 0 {
		return
	}
	tCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = b.client.SendChatAction(tCtx, chatID, "typing")
}

// startTyping sends an immediate typing indicator and refreshes it every 4s until stop() is called.
func (b *Bot) startTyping(ctx context.Context, chatID int64) func() {
	b.sendTyping(ctx, chatID)
	if b.client == nil || chatID == 0 {
		return func() {}
	}
	tCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-tCtx.Done():
				return
			case <-ticker.C:
				b.sendTyping(tCtx, chatID)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (b *Bot) registerCommands(ctx context.Context) {
	if b.client == nil {
		return
	}
	var cmds []BotCommand
	if b.lang == "ru" {
		cmds = []BotCommand{
			{Command: "status", Description: "Статус сервера, RAM, CPU и диска"},
			{Command: "hunt", Description: "AI-поиск угроз (threat hunt)"},
			{Command: "clean", Description: "Умный анализ кеша и диска"},
			{Command: "vulns", Description: "Открытые уязвимости (KEV / CVSS)"},
			{Command: "ports", Description: "Открытые порты и прокси"},
			{Command: "services", Description: "Статус сервисов и контейнеров"},
			{Command: "ask", Description: "Задать вопрос AI по серверу"},
			{Command: "work", Description: "Тихий режим техработ (2ч)"},
			{Command: "deploy", Description: "Тихий режим деплоя (30м)"},
			{Command: "stop", Description: "Поставить агента на паузу"},
			{Command: "resume", Description: "Возобновить работу агента"},
			{Command: "cost", Description: "Расход LLM за сегодня"},
			{Command: "addnode", Description: "Подключить удалённый узел"},
			{Command: "help", Description: "Список команд"},
		}
	} else {
		cmds = []BotCommand{
			{Command: "status", Description: "Host CPU, RAM, disk, and PSI status"},
			{Command: "hunt", Description: "Run AI threat hunt"},
			{Command: "clean", Description: "Smart disk & cache hygiene analysis"},
			{Command: "vulns", Description: "Open vulnerabilities (KEV / CVSS)"},
			{Command: "ports", Description: "Listening ports and proxy checks"},
			{Command: "services", Description: "Systemd and Docker service status"},
			{Command: "ask", Description: "Ask AI about the server"},
			{Command: "work", Description: "Enable quiet maintenance window (2h)"},
			{Command: "deploy", Description: "Enable quiet deploy window (30m)"},
			{Command: "stop", Description: "Pause agent immediately"},
			{Command: "resume", Description: "Resume paused agent"},
			{Command: "cost", Description: "Today's LLM spend and cache hit"},
			{Command: "addnode", Description: "Generate join command for a node"},
			{Command: "help", Description: "Show help"},
		}
	}
	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := b.client.SetMyCommands(rCtx, cmds); err != nil {
		b.logger.Debug("telegram: setMyCommands failed", "err", err)
	}
}

// Run starts the long-polling loop until ctx is canceled.
// Slow commands and callbacks execute in a bounded WaitGroup-tracked worker pool
// so /stop and emergency kill-switch buttons are never blocked.
func (b *Bot) Run(ctx context.Context) error {
	b.registerCommands(ctx)
	workCh := make(chan Update, defaultWorkerQueueSize)
	prioritySem := make(chan struct{}, defaultPriorityConcurrency)
	var wg sync.WaitGroup

	for i := 0; i < defaultWorkerPoolSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case upd, ok := <-workCh:
					if !ok {
						return
					}
					b.HandleUpdate(ctx, upd)
				}
			}
		}()
	}
	defer func() {
		close(workCh)
		wg.Wait()
	}()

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
			b.logger.Warn("telegram: getUpdates failed", "retry_in", backoff, "err", err)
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
			if !b.isUpdateAllowed(upd) {
				b.logUnauthorizedUpdate(upd)
				continue
			}
			if isStopUpdate(upd) {
				// Execute kill switch immediately on a dedicated tracked goroutine, never queued behind slow runs.
				wg.Add(1)
				go func(u Update) {
					defer wg.Done()
					b.HandleUpdate(ctx, u)
				}(upd)
				continue
			}
			if isEmergencyCallbackUpdate(upd) {
				select {
				case prioritySem <- struct{}{}:
					wg.Add(1)
					go func(u Update) {
						defer wg.Done()
						defer func() { <-prioritySem }()
						b.HandleUpdate(ctx, u)
					}(upd)
					continue
				default:
				}
			}
			select {
			case workCh <- upd:
			default:
				b.logger.Warn("telegram: worker queue full, dropping update", "update_id", upd.UpdateID)
				if upd.CallbackQuery != nil {
					wg.Add(1)
					go func(cbID string) {
						defer wg.Done()
						b.answerCallback(ctx, cbID, b.ui().QueueOverloaded, true)
					}(upd.CallbackQuery.ID)
				}
			}
		}
	}
}

func (b *Bot) isUpdateAllowed(upd Update) bool {
	if upd.CallbackQuery != nil {
		if upd.CallbackQuery.Message == nil {
			return false
		}
		return b.isAllowed(upd.CallbackQuery.Message.Chat.ID)
	}
	if upd.Message != nil {
		return b.isAllowed(upd.Message.Chat.ID)
	}
	return false
}

func (b *Bot) logUnauthorizedUpdate(upd Update) {
	if upd.CallbackQuery != nil {
		if upd.CallbackQuery.Message == nil {
			b.logger.Warn("telegram: dropped callback query without message", "callback_id", upd.CallbackQuery.ID)
		} else {
			b.logger.Warn("telegram: dropped unauthorized callback", "chat_id", upd.CallbackQuery.Message.Chat.ID)
		}
		return
	}
	if upd.Message != nil {
		b.logger.Warn("telegram: dropped unauthorized message", "chat_id", upd.Message.Chat.ID)
	}
}

func isStopUpdate(upd Update) bool {
	if upd.Message == nil {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(upd.Message.Text))
	if len(fields) == 0 {
		return false
	}
	cmd := strings.ToLower(fields[0])
	if idx := strings.IndexByte(cmd, '@'); idx >= 0 {
		cmd = cmd[:idx]
	}
	return cmd == "/stop"
}

func isEmergencyCallbackUpdate(upd Update) bool {
	if upd.CallbackQuery == nil {
		return false
	}
	data := upd.CallbackQuery.Data
	return strings.HasPrefix(data, "act:cloudlock:") ||
		strings.HasPrefix(data, "act:cloudoff:") ||
		strings.HasPrefix(data, "act:confirm_cloudlock:") ||
		strings.HasPrefix(data, "act:confirm_cloudoff:") ||
		strings.HasPrefix(data, "act:notme:")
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

func (b *Bot) answerCallback(ctx context.Context, id, text string, showAlert bool) {
	if err := b.client.AnswerCallbackQuery(ctx, AnswerCallbackQueryRequest{
		CallbackQueryID: id,
		Text:            text,
		ShowAlert:       showAlert,
	}); err != nil {
		b.logger.Warn("telegram: answerCallbackQuery failed", "err", err)
	}
}

func (b *Bot) replyHTML(ctx context.Context, chatID int64, text string) {
	if _, err := b.client.SendMessage(ctx, SendMessageRequest{
		ChatID:                chatID,
		Text:                  text,
		ParseMode:             ParseModeHTML,
		DisableWebPagePreview: true,
	}); err != nil {
		b.logger.Warn("telegram: reply failed", "chat_id", chatID, "err", err)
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
