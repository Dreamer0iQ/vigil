package telegram

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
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
	maxDeployWindowDuration    = 24 * time.Hour
	defaultTrustDays           = 30
	defaultMuteDuration        = 24 * time.Hour
	defaultWorkerPoolSize      = 8
	defaultWorkerQueueSize     = 64
	defaultPriorityConcurrency = 4
	defaultActionTimeout       = 90 * time.Second
	maxMessageAge              = 5 * time.Minute
	maxTrackedEntries          = 2000
	maxCloudConfirmEntries     = 512
	telegramOffsetBaselineKey  = "telegram:last_update_id"
	shortIDBaselinePrefix      = "telegram:short_id:"
	installScriptBaseURL       = "https://raw.githubusercontent.com/Dreamer0iQ/vigil/%s/scripts/install.sh"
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
	OnBanIPOnNode          func(ctx context.Context, nodeID, ip, reason string) error
	OnGetSurvival          func(ctx context.Context) (*core.SurvivalMetrics, error)
	OnGetPorts             func(ctx context.Context) ([]core.PortExposure, error)
	OnGetServices          func(ctx context.Context) ([]core.ServiceStatus, error)
	OnDisableService       func(ctx context.Context, inc *core.Incident) (string, error)
	OnCloudLock            func(ctx context.Context, nodeID string) (string, error)
	OnCloudSnapOff         func(ctx context.Context, nodeID string) (string, error)
	HasCloudControl        func(nodeID string) bool
	HasCloudControlCtx     func(ctx context.Context, nodeID string) bool
	OnGetHubTLSFingerprint func() string
	OnGetAutonomousMode    func() bool
	OnSetAutonomousMode    func(ctx context.Context, enabled bool) error
	OnGetAIMode            func() string
	OnSetAIMode            func(ctx context.Context, mode string) error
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
	BuildVersion      string
	DailyBudget       float64
	Logger            *slog.Logger
	Now               func() time.Time
	PollTimeout       int
}

type keyedMutexEntry struct {
	mu   sync.Mutex
	refs int
}

type cloudConfirmEntry struct {
	verb      string
	nodeID    string
	chatID    int64
	expiresAt time.Time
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
	buildVersion   string
	dailyBudget    float64
	logger         *slog.Logger
	now            func() time.Time
	pollTimeout    int
	actionTimeout  time.Duration

	allowed      map[int64]struct{}
	allowedUsers map[int64]struct{}

	mu            sync.Mutex
	msgIDs        map[string]map[int64]int64   // incidentID -> chatID -> messageID
	msgLoud       map[string]bool              // incidentID -> whether last sent card was already loud (critical/compromise)
	msgIDOrder    []string                     // FIFO insertion order for msgIDs eviction
	shortIDs      map[string]string            // "#<hash>" -> full target ID
	shortIDOrder  []string                     // LRU order for shortIDs eviction (front = oldest, back = newest)
	inFlight      map[string]struct{}          // active callback dedup keys
	cloudConfirms map[string]cloudConfirmEntry // single-use random nonce -> pending cloud confirmation
	notifyLocks   map[string]*keyedMutexEntry  // per-incident serialization for NotifyIncident
	botID         int64
	botUsername   string
	botMeFetched  bool
	botMeLastTry  time.Time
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
	allowedUsers := make(map[int64]struct{}, len(opts.Config.AllowedUserIDs))
	for _, id := range opts.Config.AllowedUserIDs {
		if id != 0 {
			allowedUsers[id] = struct{}{}
		}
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
		buildVersion:   strings.TrimSpace(opts.BuildVersion),
		dailyBudget:    opts.DailyBudget,
		logger:         logger,
		now:            nowFn,
		pollTimeout:    pollTimeout,
		actionTimeout:  defaultActionTimeout,
		allowed:        allowed,
		allowedUsers:   allowedUsers,
		msgIDs:         make(map[string]map[int64]int64),
		msgLoud:        make(map[string]bool),
		shortIDs:       make(map[string]string),
		inFlight:       make(map[string]struct{}),
		notifyLocks:    make(map[string]*keyedMutexEntry),
	}
}

func (b *Bot) sanitizeErrText(err error) string {
	if b == nil {
		return sanitizeErrText(err)
	}
	var tokens []string
	if tok := strings.TrimSpace(b.cfg.BotToken); tok != "" {
		tokens = append(tokens, tok)
	}
	if b.client != nil && b.client.token != "" {
		tokens = append(tokens, b.client.token)
	}
	return sanitizeErrTextWithTokens(err, tokens...)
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

func (b *Bot) isAllowedUser(userID int64) bool {
	if len(b.allowedUsers) == 0 || userID == 0 {
		return false
	}
	_, ok := b.allowedUsers[userID]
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

func (b *Bot) lockIncidentNotify(incID string) func() {
	if incID == "" {
		return func() {}
	}
	b.mu.Lock()
	if b.notifyLocks == nil {
		b.notifyLocks = make(map[string]*keyedMutexEntry)
	}
	entry, ok := b.notifyLocks[incID]
	if !ok {
		entry = &keyedMutexEntry{}
		b.notifyLocks[incID] = entry
	}
	entry.refs++
	b.mu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		b.mu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(b.notifyLocks, incID)
		}
		b.mu.Unlock()
	}
}

func (b *Bot) persistTGMessageID(ctx context.Context, inc *core.Incident, msgID int64) {
	if b.store == nil || inc == nil || inc.ID == "" || msgID == 0 {
		return
	}
	if atomicStore, ok := b.store.(core.IncidentAtomicStore); ok {
		if err := atomicStore.UpdateIncidentTGMessageID(ctx, inc.ID, int(msgID)); err != nil {
			b.logger.Warn("telegram: persist TGMessageID failed", "incident_id", inc.ID, "err", err)
		}
		return
	}
	// Fallback when store does not implement IncidentAtomicStore: reload latest row
	// before saving so concurrent status/severity transitions are not clobbered.
	if latest, err := b.store.GetIncident(ctx, inc.ID); err == nil && latest != nil {
		latest.TGMessageID = msgID
		if saveErr := b.store.SaveIncident(ctx, latest); saveErr != nil {
			b.logger.Warn("telegram: persist TGMessageID failed", "incident_id", inc.ID, "err", saveErr)
		}
		return
	}
	cp := *inc
	cp.TGMessageID = msgID
	if saveErr := b.store.SaveIncident(ctx, &cp); saveErr != nil {
		b.logger.Warn("telegram: persist TGMessageID failed", "incident_id", inc.ID, "err", saveErr)
	}
}

// NotifyIncident sends or updates (in-place) an incident alert card for all allowed chats.
// If inc.TGMessageID is non-zero, editMessageText is called instead of sendMessage,
// unless an open incident escalates from lower severity to critical/compromise (which
// sends a new loud message so operators receive a push notification).
func (b *Bot) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if inc == nil {
		return errors.New("incident is nil")
	}
	if len(b.allowed) == 0 {
		return nil
	}

	unlock := b.lockIncidentNotify(inc.ID)
	defer unlock()

	hasTracked := b.hasTrackedMessage(inc)
	isMutedOrIgnored := inc.Status == core.IncidentStatusMuted || inc.Status == core.IncidentStatusIgnored
	isAnyClosed := isIncidentActionClosed(inc.Status)
	isLoudNow := piercesQuietHours(inc)

	if !hasTracked {
		if isMutedOrIgnored {
			return nil
		}
		if b.isQuietHours(b.now()) && !isLoudNow {
			b.logger.Info("telegram: suppressing non-critical alert during quiet hours", "incident_id", inc.ID)
			return nil
		}
	}

	wasLoud, knownLoud := b.lookupMessageLoud(inc.ID)
	escalatedToLoud := hasTracked && !isAnyClosed && isLoudNow && knownLoud && !wasLoud

	effectiveNodeID := resolveDefaultNodeID(inc.NodeID, b.nodeID)
	showCloud := b.hasCloudControl(ctx, effectiveNodeID)
	text := FormatIncidentMessageForLang(inc, b.lang)
	markup := buildIncidentKeyboardWithOptions(inc, b.lang, b.callbackData, showCloud, b.nodeID)

	var firstErr error
	var primaryMsgID int64
	sentOrEdited := false
	isLowSev := (inc.Severity == core.SeverityInfo || inc.Severity == core.SeverityWarn) && inc.Verdict != core.VerdictCompromise
	disableNotif := isLowSev || (b.isQuietHours(b.now()) && !isLoudNow)
	if escalatedToLoud || isLoudNow {
		disableNotif = false
	}

	for _, chatID := range b.cfg.AllowedChatIDs {
		targetMsgID := b.lookupMessageID(inc, chatID)
		if isMutedOrIgnored && targetMsgID == 0 {
			continue
		}
		if targetMsgID != 0 && !escalatedToLoud {
			_, err := b.client.EditMessageText(ctx, EditMessageTextRequest{
				ChatID:                chatID,
				MessageID:             targetMsgID,
				Text:                  text,
				ParseMode:             ParseModeHTML,
				DisableWebPagePreview: true,
				ReplyMarkup:           markup,
			})
			if err == nil || IsNotModified(err) {
				sentOrEdited = true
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
			// Message was deleted or can no longer be edited on Telegram.
			if isMutedOrIgnored {
				continue
			}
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
		sentOrEdited = true
		if msg != nil && msg.MessageID != 0 {
			b.recordMessageID(inc.ID, chatID, msg.MessageID)
			if b.isPrimaryChat(chatID) {
				primaryMsgID = msg.MessageID
			}
		}
	}

	if sentOrEdited {
		b.recordMessageLoud(inc.ID, isLoudNow || (knownLoud && wasLoud))
	}

	if primaryMsgID != 0 && inc.TGMessageID != primaryMsgID {
		inc.TGMessageID = primaryMsgID
		b.persistTGMessageID(ctx, inc, primaryMsgID)
	}
	return firstErr
}

func (b *Bot) hasTrackedMessage(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if inc.TGMessageID != 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.msgIDs[inc.ID]) > 0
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

func (b *Bot) lookupMessageLoud(incID string) (loud bool, known bool) {
	if incID == "" {
		return false, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.msgLoud == nil {
		return false, false
	}
	v, ok := b.msgLoud[incID]
	return v, ok
}

func (b *Bot) recordMessageLoud(incID string, loud bool) {
	if incID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.msgLoud == nil {
		b.msgLoud = make(map[string]bool)
	}
	b.msgLoud[incID] = loud
}

func (b *Bot) recordMessageID(incID string, chatID, msgID int64) {
	if incID == "" || msgID == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.msgIDs == nil {
		b.msgIDs = make(map[string]map[int64]int64)
	}
	if _, ok := b.msgIDs[incID]; !ok {
		b.msgIDs[incID] = make(map[int64]int64)
		b.msgIDOrder = append(b.msgIDOrder, incID)
		for len(b.msgIDs) > maxTrackedEntries && len(b.msgIDOrder) > 0 {
			oldest := b.msgIDOrder[0]
			b.msgIDOrder = b.msgIDOrder[1:]
			delete(b.msgIDs, oldest)
			delete(b.msgLoud, oldest)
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
	nodeID = resolveDefaultNodeID(nodeID, b.nodeID)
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
	if b.hasCloudControl(ctx, nodeID) {
		markup = buildTamperCloudKeyboardWithNode(nodeID, b.nodeID, b.lang, b.callbackData)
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
	markup := buildOwnerSSHKeyboardWith(nodeID, ip, b.lang, b.callbackData)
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

func (b *Bot) hasCloudControl(ctx context.Context, nodeID string) bool {
	if b.callbacks.HasCloudControlCtx != nil {
		cCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return b.callbacks.HasCloudControlCtx(cCtx, nodeID)
	}
	return b.callbacks.HasCloudControl == nil || b.callbacks.HasCloudControl(nodeID)
}

func (b *Bot) ensureBotIdentity(ctx context.Context) (int64, string) {
	b.mu.Lock()
	if b.botMeFetched {
		id, username := b.botID, b.botUsername
		b.mu.Unlock()
		return id, username
	}
	if b.client == nil {
		b.mu.Unlock()
		return 0, ""
	}
	now := b.now()
	if !b.botMeLastTry.IsZero() && now.Sub(b.botMeLastTry) < 30*time.Second {
		id, username := b.botID, b.botUsername
		b.mu.Unlock()
		return id, username
	}
	b.botMeLastTry = now
	b.mu.Unlock()

	meCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	me, err := b.client.GetMe(meCtx)
	if err != nil || me == nil {
		if err != nil {
			b.logger.Debug("telegram: getMe failed", "err", err)
		}
		b.mu.Lock()
		id, username := b.botID, b.botUsername
		b.mu.Unlock()
		return id, username
	}
	username := strings.TrimPrefix(strings.TrimSpace(me.Username), "@")
	b.mu.Lock()
	b.botID = me.ID
	b.botUsername = username
	b.botMeFetched = true
	b.mu.Unlock()
	return me.ID, username
}

// parseCommandTarget parses a command token (e.g. "/stop" or "/stop@vigil_bot").
// If a @bot target is present, it verifies via cached getMe that the command targets
// this bot; commands addressed to another bot (or when own username is unknown) fail closed.
func (b *Bot) parseCommandTarget(ctx context.Context, rawToken string) (string, bool) {
	tok := strings.ToLower(strings.TrimSpace(rawToken))
	if tok == "" || !strings.HasPrefix(tok, "/") {
		return "", false
	}
	idx := strings.IndexByte(tok, '@')
	if idx < 0 {
		return tok, true
	}
	cmd := tok[:idx]
	targetBot := strings.TrimSpace(tok[idx+1:])
	if targetBot == "" {
		return "", false
	}
	_, ownUsername := b.ensureBotIdentity(ctx)
	if ownUsername == "" {
		return "", false
	}
	if !strings.EqualFold(targetBot, ownUsername) {
		return "", false
	}
	return cmd, true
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

func (b *Bot) loadPersistedOffset(ctx context.Context) int64 {
	if b.store == nil {
		return 0
	}
	bCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	bl, err := b.store.GetBaseline(bCtx, telegramOffsetBaselineKey)
	if err != nil || bl == nil {
		return 0
	}
	raw := strings.TrimSpace(bl.ValueJSON)
	if raw == "" {
		return 0
	}
	if id, err := strconv.ParseInt(raw, 10, 64); err == nil && id > 0 {
		return id + 1
	}
	var obj struct {
		LastUpdateID int64 `json:"last_update_id"`
	}
	if err := json.Unmarshal([]byte(raw), &obj); err == nil && obj.LastUpdateID > 0 {
		return obj.LastUpdateID + 1
	}
	return 0
}

func (b *Bot) persistLastUpdateID(ctx context.Context, updateID int64) {
	if b.store == nil || updateID <= 0 {
		return
	}
	bCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := b.store.SetBaseline(bCtx, telegramOffsetBaselineKey, strconv.FormatInt(updateID, 10)); err != nil {
		b.logger.Warn("telegram: persist last_update_id failed", "update_id", updateID, "err", err)
	}
}

func (b *Bot) ackOffset(ctx context.Context, offset int64) {
	if offset <= 0 {
		return
	}
	b.persistLastUpdateID(ctx, offset-1)
	if b.client == nil {
		return
	}
	ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if _, err := b.client.GetUpdates(ackCtx, offset, 0); err != nil {
		b.logger.Debug("telegram: ack offset failed", "offset", offset, "err", err)
	}
}

// Run starts the long-polling loop until ctx is canceled.
// Slow commands and callbacks execute in a bounded WaitGroup-tracked worker pool
// so /stop and emergency kill-switch buttons are never blocked.
func (b *Bot) Run(ctx context.Context) error {
	b.registerCommands(ctx)
	b.ensureBotIdentity(ctx)

	workCh := make(chan Update, defaultWorkerQueueSize)
	prioritySem := make(chan struct{}, defaultPriorityConcurrency)
	stopSem := make(chan struct{}, defaultPriorityConcurrency)
	overflowAnsSem := make(chan struct{}, defaultPriorityConcurrency)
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

	offset := b.loadPersistedOffset(ctx)
	lastAckedOffset := offset

	defer func() {
		if offset > 0 {
			b.persistLastUpdateID(context.Background(), offset-1)
			if offset > lastAckedOffset {
				b.ackOffset(context.Background(), offset)
			}
		}
		close(workCh)
		wg.Wait()
	}()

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
		if offset > lastAckedOffset {
			lastAckedOffset = offset
		}

		var batchMaxID int64
		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if upd.UpdateID > batchMaxID {
				batchMaxID = upd.UpdateID
			}
			if !b.isUpdateAllowed(upd) {
				b.logUnauthorizedUpdate(upd)
				continue
			}
			if upd.Message != nil && b.isMessageStale(upd.Message) {
				b.logger.Warn("telegram: dropped stale message", "update_id", upd.UpdateID, "chat_id", upd.Message.Chat.ID, "date", upd.Message.Date)
				continue
			}
			if b.isDestructiveUpdate(ctx, upd) {
				ackTarget := upd.UpdateID + 1
				if ackTarget > lastAckedOffset {
					b.ackOffset(ctx, ackTarget)
					lastAckedOffset = ackTarget
				}
			}
			if b.isStopUpdate(ctx, upd) {
				// Execute kill switch immediately on a bounded tracked goroutine, never queued behind slow runs.
				select {
				case stopSem <- struct{}{}:
					wg.Add(1)
					go func(u Update) {
						defer wg.Done()
						defer func() { <-stopSem }()
						sCtx, sCancel := context.WithTimeout(ctx, 5*time.Second)
						defer sCancel()
						b.HandleUpdate(sCtx, u)
					}(upd)
				default:
					if b.agent != nil {
						b.agent.SetPaused(true)
						b.agent.CancelAll()
					}
					b.logger.Warn("telegram: /stop concurrency cap reached, paused agent inline", "update_id", upd.UpdateID)
				}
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
					select {
					case overflowAnsSem <- struct{}{}:
						wg.Add(1)
						go func(cbID string) {
							defer wg.Done()
							defer func() { <-overflowAnsSem }()
							aCtx, aCancel := context.WithTimeout(ctx, 5*time.Second)
							defer aCancel()
							b.answerCallback(aCtx, cbID, b.ui().QueueOverloaded, true)
						}(upd.CallbackQuery.ID)
					default:
						b.logger.Warn("telegram: overflow answerCallback concurrency cap reached", "callback_id", upd.CallbackQuery.ID)
					}
				}
			}
		}
		if batchMaxID > 0 {
			b.persistLastUpdateID(ctx, batchMaxID)
		}
	}
}

func (b *Bot) isMessageAuthorized(msg *Message, requireFrom bool) bool {
	if msg == nil {
		return false
	}
	if !b.isAllowed(msg.Chat.ID) {
		return false
	}
	if msg.From != nil && msg.From.IsBot {
		return false
	}
	if msg.Chat.Type == "channel" {
		return false
	}
	if len(b.allowedUsers) > 0 {
		if msg.From == nil || msg.From.ID == 0 || !b.isAllowedUser(msg.From.ID) {
			return false
		}
		return msg.Chat.Type == "private" || msg.Chat.Type == "group" || msg.Chat.Type == "supergroup"
	}
	// When AllowedUserIDs is empty, fail closed to private chats only.
	if msg.Chat.Type != "private" || msg.Chat.ID <= 0 {
		return false
	}
	if msg.From == nil || msg.From.ID == 0 {
		return !requireFrom
	}
	return msg.From.ID == msg.Chat.ID
}

func (b *Bot) isCallbackAuthorized(cb *CallbackQuery) bool {
	if cb == nil || cb.Message == nil {
		return false
	}
	chat := cb.Message.Chat
	if !b.isAllowed(chat.ID) {
		return false
	}
	if cb.From.IsBot || cb.From.ID == 0 {
		return false
	}
	if chat.Type == "channel" {
		return false
	}
	if len(b.allowedUsers) > 0 {
		if !b.isAllowedUser(cb.From.ID) {
			return false
		}
		return chat.Type == "private" || chat.Type == "group" || chat.Type == "supergroup"
	}
	// When AllowedUserIDs is empty, fail closed to private chats only.
	if chat.Type != "private" || chat.ID <= 0 {
		return false
	}
	return cb.From.ID == chat.ID
}

func (b *Bot) isMessageStale(msg *Message) bool {
	if msg == nil || msg.Date <= 0 {
		return false
	}
	return b.now().Sub(time.Unix(msg.Date, 0)) > maxMessageAge
}

func (b *Bot) isUpdateAllowed(upd Update) bool {
	if upd.CallbackQuery != nil {
		return b.isCallbackAuthorized(upd.CallbackQuery)
	}
	if upd.Message != nil {
		return b.isMessageAuthorized(upd.Message, true)
	}
	return false
}

func (b *Bot) logUnauthorizedUpdate(upd Update) {
	if upd.CallbackQuery != nil {
		if upd.CallbackQuery.Message == nil {
			b.logger.Warn("telegram: dropped callback query without message", "callback_id", upd.CallbackQuery.ID)
		} else {
			b.logger.Warn("telegram: dropped unauthorized callback",
				"chat_id", upd.CallbackQuery.Message.Chat.ID,
				"chat_type", upd.CallbackQuery.Message.Chat.Type,
				"from_id", upd.CallbackQuery.From.ID,
				"is_bot", upd.CallbackQuery.From.IsBot)
		}
		return
	}
	if upd.Message != nil {
		var fromID int64
		var isBot bool
		if upd.Message.From != nil {
			fromID = upd.Message.From.ID
			isBot = upd.Message.From.IsBot
		}
		b.logger.Warn("telegram: dropped unauthorized message",
			"chat_id", upd.Message.Chat.ID,
			"chat_type", upd.Message.Chat.Type,
			"from_id", fromID,
			"is_bot", isBot)
	}
}

func (b *Bot) isDestructiveUpdate(ctx context.Context, upd Update) bool {
	if upd.CallbackQuery != nil {
		parts := strings.SplitN(upd.CallbackQuery.Data, ":", 3)
		if len(parts) == 3 && parts[0] == "act" {
			switch parts[1] {
			case "confirm_cloudlock", "confirm_cloudoff", "resolve", "contain", "freeze", "disable", "undo", "notme":
				return true
			}
		}
		return false
	}
	if upd.Message != nil {
		fields := strings.Fields(strings.TrimSpace(upd.Message.Text))
		if len(fields) == 0 {
			return false
		}
		cmd, forUs := b.parseCommandTarget(ctx, fields[0])
		if !forUs {
			return false
		}
		switch cmd {
		case "/stop", "/undo", "/unban":
			return true
		}
	}
	return false
}

func (b *Bot) isStopUpdate(ctx context.Context, upd Update) bool {
	if upd.Message == nil {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(upd.Message.Text))
	if len(fields) == 0 {
		return false
	}
	cmd, forUs := b.parseCommandTarget(ctx, fields[0])
	return forUs && cmd == "/stop"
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
		strings.HasPrefix(data, "act:cancel_cloud:") ||
		strings.HasPrefix(data, "act:keep:") ||
		strings.HasPrefix(data, "act:undo:") ||
		strings.HasPrefix(data, "act:notme:")
}

// HandleUpdate processes a single incoming Telegram Update with whitelist enforcement,
// a per-action deadline, and panic recovery.
func (b *Bot) HandleUpdate(ctx context.Context, upd Update) {
	timeout := b.actionTimeout
	if timeout <= 0 {
		timeout = defaultActionTimeout
	}
	actCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			b.logger.Error("telegram: panic recovered in update handler",
				"update_id", upd.UpdateID,
				"panic", fmt.Sprint(r),
				"stack", string(debug.Stack()))
		}
	}()

	if upd.CallbackQuery != nil {
		b.handleCallback(actCtx, upd.CallbackQuery)
		return
	}
	if upd.Message != nil {
		b.handleMessage(actCtx, upd.Message)
	}
}

func replyContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	}
	return ctx, func() {}
}

func (b *Bot) answerCallback(ctx context.Context, id, text string, showAlert bool) {
	rCtx, cancel := replyContext(ctx)
	defer cancel()
	if err := b.client.AnswerCallbackQuery(rCtx, AnswerCallbackQueryRequest{
		CallbackQueryID: id,
		Text:            text,
		ShowAlert:       showAlert,
	}); err != nil {
		b.logger.Warn("telegram: answerCallbackQuery failed", "err", err)
	}
}

func (b *Bot) replyHTML(ctx context.Context, chatID int64, text string) {
	rCtx, cancel := replyContext(ctx)
	defer cancel()
	if _, err := b.client.SendMessage(rCtx, SendMessageRequest{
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
