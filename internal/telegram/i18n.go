package telegram

import (
	"fmt"
	"strings"

	"vigil/internal/config"
)

// langStrings holds all localized user-facing Telegram strings for a single language.
// Every command reply, alert card, digest section, callback toast, and inline button
// reads from this catalog so messages are 100% consistent in either "en" or "ru".
type langStrings struct {
	// Help
	HelpLines []string

	// Incident card labels
	LabelID       string
	LabelNode     string
	LabelSource   string
	LabelSeverity string
	LabelStatus   string
	LabelVerdict  string
	LabelRisk     string
	LabelPlan     string
	LabelEvidence string

	// Inline button labels
	BtnResolve    string
	BtnContain    string
	BtnDisable    string
	BtnFreeze     string
	BtnCloudLock  string
	BtnSnapOff    string
	BtnInspect    string
	BtnTrust30d   string
	BtnMute24h    string
	BtnKeepChange string
	BtnUndo24h    string
	BtnNotMe      string

	// Tamper / Deadman / Owner SSH notifications
	TamperDefaultTitle string
	DeadmanTitle       string
	DeadmanAction      string
	DeadmanTarget      string
	DeadmanAutoRevert  string
	OwnerSSHTitle      string
	OwnerSSHUser       string
	OwnerSSHKey        string

	// Daily Digest
	DigestTitle         string
	DigestIncidentsOpen string
	DigestCritHighFmt   string // "(critical: %d, high: %d)"
	DigestVulns         string
	DigestVulnsFmt      string // "open=%d (exposed: %d, local: %d, KEV: %d), quarantined=%d"
	DigestLLMSpend      string
	DigestLLMSpendFmt   string // "$%.4f / $%.2f (cache hit: %.1f%%, calls: %d)"
	DigestDisk          string
	DigestFreeGBFmt     string // "free %.1f GB"
	DigestETAFullFmt    string // ", ETA full: %.1f d"
	DigestRAMAvail      string
	DigestRAMLeakFmt    string // " (leak +%.1f MB/min)"

	// Status metrics
	StatusHostHeaderFmt string // "%s <b>Host Status: %s</b> (%s)\n"
	StatusRAMAvail      string
	StatusUnitGB        string
	StatusRAMLeakFmt    string // " (leak +%.1f MB/min"
	StatusETAOOMFmt     string // ", ETA OOM %.0fm"
	StatusDisk          string
	StatusDiskETAFmt    string // ", ETA %.1fd"
	StatusInodes        string
	StatusFiles         string
	StatusTopCPU        string
	StatusTopMem        string
	StatusTopIO         string
	StatusNoMetrics     string

	// Vulns summary
	VulnsHeader      string
	VulnsOpenFmt     string
	VulnsQuarFmt     string
	VulnsPriority    string
	VulnsScopeLocal  string
	VulnsScopeExpose string

	// Ports summary
	PortsHeader      string
	PortsScopeLocal  string
	PortsScopePublic string
	PortsNone        string

	// Services summary
	ServicesHeader   string
	ServicesNone     string
	ServicesRestarts string

	// Shared overflow
	AndMoreFmt string // "… and %d more"

	// Commands
	UsagePrefix           string
	AskArgPlaceholder     string
	AddNodeArgPlaceholder string
	UndoArgPlaceholder    string
	UnbanArgPlaceholder   string
	UnknownCmdFmt         string // "Unknown command %s. See /help"
	ScanNotWired          string
	ScanErrorPrefix       string
	ScanDefaultDone       string
	ScanHeader            string
	AgentNotWired         string
	HuntErrorPrefix       string
	HuntClean             string
	StoreUnavailable      string
	VulnsErrorPrefix      string
	PortsNotWired         string
	PortsErrorPrefix      string
	ServicesNotWired      string
	ServicesErrorPrefix   string
	WindowNotWired        string
	WindowBadDuration     string
	WindowMaxDuration     string
	WindowErrorPrefix     string
	WindowDeployLabel     string
	WindowWorkLabel       string
	WindowActivatedFmt    string // "🛠 <b>%s</b> activated for %s."
	WindowClearedFmt      string // "🛠 <b>%s</b> cleared."
	WindowNodeClearedFmt  string // "🛠 <b>%s</b> cleared for %s."
	HubNotActive          string
	HubURLUnset           string
	AddNodeTokenErrPrefix string
	AddNodeHeaderFmt      string // "🧩 <b>Join Node %s</b>\nRun on the target server:\n%s"
	UndoNotWired          string
	UndoErrorPrefix       string
	UndoDefaultDone       string
	UndoHeader            string
	UnbanNotWired         string
	UnbanErrorPrefix      string
	UnbanDefaultDone      string
	UnbanHeader           string
	CostErrorPrefix       string
	CostCardFmt           string
	StopConfirmed         string
	ResumeConfirmed       string
	AutoNotWired          string
	AutoErrorPrefix       string
	AutoStatusOn          string
	AutoStatusOff         string
	AutoEnabledMsg        string
	AutoDisabledMsg       string
	ModeNotWired          string
	ModeErrorPrefix       string
	ModeStatusFmt         string
	ModeUpdatedFmt        string
	ModeDescEco           string
	ModeDescBalanced      string
	ModeDescDeep          string
	CleanErrorPrefix      string
	CleanEmpty            string
	AskErrorPrefix        string
	AskEmptyAnswer        string

	// Callbacks & toasts
	QueueOverloaded           string
	CbUnknownAction           string
	CbButtonExpired           string
	CbActionInProgress        string
	CbUnsupportedAction       string
	CbIncidentBusy            string
	CbIncidentNotFound        string
	CbIncidentStatusFmt       string // "Incident is already %s"
	CbRunningFmt              string // "%s: running…"
	CbDisableRunning          string
	CbDisableErrorPrefix      string
	CbConfirmErrorToast       string
	CbConfirmErrorPrefix      string
	CbConfirmedToast          string
	CbConfirmedMsgFmt         string // "✅ Change %s confirmed (Dead-Man's Switch disarmed)."
	CbUndoNotWired            string
	CbUndoErrorToast          string
	CbUndoErrorPrefix         string
	CbUndoDoneToast           string
	CbTrustErrorToast         string
	CbTrustErrorPrefix        string
	CbTrustSaveErrorToast     string
	CbTrusted30dToast         string
	CbInspectSentToast        string
	CbInspectHeaderFmt        string
	CbInspectStepsHeader      string
	CbInspectForensicHdr      string
	CbMuteErrorToast          string
	CbMuted24hToast           string
	CbCloudConfirmPromptFmt   string
	CbCloudConfirmBtn         string
	CbCloudCancelBtn          string
	CbCloudCancelled          string
	CbCloudConfirmExpiredLock string
	CbCloudConfirmExpiredOff  string
	CbCloudLockNotWired       string
	CbCloudLockRunning        string
	CbCloudLockErrPrefix      string
	CbCloudLockDefaultOK      string
	CbCloudLockLabel          string
	CbCloudOffNotWired        string
	CbCloudOffRunning         string
	CbCloudOffErrPrefix       string
	CbCloudOffDefaultOK       string
	CbCloudOffLabel           string
	CbNotMeNotWired           string
	CbNotMeErrorToast         string
	CbNotMeErrorPrefix        string
	CbNotMeDoneToast          string
	CbNotMeBannedMsgFmt       string
	CbActionLabelResolve      string
	CbActionLabelContain      string
	CbActionLabelFreeze       string
	CbActionLabelDisable      string
}

var enStrings = langStrings{
	HelpLines: []string{
		"<b>Vigil — Control Commands</b>",
		"/status — host survival metrics (PSI, CPU, RAM, disk, top offenders)",
		"/scan — run immediate deterministic scan",
		"/hunt [node] — start AI Threat Hunt",
		"/vulns — CVE &amp; KEV summary (exposed vs local)",
		"/ports — public ports and proxy/SSRF warnings",
		"/services — systemd/docker service status",
		"/deploy [dur|clear] — Deploy Quiet Mode (default 30m, max 24h)",
		"/work [dur|clear] — Work Window (default 2h, max 24h)",
		"/addnode &lt;name&gt; — generate node join command",
		"/undo &lt;actionID&gt; — revert an applied action",
		"/unban &lt;ip&gt; — unblock an IP address",
		"/cost — today's LLM spend and cache hit %",
		"/ask [@node] &lt;question&gt; — ask the AI agent (or send plain text)",
		"/clean [@node] — analyze disk usage &amp; safe reclaimable caches",
		"/stop — cancel active tasks and pause the agent",
		"/resume — resume the paused agent",
		"/auto [status|on|off] — inspect or toggle Autonomous Sentinel Mode",
		"/mode [status|eco|balanced|deep] — view or change AI coverage &amp; depth mode",
	},

	LabelID:       "ID",
	LabelNode:     "Node",
	LabelSource:   "Source",
	LabelSeverity: "Severity",
	LabelStatus:   "Status",
	LabelVerdict:  "Verdict",
	LabelRisk:     "Risk",
	LabelPlan:     "Plan",
	LabelEvidence: "Evidence",

	BtnResolve:    "🛠 Resolve",
	BtnContain:    "🔒 Contain",
	BtnDisable:    "⛔ Disable",
	BtnFreeze:     "🧊 Freeze",
	BtnCloudLock:  "🔌 Cloud Lock",
	BtnSnapOff:    "❄️ Snap+Off",
	BtnInspect:    "🔍 Inspect",
	BtnTrust30d:   "✅ Trust 30d",
	BtnMute24h:    "🔇 Mute 24h",
	BtnKeepChange: "✅ Keep Change",
	BtnUndo24h:    "↩️ Undo 24h",
	BtnNotMe:      "🚨 Not me!",

	TamperDefaultTitle: "TAMPER / MAYDAY ALERT",
	DeadmanTitle:       "Confirm Change (Dead-Man's Switch)",
	DeadmanAction:      "Action",
	DeadmanTarget:      "Target",
	DeadmanAutoRevert:  "Auto-revert",
	OwnerSSHTitle:      "New Owner SSH Login",
	OwnerSSHUser:       "User",
	OwnerSSHKey:        "Key",

	DigestTitle:         "Vigil Daily Digest",
	DigestIncidentsOpen: "Incidents (open)",
	DigestCritHighFmt:   "(critical: %d, high: %d)",
	DigestVulns:         "Vulnerabilities",
	DigestVulnsFmt:      "open=%d (exposed: %d, local: %d, KEV: %d), quarantined=%d",
	DigestLLMSpend:      "LLM spend",
	DigestLLMSpendFmt:   "$%.4f / $%.2f (cache hit: %.1f%%, calls: %d)",
	DigestDisk:          "Disk",
	DigestFreeGBFmt:     "free %.1f GB",
	DigestETAFullFmt:    ", ETA full: %.1f d",
	DigestRAMAvail:      "RAM avail",
	DigestRAMLeakFmt:    " (leak +%.1f MB/min)",

	StatusHostHeaderFmt: "%s <b>Host Status: %s</b> (%s)\n",
	StatusRAMAvail:      "RAM avail",
	StatusUnitGB:        "GB",
	StatusRAMLeakFmt:    " (leak +%.1f MB/min",
	StatusETAOOMFmt:     ", ETA OOM %.0fm",
	StatusDisk:          "Disk",
	StatusDiskETAFmt:    ", ETA %.1fd",
	StatusInodes:        "Inodes",
	StatusFiles:         "Files",
	StatusTopCPU:        "Top CPU",
	StatusTopMem:        "Top Mem",
	StatusTopIO:         "Top IO",
	StatusNoMetrics:     "Metrics are not available yet.",

	VulnsHeader:      "🛡 <b>Vulnerabilities (CVE / KEV)</b>\n",
	VulnsOpenFmt:     "Open: <b>%d</b> (exposed: %d, local: %d, KEV: %d)\n",
	VulnsQuarFmt:     "Quarantined: <b>%d</b> (exposed: %d, local: %d)\n",
	VulnsPriority:    "Priority",
	VulnsScopeLocal:  "local",
	VulnsScopeExpose: "EXPOSED",

	PortsHeader:      "🌐 <b>Public Ports</b>\n",
	PortsScopeLocal:  "local",
	PortsScopePublic: "PUBLIC",
	PortsNone:        "No public ports or proxy/SSRF warnings.",

	ServicesHeader:   "⚙️ <b>Services</b>\n",
	ServicesNone:     "No services detected.",
	ServicesRestarts: "restarts",

	AndMoreFmt: "… and %d more",

	UsagePrefix:           "Usage: ",
	AskArgPlaceholder:     "/ask [@node] <question>",
	AddNodeArgPlaceholder: "/addnode <name>",
	UndoArgPlaceholder:    "/undo <actionID>",
	UnbanArgPlaceholder:   "/unban <ip>",
	UnknownCmdFmt:         "Unknown command %s. See /help",
	ScanNotWired:          "Scan handler is not connected.",
	ScanErrorPrefix:       "Scan error: ",
	ScanDefaultDone:       "Deterministic scan completed.",
	ScanHeader:            "Scan",
	AgentNotWired:         "AI agent is not connected.",
	HuntErrorPrefix:       "Threat hunt error: ",
	HuntClean:             "✅ Threat hunt complete: no suspicious activity found.",
	StoreUnavailable:      "Storage is unavailable.",
	VulnsErrorPrefix:      "Failed to read vulnerabilities: ",
	PortsNotWired:         "Ports collector is not connected.",
	PortsErrorPrefix:      "Failed to inspect ports: ",
	ServicesNotWired:      "Services collector is not connected.",
	ServicesErrorPrefix:   "Failed to inspect services: ",
	WindowNotWired:        "Maintenance window handler is not connected.",
	WindowBadDuration:     "Invalid duration. Example: ",
	WindowMaxDuration:     "Duration exceeds maximum of 24h. Example: ",
	WindowErrorPrefix:     "Failed to activate window: ",
	WindowDeployLabel:     "Deploy Quiet Mode",
	WindowWorkLabel:       "Work Window",
	WindowActivatedFmt:    "🛠 <b>%s</b> activated for %s.",
	WindowClearedFmt:      "🛠 <b>%s</b> cleared.",
	WindowNodeClearedFmt:  "🛠 <b>%s</b> cleared for %s.",
	HubNotActive:          "Hub mode is not active.",
	HubURLUnset:           "Hub URL is not configured (set <code>hub.url</code> in config) to generate a valid node join command.",
	AddNodeTokenErrPrefix: "Failed to create join token: ",
	AddNodeHeaderFmt:      "🧩 <b>Join Node %s</b>\nRun on the target server:\n%s",
	UndoNotWired:          "Undo handler is not connected.",
	UndoErrorPrefix:       "Undo error: ",
	UndoDefaultDone:       "Action reverted.",
	UndoHeader:            "Undo",
	UnbanNotWired:         "Unban handler is not connected.",
	UnbanErrorPrefix:      "Unban error: ",
	UnbanDefaultDone:      "IP unblocked.",
	UnbanHeader:           "Unban",
	CostErrorPrefix:       "Failed to read LLM spend: ",
	CostCardFmt:           "💰 <b>LLM Spend (%s UTC)</b>\nSpend: <b>$%.4f</b> / $%.2f\nCalls: %d\nTokens: in=%d, cached=%d (<b>%.1f%%</b>), out=%d",
	StopConfirmed:         "🛑 All agent tasks stopped; agent is now paused.",
	ResumeConfirmed:       "▶️ <b>Agent resumed</b> — triage and approved actions are active again.",
	AutoNotWired:          "Autonomous Sentinel Mode control is not connected.",
	AutoErrorPrefix:       "Failed to update Autonomous Sentinel Mode: ",
	AutoStatusOn:          "🤖 <b>Autonomous Sentinel Mode:</b> ON\nAutomated remediation, non-sensitive noise closure, and MAYDAY rescue are active (bounded by PolicyGuard &amp; 24h Undo).\nUse <code>/auto off</code> to switch to Supervised mode or <code>/stop</code> for emergency pause.",
	AutoStatusOff:         "🛡 <b>Autonomous Sentinel Mode:</b> OFF (Supervised)\nOperator approval is required for host mutations and MAYDAY containment.\nUse <code>/auto on</code> to enable autonomous remediation &amp; rescue.",
	AutoEnabledMsg:        "🤖 <b>Autonomous Sentinel Mode ENABLED</b> — vigil will auto-remediate verified issues and rescue MAYDAY compromises (PolicyGuard anti-lockout &amp; 24h Undo remain active).",
	AutoDisabledMsg:       "🛡 <b>Autonomous Sentinel Mode DISABLED</b> — switched back to Supervised mode.",
	ModeNotWired:          "AI coverage mode control is not connected.",
	ModeErrorPrefix:       "Failed to update AI mode: ",
	ModeStatusFmt:         "🧠 <b>AI Coverage Mode: %s</b>\n%s\nSwitch: <code>/mode eco</code> · <code>/mode balanced</code> · <code>/mode deep</code>",
	ModeUpdatedFmt:        "🧠 <b>AI Coverage Mode updated to %s</b>\n%s",
	ModeDescEco:           "Eco — minimal spend ($0 Tier-0 for routine brute/service/survival noise & non-KEV CVEs); Protected Core + Clean AI always active.",
	ModeDescBalanced:      "Balanced — LLM analysis for outages, vulns, clean & incidents, with DeepSeek thinking disabled on routine phases.",
	ModeDescDeep:          "Deep — full LLM coverage and DeepSeek thinking across all eligible events & verification.",
	CleanErrorPrefix:      "Disk analysis failed: ",
	CleanEmpty:            "Disk check completed: no reclaimable caches found.",
	AskErrorPrefix:        "AI response error: ",
	AskEmptyAnswer:        "(empty response)",

	QueueOverloaded:           "Queue is busy, please try again shortly",
	CbUnknownAction:           "Unknown action",
	CbButtonExpired:           "Button expired — reopen the alert card",
	CbActionInProgress:        "Action is already running",
	CbUnsupportedAction:       "Unsupported action",
	CbIncidentBusy:            "An action is already running for this incident",
	CbIncidentNotFound:        "Incident not found",
	CbIncidentStatusFmt:       "Incident is already %s",
	CbRunningFmt:              "%s: running…",
	CbDisableRunning:          "Disable service: running…",
	CbDisableErrorPrefix:      "⚠️ Disable error: ",
	CbConfirmErrorToast:       "Confirmation failed",
	CbConfirmErrorPrefix:      "⚠️ Confirm error: ",
	CbConfirmedToast:          "Change confirmed",
	CbConfirmedMsgFmt:         "✅ Change %s confirmed (Dead-Man's Switch disarmed).",
	CbUndoNotWired:            "Undo is not connected",
	CbUndoErrorToast:          "Undo failed",
	CbUndoErrorPrefix:         "⚠️ Undo error: ",
	CbUndoDoneToast:           "Undo complete",
	CbTrustErrorToast:         "Trust failed",
	CbTrustErrorPrefix:        "⚠️ Trust error: ",
	CbTrustSaveErrorToast:     "Failed to save trust rule",
	CbTrusted30dToast:         "Trusted for 30 days",
	CbInspectSentToast:        "Details sent",
	CbInspectHeaderFmt:        "🔍 <b>Inspect %s</b>\n",
	CbInspectStepsHeader:      "Agent Steps",
	CbInspectForensicHdr:      "Forensic Evidence",
	CbMuteErrorToast:          "Mute failed",
	CbMuted24hToast:           "Muted for 24h",
	CbCloudConfirmPromptFmt:   "⚠️ Confirm %s on %s? (expires in 5m)",
	CbCloudConfirmBtn:         "⚠️ Confirm",
	CbCloudCancelBtn:          "Cancel",
	CbCloudCancelled:          "Cancelled",
	CbCloudConfirmExpiredLock: "Confirmation expired — tap Cloud Lock again.",
	CbCloudConfirmExpiredOff:  "Confirmation expired — tap Snap+Off again.",
	CbCloudLockNotWired:       "Cloud Lock is not connected",
	CbCloudLockRunning:        "Cloud Lock: running…",
	CbCloudLockErrPrefix:      "⚠️ Cloud Lock error: ",
	CbCloudLockDefaultOK:      "Network isolation enabled.",
	CbCloudLockLabel:          "Cloud Lock",
	CbCloudOffNotWired:        "Cloud Snap+Off is not connected",
	CbCloudOffRunning:         "Snap+Off: running…",
	CbCloudOffErrPrefix:       "⚠️ Snap+Off error: ",
	CbCloudOffDefaultOK:       "Snapshot created and server powered off.",
	CbCloudOffLabel:           "Snap+Off",
	CbNotMeNotWired:           "IP blocking is not connected",
	CbNotMeErrorToast:         "IP ban failed",
	CbNotMeErrorPrefix:        "⚠️ Ban IP error: ",
	CbNotMeDoneToast:          "IP blocked",
	CbNotMeBannedMsgFmt:       "🚨 IP %s blocked after \"Not me!\" alert.",
	CbActionLabelResolve:      "Resolve",
	CbActionLabelContain:      "Contain",
	CbActionLabelFreeze:       "Freeze",
	CbActionLabelDisable:      "Disable",
}

var ruStrings = langStrings{
	HelpLines: []string{
		"<b>Vigil — команды управления</b>",
		"/status — метрики выживания (PSI, CPU, RAM, диск, топ процессов)",
		"/scan — немедленное детерминированное сканирование",
		"/hunt [узел] — запустить AI-поиск угроз",
		"/vulns — сводка CVE и KEV (публичные и локальные)",
		"/ports — публичные порты и предупреждения прокси/SSRF",
		"/services — статус сервисов systemd и Docker",
		"/deploy [длительность|clear] — тихий режим деплоя (по умолчанию 30m, макс. 24h)",
		"/work [длительность|clear] — рабочее окно (по умолчанию 2h, макс. 24h)",
		"/addnode &lt;имя&gt; — получить команду подключения узла",
		"/undo &lt;actionID&gt; — откатить применённое действие",
		"/unban &lt;ip&gt; — разблокировать IP-адрес",
		"/cost — расходы LLM за сегодня и % попаданий в кэш",
		"/ask [@узел] &lt;вопрос&gt; — вопрос AI-агенту (или просто напишите текст)",
		"/clean [@узел] — анализ диска и безопасного кеша",
		"/stop — остановить задачи и поставить агента на паузу",
		"/resume — возобновить работу агента",
		"/auto [status|on|off] — статус или переключение автономного режима",
		"/mode [status|eco|balanced|deep] — статус или выбор режима AI (eco/balanced/deep)",
	},

	LabelID:       "ID",
	LabelNode:     "Узел",
	LabelSource:   "Источник",
	LabelSeverity: "Критичность",
	LabelStatus:   "Статус",
	LabelVerdict:  "Вердикт",
	LabelRisk:     "Риск",
	LabelPlan:     "План",
	LabelEvidence: "Доказательства",

	BtnResolve:    "🛠 Исправить",
	BtnContain:    "🔒 Изолировать",
	BtnDisable:    "⛔ Отключить",
	BtnFreeze:     "🧊 Заморозить",
	BtnCloudLock:  "🔌 Блок. сети",
	BtnSnapOff:    "❄️ Снимок+Выкл",
	BtnInspect:    "🔍 Подробнее",
	BtnTrust30d:   "✅ Доверять 30д",
	BtnMute24h:    "🔇 Тишина 24ч",
	BtnKeepChange: "✅ Оставить",
	BtnUndo24h:    "↩️ Откатить 24ч",
	BtnNotMe:      "🚨 Это не я!",

	TamperDefaultTitle: "ТРЕВОГА ВМЕШАТЕЛЬСТВА / MAYDAY",
	DeadmanTitle:       "Подтвердите изменение (авто-откат)",
	DeadmanAction:      "Действие",
	DeadmanTarget:      "Цель",
	DeadmanAutoRevert:  "Авто-откат",
	OwnerSSHTitle:      "Новый SSH-вход владельца",
	OwnerSSHUser:       "Пользователь",
	OwnerSSHKey:        "Ключ",

	DigestTitle:         "Ежедневная сводка Vigil",
	DigestIncidentsOpen: "Инциденты (открытые)",
	DigestCritHighFmt:   "(критических: %d, высоких: %d)",
	DigestVulns:         "Уязвимости",
	DigestVulnsFmt:      "открыто=%d (публичных: %d, локальных: %d, KEV: %d), в карантине=%d",
	DigestLLMSpend:      "Расходы LLM",
	DigestLLMSpendFmt:   "$%.4f / $%.2f (кэш: %.1f%%, вызовов: %d)",
	DigestDisk:          "Диск",
	DigestFreeGBFmt:     "свободно %.1f ГБ",
	DigestETAFullFmt:    ", заполнение через: %.1f дн",
	DigestRAMAvail:      "Свободно ОЗУ",
	DigestRAMLeakFmt:    " (утечка +%.1f МБ/мин)",

	StatusHostHeaderFmt: "%s <b>Статус узла: %s</b> (%s)\n",
	StatusRAMAvail:      "Свободно ОЗУ",
	StatusUnitGB:        "ГБ",
	StatusRAMLeakFmt:    " (утечка +%.1f МБ/мин",
	StatusETAOOMFmt:     ", до OOM ~%.0f мин",
	StatusDisk:          "Диск",
	StatusDiskETAFmt:    ", до заполнения ~%.1f дн",
	StatusInodes:        "Иноды",
	StatusFiles:         "Файлы",
	StatusTopCPU:        "Топ CPU",
	StatusTopMem:        "Топ памяти",
	StatusTopIO:         "Топ диска",
	StatusNoMetrics:     "Метрики пока недоступны.",

	VulnsHeader:      "🛡 <b>Уязвимости (CVE / KEV)</b>\n",
	VulnsOpenFmt:     "Открыто: <b>%d</b> (публичных: %d, локальных: %d, KEV: %d)\n",
	VulnsQuarFmt:     "В карантине: <b>%d</b> (публичных: %d, локальных: %d)\n",
	VulnsPriority:    "Приоритетные",
	VulnsScopeLocal:  "локальный",
	VulnsScopeExpose: "ПУБЛИЧНЫЙ",

	PortsHeader:      "🌐 <b>Публичные порты</b>\n",
	PortsScopeLocal:  "локальный",
	PortsScopePublic: "ПУБЛИЧНЫЙ",
	PortsNone:        "Публичных портов и предупреждений прокси/SSRF нет.",

	ServicesHeader:   "⚙️ <b>Сервисы</b>\n",
	ServicesNone:     "Сервисы не обнаружены.",
	ServicesRestarts: "перезапусков",

	AndMoreFmt: "… и ещё %d",

	UsagePrefix:           "Использование: ",
	AskArgPlaceholder:     "/ask [@узел] <вопрос>",
	AddNodeArgPlaceholder: "/addnode <имя>",
	UndoArgPlaceholder:    "/undo <actionID>",
	UnbanArgPlaceholder:   "/unban <ip>",
	UnknownCmdFmt:         "Неизвестная команда %s. Список команд: /help",
	ScanNotWired:          "Обработчик сканирования не подключен.",
	ScanErrorPrefix:       "Ошибка сканирования: ",
	ScanDefaultDone:       "Детерминированное сканирование завершено.",
	ScanHeader:            "Сканирование",
	AgentNotWired:         "AI-агент не подключен.",
	HuntErrorPrefix:       "Ошибка поиска угроз: ",
	HuntClean:             "✅ Поиск угроз завершён: подозрительной активности не найдено.",
	StoreUnavailable:      "Хранилище недоступно.",
	VulnsErrorPrefix:      "Ошибка чтения уязвимостей: ",
	PortsNotWired:         "Коллектор портов не подключен.",
	PortsErrorPrefix:      "Ошибка получения портов: ",
	ServicesNotWired:      "Коллектор сервисов не подключен.",
	ServicesErrorPrefix:   "Ошибка получения сервисов: ",
	WindowNotWired:        "Режим окна обслуживания не подключен.",
	WindowBadDuration:     "Некорректная длительность. Пример: ",
	WindowMaxDuration:     "Длительность превышает максимум 24ч. Пример: ",
	WindowErrorPrefix:     "Не удалось включить окно: ",
	WindowDeployLabel:     "Тихий режим деплоя",
	WindowWorkLabel:       "Рабочее окно",
	WindowActivatedFmt:    "🛠 <b>%s</b> активирован на %s.",
	WindowClearedFmt:      "🛠 <b>%s</b> отключён.",
	WindowNodeClearedFmt:  "🛠 <b>%s</b> отключён для %s.",
	HubNotActive:          "Режим хаба не активен.",
	HubURLUnset:           "URL хаба не настроен (укажите <code>hub.url</code> в конфиге), чтобы сформировать рабочую команду подключения узла.",
	AddNodeTokenErrPrefix: "Ошибка создания токена: ",
	AddNodeHeaderFmt:      "🧩 <b>Подключение узла %s</b>\nВыполните на сервере:\n%s",
	UndoNotWired:          "Обработчик отката не подключен.",
	UndoErrorPrefix:       "Ошибка отката: ",
	UndoDefaultDone:       "Действие отменено.",
	UndoHeader:            "Откат",
	UnbanNotWired:         "Обработчик разблокировки не подключен.",
	UnbanErrorPrefix:      "Ошибка разблокировки: ",
	UnbanDefaultDone:      "IP разблокирован.",
	UnbanHeader:           "Разблокировка",
	CostErrorPrefix:       "Ошибка чтения расходов: ",
	CostCardFmt:           "💰 <b>Расходы LLM (%s UTC)</b>\nРасход: <b>$%.4f</b> / $%.2f\nВызовов: %d\nТокены: вход=%d, кэш=%d (<b>%.1f%%</b>), выход=%d",
	StopConfirmed:         "🛑 Все задачи агента остановлены, агент поставлен на паузу.",
	ResumeConfirmed:       "▶️ <b>Агент возобновлён</b> — триаж и автодействия снова активны.",
	AutoNotWired:          "Управление автономным режимом не подключено.",
	AutoErrorPrefix:       "Ошибка переключения автономного режима: ",
	AutoStatusOn:          "🤖 <b>Автономный режим:</b> ВКЛ\nАгент сам применяет проверенные фиксы, закрывает неопасный шум и спасает сервер при MAYDAY (под защитой PolicyGuard и 24ч Undo).\nКоманда <code>/auto off</code> вернёт ручное подтверждение, <code>/stop</code> — экстренная пауза.",
	AutoStatusOff:         "🛡 <b>Автономный режим:</b> ВЫКЛ (ручной контроль)\nДля изменений на хосте и MAYDAY-мер требуется подтверждение оператора.\nВключить: <code>/auto on</code>.",
	AutoEnabledMsg:        "🤖 <b>Автономный режим ВКЛЮЧЁН</b> — агент может сам чинить подтверждённые инциденты и спасать сервер при MAYDAY (анти-локаут и 24ч Undo активны).",
	AutoDisabledMsg:       "🛡 <b>Автономный режим ВЫКЛЮЧЁН</b> — возвращён ручной режим подтверждения.",
	ModeNotWired:          "Управление режимом AI не подключено.",
	ModeErrorPrefix:       "Ошибка смены режима AI: ",
	ModeStatusFmt:         "🧠 <b>Режим покрытия AI: %s</b>\n%s\nПереключить: <code>/mode eco</code> · <code>/mode balanced</code> · <code>/mode deep</code>",
	ModeUpdatedFmt:        "🧠 <b>Режим AI переключён на %s</b>\n%s",
	ModeDescEco:           "Eco — минимум токенов ($0 Tier-0 для рутинного шума, сервисов, метрик и не-KEV CVE); ядро безопасности и Clean AI всегда работают.",
	ModeDescBalanced:      "Balanced — оптимальный баланс: нейронка анализирует сбои, уязвимости, очистку и инциденты без лишнего thinking на рутине.",
	ModeDescDeep:          "Deep — максимальное покрытие и глубокое thinking-рассуждение на всех допустимых событиях и проверках.",
	CleanErrorPrefix:      "Ошибка анализа диска: ",
	CleanEmpty:            "Проверка диска завершена: безопасных кешей для очистки не найдено.",
	AskErrorPrefix:        "Ошибка AI-ответа: ",
	AskEmptyAnswer:        "(пустой ответ)",

	QueueOverloaded:           "Очередь перегружена, повторите позже",
	CbUnknownAction:           "Неизвестное действие",
	CbButtonExpired:           "Кнопка устарела — откройте карточку заново",
	CbActionInProgress:        "Действие уже выполняется",
	CbUnsupportedAction:       "Неподдерживаемое действие",
	CbIncidentBusy:            "По этому инциденту уже выполняется действие",
	CbIncidentNotFound:        "Инцидент не найден",
	CbIncidentStatusFmt:       "Инцидент уже в статусе %s",
	CbRunningFmt:              "%s: выполняется…",
	CbDisableRunning:          "Отключение сервиса: выполняется…",
	CbDisableErrorPrefix:      "⚠️ Ошибка отключения: ",
	CbConfirmErrorToast:       "Ошибка подтверждения",
	CbConfirmErrorPrefix:      "⚠️ Ошибка подтверждения: ",
	CbConfirmedToast:          "Изменение подтверждено",
	CbConfirmedMsgFmt:         "✅ Изменение %s подтверждено (авто-откат снят).",
	CbUndoNotWired:            "Откат не подключен",
	CbUndoErrorToast:          "Ошибка отката",
	CbUndoErrorPrefix:         "⚠️ Ошибка отката: ",
	CbUndoDoneToast:           "Откат выполнен",
	CbTrustErrorToast:         "Ошибка добавления в доверенные",
	CbTrustErrorPrefix:        "⚠️ Ошибка добавления в доверенные: ",
	CbTrustSaveErrorToast:     "Ошибка сохранения правила доверия",
	CbTrusted30dToast:         "Добавлено в доверенные на 30 дней",
	CbInspectSentToast:        "Подробности отправлены",
	CbInspectHeaderFmt:        "🔍 <b>Детали %s</b>\n",
	CbInspectStepsHeader:      "Шаги агента",
	CbInspectForensicHdr:      "Криминалистические артефакты",
	CbMuteErrorToast:          "Ошибка отключения уведомлений",
	CbMuted24hToast:           "Приглушено на 24ч",
	CbCloudConfirmPromptFmt:   "⚠️ Подтвердить «%s» для узла %s? (5 мин)",
	CbCloudConfirmBtn:         "⚠️ Подтвердить",
	CbCloudCancelBtn:          "Отмена",
	CbCloudCancelled:          "Отменено",
	CbCloudConfirmExpiredLock: "Срок подтверждения истёк — нажмите кнопку снова.",
	CbCloudConfirmExpiredOff:  "Срок подтверждения истёк — нажмите кнопку снова.",
	CbCloudLockNotWired:       "Облачная блокировка не подключена",
	CbCloudLockRunning:        "Блокировка сети: выполняется…",
	CbCloudLockErrPrefix:      "⚠️ Ошибка блокировки сети: ",
	CbCloudLockDefaultOK:      "Сетевая изоляция включена.",
	CbCloudLockLabel:          "Блокировка сети",
	CbCloudOffNotWired:        "Снимок и выключение не подключены",
	CbCloudOffRunning:         "Снимок+Выкл: выполняется…",
	CbCloudOffErrPrefix:       "⚠️ Ошибка Снимок+Выкл: ",
	CbCloudOffDefaultOK:       "Снимок создан, сервер выключен.",
	CbCloudOffLabel:           "Снимок+Выкл",
	CbNotMeNotWired:           "Блокировка IP не подключена",
	CbNotMeErrorToast:         "Ошибка блокировки IP",
	CbNotMeErrorPrefix:        "⚠️ Ошибка блокировки IP: ",
	CbNotMeDoneToast:          "IP заблокирован",
	CbNotMeBannedMsgFmt:       "🚨 IP %s заблокирован по сигналу «Это не я!».",
	CbActionLabelResolve:      "Исправление",
	CbActionLabelContain:      "Изоляция",
	CbActionLabelFreeze:       "Заморозка",
	CbActionLabelDisable:      "Отключение",
}

func uiForLang(lang string) langStrings {
	if config.NormalizeLang(lang) == "ru" {
		return ruStrings
	}
	return enStrings
}

func (b *Bot) ui() langStrings {
	return uiForLang(b.lang)
}

func (s langStrings) helpText() string {
	return strings.Join(s.HelpLines, "\n")
}

func (s langStrings) andMore(n int) string {
	return fmt.Sprintf(s.AndMoreFmt, n)
}
