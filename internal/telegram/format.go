package telegram

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"vigil/internal/core"
)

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
	return buildOwnerSSHKeyboardWith(ip, callbackData)
}

func buildOwnerSSHKeyboardWith(ip string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "🚨 Это не я!", CallbackData: cbFn("notme", ip)},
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
	const maxPorts = 25
	var sb strings.Builder
	sb.WriteString("🌐 <b>Публичные порты</b>\n")
	count := 0
	shown := 0
	for _, p := range ports {
		if !p.Public && !p.OpenProxy && !p.LoopbackSSRF && len(p.Warnings) == 0 {
			continue
		}
		count++
		if shown >= maxPorts {
			continue
		}
		shown++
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
			fmt.Fprintf(&sb, " — %s", EscapeHTML(TruncateRunes(strings.Join(flags, ", "), 160)))
		}
		sb.WriteByte('\n')
	}
	if count == 0 {
		sb.WriteString("Публичных портов и предупреждений proxy/SSRF нет.")
	} else if count > shown {
		fmt.Fprintf(&sb, "… и ещё %d", count-shown)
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
