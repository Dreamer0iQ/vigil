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
	ui := b.ui()
	var sb strings.Builder
	now := b.now().UTC()
	fmt.Fprintf(&sb, "📊 <b>%s</b> (%s UTC)\n", EscapeHTML(ui.DigestTitle), EscapeHTML(now.Format("2006-01-02")))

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
			fmt.Fprintf(&sb, "\n<b>%s:</b> %d %s\n",
				EscapeHTML(ui.DigestIncidentsOpen), len(incs), fmt.Sprintf(ui.DigestCritHighFmt, crit, high))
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
			fmt.Fprintf(&sb, "<b>%s:</b> %s\n",
				EscapeHTML(ui.DigestVulns),
				fmt.Sprintf(ui.DigestVulnsFmt, openExp+openLoc, openExp, openLoc, kev, quar))
		}

		if spend, err := b.store.GetDailySpend(ctx, now.Format("2006-01-02")); err == nil && spend != nil {
			budget := b.currentDailyBudget(ctx)
			fmt.Fprintf(&sb, "<b>%s:</b> %s\n",
				EscapeHTML(ui.DigestLLMSpend),
				fmt.Sprintf(ui.DigestLLMSpendFmt, spend.TotalUSD, budget, cacheHitPct(spend), spend.Calls))
		}
	}

	if m := b.fetchSurvival(ctx); m != nil {
		fmt.Fprintf(&sb, "<b>%s:</b> %.1f%% (%s",
			EscapeHTML(ui.DigestDisk), m.DiskPct, fmt.Sprintf(ui.DigestFreeGBFmt, bytesToGB(m.DiskFreeBytes)))
		if m.DiskETAFullDays > 0 {
			fmt.Fprintf(&sb, ui.DigestETAFullFmt, m.DiskETAFullDays)
		}
		sb.WriteString(")\n")
		fmt.Fprintf(&sb, "<b>%s:</b> %.1f / %.1f %s",
			EscapeHTML(ui.DigestRAMAvail), bytesToGB(m.MemAvailBytes), bytesToGB(m.MemTotalBytes), EscapeHTML(ui.StatusUnitGB))
		if m.MemLeakMBPerMin > 0 {
			fmt.Fprintf(&sb, ui.DigestRAMLeakFmt, m.MemLeakMBPerMin)
		}
		sb.WriteByte('\n')
	}

	return b.NotifyText(ctx, sb.String())
}

// BuildIncidentKeyboard creates context-appropriate inline buttons for an incident in English.
// Every callback_data value is guaranteed <= 64 bytes.
func BuildIncidentKeyboard(inc *core.Incident) *InlineKeyboardMarkup {
	return BuildIncidentKeyboardForLang(inc, "en")
}

// BuildIncidentKeyboardForLang creates context-appropriate inline buttons for an incident
// localized to lang ("en" or "ru").
func BuildIncidentKeyboardForLang(inc *core.Incident, lang string) *InlineKeyboardMarkup {
	return buildIncidentKeyboardWith(inc, lang, callbackData)
}

func buildIncidentKeyboardWith(inc *core.Incident, lang string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	return buildIncidentKeyboardWithOptions(inc, lang, cbFn, true, "")
}

func resolveDefaultNodeID(nodeID, defaultNodeID string) string {
	if n := strings.TrimSpace(nodeID); n != "" {
		return n
	}
	if n := strings.TrimSpace(defaultNodeID); n != "" {
		return n
	}
	return "local"
}

func buildIncidentKeyboardWithOptions(inc *core.Incident, lang string, cbFn func(verb, arg string) string, showCloud bool, defaultNodeID string) *InlineKeyboardMarkup {
	if inc == nil {
		return nil
	}
	ui := uiForLang(lang)
	var rows [][]InlineKeyboardButton

	isClosed := inc.Status == core.IncidentStatusResolved ||
		inc.Status == core.IncidentStatusContained ||
		inc.Status == core.IncidentStatusIgnored ||
		inc.Status == core.IncidentStatusMuted

	if !isClosed {
		var primary []InlineKeyboardButton
		if inc.CanResolve || inc.RecommendedAction == core.ActionResolve {
			primary = append(primary, InlineKeyboardButton{
				Text:         ui.BtnResolve,
				CallbackData: cbFn("resolve", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionContain ||
			inc.Verdict == core.VerdictAttack ||
			inc.Verdict == core.VerdictCompromise {
			primary = append(primary, InlineKeyboardButton{
				Text:         ui.BtnContain,
				CallbackData: cbFn("contain", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionDisableService {
			primary = append(primary, InlineKeyboardButton{
				Text:         ui.BtnDisable,
				CallbackData: cbFn("disable", inc.ID),
			})
		}
		if inc.RecommendedAction == core.ActionFreeze {
			primary = append(primary, InlineKeyboardButton{
				Text:         ui.BtnFreeze,
				CallbackData: cbFn("freeze", inc.ID),
			})
		}
		if len(primary) > 0 {
			rows = append(rows, primary)
		}

		if showCloud && (inc.Verdict == core.VerdictCompromise ||
			inc.RecommendedAction == core.ActionCloudKill ||
			inc.Severity == core.SeverityCritical) {
			nodeID := resolveDefaultNodeID(inc.NodeID, defaultNodeID)
			rows = append(rows, []InlineKeyboardButton{
				{Text: ui.BtnCloudLock, CallbackData: cbFn("cloudlock", nodeID)},
				{Text: ui.BtnSnapOff, CallbackData: cbFn("cloudoff", nodeID)},
			})
		}
	}

	secondary := []InlineKeyboardButton{
		{Text: ui.BtnInspect, CallbackData: cbFn("inspect", inc.ID)},
	}
	if !isClosed {
		secondary = append(secondary,
			InlineKeyboardButton{Text: ui.BtnTrust30d, CallbackData: cbFn("trust", inc.ID)},
			InlineKeyboardButton{Text: ui.BtnMute24h, CallbackData: cbFn("mute", inc.ID)},
		)
	}
	rows = append(rows, secondary)

	return &InlineKeyboardMarkup{InlineKeyboard: rows}
}

// BuildDeadmanKeyboard creates confirmation and undo buttons for a Dead-Man's Switch action in English.
func BuildDeadmanKeyboard(actionID string) *InlineKeyboardMarkup {
	return BuildDeadmanKeyboardForLang(actionID, "en")
}

// BuildDeadmanKeyboardForLang creates localized Dead-Man's Switch confirmation and undo buttons.
func BuildDeadmanKeyboardForLang(actionID, lang string) *InlineKeyboardMarkup {
	return buildDeadmanKeyboardWith(actionID, lang, callbackData)
}

func buildDeadmanKeyboardWith(actionID, lang string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	ui := uiForLang(lang)
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: ui.BtnKeepChange, CallbackData: cbFn("keep", actionID)},
				{Text: ui.BtnUndo24h, CallbackData: cbFn("undo", actionID)},
			},
		},
	}
}

// BuildTamperCloudKeyboard creates out-of-band cloud kill-switch buttons for tamper/MAYDAY alerts in English.
func BuildTamperCloudKeyboard(nodeID string) *InlineKeyboardMarkup {
	return BuildTamperCloudKeyboardForLang(nodeID, "en")
}

// BuildTamperCloudKeyboardForLang creates localized out-of-band cloud kill-switch buttons.
func BuildTamperCloudKeyboardForLang(nodeID, lang string) *InlineKeyboardMarkup {
	return buildTamperCloudKeyboardWithNode(nodeID, "", lang, callbackData)
}

func buildTamperCloudKeyboardWithNode(nodeID, defaultNodeID, lang string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	ui := uiForLang(lang)
	nodeID = resolveDefaultNodeID(nodeID, defaultNodeID)
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: ui.BtnCloudLock, CallbackData: cbFn("cloudlock", nodeID)},
				{Text: ui.BtnSnapOff, CallbackData: cbFn("cloudoff", nodeID)},
			},
		},
	}
}

// BuildOwnerSSHKeyboard creates the panic button for an SSH login from an unfamiliar IP in English.
func BuildOwnerSSHKeyboard(ip string) *InlineKeyboardMarkup {
	return BuildOwnerSSHKeyboardForLang(ip, "en")
}

// BuildOwnerSSHKeyboardForLang creates the localized panic button for an owner SSH login alert.
func BuildOwnerSSHKeyboardForLang(ip, lang string) *InlineKeyboardMarkup {
	return buildOwnerSSHKeyboardWith("", ip, lang, callbackData)
}

func buildOwnerSSHKeyboardWith(nodeID, ip, lang string, cbFn func(verb, arg string) string) *InlineKeyboardMarkup {
	ui := uiForLang(lang)
	arg := strings.TrimSpace(ip)
	if n := strings.TrimSpace(nodeID); n != "" {
		arg = n + "|" + arg
	}
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: ui.BtnNotMe, CallbackData: cbFn("notme", arg)},
			},
		},
	}
}

// FormatIncidentMessage renders an HTML-safe alert card for an incident in English.
func FormatIncidentMessage(inc *core.Incident) string {
	return FormatIncidentMessageForLang(inc, "en")
}

// FormatIncidentMessageForLang renders an HTML-safe alert card for an incident in lang ("en" or "ru").
func FormatIncidentMessageForLang(inc *core.Incident, lang string) string {
	ui := uiForLang(lang)
	var sb strings.Builder
	badge := severityBadge(inc.Severity)
	fmt.Fprintf(&sb, "%s <b>%s</b>\n", badge, EscapeHTML(TruncateRunes(inc.Title, 200)))
	fmt.Fprintf(&sb, "%s: %s | %s: %s | %s: %s\n",
		EscapeHTML(ui.LabelID), FormatCode(inc.ID),
		EscapeHTML(ui.LabelNode), FormatCode(inc.NodeID),
		EscapeHTML(ui.LabelSource), FormatCode(inc.Source))
	fmt.Fprintf(&sb, "%s: <b>%s</b> | %s: %s",
		EscapeHTML(ui.LabelSeverity), EscapeHTML(string(inc.Severity)),
		EscapeHTML(ui.LabelStatus), FormatCode(inc.Status))
	if inc.Verdict != "" {
		fmt.Fprintf(&sb, " | %s: %s", EscapeHTML(ui.LabelVerdict), FormatCode(string(inc.Verdict)))
	}
	if inc.RiskLevel != "" {
		fmt.Fprintf(&sb, " | %s: %s", EscapeHTML(ui.LabelRisk), EscapeHTML(inc.RiskLevel))
	}
	sb.WriteByte('\n')

	if inc.Summary != "" {
		fmt.Fprintf(&sb, "\n%s\n", EscapeHTML(TruncateRunes(inc.Summary, 1000)))
	}
	if inc.ProposedPlan != "" {
		fmt.Fprintf(&sb, "\n<b>%s:</b> %s\n", EscapeHTML(ui.LabelPlan), EscapeHTML(TruncateRunes(inc.ProposedPlan, 600)))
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

func formatHelpText(lang string) string {
	return uiForLang(lang).helpText()
}

func formatSurvivalMetrics(m *core.SurvivalMetrics, lang string) string {
	ui := uiForLang(lang)
	var sb strings.Builder
	badge := "🟢"
	switch m.Status {
	case core.SurvivalCritical:
		badge = "🔴"
	case core.SurvivalPressure:
		badge = "🟡"
	}
	fmt.Fprintf(&sb, ui.StatusHostHeaderFmt,
		badge, EscapeHTML(string(m.Status)), FormatCode(m.NodeID))
	fmt.Fprintf(&sb, "PSI avg10: CPU=%.1f/%.1f%% | Mem=%.1f/%.1f%% | IO=%.1f/%.1f%%\n",
		m.PSI.CPU.SomeAvg10, m.PSI.CPU.FullAvg10,
		m.PSI.Mem.SomeAvg10, m.PSI.Mem.FullAvg10,
		m.PSI.IO.SomeAvg10, m.PSI.IO.FullAvg10)
	fmt.Fprintf(&sb, "CPU: %.1f%% | Load: %.2f/%.2f/%.2f (nproc=%d) | Steal: %.1f%% | IOwait: %.1f%%\n",
		m.CPUPct, m.Load1, m.Load5, m.Load15, m.NProc, m.StealPct, m.IOWaitPct)
	fmt.Fprintf(&sb, "%s: %.1f / %.1f %s",
		EscapeHTML(ui.StatusRAMAvail), bytesToGB(m.MemAvailBytes), bytesToGB(m.MemTotalBytes), EscapeHTML(ui.StatusUnitGB))
	if m.MemLeakMBPerMin > 0 {
		fmt.Fprintf(&sb, ui.StatusRAMLeakFmt, m.MemLeakMBPerMin)
		if m.ETAOMMMin > 0 {
			fmt.Fprintf(&sb, ui.StatusETAOOMFmt, m.ETAOMMMin)
		}
		sb.WriteByte(')')
	}
	sb.WriteByte('\n')
	fmt.Fprintf(&sb, "%s: %.1f%% (%s",
		EscapeHTML(ui.StatusDisk), m.DiskPct, fmt.Sprintf(ui.DigestFreeGBFmt, bytesToGB(m.DiskFreeBytes)))
	if m.DiskETAFullDays > 0 {
		fmt.Fprintf(&sb, ui.StatusDiskETAFmt, m.DiskETAFullDays)
	}
	fmt.Fprintf(&sb, ") | %s: %.1f%%\n", EscapeHTML(ui.StatusInodes), m.InodesPct)
	fmt.Fprintf(&sb, "Conntrack: %d / %d | %s: %d / %d\n",
		m.ConntrackCount, m.ConntrackMax, EscapeHTML(ui.StatusFiles), m.FileNR, m.FileMax)

	appendTopOffenders(&sb, ui.StatusTopCPU, m.TopCPU, func(p core.ProcessUsage) string {
		return fmt.Sprintf("%.1f%%", p.CPUPct)
	})
	appendTopOffenders(&sb, ui.StatusTopMem, m.TopMem, func(p core.ProcessUsage) string {
		return fmt.Sprintf("%.0fMB", float64(p.RSSBytes)/(1024*1024))
	})
	appendTopOffenders(&sb, ui.StatusTopIO, m.TopIO, func(p core.ProcessUsage) string {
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

func formatVulnsSummary(vulns []core.VulnFinding, lang string) string {
	ui := uiForLang(lang)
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
	sb.WriteString(ui.VulnsHeader)
	fmt.Fprintf(&sb, ui.VulnsOpenFmt, openExp+openLoc, openExp, openLoc, kevOpen)
	fmt.Fprintf(&sb, ui.VulnsQuarFmt, quarExp+quarLoc, quarExp, quarLoc)
	if len(top) > 0 {
		fmt.Fprintf(&sb, "\n<b>%s:</b>\n", EscapeHTML(ui.VulnsPriority))
		limit := len(top)
		if limit > 8 {
			limit = 8
		}
		for i := 0; i < limit; i++ {
			v := top[i]
			scope := ui.VulnsScopeLocal
			if v.Exposed {
				scope = ui.VulnsScopeExpose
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

func formatPortsSummary(ports []core.PortExposure, lang string) string {
	ui := uiForLang(lang)
	const maxPorts = 25
	var sb strings.Builder
	sb.WriteString(ui.PortsHeader)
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
		scope := ui.PortsScopeLocal
		if p.Public {
			scope = ui.PortsScopePublic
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
		flags = append(flags, p.Warnings...)
		if len(flags) > 0 {
			fmt.Fprintf(&sb, " — %s", EscapeHTML(TruncateRunes(strings.Join(flags, ", "), 160)))
		}
		sb.WriteByte('\n')
	}
	if count == 0 {
		sb.WriteString(ui.PortsNone)
	} else if count > shown {
		sb.WriteString(ui.andMore(count - shown))
	}
	return sb.String()
}

func formatServicesSummary(services []core.ServiceStatus, lang string) string {
	ui := uiForLang(lang)
	if len(services) == 0 {
		return ui.ServicesNone
	}
	var sb strings.Builder
	sb.WriteString(ui.ServicesHeader)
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
			fmt.Fprintf(&sb, " (%s: %d)", EscapeHTML(ui.ServicesRestarts), s.Restarts)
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
		sb.WriteString(ui.andMore(len(services) - limit))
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
