package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultBenignDismissCooldown = 6 * time.Hour
	maxBenignDismissEntries      = 4096
)

var reOOMTitle = regexp.MustCompile(`(?i)\boom\b`)

func (a *App) autoBanSSHBruteEnabled() bool {
	if a == nil {
		return false
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if a.cfg == nil {
		return false
	}
	return a.cfg.Policy.AutoBanSSHBruteEnabled()
}

var autoBanCGNATPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isAutoBannablePublicIP(ip string) bool {
	canonical, isCIDR, _, ok := policy.NormalizeBlockTarget(ip)
	if !ok {
		return false
	}
	var addr netip.Addr
	if isCIDR {
		pfx, err := netip.ParsePrefix(canonical)
		if err != nil {
			return false
		}
		addr = pfx.Addr().Unmap()
	} else {
		var err error
		addr, err = netip.ParseAddr(canonical)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
	}
	if !addr.IsGlobalUnicast() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	if autoBanCGNATPrefix.Contains(addr) {
		return false
	}
	if policy.IsKnownCDNIP(canonical) {
		return false
	}
	return true
}

func extractFallbackConcreteSourceIP(inc *core.Incident, blockedCIDR string, guard core.PolicyGuard) string {
	if inc == nil || !strings.Contains(blockedCIDR, "/") {
		return ""
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &raw); err != nil || raw == nil {
		return ""
	}
	var candidates []string
	if list, ok := raw["source_ips"].([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				candidates = append(candidates, s)
			}
		}
	}
	if s, ok := raw["source_ip"].(string); ok {
		candidates = append(candidates, s)
	}
	for _, cand := range candidates {
		canonical, isCIDR, _, ok := policy.NormalizeBlockTarget(cand)
		if !ok || isCIDR || !isAutoBannablePublicIP(canonical) {
			continue
		}
		if guard != nil {
			if guard.IsOwnerIP(canonical) {
				continue
			}
			if err := guard.CheckAction("firewall_action", canonical, map[string]any{"op": "block_ip", "ip": canonical}); err != nil {
				continue
			}
		}
		return canonical
	}
	return ""
}

func sshBruteFailures(inc *core.Incident) int {
	if inc == nil {
		return 0
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &raw); err != nil || raw == nil {
		return 0
	}
	for _, k := range []string{"failures", "attempts", "hits", "count"} {
		if v, ok := raw[k]; ok {
			return int(numericJSONFloat(v))
		}
	}
	return 0
}

func isPolicyBlockError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, policy.ErrAntiLockout) || errors.Is(err, policy.ErrDangerousAction) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "policy denied") ||
		strings.Contains(lower, "anti-lockout") ||
		strings.Contains(lower, "dangerous or raw-shell")
}

var protectedAutoDismissPrefixes = []string{
	"mayday:",
	"canary:",
	"tamper",
	"log_tampering:",
	"log_integrity:",
	"persistence:",
	"cron_suspicious:",
	"ssh_non_owner_login:",
	"binary_sha256:",
	"node_identity_tampered:",
	"env_leak:",
	"open_proxy:",
	"unauth_",
	"suid:",
}

func isProtectedFromAutoDismiss(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	if inc.Severity == core.SeverityCritical || inc.Severity == core.SeverityHigh || isHubTamperOrMaydayIncident(inc) {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, pfx := range protectedAutoDismissPrefixes {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	title := strings.ToLower(strings.TrimSpace(inc.Title))
	for _, needle := range []string{"mayday", "canary", "tamper"} {
		if strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return true
		}
	}
	return false
}

func benignDismissKey(nodeID, fp string) string {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return ""
	}
	return strings.TrimSpace(nodeID) + "\x00" + fp
}

func (a *App) recordBenignDismiss(nodeID, fp string, sev core.Severity, now time.Time) {
	if a == nil {
		return
	}
	key := benignDismissKey(nodeID, fp)
	if key == "" {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	a.benignDismissMu.Lock()
	defer a.benignDismissMu.Unlock()
	if a.benignDismissed == nil {
		a.benignDismissed = make(map[string]benignDismissEntry)
	}
	if _, exists := a.benignDismissed[key]; !exists && len(a.benignDismissed) >= maxBenignDismissEntries {
		for k, entry := range a.benignDismissed {
			if !now.Before(entry.expiresAt) {
				delete(a.benignDismissed, k)
			}
		}
		if len(a.benignDismissed) >= maxBenignDismissEntries {
			type kv struct {
				k string
				t time.Time
			}
			items := make([]kv, 0, len(a.benignDismissed))
			for k, entry := range a.benignDismissed {
				items = append(items, kv{k: k, t: entry.expiresAt})
			}
			sort.Slice(items, func(i, j int) bool {
				if !items[i].t.Equal(items[j].t) {
					return items[i].t.Before(items[j].t)
				}
				return items[i].k < items[j].k
			})
			target := maxBenignDismissEntries - max(1, maxBenignDismissEntries/8)
			for i := 0; i < len(items) && len(a.benignDismissed) > target; i++ {
				delete(a.benignDismissed, items[i].k)
			}
		}
	}
	a.benignDismissed[key] = benignDismissEntry{
		severity:  sev,
		expiresAt: now.Add(defaultBenignDismissCooldown),
	}
}

func (a *App) isBenignDismissSuppressed(nodeID, fp string, sev core.Severity, now time.Time) bool {
	if a == nil {
		return false
	}
	key := benignDismissKey(nodeID, fp)
	if key == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	a.benignDismissMu.Lock()
	defer a.benignDismissMu.Unlock()
	entry, ok := a.benignDismissed[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) {
		delete(a.benignDismissed, key)
		return false
	}
	if severityLevel(sev) > severityLevel(entry.severity) {
		delete(a.benignDismissed, key)
		return false
	}
	return true
}

// tryAutoDismissBenignNoise transitions LLM-confirmed benign_noise incidents (with ActionNone)
// to IncidentStatusIgnored so they stay out of the open queue and suppress noisy push alerts.
// Under Supervised mode, SeverityHigh/Critical and protected prefixes are never auto-dismissed;
// under Autonomous Sentinel Mode, only hard tamper/key/canary/injection incidents are protected.
func (a *App) tryAutoDismissBenignNoise(ctx context.Context, inc *core.Incident) bool {
	autonomous := a.autonomousModeEnabled()
	if a == nil || !shouldAutoDismissBenignNoiseForMode(inc, autonomous) {
		return false
	}
	now := time.Now().UTC()
	if autonomous {
		inc.Summary = appendSummaryTag(inc.Summary, "[autonomous: closed benign_noise]")
	}
	inc.UpdatedAt = now

	if a.sub != nil && a.sub.Store != nil {
		sCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()

		if cur, err := a.sub.Store.GetIncident(sCtx, inc.ID); err == nil && cur != nil {
			if strings.ToLower(strings.TrimSpace(cur.Status)) != core.IncidentStatusOpen {
				return false
			}
			if autonomous {
				if isHardProtectedFromAutonomousDismiss(cur) {
					return false
				}
			} else if isProtectedFromAutoDismiss(cur) {
				return false
			}
		}
		if err := saveIncidentTriage(sCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save benign_noise triage before auto-dismiss failed", "incident", inc.ID, "err", err)
		}
		claimed := false
		if atomicStore, ok := a.sub.Store.(core.IncidentAtomicStore); ok {
			var cErr error
			claimed, cErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if cErr != nil {
				slog.Warn("claim benign_noise incident for auto-dismiss failed", "incident", inc.ID, "err", cErr)
				return false
			}
			if !claimed {
				return false
			}
		}
		if err := a.sub.Store.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusIgnored); err != nil {
			slog.Warn("auto-dismiss benign_noise UpdateIncidentStatus failed", "incident", inc.ID, "err", err)
			if claimed {
				_ = a.sub.Store.UpdateIncidentStatus(sCtx, inc.ID, core.IncidentStatusOpen)
			}
			return false
		}
	}

	inc.Status = core.IncidentStatusIgnored
	a.recordBenignDismiss(inc.NodeID, inc.Fingerprint, inc.Severity, now)
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("auto-dismissed benign_noise incident", "incident", inc.ID, "node", inc.NodeID, "fingerprint", inc.Fingerprint, "autonomous", autonomous)
	return true
}

func (a *App) canExecAutoBan(nodeID string) bool {
	if a == nil {
		return false
	}
	if a.routedEngine != nil {
		if a.routedEngine.isRemote(nodeID) {
			return a.routedEngine.hub != nil
		}
		return a.routedEngine.baseTools != nil
	}
	if a.isRemoteNode(nodeID) {
		return a.hubSrv != nil
	}
	return a.sub != nil && a.sub.Registry != nil
}

func (a *App) execAutoBanTool(ctx context.Context, nodeID, toolName string, args map[string]any) (string, error) {
	if a.routedEngine != nil {
		return a.routedEngine.ExecTool(ctx, nodeID, toolName, args, true)
	}
	return a.execActionTool(ctx, nodeID, toolName, args)
}

func (a *App) isKnownPeerOrInfraIP(ctx context.Context, ip string) bool {
	if a == nil {
		return false
	}
	canon := extractIPFromRemoteAddr(ip)
	if canon == "" {
		return false
	}
	if a.sub != nil && a.sub.Guard != nil {
		if g, ok := interface{}(a.sub.Guard).(interface{ IsStaticOwnerOrInfraIP(string) bool }); ok {
			if g.IsStaticOwnerOrInfraIP(canon) {
				return true
			}
		}
	}
	var peerIPs []string
	if a.hubSrv != nil {
		for _, n := range a.hubSrv.ListNodes() {
			if pip := extractIPFromRemoteAddr(n.RemoteAddr); pip != "" {
				peerIPs = append(peerIPs, pip)
			}
		}
	} else if a.sub != nil && a.sub.Store != nil {
		qCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		nodes, err := a.sub.Store.ListNodes(qCtx)
		cancel()
		if err == nil {
			for _, n := range nodes {
				if pip := extractIPFromRemoteAddr(n.RemoteAddr); pip != "" {
					peerIPs = append(peerIPs, pip)
				}
			}
		}
	}
	if len(peerIPs) > 0 && a.sub != nil && a.sub.Guard != nil {
		a.sub.Guard.AddProtectedInfraIPs(peerIPs...)
	}
	for _, pip := range peerIPs {
		if pip == canon {
			return true
		}
	}
	return false
}

// tryAutoBanSSHBrute automatically bans confirmed public SSH brute-force
// attacker IPs on the target node (local or remote via hubRoutingEngine),
// strictly respecting PolicyConfig.AutoBanSSHBruteEnabled, PolicyGuard
// anti-lockout invariants, owner/CDN/private IP checks, and Action Journal
// 24h Undo + Dead-Man's Switch safety.
func (a *App) tryAutoBanSSHBrute(ctx context.Context, inc *core.Incident, usedTier0 bool) bool {
	if a == nil || inc == nil {
		return false
	}
	if !a.autoBanSSHBruteEnabled() || a.isPaused() {
		return false
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fpLower, "ssh_brute:") {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if inc.Verdict != core.VerdictAttack || inc.RecommendedAction != core.ActionContain {
		return false
	}
	if usedTier0 && sshBruteFailures(inc) < 10 {
		return false
	}

	targetIP := extractBlockableTargetIP(inc)
	if !isAutoBannablePublicIP(targetIP) || a.isKnownPeerOrInfraIP(ctx, targetIP) {
		slog.Info("skipping ssh_brute auto-ban for non-public, CDN, or protected infra/peer IP", "incident", inc.ID, "node", inc.NodeID, "ip", targetIP)
		return false
	}
	if a.sub != nil && a.sub.Guard != nil {
		var deniedErr error
		if a.sub.Guard.IsOwnerIP(targetIP) {
			deniedErr = policy.ErrAntiLockout
		} else {
			deniedErr = a.sub.Guard.CheckAction("firewall_action", targetIP, map[string]any{"op": "block_ip", "ip": targetIP})
		}
		if deniedErr != nil {
			if fallbackIP := extractFallbackConcreteSourceIP(inc, targetIP, a.sub.Guard); fallbackIP != "" && !a.isKnownPeerOrInfraIP(ctx, fallbackIP) {
				targetIP = fallbackIP
			} else {
				slog.Info("skipping ssh_brute auto-ban: policy guard denied", "incident", inc.ID, "node", inc.NodeID, "ip", targetIP, "err", deniedErr)
				return false
			}
		}
	}

	targetNode := firstNonEmpty(strings.TrimSpace(inc.NodeID), a.localNodeName())
	if !a.canExecAutoBan(targetNode) {
		slog.Debug("skipping ssh_brute auto-ban: no tool executor configured for node", "incident", inc.ID, "node", targetNode, "ip", targetIP)
		return false
	}

	sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	claimed := false
	if a.sub != nil && a.sub.Store != nil {
		if cur, err := a.sub.Store.GetIncident(sCtx, inc.ID); err == nil && cur != nil {
			if strings.ToLower(strings.TrimSpace(cur.Status)) != core.IncidentStatusOpen {
				sCancel()
				return false
			}
		}
		if atomicStore, ok := a.sub.Store.(core.IncidentAtomicStore); ok {
			var cErr error
			claimed, cErr = atomicStore.ClaimIncidentForResolve(sCtx, inc.ID)
			if cErr != nil || !claimed {
				sCancel()
				if cErr != nil {
					slog.Warn("ssh_brute auto-ban claim failed", "incident", inc.ID, "err", cErr)
				}
				return false
			}
		}
	}
	sCancel()

	revertClaim := func() {
		if !claimed || a.sub == nil || a.sub.Store == nil {
			return
		}
		rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = a.sub.Store.UpdateIncidentStatus(rCtx, inc.ID, core.IncidentStatusOpen)
		rCancel()
	}

	execCtx, execCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer execCancel()

	csArgs := map[string]any{
		"ip":          targetIP,
		"duration":    "4h",
		"reason":      fmt.Sprintf("auto-ban confirmed SSH brute-force (%s)", inc.ID),
		"incident_id": inc.ID,
	}
	usedTool := "crowdsec_ban"
	usedArgs := csArgs
	out, err := a.execAutoBanTool(execCtx, targetNode, "crowdsec_ban", csArgs)
	if err != nil {
		if isPolicyBlockError(err) {
			slog.Warn("ssh_brute auto-ban blocked by PolicyGuard", "incident", inc.ID, "node", targetNode, "ip", targetIP, "err", err)
			revertClaim()
			return false
		}
		fwArgs := map[string]any{
			"op":          "block_ip",
			"ip":          targetIP,
			"incident_id": inc.ID,
		}
		usedTool = "firewall_action"
		usedArgs = fwArgs
		out, err = a.execAutoBanTool(execCtx, targetNode, "firewall_action", fwArgs)
		if err != nil {
			slog.Warn("ssh_brute auto-ban execution failed; leaving incident open", "incident", inc.ID, "node", targetNode, "ip", targetIP, "err", err)
			revertClaim()
			return false
		}
	}

	now := time.Now().UTC()
	note := fmt.Sprintf("[auto-banned %s via %s]", targetIP, usedTool)
	if strings.TrimSpace(inc.Summary) == "" {
		inc.Summary = note
	} else if !strings.Contains(inc.Summary, note) {
		inc.Summary = strings.TrimSpace(inc.Summary) + " " + note
	}
	inc.UpdatedAt = now

	if a.sub != nil && a.sub.Store != nil {
		pCtx, pCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		if casStore, ok := a.sub.Store.(core.IncidentTriageCASStore); ok {
			if _, err := casStore.SaveResolvingSummary(pCtx, inc.ID, inc.Summary, now); err != nil {
				slog.Warn("save auto-ban summary failed", "incident", inc.ID, "err", err)
			}
		} else if err := saveIncidentTriage(pCtx, a.sub.Store, inc); err != nil {
			slog.Warn("save auto-ban summary failed", "incident", inc.ID, "err", err)
		}
		if err := a.sub.Store.UpdateIncidentStatus(pCtx, inc.ID, core.IncidentStatusContained); err != nil {
			slog.Warn("update auto-banned incident status to contained failed", "incident", inc.ID, "err", err)
			revertClaim()
			pCancel()
			return false
		}
		_ = a.sub.Store.SaveAgentStep(pCtx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   usedTool,
			ToolArgs:   mustMarshalJSON(usedArgs),
			ToolOutput: truncateStr(out, 2048),
			Reasoning:  fmt.Sprintf("auto-banned confirmed SSH brute-force IP %s on %s via %s", targetIP, targetNode, usedTool),
			CreatedAt:  now,
		})
		pCancel()
	}

	inc.Status = core.IncidentStatusContained
	if a.sub != nil && a.sub.Manager != nil && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
		a.sub.Manager.ClearFingerprint(inc.Fingerprint)
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         now,
		})
	}
	slog.Info("auto-banned confirmed SSH brute-force IP", "incident", inc.ID, "node", targetNode, "ip", targetIP, "tool", usedTool)
	return true
}

func isTier0BudgetFallback(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	return strings.Contains(inc.Summary, "[tier-0 fallback:")
}

func isDDOSPathTraversalWithoutSuccess(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if !strings.HasPrefix(fp, "path_traversal:") {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil {
		if raw, ok := obj["success_hits"]; ok {
			if numericJSONFloat(raw) > 0 {
				return false
			}
		}
	}
	return inc.Severity == core.SeverityWarn || inc.Severity == core.SeverityInfo
}

func numericJSONFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case uint64:
		return float64(n)
	case json.Number:
		if f, err := n.Float64(); err == nil {
			return f
		}
	}
	return 0
}

// hasOOMIndicator detects real OOM incidents via structured oom_kills_recent > 0,
// OOM fingerprints, or explicit OOM title phrasing rather than naive substring
// matching on JSON evidence (which always contains "oom_kills_recent": 0).
func hasOOMIndicator(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.HasSuffix(fpLower, ":oom") || strings.Contains(fpLower, ":oom:") {
		return true
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &obj); err == nil && obj != nil {
		if raw, ok := obj["oom_kills_recent"]; ok {
			if numericJSONFloat(raw) > 0 {
				return true
			}
		}
		if b, ok := obj["oom"].(bool); ok && b {
			return true
		}
	}
	titleLower := strings.ToLower(inc.Title)
	return strings.Contains(titleLower, "out of memory") ||
		strings.Contains(titleLower, "oom-killer") ||
		strings.Contains(titleLower, "oom killer") ||
		strings.Contains(titleLower, "oom_kill") ||
		reOOMTitle.MatchString(inc.Title)
}

func isPerIPDDOSSignal(sig core.Signal) bool {
	if !strings.EqualFold(strings.TrimSpace(sig.Source), "ddos_logs") {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	if isGlobalHTTPFloodFingerprint(fp) {
		return false
	}
	for _, pfx := range []string{"id_enum:", "http_brute:", "ssh_brute:", "path_traversal:", "http_flood:"} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	return false
}

// applyDeterministicTriage populates Verdict, Severity, RecommendedAction, CanResolve,
// RiskLevel, and Summary when operating in pure Tier-0 mode (no LLM provider configured)
// or when LLM triage is paused or fails due to provider errors or budget exhaustion,
// so Telegram renders actionable Resolve/Contain buttons and Tier-0 handlers can execute.
func applyDeterministicTriage(inc *core.Incident) {
	if inc == nil {
		return
	}
	lower := strings.ToLower(inc.Title + " " + inc.Source + " " + inc.Evidence)
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	isGlobalFlood := isGlobalHTTPFloodFingerprint(fpLower)
	isSYNFlood := isSYNFloodFingerprint(fpLower)
	isListenDrops := isListenDropsFingerprint(fpLower)
	ip := extractTargetIP(inc)
	isCDN := ip != "" && policy.IsKnownCDNIP(ip)

	if inc.Verdict == "" {
		switch {
		case strings.Contains(lower, "rootkit") || strings.Contains(lower, "canary") || strings.Contains(lower, "tamper"):
			inc.Severity = core.SeverityCritical
			inc.Verdict = core.VerdictCompromise
		case isListenDrops:
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityWarn
			}
			inc.Verdict = core.VerdictMisconfig
		case isGlobalFlood || isSYNFlood:
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && (isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:")):
			inc.Verdict = core.VerdictMisconfig
		case isPerIPHTTPFloodFingerprint(fpLower) || strings.Contains(lower, "ddos") || strings.Contains(lower, "brute") || strings.Contains(lower, "intrusion") || strings.Contains(lower, "syn_recv") || strings.Contains(lower, "flood"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictAttack
		case hasOOMIndicator(inc) || strings.Contains(lower, "down") || strings.Contains(lower, "crash") || strings.Contains(lower, "failed") || strings.Contains(lower, "restarting") || strings.HasPrefix(fpLower, "service_down:"):
			if inc.Severity == "" || inc.Severity == core.SeverityInfo {
				inc.Severity = core.SeverityHigh
			}
			inc.Verdict = core.VerdictOutage
		case strings.Contains(lower, "cve-") || strings.Contains(lower, "vuln"):
			inc.Verdict = core.VerdictVulnRisk
		default:
			inc.Verdict = core.VerdictMisconfig
		}
	}
	if inc.Severity == "" {
		inc.Severity = core.SeverityWarn
	}

	if inc.RecommendedAction == "" || inc.RecommendedAction == core.ActionNone {
		applyDeterministicAction(inc)
	}
	if inc.RiskLevel == "" {
		inc.RiskLevel = deterministicRiskFromSeverity(inc.Severity)
	}
	if strings.TrimSpace(inc.Summary) == "" {
		base := strings.TrimSpace(inc.Title)
		switch {
		case isGlobalFlood:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (distributed L7 flood: enable CDN/Cloudflare Under Attack Mode, WAF rate limits, or nginx limit_req; do not firewall-block a single IP blindly)", firstNonEmpty(base, "Distributed L7 HTTP flood"))
		case isSYNFlood:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (L4 TCP SYN flood: verify sysctl net.ipv4.tcp_syncookies=1 and engage upstream L3/L4 DDoS filtering)", firstNonEmpty(base, "TCP SYN flood"))
		case isListenDrops:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (TCP accept-queue / socket listen backlog overflow: inspect application worker saturation with ss -lnt and check net.core.somaxconn)", firstNonEmpty(base, "TCP listen queue drops"))
		case strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") && isCDN:
			inc.Summary = fmt.Sprintf("[tier-0 deterministic triage] %s (source IP %s is a known CDN/proxy edge; configure real-IP headers instead of firewall-blocking)", base, ip)
		case base != "":
			inc.Summary = "[tier-0 deterministic triage] " + base
		default:
			inc.Summary = "[tier-0 deterministic triage]"
		}
	}
	if strings.TrimSpace(inc.ProposedPlan) == "" {
		switch {
		case isGlobalFlood:
			inc.ProposedPlan = "Enable CDN/Cloudflare Under Attack Mode or WAF rate limiting and apply nginx/caddy limit_req rules rather than blocking a single IP."
		case isSYNFlood:
			inc.ProposedPlan = "Verify sysctl net.ipv4.tcp_syncookies=1, check net.core.somaxconn / tcp_max_syn_backlog, and enable upstream L3/L4 SYN filtering."
		case isListenDrops:
			inc.ProposedPlan = "Inspect listening socket Recv-Q/Send-Q via ss -lnt, verify application worker threads/accept loop capacity, and tune net.core.somaxconn and application listen() backlog."
		}
	}
	inc.UpdatedAt = time.Now().UTC()
}

func applyDeterministicAction(inc *core.Incident) {
	if inc == nil {
		return
	}
	fpLower := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if isGlobalHTTPFloodFingerprint(fpLower) || isSYNFloodFingerprint(fpLower) || isListenDropsFingerprint(fpLower) {
		inc.RecommendedAction = core.ActionNone
		inc.CanResolve = false
		return
	}

	ip := extractTargetIP(inc)
	isCDN := ip != "" && policy.IsKnownCDNIP(ip)
	hasIP := ip != "" && !isCDN
	hasPID := extractTargetPID(inc) > 1
	hasContainer := extractTargetContainer(inc) != ""
	port, _ := extractTargetPort(inc)
	hasPort := port > 0
	_, unitErr := ExtractServiceUnit(inc)
	hasUnit := unitErr == nil

	if strings.EqualFold(strings.TrimSpace(inc.Source), "ddos_logs") {
		switch {
		case isCDN || strings.HasPrefix(fpLower, "cdn_realip_misconfig:") || strings.HasPrefix(fpLower, "high_egress:"):
			inc.RecommendedAction = core.ActionManual
			inc.CanResolve = false
			return
		case isDDOSPathTraversalWithoutSuccess(inc):
			inc.RecommendedAction = core.ActionNone
			inc.CanResolve = false
			return
		}
	}

	switch inc.Verdict {
	case core.VerdictCompromise, core.VerdictAttack:
		if hasIP || hasPID || hasContainer || hasUnit || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	case core.VerdictOutage:
		if hasContainer || hasUnit {
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		} else if hasIP || hasPID || hasPort {
			inc.RecommendedAction = core.ActionContain
		} else {
			inc.RecommendedAction = core.ActionManual
		}
	default:
		switch {
		case strings.EqualFold(strings.TrimSpace(inc.Source), "services") && (hasContainer || hasUnit):
			inc.RecommendedAction = core.ActionResolve
			inc.CanResolve = true
		case hasIP || (hasPort && isExposureOrPortIncident(inc)):
			inc.RecommendedAction = core.ActionContain
		default:
			inc.RecommendedAction = core.ActionManual
		}
	}
}

func deterministicRiskFromSeverity(sev core.Severity) string {
	switch sev {
	case core.SeverityCritical, core.SeverityHigh:
		return "high"
	case core.SeverityWarn:
		return "medium"
	default:
		return "low"
	}
}

func isSignalTrusted(ctx context.Context, st core.Store, sig core.Signal) bool {
	if st == nil {
		return false
	}
	if sig.Fingerprint != "" {
		if trusted, err := st.IsTrusted(ctx, "fingerprint", sig.Fingerprint); err == nil && trusted {
			return true
		}
		if sig.Source != "" {
			if trusted, err := st.IsTrusted(ctx, sig.Source, sig.Fingerprint); err == nil && trusted {
				return true
			}
		}
	}
	if sig.RawData != nil {
		for _, k := range []string{"ip", "source_ip", "remote_ip", "src_ip", "attacker_ip"} {
			if rawIP, ok := sig.RawData[k].(string); ok {
				if ip := strings.TrimSpace(rawIP); ip != "" {
					if trusted, err := st.IsTrusted(ctx, "ip", ip); err == nil && trusted {
						return true
					}
				}
			}
		}
	}
	return false
}

func isProtectedAIModeSignal(sig core.Signal, inc *core.Incident) bool {
	sev := sig.Severity
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	src := strings.ToLower(strings.TrimSpace(sig.Source))
	if inc != nil {
		if severityLevel(inc.Severity) > severityLevel(sev) {
			sev = inc.Severity
		}
		if fp == "" {
			fp = strings.ToLower(strings.TrimSpace(inc.Fingerprint))
		}
		if src == "" {
			src = strings.ToLower(strings.TrimSpace(inc.Source))
		}
	}
	if sev == core.SeverityCritical || (sig.ForceImmediate && !isPerIPDDOSSignal(sig)) {
		return true
	}
	switch src {
	case "intrusion", "mayday", "tamper", "cron", "persistence":
		return true
	}
	for _, pfx := range []string{
		"mayday:", "canary:", "tamper:", "rootkit:", "extra_uid0:",
		"log_integrity:", "log_tampering:", "persistence:",
		"binary_sha256:", "binary_tamper:", "chain_tamper:", "node_identity_",
		"cron_suspicious:", "ssh_non_owner_login:", "docker_risk:",
		"open_proxy:", "ssrf:", "heartbeat_timeout:",
	} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	if isGlobalHTTPFloodFingerprint(fp) {
		return true
	}
	if src == "survival" && (strings.HasSuffix(fp, ":oom") || strings.Contains(fp, ":oom:")) {
		return true
	}
	if strings.HasPrefix(fp, "path_traversal:") && inc != nil && !isDDOSPathTraversalWithoutSuccess(inc) {
		return true
	}
	return false
}

func isRoutineServicesOrSurvivalSignal(sig core.Signal, inc *core.Incident) bool {
	src := strings.ToLower(strings.TrimSpace(sig.Source))
	fp := strings.ToLower(strings.TrimSpace(sig.Fingerprint))
	if inc != nil {
		if src == "" {
			src = strings.ToLower(strings.TrimSpace(inc.Source))
		}
		if fp == "" {
			fp = strings.ToLower(strings.TrimSpace(inc.Fingerprint))
		}
	}
	if src == "services" && strings.HasPrefix(fp, "service_down:") {
		return true
	}
	return src == "survival"
}
