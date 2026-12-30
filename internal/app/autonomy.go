package app

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vigil/internal/core"
)

const (
	defaultAutonomyGlobalLimit  = 6
	defaultAutonomyGlobalWindow = 10 * time.Minute
	defaultAutonomyNodeLimit    = 3
	defaultAutonomyNodeWindow   = 10 * time.Minute
	defaultAutonomyFPLimit      = 2
	defaultAutonomyFPWindow     = 1 * time.Hour
	maxAutonomyFPKeys           = 4096
)

func (a *App) autonomousModeEnabled() bool {
	if a == nil {
		return false
	}
	return a.autonomy().Enabled()
}

func (a *App) autonomyNowTime() time.Time {
	if a != nil && a.autonomyNow != nil {
		return a.autonomyNow().UTC()
	}
	return time.Now().UTC()
}

// SetAutonomousMode toggles opt-in Autonomous Sentinel Mode, persists the
// updated policy to config.yaml (with self-write suppression so no MAYDAY
// fires), records an audit trail entry, and broadcasts autonomy_updated on
// the EventBus for real-time Web UI and TUI synchronization.
func (a *App) SetAutonomousMode(ctx context.Context, enabled bool) error {
	if a == nil {
		return fmt.Errorf("app is not initialized")
	}
	return a.autonomy().SetAutonomousMode(ctx, enabled)
}

func (a *App) aiMode() string {
	if a == nil {
		return core.AIModeBalanced
	}
	return a.autonomy().AIMode()
}

// SetAIMode validates and persists the operator's AI coverage & depth mode
// ("eco", "balanced", or "deep"), updates the live LLM router, records an
// audit action, and broadcasts ai_mode_updated on the EventBus.
func (a *App) SetAIMode(ctx context.Context, rawMode string) (string, error) {
	if a == nil {
		return "", fmt.Errorf("app is not initialized")
	}
	return a.autonomy().SetAIMode(ctx, rawMode)
}

func (a *App) allowAutonomousExecution(nodeID, fp, fallbackID string) bool {
	if a == nil {
		return false
	}
	return a.autonomy().AllowExecution(nodeID, fp, fallbackID)
}

// tryAutonomousRemediate delegates to AutonomyService.TryRemediate.
func (a *App) tryAutonomousRemediate(ctx context.Context, inc *core.Incident, usedLLM bool) bool {
	if a == nil {
		return false
	}
	return a.autonomy().TryRemediate(ctx, inc, usedLLM)
}

func hasInjectionWarning(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	lower := strings.ToLower(inc.Summary)
	return strings.Contains(lower, "prompt injection") || strings.Contains(lower, "injection_signals")
}

// isHardProtectedFromAutonomousDismiss enforces a hard security floor that even
// Autonomous Mode never auto-closes as benign_noise: active tamper, persistence,
// cron drift, rootkit/suid/UID0/deleted_exe, non-owner SSH logins, key/secret/env
// access, canary trips, High/Critical security signals, and MAYDAYs.
func isHardProtectedFromAutonomousDismiss(inc *core.Incident) bool {
	if inc == nil {
		return true
	}
	if inc.Severity == core.SeverityCritical || isHubTamperOrMaydayIncident(inc) {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "persistence" || src == "rootkit" {
		return true
	}
	if inc.Severity == core.SeverityHigh {
		switch src {
		case "cron", "intrusion", "exposure", "hub", "vuln_scan", "vulns", "threat_hunt", "isolation":
			return true
		}
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, pfx := range []string{
		"canary:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
		"node_identity_spoof:",
		"log_tampering:",
		"log_integrity:",
		"binary_tamper:",
		"chain_tamper:",
		"persistence:",
		"cron_suspicious:",
		"rootkit:",
		"suid:",
		"extra_uid0:",
		"deleted_exe:",
		"ssh_non_owner_login:",
		"env_leak:",
		"open_proxy:",
		"unauth_",
		"docker_risk:",
	} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	titleUpper := strings.ToUpper(strings.TrimSpace(inc.Title))
	for _, needle := range []string{"NODE_TAMPERED", "BINARY_SHA256_CHANGED", "NODE_IDENTITY_TAMPERED", "LOG_TAMPERING", "CANARY", "ROOTKIT"} {
		if strings.Contains(titleUpper, needle) {
			return true
		}
	}
	if strings.Contains(fp, "canary") {
		return true
	}

	isMaydayAlert := strings.HasPrefix(fp, "mayday:") || strings.Contains(fp, "mayday") || strings.HasPrefix(titleUpper, "MAYDAY:")
	if isMaydayAlert {
		if strings.Contains(fp, "watcher_") {
			return true
		}
		var ev map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &ev) == nil && ev != nil {
			if acc, ok := ev["access"].(string); ok {
				accLower := strings.ToLower(strings.TrimSpace(acc))
				if accLower == "write" || accLower == "modify" || accLower == "delete" || accLower == "unlink" {
					return true
				}
			}
			if rawPath, ok := ev["path"].(string); ok && isSensitiveAutonomousMaydayPath(rawPath) {
				return true
			}
		}
		if isSensitiveAutonomousMaydayPath(fp) || isSensitiveAutonomousMaydayPath(strings.ToLower(inc.Title)) {
			return true
		}
	}
	return false
}

func isSensitiveAutonomousMaydayPath(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	for _, tok := range []string{
		".key",
		".pem",
		"vigil.env",
		"/.env",
		"ephemeral_web_token",
		"/keys/",
		"/tls/",
		"canary",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func shouldAutoDismissBenignNoiseForMode(inc *core.Incident, autonomous bool) bool {
	if inc == nil {
		return false
	}
	if strings.ToLower(strings.TrimSpace(inc.Status)) != core.IncidentStatusOpen {
		return false
	}
	if inc.Verdict != core.VerdictBenignNoise {
		return false
	}
	if inc.RecommendedAction != core.ActionNone {
		return false
	}
	// Never auto-dismiss tainted LLM runs in either mode.
	if hasInjectionWarning(inc) {
		return false
	}
	if !autonomous {
		return !isProtectedFromAutoDismiss(inc)
	}
	return !isHardProtectedFromAutonomousDismiss(inc)
}

func isConfiguredCloudController(ctrl core.CloudController) bool {
	if ctrl == nil {
		return false
	}
	prov := strings.ToLower(strings.TrimSpace(ctrl.ProviderName()))
	return prov != "" && prov != "none" && prov != "noop" && prov != "unconfigured"
}

func appendSummaryTag(summary, tag string) string {
	trimmed := strings.TrimSpace(summary)
	if trimmed == "" {
		return tag
	}
	if strings.Contains(trimmed, tag) {
		return trimmed
	}
	return trimmed + "\n" + tag
}

func isReadOnlyConfigMaydayEvent(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.HasPrefix(fp, "mayday:") && strings.HasSuffix(fp, ":read") {
		return true
	}
	if strings.HasPrefix(fp, "mayday:") || strings.Contains(fp, "mayday") {
		var ev map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &ev) == nil && ev != nil {
			if isMayday, ok := ev["mayday"].(bool); ok && !isMayday {
				return true
			}
			if sigMap, ok := ev["signal"].(map[string]any); ok && sigMap != nil {
				if rawData, ok := sigMap["raw_data"].(map[string]any); ok && rawData != nil {
					if isMayday, ok := rawData["mayday"].(bool); ok && !isMayday {
						return true
					}
				}
				if sevStr, ok := sigMap["severity"].(string); ok && strings.EqualFold(strings.TrimSpace(sevStr), string(core.SeverityInfo)) {
					return true
				}
			}
		}
	}
	return false
}

func isCollectorConfirmedMaydayOrTamper(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "rootkit" {
		return false
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if strings.Contains(fp, "watcher_") || strings.HasPrefix(fp, "rootkit:") {
		return false
	}
	if strings.HasPrefix(fp, "mayday:") {
		switch src {
		case "intrusion", "hub", "mayday", "tamper":
		default:
			return false
		}
		if isReadOnlyConfigMaydayEvent(inc) {
			return false
		}
		return true
	}
	for _, pfx := range []string{
		"canary:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
		"node_identity_spoof:",
		"log_tampering:",
		"binary_tamper:",
		"chain_tamper:",
		"extra_uid0:",
	} {
		if strings.HasPrefix(fp, pfx) {
			return true
		}
	}
	return false
}

func isCollectorConfirmedEmergency(inc *core.Incident) bool {
	if inc == nil || isReadOnlyConfigMaydayEvent(inc) {
		return false
	}
	if isCollectorConfirmedMaydayOrTamper(inc) {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	if src == "intrusion" && !strings.Contains(fp, "watcher_") &&
		(strings.Contains(fp, "mayday") || strings.Contains(fp, "canary")) {
		return true
	}
	return false
}

// isDeterministicallyAutonomousEligible enforces the honest deterministic
// boundary for Autonomous Sentinel Mode. Autonomous execution may ONLY proceed
// for actions backed strictly by deterministic collector facts:
//   - collector-confirmed remote MAYDAY/tamper cloud_kill,
//   - collector-confirmed ddos_logs SSH brute-force IP ban,
//   - collector-confirmed service_down restart of the exact crashed service,
//   - collector-confirmed disk_hygiene (or survival disk) allowlisted cache cleanup,
//   - collector-confirmed non-protected intrusion auto-freeze / MAYDAY containment.
//
// Free-text LLM-selected actions, LLM-escalated severities/verdicts beyond
// collector facts, non-deterministic sources (threat_hunt, vuln_scan, persistence,
// cron, rootkit), or any incident where LLM invented targets not strictly derived
// from collector facts MUST stay open for explicit operator confirmation.
func isDeterministicallyAutonomousEligible(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	act := inc.RecommendedAction

	// Non-deterministic or high-ambiguity sources always stay open for operator confirmation.
	switch src {
	case "threat_hunt", "vuln_scan", "vulns", "persistence", "cron", "rootkit", "isolation", "exposure":
		return false
	}
	for _, deniedPrefix := range []string{
		"hunt:",
		"vuln:",
		"persistence:",
		"cron_suspicious:",
		"rootkit:",
		"docker_risk:",
		"ssh_non_owner_login:",
	} {
		if strings.HasPrefix(fp, deniedPrefix) {
			return false
		}
	}
	if strings.Contains(fp, "watcher_") {
		return false
	}

	// 1. Collector-confirmed remote MAYDAY / tamper cloud_kill.
	if act == core.ActionCloudKill {
		return inc.Verdict == core.VerdictCompromise &&
			inc.Severity == core.SeverityCritical &&
			!isReadOnlyConfigMaydayEvent(inc) &&
			isCollectorConfirmedMaydayOrTamper(inc)
	}

	// 2. Collector-confirmed ddos_logs SSH brute-force IP ban.
	if src == "ddos_logs" && strings.HasPrefix(fp, "ssh_brute:") {
		if act != core.ActionContain && act != core.ActionResolve {
			return false
		}
		targetIP := extractBlockableTargetIP(inc)
		if !isAutoBannablePublicIP(targetIP) {
			return false
		}
		return plannedActionsMatchCollectorIP(inc.PlannedActions, targetIP)
	}

	// 3. Collector-confirmed service_down restart of the exact crashed service.
	if src == "services" && strings.HasPrefix(fp, "service_down:") {
		if act != core.ActionResolve || !inc.CanResolve {
			return false
		}
		container := extractTargetContainer(inc)
		unit, unitErr := ExtractServiceUnit(inc)
		if container == "" && unitErr != nil {
			return false
		}
		return plannedActionsMatchCollectorServiceRestart(inc.PlannedActions, unit, container)
	}

	// 4. Collector-confirmed disk_hygiene (or survival disk) safe allowlisted cache cleanup.
	if src == "disk_hygiene" || (src == "survival" && strings.Contains(fp, ":disk:")) {
		if act != core.ActionResolve || !inc.CanResolve {
			return false
		}
		allowedCaches := extractCollectorSafeCacheTargets(inc)
		if len(allowedCaches) == 0 {
			return false
		}
		return plannedActionsMatchCollectorCaches(inc.PlannedActions, allowedCaches)
	}

	// 5. Collector-confirmed non-protected intrusion auto-freeze / MAYDAY containment.
	if src == "intrusion" {
		if isEvidenceProtectedProcess(inc.Evidence) {
			return false
		}
		if act == core.ActionFreeze {
			pid := extractTargetPID(inc)
			if pid <= 1 {
				return false
			}
			return plannedActionsMatchCollectorPID(inc.PlannedActions, pid)
		}
		if act == core.ActionContain &&
			inc.Severity == core.SeverityCritical &&
			inc.Verdict == core.VerdictCompromise &&
			isCollectorConfirmedEmergency(inc) {
			return plannedActionsMatchCollectorIntrusionTargets(inc)
		}
		return false
	}

	return false
}

func plannedActionTargetAndOp(pa core.PlannedAction, paramKeys ...string) (tool, op, target string) {
	tool = strings.ToLower(strings.TrimSpace(pa.Tool))
	op = strings.ToLower(strings.TrimSpace(pa.Op))
	target = strings.TrimSpace(pa.Target)
	if pa.Params != nil {
		if op == "" {
			if s, ok := pa.Params["op"].(string); ok {
				op = strings.ToLower(strings.TrimSpace(s))
			}
		}
		if target == "" {
			for _, k := range paramKeys {
				if v, ok := pa.Params[k]; ok {
					switch tv := v.(type) {
					case string:
						if strings.TrimSpace(tv) != "" {
							target = strings.TrimSpace(tv)
						}
					case float64:
						target = fmt.Sprintf("%.0f", tv)
					case int:
						target = fmt.Sprintf("%d", tv)
					}
					if target != "" {
						break
					}
				}
			}
		}
	}
	return tool, op, target
}

func plannedActionsMatchCollectorIP(actions []core.PlannedAction, collectorIP string) bool {
	if len(actions) == 0 {
		return true
	}
	want := parseIPCandidate(collectorIP)
	if want == "" {
		return false
	}
	for _, pa := range actions {
		tool, op, target := plannedActionTargetAndOp(pa, "ip", "source_ip", "remote_ip")
		switch tool {
		case "firewall_action":
			if op != "" && op != "block_ip" {
				return false
			}
		case "crowdsec_ban":
			if op != "" && op != "ban" {
				return false
			}
		default:
			return false
		}
		if parseIPCandidate(target) != want {
			return false
		}
	}
	return true
}

func normUnitIdent(u string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u)), ".service")
}

func plannedActionsMatchCollectorServiceRestart(actions []core.PlannedAction, unit, container string) bool {
	if len(actions) == 0 {
		return true
	}
	wantUnit := normUnitIdent(unit)
	wantCtr := strings.ToLower(strings.TrimSpace(container))
	for _, pa := range actions {
		tool, op, target := plannedActionTargetAndOp(pa, "unit", "service", "systemd_unit", "container", "container_name", "name")
		if op != "" && op != "restart" && op != "start" {
			return false
		}
		switch tool {
		case "systemd_action":
			if wantUnit == "" || normUnitIdent(target) != wantUnit {
				return false
			}
		case "docker_action":
			if wantCtr == "" || strings.ToLower(strings.TrimSpace(target)) != wantCtr {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func extractCollectorSafeCacheTargets(inc *core.Incident) map[string]struct{} {
	allowed := make(map[string]struct{})
	if inc == nil {
		return allowed
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(inc.Evidence)), &raw); err != nil || raw == nil {
		return allowed
	}
	add := func(op, target string) {
		vOp, vTarget, ok := validateCleanCacheOpTarget(op, target)
		if !ok {
			return
		}
		allowed[vOp+"|"+vTarget] = struct{}{}
	}
	if cands, ok := raw["candidates"].([]any); ok {
		for _, item := range cands {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if safety, ok := m["safety"].(string); ok && strings.TrimSpace(safety) != "" &&
				!strings.HasPrefix(strings.ToLower(strings.TrimSpace(safety)), "safe_") {
				continue
			}
			op, _ := m["op"].(string)
			target, _ := m["target"].(string)
			add(op, target)
		}
	}
	if safeList, ok := raw["safe_cache_targets"].([]any); ok {
		for _, item := range safeList {
			s, ok := item.(string)
			if !ok {
				continue
			}
			op, target, _ := strings.Cut(strings.TrimSpace(s), "|")
			add(op, target)
		}
	}
	return allowed
}

func plannedActionsMatchCollectorCaches(actions []core.PlannedAction, allowed map[string]struct{}) bool {
	if len(actions) == 0 {
		return true
	}
	for _, pa := range actions {
		tool, op, target := plannedActionTargetAndOp(pa, "target")
		if tool != "clean_cache" {
			return false
		}
		vOp, vTarget, ok := validateCleanCacheOpTarget(op, target)
		if !ok {
			return false
		}
		if _, found := allowed[vOp+"|"+vTarget]; !found {
			return false
		}
	}
	return true
}

func plannedActionsMatchCollectorPID(actions []core.PlannedAction, collectorPID int) bool {
	if len(actions) == 0 {
		return true
	}
	for _, pa := range actions {
		tool, op, target := plannedActionTargetAndOp(pa, "pid")
		if tool != "freeze_process" {
			return false
		}
		if op != "" && op != "freeze" {
			return false
		}
		if parsePositivePID(target) != collectorPID {
			return false
		}
	}
	return true
}

func plannedActionsMatchCollectorIntrusionTargets(inc *core.Incident) bool {
	if inc == nil || len(inc.PlannedActions) == 0 {
		return true
	}
	collectorPID := extractTargetPID(inc)
	collectorIP := extractBlockableTargetIP(inc)
	collectorUnit, unitErr := ExtractServiceUnit(inc)
	collectorCtr := extractTargetContainer(inc)
	collectorPort, _ := extractTargetPort(inc)

	for _, pa := range inc.PlannedActions {
		tool, op, target := plannedActionTargetAndOp(pa, "pid", "ip", "port", "unit", "service", "container")
		switch tool {
		case "freeze_process":
			if (op != "" && op != "freeze") || collectorPID <= 1 || parsePositivePID(target) != collectorPID {
				return false
			}
		case "firewall_action":
			if op == "close_port" {
				p, _ := parsePortTargetWithProto(target, pa.Params)
				if collectorPort <= 0 || p != collectorPort {
					return false
				}
			} else if op == "" || op == "block_ip" {
				if collectorIP == "" || parseIPCandidate(target) != collectorIP {
					return false
				}
			} else {
				return false
			}
		case "crowdsec_ban":
			if collectorIP == "" || parseIPCandidate(target) != collectorIP {
				return false
			}
		case "systemd_action":
			if unitErr != nil || normUnitIdent(target) != normUnitIdent(collectorUnit) {
				return false
			}
		case "docker_action":
			if collectorCtr == "" || !strings.EqualFold(strings.TrimSpace(target), strings.TrimSpace(collectorCtr)) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
