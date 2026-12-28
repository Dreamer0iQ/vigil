package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
)

const (
	defaultVulnAssessMinInterval  = 6 * time.Hour
	defaultVulnAssessFailBackoff  = 15 * time.Minute
	defaultVulnUrgentRemoteLimit  = 2
	defaultVulnUrgentRemoteWindow = 6 * time.Hour
	defaultVulnUrgentRemoteMinGap = 15 * time.Minute
	defaultOwnerSSHRemoteLimit    = 5
	defaultOwnerSSHRemoteWindow   = 10 * time.Minute
)

const defaultSignedEventBufSize = 2048

func upsertVulns(ctx context.Context, st core.Store, findings []core.VulnFinding) error {
	if st == nil || len(findings) == 0 {
		return nil
	}
	return st.UpsertVulnsBatch(ctx, findings)
}

func syncLocalNodeVulns(ctx context.Context, st core.Store, nodeID string, findings []core.VulnFinding, complete bool) error {
	if st == nil {
		return nil
	}
	nodeID = strings.TrimSpace(nodeID)
	if syncStore, ok := st.(core.VulnSyncStore); ok && nodeID != "" {
		_, err := syncStore.SyncNodeVulns(ctx, nodeID, findings, complete)
		return err
	}
	if err := upsertVulns(ctx, st, findings); err != nil {
		return err
	}
	if complete {
		return reconcileNodeVulns(ctx, st, nodeID, findings)
	}
	return nil
}

func reconcileNodeVulns(ctx context.Context, st core.Store, nodeID string, findings []core.VulnFinding) error {
	if st == nil || strings.TrimSpace(nodeID) == "" || len(findings) == 0 {
		return nil
	}
	reconciler, ok := st.(vulnReconciler)
	if !ok {
		return nil
	}
	activeIDs := make([]string, 0, len(findings))
	for _, f := range findings {
		if f.ID != "" {
			activeIDs = append(activeIDs, f.ID)
		}
	}
	if len(activeIDs) == 0 {
		return nil
	}
	_, err := reconciler.ReconcileNodeVulns(ctx, nodeID, activeIDs)
	return err
}

// signedEventBus wraps the shared UI EventBus for hub.Server so remote signal
// signed_events are routed to a dedicated buffered channel without ever blocking
// hub WS read loops when storage slows down (honoring core.EventBus contract).
type signedEventBus struct {
	core.EventBus
	ch      chan core.SignedEvent
	dropped atomic.Uint64
}

func newSignedEventBus(inner core.EventBus, ch chan core.SignedEvent) *signedEventBus {
	return &signedEventBus{
		EventBus: inner,
		ch:       ch,
	}
}

func (b *signedEventBus) Dropped() uint64 {
	return b.dropped.Load()
}

func (b *signedEventBus) Publish(ev core.BusEvent) {
	if ev.Type == "signed_event" && b.ch != nil {
		if sev, ok := extractSignedEvent(ev.Payload); ok && isRoutableRemoteEvent(sev) {
			select {
			case b.ch <- sev:
			default:
				n := b.dropped.Add(1)
				if n == 1 || n%100 == 0 {
					slog.Warn("signed event queue full; dropping remote signal to keep hub WS non-blocking",
						"node", sev.NodeID, "seq", sev.Seq, "event_type", sev.EventType, "dropped", n)
				}
			}
		}
	}
	if b.EventBus != nil {
		b.EventBus.Publish(ev)
	}
}

func extractBusIncident(payload any) (core.Incident, bool) {
	switch p := payload.(type) {
	case core.Incident:
		return p, true
	case *core.Incident:
		if p == nil {
			return core.Incident{}, false
		}
		return *p, true
	default:
		return core.Incident{}, false
	}
}

func extractSignedEvent(payload any) (core.SignedEvent, bool) {
	switch p := payload.(type) {
	case core.SignedEvent:
		return p, true
	case *core.SignedEvent:
		if p == nil {
			return core.SignedEvent{}, false
		}
		return *p, true
	default:
		return core.SignedEvent{}, false
	}
}

func isRemoteSignalEvent(ev core.SignedEvent) bool {
	if strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY") {
		// hub.Server already emits a critical incident and triggers OnMayday.
		return false
	}
	return strings.HasPrefix(ev.EventType, "signal:")
}

func isRoutableRemoteEvent(ev core.SignedEvent) bool {
	return isRemoteSignalEvent(ev) || ev.EventType == "owner_ssh_login"
}

func isReservedHubFingerprint(fp string) bool {
	lower := strings.ToLower(strings.TrimSpace(fp))
	if lower == "" {
		return false
	}
	for _, prefix := range []string{
		"heartbeat_timeout:",
		"log_tampering:",
		"binary_sha256:",
		"binary_sha256_changed:",
		"node_identity_tampered:",
		"mayday:",
		"hub:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func sanitizeRemoteSignalSource(src, eventType string) string {
	s := strings.TrimSpace(src)
	if s == "" || strings.EqualFold(s, "hub") {
		s = strings.TrimSpace(strings.TrimPrefix(eventType, "signal:"))
	}
	if s == "" || strings.EqualFold(s, "hub") {
		return "remote_signal"
	}
	return s
}

func processSignedEvent(ctx context.Context, ev core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	if !isRemoteSignalEvent(ev) {
		return
	}
	var sig core.Signal
	if err := json.Unmarshal([]byte(ev.PayloadJSON), &sig); err != nil {
		slog.Debug("unmarshal remote signed signal failed", "node", ev.NodeID, "seq", ev.Seq, "err", err)
		return
	}
	sig.NodeID = ev.NodeID
	sig.Source = sanitizeRemoteSignalSource(sig.Source, ev.EventType)
	if isReservedHubFingerprint(sig.Fingerprint) {
		slog.Warn("remote signed signal attempted reserved hub fingerprint; isolating under remote namespace",
			"node", ev.NodeID, "seq", ev.Seq, "fingerprint", sig.Fingerprint)
		sig.Fingerprint = "remote:" + ev.NodeID + ":" + strings.TrimSpace(sig.Fingerprint)
	}
	if sig.Severity == "" {
		sig.Severity = core.SeverityWarn
	}
	now := time.Now().UTC()
	if sig.TS.IsZero() {
		sig.TS = ev.TS
	}
	if sig.TS.UTC().After(now) {
		sig.TS = now
	}
	if sig.Title == "" {
		sig.Title = fmt.Sprintf("Remote event %s (seq=%d)", ev.EventType, ev.Seq)
	}
	ingest(ctx, sig, false)
}

func (a *App) allowRemoteOwnerSSHAlert(nodeID, ip string, now time.Time) bool {
	if a == nil {
		return true
	}
	nodeID = strings.TrimSpace(nodeID)
	ip = strings.TrimSpace(ip)
	if nodeID == "" || ip == "" {
		return false
	}
	a.ownerSSHAlertMu.Lock()
	defer a.ownerSSHAlertMu.Unlock()

	if a.ownerSSHAlertsByNode == nil {
		a.ownerSSHAlertsByNode = make(map[string][]time.Time)
	}
	if a.ownerSSHRecentByKey == nil {
		a.ownerSSHRecentByKey = make(map[string]time.Time)
	}
	cutoff := now.Add(-defaultOwnerSSHRemoteWindow)
	if len(a.ownerSSHRecentByKey) >= 2048 {
		for k, ts := range a.ownerSSHRecentByKey {
			if ts.Before(cutoff) {
				delete(a.ownerSSHRecentByKey, k)
			}
		}
	}
	if len(a.ownerSSHAlertsByNode) >= maxPerIPDDOSRateNodes {
		for k, list := range a.ownerSSHAlertsByNode {
			pruned := pruneTimestamps(list, cutoff)
			if len(pruned) == 0 {
				delete(a.ownerSSHAlertsByNode, k)
			} else {
				a.ownerSSHAlertsByNode[k] = pruned
			}
		}
	}

	dedupKey := nodeID + "\x00" + ip
	if ts, ok := a.ownerSSHRecentByKey[dedupKey]; ok && !ts.Before(cutoff) {
		return false
	}
	hist := pruneTimestamps(a.ownerSSHAlertsByNode[nodeID], cutoff)
	if len(hist) >= defaultOwnerSSHRemoteLimit {
		a.ownerSSHAlertsByNode[nodeID] = hist
		return false
	}
	a.ownerSSHAlertsByNode[nodeID] = append(hist, now)
	a.ownerSSHRecentByKey[dedupKey] = now
	return true
}

func (a *App) handleSignedEvent(ctx context.Context, ev core.SignedEvent) {
	if ev.EventType == "owner_ssh_login" {
		var payload struct {
			IP          string `json:"ip"`
			User        string `json:"user"`
			Fingerprint string `json:"fingerprint"`
			Line        string `json:"line"`
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
			slog.Debug("unmarshal remote owner_ssh_login failed", "node", ev.NodeID, "seq", ev.Seq, "err", err)
			return
		}
		user := strings.TrimSpace(payload.User)
		fp := strings.TrimSpace(payload.Fingerprint)
		if user == "" || fp == "" {
			parsedUser, parsedFP := parseOwnerSSHLine(payload.Line)
			if user == "" {
				user = parsedUser
			}
			if fp == "" {
				fp = parsedFP
			}
		}
		rawIP := strings.Trim(strings.TrimSpace(payload.IP), "[]")
		addr, err := netip.ParseAddr(rawIP)
		if err != nil || !addr.IsValid() {
			slog.Warn("ignored remote owner_ssh_login with invalid IP", "node", ev.NodeID, "ip", payload.IP)
			return
		}
		addr = addr.Unmap().WithZone("")
		if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			slog.Warn("ignored remote owner_ssh_login with non-routable IP", "node", ev.NodeID, "ip", addr.String())
			return
		}
		ip := addr.String()
		if !a.allowRemoteOwnerSSHAlert(ev.NodeID, ip, time.Now().UTC()) {
			slog.Warn("rate-limited remote owner_ssh_login alert", "node", ev.NodeID, "ip", ip)
			return
		}
		if a.lazyNotif != nil {
			nCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := a.lazyNotif.notifyOwnerSSHLogin(nCtx, ev.NodeID, user, ip, fp); err != nil {
				slog.Warn("telegram remote owner SSH notify failed", "node", ev.NodeID, "err", err)
			}
			cancel()
		}
		return
	}
	processSignedEvent(ctx, ev, func(c context.Context, s core.Signal, check bool) {
		a.ingestSignal(c, s, check)
	})
}

func signedEventQueueLoopWithHandler(ctx context.Context, ch <-chan core.SignedEvent, handle func(context.Context, core.SignedEvent)) {
	if ch == nil || handle == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			handle(ctx, ev)
		}
	}
}

func signedEventQueueLoop(ctx context.Context, ch <-chan core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	signedEventQueueLoopWithHandler(ctx, ch, func(c context.Context, ev core.SignedEvent) {
		processSignedEvent(c, ev, ingest)
	})
}

func persistMetricsLoopWithRecovery(ctx context.Context, col *collector.SurvivalCollector, st core.Store, nodeID string, bus core.EventBus, mgr *collector.Manager) {
	if col == nil || st == nil {
		return
	}
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m := col.Latest()
			if !m.Timestamp.IsZero() {
				_ = st.SaveMetrics(ctx, &m)
				targetNode := firstNonEmpty(strings.TrimSpace(m.NodeID), strings.TrimSpace(nodeID))
				if targetNode != "" {
					rCtx, rCancel := context.WithTimeout(ctx, 10*time.Second)
					reconcileRecoveredSurvival(rCtx, st, bus, mgr, targetNode, m)
					rCancel()
				}
			}
		}
	}
}

// collectNodeSnapshot assembles a point-in-time NodeSnapshot (services, listening
// ports, and scheduled cron/timer entries) from the local collectors.
func collectNodeSnapshot(ctx context.Context, nodeID string, sub *Subsystems) *core.NodeSnapshot {
	id := strings.TrimSpace(nodeID)
	if id == "" {
		id = "local"
	}
	snap := &core.NodeSnapshot{
		NodeID:      id,
		CollectedAt: time.Now().UTC(),
	}
	if sub == nil {
		return snap
	}
	if sub.Services != nil {
		snap.Services = sub.Services.LatestServices()
	}
	if sub.Exposure != nil {
		snap.Ports = sub.Exposure.LatestPorts()
	}
	if sub.Cron != nil {
		snap.CronJobs = sub.Cron.Snapshot(ctx)
	}
	return snap
}

// persistLocalSnapshotLoop runs on solo and hub roles to persist the local node's
// latest NodeSnapshot (services, ports, and cron jobs) so fleet APIs such as
// GET /api/cron see both local and remote nodes uniformly via Store.ListLatestNodeSnapshots.
func persistLocalSnapshotLoop(ctx context.Context, nodeID string, sub *Subsystems, initialDelay, interval time.Duration) {
	if sub == nil || sub.Store == nil {
		return
	}
	if initialDelay <= 0 {
		initialDelay = 5 * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}

	saveOnce := func() {
		sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		snap := collectNodeSnapshot(sCtx, nodeID, sub)
		if err := sub.Store.SaveNodeSnapshot(sCtx, snap); err != nil && !errors.Is(err, context.Canceled) {
			slog.Warn("local node snapshot save failed", "node", snap.NodeID, "err", err)
		}
		if len(snap.Services) > 0 {
			reconcileRecoveredServices(sCtx, sub.Store, sub.Bus, sub.Manager, snap.NodeID, snap.Services)
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		saveOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			saveOnce()
		}
	}
}

func parseOwnerSSHLine(line string) (user, fingerprint string) {
	fields := strings.Fields(line)
	for i := 0; i < len(fields); i++ {
		if fields[i] == "for" && i+1 < len(fields) && user == "" {
			if fields[i+1] == "invalid" && i+3 < len(fields) && fields[i+2] == "user" {
				user = fields[i+3]
			} else {
				user = fields[i+1]
			}
		}
		if strings.HasPrefix(fields[i], "SHA256:") && fingerprint == "" {
			fingerprint = fields[i]
		}
	}
	if user == "" {
		user = "unknown"
	}
	return user, fingerprint
}

// telemetrySender abstracts NodeClient.SendTelemetry for periodic remote node
// telemetry push (services/ports snapshot, survival metrics, and vulnerability findings).
type telemetrySender interface {
	SendTelemetry(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) error
}

// telemetryVulnCompleteSender is an optional extension implemented by *hub.NodeClient
// allowing explicit propagation of VulnsCollector.LastScanComplete() to the Hub.
type telemetryVulnCompleteSender interface {
	SendTelemetryWithVulnComplete(ctx context.Context, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding, vulnsComplete bool) error
}

// qualifyingVulnsForAssess filters open vulnerability findings that warrant AI assessment
// (CISA KEV, high/critical CVSS >= 7.0, or network-exposed services).
func qualifyingVulnsForAssess(findings []core.VulnFinding) []core.VulnFinding {
	var out []core.VulnFinding
	for _, f := range findings {
		if f.Status != "" && f.Status != core.VulnStatusOpen {
			continue
		}
		if f.KEV || f.CVSS >= 7.0 || f.Exposed {
			out = append(out, f)
		}
	}
	return out
}

func vulnCVSSBucket(cvss float64) string {
	switch {
	case cvss >= 9.0:
		return "crit"
	case cvss >= 7.0:
		return "high"
	case cvss >= 4.0:
		return "med"
	default:
		return "low"
	}
}

func vulnAssessKey(f core.VulnFinding) string {
	return fmt.Sprintf("%s|%s|%t|%t|%s", f.CVE, f.Pkg, f.KEV, f.Exposed, vulnCVSSBucket(f.CVSS))
}

func buildDeterministicVulnIncident(nodeID string, vulns []core.VulnFinding, reason string) *core.Incident {
	now := time.Now().UTC()
	hasKEV := false
	hasCritExposed := false
	pkgSet := make(map[string]struct{})
	cveSet := make(map[string]struct{})
	svcSet := make(map[string]struct{})
	for _, v := range vulns {
		if v.KEV {
			hasKEV = true
		}
		if v.Exposed && v.CVSS >= 9.0 {
			hasCritExposed = true
		}
		if pkg := strings.ToLower(strings.TrimSpace(v.Pkg)); pkg != "" {
			pkgSet[pkg] = struct{}{}
		}
		if cve := strings.ToUpper(strings.TrimSpace(v.CVE)); cve != "" {
			cveSet[cve] = struct{}{}
		}
		if svc := strings.TrimSpace(v.Service); svc != "" {
			svcSet[svc] = struct{}{}
		}
	}
	sortedKeys := func(m map[string]struct{}) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	sev := core.SeverityHigh
	risk := "medium"
	recAction := core.ActionManual
	if hasKEV || hasCritExposed {
		sev = core.SeverityCritical
		risk = "high"
		if len(svcSet) > 0 {
			recAction = core.ActionDisableService
		}
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "LLM unavailable"
	}
	evidence := mustMarshalJSON(map[string]any{
		"total_findings": len(vulns),
		"packages":       sortedKeys(pkgSet),
		"cves":           sortedKeys(cveSet),
		"services":       sortedKeys(svcSet),
	})
	return &core.Incident{
		ID:                newIncidentID(),
		NodeID:            nodeID,
		Source:            "vuln_scan",
		Title:             fmt.Sprintf("Vulnerability Assessment (%d findings)", len(vulns)),
		Severity:          sev,
		Verdict:           core.VerdictVulnRisk,
		Summary:           fmt.Sprintf("[tier-0 fallback: %s] %d vulnerability findings require review (kev=%v, exposed_critical=%v).", reason, len(vulns), hasKEV, hasCritExposed),
		Evidence:          evidence,
		CanResolve:        false,
		RecommendedAction: recAction,
		RiskLevel:         risk,
		Status:            core.IncidentStatusOpen,
		Fingerprint:       "vuln:" + nodeID + ":assessment",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
}

func (a *App) persistAndNotifyDeterministicVulnFallback(ctx context.Context, nodeID string, vulns []core.VulnFinding, reason string) *core.Incident {
	inc := buildDeterministicVulnIncident(nodeID, vulns, reason)
	if a.sub != nil && a.sub.Store != nil {
		sCtx, sCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		existingActive := false
		if existing, err := a.sub.Store.GetIncidentByFingerprint(sCtx, nodeID, inc.Fingerprint); err == nil && existing != nil &&
			(existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving) {
			inc.ID = existing.ID
			inc.CreatedAt = existing.CreatedAt
			inc.TGMessageID = existing.TGMessageID
			existingActive = true
		}
		var saveErr error
		if existingActive {
			saveErr = saveIncidentTriage(sCtx, a.sub.Store, inc)
		} else {
			saveErr = a.sub.Store.SaveIncident(sCtx, inc)
		}
		if saveErr != nil {
			slog.Warn("save tier-0 vuln assessment fallback failed", "node", nodeID, "incident", inc.ID, "err", saveErr)
		}
		if resolver, ok := a.sub.Store.(incidentLifecycleStore); ok {
			_, _ = resolver.ResolveIncidentsByFingerprint(sCtx, nodeID, "vuln:"+nodeID+":summary:")
		}
		sCancel()
	}
	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
	if a.notifierFn != nil {
		nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer nCancel()
		a.notifierFn(nCtx, inc)
	}
	return inc
}

// maybeAssessVulns dispatches an asynchronous AssessVulns run when findings include
// new high/critical/KEV/exposed vulnerabilities (or CVSS tier upgrades). When the LLM
// engine is paused, unconfigured, or fails (HTTP 429/500/400/timeout), it runs a
// KEV/reachability-aware deterministic fallback, persists, and notifies so Critical KEVs
// are never silently swallowed. Already-assessed subsets are suppressed, per-node runs
// are serialized via inFlight, failures enforce a 15m backoff before LLM retry, and
// non-urgent new findings respect a minimum interval (default 6h) while new KEV or
// CVSS>=9.0 findings bypass the cooldown immediately.
func (a *App) maybeAssessVulns(ctx context.Context, nodeID string, findings []core.VulnFinding) bool {
	qualifying := qualifyingVulnsForAssess(findings)
	if len(qualifying) == 0 {
		return false
	}
	eng := a.activeEngine()
	useDeterministicOnly := eng == nil || eng.IsPaused() || !a.hasLLMKey()
	fallbackReason := "LLM unconfigured"
	if eng != nil && eng.IsPaused() {
		fallbackReason = "agent paused"
	}

	if nodeID == "" {
		nodeID = a.localNodeName()
	}

	nowFn := func() time.Time {
		if a.vulnAssessNow != nil {
			return a.vulnAssessNow().UTC()
		}
		return time.Now().UTC()
	}

	a.vulnAssessMu.Lock()
	if a.vulnAssessState == nil {
		a.vulnAssessState = make(map[string]*vulnAssessNodeState)
	}
	now := nowFn()
	minInterval := a.vulnAssessMinInterval
	if minInterval <= 0 {
		minInterval = defaultVulnAssessMinInterval
	}
	failBackoff := a.vulnAssessFailBackoff
	if failBackoff <= 0 {
		failBackoff = defaultVulnAssessFailBackoff
	}

	st := a.vulnAssessState[nodeID]
	if st != nil {
		if st.inFlight {
			a.vulnAssessMu.Unlock()
			return true
		}
		if !useDeterministicOnly && !st.failedUntil.IsZero() && now.Before(st.failedUntil) {
			a.vulnAssessMu.Unlock()
			return true
		}
	}

	hasNew := false
	hasUrgentNew := false
	for _, f := range qualifying {
		key := vulnAssessKey(f)
		if st == nil || len(st.seenKeys) == 0 {
			hasNew = true
			if f.KEV || f.CVSS >= 9.0 {
				hasUrgentNew = true
			}
			continue
		}
		if _, seen := st.seenKeys[key]; !seen {
			hasNew = true
			if f.KEV || f.CVSS >= 9.0 {
				hasUrgentNew = true
			}
		}
	}
	if st != nil && len(st.seenKeys) > 0 {
		if !hasNew {
			a.vulnAssessMu.Unlock()
			return true
		}
		if !hasUrgentNew && minInterval > 0 && !st.lastAssessed.IsZero() && now.Sub(st.lastAssessed) < minInterval {
			a.vulnAssessMu.Unlock()
			return true
		}
	}

	if !hasUrgentNew && !useDeterministicOnly && a.aiMode() == core.AIModeEco {
		useDeterministicOnly = true
		fallbackReason = "eco mode (non-KEV/CVSS<9)"
	}

	if hasUrgentNew && !useDeterministicOnly && a.isRemoteNode(nodeID) {
		if a.triage != nil && a.triage.remoteNodeSpendExceeded(nodeID, a.dailyBudgetUSD()) {
			useDeterministicOnly = true
			fallbackReason = "remote node daily LLM USD cap reached"
			slog.Warn("remote node daily LLM USD cap reached; falling back to Tier-0 deterministic assessment",
				"node", nodeID)
		} else {
			uLimit := a.vulnUrgentLLMLimit
			if uLimit <= 0 {
				uLimit = defaultVulnUrgentRemoteLimit
			}
			uWin := a.vulnUrgentLLMWindow
			if uWin <= 0 {
				uWin = defaultVulnUrgentRemoteWindow
			}
			uGap := a.vulnUrgentLLMMinGap
			if uGap <= 0 {
				uGap = defaultVulnUrgentRemoteMinGap
			}
			if a.vulnUrgentLLMByNode == nil {
				a.vulnUrgentLLMByNode = make(map[string][]time.Time)
			}
			hist := pruneTimestamps(a.vulnUrgentLLMByNode[nodeID], now.Add(-uWin))
			inMinGap := len(hist) > 0 && now.Sub(hist[len(hist)-1]) < uGap
			if len(hist) >= uLimit || inMinGap {
				a.vulnUrgentLLMByNode[nodeID] = hist
				useDeterministicOnly = true
				fallbackReason = "remote urgent CVE LLM quota reached"
				slog.Warn("remote urgent CVE LLM quota reached; falling back to Tier-0 deterministic assessment",
					"node", nodeID, "count_in_window", len(hist), "limit", uLimit)
			} else {
				a.vulnUrgentLLMByNode[nodeID] = append(hist, now)
			}
		}
	}

	var prevSeen map[string]struct{}
	var prevLast time.Time
	if st != nil {
		prevLast = st.lastAssessed
		prevSeen = make(map[string]struct{}, len(st.seenKeys))
		for k := range st.seenKeys {
			prevSeen[k] = struct{}{}
		}
	} else {
		st = &vulnAssessNodeState{
			seenKeys: make(map[string]struct{}, len(qualifying)),
		}
		a.vulnAssessState[nodeID] = st
	}
	for _, f := range qualifying {
		st.seenKeys[vulnAssessKey(f)] = struct{}{}
	}
	st.lastAssessed = now
	st.inFlight = true
	a.vulnAssessMu.Unlock()

	copied := make([]core.VulnFinding, len(qualifying))
	copy(copied, qualifying)

	a.vulnAssessWG.Add(1)
	go func() {
		defer a.vulnAssessWG.Done()
		if useDeterministicOnly {
			a.persistAndNotifyDeterministicVulnFallback(ctx, nodeID, copied, fallbackReason)
			a.vulnAssessMu.Lock()
			if cur := a.vulnAssessState[nodeID]; cur != nil {
				cur.inFlight = false
			}
			a.vulnAssessMu.Unlock()
			return
		}

		aCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		inc, err := eng.AssessVulns(llm.WithNodeID(aCtx, nodeID), nodeID, copied)
		if err != nil {
			if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
				slog.Debug("vuln assessment canceled during shutdown", "node", nodeID, "count", len(copied), "err", err)
				a.vulnAssessMu.Lock()
				if cur := a.vulnAssessState[nodeID]; cur != nil {
					cur.inFlight = false
					if prevSeen != nil {
						cur.seenKeys = prevSeen
					} else {
						cur.seenKeys = make(map[string]struct{})
					}
					cur.lastAssessed = prevLast
				}
				a.vulnAssessMu.Unlock()
				return
			}
			if errors.Is(err, agent.ErrPaused) {
				slog.Info("vuln assessment paused; running tier-0 deterministic fallback", "node", nodeID, "count", len(copied))
			} else {
				if errors.Is(err, llm.ErrBudgetExceeded) {
					a.notifyLLMLimitOnce(ctx, "budget", err.Error())
				} else if errors.Is(err, llm.ErrCircuitOpen) {
					a.notifyLLMLimitOnce(ctx, "circuit", err.Error())
				} else {
					a.notifyLLMLimitFromRouter(ctx)
				}
				slog.Warn("vuln assessment failed; running tier-0 deterministic fallback", "node", nodeID, "count", len(copied), "err", err)
			}
			// Persist and notify deterministic fallback immediately so Critical KEVs
			// are never silently swallowed during LLM 429/500/400/timeout or pause.
			a.persistAndNotifyDeterministicVulnFallback(ctx, nodeID, copied, err.Error())

			// Restore prior state on transient failure and enforce backoff so timeouts/429s
			// retry LLM assessment after backoff without causing a retry storm.
			a.vulnAssessMu.Lock()
			if cur := a.vulnAssessState[nodeID]; cur != nil {
				cur.inFlight = false
				if !errors.Is(err, agent.ErrPaused) {
					if prevSeen != nil {
						cur.seenKeys = prevSeen
					} else {
						cur.seenKeys = make(map[string]struct{})
					}
					cur.lastAssessed = prevLast
					cur.failedUntil = nowFn().Add(failBackoff)
				}
			}
			a.vulnAssessMu.Unlock()
			return
		}

		a.vulnAssessMu.Lock()
		if cur := a.vulnAssessState[nodeID]; cur != nil {
			cur.inFlight = false
			cur.failedUntil = time.Time{}
		}
		a.vulnAssessMu.Unlock()
		if inc != nil && isTier0BudgetFallback(inc) {
			a.notifyLLMLimitFromRouter(ctx)
		}

		// Auto-close any legacy hashed/summary vuln incidents superseded by this assessment.
		if a.sub != nil && a.sub.Store != nil {
			if resolver, ok := a.sub.Store.(incidentLifecycleStore); ok {
				rCtx, rCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				_, _ = resolver.ResolveIncidentsByFingerprint(rCtx, nodeID, "vuln:"+nodeID+":summary:")
				rCancel()
			}
		}

		if inc != nil && a.notifierFn != nil {
			nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer nCancel()
			a.notifierFn(nCtx, inc)
		}
	}()
	return true
}

// retentionLoop prunes expired metrics, agent steps, LLM usage, closed/muted incidents,
// and expired trust rules after initialDelay on startup and every interval thereafter
// (default 1m / 24h).
func retentionLoop(ctx context.Context, st core.Store, policy core.RetentionPolicy, initialDelay, interval time.Duration) {
	if st == nil {
		return
	}
	if policy.MetricsDays <= 0 && policy.AgentStepsDays <= 0 && policy.LLMUsageDays <= 0 && policy.ResolvedIncidentsDays <= 0 {
		return
	}
	if initialDelay <= 0 {
		initialDelay = time.Minute
	}
	if interval <= 0 {
		interval = 24 * time.Hour
	}

	runOnce := func() {
		rCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		stats, err := st.PruneOldData(rCtx, policy)
		if err != nil {
			slog.Warn("database retention prune failed", "err", err)
			return
		}
		if stats.Total() > 0 {
			slog.Info("database retention prune completed",
				"metrics", stats.Metrics,
				"agent_steps", stats.AgentSteps,
				"llm_usage", stats.LLMUsage,
				"resolved_incidents", stats.ResolvedIncidents,
				"expired_trust_rules", stats.ExpiredTrustRules,
			)
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		runOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

const (
	telemetryVulnsRefreshInterval = 30 * time.Minute
	telemetrySendTimeout          = 10 * time.Second
	telemetryVulnsSendTimeout     = 30 * time.Second
	emptyCompleteVulnDigest       = "empty-complete"
)

func vulnFindingsDigest(vulns []core.VulnFinding) string {
	if len(vulns) == 0 {
		return ""
	}
	keys := make([]string, len(vulns))
	for i, v := range vulns {
		keys[i] = fmt.Sprintf("%s|%s|%s|%s|%t|%s|%t|%t|%.1f|%s",
			v.ID, v.Pkg, v.Version, v.PatchVersion, v.PatchAvailable, v.Status, v.KEV, v.Exposed, v.CVSS, v.Service)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

type vulnSyncTracker struct {
	lastDigest string
	lastSentAt time.Time
	lastGen    uint64
	hasGen     bool
}

func (t *vulnSyncTracker) shouldSkipGeneration(gen uint64, now time.Time) bool {
	return t.hasGen && gen == t.lastGen && now.Sub(t.lastSentAt) < telemetryVulnsRefreshInterval
}

func (t *vulnSyncTracker) selectVulns(vulns []core.VulnFinding, now time.Time) (send []core.VulnFinding, digest string) {
	if len(vulns) == 0 {
		return nil, ""
	}
	digest = vulnFindingsDigest(vulns)
	if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
		return vulns, digest
	}
	return nil, digest
}

func (t *vulnSyncTracker) selectVulnsWithComplete(vulns []core.VulnFinding, complete bool, now time.Time) (send []core.VulnFinding, shouldSend bool, digest string) {
	if len(vulns) == 0 {
		if !complete {
			return nil, false, ""
		}
		digest = emptyCompleteVulnDigest
		if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
			return []core.VulnFinding{}, true, digest
		}
		return nil, false, digest
	}
	suffix := "|partial"
	if complete {
		suffix = "|complete"
	}
	digest = vulnFindingsDigest(vulns) + suffix
	if digest != t.lastDigest || now.Sub(t.lastSentAt) >= telemetryVulnsRefreshInterval {
		return vulns, true, digest
	}
	return nil, false, digest
}

func (t *vulnSyncTracker) markSent(digest string, now time.Time) {
	if digest == "" {
		return
	}
	t.lastDigest = digest
	t.lastSentAt = now
}

func (t *vulnSyncTracker) markSentGeneration(digest string, gen uint64, now time.Time) {
	t.markSent(digest, now)
	if digest != "" {
		t.lastGen = gen
		t.hasGen = true
	}
}

// telemetrySyncLoop runs on RoleNode to periodically push services/ports snapshots,
// survival metrics, and vulnerability findings to the Hub. Unchanged vulnerability
// lists are skipped between 30-minute refresh windows (using VulnsCollector.Generation()
// to avoid copying/hashing large finding slices every tick); failures automatically retry.
// Complete 0-finding scans are explicitly transmitted with vulnsComplete=true so the Hub
// reconciles previously open vulnerabilities to fixed, while partial/failed OSV scans send
// vulnsComplete=false so open vulnerabilities are preserved.
func telemetrySyncLoop(ctx context.Context, nodeID string, sender telemetrySender, sub *Subsystems, initialDelay, interval time.Duration) {
	if sender == nil || sub == nil {
		return
	}
	if initialDelay <= 0 {
		initialDelay = 5 * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}

	var tracker vulnSyncTracker

	pushOnce := func() {
		now := time.Now().UTC()
		snapCtx, snapCancel := context.WithTimeout(ctx, telemetrySendTimeout)
		snap := collectNodeSnapshot(snapCtx, nodeID, sub)
		snapCancel()
		snap.CollectedAt = now
		var metrics *core.SurvivalMetrics
		if sub.Survival != nil {
			if m := sub.Survival.Latest(); !m.Timestamp.IsZero() {
				mc := m
				metrics = &mc
			}
		}
		var (
			sendVulns       []core.VulnFinding
			shouldSendVulns bool
			vulnsComplete   bool
			digest          string
			vulnGen         uint64
			hasGen          bool
		)
		if sub.Vulns != nil {
			if cp, ok := any(sub.Vulns).(vulnScanCompletenessProvider); ok {
				vulnsComplete = cp.LastScanComplete()
			}
			if gp, ok := any(sub.Vulns).(vulnGenerationProvider); ok {
				vulnGen = gp.Generation()
				hasGen = true
				if !tracker.shouldSkipGeneration(vulnGen, now) {
					sendVulns, shouldSendVulns, digest = tracker.selectVulnsWithComplete(sub.Vulns.LatestVulns(), vulnsComplete, now)
				}
			} else {
				sendVulns, shouldSendVulns, digest = tracker.selectVulnsWithComplete(sub.Vulns.LatestVulns(), vulnsComplete, now)
			}
		}

		timeout := telemetrySendTimeout
		if shouldSendVulns && len(sendVulns) > 0 {
			timeout = telemetryVulnsSendTimeout
		}
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var sendErr error
		if cs, ok := sender.(telemetryVulnCompleteSender); ok {
			if shouldSendVulns {
				sendErr = cs.SendTelemetryWithVulnComplete(tCtx, snap, metrics, sendVulns, vulnsComplete)
			} else {
				sendErr = cs.SendTelemetryWithVulnComplete(tCtx, snap, metrics, nil, false)
			}
		} else {
			sendErr = sender.SendTelemetry(tCtx, snap, metrics, sendVulns)
		}
		if sendErr != nil {
			if errors.Is(sendErr, hub.ErrNotConnected) || errors.Is(sendErr, context.Canceled) {
				slog.Debug("node telemetry push deferred (hub disconnected)", "node", nodeID)
			} else {
				slog.Warn("node telemetry push failed", "node", nodeID, "err", sendErr)
			}
			return
		}
		if shouldSendVulns {
			if hasGen {
				tracker.markSentGeneration(digest, vulnGen, now)
			} else {
				tracker.markSent(digest, now)
			}
		}
	}

	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		pushOnce()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pushOnce()
		}
	}
}
