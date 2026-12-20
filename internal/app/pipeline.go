package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultTriageWorkers = 2
	defaultTriageBufSize = 32
)

// ShouldSuppressInDeployPhase reports whether a signal should be muted while
// inside a deploy/settling window. Critical, compromise, canary, and tamper
// signals are never suppressed.
func ShouldSuppressInDeployPhase(phase core.DeployPhase, sig core.Signal) bool {
	if phase == core.DeployNormal {
		return false
	}
	if sig.ForceImmediate || sig.Severity == core.SeverityCritical {
		return false
	}
	src := strings.ToLower(sig.Source)
	fp := strings.ToLower(sig.Fingerprint)
	title := strings.ToLower(sig.Title)
	for _, needle := range []string{"canary", "tamper", "compromise", "log_truncat", "identity"} {
		if strings.Contains(src, needle) || strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return false
		}
	}
	return true
}

// triagePool bounds concurrent AI incident triage and deduplicates in-flight fingerprints.
type triagePool struct {
	workers  int
	ch       chan *core.Incident
	mu       sync.Mutex
	inFlight map[string]struct{}
	wg       sync.WaitGroup
}

func newTriagePool(workers, bufSize int) *triagePool {
	if workers <= 0 {
		workers = defaultTriageWorkers
	}
	if bufSize <= 0 {
		bufSize = defaultTriageBufSize
	}
	return &triagePool{
		workers:  workers,
		ch:       make(chan *core.Incident, bufSize),
		inFlight: make(map[string]struct{}),
	}
}

func (p *triagePool) start(ctx context.Context, fn func(context.Context, *core.Incident)) {
	for w := 0; w < p.workers; w++ {
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case inc, ok := <-p.ch:
					if !ok {
						return
					}
					fn(ctx, inc)
					if inc.Fingerprint != "" {
						p.mu.Lock()
						delete(p.inFlight, inc.Fingerprint)
						p.mu.Unlock()
					}
				}
			}
		}()
	}
}

func (p *triagePool) enqueue(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if inc.Fingerprint != "" {
		p.mu.Lock()
		if _, busy := p.inFlight[inc.Fingerprint]; busy {
			p.mu.Unlock()
			return false
		}
		p.inFlight[inc.Fingerprint] = struct{}{}
		p.mu.Unlock()
	}
	select {
	case p.ch <- inc:
		return true
	default:
		if inc.Fingerprint != "" {
			p.mu.Lock()
			delete(p.inFlight, inc.Fingerprint)
			p.mu.Unlock()
		}
		slog.Warn("triage queue full; dropping incident triage", "incident", inc.ID, "source", inc.Source)
		return false
	}
}

func (p *triagePool) wait() {
	p.wg.Wait()
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	tCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	a.cfgMu.RLock()
	hasKey := strings.TrimSpace(a.cfg.Provider.APIKey) != ""
	a.cfgMu.RUnlock()

	if hasKey && !a.engine.IsPaused() {
		if triaged, err := a.engine.TriageIncident(tCtx, inc); err == nil && triaged != nil {
			inc = triaged
		} else if err != nil && !errors.Is(err, agent.ErrPaused) {
			slog.Warn("agent triage failed", "incident", inc.ID, "err", err)
		}
	}
	a.notifierFn(tCtx, inc)
}

const defaultSignedEventBufSize = 1024

type signalIncidentUpserter interface {
	UpsertSignalIncident(ctx context.Context, inc *core.Incident) (*core.Incident, bool, error)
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
		for _, k := range []string{"ip", "remote_ip", "src_ip", "attacker_ip"} {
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

// ingestSignal persists signals as incidents and dispatches eligible items to the bounded triage pool.
func (a *App) ingestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) {
	if checkLocalDeploy && ShouldSuppressInDeployPhase(a.sub.Services.Phase(), sig) {
		return
	}
	if !checkLocalDeploy && isSignalTrusted(sCtx, a.sub.Store, sig) {
		return
	}
	if sig.Source == "vulns" && a.sub.Store != nil && a.sub.Vulns != nil && (sig.NodeID == "" || sig.NodeID == a.localNodeName()) {
		for _, f := range a.sub.Vulns.LatestVulns() {
			fc := f
			if err := a.sub.Store.UpsertVuln(sCtx, &fc); err != nil {
				slog.Warn("upsert vuln failed", "vuln", fc.ID, "cve", fc.CVE, "err", err)
			}
		}
	}
	inc, isNew := upsertSignalIncident(sCtx, a.sub.Store, a.sub.Redactor, sig)
	if inc == nil {
		return
	}
	if a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         time.Now().UTC(),
		})
	}
	if !isNew && !sig.ForceImmediate {
		return
	}
	if sig.Severity == core.SeverityInfo {
		return
	}
	a.triage.enqueue(inc)
}

func upsertSignalIncident(ctx context.Context, st core.Store, red *policy.Redactor, sig core.Signal) (*core.Incident, bool) {
	if st == nil {
		return nil, false
	}
	now := time.Now().UTC()
	if !sig.TS.IsZero() {
		now = sig.TS.UTC()
	}

	rawBytes, _ := json.MarshalIndent(sig.RawData, "", "  ")
	evidence := string(rawBytes)
	if red != nil {
		evidence, _ = red.Redact(evidence)
	}

	inc := &core.Incident{
		ID:          newIncidentID(),
		NodeID:      sig.NodeID,
		Source:      sig.Source,
		Title:       sig.Title,
		Severity:    sig.Severity,
		Evidence:    evidence,
		Status:      core.IncidentStatusOpen,
		Fingerprint: sig.Fingerprint,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if upserter, ok := st.(signalIncidentUpserter); ok {
		saved, isNew, err := upserter.UpsertSignalIncident(ctx, inc)
		if err != nil {
			slog.Warn("upsert signal incident failed", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
			return nil, false
		}
		return saved, isNew
	}

	if sig.Fingerprint != "" {
		if existing, err := st.GetIncidentByFingerprint(ctx, sig.NodeID, sig.Fingerprint); err == nil && existing != nil {
			if existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving {
				existing.Evidence = evidence
				existing.UpdatedAt = now
				if sig.Severity == core.SeverityCritical {
					existing.Severity = core.SeverityCritical
				}
				if err := st.SaveIncident(ctx, existing); err != nil {
					slog.Warn("update existing incident failed", "incident", existing.ID, "err", err)
					return nil, false
				}
				return existing, false
			}
		}
	}

	if err := st.SaveIncident(ctx, inc); err != nil {
		slog.Warn("save incident failed", "err", err)
		return nil, false
	}
	return inc, true
}

// signedEventBus wraps the shared UI EventBus for hub.Server so remote signal
// signed_events are delivered on a dedicated non-lossy channel rather than
// contending with noisy UI/SSE traffic on the lossy EventBus.
type signedEventBus struct {
	core.EventBus
	ctx context.Context
	ch  chan core.SignedEvent
}

func newSignedEventBus(ctx context.Context, inner core.EventBus, ch chan core.SignedEvent) *signedEventBus {
	return &signedEventBus{
		EventBus: inner,
		ctx:      ctx,
		ch:       ch,
	}
}

func (b *signedEventBus) Publish(ev core.BusEvent) {
	if ev.Type == "signed_event" && b.ch != nil {
		if sev, ok := extractSignedEvent(ev.Payload); ok && isRemoteSignalEvent(sev) {
			select {
			case b.ch <- sev:
			case <-b.ctx.Done():
			}
		}
	}
	if b.EventBus != nil {
		b.EventBus.Publish(ev)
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
	if sig.Source == "" {
		sig.Source = strings.TrimPrefix(ev.EventType, "signal:")
	}
	if sig.Severity == "" {
		sig.Severity = core.SeverityWarn
	}
	if sig.TS.IsZero() {
		sig.TS = ev.TS
	}
	if sig.Title == "" {
		sig.Title = fmt.Sprintf("Remote event %s (seq=%d)", ev.EventType, ev.Seq)
	}
	ingest(ctx, sig, false)
}

func signedEventQueueLoop(ctx context.Context, ch <-chan core.SignedEvent, ingest func(context.Context, core.Signal, bool)) {
	if ch == nil {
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
			processSignedEvent(ctx, ev, ingest)
		}
	}
}

func signedEventLoop(ctx context.Context, eventBus core.EventBus, ingest func(context.Context, core.Signal, bool)) {
	if eventBus == nil {
		return
	}
	ch, unsub := eventBus.Subscribe(128)
	defer unsub()
	for {
		select {
		case <-ctx.Done():
			return
		case busEv, ok := <-ch:
			if !ok {
				return
			}
			if busEv.Type != "signed_event" {
				continue
			}
			ev, ok := extractSignedEvent(busEv.Payload)
			if !ok {
				continue
			}
			processSignedEvent(ctx, ev, ingest)
		}
	}
}

func persistMetricsLoop(ctx context.Context, col *collector.SurvivalCollector, st core.Store) {
	if col == nil || st == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m := col.Latest()
			if !m.Timestamp.IsZero() {
				_ = st.SaveMetrics(ctx, &m)
			}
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
