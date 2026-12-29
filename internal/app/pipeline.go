package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

type vulnReconciler interface {
	ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error)
}

type incidentLifecycleStore interface {
	ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error)
}

type vulnGenerationProvider interface {
	Generation() uint64
}

type vulnScanCompletenessProvider interface {
	LastScanComplete() bool
}

func severityLevel(s core.Severity) int {
	switch s {
	case core.SeverityInfo:
		return 1
	case core.SeverityWarn:
		return 2
	case core.SeverityHigh:
		return 3
	case core.SeverityCritical:
		return 4
	default:
		return 0
	}
}

// ShouldSuppressInDeployPhase reports whether a signal should be muted while
// inside a deploy/settling window. Critical, compromise, canary, tamper, and
// persistence signals are never suppressed.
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
	for _, needle := range []string{"canary", "tamper", "compromise", "log_truncat", "log_integrity", "identity", "persistence"} {
		if strings.Contains(src, needle) || strings.Contains(fp, needle) || strings.Contains(title, needle) {
			return false
		}
	}
	return true
}

func (a *App) activeEngine() core.AgentEngine {
	if a.routedEngine != nil {
		return a.routedEngine
	}
	if a.engine != nil {
		return a.engine
	}
	return nil
}

// isKeylessLocalLLM reports whether preset or baseURL targets a local OpenAI-compatible
// inference server (Ollama, vLLM, LM Studio, or loopback base_url) that runs without an API key.
func isKeylessLocalLLM(preset, baseURL string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "ollama", "vllm", "lmstudio", "local":
		return true
	}
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.Trim(strings.ToLower(strings.TrimSpace(u.Hostname())), "[]")
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func isLLMProviderConfigured(cfg config.ProviderConfig) bool {
	if strings.TrimSpace(cfg.APIKey) != "" {
		return true
	}
	return isKeylessLocalLLM(cfg.Preset, cfg.BaseURL)
}

func (a *App) dailyBudgetUSD() float64 {
	if a == nil {
		return 0
	}
	a.cfgMu.RLock()
	var b float64
	if a.cfg != nil {
		b = a.cfg.Provider.DailyBudgetUSD
	}
	a.cfgMu.RUnlock()
	return b
}

func (a *App) hasLLMKey() bool {
	a.cfgMu.RLock()
	configured := a.cfg != nil && isLLMProviderConfigured(a.cfg.Provider)
	a.cfgMu.RUnlock()
	return configured
}

func (a *App) isPaused() bool {
	if a == nil {
		return false
	}
	if eng := a.activeEngine(); eng != nil {
		return eng.IsPaused()
	}
	return false
}

// AnalyzeIncident delegates on-demand read-only LLM triage and remediation
// planning on an open incident to IncidentService.
func (a *App) AnalyzeIncident(ctx context.Context, incidentID string) (*core.Incident, error) {
	if a == nil {
		return nil, errors.New("incident store unavailable")
	}
	return a.incidents().AnalyzeIncident(ctx, incidentID)
}

func saveIncidentTriage(ctx context.Context, st core.Store, inc *core.Incident) error {
	if st == nil || inc == nil {
		return nil
	}
	if atomicStore, ok := st.(core.IncidentAtomicStore); ok {
		return atomicStore.SaveTriageResult(ctx, *inc)
	}
	return st.SaveIncident(ctx, inc)
}

func (a *App) triageIncident(ctx context.Context, inc *core.Incident) {
	if a == nil {
		return
	}
	a.incidents().TriageIncident(ctx, inc)
}

// ingestSignal persists signals as incidents and dispatches eligible items to the bounded triage pool.
func (a *App) ingestSignal(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) bool {
	if a == nil {
		return false
	}
	return a.incidents().IngestSignal(sCtx, sig, checkLocalDeploy)
}

func (a *App) triageDeterministic(ctx context.Context, inc *core.Incident) {
	if a == nil {
		return
	}
	a.incidents().TriageDeterministic(ctx, inc)
}

// enqueueRemoteMaydayForTriage delegates incoming remote MAYDAY triage queueing to IncidentService.
func (a *App) enqueueRemoteMaydayForTriage(ctx context.Context, nodeID string, inc *core.Incident) {
	if a == nil {
		return
	}
	a.incidents().EnqueueRemoteMayday(ctx, nodeID, inc)
}

func upsertSignalIncident(ctx context.Context, st core.Store, red *policy.Redactor, sig core.Signal) (*core.Incident, bool) {
	if st == nil {
		return nil, false
	}
	// Always stamp incidents.created_at / updated_at with Hub clock and clamp
	// any future remote sig.TS so compromised nodes cannot poison time windows.
	now := time.Now().UTC()
	if !sig.TS.IsZero() && sig.TS.UTC().After(now) {
		sig.TS = now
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

	saved, isNew, err := st.UpsertSignalIncident(ctx, inc)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			slog.Debug("upsert signal incident canceled during shutdown", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		} else {
			slog.Warn("upsert signal incident failed", "node", sig.NodeID, "fingerprint", sig.Fingerprint, "err", err)
		}
		return nil, false
	}
	return saved, isNew
}
