// Package app orchestrates the vigil daemon runtime across solo, hub, and node
// roles, wiring collectors, policy guardrails, PostgreSQL storage, the LLM
// agent loop, Hub/Node transport, Telegram bot, and embedded Web UI.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execd"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/telegram"
	"vigil/internal/updater"
)

// App coordinates runtime state for solo and hub daemon modes.
type App struct {
	cfg          *config.Config
	cfgPath      string
	hubStatePath string
	cfgMu        sync.RWMutex
	cfgUpdateMu  sync.Mutex

	// ExecdSocket optionally routes local privileged action tools (and local
	// confirm_action / undo_action) over a Unix domain socket to vigil-execd.
	ExecdSocket  string
	execdMu      sync.Mutex
	execdClient  execd.ExecdExecutor
	execdReg     core.ToolRegistry
	execdRegBase core.ToolRegistry
	execdRegSock string

	sub          *Subsystems
	intrusion    *collector.IntrusionCollector
	router       *llm.Router
	engine       *agent.Engine
	routedEngine *hubRoutingEngine
	cloudCtrl    core.CloudController

	hubSrv        *hub.Server
	hubHTTP       *http.Server
	hubFP         string
	hubTLSConfig  *tls.Config
	hubTLSCAFP    string
	hubTLSCert    string
	hubTLSKey     string
	signedEventCh chan core.SignedEvent

	tgBot        *telegram.Bot
	alertWebhook *AlertWebhookNotifier
	lazyNotif    *lazyNotifier
	notifierFn   func(ctx context.Context, inc *core.Incident)
	deadmanWired bool

	workMu        sync.RWMutex
	workUntil     time.Time
	nodeWorkUntil map[string]time.Time

	triage        *triagePool
	triageTimeout time.Duration

	vulnAssessMu          sync.Mutex
	vulnAssessState       map[string]*vulnAssessNodeState
	vulnAssessMinInterval time.Duration
	vulnAssessFailBackoff time.Duration
	vulnAssessNow         func() time.Time
	vulnAssessWG          sync.WaitGroup
	vulnUrgentLLMByNode   map[string][]time.Time
	vulnUrgentLLMLimit    int
	vulnUrgentLLMWindow   time.Duration
	vulnUrgentLLMMinGap   time.Duration

	ownerSSHAlertMu      sync.Mutex
	ownerSSHAlertsByNode map[string][]time.Time
	ownerSSHRecentByKey  map[string]time.Time

	autonomyNow func() time.Time

	latestVersionMu sync.RWMutex
	latestVersion   string
	tgTextFn        func(ctx context.Context, text string) error

	llmLimitNotifiedMu sync.Mutex
	llmLimitNotifiedAt map[string]time.Time

	remoteDisp core.HubDispatcher

	// Focused domain services (initialized eagerly in runBrainWithSubsystems
	// and lazily via servicesOnce for unit tests constructing &App{} directly).
	servicesOnce sync.Once
	incidentSvc  *IncidentService
	patchSvc     *PatchService
	nodeSvc      *NodeService
	autonomySvc  *AutonomyService
}

type nodePatchMutexEntry struct {
	mu   sync.Mutex
	refs int
}

func (a *App) initServices() {
	a.nodeSvc = NewNodeService(NodeDeps{
		GetConfig: func() *config.Config {
			a.cfgMu.RLock()
			defer a.cfgMu.RUnlock()
			if a.cfg == nil {
				return nil
			}
			cp := *a.cfg
			return &cp
		},
		Store: func() core.Store {
			if a.sub == nil {
				return nil
			}
			return a.sub.Store
		},
		Subsystems: func() *Subsystems { return a.sub },
		Guard: func() *policy.Guard {
			if a.sub == nil {
				return nil
			}
			return a.sub.Guard
		},
		LocalCloudCtrl: func() core.CloudController { return a.cloudCtrl },
		HubServer:      func() *hub.Server { return a.hubSrv },
		RemoteDisp:     func() core.HubDispatcher { return a.remoteDisp },
		LocalNodeName:  a.localNodeName,
		WorkMu:         &a.workMu,
		WorkUntil:      &a.workUntil,
		NodeWorkUntil:  &a.nodeWorkUntil,
	})

	a.autonomySvc = NewAutonomyService(AutonomyDeps{
		GetConfig: func() *config.Config {
			a.cfgMu.RLock()
			defer a.cfgMu.RUnlock()
			if a.cfg == nil {
				return nil
			}
			cp := *a.cfg
			return &cp
		},
		UpdateConfig: a.updateConfig,
		Store: func() core.Store {
			if a.sub == nil {
				return nil
			}
			return a.sub.Store
		},
		ActionStore: a.actionStore,
		Bus: func() core.EventBus {
			if a.sub == nil {
				return nil
			}
			return a.sub.Bus
		},
		ActiveEngine:  a.activeEngine,
		IsPaused:      a.isPaused,
		LocalNodeName: a.localNodeName,
		IsRemoteNode:  func(nodeID string) bool { return a.nodeSvc.IsRemoteNode(nodeID) },
		DeployPhase:   func(nodeID string) core.DeployPhase { return a.nodeSvc.DeployPhaseForNode(nodeID) },
		ResolveNode: func(ctx context.Context, nodeID string) (core.NodeInfo, bool) {
			return a.nodeSvc.ResolveNodeInfoScoped(ctx, nodeID)
		},
		CloudForNode: func(node core.NodeInfo, isLocal bool) core.CloudController {
			return a.nodeSvc.CloudForNodeScoped(node, isLocal)
		},
		ClearFingerprint: func(nodeID, fp string) {
			if a.sub != nil && a.sub.Manager != nil && fp != "" && !a.nodeSvc.IsRemoteNode(nodeID) {
				a.sub.Manager.ClearFingerprint(fp)
			}
		},
		Now: a.autonomyNowTime,
	})

	a.patchSvc = NewPatchService(PatchDeps{
		Store: func() core.Store {
			if a.sub == nil {
				return nil
			}
			return a.sub.Store
		},
		Bus: func() core.EventBus {
			if a.sub == nil {
				return nil
			}
			return a.sub.Bus
		},
		LocalVulns: func() *collector.VulnsCollector {
			if a.sub == nil {
				return nil
			}
			return a.sub.Vulns
		},
		RemoteHub:        func() core.HubDispatcher { return a.nodeSvc.RemoteHub() },
		ActiveEngine:     a.activeEngine,
		HasLLMKey:        a.hasLLMKey,
		LocalNodeName:    a.localNodeName,
		IsRemoteNode:     func(nodeID string) bool { return a.nodeSvc.IsRemoteNode(nodeID) },
		ExecReadOnlyTool: a.execReadOnlyTool,
		ExecActionTool:   a.execActionTool,
		MaybeAssessVulns: a.maybeAssessVulns,
	})

	a.incidentSvc = NewIncidentService(IncidentDeps{
		Store: func() core.Store {
			if a.sub == nil {
				return nil
			}
			return a.sub.Store
		},
		Bus: func() core.EventBus {
			if a.sub == nil {
				return nil
			}
			return a.sub.Bus
		},
		Redactor: func() *policy.Redactor {
			if a.sub == nil {
				return nil
			}
			return a.sub.Redactor
		},
		Manager: func() *collector.Manager {
			if a.sub == nil {
				return nil
			}
			return a.sub.Manager
		},
		Vulns: func() *collector.VulnsCollector {
			if a.sub == nil {
				return nil
			}
			return a.sub.Vulns
		},
		Journal: func() *policy.Journal {
			if a.sub == nil || a.usesExecd() {
				return nil
			}
			return a.sub.Journal
		},
		UsesExecd:          a.usesExecd,
		HubServer:          func() *hub.Server { return a.hubSrv },
		ActiveEngine:       a.activeEngine,
		TriagePool:         func() *triagePool { return a.triage },
		TriageTimeout:      func() time.Duration { return a.triageTimeout },
		HasLLMKey:          a.hasLLMKey,
		IsPaused:           a.isPaused,
		DailyBudgetUSD:     a.dailyBudgetUSD,
		AIMode:             func() string { return a.autonomySvc.AIMode() },
		AutonomousEnabled:  func() bool { return a.autonomySvc.Enabled() },
		AutoBanEnabled:     a.autoBanSSHBruteEnabled,
		LocalNodeName:      a.localNodeName,
		IsRemoteNode:       func(nodeID string) bool { return a.nodeSvc.IsRemoteNode(nodeID) },
		DeployPhaseForNode: func(nodeID string) core.DeployPhase { return a.nodeSvc.DeployPhaseForNode(nodeID) },
		RemoteWorkPhase:    func(nodeID string) core.DeployPhase { return a.nodeSvc.RemoteWorkPhase(nodeID) },
		ResolveNode: func(ctx context.Context, nodeID string) (core.NodeInfo, bool) {
			return a.nodeSvc.ResolveNodeInfoScoped(ctx, nodeID)
		},
		CloudForNode: func(node core.NodeInfo, isLocal bool) core.CloudController {
			return a.nodeSvc.CloudForNodeScoped(node, isLocal)
		},
		ExecActionTool:     a.execActionTool,
		MaybeAssessVulns:   a.maybeAssessVulns,
		TryAutoBanSSHBrute: a.tryAutoBanSSHBrute,
		TryAutonomous: func(ctx context.Context, inc *core.Incident, usedLLM bool) bool {
			return a.autonomySvc.TryRemediate(ctx, inc, usedLLM)
		},
		NotifyLLMLimitOnce:   a.notifyLLMLimitOnce,
		NotifyLLMLimitRouter: a.notifyLLMLimitFromRouter,
		NotifyIncident: func(ctx context.Context, inc *core.Incident) {
			if a.notifierFn != nil {
				a.notifierFn(ctx, inc)
			}
		},
	})
}

func (a *App) ensureServices() {
	if a == nil {
		return
	}
	a.servicesOnce.Do(a.initServices)
}

// Incidents returns the incident lifecycle and triage domain service.
func (a *App) Incidents() *IncidentService { return a.incidents() }

// Patches returns the vulnerability patch planning and application domain service.
func (a *App) Patches() *PatchService { return a.patches() }

// Nodes returns the fleet node lookup, cloud binding, and snapshot domain service.
func (a *App) Nodes() *NodeService { return a.nodes() }

// Autonomy returns the autonomous sentinel mode and deterministic gate domain service.
func (a *App) Autonomy() *AutonomyService { return a.autonomy() }

// SetExecdSocket configures optional vigil-execd Unix socket delegation for
// local privileged actions on this App instance.
func (a *App) SetExecdSocket(socketPath string) {
	if a == nil {
		return
	}
	sock := strings.TrimSpace(socketPath)
	a.execdMu.Lock()
	a.ExecdSocket = sock
	a.execdReg = nil
	a.execdRegBase = nil
	a.execdRegSock = ""
	if sock != "" {
		a.execdClient = execd.NewClient(sock)
	} else {
		a.execdClient = nil
	}
	a.execdMu.Unlock()
}

func (a *App) usesExecd() bool {
	if a == nil {
		return false
	}
	a.execdMu.Lock()
	defer a.execdMu.Unlock()
	return a.execdClient != nil || strings.TrimSpace(a.ExecdSocket) != ""
}

// localToolRegistry returns the effective local ToolRegistry. When ExecdSocket
// (or a custom execdClient) is configured, privileged actions are delegated via
// execd.NewDelegatingRegistry while read-only inspection tools stay local.
func (a *App) localToolRegistry() core.ToolRegistry {
	if a == nil {
		return nil
	}
	var base core.ToolRegistry
	if a.sub != nil && a.sub.Registry != nil {
		base = a.sub.Registry
	}
	a.execdMu.Lock()
	defer a.execdMu.Unlock()
	sock := strings.TrimSpace(a.ExecdSocket)
	if a.execdClient == nil && sock == "" {
		return base
	}
	if a.execdReg != nil && a.execdRegBase == base && a.execdRegSock == sock && a.execdClient != nil {
		return a.execdReg
	}
	cli := a.execdClient
	if cli == nil && sock != "" {
		cli = execd.NewClient(sock)
		a.execdClient = cli
	}
	a.execdReg = execd.NewDelegatingRegistry(base, cli)
	a.execdRegBase = base
	a.execdRegSock = sock
	return a.execdReg
}

func (a *App) incidents() *IncidentService {
	a.ensureServices()
	return a.incidentSvc
}

func (a *App) patches() *PatchService {
	a.ensureServices()
	return a.patchSvc
}

func (a *App) nodes() *NodeService {
	a.ensureServices()
	return a.nodeSvc
}

func (a *App) autonomy() *AutonomyService {
	a.ensureServices()
	return a.autonomySvc
}

var (
	buildVersionMu sync.RWMutex
	buildVersion   = "dev"
)

// SetBuildVersion records the binary version injected via main.Version so daemon
// HTTP APIs and passive update checks know the currently running release.
func SetBuildVersion(v string) {
	v = strings.TrimSpace(v)
	if v == "" {
		v = "dev"
	}
	buildVersionMu.Lock()
	buildVersion = v
	buildVersionMu.Unlock()
}

// BuildVersion returns the running vigil build version (default "dev").
func BuildVersion() string {
	buildVersionMu.RLock()
	v := buildVersion
	buildVersionMu.RUnlock()
	if v == "" {
		return "dev"
	}
	return v
}

// UpdateStatus returns the running version, cached latest GitHub release tag (if known),
// and whether a newer release is available.
func (a *App) UpdateStatus() (current, latest string, available bool) {
	current = BuildVersion()
	if a == nil {
		return current, "", false
	}
	a.latestVersionMu.RLock()
	latest = a.latestVersion
	a.latestVersionMu.RUnlock()
	return current, latest, updater.IsUpdateAvailable(current, latest)
}

func (a *App) sendTelegramText(ctx context.Context, text string) error {
	if a != nil && a.tgTextFn != nil {
		return a.tgTextFn(ctx, text)
	}
	if a != nil && a.tgBot != nil {
		return a.tgBot.NotifyText(ctx, text)
	}
	return errors.New("telegram notifier unavailable")
}

const llmLimitNotifyCooldown = 6 * time.Hour

func (a *App) notifyLLMLimitFromRouter(ctx context.Context) {
	if a == nil || a.router == nil || !a.hasLLMKey() {
		return
	}
	if eng := a.activeEngine(); eng != nil && eng.IsPaused() {
		return
	}
	st := a.router.Status(ctx)
	if st.BudgetExceeded {
		a.notifyLLMLimitOnce(ctx, "budget", fmt.Sprintf("spend $%.2f / $%.2f daily cap", st.TodaySpendUSD, st.DailyBudgetUSD))
		return
	}
	if st.CircuitOpen {
		reason := strings.TrimSpace(st.CircuitReason)
		if reason == "" {
			reason = "provider circuit open"
		}
		a.notifyLLMLimitOnce(ctx, "circuit", reason)
	}
}

func (a *App) notifyLLMLimitOnce(ctx context.Context, kind, detail string) {
	if a == nil || kind == "" {
		return
	}
	now := time.Now()
	if a.autonomyNow != nil {
		now = a.autonomyNow()
	}
	a.llmLimitNotifiedMu.Lock()
	if a.llmLimitNotifiedAt == nil {
		a.llmLimitNotifiedAt = make(map[string]time.Time)
	}
	if prev, ok := a.llmLimitNotifiedAt[kind]; ok && now.Sub(prev) < llmLimitNotifyCooldown {
		a.llmLimitNotifiedMu.Unlock()
		return
	}
	a.llmLimitNotifiedAt[kind] = now
	a.llmLimitNotifiedMu.Unlock()

	node := a.localNodeName()
	var text string
	switch kind {
	case "budget":
		text = fmt.Sprintf("[vigil/%s] Daily LLM budget reached (%s). Switched automatically to deterministic Tier-0 triage; critical detection and containment remain active.", node, strings.TrimSpace(detail))
	default:
		text = fmt.Sprintf("[vigil/%s] LLM provider unavailable (%s). Switched temporarily to deterministic Tier-0 triage; critical detection and containment remain active.", node, strings.TrimSpace(detail))
	}

	if a.sub != nil && a.sub.Bus != nil {
		a.sub.Bus.Publish(core.BusEvent{
			Type:   "llm_limit_reached",
			NodeID: node,
			Payload: map[string]string{
				"kind":    kind,
				"detail":  detail,
				"message": text,
			},
			TS: now.UTC(),
		})
	}
	nCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err := a.sendTelegramText(nCtx, text); err != nil {
		slog.Debug("llm limit operator notification skipped", "kind", kind, "err", err)
	}
}

func (a *App) updateCheckLoop(ctx context.Context) {
	if updater.UpdateCheckDisabled() {
		return
	}
	if !updater.ValidTag(BuildVersion()) {
		return
	}
	cli := updater.NewClient()
	initial := time.NewTimer(30 * time.Second)
	select {
	case <-ctx.Done():
		initial.Stop()
		return
	case <-initial.C:
	}
	a.checkAndNotifyUpdate(ctx, cli)

	ticker := time.NewTicker(updater.DefaultCheckTTL)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkAndNotifyUpdate(ctx, cli)
		}
	}
}

func (a *App) checkAndNotifyUpdate(ctx context.Context, cli *updater.Client) {
	if a == nil || cli == nil || updater.UpdateCheckDisabled() {
		return
	}
	cur := BuildVersion()
	if !updater.ValidTag(cur) {
		return
	}
	chkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	latest, err := cli.CheckLatest(chkCtx)
	cancel()
	if err != nil {
		slog.Debug("passive release check failed", "err", err)
		return
	}
	a.latestVersionMu.Lock()
	a.latestVersion = latest
	a.latestVersionMu.Unlock()

	if !updater.IsUpdateAvailable(cur, latest) {
		return
	}
	if a.sub == nil || a.sub.Store == nil {
		return
	}
	const baselineKey = "notified_update_version"
	if b, bErr := a.sub.Store.GetBaseline(ctx, baselineKey); bErr == nil && b != nil && strings.TrimSpace(b.ValueJSON) == latest {
		return
	}
	if a.tgBot == nil && a.tgTextFn == nil {
		return
	}

	var msg string
	if a.isTelegramRussian() {
		msg = fmt.Sprintf(
			"🆕 Доступно обновление <b>vigil %s</b> (сейчас: <code>%s</code>)\nОбновить сервер: <code>sudo vigil upd</code>",
			html.EscapeString(latest), html.EscapeString(cur),
		)
	} else {
		msg = fmt.Sprintf(
			"🆕 New release <b>vigil %s</b> is available (running <code>%s</code>)\nUpdate this host with: <code>sudo vigil upd</code>",
			html.EscapeString(latest), html.EscapeString(cur),
		)
	}
	nCtx, nCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer nCancel()
	if err := a.sendTelegramText(nCtx, msg); err != nil {
		slog.Warn("telegram update notification failed", "latest", latest, "err", err)
		return
	}
	_ = a.sub.Store.SetBaseline(nCtx, baselineKey, latest)
}

type benignDismissEntry struct {
	severity  core.Severity
	expiresAt time.Time
}

type vulnAssessNodeState struct {
	seenKeys     map[string]struct{}
	lastAssessed time.Time
	inFlight     bool
	failedUntil  time.Time
}

func (a *App) intrusionCollector() *collector.IntrusionCollector {
	if a == nil {
		return nil
	}
	if a.intrusion != nil {
		return a.intrusion
	}
	if a.sub != nil {
		return a.sub.Intrusion
	}
	return nil
}

func (a *App) suppressSelfWrite(path string, window time.Duration) {
	if intr := a.intrusionCollector(); intr != nil {
		intr.SuppressSelfWrite(path, window)
	}
}

func (a *App) suppressAutoTLSWrites(tlsDir string, window time.Duration) {
	intr := a.intrusionCollector()
	if intr == nil {
		return
	}
	dir := strings.TrimSpace(tlsDir)
	if dir == "" {
		return
	}
	intr.SuppressSelfWrite(dir, window)
	for _, name := range []string{"ca.key", "ca.crt", "tls.key", "tls.crt"} {
		intr.SuppressSelfWrite(filepath.Join(dir, name), window)
	}
}

func (a *App) localNodeName() string {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if a.cfg == nil {
		return ""
	}
	return a.cfg.NodeName
}
