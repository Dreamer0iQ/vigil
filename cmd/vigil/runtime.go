package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/cloud"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/telegram"
	"vigil/internal/tools"
	"vigil/internal/web"
)

const (
	systemConfigPath = "/etc/vigil/config.yaml"
	systemDataDir    = "/var/lib/vigil"
	systemdUnitPath  = "/etc/systemd/system/vigil.service"
)

func isRoot() bool {
	return os.Geteuid() == 0
}

func isDirWritable(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil {
		return false
	}
	if !fi.IsDir() {
		return false
	}
	tmp, err := os.CreateTemp(dir, ".vigil-write-check-*")
	if err != nil {
		return false
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return true
}

func resolveConfigPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if isRoot() || isDirWritable(filepath.Dir(systemConfigPath)) {
		return systemConfigPath
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "vigil", "config.yaml")
	}
	return systemConfigPath
}

func defaultDataDirForConfig(cfgPath string) string {
	if isRoot() || strings.HasPrefix(filepath.Clean(cfgPath), "/etc/vigil") {
		return systemDataDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "vigil")
	}
	return filepath.Join(filepath.Dir(cfgPath), "data")
}

func loadConfigOrDefault(path string) (*config.Config, bool, error) {
	cfg, err := config.Load(path)
	if err == nil {
		if cfg.DataDir == "" {
			cfg.DataDir = defaultDataDirForConfig(path)
		}
		if cfg.NodeName == "" {
			hn, _ := os.Hostname()
			if hn == "" {
				hn = "local"
			}
			cfg.NodeName = hn
		}
		return cfg, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.DefaultConfig()
		cfg.DataDir = defaultDataDirForConfig(path)
		cfg.ApplyEnvOverrides()
		return cfg, false, nil
	}
	return nil, false, err
}

func nodeKeyPath(cfg *config.Config) string {
	if strings.TrimSpace(cfg.Hub.KeyPath) != "" {
		return strings.TrimSpace(cfg.Hub.KeyPath)
	}
	return filepath.Join(cfg.DataDir, "keys", "node.key")
}

func hubKeyPath(cfg *config.Config) string {
	if strings.TrimSpace(cfg.Hub.KeyPath) != "" {
		return strings.TrimSpace(cfg.Hub.KeyPath)
	}
	return filepath.Join(cfg.DataDir, "keys", "hub.key")
}

func joinTokenPath(cfg *config.Config) string {
	return filepath.Join(cfg.DataDir, "keys", "join.token")
}

func generateHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func newIncidentID() string {
	s, err := generateHexToken(8)
	if err != nil {
		return fmt.Sprintf("inc-%d", time.Now().UnixNano())
	}
	return "inc-" + s
}

func safeDuration(sec int, fallback time.Duration) time.Duration {
	if sec <= 0 {
		return fallback
	}
	return time.Duration(sec) * time.Second
}

func defaultWatchLogs(cfg *config.Config) []string {
	if len(cfg.Security.WatchLogPaths) > 0 {
		return cfg.Security.WatchLogPaths
	}
	return []string{"/var/log/auth.log", "/var/log/secure"}
}

func defaultAccessLogs() []string {
	return []string{
		"/var/log/nginx/access.log",
		"/var/log/caddy/access.log",
	}
}

// deadmanNotifyStore wraps core.Store solely for policy.Journal so newly armed
// Dead-Man's Switch actions trigger a Telegram confirmation card.
type deadmanNotifyStore struct {
	core.Store
	mu     sync.RWMutex
	notify func(ctx context.Context, rec *core.ActionRecord)
}

func (d *deadmanNotifyStore) setNotifier(fn func(ctx context.Context, rec *core.ActionRecord)) {
	d.mu.Lock()
	d.notify = fn
	d.mu.Unlock()
}

func (d *deadmanNotifyStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if err := d.Store.SaveAction(ctx, rec); err != nil {
		return err
	}
	if rec != nil && rec.DeadmanExpiresAt != nil && rec.Status == core.ActionStatusApplied {
		d.mu.RLock()
		fn := d.notify
		d.mu.RUnlock()
		if fn != nil {
			cp := *rec
			go fn(context.Background(), &cp)
		}
	}
	return nil
}

type subsystems struct {
	cfg            *config.Config
	store          core.Store
	deadmanWrapper *deadmanNotifyStore
	bus            core.EventBus
	guard          *policy.Guard
	redactor       *policy.Redactor
	journal        *policy.Journal
	survival       *collector.SurvivalCollector
	exposure       *collector.ExposureCollector
	services       *collector.ServicesCollector
	intrusion      *collector.IntrusionCollector
	vulns          *collector.VulnsCollector
	ddosLogs       *collector.DDOSLogsCollector
	registry       *tools.Registry
	manager        *collector.Manager
}

func buildSubsystems(ctx context.Context, cfg *config.Config, cfgPath string, openStore bool) (*subsystems, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = systemDataDir
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil && openStore {
		return nil, fmt.Errorf("create data dir %s: %w", cfg.DataDir, err)
	}

	var st core.Store
	var dmWrapper *deadmanNotifyStore
	var journalStore core.Store
	if openStore && cfg.Role != core.RoleNode {
		openCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		pgStore, err := store.Open(openCtx, cfg.Database.EffectiveDSN(), int32(cfg.Database.MaxConns))
		cancel()
		if err != nil {
			return nil, fmt.Errorf(
				"connect PostgreSQL (%s): %w\n  %s start PostgreSQL: docker compose up -d postgres\n  %s or set DSN via: vigil setup --db-url <postgres://...> (or VIGIL_DATABASE_URL)",
				cfg.Database.RedactedDSN(), err, glyphArrow, glyphArrow,
			)
		}
		st = pgStore
		dmWrapper = &deadmanNotifyStore{Store: pgStore}
		journalStore = dmWrapper
	}

	eventBus := bus.New()
	guard := policy.NewGuard(cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(cfg.DataDir, journalStore, cfg.Security.DeadmanMinutes)
	if strings.TrimSpace(cfgPath) != "" {
		journal.SetConfigPath(cfgPath)
	}

	nodeID := cfg.NodeName
	if nodeID == "" {
		nodeID = "local"
	}

	watchLogs := defaultWatchLogs(cfg)
	survival := collector.NewSurvivalCollector(nodeID, safeDuration(cfg.Intervals.SurvivalSec, 10*time.Second), guard)
	exposure := collector.NewExposureCollector(nodeID, safeDuration(cfg.Intervals.ExposureSec, 30*time.Second))
	services := collector.NewServicesCollector(nodeID, safeDuration(cfg.Intervals.ServicesSec, 30*time.Second))
	intrusion := collector.NewIntrusionCollector(nodeID, safeDuration(cfg.Intervals.IntrusionSec, 60*time.Second), guard, cfg.Security.CanaryPaths, watchLogs)
	intrusion.SetAutoFreeze(cfg.Security.AutoFreezeEnabled)
	vulns := collector.NewVulnsCollector(nodeID, safeDuration(cfg.Intervals.VulnsHours*3600, 6*time.Hour), filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)
	ddosLogs := collector.NewDDOSLogsCollector(nodeID, safeDuration(cfg.Intervals.DDOSec, 15*time.Second), guard, watchLogs, defaultAccessLogs())

	registry := tools.NewRegistry(tools.Deps{
		NodeID:    nodeID,
		DataDir:   cfg.DataDir,
		Store:     st,
		Guard:     guard,
		Journal:   journal,
		Redactor:  redactor,
		Survival:  survival,
		Exposure:  exposure,
		Services:  services,
		Intrusion: intrusion,
		Vulns:     vulns,
	})

	manager := collector.NewManager(st, eventBus, 10*time.Minute)
	manager.Register(survival)
	manager.Register(exposure)
	manager.Register(services)
	manager.Register(intrusion)
	manager.Register(vulns)
	manager.Register(ddosLogs)

	return &subsystems{
		cfg:            cfg,
		store:          st,
		deadmanWrapper: dmWrapper,
		bus:            eventBus,
		guard:          guard,
		redactor:       redactor,
		journal:        journal,
		survival:       survival,
		exposure:       exposure,
		services:       services,
		intrusion:      intrusion,
		vulns:          vulns,
		ddosLogs:       ddosLogs,
		registry:       registry,
		manager:        manager,
	}, nil
}

func (s *subsystems) close() {
	if s.journal != nil {
		s.journal.Close()
	}
	if s.store != nil {
		_ = s.store.Close()
	}
}

// shouldSuppressInDeployPhase reports whether a signal should be muted while
// inside a deploy/settling window. Critical, compromise, canary, and tamper
// signals are never suppressed.
func shouldSuppressInDeployPhase(phase core.DeployPhase, sig core.Signal) bool {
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

func runStart(ctx context.Context, cfgPath string, _ []string) error {
	st := newStyler(os.Stdout)
	cfg, exists, err := loadConfigOrDefault(cfgPath)
	if err != nil {
		return err
	}
	if !exists {
		st.warn(os.Stdout, "no config at %s; running with defaults (run 'vigil setup' to persist)", cfgPath)
	}
	if cfg.Role == "" {
		cfg.Role = core.RoleSolo
	}

	switch cfg.Role {
	case core.RoleNode:
		return runNode(ctx, cfg, cfgPath, st)
	case core.RoleHub:
		return runBrain(ctx, cfg, cfgPath, st, true)
	case core.RoleSolo:
		return runBrain(ctx, cfg, cfgPath, st, false)
	default:
		return fmt.Errorf("unsupported role %q (expected solo, hub, or node)", cfg.Role)
	}
}

func runNode(ctx context.Context, cfg *config.Config, cfgPath string, st styler) error {
	if strings.TrimSpace(cfg.Hub.URL) == "" {
		return errors.New("hub.url is required for node role (run 'vigil setup --join <hub_url> --token <token>')")
	}

	st.header(os.Stdout, fmt.Sprintf("role=node  node=%s", cfg.NodeName))

	sub, err := buildSubsystems(ctx, cfg, cfgPath, false)
	if err != nil {
		return err
	}
	defer sub.close()

	keyFile := nodeKeyPath(cfg)
	pub, priv, err := hub.LoadOrCreateKeyPair(keyFile)
	if err != nil {
		return fmt.Errorf("load/create node keypair %s: %w", keyFile, err)
	}
	st.ok(os.Stdout, "node identity %s", hub.PubKeyFingerprint(pub))

	tokPath := joinTokenPath(cfg)
	joinTok := strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN"))
	if joinTok == "" {
		if raw, err := os.ReadFile(tokPath); err == nil {
			joinTok = strings.TrimSpace(string(raw))
		}
	}

	var cfgSaveMu sync.Mutex
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:          cfg.Hub.URL,
		NodeID:          cfg.NodeName,
		NodeName:        cfg.NodeName,
		JoinToken:       joinTok,
		PrivateKey:      priv,
		PinnedHubFP:     cfg.Hub.PinnedHubFP,
		Tools:           sub.registry,
		CloudProvider:   cfg.Cloud.Provider,
		CloudInstanceID: cfg.Cloud.InstanceID,
		Logger:          slog.Default(),
		OnHubPinned: func(fp string) {
			fp = strings.TrimSpace(fp)
			if fp == "" {
				return
			}
			cfgSaveMu.Lock()
			defer cfgSaveMu.Unlock()
			if cfg.Hub.PinnedHubFP == fp {
				return
			}
			cfg.Hub.PinnedHubFP = fp
			if err := cfg.Save(cfgPath); err != nil {
				slog.Warn("failed to persist pinned hub fingerprint", "path", cfgPath, "err", err)
			} else {
				slog.Info("pinned hub fingerprint (TOFU)", "fp", fp, "path", cfgPath)
			}
		},
		OnEnrolled: func() {
			if err := os.Remove(tokPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("failed to delete single-use join token", "path", tokPath, "err", err)
			} else if err == nil {
				slog.Info("removed single-use join token after enrollment", "path", tokPath)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("init node client: %w", err)
	}

	sub.intrusion.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		payload := map[string]any{
			"signal": sig,
			"pid":    pid,
			"froze":  froze,
		}
		mCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err := client.SendMayday(mCtx, "mayday:"+sig.Source, payload); err != nil {
			slog.Warn("mayday send failed", "err", err)
		}
	})

	sub.manager.SetSignalHandler(func(sCtx context.Context, sig core.Signal) {
		if shouldSuppressInDeployPhase(sub.services.Phase(), sig) {
			return
		}
		if _, err := client.EnqueueEvent(sCtx, "signal:"+sig.Source, sig); err != nil {
			slog.Debug("node event buffered/failed", "err", err)
		}
	})

	if len(cfg.Security.CanaryPaths) > 0 {
		if err := sub.intrusion.StartCanaryWatcher(ctx); err != nil {
			st.warn(os.Stdout, "canary watcher unavailable: %v", err)
		} else {
			st.ok(os.Stdout, "canary watcher active (%d paths)", len(cfg.Security.CanaryPaths))
		}
	}

	st.info(os.Stdout, "dialing hub %s (outbound-only, config=%s)", cfg.Hub.URL, cfgPath)
	if cfg.Security.AutoFreezeEnabled {
		st.warn(os.Stdout, "auto-freeze enabled for non-interactive canary triggers")
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		sub.manager.Start(ctx)
	}()
	go func() {
		defer wg.Done()
		if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("node client exited", "err", err)
		}
	}()

	<-ctx.Done()
	st.info(os.Stdout, "shutting down node...")
	wg.Wait()
	return nil
}

func runBrain(ctx context.Context, cfg *config.Config, cfgPath string, st styler, enableHub bool) error {
	roleLabel := "solo"
	if enableHub {
		roleLabel = "hub"
	}
	st.header(os.Stdout, fmt.Sprintf("role=%s  node=%s", roleLabel, cfg.NodeName))

	sub, err := buildSubsystems(ctx, cfg, cfgPath, true)
	if err != nil {
		return err
	}
	defer sub.close()

	// Startup recovery sweep for any Dead-Man's Switch timers that expired while stopped.
	if reverted, rErr := sub.journal.RevertExpiredDeadman(ctx); rErr != nil {
		slog.Warn("startup deadman sweep failed", "err", rErr)
	} else if reverted > 0 {
		st.warn(os.Stdout, "auto-reverted %d expired Dead-Man's Switch action(s) on startup", reverted)
	}

	var cfgMu sync.RWMutex
	router := llm.NewRouter(cfg.Provider, sub.store)
	engine := agent.New(router, sub.registry, sub.store, sub.bus)
	cloudCtrl := cloud.New(cfg.Cloud)

	var (
		hubSrv     *hub.Server
		hubHTTP    *http.Server
		hubFP      string
		tgBot      *telegram.Bot
		workMu     sync.RWMutex
		workUntil  time.Time
		lazyNotif  = &lazyNotifier{}
		notifierFn = func(nCtx context.Context, inc *core.Incident) {}
	)

	getDeployPhase := func() (core.DeployPhase, time.Time) {
		workMu.RLock()
		until := workUntil
		workMu.RUnlock()
		return sub.services.Phase(), until
	}

	setWorkWindow := func(dur time.Duration) (core.DeployPhase, time.Time) {
		if dur <= 0 {
			dur = 30 * time.Minute
		}
		until := time.Now().UTC().Add(dur)
		sub.services.SetDeployWindow(dur, "operator work window")
		workMu.Lock()
		workUntil = until
		workMu.Unlock()
		return sub.services.Phase(), until
	}

	isRemoteNode := func(nodeID string) bool {
		return hubSrv != nil && nodeID != "" && nodeID != cfg.NodeName
	}

	execActionTool := func(aCtx context.Context, nodeID, toolName string, args map[string]any) (string, error) {
		if isRemoteNode(nodeID) {
			resp, err := hubSrv.DispatchCommand(aCtx, nodeID, core.CommandRequest{
				ID:     newIncidentID(),
				NodeID: nodeID,
				Action: toolName,
				Params: args,
			})
			if err != nil {
				return "", fmt.Errorf("remote %s on %s: %w", toolName, nodeID, err)
			}
			if !resp.OK {
				return resp.Output, fmt.Errorf("remote %s on %s failed: %s", toolName, nodeID, resp.Error)
			}
			return resp.Output, nil
		}
		raw, err := json.Marshal(args)
		if err != nil {
			return "", err
		}
		res := sub.registry.Execute(aCtx, core.ToolCall{
			ID:        newIncidentID(),
			Name:      toolName,
			Arguments: string(raw),
		}, true)
		if res.IsError {
			return res.Content, errors.New(res.Content)
		}
		return res.Content, nil
	}

	undoActionByID := func(uCtx context.Context, actionID string) (string, error) {
		if sub.store != nil && hubSrv != nil {
			if rec, err := sub.store.GetAction(uCtx, actionID); err == nil && rec != nil && isRemoteNode(rec.NodeID) {
				out, err := execActionTool(uCtx, rec.NodeID, "undo_action", map[string]any{"action_id": actionID})
				if err != nil {
					return out, err
				}
				return fmt.Sprintf("Reverted %s on remote node %s (%s %s)", rec.ID, rec.NodeID, rec.ActionType, rec.Target), nil
			}
		}
		rec, err := sub.journal.UndoAction(uCtx, actionID)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target), nil
	}

	resolveNodeInfo := func(nCtx context.Context, nodeID string) core.NodeInfo {
		if nodeID != "" && sub.store != nil {
			if n, err := sub.store.GetNode(nCtx, nodeID); err == nil && n != nil {
				return *n
			}
		}
		cfgMu.RLock()
		c := cfg
		cfgMu.RUnlock()
		return core.NodeInfo{
			ID:              nodeID,
			Name:            c.NodeName,
			CloudProvider:   c.Cloud.Provider,
			CloudInstanceID: c.Cloud.InstanceID,
		}
	}

	cloudForNode := func(node core.NodeInfo) core.CloudController {
		prov := strings.ToLower(strings.TrimSpace(node.CloudProvider))
		if prov != "" && prov != "none" && prov != "noop" {
			cfgMu.RLock()
			nodeCloudCfg := cfg.Cloud
			cfgMu.RUnlock()
			nodeCloudCfg.Provider = prov
			if strings.TrimSpace(node.CloudInstanceID) != "" {
				nodeCloudCfg.InstanceID = strings.TrimSpace(node.CloudInstanceID)
			}
			return cloud.New(nodeCloudCfg)
		}
		return cloudCtrl
	}

	// Start Hub server when role=hub.
	if enableHub {
		hKeyPath := hubKeyPath(cfg)
		_, priv, err := hub.LoadOrCreateKeyPair(hKeyPath)
		if err != nil {
			return fmt.Errorf("load/create hub keypair %s: %w", hKeyPath, err)
		}
		hbTimeout := safeDuration(cfg.Hub.HeartbeatTimeoutSec, 60*time.Second)
		hubSrv, err = hub.NewServer(hub.ServerConfig{
			Store:            sub.store,
			Bus:              sub.bus,
			Notifier:         lazyNotif,
			HubPrivKey:       priv,
			HeartbeatTimeout: hbTimeout,
			Logger:           slog.Default(),
			OnTamper: func(tCtx context.Context, node core.NodeInfo, reason string) {
				summary := fmt.Sprintf("Node %s tampered — %s", node.Name, reason)
				if err := lazyNotif.notifyTamperAlert(tCtx, node.ID, "CRITICAL: NODE_TAMPERED", summary); err != nil {
					slog.Warn("telegram tamper alert failed", "node", node.ID, "err", err)
				}
			},
			OnMayday: func(mCtx context.Context, node core.NodeInfo, ev core.SignedEvent) {
				title := "MAYDAY: " + ev.EventType
				summary := fmt.Sprintf("MAYDAY from node %s (seq=%d): %s", node.Name, ev.Seq, ev.EventType)
				if err := lazyNotif.notifyTamperAlert(mCtx, node.ID, title, summary); err != nil {
					slog.Warn("telegram mayday alert failed", "node", node.ID, "err", err)
				}
			},
		})
		if err != nil {
			return fmt.Errorf("init hub server: %w", err)
		}
		hubSrv.Start(ctx)
		defer func() { _ = hubSrv.Close() }()
		hubFP = hubSrv.Fingerprint()

		listenAddr := cfg.Hub.Listen
		if strings.TrimSpace(listenAddr) == "" {
			listenAddr = "0.0.0.0:8443"
		}
		hubHTTP = &http.Server{
			Addr:              listenAddr,
			Handler:           hubSrv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		st.ok(os.Stdout, "hub identity %s", hubFP)
		if cfg.Hub.TLSCertPath != "" && cfg.Hub.TLSKeyPath != "" {
			st.ok(os.Stdout, "hub listening on https://%s (TLS)", listenAddr)
		} else {
			st.warn(os.Stdout, "hub listening on http://%s (plaintext WS; configure hub.tls_cert_path/tls_key_path for TLS)", listenAddr)
		}
	}

	// Route remote-node ExecuteResolve actions through hubSrv.DispatchCommand so
	// actions targeting enrolled nodes never execute locally on the hub.
	routedEngine := &hubRoutingEngine{
		inner:     engine,
		localNode: cfg.NodeName,
		hub:       hubSrv,
		store:     sub.store,
		bus:       sub.bus,
	}

	// Wire Telegram bot if configured.
	if strings.TrimSpace(cfg.Telegram.BotToken) != "" {
		tgClient := telegram.NewClient(cfg.Telegram.BotToken)
		var hubDisp core.HubDispatcher
		if hubSrv != nil {
			hubDisp = hubSrv
		}
		tgBot = telegram.New(telegram.Options{
			Config:         cfg.Telegram,
			Client:         tgClient,
			Store:          sub.store,
			Agent:          routedEngine,
			Hub:            hubDisp,
			HubFingerprint: hubFP,
			Bus:            sub.bus,
			HubURL:         cfg.Hub.URL,
			NodeID:         cfg.NodeName,
			DailyBudget:    cfg.Provider.DailyBudgetUSD,
			Logger:         log.New(os.Stderr, "[telegram] ", log.LstdFlags),
			Callbacks: telegram.Callbacks{
				OnScan: func(sCtx context.Context) (string, error) {
					sigs := sub.manager.CollectOnce(sCtx)
					return fmt.Sprintf("Scan complete: %d signal(s) collected.", len(sigs)), nil
				},
				OnDeployWindow: func(_ context.Context, mode string, dur time.Duration) error {
					if mode == "clear" || mode == "normal" {
						sub.services.ClearDeployWindow()
						return nil
					}
					setWorkWindow(dur)
					return nil
				},
				OnUndo: undoActionByID,
				OnConfirm: func(cCtx context.Context, actionID string) error {
					return sub.journal.ConfirmAction(cCtx, actionID)
				},
				OnUnban: func(uCtx context.Context, ip string) (string, error) {
					return execActionTool(uCtx, cfg.NodeName, "firewall_action", map[string]any{"op": "unblock_ip", "ip": ip})
				},
				OnBanIP: func(bCtx context.Context, ip, reason string) error {
					_, err := execActionTool(bCtx, cfg.NodeName, "crowdsec_ban", map[string]any{"ip": ip, "reason": reason})
					if err != nil {
						_, err = execActionTool(bCtx, cfg.NodeName, "firewall_action", map[string]any{"op": "block_ip", "ip": ip})
					}
					return err
				},
				OnTrust: func(tCtx context.Context, inc *core.Incident, days int) error {
					if inc == nil {
						return errors.New("incident required")
					}
					exp := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
					if err := sub.store.SaveTrustRule(tCtx, &core.TrustRule{
						ID:        newIncidentID(),
						Scope:     "fingerprint",
						MatchExpr: inc.Fingerprint,
						Note:      fmt.Sprintf("Trusted via Telegram for %dd", days),
						ExpiresAt: &exp,
						CreatedAt: time.Now().UTC(),
					}); err != nil {
						return err
					}
					inc.Status = core.IncidentStatusIgnored
					inc.UpdatedAt = time.Now().UTC()
					if err := sub.store.UpdateIncidentStatus(tCtx, inc.ID, core.IncidentStatusIgnored); err != nil {
						return err
					}
					sub.bus.Publish(core.BusEvent{
						Type:       "incident_updated",
						NodeID:     inc.NodeID,
						IncidentID: inc.ID,
						Payload:    inc,
						TS:         inc.UpdatedAt,
					})
					return nil
				},
				OnGetSurvival: func(_ context.Context) (*core.SurvivalMetrics, error) {
					m := sub.survival.Latest()
					return &m, nil
				},
				OnGetPorts: func(_ context.Context) ([]core.PortExposure, error) {
					return sub.exposure.LatestPorts(), nil
				},
				OnGetServices: func(_ context.Context) ([]core.ServiceStatus, error) {
					return sub.services.LatestServices(), nil
				},
				OnDisableService: func(dCtx context.Context, inc *core.Incident) (string, error) {
					if inc == nil {
						return "", errors.New("incident required")
					}
					unit, err := extractServiceUnit(inc)
					if err != nil {
						return "", err
					}
					return execActionTool(dCtx, inc.NodeID, "systemd_action", map[string]any{
						"op":          "disable",
						"unit":        unit,
						"incident_id": inc.ID,
					})
				},
				OnCloudLock: func(cCtx context.Context, nodeID string) (string, error) {
					n := resolveNodeInfo(cCtx, nodeID)
					ctrl := cloudForNode(n)
					if err := ctrl.FirewallLock(cCtx, n); err != nil {
						return "", err
					}
					return fmt.Sprintf("Cloud firewall locked for %s (%s)", n.Name, ctrl.ProviderName()), nil
				},
				OnCloudSnapOff: func(cCtx context.Context, nodeID string) (string, error) {
					n := resolveNodeInfo(cCtx, nodeID)
					ctrl := cloudForNode(n)
					snap, err := ctrl.Snapshot(cCtx, n)
					if err != nil {
						return "", err
					}
					if err := ctrl.PowerOff(cCtx, n); err != nil {
						return "", fmt.Errorf("snapshot %s taken, poweroff failed: %w", snap, err)
					}
					return fmt.Sprintf("Snapshot %s created and %s powered off", snap, n.Name), nil
				},
			},
		})
		lazyNotif.set(tgBot)
		if sub.deadmanWrapper != nil {
			sub.deadmanWrapper.setNotifier(func(_ context.Context, rec *core.ActionRecord) {
				dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				if err := tgBot.NotifyDeadmanAction(dCtx, rec); err != nil {
					slog.Warn("telegram deadman notify failed", "action", rec.ID, "err", err)
				}
			})
		}
		notifierFn = func(nCtx context.Context, inc *core.Incident) {
			if err := tgBot.NotifyIncident(nCtx, inc); err != nil {
				slog.Warn("telegram incident notify failed", "err", err)
			}
		}
		sub.ddosLogs.SetOwnerNewIPCallback(func(ev collector.OwnerLoginEvent) {
			nCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			user, fp := parseOwnerSSHLine(ev.Line)
			if err := tgBot.NotifyOwnerSSHLogin(nCtx, cfg.NodeName, user, ev.IP, fp); err != nil {
				slog.Warn("telegram owner SSH notify failed", "err", err)
			}
		})
		st.ok(os.Stdout, "telegram bot enabled (%d allowed chat IDs)", len(cfg.Telegram.AllowedChatIDs))
	} else {
		st.info(os.Stdout, "telegram bot disabled (no bot_token configured)")
	}

	// Bounded AI triage queue (max 2 concurrent workers, buffer 32) prevents signal storms.
	const (
		triageWorkers = 2
		triageBufSize = 32
	)
	triageCh := make(chan *core.Incident, triageBufSize)
	var (
		triageMu       sync.Mutex
		triageInFlight = make(map[string]struct{})
		triageWG       sync.WaitGroup
	)
	for w := 0; w < triageWorkers; w++ {
		triageWG.Add(1)
		go func() {
			defer triageWG.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case i, ok := <-triageCh:
					if !ok {
						return
					}
					tCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
					cfgMu.RLock()
					hasKey := strings.TrimSpace(cfg.Provider.APIKey) != ""
					cfgMu.RUnlock()
					if hasKey && !engine.IsPaused() {
						if triaged, err := engine.TriageIncident(tCtx, i); err == nil && triaged != nil {
							i = triaged
						} else if err != nil && !errors.Is(err, agent.ErrPaused) {
							slog.Warn("agent triage failed", "incident", i.ID, "err", err)
						}
					}
					notifierFn(tCtx, i)
					cancel()
					if i.Fingerprint != "" {
						triageMu.Lock()
						delete(triageInFlight, i.Fingerprint)
						triageMu.Unlock()
					}
				}
			}
		}()
	}

	// Signal -> Incident persistence + bounded AI triage pipeline (shared by local collectors and remote hub signed_events).
	ingestSignal := func(sCtx context.Context, sig core.Signal, checkLocalDeploy bool) {
		if checkLocalDeploy && shouldSuppressInDeployPhase(sub.services.Phase(), sig) {
			return
		}
		inc, isNew := upsertSignalIncident(sCtx, sub.store, sub.redactor, sig)
		if inc == nil {
			return
		}
		sub.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    inc,
			TS:         time.Now().UTC(),
		})
		if !isNew && !sig.ForceImmediate {
			return
		}
		if sig.Severity == core.SeverityInfo {
			return
		}
		if inc.Fingerprint != "" {
			triageMu.Lock()
			if _, busy := triageInFlight[inc.Fingerprint]; busy {
				triageMu.Unlock()
				return
			}
			triageInFlight[inc.Fingerprint] = struct{}{}
			triageMu.Unlock()
		}
		select {
		case triageCh <- inc:
		default:
			if inc.Fingerprint != "" {
				triageMu.Lock()
				delete(triageInFlight, inc.Fingerprint)
				triageMu.Unlock()
			}
			slog.Warn("triage queue full; dropping incident triage", "incident", inc.ID, "source", inc.Source)
		}
	}

	sub.manager.SetSignalHandler(func(sCtx context.Context, sig core.Signal) {
		ingestSignal(sCtx, sig, true)
	})

	sub.intrusion.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		sig.ForceImmediate = true
		sig.Severity = core.SeverityCritical
		if sig.RawData == nil {
			sig.RawData = map[string]any{}
		}
		sig.RawData["pid"] = pid
		sig.RawData["froze"] = froze
		sub.manager.Accept(ctx, sig)
	})

	if len(cfg.Security.CanaryPaths) > 0 {
		if err := sub.intrusion.StartCanaryWatcher(ctx); err != nil {
			st.warn(os.Stdout, "canary watcher unavailable: %v", err)
		} else {
			st.ok(os.Stdout, "canary watcher active (%d paths)", len(cfg.Security.CanaryPaths))
		}
	}

	// Build Web UI server.
	var hubDisp core.HubDispatcher
	if hubSrv != nil {
		hubDisp = hubSrv
	}
	webSrv := web.New(web.Deps{
		Config:   cfg,
		ConfigMu: &cfgMu,
		OnConfigUpdate: func(updated *config.Config) error {
			router.UpdateConfig(updated.Provider)
			if err := updated.Save(cfgPath); err != nil {
				return err
			}
			return nil
		},
		Store:           sub.store,
		EventBus:        sub.bus,
		AgentEngine:     routedEngine,
		HubDispatcher:   hubDisp,
		CloudController: cloudCtrl,
		CloudForNodeFn:  cloudForNode,
		LLMStatusFn: func(lCtx context.Context) core.ProviderStatus {
			return router.Status(lCtx)
		},
		TestLLMFn: func(lCtx context.Context) error {
			return router.TestConnection(lCtx)
		},
		SurvivalFn: func(_ context.Context) core.SurvivalMetrics {
			return sub.survival.Latest()
		},
		PortsFn: func(_ context.Context) []core.PortExposure {
			return sub.exposure.LatestPorts()
		},
		ServicesFn: func(_ context.Context) []core.ServiceStatus {
			return sub.services.LatestServices()
		},
		ScanFn: func(sCtx context.Context) error {
			sub.manager.CollectOnce(sCtx)
			return nil
		},
		VulnScanFn: func(vCtx context.Context) ([]core.VulnFinding, error) {
			_, _ = sub.vulns.Collect(vCtx)
			findings := sub.vulns.LatestVulns()
			for i := range findings {
				f := findings[i]
				_ = sub.store.UpsertVuln(vCtx, &f)
			}
			return findings, nil
		},
		UndoFn: func(uCtx context.Context, actionID string) error {
			_, err := undoActionByID(uCtx, actionID)
			return err
		},
		ConfirmFn: func(cCtx context.Context, actionID string) error {
			return sub.journal.ConfirmAction(cCtx, actionID)
		},
		DisableServiceFn: func(dCtx context.Context, nodeID string, service string) error {
			_, err := execActionTool(dCtx, nodeID, "systemd_action", map[string]any{"op": "disable", "unit": service})
			return err
		},
		RestoreServiceFn: func(rCtx context.Context, nodeID string, service string) error {
			_, err := execActionTool(rCtx, nodeID, "systemd_action", map[string]any{"op": "enable", "unit": service})
			return err
		},
		WorkWindowFn:  setWorkWindow,
		DeployPhaseFn: getDeployPhase,
		RedactorFn: func(s string) string {
			out, _ := sub.redactor.Redact(s)
			return out
		},
	})

	webAddr := strings.TrimSpace(cfg.Web.Listen)
	if webAddr == "" {
		webAddr = "127.0.0.1:9090"
	}
	webHTTP := &http.Server{
		Addr:              webAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	if strings.TrimSpace(cfg.Web.AuthToken) == "" {
		st.warn(os.Stdout, "web.auth_token unset — ephemeral token active for this session")
	} else {
		st.ok(os.Stdout, "dashboard http://%s (token stored in %s)", webAddr, cfgPath)
	}
	if strings.TrimSpace(cfg.Provider.APIKey) != "" {
		st.ok(os.Stdout, "llm provider %s (%s)", cfg.Provider.Preset, cfg.Provider.Model)
	} else {
		st.info(os.Stdout, "llm provider unconfigured (deterministic Tier-0 mode)")
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	// Periodically persist survival metrics snapshots for dashboard sparklines.
	wg.Add(1)
	go func() {
		defer wg.Done()
		sub.manager.Start(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		persistMetricsLoop(ctx, sub.survival, sub.store)
	}()
	// Periodically sweep expired Dead-Man's Switch actions.
	wg.Add(1)
	go func() {
		defer wg.Done()
		deadmanSweepLoop(ctx, sub.journal)
	}()

	if hubSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signedEventLoop(ctx, sub.bus, ingestSignal)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			externalProbeLoop(ctx, hubSrv, sub.store, sub.bus)
		}()
	}

	if tgBot != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tgBot.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("telegram bot exited", "err", err)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			dailyDigestLoop(ctx, tgBot, cfg.Telegram.DigestHourUTC)
		}()
	}

	if hubHTTP != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var serveErr error
			if cfg.Hub.TLSCertPath != "" && cfg.Hub.TLSKeyPath != "" {
				serveErr = hubHTTP.ListenAndServeTLS(cfg.Hub.TLSCertPath, cfg.Hub.TLSKeyPath)
			} else {
				serveErr = hubHTTP.ListenAndServe()
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("hub server: %w", serveErr)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := webHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		st.info(os.Stdout, "shutting down vigil...")
	case runErr = <-errCh:
		st.fail(os.Stderr, "%v", runErr)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	webSrv.Close()
	_ = webHTTP.Shutdown(shutCtx)
	if hubHTTP != nil {
		_ = hubHTTP.Shutdown(shutCtx)
	}
	engine.CancelAll()
	triageWG.Wait()
	wg.Wait()
	return runErr
}

// lazyNotifier breaks the circular dependency between hub.Server (needs Notifier)
// and telegram.Bot (needs HubDispatcher + HubFingerprint) without typed-nil traps.
type lazyNotifier struct {
	mu  sync.RWMutex
	bot *telegram.Bot
}

func (n *lazyNotifier) set(b *telegram.Bot) {
	n.mu.Lock()
	n.bot = b
	n.mu.Unlock()
}

func (n *lazyNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyIncident(ctx, inc)
}

func (n *lazyNotifier) NotifyText(ctx context.Context, text string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyText(ctx, text)
}

func (n *lazyNotifier) notifyTamperAlert(ctx context.Context, nodeID, title, summary string) error {
	n.mu.RLock()
	b := n.bot
	n.mu.RUnlock()
	if b == nil {
		return nil
	}
	return b.NotifyTamperAlert(ctx, nodeID, title, summary)
}

// hubRoutingEngine ensures ExecuteResolve targeting a remote node on the hub
// dispatches signed commands to that node via hub.Server.DispatchCommand rather
// than mutating the hub host locally.
type hubRoutingEngine struct {
	inner     core.AgentEngine
	localNode string
	hub       *hub.Server
	store     core.Store
	bus       core.EventBus
}

func (e *hubRoutingEngine) TriageIncident(ctx context.Context, inc *core.Incident) (*core.Incident, error) {
	return e.inner.TriageIncident(ctx, inc)
}
func (e *hubRoutingEngine) RunThreatHunt(ctx context.Context, nodeID string) (*core.Incident, error) {
	return e.inner.RunThreatHunt(ctx, nodeID)
}
func (e *hubRoutingEngine) AssessVulns(ctx context.Context, nodeID string, vulns []core.VulnFinding) (*core.Incident, error) {
	return e.inner.AssessVulns(ctx, nodeID, vulns)
}
func (e *hubRoutingEngine) AskChat(ctx context.Context, nodeID, prompt string) (string, error) {
	return e.inner.AskChat(ctx, nodeID, prompt)
}
func (e *hubRoutingEngine) CancelAll()           { e.inner.CancelAll() }
func (e *hubRoutingEngine) SetPaused(paused bool) { e.inner.SetPaused(paused) }
func (e *hubRoutingEngine) IsPaused() bool        { return e.inner.IsPaused() }

func (e *hubRoutingEngine) ExecuteResolve(ctx context.Context, inc *core.Incident, approvedAction core.RecommendedAction) (*core.Incident, error) {
	if e.hub == nil || inc == nil || inc.NodeID == "" || inc.NodeID == e.localNode {
		return e.inner.ExecuteResolve(ctx, inc, approvedAction)
	}
	if e.IsPaused() {
		return inc, agent.ErrPaused
	}

	req, nextStatus, err := buildRemoteActionRequest(inc, approvedAction)
	if err != nil {
		return inc, err
	}
	resp, err := e.hub.DispatchCommand(ctx, inc.NodeID, req)
	if err != nil {
		return inc, fmt.Errorf("dispatch %s to node %s: %w", req.Action, inc.NodeID, err)
	}
	now := time.Now().UTC()
	if e.store != nil {
		_ = e.store.SaveAgentStep(ctx, &core.AgentStep{
			ID:         newIncidentID(),
			IncidentID: inc.ID,
			StepNum:    1,
			Phase:      core.PhaseResolve,
			ToolName:   req.Action,
			ToolArgs:   mustMarshalJSON(req.Params),
			ToolOutput: truncate(firstNonEmpty(resp.Output, resp.Error), 2048),
			Reasoning:  fmt.Sprintf("dispatched remotely to node %s (ok=%v)", inc.NodeID, resp.OK),
			CreatedAt:  now,
		})
	}
	if !resp.OK {
		return inc, fmt.Errorf("remote %s on %s failed: %s", req.Action, inc.NodeID, resp.Error)
	}
	inc.Status = nextStatus
	inc.UpdatedAt = now
	if e.store != nil {
		_ = e.store.UpdateIncidentStatus(ctx, inc.ID, nextStatus)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    inc,
			TS:         now,
		})
	}
	return inc, nil
}

func buildRemoteActionRequest(inc *core.Incident, action core.RecommendedAction) (core.CommandRequest, string, error) {
	req := core.CommandRequest{
		ID:         newIncidentID(),
		NodeID:     inc.NodeID,
		IncidentID: inc.ID,
	}
	switch action {
	case core.ActionDisableService:
		unit, err := extractServiceUnit(inc)
		if err != nil {
			return req, "", err
		}
		req.Action = "systemd_action"
		req.Params = map[string]any{"op": "disable", "unit": unit, "incident_id": inc.ID}
		return req, core.IncidentStatusResolved, nil
	case core.ActionFreeze:
		pid := extractTargetPID(inc)
		if pid <= 1 {
			return req, "", fmt.Errorf("cannot freeze on node %s: no valid PID found in incident %s", inc.NodeID, inc.ID)
		}
		req.Action = "freeze_process"
		req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
		return req, core.IncidentStatusContained, nil
	case core.ActionContain:
		if ip := extractTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if pid := extractTargetPID(inc); pid > 1 {
			req.Action = "freeze_process"
			req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		if unit, err := extractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "stop", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusContained, nil
		}
		return req, "", fmt.Errorf("cannot contain on node %s: no target IP, PID, or systemd unit found in incident %s", inc.NodeID, inc.ID)
	case core.ActionResolve:
		if unit, err := extractServiceUnit(inc); err == nil {
			req.Action = "systemd_action"
			req.Params = map[string]any{"op": "restart", "unit": unit, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if ip := extractTargetIP(inc); ip != "" {
			req.Action = "firewall_action"
			req.Params = map[string]any{"op": "block_ip", "ip": ip, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		if pid := extractTargetPID(inc); pid > 1 {
			req.Action = "freeze_process"
			req.Params = map[string]any{"op": "freeze", "pid": pid, "incident_id": inc.ID}
			return req, core.IncidentStatusResolved, nil
		}
		return req, "", fmt.Errorf("cannot resolve remotely on node %s: no actionable target found in incident %s", inc.NodeID, inc.ID)
	default:
		return req, "", fmt.Errorf("unsupported remote action %q for node %s", action, inc.NodeID)
	}
}

var (
	reUnitToken = regexp.MustCompile(`(?i)\b([a-zA-Z0-9@_.-]+\.(?:service|socket|timer))\b`)
	reSafeUnit  = regexp.MustCompile(`^[a-zA-Z0-9@_.:-]+$`)
	rePIDToken  = regexp.MustCompile(`(?i)\bpid[:=\s]+(\d+)\b`)
)

func isSafeUnitName(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && !strings.HasPrefix(s, "-") && len(s) <= 128 && reSafeUnit.MatchString(s)
}

func extractServiceUnit(inc *core.Incident) (string, error) {
	if inc == nil {
		return "", errors.New("incident required")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		for _, k := range []string{"unit", "service", "systemd_unit", "name"} {
			if v, ok := raw[k].(string); ok && isSafeUnitName(v) {
				return strings.TrimSpace(v), nil
			}
		}
	}
	for _, field := range []string{inc.ProposedPlan, inc.Evidence, inc.Title} {
		if m := reUnitToken.FindStringSubmatch(field); len(m) > 1 && isSafeUnitName(m[1]) {
			return m[1], nil
		}
	}
	title := strings.TrimSpace(inc.Title)
	if isSafeUnitName(title) {
		return title, nil
	}
	return "", fmt.Errorf("no valid systemd unit found in incident %s", inc.ID)
}

func extractTargetPID(inc *core.Incident) int {
	if inc == nil {
		return 0
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		switch v := raw["pid"].(type) {
		case float64:
			if v > 1 {
				return int(v)
			}
		case string:
			if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p > 1 {
				return p
			}
		}
	}
	for _, field := range []string{inc.Evidence, inc.ProposedPlan, inc.Title} {
		if m := rePIDToken.FindStringSubmatch(field); len(m) > 1 {
			if p, err := strconv.Atoi(m[1]); err == nil && p > 1 {
				return p
			}
		}
	}
	return 0
}

func extractTargetIP(inc *core.Incident) string {
	if inc == nil {
		return ""
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(inc.Evidence), &raw); err == nil {
		for _, k := range []string{"ip", "remote_ip", "src_ip", "attacker_ip"} {
			if v, ok := raw[k].(string); ok {
				if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
					return addr.String()
				}
			}
		}
	}
	return ""
}

func mustMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func deadmanSweepLoop(ctx context.Context, j *policy.Journal) {
	if j == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if reverted, err := j.RevertExpiredDeadman(ctx); err != nil {
				slog.Warn("deadman sweep failed", "err", err)
			} else if reverted > 0 {
				slog.Info("auto-reverted expired deadman action(s)", "count", reverted)
			}
		}
	}
}

func dailyDigestLoop(ctx context.Context, bot *telegram.Bot, hourUTC int) {
	if bot == nil {
		return
	}
	if hourUTC < 0 || hourUTC > 23 {
		hourUTC = 8
	}
	for {
		now := time.Now().UTC()
		next := time.Date(now.Year(), now.Month(), now.Day(), hourUTC, 0, 0, 0, time.UTC)
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		timer := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			dCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := bot.SendDailyDigest(dCtx); err != nil {
				slog.Warn("daily digest send failed", "err", err)
			}
			cancel()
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
			var ev core.SignedEvent
			switch p := busEv.Payload.(type) {
			case core.SignedEvent:
				ev = p
			case *core.SignedEvent:
				if p == nil {
					continue
				}
				ev = *p
			default:
				continue
			}
			if strings.HasPrefix(strings.ToUpper(ev.EventType), "MAYDAY") {
				// hub.Server already emits a critical incident and triggers OnMayday.
				continue
			}
			if !strings.HasPrefix(ev.EventType, "signal:") {
				continue
			}
			var sig core.Signal
			if err := json.Unmarshal([]byte(ev.PayloadJSON), &sig); err != nil {
				slog.Debug("unmarshal remote signed signal failed", "node", ev.NodeID, "seq", ev.Seq, "err", err)
				continue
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
	}
}

func externalProbeLoop(ctx context.Context, hubSrv *hub.Server, st core.Store, eventBus core.EventBus) {
	if hubSrv == nil || st == nil {
		return
	}
	runOnce := func() {
		baselines, err := st.ListBaselines(ctx, "hub:probe_url:")
		if err != nil {
			return
		}
		for _, b := range baselines {
			nodeID := strings.TrimPrefix(b.Key, "hub:probe_url:")
			target := strings.TrimSpace(strings.Trim(b.ValueJSON, `"`))
			if nodeID == "" || target == "" {
				continue
			}
			pCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			res, _ := hubSrv.ProbeNodeExternal(pCtx, target)
			cancel()
			_ = st.SetBaseline(ctx, "hub:probe_result:"+nodeID, mustMarshalJSON(res))
			if eventBus != nil {
				eventBus.Publish(core.BusEvent{
					Type:    "node_probe",
					NodeID:  nodeID,
					Payload: res,
					TS:      res.CheckedAt,
				})
			}
		}
	}

	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			runOnce()
		case <-ticker.C:
			runOnce()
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

	if sig.Fingerprint != "" {
		if existing, err := st.GetIncidentByFingerprint(ctx, sig.NodeID, sig.Fingerprint); err == nil && existing != nil {
			if existing.Status == core.IncidentStatusOpen || existing.Status == core.IncidentStatusResolving {
				existing.Evidence = evidence
				existing.UpdatedAt = now
				if sig.Severity == core.SeverityCritical {
					existing.Severity = core.SeverityCritical
				}
				_ = st.SaveIncident(ctx, existing)
				return existing, false
			}
		}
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
	if err := st.SaveIncident(ctx, inc); err != nil {
		slog.Warn("save incident failed", "err", err)
		return nil, false
	}
	return inc, true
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

