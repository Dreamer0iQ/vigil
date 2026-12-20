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
	"os"
	"path/filepath"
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

type subsystems struct {
	cfg       *config.Config
	store     core.Store
	bus       core.EventBus
	guard     *policy.Guard
	redactor  *policy.Redactor
	journal   *policy.Journal
	survival  *collector.SurvivalCollector
	exposure  *collector.ExposureCollector
	services  *collector.ServicesCollector
	intrusion *collector.IntrusionCollector
	vulns     *collector.VulnsCollector
	ddosLogs  *collector.DDOSLogsCollector
	registry  *tools.Registry
	manager   *collector.Manager
}

func buildSubsystems(cfg *config.Config, openStore bool) (*subsystems, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = systemDataDir
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil && openStore {
		return nil, fmt.Errorf("create data dir %s: %w", cfg.DataDir, err)
	}

	var st core.Store
	if openStore {
		dbPath := filepath.Join(cfg.DataDir, "vigil.db")
		sqlStore, err := store.Open(dbPath)
		if err != nil {
			return nil, fmt.Errorf("open store %s: %w", dbPath, err)
		}
		st = sqlStore
	}

	eventBus := bus.New()
	guard := policy.NewGuard(cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(cfg.DataDir, st, cfg.Security.DeadmanMinutes)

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
		cfg:       cfg,
		store:     st,
		bus:       eventBus,
		guard:     guard,
		redactor:  redactor,
		journal:   journal,
		survival:  survival,
		exposure:  exposure,
		services:  services,
		intrusion: intrusion,
		vulns:     vulns,
		ddosLogs:  ddosLogs,
		registry:  registry,
		manager:   manager,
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

	sub, err := buildSubsystems(cfg, false)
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

	joinTok := strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN"))
	if joinTok == "" {
		if raw, err := os.ReadFile(joinTokenPath(cfg)); err == nil {
			joinTok = strings.TrimSpace(string(raw))
		}
	}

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

	sub, err := buildSubsystems(cfg, true)
	if err != nil {
		return err
	}
	defer sub.close()

	var cfgMu sync.RWMutex
	router := llm.NewRouter(cfg.Provider, sub.store)
	engine := agent.New(router, sub.registry, sub.store, sub.bus)
	cloudCtrl := cloud.New(cfg.Cloud)

	var (
		hubSrv     *hub.Server
		hubHTTP    *http.Server
		tgBot      *telegram.Bot
		workMu     sync.RWMutex
		workUntil  time.Time
		notifierFn = func(nCtx context.Context, inc *core.Incident) {}
		textFn     = func(nCtx context.Context, text string) {}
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

	execActionTool := func(aCtx context.Context, toolName string, args map[string]any) (string, error) {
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
			HubPrivKey:       priv,
			HeartbeatTimeout: hbTimeout,
			Logger:           slog.Default(),
			OnTamper: func(tCtx context.Context, node core.NodeInfo, reason string) {
				msg := fmt.Sprintf("CRITICAL: Node %s tampered — %s", node.Name, reason)
				textFn(tCtx, msg)
			},
			OnMayday: func(mCtx context.Context, node core.NodeInfo, ev core.SignedEvent) {
				msg := fmt.Sprintf("MAYDAY from node %s: %s (seq=%d)", node.Name, ev.EventType, ev.Seq)
				textFn(mCtx, msg)
			},
		})
		if err != nil {
			return fmt.Errorf("init hub server: %w", err)
		}
		hubSrv.Start(ctx)
		defer func() { _ = hubSrv.Close() }()

		listenAddr := cfg.Hub.Listen
		if strings.TrimSpace(listenAddr) == "" {
			listenAddr = "0.0.0.0:8443"
		}
		hubHTTP = &http.Server{
			Addr:              listenAddr,
			Handler:           hubSrv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		st.ok(os.Stdout, "hub identity %s", hubSrv.Fingerprint())
		if cfg.Hub.TLSCertPath != "" && cfg.Hub.TLSKeyPath != "" {
			st.ok(os.Stdout, "hub listening on https://%s (TLS)", listenAddr)
		} else {
			st.warn(os.Stdout, "hub listening on http://%s (plaintext WS; configure hub.tls_cert_path/tls_key_path for TLS)", listenAddr)
		}
	}

	// Wire Telegram bot if configured.
	if strings.TrimSpace(cfg.Telegram.BotToken) != "" {
		tgClient := telegram.NewClient(cfg.Telegram.BotToken)
		var hubDisp core.HubDispatcher
		if hubSrv != nil {
			hubDisp = hubSrv
		}
		tgBot = telegram.New(telegram.Options{
			Config:      cfg.Telegram,
			Client:      tgClient,
			Store:       sub.store,
			Agent:       engine,
			Hub:         hubDisp,
			Bus:         sub.bus,
			HubURL:      cfg.Hub.URL,
			NodeID:      cfg.NodeName,
			DailyBudget: cfg.Provider.DailyBudgetUSD,
			Logger:      log.New(os.Stderr, "[telegram] ", log.LstdFlags),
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
				OnUndo: func(uCtx context.Context, actionID string) (string, error) {
					rec, err := sub.journal.UndoAction(uCtx, actionID)
					if err != nil {
						return "", err
					}
					return fmt.Sprintf("Reverted %s (%s %s)", rec.ID, rec.ActionType, rec.Target), nil
				},
				OnUnban: func(uCtx context.Context, ip string) (string, error) {
					return execActionTool(uCtx, "firewall_action", map[string]any{"action": "unban", "ip": ip})
				},
				OnBanIP: func(bCtx context.Context, ip, reason string) error {
					_, err := execActionTool(bCtx, "crowdsec_ban", map[string]any{"ip": ip, "reason": reason})
					if err != nil {
						_, err = execActionTool(bCtx, "firewall_action", map[string]any{"action": "ban", "ip": ip, "reason": reason})
					}
					return err
				},
				OnTrust: func(tCtx context.Context, inc *core.Incident, days int) error {
					if inc == nil {
						return errors.New("incident required")
					}
					exp := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
					return sub.store.SaveTrustRule(tCtx, &core.TrustRule{
						ID:        newIncidentID(),
						Scope:     "fingerprint",
						MatchExpr: inc.Fingerprint,
						Note:      fmt.Sprintf("Trusted via Telegram for %dd", days),
						ExpiresAt: &exp,
						CreatedAt: time.Now().UTC(),
					})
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
					return execActionTool(dCtx, "systemd_action", map[string]any{"action": "disable", "unit": inc.Title})
				},
				OnCloudLock: func(cCtx context.Context, nodeID string) (string, error) {
					n := resolveNodeInfo(cCtx, nodeID)
					if err := cloudCtrl.FirewallLock(cCtx, n); err != nil {
						return "", err
					}
					return fmt.Sprintf("Cloud firewall locked for %s (%s)", n.Name, cloudCtrl.ProviderName()), nil
				},
				OnCloudSnapOff: func(cCtx context.Context, nodeID string) (string, error) {
					n := resolveNodeInfo(cCtx, nodeID)
					snap, err := cloudCtrl.Snapshot(cCtx, n)
					if err != nil {
						return "", err
					}
					if err := cloudCtrl.PowerOff(cCtx, n); err != nil {
						return "", fmt.Errorf("snapshot %s taken, poweroff failed: %w", snap, err)
					}
					return fmt.Sprintf("Snapshot %s created and %s powered off", snap, n.Name), nil
				},
			},
		})
		notifierFn = func(nCtx context.Context, inc *core.Incident) {
			if err := tgBot.NotifyIncident(nCtx, inc); err != nil {
				slog.Warn("telegram incident notify failed", "err", err)
			}
		}
		textFn = func(nCtx context.Context, text string) {
			if err := tgBot.NotifyText(nCtx, text); err != nil {
				slog.Warn("telegram text notify failed", "err", err)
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

	// Signal -> Incident persistence + bounded AI triage pipeline.
	sub.manager.SetSignalHandler(func(sCtx context.Context, sig core.Signal) {
		if shouldSuppressInDeployPhase(sub.services.Phase(), sig) {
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
		AgentEngine:     engine,
		HubDispatcher:   hubDisp,
		CloudController: cloudCtrl,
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
			_, err := sub.journal.UndoAction(uCtx, actionID)
			return err
		},
		ConfirmFn: func(cCtx context.Context, actionID string) error {
			return sub.journal.ConfirmAction(cCtx, actionID)
		},
		DisableServiceFn: func(dCtx context.Context, _ string, service string) error {
			_, err := execActionTool(dCtx, "systemd_action", map[string]any{"action": "disable", "unit": service})
			return err
		},
		RestoreServiceFn: func(rCtx context.Context, _ string, service string) error {
			_, err := execActionTool(rCtx, "systemd_action", map[string]any{"action": "enable", "unit": service})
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

	if tgBot != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tgBot.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("telegram bot exited", "err", err)
			}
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

