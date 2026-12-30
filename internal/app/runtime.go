package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/agent"
	"vigil/internal/cloud"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execd"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/web"
)

// RunOptions configures optional runtime overrides for RunWithOptions.
type RunOptions struct {
	// ExecdSocket optionally delegates local privileged actions (and local
	// confirm_action / undo_action) over a Unix domain socket to vigil-execd.
	ExecdSocket string
}

// Run starts vigil in the configured role (solo, hub, or node) and blocks until
// ctx is canceled or a fatal server error occurs.
func Run(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return RunWithOptions(ctx, cfg, cfgPath, RunOptions{})
}

// RunWithExecdSocket starts vigil with local privileged actions delegated to execdSocket.
func RunWithExecdSocket(ctx context.Context, cfg *config.Config, cfgPath, execdSocket string) error {
	return RunWithOptions(ctx, cfg, cfgPath, RunOptions{ExecdSocket: execdSocket})
}

// RunWithOptions starts vigil in the configured role with optional runtime overrides.
func RunWithOptions(ctx context.Context, cfg *config.Config, cfgPath string, opts RunOptions) error {
	if cfg == nil {
		return errors.New("config is required")
	}
	role := cfg.Role
	if role == "" {
		role = core.RoleSolo
		cfg.Role = role
	}

	switch role {
	case core.RoleNode:
		return runNodeWithOptions(ctx, cfg, cfgPath, opts)
	case core.RoleHub:
		return runBrainWithOptions(ctx, cfg, cfgPath, true, opts)
	case core.RoleSolo:
		return runBrainWithOptions(ctx, cfg, cfgPath, false, opts)
	default:
		return fmt.Errorf("unsupported role %q (expected solo, hub, or node)", role)
	}
}

func runSolo(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return runBrainWithOptions(ctx, cfg, cfgPath, false, RunOptions{})
}

func runHub(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return runBrainWithOptions(ctx, cfg, cfgPath, true, RunOptions{})
}

func consumeJoinToken(cfg *config.Config) string {
	joinTok := strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN"))
	_ = os.Unsetenv("VIGIL_JOIN_TOKEN")
	if joinTok != "" {
		return joinTok
	}
	if cfg == nil {
		return ""
	}
	if raw, err := os.ReadFile(JoinTokenPath(cfg)); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func runNode(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return runNodeWithOptions(ctx, cfg, cfgPath, RunOptions{})
}

func runNodeWithOptions(ctx context.Context, cfg *config.Config, cfgPath string, opts RunOptions) error {
	if strings.TrimSpace(cfg.Hub.URL) == "" {
		return errors.New("hub.url is required for node role (run 'vigil setup --join <hub_url> --token <token>')")
	}

	slog.Info("starting vigil", "role", "node", "node", cfg.NodeName)

	sub, err := BuildSubsystems(ctx, cfg, cfgPath, false)
	if err != nil {
		return err
	}
	defer sub.Close()

	keyFile := NodeKeyPath(cfg)
	pub, priv, err := hub.LoadOrCreateKeyPair(keyFile)
	if err != nil {
		return fmt.Errorf("load/create node keypair %s: %w", keyFile, err)
	}
	slog.Info("node identity ready", "fingerprint", hub.PubKeyFingerprint(pub))

	tokPath := JoinTokenPath(cfg)
	joinTok := consumeJoinToken(cfg)

	var (
		localReg    core.ToolRegistry
		execClient  *execd.Client
		nodeJournal = sub.Journal
	)
	if sub.Registry != nil {
		localReg = sub.Registry
	}
	if sock := strings.TrimSpace(opts.ExecdSocket); sock != "" {
		execClient = execd.NewClient(sock)
		localReg = execd.NewDelegatingRegistry(localReg, execClient)
		nodeJournal = nil
		pingCtx, pingCancel := context.WithTimeout(ctx, 3*time.Second)
		if health, pErr := execClient.Ping(pingCtx); pErr != nil {
			slog.Warn("vigil-execd socket not yet reachable; privileged actions will retry per call", "socket", sock, "err", pErr)
		} else {
			slog.Info("connected to vigil-execd privilege-separated helper",
				"socket", sock,
				"execd_pid", health.PID,
				"peer_uid", health.PeerUID,
				"fanotify_active", health.Fanotify.Active,
			)
		}
		pingCancel()
	}

	nodeCmdReg := newNodeCommandRegistry(localReg, sub.Services, nodeJournal)

	var cfgSaveMu sync.Mutex
	suppressSelfWrite := func(path string) {
		if sub.Intrusion != nil && strings.TrimSpace(path) != "" {
			sub.Intrusion.SuppressSelfWrite(path, 3*time.Second)
		}
	}
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:          cfg.Hub.URL,
		NodeID:          cfg.NodeName,
		NodeName:        cfg.NodeName,
		JoinToken:       joinTok,
		PrivateKey:      priv,
		KeyPath:         keyFile,
		WALPath:         filepath.Join(cfg.DataDir, "pending_events.jsonl"),
		PinnedHubFP:     cfg.Hub.PinnedHubFP,
		TLSCertFP:       cfg.Hub.HubTLSCertFP,
		TLSCAFile:       cfg.Hub.TLSCAFile,
		AllowTOFU:       false,
		AllowInsecureWS: cfg.Hub.AllowInsecureWS,
		Tools:           nodeCmdReg,
		CloudProvider:   cfg.Cloud.Provider,
		CloudInstanceID: cfg.Cloud.InstanceID,
		Logger:          slog.Default(),
		OnSelfWrite:     suppressSelfWrite,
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
			suppressSelfWrite(cfgPath)
			if err := cfg.Save(cfgPath); err != nil {
				slog.Warn("failed to persist pinned hub fingerprint", "path", cfgPath, "err", err)
			} else {
				slog.Info("pinned hub fingerprint (TOFU)", "fp", fp, "path", cfgPath)
			}
		},
		OnTLSCertPinned: func(fp string) {
			fp = strings.TrimSpace(fp)
			if fp == "" {
				return
			}
			cfgSaveMu.Lock()
			defer cfgSaveMu.Unlock()
			if cfg.Hub.HubTLSCertFP == fp {
				return
			}
			cfg.Hub.HubTLSCertFP = fp
			suppressSelfWrite(cfgPath)
			if err := cfg.Save(cfgPath); err != nil {
				slog.Warn("failed to persist pinned hub TLS cert fingerprint", "path", cfgPath, "err", err)
			} else {
				slog.Info("pinned hub TLS cert fingerprint (TOFU)", "fp", fp, "path", cfgPath)
			}
		},
		OnEnrolled: func() {
			suppressSelfWrite(tokPath)
			if err := os.Remove(tokPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("failed to delete single-use join token", "path", tokPath, "err", err)
			} else if err == nil {
				slog.Info("removed single-use join token after enrollment", "path", tokPath)
			}
		},
	})
	if err != nil {
		// Even if hub client init fails, recover any locally expired Dead-Man's Switch actions.
		if execClient == nil && sub.Journal != nil {
			_, _ = sub.Journal.RevertExpiredDeadman(ctx)
		}
		return fmt.Errorf("init node client: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			slog.Warn("node client close failed", "err", err)
		}
	}()

	nodeCmdReg.SetScanHandlers(
		func(sCtx context.Context) (int, error) {
			sigs := sub.Manager.CollectOnce(sCtx)
			snapCtx, cancel := context.WithTimeout(sCtx, telemetrySendTimeout)
			snap := collectNodeSnapshot(snapCtx, cfg.NodeName, sub)
			cancel()
			snap.CollectedAt = time.Now().UTC()
			if err := client.SendTelemetry(sCtx, snap, nil, nil); err != nil {
				slog.Debug("node scan immediate snapshot push failed", "node", cfg.NodeName, "err", err)
			}
			return len(sigs), nil
		},
		func(vCtx context.Context) ([]core.VulnFinding, bool, error) {
			if sub.Vulns == nil {
				return nil, false, errors.New("vulnerability collector disabled")
			}
			if _, err := sub.Vulns.Collect(vCtx); err != nil {
				return nil, false, err
			}
			return sub.Vulns.LatestVulns(), sub.Vulns.LastScanComplete(), nil
		},
	)

	if execClient == nil && sub.Journal != nil {
		sub.Journal.SetOnReverted(func(rec core.ActionRecord) {
			rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := client.EmitActionReverted(rCtx, rec.ID, string(rec.Status), "deadman_timeout"); err != nil {
				slog.Warn("emit action_reverted failed", "action", rec.ID, "status", rec.Status, "err", err)
			}
		})
		// Startup recovery sweep for any Dead-Man's Switch timers that expired while node was stopped.
		if reverted, rErr := sub.Journal.RevertExpiredDeadman(ctx); rErr != nil {
			slog.Warn("node startup deadman sweep failed", "err", rErr)
		} else if reverted > 0 {
			slog.Warn("auto-reverted expired Dead-Man's Switch action(s) on node startup", "count", reverted)
		}
	}

	if sub.DDOSLogs != nil {
		sub.DDOSLogs.SetOwnerNewIPCallback(func(ev collector.OwnerLoginEvent) {
			user, fp := parseOwnerSSHLine(ev.Line)
			payload := map[string]any{
				"node_id":     cfg.NodeName,
				"ip":          ev.IP,
				"user":        user,
				"fingerprint": fp,
				"line":        ev.Line,
				"ts":          ev.TS,
			}
			eCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if _, err := client.EnqueueEvent(eCtx, "owner_ssh_login", payload); err != nil {
				slog.Debug("node owner SSH login event buffered/failed", "err", err)
			}
		})
	}

	if sub.Intrusion != nil {
		sub.Intrusion.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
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
	}

	sub.Manager.SetSignalHandlerWithResult(makeNodeSignalHandler(sub.Services, client))

	slog.Info("dialing hub (outbound-only)", "hub_url", cfg.Hub.URL, "config", cfgPath)
	if cfg.Security.AutoFreezeEnabled {
		slog.Warn("auto-freeze enabled for non-interactive canary triggers")
	}

	var wg sync.WaitGroup
	if urls := collectConfiguredInfraURLs(cfg); len(urls) > 0 && sub.Guard != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
			defer rCancel()
			sub.Guard.AddProtectedInfraHostURLs(rCtx, urls...)
		}()
	}
	if sub.Intrusion != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sub.Intrusion.StartCanaryWatcher(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("canary watcher exited", "err", err)
			}
		}()
	}
	if execClient == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadmanSweepLoop(ctx, sub.Journal)
		}()
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		sub.Manager.Start(ctx)
	}()
	go func() {
		defer wg.Done()
		if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("node client exited", "err", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		telemetrySyncLoop(ctx, cfg.NodeName, client, sub, 5*time.Second, 60*time.Second)
	}()

	<-ctx.Done()
	slog.Info("shutting down node...")
	wg.Wait()
	return nil
}

// makeNodeSignalHandler wires node-mode Manager signal delivery to NodeClient.EnqueueEvent.
// When the Hub is offline, EnqueueEvent signs, buffers in ring, and fsyncs to pending_events.jsonl
// before returning (&ev, ErrNotConnected): returning ev != nil preserves Manager's 6h deduplication
// while truly dropped events (e.g. ErrOfflineBufferFull where ev == nil) still return false.
func makeNodeSignalHandler(svcs *collector.ServicesCollector, client *hub.NodeClient) func(context.Context, core.Signal) bool {
	return func(sCtx context.Context, sig core.Signal) bool {
		if svcs != nil && ShouldSuppressInDeployPhase(svcs.Phase(), sig) {
			return false
		}
		ev, err := client.EnqueueEvent(sCtx, "signal:"+sig.Source, sig)
		if err != nil {
			slog.Debug("node event buffered/failed", "err", err, "buffered", ev != nil)
			return ev != nil
		}
		return true
	}
}

func runBrain(ctx context.Context, cfg *config.Config, cfgPath string, enableHub bool) error {
	return runBrainWithOptions(ctx, cfg, cfgPath, enableHub, RunOptions{})
}

func runBrainWithOptions(ctx context.Context, cfg *config.Config, cfgPath string, enableHub bool, opts RunOptions) error {
	roleLabel := "solo"
	if enableHub {
		roleLabel = "hub"
	}
	slog.Info("starting vigil", "role", roleLabel, "node", cfg.NodeName)

	sub, err := BuildSubsystems(ctx, cfg, cfgPath, true)
	if err != nil {
		return err
	}
	defer sub.Close()

	return runBrainWithSubsystemsOpts(ctx, cfg, cfgPath, enableHub, sub, opts)
}

type httpServerLogWriter struct {
	logger *slog.Logger
}

func (w httpServerLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if msg == "" {
		return len(p), nil
	}
	l := w.logger
	if l == nil {
		l = slog.Default()
	}
	if strings.Contains(msg, "http: TLS handshake error") {
		l.Debug("http server tls handshake error", "msg", msg)
	} else {
		l.Warn("http server error", "msg", msg)
	}
	return len(p), nil
}

func newHTTPServerErrorLogger(logger *slog.Logger) *log.Logger {
	return log.New(httpServerLogWriter{logger: logger}, "", 0)
}

func buildWebHTTPServer(cfg *config.Config, handler http.Handler) (*http.Server, string, error) {
	webAddr := strings.TrimSpace(cfg.Web.Listen)
	if webAddr == "" {
		webAddr = "127.0.0.1:9090"
	}
	srv := &http.Server{
		Addr:              webAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          newHTTPServerErrorLogger(slog.Default()),
	}
	webTLSCert := strings.TrimSpace(cfg.Web.TLSCertPath)
	webTLSKey := strings.TrimSpace(cfg.Web.TLSKeyPath)
	switch {
	case webTLSCert == "" && webTLSKey == "":
		return srv, "http", nil
	case webTLSCert == "" || webTLSKey == "":
		return nil, "", errors.New("web TLS required: both web.tls_cert_path and web.tls_key_path must be set")
	default:
		tlsCfg, err := hub.NewStaticTLSServerConfig(webTLSCert, webTLSKey)
		if err != nil {
			return nil, "", fmt.Errorf("web static TLS setup: %w", err)
		}
		srv.TLSConfig = tlsCfg
		return srv, "https", nil
	}
}

func runBrainWithSubsystems(ctx context.Context, cfg *config.Config, cfgPath string, enableHub bool, sub *Subsystems) error {
	return runBrainWithSubsystemsOpts(ctx, cfg, cfgPath, enableHub, sub, RunOptions{})
}

func runBrainWithSubsystemsOpts(ctx context.Context, cfg *config.Config, cfgPath string, enableHub bool, sub *Subsystems, opts RunOptions) error {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	// Recover any crash-wedged 'resolving' incidents back to 'open' on startup.
	resetOrphanedResolvingIncidents(runCtx, sub.Store)

	execdSock := strings.TrimSpace(opts.ExecdSocket)
	var baseReg core.ToolRegistry
	if sub != nil && sub.Registry != nil {
		baseReg = sub.Registry
	}
	var (
		localReg   = baseReg
		execClient *execd.Client
	)
	if execdSock != "" {
		execClient = execd.NewClient(execdSock)
		localReg = execd.NewDelegatingRegistry(baseReg, execClient)
		pingCtx, pingCancel := context.WithTimeout(runCtx, 3*time.Second)
		if health, pErr := execClient.Ping(pingCtx); pErr != nil {
			slog.Warn("vigil-execd socket not yet reachable; local privileged actions will retry per call", "socket", execdSock, "err", pErr)
		} else {
			slog.Info("connected to vigil-execd privilege-separated helper",
				"socket", execdSock,
				"execd_pid", health.PID,
				"peer_uid", health.PeerUID,
				"fanotify_active", health.Fanotify.Active,
			)
		}
		pingCancel()
	}

	// Startup recovery sweep for any Dead-Man's Switch timers that expired while stopped.
	// When vigil-execd owns privileged execution, do not run unprivileged local root reverts.
	if execClient == nil && sub.Journal != nil {
		if reverted, rErr := sub.Journal.RevertExpiredDeadman(runCtx); rErr != nil {
			slog.Warn("startup deadman sweep failed", "err", rErr)
		} else if reverted > 0 {
			slog.Warn("auto-reverted expired Dead-Man's Switch action(s) on startup", "count", reverted)
		}
	}

	router := llm.NewRouter(cfg.Provider, sub.Store)
	webhook := NewAlertWebhookNotifier(cfg.Alerting.AlertWebhookURL, cfg.Alerting.AlertWebhookSecret)
	a := &App{
		cfg:          cfg,
		cfgPath:      cfgPath,
		ExecdSocket:  execdSock,
		sub:          sub,
		intrusion:    sub.Intrusion,
		router:       router,
		engine:       agent.New(router, localReg, sub.Store, sub.Bus),
		cloudCtrl:    cloud.New(cfg.Cloud),
		alertWebhook: webhook,
		lazyNotif:    &lazyNotifier{},
		triage:       newTriagePoolWithNodeQueueCap(defaultTriageWorkers, defaultTriageBufSize, defaultTriageMaxQueuedPerNode),
	}
	if execClient != nil {
		a.execdClient = execClient
		a.execdReg = localReg
		a.execdRegBase = baseReg
		a.execdRegSock = execdSock
	}
	a.ensureServices()
	router.SetUsageCallback(func(uCtx context.Context, u core.LLMUsage) {
		if nid := llm.NodeIDFromContext(uCtx); nid != "" && a.isRemoteNode(nid) && a.triage != nil {
			a.triage.recordRemoteNodeSpend(nid, u.CostUSD)
		}
	})
	a.notifierFn = func(nCtx context.Context, inc *core.Incident) {
		if a.alertWebhook != nil {
			if err := a.alertWebhook.NotifyIncident(nCtx, inc); err != nil {
				slog.Warn("alert webhook incident notify failed", "incident", inc.ID, "err", err)
			}
		}
	}
	a.wireDeadmanNotifier(runCtx)

	if enableHub {
		if err := a.initHub(runCtx); err != nil {
			return err
		}
		defer func() { _ = a.hubSrv.Close() }()
	}

	// Route remote-node AI triage, hunt, vuln assessment, chat, and verified resolve
	// through per-node remoteNodeRegistry engines backed by hubSrv.DispatchCommand.
	var hubDisp remoteDispatcher
	if a.hubSrv != nil {
		hubDisp = a.hubSrv
	}
	a.routedEngine = &hubRoutingEngine{
		inner:       a.engine,
		router:      router,
		baseTools:   localReg,
		localNode:   cfg.NodeName,
		hub:         hubDisp,
		store:       sub.Store,
		actionStore: a.actionStore(),
		bus:         sub.Bus,
		hasLLMKey:   a.hasLLMKey,
		onIncidentResolved: func(inc *core.Incident) {
			if sub.Manager != nil && inc != nil && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
				sub.Manager.ClearFingerprint(inc.Fingerprint)
			}
		},
	}

	a.tgBot = a.initTelegram(runCtx)
	a.triage.start(runCtx, a.triageIncident)

	sub.Manager.SetSignalHandlerWithResult(func(sCtx context.Context, sig core.Signal) bool {
		return a.ingestSignal(sCtx, sig, true)
	})

	if sub.Intrusion != nil {
		sub.Intrusion.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
			sig.ForceImmediate = true
			sig.Severity = core.SeverityCritical
			if sig.RawData == nil {
				sig.RawData = map[string]any{}
			}
			sig.RawData["pid"] = pid
			sig.RawData["froze"] = froze
			sub.Manager.Accept(runCtx, sig)
		})
	}

	webSrv := web.New(a.buildWebDeps())
	webHTTP, webScheme, err := buildWebHTTPServer(cfg, webSrv.Handler())
	if err != nil {
		return err
	}
	webAddr := webHTTP.Addr

	if strings.TrimSpace(cfg.Web.AuthToken) == "" {
		ephPath := filepath.Join(cfg.DataDir, "ephemeral_web_token")
		if cfg.DataDir != "" {
			a.suppressSelfWrite(ephPath, 3*time.Second)
			if wErr := writeFileAtomic0600(ephPath, []byte(webSrv.AuthToken()+"\n")); wErr == nil {
				defer func() {
					a.suppressSelfWrite(ephPath, 3*time.Second)
					_ = os.Remove(ephPath)
				}()
			} else {
				slog.Warn("failed to write ephemeral dashboard token", "path", ephPath, "err", wErr)
			}
		}
		slog.Warn("web.auth_token unset; ephemeral dashboard token generated for this session",
			"url", webScheme+"://"+webAddr,
			"hint", "run 'sudo vigil token' or set web.auth_token in config.yaml",
		)
	} else {
		slog.Info("dashboard ready", "url", webScheme+"://"+webAddr, "config", cfgPath)
	}
	if webHTTP.TLSConfig != nil {
		slog.Info("dashboard TLS ready (hot-reload enabled)", "cert", strings.TrimSpace(cfg.Web.TLSCertPath), "addr", webAddr)
	}
	if a.hasLLMKey() {
		slog.Info("llm provider configured", "preset", cfg.Provider.Preset, "model", cfg.Provider.Model)
	} else {
		slog.Info("llm provider unconfigured (deterministic Tier-0 mode)")
	}

	hubTLSCert := a.hubTLSCert
	hubTLSKey := a.hubTLSKey
	digestHourUTC := cfg.Telegram.DigestHourUTC
	retentionPolicy := cfg.Database.RetentionPolicy()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	if sub.Guard != nil {
		seedKnownNodeInfraIPs(runCtx, sub.Guard, sub.Store)
		if urls := collectConfiguredInfraURLs(cfg); len(urls) > 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rCtx, rCancel := context.WithTimeout(runCtx, 5*time.Second)
				defer rCancel()
				sub.Guard.AddProtectedInfraHostURLs(rCtx, urls...)
			}()
		}
	}

	if sub.Bus != nil && sub.Manager != nil {
		busCh, unsubBus := sub.Bus.Subscribe(64)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer unsubBus()
			for {
				select {
				case <-runCtx.Done():
					return
				case ev, ok := <-busCh:
					if !ok {
						return
					}
					if ev.Type != "incident_updated" {
						continue
					}
					if inc, ok := extractBusIncident(ev.Payload); ok && inc.Fingerprint != "" && !a.isRemoteNode(inc.NodeID) {
						switch inc.Status {
						case core.IncidentStatusResolved, core.IncidentStatusContained:
							sub.Manager.ClearFingerprint(inc.Fingerprint)
						}
					}
				}
			}
		}()
	}

	if sub.Intrusion != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sub.Intrusion.StartCanaryWatcher(runCtx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("canary watcher exited", "err", err)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		sub.Manager.Start(runCtx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		persistMetricsLoopWithRecovery(runCtx, sub.Survival, sub.Store, cfg.NodeName, sub.Bus, sub.Manager)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		persistLocalSnapshotLoop(runCtx, cfg.NodeName, sub, 5*time.Second, 60*time.Second)
	}()
	if execClient == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			deadmanSweepLoop(runCtx, sub.Journal)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		retentionLoop(runCtx, sub.Store, retentionPolicy, time.Minute, 24*time.Hour)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.updateCheckLoop(runCtx)
	}()

	if a.hubSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signedEventQueueLoopWithHandler(runCtx, a.signedEventCh, a.handleSignedEvent)
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			externalProbeLoop(runCtx, a.hubSrv, sub.Store, sub.Bus)
		}()
	}

	if a.tgBot != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.tgBot.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("telegram bot exited", "err", err)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			dailyDigestLoop(runCtx, a.tgBot, digestHourUTC)
		}()
	}

	if a.hubHTTP != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var serveErr error
			switch {
			case a.hubHTTP.TLSConfig != nil:
				ln, listenErr := net.Listen("tcp", a.hubHTTP.Addr)
				if listenErr != nil {
					serveErr = listenErr
				} else {
					serveErr = a.hubHTTP.ServeTLS(ln, "", "")
				}
			case hubTLSCert != "" && hubTLSKey != "":
				serveErr = a.hubHTTP.ListenAndServeTLS(hubTLSCert, hubTLSKey)
			default:
				serveErr = a.hubHTTP.ListenAndServe()
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("hub server: %w", serveErr)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		var serveErr error
		if webHTTP.TLSConfig != nil {
			ln, listenErr := net.Listen("tcp", webHTTP.Addr)
			if listenErr != nil {
				serveErr = listenErr
			} else {
				serveErr = webHTTP.ServeTLS(ln, "", "")
			}
		} else {
			serveErr = webHTTP.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web server: %w", serveErr)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		slog.Info("shutting down vigil...")
	case runErr = <-errCh:
		slog.Error("server error", "err", runErr)
	}
	runCancel()

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	webSrv.Close()
	_ = webHTTP.Shutdown(shutCtx)
	if a.hubHTTP != nil {
		_ = a.hubHTTP.Shutdown(shutCtx)
	}
	if a.hubSrv != nil {
		_ = a.hubSrv.Close()
	}
	if a.routedEngine != nil {
		a.routedEngine.CancelAll()
	} else {
		a.engine.CancelAll()
	}
	// Wait for signal producers (sub.Manager.Start, signedEventQueueLoop, HTTP/TG loops)
	// before draining triage and vulnAssessWG so Add(1) can never race with Wait().
	wg.Wait()
	if a.routedEngine != nil {
		a.routedEngine.CancelAll()
	} else {
		a.engine.CancelAll()
	}
	a.triage.wait()
	a.vulnAssessWG.Wait()
	return runErr
}
