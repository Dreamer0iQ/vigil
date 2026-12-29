//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execd"
	"vigil/internal/hub"
	"vigil/internal/policy"
	"vigil/internal/tools"
)

const (
	defaultNodeGoMemLimitBytes int64 = 128 << 20
	systemConfigPath                 = "/etc/vigil/config.yaml"
	systemDataDir                    = "/var/lib/vigil"
	telemetrySendTimeout             = 15 * time.Second
	telemetryVulnsSendTimeout        = 30 * time.Second
)

func runAgentDaemon(ctx context.Context, opts agentOptions) error {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(defaultNodeGoMemLimitBytes)
	}

	cfgPath := resolveAgentConfigPath(opts.ConfigPath)
	cfg, err := loadAgentConfig(cfgPath)
	if err != nil {
		return fmt.Errorf("load config %s: %w", cfgPath, err)
	}
	if strings.TrimSpace(cfg.Hub.URL) == "" {
		return errors.New("hub.url is required for vigil-agent (configure hub.url in config.yaml)")
	}
	cfg.Role = core.RoleNode

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir %s: %w", cfg.DataDir, err)
	}

	nodeID := strings.TrimSpace(cfg.NodeName)
	if nodeID == "" {
		if hn, hErr := os.Hostname(); hErr == nil && hn != "" {
			nodeID = hn
		} else {
			nodeID = "local"
		}
		cfg.NodeName = nodeID
	}

	eventBus := bus.New()
	guard := policy.NewGuard(cfg)
	seedInfraLiterals(guard, cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(cfg.DataDir, nil, cfg.Security.DeadmanMinutes)
	journal.SetLocalNodeID(nodeID)
	journal.SetConfigPath(cfgPath)
	defer journal.Close()

	watchLogs := cfg.Security.WatchLogPaths
	if len(watchLogs) == 0 {
		watchLogs = []string{"/var/log/auth.log", "/var/log/secure"}
	}
	accessLogs := []string{"/var/log/nginx/access.log", "/var/log/caddy/access.log"}

	survival := collector.NewSurvivalCollector(nodeID, safeDuration(cfg.Intervals.SurvivalSec, 10*time.Second), guard)
	exposure := collector.NewExposureCollector(nodeID, safeDuration(cfg.Intervals.ExposureSec, 30*time.Second))
	services := collector.NewServicesCollector(nodeID, safeDuration(cfg.Intervals.ServicesSec, 30*time.Second))
	intrusion := collector.NewIntrusionCollector(nodeID, safeDuration(cfg.Intervals.IntrusionSec, 60*time.Second), guard, cfg.Security.CanaryPaths, watchLogs)
	intrusion.SetAutoFreeze(cfg.Security.AutoFreezeEnabled)
	intrusion.SetDataDir(cfg.DataDir)
	intrusion.SetConfigDir(filepath.Dir(cfgPath))
	intrusion.AddKeyPaths(
		filepath.Join(cfg.DataDir, "keys"),
		filepath.Join(cfg.DataDir, "tls"),
		"/etc/vigil/vigil.env",
	)
	fbs := newFileBaselineStore(filepath.Join(cfg.DataDir, "baselines.json"))
	fbs.SetOnSelfWrite(func(p string) {
		intrusion.SuppressSelfWrite(p, 3*time.Second)
	})
	intrusion.SetBaselineStore(fbs)

	vulns := collector.NewVulnsCollector(nodeID, safeDuration(cfg.Intervals.VulnsHours*3600, 6*time.Hour), filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)
	ddosLogs := collector.NewDDOSLogsCollector(nodeID, safeDuration(cfg.Intervals.DDOSec, 15*time.Second), guard, watchLogs, accessLogs)
	ddosLogs.SeedOwnerIPsFromRecentLogs(ctx)
	cronCollector := collector.NewCronCollector(nodeID, 5*time.Minute)

	localReg := tools.NewRegistry(tools.Deps{
		NodeID:    nodeID,
		DataDir:   cfg.DataDir,
		Guard:     guard,
		Journal:   journal,
		Redactor:  redactor,
		Survival:  survival,
		Exposure:  exposure,
		Services:  services,
		Intrusion: intrusion,
		Vulns:     vulns,
	})

	var (
		effectiveReg core.ToolRegistry = localReg
		execClient   *execd.Client
	)
	if sock := strings.TrimSpace(opts.ExecdSocket); sock != "" {
		execClient = execd.NewClient(sock)
		effectiveReg = execd.NewDelegatingRegistry(localReg, execClient)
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

	cmdReg := newAgentCommandRegistry(effectiveReg, services, journal)

	manager := collector.NewManager(nil, eventBus, 10*time.Minute)
	manager.Register(survival)
	manager.Register(exposure)
	manager.Register(services)
	manager.Register(intrusion)
	manager.Register(vulns)
	manager.Register(ddosLogs)
	manager.Register(cronCollector)

	keyFile := strings.TrimSpace(cfg.Hub.KeyPath)
	if keyFile == "" {
		keyFile = filepath.Join(cfg.DataDir, "keys", "node.key")
	}
	pub, priv, err := hub.LoadOrCreateKeyPair(keyFile)
	if err != nil {
		return fmt.Errorf("load/create node keypair %s: %w", keyFile, err)
	}
	slog.Info("vigil-agent identity ready",
		"node", nodeID,
		"uid", os.Geteuid(),
		"unprivileged", os.Geteuid() != 0,
		"fingerprint", hub.PubKeyFingerprint(pub),
		"execd_delegation", execClient != nil,
		"version", Version,
	)

	tokPath := filepath.Join(cfg.DataDir, "keys", "join.token")
	joinTok := consumeJoinToken(tokPath)

	var cfgSaveMu sync.Mutex
	suppressSelfWrite := func(path string) {
		if strings.TrimSpace(path) != "" {
			intrusion.SuppressSelfWrite(path, 3*time.Second)
		}
	}

	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:          cfg.Hub.URL,
		NodeID:          nodeID,
		NodeName:        nodeID,
		JoinToken:       joinTok,
		PrivateKey:      priv,
		KeyPath:         keyFile,
		WALPath:         filepath.Join(cfg.DataDir, "pending_events.jsonl"),
		PinnedHubFP:     cfg.Hub.PinnedHubFP,
		TLSCertFP:       cfg.Hub.HubTLSCertFP,
		TLSCAFile:       cfg.Hub.TLSCAFile,
		AllowTOFU:       false,
		AllowInsecureWS: cfg.Hub.AllowInsecureWS,
		Tools:           cmdReg,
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
				slog.Warn("failed to persist pinned hub TLS fingerprint", "path", cfgPath, "err", err)
			}
		},
		OnEnrolled: func() {
			suppressSelfWrite(tokPath)
			if err := os.Remove(tokPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("failed to delete join token", "path", tokPath, "err", err)
			}
		},
	})
	if err != nil {
		_, _ = journal.RevertExpiredDeadman(ctx)
		return fmt.Errorf("init hub node client: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			slog.Warn("hub client close failed", "err", err)
		}
	}()

	buildSnap := func(sCtx context.Context) *core.NodeSnapshot {
		return &core.NodeSnapshot{
			NodeID:      nodeID,
			CollectedAt: time.Now().UTC(),
			Services:    services.LatestServices(),
			Ports:       exposure.LatestPorts(),
			CronJobs:    cronCollector.Snapshot(sCtx),
		}
	}

	cmdReg.SetScanHandlers(
		func(sCtx context.Context) (int, error) {
			sigs := manager.CollectOnce(sCtx)
			snapCtx, cancel := context.WithTimeout(sCtx, telemetrySendTimeout)
			snap := buildSnap(snapCtx)
			cancel()
			if err := client.SendTelemetry(sCtx, snap, nil, nil); err != nil {
				slog.Debug("node scan snapshot push deferred", "err", err)
			}
			return len(sigs), nil
		},
		func(vCtx context.Context) ([]core.VulnFinding, bool, error) {
			if _, err := vulns.Collect(vCtx); err != nil {
				return nil, false, err
			}
			return vulns.LatestVulns(), vulns.LastScanComplete(), nil
		},
	)

	journal.SetOnReverted(func(rec core.ActionRecord) {
		rCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := client.EmitActionReverted(rCtx, rec.ID, string(rec.Status), "deadman_timeout"); err != nil {
			slog.Warn("emit action_reverted failed", "action", rec.ID, "err", err)
		}
	})
	if reverted, rErr := journal.RevertExpiredDeadman(ctx); rErr != nil {
		slog.Warn("startup deadman sweep failed", "err", rErr)
	} else if reverted > 0 {
		slog.Warn("auto-reverted expired Dead-Man's Switch action(s) on startup", "count", reverted)
	}

	intrusion.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		mCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = client.SendMayday(mCtx, "mayday:"+sig.Source, map[string]any{
			"signal": sig,
			"pid":    pid,
			"froze":  froze,
		})
	})

	manager.SetSignalHandlerWithResult(func(sCtx context.Context, sig core.Signal) bool {
		if services.Phase() != core.DeployNormal && !sig.ForceImmediate && sig.Severity != core.SeverityCritical {
			return false
		}
		ev, err := client.EnqueueEvent(sCtx, "signal:"+sig.Source, sig)
		if err != nil {
			slog.Debug("node event buffered/failed", "err", err, "buffered", ev != nil)
			return ev != nil
		}
		return true
	})

	var wg sync.WaitGroup
	if urls := collectInfraURLs(cfg); len(urls) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
			defer rCancel()
			guard.AddProtectedInfraHostURLs(rCtx, urls...)
		}()
	}

	if execClient != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			relayExecdMaydayLoop(ctx, nodeID, execClient, client)
		}()
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := intrusion.StartCanaryWatcher(ctx); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("canary watcher exited", "err", err)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				_, _ = journal.RevertExpiredDeadman(sCtx)
				cancel()
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		manager.Start(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("hub node client exited", "err", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		agentTelemetryLoop(ctx, client, survival, vulns, buildSnap, 5*time.Second, 60*time.Second)
	}()

	<-ctx.Done()
	slog.Info("shutting down vigil-agent...")
	wg.Wait()
	return nil
}

func relayExecdMaydayLoop(ctx context.Context, nodeID string, execClient *execd.Client, hubClient *hub.NodeClient) {
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := execClient.StreamMaydayEvents(ctx, func(ev execd.MaydayEvent) {
			sig := core.Signal{
				Source:         "intrusion",
				NodeID:         nodeID,
				Fingerprint:    fmt.Sprintf("mayday:%s:%s:%d", nodeID, ev.Path, ev.PID),
				Title:          fmt.Sprintf("MAYDAY (execd/%s): %s accessed (%s) by PID %d (%s)", ev.Backend, ev.Path, ev.Access, ev.PID, ev.Process),
				Severity:       core.SeverityCritical,
				ForceImmediate: true,
				RawData: map[string]any{
					"path":    ev.Path,
					"pid":     ev.PID,
					"process": ev.Process,
					"access":  ev.Access,
					"backend": ev.Backend,
					"mayday":  true,
				},
				TS: ev.TS,
			}
			mCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if sendErr := hubClient.SendMayday(mCtx, "mayday:intrusion", map[string]any{
				"signal": sig,
				"pid":    ev.PID,
				"froze":  false,
			}); sendErr != nil {
				slog.Warn("execd mayday relay to hub failed", "err", sendErr)
			}
		})
		if ctx.Err() != nil {
			return
		}
		slog.Debug("execd mayday stream disconnected; retrying", "backoff", backoff, "err", err)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func agentTelemetryLoop(
	ctx context.Context,
	client *hub.NodeClient,
	survival *collector.SurvivalCollector,
	vulns *collector.VulnsCollector,
	buildSnap func(context.Context) *core.NodeSnapshot,
	initialDelay, interval time.Duration,
) {
	var lastVulnGen uint64
	var sentVulnsOnce bool

	pushOnce := func() {
		snapCtx, snapCancel := context.WithTimeout(ctx, telemetrySendTimeout)
		snap := buildSnap(snapCtx)
		snapCancel()

		var metrics *core.SurvivalMetrics
		if m := survival.Latest(); !m.Timestamp.IsZero() {
			mc := m
			metrics = &mc
		}

		var (
			sendVulns     []core.VulnFinding
			vulnsComplete bool
			sendingVulns  bool
		)
		gen := vulns.Generation()
		if !sentVulnsOnce || gen != lastVulnGen {
			sendVulns = vulns.LatestVulns()
			vulnsComplete = vulns.LastScanComplete()
			sendingVulns = len(sendVulns) > 0 || vulnsComplete
		}

		timeout := telemetrySendTimeout
		if sendingVulns && len(sendVulns) > 0 {
			timeout = telemetryVulnsSendTimeout
		}
		tCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		var err error
		if sendingVulns {
			err = client.SendTelemetryWithVulnComplete(tCtx, snap, metrics, sendVulns, vulnsComplete)
		} else {
			err = client.SendTelemetryWithVulnComplete(tCtx, snap, metrics, nil, false)
		}
		if err != nil {
			if !errors.Is(err, hub.ErrNotConnected) && !errors.Is(err, context.Canceled) {
				slog.Warn("agent telemetry push failed", "err", err)
			}
			return
		}
		if sendingVulns {
			lastVulnGen = gen
			sentVulnsOnce = true
		}
	}

	t := time.NewTimer(initialDelay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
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

func resolveAgentConfigPath(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if env := strings.TrimSpace(os.Getenv("VIGIL_CONFIG")); env != "" {
		return env
	}
	if fi, err := os.Stat(systemConfigPath); err == nil && !fi.IsDir() {
		return systemConfigPath
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "vigil", "config.yaml")
	}
	return systemConfigPath
}

func loadAgentConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err == nil {
		if strings.TrimSpace(cfg.DataDir) == "" {
			cfg.DataDir = systemDataDir
		}
		return cfg, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.DefaultConfig()
		cfg.Role = core.RoleNode
		cfg.DataDir = systemDataDir
		cfg.ApplyEnvOverrides()
		return cfg, nil
	}
	return nil, err
}

func consumeJoinToken(tokPath string) string {
	if tok := strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN")); tok != "" {
		_ = os.Unsetenv("VIGIL_JOIN_TOKEN")
		return tok
	}
	if raw, err := os.ReadFile(tokPath); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

func safeDuration(sec int, fallback time.Duration) time.Duration {
	if sec <= 0 {
		return fallback
	}
	return time.Duration(sec) * time.Second
}

func collectInfraURLs(cfg *config.Config) []string {
	var out []string
	if s := strings.TrimSpace(cfg.Hub.URL); s != "" {
		out = append(out, s)
	}
	return out
}

func seedInfraLiterals(guard *policy.Guard, cfg *config.Config) {
	for _, raw := range collectInfraURLs(cfg) {
		host := strings.TrimSpace(raw)
		if strings.Contains(host, "://") {
			if u, err := url.Parse(host); err == nil {
				host = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if _, err := netip.ParseAddr(host); err == nil {
			guard.AddProtectedInfraIPs(host)
		}
	}
}
