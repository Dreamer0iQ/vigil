package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
	"vigil/internal/telegram"
	"vigil/internal/web"
)

func (a *App) getDeployPhase() (core.DeployPhase, time.Time) {
	a.workMu.RLock()
	until := a.workUntil
	a.workMu.RUnlock()
	if a.sub != nil && a.sub.Services != nil {
		return a.sub.Services.Phase(), until
	}
	if time.Now().UTC().Before(until) {
		return core.DeployDeploying, until
	}
	return core.DeployNormal, until
}

func (a *App) deployPhaseForNode(nodeID string) core.DeployPhase {
	if p := a.remoteWorkPhase(nodeID); p != core.DeployNormal {
		return p
	}
	if (nodeID == "" || nodeID == a.localNodeName()) && a.sub != nil && a.sub.Services != nil {
		return a.sub.Services.Phase()
	}
	return core.DeployNormal
}

func (a *App) remoteWorkPhase(nodeID string) core.DeployPhase {
	now := time.Now().UTC()
	a.workMu.RLock()
	defer a.workMu.RUnlock()
	if now.Before(a.workUntil) {
		return core.DeployDeploying
	}
	if nodeID != "" && a.nodeWorkUntil != nil {
		if until, ok := a.nodeWorkUntil[nodeID]; ok && now.Before(until) {
			return core.DeployDeploying
		}
	}
	return core.DeployNormal
}

func (a *App) setWorkWindow(dur time.Duration) (core.DeployPhase, time.Time) {
	if dur <= 0 {
		dur = 30 * time.Minute
	}
	until := time.Now().UTC().Add(dur)
	if a.sub != nil && a.sub.Services != nil {
		a.sub.Services.SetDeployWindow(dur, "operator work window")
	}
	a.workMu.Lock()
	a.workUntil = until
	a.workMu.Unlock()
	a.broadcastWorkCommand("deploy", dur, "")
	if a.sub != nil && a.sub.Services != nil {
		return a.sub.Services.Phase(), until
	}
	return core.DeployDeploying, until
}

func (a *App) setNodeWorkWindow(nodeID string, dur time.Duration) time.Time {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "*" || nodeID == "all" {
		_, until := a.setWorkWindow(dur)
		return until
	}
	if dur <= 0 {
		dur = 30 * time.Minute
	}
	until := time.Now().UTC().Add(dur)
	if nodeID == a.localNodeName() && a.sub != nil && a.sub.Services != nil {
		a.sub.Services.SetDeployWindow(dur, "operator work window")
	}
	a.workMu.Lock()
	if a.nodeWorkUntil == nil {
		a.nodeWorkUntil = make(map[string]time.Time)
	}
	a.nodeWorkUntil[nodeID] = until
	a.workMu.Unlock()
	if a.isRemoteNode(nodeID) {
		a.broadcastWorkCommand("deploy", dur, nodeID)
	}
	return until
}

func (a *App) clearWorkWindow() {
	if a.sub != nil && a.sub.Services != nil {
		a.sub.Services.ClearDeployWindow()
	}
	a.workMu.Lock()
	a.workUntil = time.Time{}
	a.nodeWorkUntil = nil
	a.workMu.Unlock()
	a.broadcastWorkCommand("clear", 0, "")
}

func (a *App) clearNodeWorkWindow(nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || nodeID == "*" || nodeID == "all" {
		a.clearWorkWindow()
		return
	}
	if nodeID == a.localNodeName() && a.sub != nil && a.sub.Services != nil {
		a.sub.Services.ClearDeployWindow()
	}
	a.workMu.Lock()
	if a.nodeWorkUntil != nil {
		delete(a.nodeWorkUntil, nodeID)
	}
	a.workMu.Unlock()
	if a.isRemoteNode(nodeID) {
		a.broadcastWorkCommand("clear", 0, nodeID)
	}
}

func (a *App) broadcastWorkCommand(mode string, dur time.Duration, targetNode string) {
	if a.hubSrv == nil {
		return
	}
	params := map[string]any{
		"mode":         mode,
		"duration_sec": int(dur.Seconds()),
	}
	dispatchOne := func(nodeID string) {
		go func(id string) {
			dCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := a.hubSrv.DispatchCommand(dCtx, id, core.CommandRequest{
				ID:     newIncidentID(),
				NodeID: id,
				Action: "work",
				Params: params,
			}); err != nil {
				slog.Debug("remote work window dispatch skipped", "node", id, "mode", mode, "err", err)
			}
		}(nodeID)
	}
	if targetNode != "" {
		dispatchOne(targetNode)
		return
	}
	local := a.localNodeName()
	for _, n := range a.hubSrv.ListNodes() {
		if n.ID == "" || n.ID == local || n.Status != core.NodeStatusOnline {
			continue
		}
		dispatchOne(n.ID)
	}
}

func cleanAutoTLSHosts(hosts []string) []string {
	cleaned := make([]string, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if hostOnly, _, splitErr := net.SplitHostPort(h); splitErr == nil {
			h = hostOnly
		}
		h = strings.Trim(h, "[]")
		if h == "" || h == "0.0.0.0" || h == "::" {
			continue
		}
		cleaned = append(cleaned, h)
	}
	return cleaned
}

func hubAutoTLSHosts(cfg *config.Config) []string {
	var hosts []string
	if cfg != nil {
		if strings.TrimSpace(cfg.Hub.Listen) != "" {
			hosts = append(hosts, cfg.Hub.Listen)
		}
		if rawURL := strings.TrimSpace(cfg.Hub.URL); rawURL != "" {
			if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
				hosts = append(hosts, u.Hostname())
			}
		}
		if strings.TrimSpace(cfg.NodeName) != "" {
			hosts = append(hosts, cfg.NodeName)
		}
	}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		hosts = append(hosts, hn)
	}
	return hosts
}

func wrapAutoTLSGetCertificate(tlsCfg *tls.Config, suppress func()) {
	if tlsCfg == nil || tlsCfg.GetCertificate == nil || suppress == nil {
		return
	}
	baseGetCert := tlsCfg.GetCertificate
	var mu sync.RWMutex
	var notBefore, notAfter time.Time
	if initial, err := baseGetCert(nil); err == nil && initial != nil && initial.Leaf != nil {
		notBefore = initial.Leaf.NotBefore
		notAfter = initial.Leaf.NotAfter
	}
	const reuseThreshold = 30 * 24 * time.Hour
	tlsCfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		now := time.Now().UTC()
		mu.RLock()
		nb, na := notBefore, notAfter
		mu.RUnlock()
		if na.IsZero() || now.Before(nb) || na.Sub(now) <= reuseThreshold {
			suppress()
		}
		cert, err := baseGetCert(hello)
		if err == nil && cert != nil && cert.Leaf != nil {
			mu.Lock()
			notBefore = cert.Leaf.NotBefore
			notAfter = cert.Leaf.NotAfter
			mu.Unlock()
		}
		return cert, err
	}
}

func (a *App) initHub(ctx context.Context) error {
	listenAddr := a.cfg.Hub.Listen
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "0.0.0.0:8443"
	}

	// Enforce fail-closed TLS BEFORE starting hub.Server goroutines so misconfigured
	// hubs never leak background workers or silently serve plaintext WebSockets.
	certPath := strings.TrimSpace(a.cfg.Hub.TLSCertPath)
	keyPath := strings.TrimSpace(a.cfg.Hub.TLSKeyPath)
	var tlsCfg *tls.Config
	var caFP string
	switch {
	case certPath == "" && keyPath == "":
		if a.cfg.Hub.AutoTLS {
			tlsDir := filepath.Join(a.cfg.DataDir, "tls")
			a.suppressAutoTLSWrites(tlsDir, 3*time.Second)
			cfgTLS, fp, genCert, tlsErr := hub.NewAutoTLSServerConfig(tlsDir, cleanAutoTLSHosts(hubAutoTLSHosts(a.cfg)))
			if tlsErr != nil {
				return fmt.Errorf("hub auto-TLS setup: %w", tlsErr)
			}
			wrapAutoTLSGetCertificate(cfgTLS, func() {
				a.suppressAutoTLSWrites(tlsDir, 3*time.Second)
			})
			tlsCfg = cfgTLS
			caFP = fp
			certPath = genCert
			keyPath = filepath.Join(tlsDir, "tls.key")
			slog.Info("hub auto-TLS certificate ready (hot-reload enabled)", "cert", certPath, "ca_fp", caFP, "addr", listenAddr)
		} else if !a.cfg.Hub.AllowInsecureWS {
			return errors.New("hub TLS required: configure hub.tls_cert_path/tls_key_path, enable hub.auto_tls, or explicitly set hub.allow_insecure_ws: true")
		}
	case certPath == "" || keyPath == "":
		return errors.New("hub TLS required: both hub.tls_cert_path and hub.tls_key_path must be set")
	default:
		cfgTLS, tlsErr := hub.NewStaticTLSServerConfig(certPath, keyPath)
		if tlsErr != nil {
			return fmt.Errorf("hub static TLS setup: %w", tlsErr)
		}
		tlsCfg = cfgTLS
		slog.Info("hub static TLS certificate ready (hot-reload enabled)", "cert", certPath, "addr", listenAddr)
	}

	hKeyPath := HubKeyPath(a.cfg)
	_, priv, err := hub.LoadOrCreateKeyPair(hKeyPath)
	if err != nil {
		return fmt.Errorf("load/create hub keypair %s: %w", hKeyPath, err)
	}
	hbTimeout := safeDuration(a.cfg.Hub.HeartbeatTimeoutSec, 60*time.Second)
	a.signedEventCh = make(chan core.SignedEvent, defaultSignedEventBufSize)

	var hubNotifiers []core.Notifier
	if a.lazyNotif != nil {
		hubNotifiers = append(hubNotifiers, a.lazyNotif)
	}
	if a.alertWebhook != nil {
		// OnTamper and OnMayday already deliver dedicated "tamper"/"mayday" webhooks;
		// dedupHubWebhookNotifier suppresses duplicate "incident" webhooks for those events.
		hubNotifiers = append(hubNotifiers, &dedupHubWebhookNotifier{inner: a.alertWebhook})
	}
	hubNotifier := newMultiNotifier(hubNotifiers...)

	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:            a.sub.Store,
		Bus:              newSignedEventBus(a.sub.Bus, a.signedEventCh),
		Notifier:         hubNotifier,
		HubPrivKey:       priv,
		HeartbeatTimeout: hbTimeout,
		Logger:           slog.Default(),
		OnTamper: func(tCtx context.Context, node core.NodeInfo, reason string) {
			title := "CRITICAL: NODE_TAMPERED"
			summary := fmt.Sprintf("Node %s tampered — %s", node.Name, reason)
			if a.lazyNotif != nil {
				if err := a.lazyNotif.notifyTamperAlert(tCtx, node.ID, title, summary); err != nil {
					slog.Warn("telegram tamper alert failed", "node", node.ID, "err", err)
				}
			}
			if a.alertWebhook != nil {
				if err := a.alertWebhook.NotifyTamper(tCtx, node.ID, title, summary); err != nil {
					slog.Warn("alert webhook tamper alert failed", "node", node.ID, "err", err)
				}
			}
		},
		OnMayday: func(mCtx context.Context, node core.NodeInfo, ev core.SignedEvent) {
			title := "MAYDAY: " + ev.EventType
			summary := fmt.Sprintf("MAYDAY from node %s (seq=%d): %s", node.Name, ev.Seq, ev.EventType)
			if a.lazyNotif != nil {
				if err := a.lazyNotif.notifyTamperAlert(mCtx, node.ID, title, summary); err != nil {
					slog.Warn("telegram mayday alert failed", "node", node.ID, "err", err)
				}
			}
			if a.alertWebhook != nil {
				if err := a.alertWebhook.NotifyMayday(mCtx, node.ID, title, summary); err != nil {
					slog.Warn("alert webhook mayday alert failed", "node", node.ID, "err", err)
				}
			}
		},
		OnNodeVulnsSynced: func(tCtx context.Context, nodeID string, vulns []core.VulnFinding) {
			// Fired once per synced batch (after the final chunk is persisted), preventing
			// duplicate partial AssessVulns runs when large vuln lists are chunked across frames.
			canonical := vulns
			if a.sub != nil && a.sub.Store != nil {
				if openVulns, err := a.sub.Store.ListVulns(tCtx, nodeID, core.VulnStatusOpen); err == nil && len(openVulns) > 0 {
					canonical = openVulns
				}
			}
			if len(canonical) > 0 {
				a.maybeAssessVulns(tCtx, nodeID, canonical)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("init hub server: %w", err)
	}
	if caFP != "" {
		hubSrv.SetTLSFingerprint(caFP)
	}
	hubSrv.Start(ctx)
	a.hubSrv = hubSrv
	a.hubFP = hubSrv.Fingerprint()

	a.hubHTTP = &http.Server{
		Addr:              listenAddr,
		Handler:           hubSrv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}
	a.hubTLSConfig = tlsCfg
	a.hubTLSCAFP = caFP
	a.hubTLSCert = certPath
	a.hubTLSKey = keyPath
	a.wireDeadmanNotifier(ctx)

	slog.Info("hub identity ready", "fingerprint", a.hubFP)
	if a.hubTLSConfig != nil {
		slog.Info("hub listening with hot-reload TLS", "addr", listenAddr)
	} else {
		slog.Warn("hub listening plaintext WS (hub.allow_insecure_ws=true); configure TLS for production", "addr", listenAddr)
	}
	return nil
}

// wireDeadmanNotifier connects deadmanWrapper to both lazyNotif (Telegram, when
// enabled) and alertWebhook so headless webhook-only deployments also receive
// Dead-Man's Switch armed alerts.
func (a *App) wireDeadmanNotifier(ctx context.Context) {
	if a == nil || a.sub == nil || a.sub.deadmanWrapper == nil {
		return
	}
	if a.sub.deadmanWrapper.hasNotifier() && !a.deadmanWired {
		return
	}
	var notifiers []core.Notifier
	if a.lazyNotif != nil {
		notifiers = append(notifiers, a.lazyNotif)
	}
	if a.alertWebhook != nil {
		notifiers = append(notifiers, a.alertWebhook)
	}
	notifier := newMultiNotifier(notifiers...)
	if notifier == nil {
		return
	}
	a.deadmanWired = true
	a.sub.deadmanWrapper.setNotifier(func(nCtx context.Context, rec *core.ActionRecord) {
		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = nCtx
		}
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		dCtx, cancel := context.WithTimeout(baseCtx, 10*time.Second)
		defer cancel()
		if dn, ok := notifier.(deadmanActionNotifier); ok {
			if err := dn.NotifyDeadmanAction(dCtx, rec); err != nil {
				slog.Warn("deadman notify failed", "action", rec.ID, "err", err)
			}
			return
		}
		if err := notifier.NotifyText(dCtx, fmt.Sprintf("Dead-Man's Switch armed: %s %s on %s (action=%s)", rec.ActionType, rec.Target, rec.NodeID, rec.ID)); err != nil {
			slog.Warn("deadman text notify failed", "action", rec.ID, "err", err)
		}
	})
}

func (a *App) isTelegramRussian() bool {
	if a == nil {
		return false
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if a.cfg == nil {
		return false
	}
	return config.NormalizeLang(a.cfg.Telegram.Lang) == "ru"
}

func (a *App) buildTelegramCallbacks() telegram.Callbacks {
	return telegram.Callbacks{
		OnScan: func(sCtx context.Context) (string, error) {
			sigs := a.sub.Manager.CollectOnce(sCtx)
			if a.isTelegramRussian() {
				return fmt.Sprintf("Сканирование завершено: собрано сигналов — %d.", len(sigs)), nil
			}
			return fmt.Sprintf("Scan complete: %d signal(s) collected.", len(sigs)), nil
		},
		OnDeployWindow: func(_ context.Context, mode string, dur time.Duration) error {
			mode = strings.TrimSpace(mode)
			if mode == "clear" || mode == "normal" {
				a.clearWorkWindow()
				return nil
			}
			if strings.HasPrefix(mode, "clear:") {
				a.clearNodeWorkWindow(strings.TrimPrefix(mode, "clear:"))
				return nil
			}
			if strings.HasPrefix(mode, "node:") {
				a.setNodeWorkWindow(strings.TrimPrefix(mode, "node:"), dur)
				return nil
			}
			a.setWorkWindow(dur)
			return nil
		},
		OnUndo:    a.undoActionByID,
		OnConfirm: a.confirmActionByID,
		OnUnban: func(uCtx context.Context, ip string) (string, error) {
			return a.execActionTool(uCtx, a.localNodeName(), "firewall_action", map[string]any{"op": "unblock_ip", "ip": ip})
		},
		OnBanIP: func(bCtx context.Context, ip, reason string) error {
			nodeName := a.localNodeName()
			_, err := a.execActionTool(bCtx, nodeName, "crowdsec_ban", map[string]any{"ip": ip, "reason": reason})
			if err != nil {
				_, err = a.execActionTool(bCtx, nodeName, "firewall_action", map[string]any{"op": "block_ip", "ip": ip})
			}
			return err
		},
		OnTrust: func(tCtx context.Context, inc *core.Incident, days int) error {
			if inc == nil {
				return errors.New("incident required")
			}
			exp := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
			if err := a.sub.Store.SaveTrustRule(tCtx, &core.TrustRule{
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
			if err := a.sub.Store.UpdateIncidentStatus(tCtx, inc.ID, core.IncidentStatusIgnored); err != nil {
				return err
			}
			a.sub.Bus.Publish(core.BusEvent{
				Type:       "incident_updated",
				NodeID:     inc.NodeID,
				IncidentID: inc.ID,
				Payload:    *inc,
				TS:         inc.UpdatedAt,
			})
			return nil
		},
		OnGetSurvival: func(_ context.Context) (*core.SurvivalMetrics, error) {
			m := a.sub.Survival.Latest()
			return &m, nil
		},
		OnGetPorts: func(_ context.Context) ([]core.PortExposure, error) {
			return a.sub.Exposure.LatestPorts(), nil
		},
		OnGetServices: func(_ context.Context) ([]core.ServiceStatus, error) {
			return a.sub.Services.LatestServices(), nil
		},
		// NOTE: OnDisableService is intentionally omitted so Telegram's Disable button
		// routes through cbResolve -> routedEngine.ExecuteResolve(..., ActionDisableService),
		// preserving Pass-1 sanitize, target binding, mandatory PhaseVerify, status update, and card edit.
		OnCloudLock: func(cCtx context.Context, nodeID string) (string, error) {
			n := a.resolveNodeInfo(cCtx, nodeID)
			ctrl := a.cloudForNode(n)
			if err := ctrl.FirewallLock(cCtx, n); err != nil {
				return "", err
			}
			if a.isTelegramRussian() {
				return fmt.Sprintf("Облачный брандмауэр заблокирован для %s (%s)", n.Name, ctrl.ProviderName()), nil
			}
			return fmt.Sprintf("Cloud firewall locked for %s (%s)", n.Name, ctrl.ProviderName()), nil
		},
		OnCloudSnapOff: func(cCtx context.Context, nodeID string) (string, error) {
			n := a.resolveNodeInfo(cCtx, nodeID)
			ctrl := a.cloudForNode(n)
			snap, err := ctrl.Snapshot(cCtx, n)
			if err != nil {
				return "", err
			}
			if err := ctrl.PowerOff(cCtx, n); err != nil {
				return "", fmt.Errorf("snapshot %s taken, poweroff failed: %w", snap, err)
			}
			if a.isTelegramRussian() {
				return fmt.Sprintf("Снимок %s создан, узел %s выключен", snap, n.Name), nil
			}
			return fmt.Sprintf("Snapshot %s created and %s powered off", snap, n.Name), nil
		},
		HasCloudControl: func(nodeID string) bool {
			n := a.resolveNodeInfo(context.Background(), nodeID)
			ctrl := a.cloudForNode(n)
			if ctrl == nil {
				return false
			}
			name := strings.ToLower(strings.TrimSpace(ctrl.ProviderName()))
			return name != "" && name != "none" && name != "noop" && name != "unconfigured"
		},
	}
}

func (a *App) initTelegram(ctx context.Context) *telegram.Bot {
	if strings.TrimSpace(a.cfg.Telegram.BotToken) == "" {
		slog.Info("telegram bot disabled (no bot_token configured)")
		return nil
	}
	return a.initTelegramWithClient(ctx, telegram.NewClient(a.cfg.Telegram.BotToken))
}

func (a *App) initTelegramWithClient(ctx context.Context, tgClient *telegram.Client) *telegram.Bot {
	var hubDisp core.HubDispatcher
	if a.hubSrv != nil {
		hubDisp = a.hubSrv
	}
	var hubTLSCertPath string
	if strings.TrimSpace(a.cfg.Hub.TLSCertPath) == "" && strings.TrimSpace(a.cfg.DataDir) != "" {
		hubTLSCertPath = filepath.Join(a.cfg.DataDir, "tls", "ca.crt")
	}
	var st core.Store
	var evBus core.EventBus
	if a.sub != nil {
		st = a.sub.Store
		evBus = a.sub.Bus
	}
	bot := telegram.New(telegram.Options{
		Config:            a.cfg.Telegram,
		Client:            tgClient,
		Store:             st,
		Agent:             a.routedEngine,
		Router:            a.router,
		Hub:               hubDisp,
		HubFingerprint:    a.hubFP,
		HubTLSFingerprint: a.hubTLSCAFP,
		HubTLSCertPath:    hubTLSCertPath,
		Bus:               evBus,
		HubURL:            a.cfg.Hub.URL,
		NodeID:            a.cfg.NodeName,
		DailyBudget:       a.cfg.Provider.DailyBudgetUSD,
		Logger:            slog.Default(),
		Callbacks:         a.buildTelegramCallbacks(),
	})
	if a.lazyNotif == nil {
		a.lazyNotif = &lazyNotifier{}
	}
	a.lazyNotif.set(bot)
	a.wireDeadmanNotifier(ctx)
	a.notifierFn = func(nCtx context.Context, inc *core.Incident) {
		if err := bot.NotifyIncident(nCtx, inc); err != nil {
			slog.Warn("telegram incident notify failed", "err", err)
		}
		if a.alertWebhook != nil {
			if err := a.alertWebhook.NotifyIncident(nCtx, inc); err != nil {
				slog.Warn("alert webhook incident notify failed", "incident", inc.ID, "err", err)
			}
		}
	}
	if a.sub != nil && a.sub.DDOSLogs != nil {
		a.sub.DDOSLogs.SetOwnerNewIPCallback(func(ev collector.OwnerLoginEvent) {
			nCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			user, fp := parseOwnerSSHLine(ev.Line)
			if err := bot.NotifyOwnerSSHLogin(nCtx, a.localNodeName(), user, ev.IP, fp); err != nil {
				slog.Warn("telegram owner SSH notify failed", "err", err)
			}
		})
	}
	slog.Info("telegram bot enabled", "allowed_chats", len(a.cfg.Telegram.AllowedChatIDs))
	return bot
}

// handleConfigUpdate serializes provider config persistence and router updates,
// saving to disk before mutating a.router so failed writes never desync runtime state.
func (a *App) handleConfigUpdate(updated *config.Config) error {
	if updated == nil {
		return errors.New("config is required")
	}
	a.cfgUpdateMu.Lock()
	defer a.cfgUpdateMu.Unlock()

	var snap config.Config
	a.cfgMu.RLock()
	if a.cfg != nil {
		snap = *a.cfg
	} else {
		snap = *updated
	}
	a.cfgMu.RUnlock()

	a.suppressSelfWrite(a.cfgPath, 3*time.Second)
	if err := snap.Save(a.cfgPath); err != nil {
		return err
	}
	if a.router != nil {
		a.router.UpdateConfig(snap.Provider)
	}
	return nil
}

func (a *App) buildWebDeps() web.Deps {
	var hubDisp core.HubDispatcher
	if a.hubSrv != nil {
		hubDisp = a.hubSrv
	}
	return web.Deps{
		Config:          a.cfg,
		ConfigMu:        &a.cfgMu,
		OnConfigUpdate:  a.handleConfigUpdate,
		Store:           a.sub.Store,
		EventBus:        a.sub.Bus,
		AgentEngine:     a.routedEngine,
		HubDispatcher:   hubDisp,
		CloudController: a.cloudCtrl,
		CloudForNodeFn:  a.cloudForNode,
		OnNodeCloudBinding: func(nodeID, provider, instanceID string) {
			if a.hubSrv != nil {
				a.hubSrv.SyncNodeCloudBinding(nodeID, provider, instanceID)
			}
		},
		LLMStatusFn: func(lCtx context.Context) core.ProviderStatus {
			return a.router.Status(lCtx)
		},
		TestLLMFn: func(lCtx context.Context) error {
			return a.router.TestConnection(lCtx)
		},
		SurvivalFn: func(_ context.Context) core.SurvivalMetrics {
			return a.sub.Survival.Latest()
		},
		PortsFn: func(_ context.Context) []core.PortExposure {
			return a.sub.Exposure.LatestPorts()
		},
		ServicesFn: func(_ context.Context) []core.ServiceStatus {
			return a.sub.Services.LatestServices()
		},
		ScanFn: func(sCtx context.Context) error {
			a.sub.Manager.CollectOnce(sCtx)
			return nil
		},
		VulnScanFn: func(vCtx context.Context) ([]core.VulnFinding, error) {
			if _, err := a.sub.Vulns.Collect(vCtx); err != nil {
				return nil, err
			}
			findings := a.sub.Vulns.LatestVulns()
			upsertErr := upsertVulns(vCtx, a.sub.Store, findings)
			if upsertErr != nil {
				slog.Warn("upsert vulns failed", "count", len(findings), "err", upsertErr)
			}
			a.maybeAssessVulns(vCtx, a.localNodeName(), findings)
			if upsertErr != nil {
				return findings, upsertErr
			}
			return findings, nil
		},
		UndoFn: func(uCtx context.Context, actionID string) error {
			_, err := a.undoActionByID(uCtx, actionID)
			return err
		},
		ConfirmFn: a.confirmActionByID,
		DisableServiceFn: func(dCtx context.Context, nodeID string, service string) error {
			_, err := a.execActionTool(dCtx, nodeID, "systemd_action", map[string]any{"op": "disable", "unit": service})
			return err
		},
		RestoreServiceFn: func(rCtx context.Context, nodeID string, service string) error {
			_, err := a.execActionTool(rCtx, nodeID, "systemd_action", map[string]any{"op": "enable", "unit": service})
			return err
		},
		WorkWindowFn:  a.setWorkWindow,
		DeployPhaseFn: a.getDeployPhase,
		RedactorFn: func(s string) string {
			out, _ := a.sub.Redactor.Redact(s)
			return out
		},
	}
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
