package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strings"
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
	return a.sub.Services.Phase(), until
}

func (a *App) setWorkWindow(dur time.Duration) (core.DeployPhase, time.Time) {
	if dur <= 0 {
		dur = 30 * time.Minute
	}
	until := time.Now().UTC().Add(dur)
	a.sub.Services.SetDeployWindow(dur, "operator work window")
	a.workMu.Lock()
	a.workUntil = until
	a.workMu.Unlock()
	return a.sub.Services.Phase(), until
}

func (a *App) initHub(ctx context.Context) error {
	hKeyPath := HubKeyPath(a.cfg)
	_, priv, err := hub.LoadOrCreateKeyPair(hKeyPath)
	if err != nil {
		return fmt.Errorf("load/create hub keypair %s: %w", hKeyPath, err)
	}
	hbTimeout := safeDuration(a.cfg.Hub.HeartbeatTimeoutSec, 60*time.Second)
	a.signedEventCh = make(chan core.SignedEvent, defaultSignedEventBufSize)
	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:            a.sub.Store,
		Bus:              newSignedEventBus(ctx, a.sub.Bus, a.signedEventCh),
		Notifier:         a.lazyNotif,
		HubPrivKey:       priv,
		HeartbeatTimeout: hbTimeout,
		Logger:           slog.Default(),
		OnTamper: func(tCtx context.Context, node core.NodeInfo, reason string) {
			summary := fmt.Sprintf("Node %s tampered — %s", node.Name, reason)
			if err := a.lazyNotif.notifyTamperAlert(tCtx, node.ID, "CRITICAL: NODE_TAMPERED", summary); err != nil {
				slog.Warn("telegram tamper alert failed", "node", node.ID, "err", err)
			}
		},
		OnMayday: func(mCtx context.Context, node core.NodeInfo, ev core.SignedEvent) {
			title := "MAYDAY: " + ev.EventType
			summary := fmt.Sprintf("MAYDAY from node %s (seq=%d): %s", node.Name, ev.Seq, ev.EventType)
			if err := a.lazyNotif.notifyTamperAlert(mCtx, node.ID, title, summary); err != nil {
				slog.Warn("telegram mayday alert failed", "node", node.ID, "err", err)
			}
		},
	})
	if err != nil {
		return fmt.Errorf("init hub server: %w", err)
	}
	hubSrv.Start(ctx)
	a.hubSrv = hubSrv
	a.hubFP = hubSrv.Fingerprint()

	listenAddr := a.cfg.Hub.Listen
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "0.0.0.0:8443"
	}
	a.hubHTTP = &http.Server{
		Addr:              listenAddr,
		Handler:           hubSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("hub identity ready", "fingerprint", a.hubFP)
	if a.cfg.Hub.TLSCertPath != "" && a.cfg.Hub.TLSKeyPath != "" {
		slog.Info("hub listening with TLS", "addr", listenAddr)
	} else {
		slog.Warn("hub listening plaintext WS; configure hub.tls_cert_path/tls_key_path for TLS", "addr", listenAddr)
	}
	return nil
}

func (a *App) buildTelegramCallbacks() telegram.Callbacks {
	return telegram.Callbacks{
		OnScan: func(sCtx context.Context) (string, error) {
			sigs := a.sub.Manager.CollectOnce(sCtx)
			return fmt.Sprintf("Scan complete: %d signal(s) collected.", len(sigs)), nil
		},
		OnDeployWindow: func(_ context.Context, mode string, dur time.Duration) error {
			if mode == "clear" || mode == "normal" {
				a.sub.Services.ClearDeployWindow()
				return nil
			}
			a.setWorkWindow(dur)
			return nil
		},
		OnUndo: a.undoActionByID,
		OnConfirm: func(cCtx context.Context, actionID string) error {
			return a.sub.Journal.ConfirmAction(cCtx, actionID)
		},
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
		OnDisableService: func(dCtx context.Context, inc *core.Incident) (string, error) {
			if inc == nil {
				return "", errors.New("incident required")
			}
			unit, err := ExtractServiceUnit(inc)
			if err != nil {
				return "", err
			}
			return a.execActionTool(dCtx, inc.NodeID, "systemd_action", map[string]any{
				"op":          "disable",
				"unit":        unit,
				"incident_id": inc.ID,
			})
		},
		OnCloudLock: func(cCtx context.Context, nodeID string) (string, error) {
			n := a.resolveNodeInfo(cCtx, nodeID)
			ctrl := a.cloudForNode(n)
			if err := ctrl.FirewallLock(cCtx, n); err != nil {
				return "", err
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
			return fmt.Sprintf("Snapshot %s created and %s powered off", snap, n.Name), nil
		},
	}
}

func (a *App) initTelegram(ctx context.Context) *telegram.Bot {
	if strings.TrimSpace(a.cfg.Telegram.BotToken) == "" {
		slog.Info("telegram bot disabled (no bot_token configured)")
		return nil
	}
	tgClient := telegram.NewClient(a.cfg.Telegram.BotToken)
	var hubDisp core.HubDispatcher
	if a.hubSrv != nil {
		hubDisp = a.hubSrv
	}
	bot := telegram.New(telegram.Options{
		Config:         a.cfg.Telegram,
		Client:         tgClient,
		Store:          a.sub.Store,
		Agent:          a.routedEngine,
		Hub:            hubDisp,
		HubFingerprint: a.hubFP,
		Bus:            a.sub.Bus,
		HubURL:         a.cfg.Hub.URL,
		NodeID:         a.cfg.NodeName,
		DailyBudget:    a.cfg.Provider.DailyBudgetUSD,
		Logger:         log.New(os.Stderr, "[telegram] ", log.LstdFlags),
		Callbacks:      a.buildTelegramCallbacks(),
	})
	a.lazyNotif.set(bot)
	if a.sub.deadmanWrapper != nil {
		a.sub.deadmanWrapper.setNotifier(func(_ context.Context, rec *core.ActionRecord) {
			dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := bot.NotifyDeadmanAction(dCtx, rec); err != nil {
				slog.Warn("telegram deadman notify failed", "action", rec.ID, "err", err)
			}
		})
	}
	a.notifierFn = func(nCtx context.Context, inc *core.Incident) {
		if err := bot.NotifyIncident(nCtx, inc); err != nil {
			slog.Warn("telegram incident notify failed", "err", err)
		}
	}
	a.sub.DDOSLogs.SetOwnerNewIPCallback(func(ev collector.OwnerLoginEvent) {
		nCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		user, fp := parseOwnerSSHLine(ev.Line)
		if err := bot.NotifyOwnerSSHLogin(nCtx, a.localNodeName(), user, ev.IP, fp); err != nil {
			slog.Warn("telegram owner SSH notify failed", "err", err)
		}
	})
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
			var upsertErr error
			for i := range findings {
				f := findings[i]
				if err := a.sub.Store.UpsertVuln(vCtx, &f); err != nil {
					slog.Warn("upsert vuln failed", "vuln", f.ID, "cve", f.CVE, "err", err)
					if upsertErr == nil {
						upsertErr = err
					}
				}
			}
			if upsertErr != nil {
				return findings, upsertErr
			}
			return findings, nil
		},
		UndoFn: func(uCtx context.Context, actionID string) error {
			_, err := a.undoActionByID(uCtx, actionID)
			return err
		},
		ConfirmFn: func(cCtx context.Context, actionID string) error {
			return a.sub.Journal.ConfirmAction(cCtx, actionID)
		},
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
