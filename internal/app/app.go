// Package app orchestrates the vigil daemon runtime across solo, hub, and node
// roles, wiring collectors, policy guardrails, PostgreSQL storage, the LLM
// agent loop, Hub/Node transport, Telegram bot, and embedded Web UI.
package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"net"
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
	// SystemConfigPath is the default root-owned configuration file path.
	SystemConfigPath = "/etc/vigil/config.yaml"
	// SystemDataDir is the default root-owned state directory.
	SystemDataDir = "/var/lib/vigil"
)

// IsRoot reports whether the current process runs with EUID 0.
func IsRoot() bool {
	return os.Geteuid() == 0
}

func isDirWritable(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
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

// ResolveConfigPath returns explicit if non-empty, otherwise /etc/vigil/config.yaml
// when running as root or writable, falling back to ~/.config/vigil/config.yaml.
func ResolveConfigPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	if IsRoot() || isDirWritable(filepath.Dir(SystemConfigPath)) {
		return SystemConfigPath
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "vigil", "config.yaml")
	}
	return SystemConfigPath
}

// DefaultDataDirForConfig selects the default data directory corresponding to cfgPath.
func DefaultDataDirForConfig(cfgPath string) string {
	if IsRoot() || strings.HasPrefix(filepath.Clean(cfgPath), "/etc/vigil") {
		return SystemDataDir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "vigil")
	}
	return filepath.Join(filepath.Dir(cfgPath), "data")
}

// LoadConfigOrDefault loads config from path, returning defaults (and exists=false)
// when the file does not yet exist.
func LoadConfigOrDefault(path string) (*config.Config, bool, error) {
	cfg, err := config.Load(path)
	if err == nil {
		if cfg.DataDir == "" {
			cfg.DataDir = DefaultDataDirForConfig(path)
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
		cfg.DataDir = DefaultDataDirForConfig(path)
		cfg.ApplyEnvOverrides()
		return cfg, false, nil
	}
	return nil, false, err
}

// NodeKeyPath returns the Ed25519 private key path for a node agent.
func NodeKeyPath(cfg *config.Config) string {
	if strings.TrimSpace(cfg.Hub.KeyPath) != "" {
		return strings.TrimSpace(cfg.Hub.KeyPath)
	}
	return filepath.Join(cfg.DataDir, "keys", "node.key")
}

// HubKeyPath returns the Ed25519 private key path for a witness hub.
func HubKeyPath(cfg *config.Config) string {
	if strings.TrimSpace(cfg.Hub.KeyPath) != "" {
		return strings.TrimSpace(cfg.Hub.KeyPath)
	}
	return filepath.Join(cfg.DataDir, "keys", "hub.key")
}

// JoinTokenPath returns the path storing a node's single-use join token.
func JoinTokenPath(cfg *config.Config) string {
	return filepath.Join(cfg.DataDir, "keys", "join.token")
}

// GenerateHexToken returns a cryptographically random hex string representing numBytes bytes.
func GenerateHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func newIncidentID() string {
	s, err := GenerateHexToken(8)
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

// DefaultWatchLogs returns configured auth/security log paths or standard Linux defaults.
func DefaultWatchLogs(cfg *config.Config) []string {
	if len(cfg.Security.WatchLogPaths) > 0 {
		return cfg.Security.WatchLogPaths
	}
	return []string{"/var/log/auth.log", "/var/log/secure"}
}

// DefaultAccessLogs returns standard HTTP reverse-proxy access log paths.
func DefaultAccessLogs() []string {
	return []string{
		"/var/log/nginx/access.log",
		"/var/log/caddy/access.log",
	}
}

// Subsystems holds initialized collectors, policy components, tool registry, and optional store.
type Subsystems struct {
	Config         *config.Config
	Store          core.Store
	deadmanWrapper *deadmanNotifyStore
	Bus            core.EventBus
	Guard          *policy.Guard
	Redactor       *policy.Redactor
	Journal        *policy.Journal
	Survival       *collector.SurvivalCollector
	Exposure       *collector.ExposureCollector
	Services       *collector.ServicesCollector
	Intrusion      *collector.IntrusionCollector
	Vulns          *collector.VulnsCollector
	DDOSLogs       *collector.DDOSLogsCollector
	Registry       *tools.Registry
	Manager        *collector.Manager
}

// BuildSubsystems constructs the core runtime subsystems. When openStore is true
// and the role is not node, a PostgreSQL connection pool is opened.
func BuildSubsystems(ctx context.Context, cfg *config.Config, cfgPath string, openStore bool) (*Subsystems, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = SystemDataDir
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil && openStore {
		return nil, fmt.Errorf("create data dir %s: %w", cfg.DataDir, err)
	}

	var st core.Store
	var dmWrapper *deadmanNotifyStore
	var journalStore core.Store
	if openStore && cfg.Role != core.RoleNode {
		openCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		maxConns := cfg.Database.MaxConns
		if maxConns < 0 {
			maxConns = 0
		} else if maxConns > math.MaxInt32 {
			maxConns = math.MaxInt32
		}
		pgStore, err := store.Open(openCtx, cfg.Database.EffectiveDSN(), int32(maxConns))
		cancel()
		if err != nil {
			return nil, fmt.Errorf(
				"connect PostgreSQL (%s): %w\n  → start PostgreSQL: docker run -d --name vigil-postgres --restart unless-stopped -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD='<password>' -e POSTGRES_DB=vigil -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine\n  → or set DSN via: vigil setup --db-url <postgres://...> (or VIGIL_DATABASE_URL)",
				cfg.Database.RedactedDSN(), err,
			)
		}
		st = pgStore
		dmWrapper = &deadmanNotifyStore{Store: pgStore}
		journalStore = dmWrapper
	}

	nodeID := cfg.NodeName
	if nodeID == "" {
		nodeID = "local"
	}

	eventBus := bus.New()
	guard := policy.NewGuard(cfg)
	redactor := policy.NewRedactor()
	journal := policy.NewJournal(cfg.DataDir, journalStore, cfg.Security.DeadmanMinutes)
	journal.SetLocalNodeID(nodeID)
	if strings.TrimSpace(cfgPath) != "" {
		journal.SetConfigPath(cfgPath)
	}

	watchLogs := DefaultWatchLogs(cfg)
	survival := collector.NewSurvivalCollector(nodeID, safeDuration(cfg.Intervals.SurvivalSec, 10*time.Second), guard)
	exposure := collector.NewExposureCollector(nodeID, safeDuration(cfg.Intervals.ExposureSec, 30*time.Second))
	services := collector.NewServicesCollector(nodeID, safeDuration(cfg.Intervals.ServicesSec, 30*time.Second))
	intrusion := collector.NewIntrusionCollector(nodeID, safeDuration(cfg.Intervals.IntrusionSec, 60*time.Second), guard, cfg.Security.CanaryPaths, watchLogs)
	intrusion.SetAutoFreeze(cfg.Security.AutoFreezeEnabled)
	intrusion.SetDataDir(cfg.DataDir)
	if strings.TrimSpace(cfgPath) != "" {
		intrusion.SetConfigDir(filepath.Dir(cfgPath))
	}
	keyPaths := []string{
		filepath.Join(cfg.DataDir, "keys"),
		filepath.Join(cfg.DataDir, "tls"),
	}
	if kp := strings.TrimSpace(cfg.Hub.KeyPath); kp != "" {
		keyPaths = append(keyPaths, kp)
		if kpDir := filepath.Dir(kp); kpDir != "" && kpDir != "." {
			keyPaths = append(keyPaths, kpDir)
		}
	}
	intrusion.AddKeyPaths(keyPaths...)
	if st != nil {
		intrusion.SetBaselineStore(st)
	} else if cfg.Role == core.RoleNode {
		fbs := newFileBaselineStore(filepath.Join(cfg.DataDir, "baselines.json"))
		fbs.SetOnSelfWrite(func(p string) {
			intrusion.SuppressSelfWrite(p, 3*time.Second)
		})
		intrusion.SetBaselineStore(fbs)
	}
	vulns := collector.NewVulnsCollector(nodeID, safeDuration(cfg.Intervals.VulnsHours*3600, 6*time.Hour), filepath.Join(cfg.DataDir, "vulns-cache.json"))
	vulns.SetPortsProvider(exposure.LatestPorts)
	ddosLogs := collector.NewDDOSLogsCollector(nodeID, safeDuration(cfg.Intervals.DDOSec, 15*time.Second), guard, watchLogs, DefaultAccessLogs())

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

	return &Subsystems{
		Config:         cfg,
		Store:          st,
		deadmanWrapper: dmWrapper,
		Bus:            eventBus,
		Guard:          guard,
		Redactor:       redactor,
		Journal:        journal,
		Survival:       survival,
		Exposure:       exposure,
		Services:       services,
		Intrusion:      intrusion,
		Vulns:          vulns,
		DDOSLogs:       ddosLogs,
		Registry:       registry,
		Manager:        manager,
	}, nil
}

// Close releases journal timers and closes the backing store if open.
func (s *Subsystems) Close() {
	if s.Journal != nil {
		s.Journal.Close()
	}
	if s.Store != nil {
		_ = s.Store.Close()
	}
}

// App coordinates runtime state for solo and hub daemon modes.
type App struct {
	cfg         *config.Config
	cfgPath     string
	cfgMu       sync.RWMutex
	cfgUpdateMu sync.Mutex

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

// Run starts vigil in the configured role (solo, hub, or node) and blocks until
// ctx is canceled or a fatal server error occurs.
func Run(ctx context.Context, cfg *config.Config, cfgPath string) error {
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
		return runNode(ctx, cfg, cfgPath)
	case core.RoleHub:
		return runHub(ctx, cfg, cfgPath)
	case core.RoleSolo:
		return runSolo(ctx, cfg, cfgPath)
	default:
		return fmt.Errorf("unsupported role %q (expected solo, hub, or node)", role)
	}
}

func runSolo(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return runBrain(ctx, cfg, cfgPath, false)
}

func runHub(ctx context.Context, cfg *config.Config, cfgPath string) error {
	return runBrain(ctx, cfg, cfgPath, true)
}

func runNode(ctx context.Context, cfg *config.Config, cfgPath string) error {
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
	joinTok := strings.TrimSpace(os.Getenv("VIGIL_JOIN_TOKEN"))
	if joinTok == "" {
		if raw, err := os.ReadFile(tokPath); err == nil {
			joinTok = strings.TrimSpace(string(raw))
		}
	}

	nodeCmdReg := newNodeCommandRegistry(sub.Registry, sub.Services, sub.Journal)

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
		PinnedHubFP:     cfg.Hub.PinnedHubFP,
		TLSCertFP:       cfg.Hub.HubTLSCertFP,
		TLSCAFile:       cfg.Hub.TLSCAFile,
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
		if sub.Journal != nil {
			_, _ = sub.Journal.RevertExpiredDeadman(ctx)
		}
		return fmt.Errorf("init node client: %w", err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			slog.Warn("node client close failed", "err", err)
		}
	}()

	if sub.Journal != nil {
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

	sub.Manager.SetSignalHandler(func(sCtx context.Context, sig core.Signal) {
		if ShouldSuppressInDeployPhase(sub.Services.Phase(), sig) {
			return
		}
		if _, err := client.EnqueueEvent(sCtx, "signal:"+sig.Source, sig); err != nil {
			slog.Debug("node event buffered/failed", "err", err)
		}
	})

	slog.Info("dialing hub (outbound-only)", "hub_url", cfg.Hub.URL, "config", cfgPath)
	if cfg.Security.AutoFreezeEnabled {
		slog.Warn("auto-freeze enabled for non-interactive canary triggers")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sub.Intrusion.StartCanaryWatcher(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Warn("canary watcher exited", "err", err)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		deadmanSweepLoop(ctx, sub.Journal)
	}()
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

func runBrain(ctx context.Context, cfg *config.Config, cfgPath string, enableHub bool) error {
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

	return runBrainWithSubsystems(ctx, cfg, cfgPath, enableHub, sub)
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
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	// Startup recovery sweep for any Dead-Man's Switch timers that expired while stopped.
	if sub.Journal != nil {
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
		sub:          sub,
		intrusion:    sub.Intrusion,
		router:       router,
		engine:       agent.New(router, sub.Registry, sub.Store, sub.Bus),
		cloudCtrl:    cloud.New(cfg.Cloud),
		alertWebhook: webhook,
		lazyNotif:    &lazyNotifier{},
		triage:       newTriagePool(defaultTriageWorkers, defaultTriageBufSize),
	}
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
		baseTools:   sub.Registry,
		localNode:   cfg.NodeName,
		hub:         hubDisp,
		store:       sub.Store,
		actionStore: a.actionStore(),
		bus:         sub.Bus,
		hasLLMKey:   a.hasLLMKey,
	}

	a.tgBot = a.initTelegram(runCtx)
	a.triage.start(runCtx, a.triageIncident)

	sub.Manager.SetSignalHandler(func(sCtx context.Context, sig core.Signal) {
		a.ingestSignal(sCtx, sig, true)
	})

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

	webSrv := web.New(a.buildWebDeps())
	webHTTP, webScheme, err := buildWebHTTPServer(cfg, webSrv.Handler())
	if err != nil {
		return err
	}
	webAddr := webHTTP.Addr

	if strings.TrimSpace(cfg.Web.AuthToken) == "" {
		ephPath := filepath.Join(cfg.DataDir, "ephemeral_web_token")
		if cfg.DataDir != "" {
			if err := os.MkdirAll(cfg.DataDir, 0o700); err == nil {
				if wErr := os.WriteFile(ephPath, []byte(webSrv.AuthToken()+"\n"), 0o600); wErr == nil {
					defer func() { _ = os.Remove(ephPath) }()
				}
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

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sub.Intrusion.StartCanaryWatcher(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Warn("canary watcher exited", "err", err)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		sub.Manager.Start(runCtx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		persistMetricsLoop(runCtx, sub.Survival, sub.Store)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		deadmanSweepLoop(runCtx, sub.Journal)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		retentionLoop(runCtx, sub.Store, retentionPolicy, time.Minute, 24*time.Hour)
	}()

	if a.hubSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			signedEventQueueLoop(runCtx, a.signedEventCh, a.ingestSignal)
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
