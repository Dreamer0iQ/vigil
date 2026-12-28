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
	"html"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	"vigil/internal/updater"
	"vigil/internal/web"
)

const (
	// SystemConfigPath is the default root-owned configuration file path.
	SystemConfigPath = "/etc/vigil/config.yaml"
	// SystemDataDir is the default root-owned state directory.
	SystemDataDir = "/var/lib/vigil"

	defaultPGConnectAttempts = 3
	defaultPGConnectBackoff  = 2 * time.Second
)

// IsRoot reports whether the current process runs with EUID 0.
func IsRoot() bool {
	return os.Geteuid() == 0
}

func isSharedSystemDir(dir string) bool {
	switch filepath.Clean(dir) {
	case "/", ".", "/tmp", "/var", "/var/tmp", "/var/lib", "/etc":
		return true
	default:
		return false
	}
}

func tightenDirPerm0700(dir string) {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" || isSharedSystemDir(clean) {
		return
	}
	if fi, err := os.Stat(clean); err == nil && fi.IsDir() && fi.Mode().Perm() != 0o700 {
		// #nosec G302 -- directory requires 0700 (owner rwx) for traversal
		if chErr := os.Chmod(clean, 0o700); chErr != nil {
			slog.Warn("failed to tighten directory permissions to 0700", "dir", clean, "err", chErr)
		}
	}
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	tightenDirPerm0700(dir)

	tmp, err := os.CreateTemp(dir, ".vigil-ephemeral-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}

// ResolveConfigPath returns explicit if non-empty, otherwise checks VIGIL_CONFIG,
// then /etc/vigil/config.yaml when running as root or when the file already exists
// and is readable (never mutating /etc/vigil), falling back to ~/.config/vigil/config.yaml.
func ResolveConfigPath(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	if env := strings.TrimSpace(os.Getenv("VIGIL_CONFIG")); env != "" {
		return env
	}
	if IsRoot() {
		return SystemConfigPath
	}
	if fi, err := os.Stat(SystemConfigPath); err == nil && !fi.IsDir() {
		if f, openErr := os.Open(SystemConfigPath); openErr == nil {
			_ = f.Close()
			return SystemConfigPath
		}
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

func newActionID() string {
	s, err := GenerateHexToken(8)
	if err != nil {
		return fmt.Sprintf("act-%d", time.Now().UnixNano())
	}
	return "act-" + s
}

func safeDuration(sec int, fallback time.Duration) time.Duration {
	if sec <= 0 {
		return fallback
	}
	return time.Duration(sec) * time.Second
}

func parseListenPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func parsePostgresPort(cfg *config.Config) int {
	if cfg == nil {
		return 0
	}
	dsn := strings.TrimSpace(cfg.Database.EffectiveDSN())
	if dsn != "" {
		if u, err := url.Parse(dsn); err == nil && u.Port() != "" {
			if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p > 0 && p <= 65535 {
				return p
			}
		}
		for _, tok := range strings.Fields(dsn) {
			if k, v, ok := strings.Cut(tok, "="); ok && strings.EqualFold(strings.TrimSpace(k), "port") {
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				if p, pErr := strconv.Atoi(v); pErr == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	if cfg.Database.Port > 0 && cfg.Database.Port <= 65535 {
		return cfg.Database.Port
	}
	return 5432
}

func collectProtectedServicePorts(cfg *config.Config) []int {
	if cfg == nil {
		return nil
	}
	seen := make(map[int]struct{})
	var ports []int
	add := func(p int) {
		if p <= 0 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		ports = append(ports, p)
	}

	if p := parseListenPort(cfg.Hub.Listen); p > 0 {
		add(p)
	} else if cfg.Role == core.RoleHub {
		add(8443)
	}

	if p := parseListenPort(cfg.Web.Listen); p > 0 {
		add(p)
	} else if cfg.Role != core.RoleNode {
		add(9090)
	}

	if cfg.Role != core.RoleNode && cfg.EffectiveDBDriver() == "postgres" {
		add(parsePostgresPort(cfg))
	}
	return ports
}

func resetOrphanedResolvingIncidents(ctx context.Context, st core.Store) {
	if st == nil {
		return
	}
	atomicStore, ok := st.(core.IncidentAtomicStore)
	if !ok {
		return
	}
	rCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	n, err := atomicStore.ResetOrphanedResolvingIncidents(rCtx)
	if err != nil {
		slog.Warn("startup orphaned resolving incident recovery failed", "err", err)
	} else if n > 0 {
		slog.Warn("reset orphaned resolving incident(s) back to open on startup", "count", n)
	}
}

func openStoreWithRetry(ctx context.Context, cfg *config.Config, driver string, maxConns int32) (core.Store, error) {
	opts := store.OpenOptions{
		Driver:   driver,
		Path:     cfg.EffectiveDBPath(),
		DSN:      cfg.Database.EffectiveDSN(),
		MaxConns: maxConns,
	}
	attempts := 1
	attemptTimeout := 30 * time.Second
	if driver == "postgres" {
		attempts = defaultPGConnectAttempts
		attemptTimeout = 20 * time.Second
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			slog.Warn("retrying database connection", "driver", driver, "attempt", attempt, "max_attempts", attempts, "err", lastErr)
			timer := time.NewTimer(defaultPGConnectBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		openCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		st, err := store.OpenStore(openCtx, opts)
		cancel()
		if err == nil {
			return st, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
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
	Cron           *collector.CronCollector
	Registry       *tools.Registry
	Manager        *collector.Manager
}

// BuildSubsystems constructs the core runtime subsystems. When openStore is true
// and the role is not node, the configured SQLite or PostgreSQL store is opened.
func BuildSubsystems(ctx context.Context, cfg *config.Config, cfgPath string, openStore bool) (*Subsystems, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = SystemDataDir
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil && openStore {
		return nil, fmt.Errorf("create data dir %s: %w", cfg.DataDir, err)
	}
	tightenDirPerm0700(cfg.DataDir)

	var st core.Store
	var dmWrapper *deadmanNotifyStore
	var journalStore core.Store
	if openStore && cfg.Role != core.RoleNode {
		driver := cfg.EffectiveDBDriver()
		if cfg.Role == core.RoleHub && driver == "sqlite" {
			slog.Warn("SQLite in hub role is suitable for small homelabs (<= ~10 nodes); PostgreSQL 16 is recommended for fleet scale",
				"path", cfg.EffectiveDBPath())
		}
		maxConns := cfg.EffectiveDBMaxConns()
		if maxConns < 0 {
			maxConns = 0
		} else if maxConns > math.MaxInt32 {
			maxConns = math.MaxInt32
		}
		openedStore, err := openStoreWithRetry(ctx, cfg, driver, int32(maxConns))
		if err != nil {
			if driver == "sqlite" {
				return nil, fmt.Errorf(
					"open SQLite database (%s): %w\n  → check directory permissions (0700) and disk space for %s\n  → or configure path via: vigil setup --db-driver sqlite --db-path <path> (or switch to PostgreSQL with --db-driver postgres --db-url <postgres://...>)",
					cfg.EffectiveDBPath(), err, filepath.Dir(cfg.EffectiveDBPath()),
				)
			}
			return nil, fmt.Errorf(
				"connect PostgreSQL (%s): %w\n  → start PostgreSQL: docker run -d --name vigil-postgres --restart unless-stopped -e POSTGRES_USER=vigil -e POSTGRES_PASSWORD='<password>' -e POSTGRES_DB=vigil -p 127.0.0.1:5432:5432 -v vigil-pgdata:/var/lib/postgresql/data postgres:16-alpine\n  → or set DSN via: vigil setup --db-url <postgres://...> (or VIGIL_DATABASE_URL)\n  → for single-VPS solo mode without PostgreSQL, use: vigil setup --db-driver sqlite",
				cfg.Database.RedactedDSN(), err,
			)
		}
		resetOrphanedResolvingIncidents(ctx, openedStore)
		st = openedStore
		dmWrapper = &deadmanNotifyStore{Store: openedStore}
		journalStore = dmWrapper
	}

	nodeID := cfg.NodeName
	if nodeID == "" {
		nodeID = "local"
	}

	eventBus := bus.New()
	guard := policy.NewGuard(cfg)
	if protectedPorts := collectProtectedServicePorts(cfg); len(protectedPorts) > 0 {
		guard.AddProtectedPorts(protectedPorts...)
	}
	seedGuardInfraLiterals(guard, cfg)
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
		"/etc/vigil/vigil.env",
	}
	if strings.TrimSpace(cfgPath) != "" {
		envPath := filepath.Join(filepath.Dir(cfgPath), "vigil.env")
		if filepath.Clean(envPath) != "/etc/vigil/vigil.env" {
			keyPaths = append(keyPaths, envPath)
		}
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
	ddosLogs.SeedOwnerIPsFromRecentLogs(context.Background())
	cronCollector := collector.NewCronCollector(nodeID, 5*time.Minute)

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
	manager.Register(cronCollector)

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
		Cron:           cronCollector,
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
	vulnUrgentLLMByNode   map[string][]time.Time
	vulnUrgentLLMLimit    int
	vulnUrgentLLMWindow   time.Duration
	vulnUrgentLLMMinGap   time.Duration

	ownerSSHAlertMu      sync.Mutex
	ownerSSHAlertsByNode map[string][]time.Time
	ownerSSHRecentByKey  map[string]time.Time

	benignDismissMu sync.Mutex
	benignDismissed map[string]benignDismissEntry

	autonomyMu          sync.Mutex
	autonomyGlobalExecs []time.Time
	autonomyNodeExecs   map[string][]time.Time
	autonomyFPExecs     map[string][]time.Time
	autonomyNow         func() time.Time

	latestVersionMu sync.RWMutex
	latestVersion   string
	tgTextFn        func(ctx context.Context, text string) error

	llmLimitNotifiedMu sync.Mutex
	llmLimitNotifiedAt map[string]time.Time

	vulnPatchMu     sync.Mutex
	vulnPatchNodeMu map[string]*nodePatchMutexEntry

	remoteDisp core.HubDispatcher
}

type nodePatchMutexEntry struct {
	mu   sync.Mutex
	refs int
}

func (a *App) lockNodePatch(nodeID string) func() {
	if a == nil {
		return func() {}
	}
	key := strings.ToLower(strings.TrimSpace(nodeID))
	if key == "" {
		key = "local"
	}
	a.vulnPatchMu.Lock()
	if a.vulnPatchNodeMu == nil {
		a.vulnPatchNodeMu = make(map[string]*nodePatchMutexEntry)
	}
	entry, ok := a.vulnPatchNodeMu[key]
	if !ok {
		entry = &nodePatchMutexEntry{}
		a.vulnPatchNodeMu[key] = entry
	}
	entry.refs++
	a.vulnPatchMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		a.vulnPatchMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(a.vulnPatchNodeMu, key)
		}
		a.vulnPatchMu.Unlock()
	}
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
			if _, err := sub.Vulns.Collect(vCtx); err != nil {
				return nil, false, err
			}
			return sub.Vulns.LatestVulns(), sub.Vulns.LastScanComplete(), nil
		},
	)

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
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	// Recover any crash-wedged 'resolving' incidents back to 'open' on startup.
	resetOrphanedResolvingIncidents(runCtx, sub.Store)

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
		triage:       newTriagePoolWithNodeQueueCap(defaultTriageWorkers, defaultTriageBufSize, defaultTriageMaxQueuedPerNode),
	}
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
		baseTools:   sub.Registry,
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
		persistMetricsLoopWithRecovery(runCtx, sub.Survival, sub.Store, cfg.NodeName, sub.Bus, sub.Manager)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		persistLocalSnapshotLoop(runCtx, cfg.NodeName, sub, 5*time.Second, 60*time.Second)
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

func collectConfiguredInfraURLs(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	var urls []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" {
			urls = append(urls, s)
		}
	}
	add(cfg.Hub.URL)
	add(cfg.Provider.BaseURL)
	add(cfg.Provider.Tier2BaseURL)
	add(cfg.Provider.FallbackBaseURL)
	add(cfg.Alerting.AlertWebhookURL)
	add(cfg.Cloud.Endpoint)
	add(cfg.Cloud.WebhookURL)
	if strings.TrimSpace(cfg.Telegram.BotToken) != "" {
		add("https://api.telegram.org")
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Cloud.Provider), "hetzner") {
		add("https://api.hetzner.cloud")
	}
	if cfg.EffectiveDBDriver() == "postgres" {
		if h := strings.TrimSpace(cfg.Database.Host); h != "" && !strings.EqualFold(h, "localhost") && h != "127.0.0.1" && h != "::1" {
			add(h)
		}
	}
	return urls
}

func seedGuardInfraLiterals(guard *policy.Guard, cfg *config.Config) {
	if guard == nil || cfg == nil {
		return
	}
	for _, raw := range collectConfiguredInfraURLs(cfg) {
		host := strings.TrimSpace(raw)
		if strings.Contains(host, "://") {
			if u, err := url.Parse(host); err == nil {
				host = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			guard.AddProtectedInfraIPs(host)
		}
	}
}

func seedKnownNodeInfraIPs(ctx context.Context, guard *policy.Guard, st core.Store) {
	if guard == nil || st == nil {
		return
	}
	qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	nodes, err := st.ListNodes(qCtx)
	if err != nil || len(nodes) == 0 {
		return
	}
	var ips []string
	for _, n := range nodes {
		if ip := extractIPFromRemoteAddr(n.RemoteAddr); ip != "" {
			ips = append(ips, ip)
		}
	}
	if len(ips) > 0 {
		guard.AddProtectedInfraIPs(ips...)
	}
}

func extractIPFromRemoteAddr(remoteAddr string) string {
	s := strings.TrimSpace(remoteAddr)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(strings.TrimSpace(s), "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}
