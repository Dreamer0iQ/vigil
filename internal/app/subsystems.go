package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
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
	Modules        *collector.ModuleRegistry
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
	keyPaths := []string{
		filepath.Join(cfg.DataDir, "keys"),
		filepath.Join(cfg.DataDir, "tls"),
		"/etc/vigil/vigil.env",
		"/etc/vigil/hub.env",
		"/etc/vigil/agent.env",
	}
	if strings.TrimSpace(cfgPath) != "" {
		cfgDir := filepath.Dir(cfgPath)
		for _, envName := range []string{"vigil.env", "hub.env", "agent.env"} {
			envPath := filepath.Join(cfgDir, envName)
			if filepath.Clean(envPath) != filepath.Join("/etc/vigil", envName) {
				keyPaths = append(keyPaths, envPath)
			}
		}
	}
	if kp := strings.TrimSpace(cfg.Hub.KeyPath); kp != "" {
		keyPaths = append(keyPaths, kp)
		if kpDir := filepath.Dir(kp); kpDir != "" && kpDir != "." {
			keyPaths = append(keyPaths, kpDir)
		}
	}

	var baselineStore core.BaselineStore
	if st != nil {
		baselineStore = st
	}

	modules := collector.NewDefaultModuleRegistry()
	if err := modules.InitEnabled(ctx, *cfg, collector.ModuleDeps{
		NodeID:         nodeID,
		ConfigPath:     cfgPath,
		DataDir:        cfg.DataDir,
		Guard:          guard,
		BaselineStore:  baselineStore,
		WatchLogPaths:  watchLogs,
		AccessLogPaths: DefaultAccessLogs(),
		KeyPaths:       keyPaths,
		CronInterval:   5 * time.Minute,
		StartWatchers:  false,
		SeedOwnerIPs:   true,
	}); err != nil {
		journal.Close()
		if st != nil {
			_ = st.Close()
		}
		return nil, fmt.Errorf("init collector modules: %w", err)
	}

	var (
		survival      *collector.SurvivalCollector
		exposure      *collector.ExposureCollector
		intrusion     *collector.IntrusionCollector
		vulns         *collector.VulnsCollector
		ddosLogs      *collector.DDOSLogsCollector
		cronCollector *collector.CronCollector
	)
	for _, mod := range modules.ActiveModules() {
		switch m := mod.(type) {
		case *collector.SurvivalModule:
			survival = m.Collector()
		case *collector.ExposureModule:
			exposure = m.Collector()
		case *collector.IntrusionModule:
			intrusion = m.Collector()
		case *collector.VulnsModule:
			vulns = m.Collector()
		case *collector.DDOSModule:
			ddosLogs = m.Collector()
		case *collector.CronModule:
			cronCollector = m.Collector()
		}
	}

	if intrusion != nil && st == nil && cfg.Role == core.RoleNode {
		fbs := collector.NewFileBaselineStore(filepath.Join(cfg.DataDir, "baselines.json"))
		fbs.SetOnSelfWrite(func(p string) {
			intrusion.SuppressSelfWrite(p, 3*time.Second)
		})
		intrusion.SetBaselineStore(fbs)
	}

	var services *collector.ServicesCollector
	if cfg.Intervals.ServicesSec > 0 {
		services = collector.NewServicesCollector(nodeID, time.Duration(cfg.Intervals.ServicesSec)*time.Second)
	}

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
	if survival != nil {
		manager.Register(survival)
	}
	if exposure != nil {
		manager.Register(exposure)
	}
	if services != nil {
		manager.Register(services)
	}
	if intrusion != nil {
		manager.Register(intrusion)
	}
	if vulns != nil {
		manager.Register(vulns)
	}
	if ddosLogs != nil {
		manager.Register(ddosLogs)
	}
	if cronCollector != nil {
		manager.Register(cronCollector)
	}

	return &Subsystems{
		Config:         cfg,
		Store:          st,
		deadmanWrapper: dmWrapper,
		Bus:            eventBus,
		Guard:          guard,
		Redactor:       redactor,
		Journal:        journal,
		Modules:        modules,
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

// Close releases active collector modules, journal timers, and closes the backing store if open.
func (s *Subsystems) Close() {
	if s == nil {
		return
	}
	if s.Modules != nil {
		_ = s.Modules.CloseAll()
	}
	if s.Journal != nil {
		s.Journal.Close()
	}
	if s.Store != nil {
		_ = s.Store.Close()
	}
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
