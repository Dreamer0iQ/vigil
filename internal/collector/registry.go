package collector

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

// ErrModuleNotInitialized is returned when Collect is called on a Module that
// has not been initialized (or has already been closed).
var ErrModuleNotInitialized = errors.New("collector: module not initialized")

// ModuleDeps supplies runtime dependencies injected into collector Modules
// during Init. Disabled modules never receive Init and therefore never touch
// host files, logs, or kernel watcher file descriptors.
type ModuleDeps struct {
	NodeID          string
	Config          config.Config
	ConfigPath      string
	DataDir         string
	Guard           core.PolicyGuard
	BaselineStore   core.BaselineStore
	WatchLogPaths   []string
	AccessLogPaths  []string
	KeyPaths        []string
	PortsProvider   func() []core.PortExposure
	MaydayCallback  MaydayCallback
	CronInterval    time.Duration
	StartWatchers   bool
	SeedOwnerIPs    bool
	EnabledModules  map[string]bool // optional opt-in allowlist (non-empty => only listed modules init)
	DisabledModules map[string]bool // optional explicit denylist (takes precedence over Enabled(cfg))
}

func (d ModuleDeps) isBlockedByDeps(moduleName string) bool {
	key := strings.ToLower(strings.TrimSpace(moduleName))
	if len(d.DisabledModules) > 0 {
		for k, disabled := range d.DisabledModules {
			if disabled && strings.ToLower(strings.TrimSpace(k)) == key {
				return true
			}
		}
	}
	if len(d.EnabledModules) > 0 {
		for k, enabled := range d.EnabledModules {
			if enabled && strings.ToLower(strings.TrimSpace(k)) == key {
				return false
			}
		}
		return true
	}
	return false
}

func (d ModuleDeps) resolvedNodeID(cfg config.Config) string {
	if s := strings.TrimSpace(d.NodeID); s != "" {
		return s
	}
	if s := strings.TrimSpace(cfg.NodeName); s != "" {
		return s
	}
	return "local"
}

func (d ModuleDeps) resolvedDataDir(cfg config.Config) string {
	if s := strings.TrimSpace(d.DataDir); s != "" {
		return s
	}
	return strings.TrimSpace(cfg.DataDir)
}

func (d ModuleDeps) resolvedWatchLogs(cfg config.Config) []string {
	if len(d.WatchLogPaths) > 0 {
		return append([]string(nil), d.WatchLogPaths...)
	}
	if len(cfg.Security.WatchLogPaths) > 0 {
		return append([]string(nil), cfg.Security.WatchLogPaths...)
	}
	return []string{"/var/log/auth.log", "/var/log/secure"}
}

func (d ModuleDeps) resolvedAccessLogs() []string {
	if len(d.AccessLogPaths) > 0 {
		return append([]string(nil), d.AccessLogPaths...)
	}
	return []string{"/var/log/nginx/access.log", "/var/log/caddy/access.log"}
}

// Module is the opt-in lifecycle contract for a modular collector domain.
// Implementations MUST keep New* lightweight and defer opening host FDs,
// reading logs, or starting watchers strictly to Init().
type Module interface {
	Name() string
	Enabled(cfg config.Config) bool
	Init(ctx context.Context, deps ModuleDeps) error
	Collect(ctx context.Context) ([]core.Signal, error)
	Close() error
}

// ModuleRegistry manages opt-in collector Module registration, selective
// initialization, collection, and ordered teardown.
type ModuleRegistry struct {
	mu      sync.RWMutex
	order   []string
	modules map[string]Module
	active  []Module
}

// NewModuleRegistry creates an empty ModuleRegistry.
func NewModuleRegistry() *ModuleRegistry {
	return &ModuleRegistry{
		modules: make(map[string]Module),
	}
}

// NewDefaultModuleRegistry creates a ModuleRegistry pre-registered with all 6
// built-in collector domain adapters: survival, exposure, intrusion, ddos,
// vulns, and cron. None of them are initialized until InitEnabled is called.
func NewDefaultModuleRegistry() *ModuleRegistry {
	r := NewModuleRegistry()
	for _, m := range []Module{
		NewSurvivalModule(),
		NewExposureModule(),
		NewIntrusionModule(),
		NewDDOSModule(),
		NewVulnsModule(),
		NewCronModule(),
	} {
		_ = r.Register(m)
	}
	return r
}

// Register adds m to the registry. Returns an error if m is nil, has an empty
// name, or duplicates an already-registered module name.
func (r *ModuleRegistry) Register(m Module) error {
	if m == nil {
		return errors.New("collector: cannot register nil module")
	}
	name := strings.ToLower(strings.TrimSpace(m.Name()))
	if name == "" {
		return errors.New("collector: module name must not be empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.modules[name]; exists {
		return fmt.Errorf("collector: duplicate module %q", name)
	}
	r.modules[name] = m
	r.order = append(r.order, name)
	return nil
}

// InitEnabled evaluates Enabled(cfg) (and deps opt-in/opt-out filters) for every
// registered module in registration order. Disabled modules are skipped
// completely: their Init is never invoked. If an enabled module fails to
// initialize, all previously initialized modules in this call are cleanly closed
// before returning the error.
func (r *ModuleRegistry) InitEnabled(ctx context.Context, cfg config.Config, deps ModuleDeps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	// Close any previously active modules before re-initializing.
	prevActive := r.active
	r.active = nil
	ordered := make([]Module, 0, len(r.order))
	for _, name := range r.order {
		ordered = append(ordered, r.modules[name])
	}
	r.mu.Unlock()

	for i := len(prevActive) - 1; i >= 0; i-- {
		_ = prevActive[i].Close()
	}

	effectiveDeps := deps
	effectiveDeps.Config = cfg

	var initialized []Module
	var activeExposure *ExposureModule

	for _, mod := range ordered {
		if effectiveDeps.isBlockedByDeps(mod.Name()) || !mod.Enabled(cfg) {
			continue
		}
		modDeps := effectiveDeps
		if modDeps.PortsProvider == nil && activeExposure != nil {
			if expCol := activeExposure.Collector(); expCol != nil {
				modDeps.PortsProvider = expCol.LatestPorts
			}
		}
		if err := mod.Init(ctx, modDeps); err != nil {
			for i := len(initialized) - 1; i >= 0; i-- {
				_ = initialized[i].Close()
			}
			return fmt.Errorf("collector: init module %q: %w", mod.Name(), err)
		}
		initialized = append(initialized, mod)
		if em, ok := mod.(*ExposureModule); ok {
			activeExposure = em
		}
	}

	r.mu.Lock()
	r.active = initialized
	r.mu.Unlock()
	return nil
}

// ActiveModules returns a snapshot of all currently initialized modules in
// initialization order.
func (r *ModuleRegistry) ActiveModules() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Module, len(r.active))
	copy(out, r.active)
	return out
}

// ActiveNames returns the names of all currently initialized modules.
func (r *ModuleRegistry) ActiveNames() []string {
	mods := r.ActiveModules()
	names := make([]string, len(mods))
	for i, m := range mods {
		names[i] = m.Name()
	}
	return names
}

// CollectAll runs Collect on every active (initialized) module, returning all
// emitted signals and any joined collection errors. Disabled modules are never
// invoked.
func (r *ModuleRegistry) CollectAll(ctx context.Context) ([]core.Signal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mods := r.ActiveModules()
	var signals []core.Signal
	var errs []error
	for _, mod := range mods {
		sigs, err := mod.Collect(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("module %s: %w", mod.Name(), err))
			continue
		}
		if len(sigs) > 0 {
			signals = append(signals, sigs...)
		}
	}
	return signals, errors.Join(errs...)
}

// CloseAll closes all active modules in reverse initialization order and clears
// the active module set.
func (r *ModuleRegistry) CloseAll() error {
	r.mu.Lock()
	active := r.active
	r.active = nil
	r.mu.Unlock()

	var errs []error
	for i := len(active) - 1; i >= 0; i-- {
		if err := active[i].Close(); err != nil {
			errs = append(errs, fmt.Errorf("close module %s: %w", active[i].Name(), err))
		}
	}
	return errors.Join(errs...)
}

// --- Built-in Domain Collector Module Adapters ---

// IntrusionModule adapts IntrusionCollector to the opt-in Module contract.
// When disabled, Init is never called so fanotify/inotify FDs are never opened
// and host logs/binaries are never inspected.
type IntrusionModule struct {
	mu            sync.RWMutex
	col           *IntrusionCollector
	watcherCancel context.CancelFunc
	watcherDone   chan struct{}
}

var _ Module = (*IntrusionModule)(nil)

// NewIntrusionModule returns an uninitialized IntrusionModule.
func NewIntrusionModule() *IntrusionModule { return &IntrusionModule{} }

func (m *IntrusionModule) Name() string { return "intrusion" }

func (m *IntrusionModule) Enabled(cfg config.Config) bool {
	return cfg.Intervals.IntrusionSec > 0
}

func (m *IntrusionModule) Init(ctx context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := time.Duration(cfg.Intervals.IntrusionSec) * time.Second
	if interval <= 0 {
		interval = 60 * time.Second
	}
	col := NewIntrusionCollector(
		deps.resolvedNodeID(cfg),
		interval,
		deps.Guard,
		cfg.Security.CanaryPaths,
		deps.resolvedWatchLogs(cfg),
	)
	col.SetAutoFreeze(cfg.Security.AutoFreezeEnabled)
	if dataDir := deps.resolvedDataDir(cfg); dataDir != "" {
		col.SetDataDir(dataDir)
	}
	if cfgPath := strings.TrimSpace(deps.ConfigPath); cfgPath != "" {
		col.SetConfigDir(filepath.Dir(cfgPath))
	}
	if len(deps.KeyPaths) > 0 {
		col.AddKeyPaths(deps.KeyPaths...)
	}
	if deps.BaselineStore != nil {
		col.SetBaselineStore(deps.BaselineStore)
	}
	if deps.MaydayCallback != nil {
		col.SetMaydayCallback(deps.MaydayCallback)
	}

	var cancel context.CancelFunc
	var done chan struct{}
	if deps.StartWatchers {
		watchCtx, c := context.WithCancel(context.WithoutCancel(ctx))
		cancel = c
		done = make(chan struct{})
		ready := make(chan struct{})
		go func() {
			defer close(done)
			_ = col.StartCanaryWatcher(watchCtx, ready)
		}()
		select {
		case <-ready:
		case <-ctx.Done():
			cancel()
			<-done
			return ctx.Err()
		}
	}

	m.mu.Lock()
	m.col = col
	m.watcherCancel = cancel
	m.watcherDone = done
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying IntrusionCollector, or nil if not initialized.
func (m *IntrusionModule) Collector() *IntrusionCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *IntrusionModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *IntrusionModule) Close() error {
	m.mu.Lock()
	cancel := m.watcherCancel
	done := m.watcherDone
	m.watcherCancel = nil
	m.watcherDone = nil
	m.col = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	return nil
}

// DDOSModule adapts DDOSLogsCollector to the opt-in Module contract.
type DDOSModule struct {
	mu  sync.RWMutex
	col *DDOSLogsCollector
}

var _ Module = (*DDOSModule)(nil)

// NewDDOSModule returns an uninitialized DDOSModule.
func NewDDOSModule() *DDOSModule { return &DDOSModule{} }

func (m *DDOSModule) Name() string { return "ddos" }

func (m *DDOSModule) Enabled(cfg config.Config) bool {
	return cfg.Intervals.DDOSec > 0
}

func (m *DDOSModule) Init(ctx context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := time.Duration(cfg.Intervals.DDOSec) * time.Second
	if interval <= 0 {
		interval = 15 * time.Second
	}
	col := NewDDOSLogsCollector(
		deps.resolvedNodeID(cfg),
		interval,
		deps.Guard,
		deps.resolvedWatchLogs(cfg),
		deps.resolvedAccessLogs(),
	)
	if deps.SeedOwnerIPs {
		col.SeedOwnerIPsFromRecentLogs(ctx)
	}
	m.mu.Lock()
	m.col = col
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying DDOSLogsCollector, or nil if not initialized.
func (m *DDOSModule) Collector() *DDOSLogsCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *DDOSModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *DDOSModule) Close() error {
	m.mu.Lock()
	m.col = nil
	m.mu.Unlock()
	return nil
}

// VulnsModule adapts VulnsCollector to the opt-in Module contract.
type VulnsModule struct {
	mu  sync.RWMutex
	col *VulnsCollector
}

var _ Module = (*VulnsModule)(nil)

// NewVulnsModule returns an uninitialized VulnsModule.
func NewVulnsModule() *VulnsModule { return &VulnsModule{} }

func (m *VulnsModule) Name() string { return "vulns" }

func (m *VulnsModule) Enabled(cfg config.Config) bool {
	return cfg.Intervals.VulnsHours > 0
}

func (m *VulnsModule) Init(_ context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := time.Duration(cfg.Intervals.VulnsHours) * time.Hour
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	cachePath := ""
	if dataDir := deps.resolvedDataDir(cfg); dataDir != "" {
		cachePath = filepath.Join(dataDir, "vulns-cache.json")
	}
	col := NewVulnsCollector(deps.resolvedNodeID(cfg), interval, cachePath)
	if deps.PortsProvider != nil {
		col.SetPortsProvider(deps.PortsProvider)
	}
	m.mu.Lock()
	m.col = col
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying VulnsCollector, or nil if not initialized.
func (m *VulnsModule) Collector() *VulnsCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *VulnsModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *VulnsModule) Close() error {
	m.mu.Lock()
	m.col = nil
	m.mu.Unlock()
	return nil
}

// ExposureModule adapts ExposureCollector to the opt-in Module contract.
type ExposureModule struct {
	mu  sync.RWMutex
	col *ExposureCollector
}

var _ Module = (*ExposureModule)(nil)

// NewExposureModule returns an uninitialized ExposureModule.
func NewExposureModule() *ExposureModule { return &ExposureModule{} }

func (m *ExposureModule) Name() string { return "exposure" }

func (m *ExposureModule) Enabled(cfg config.Config) bool {
	return cfg.Intervals.ExposureSec > 0
}

func (m *ExposureModule) Init(_ context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := time.Duration(cfg.Intervals.ExposureSec) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	col := NewExposureCollector(deps.resolvedNodeID(cfg), interval)
	m.mu.Lock()
	m.col = col
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying ExposureCollector, or nil if not initialized.
func (m *ExposureModule) Collector() *ExposureCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *ExposureModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *ExposureModule) Close() error {
	m.mu.Lock()
	m.col = nil
	m.mu.Unlock()
	return nil
}

// CronModule adapts CronCollector to the opt-in Module contract.
type CronModule struct {
	mu        sync.RWMutex
	col       *CronCollector
	enabledFn func(config.Config) bool
}

var _ Module = (*CronModule)(nil)

// NewCronModule returns an uninitialized CronModule.
func NewCronModule() *CronModule { return &CronModule{} }

// NewCronModuleWithPredicate returns a CronModule using a custom Enabled predicate.
func NewCronModuleWithPredicate(fn func(config.Config) bool) *CronModule {
	return &CronModule{enabledFn: fn}
}

func (m *CronModule) Name() string { return "cron" }

func (m *CronModule) Enabled(cfg config.Config) bool {
	if m.enabledFn != nil {
		return m.enabledFn(cfg)
	}
	return cfg.Intervals.ServicesSec > 0 || cfg.Intervals.IntrusionSec > 0
}

func (m *CronModule) Init(_ context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := deps.CronInterval
	if interval <= 0 {
		interval = defaultCronInterval
	}
	col := NewCronCollector(deps.resolvedNodeID(cfg), interval)
	m.mu.Lock()
	m.col = col
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying CronCollector, or nil if not initialized.
func (m *CronModule) Collector() *CronCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *CronModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *CronModule) Close() error {
	m.mu.Lock()
	m.col = nil
	m.mu.Unlock()
	return nil
}

// SurvivalModule adapts SurvivalCollector to the opt-in Module contract.
type SurvivalModule struct {
	mu  sync.RWMutex
	col *SurvivalCollector
}

var _ Module = (*SurvivalModule)(nil)

// NewSurvivalModule returns an uninitialized SurvivalModule.
func NewSurvivalModule() *SurvivalModule { return &SurvivalModule{} }

func (m *SurvivalModule) Name() string { return "survival" }

func (m *SurvivalModule) Enabled(cfg config.Config) bool {
	return cfg.Intervals.SurvivalSec > 0
}

func (m *SurvivalModule) Init(_ context.Context, deps ModuleDeps) error {
	cfg := deps.Config
	interval := time.Duration(cfg.Intervals.SurvivalSec) * time.Second
	if interval <= 0 {
		interval = 10 * time.Second
	}
	col := NewSurvivalCollector(deps.resolvedNodeID(cfg), interval, deps.Guard)
	m.mu.Lock()
	m.col = col
	m.mu.Unlock()
	return nil
}

// Collector returns the underlying SurvivalCollector, or nil if not initialized.
func (m *SurvivalModule) Collector() *SurvivalCollector {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.col
}

func (m *SurvivalModule) Collect(ctx context.Context) ([]core.Signal, error) {
	col := m.Collector()
	if col == nil {
		return nil, fmt.Errorf("%w: %s", ErrModuleNotInitialized, m.Name())
	}
	return col.Collect(ctx)
}

func (m *SurvivalModule) Close() error {
	m.mu.Lock()
	m.col = nil
	m.mu.Unlock()
	return nil
}
