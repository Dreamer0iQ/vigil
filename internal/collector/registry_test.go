package collector

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
)

type stubCollectorModule struct {
	name      string
	enabledFn func(config.Config) bool
	initErr   error
	collectFn func(context.Context) ([]core.Signal, error)
	closeErr  error

	initCalls    atomic.Int32
	collectCalls atomic.Int32
	closeCalls   atomic.Int32
	closeOrder   *[]string
}

func (s *stubCollectorModule) Name() string { return s.name }

func (s *stubCollectorModule) Enabled(cfg config.Config) bool {
	if s.enabledFn != nil {
		return s.enabledFn(cfg)
	}
	return true
}

func (s *stubCollectorModule) Init(_ context.Context, _ ModuleDeps) error {
	s.initCalls.Add(1)
	return s.initErr
}

func (s *stubCollectorModule) Collect(ctx context.Context) ([]core.Signal, error) {
	s.collectCalls.Add(1)
	if s.collectFn != nil {
		return s.collectFn(ctx)
	}
	return []core.Signal{{
		NodeID:      "node-1",
		Source:      s.name,
		Severity:    core.SeverityInfo,
		Title:       "signal from " + s.name,
		Fingerprint: s.name + ":ok",
	}}, nil
}

func (s *stubCollectorModule) Close() error {
	s.closeCalls.Add(1)
	if s.closeOrder != nil {
		*s.closeOrder = append(*s.closeOrder, s.name)
	}
	return s.closeErr
}

func TestModuleRegistrySkipsDisabledModulesAndRunsActiveLifecycle(t *testing.T) {
	ctx := context.Background()
	var closeOrder []string

	enabledMod := &stubCollectorModule{
		name:       "survival",
		enabledFn:  func(cfg config.Config) bool { return cfg.Intervals.SurvivalSec > 0 },
		closeOrder: &closeOrder,
	}
	disabledByCfg := &stubCollectorModule{
		name:       "intrusion",
		enabledFn:  func(cfg config.Config) bool { return cfg.Intervals.IntrusionSec > 0 },
		closeOrder: &closeOrder,
	}
	disabledByDeps := &stubCollectorModule{
		name:       "cron",
		enabledFn:  func(config.Config) bool { return true },
		closeOrder: &closeOrder,
	}
	secondEnabled := &stubCollectorModule{
		name:       "exposure",
		enabledFn:  func(cfg config.Config) bool { return cfg.Intervals.ExposureSec > 0 },
		closeOrder: &closeOrder,
	}

	reg := NewModuleRegistry()
	for _, m := range []Module{enabledMod, disabledByCfg, disabledByDeps, secondEnabled} {
		if err := reg.Register(m); err != nil {
			t.Fatalf("Register(%s) failed: %v", m.Name(), err)
		}
	}
	// Duplicate registration must fail.
	if err := reg.Register(enabledMod); err == nil {
		t.Fatal("expected duplicate Register to return an error")
	}

	cfg := *config.DefaultConfig()
	cfg.Intervals.IntrusionSec = 0 // disable intrusion via config
	deps := ModuleDeps{
		NodeID:          "node-test",
		DisabledModules: map[string]bool{"cron": true},
	}

	if err := reg.InitEnabled(ctx, cfg, deps); err != nil {
		t.Fatalf("InitEnabled failed: %v", err)
	}

	if got := reg.ActiveNames(); !reflect.DeepEqual(got, []string{"survival", "exposure"}) {
		t.Fatalf("ActiveNames() = %v, want [survival exposure]", got)
	}
	if disabledByCfg.initCalls.Load() != 0 {
		t.Fatalf("disabled intrusion module MUST NOT be initialized (initCalls=%d)", disabledByCfg.initCalls.Load())
	}
	if disabledByDeps.initCalls.Load() != 0 {
		t.Fatalf("disabled cron module MUST NOT be initialized (initCalls=%d)", disabledByDeps.initCalls.Load())
	}
	if enabledMod.initCalls.Load() != 1 || secondEnabled.initCalls.Load() != 1 {
		t.Fatalf("expected enabled modules initialized once, got survival=%d exposure=%d",
			enabledMod.initCalls.Load(), secondEnabled.initCalls.Load())
	}

	sigs, err := reg.CollectAll(ctx)
	if err != nil {
		t.Fatalf("CollectAll failed: %v", err)
	}
	if len(sigs) != 2 {
		t.Fatalf("CollectAll returned %d signals, want 2", len(sigs))
	}
	if disabledByCfg.collectCalls.Load() != 0 || disabledByDeps.collectCalls.Load() != 0 {
		t.Fatal("disabled modules must never be collected")
	}

	if err := reg.CloseAll(); err != nil {
		t.Fatalf("CloseAll failed: %v", err)
	}
	if !reflect.DeepEqual(closeOrder, []string{"exposure", "survival"}) {
		t.Fatalf("CloseAll LIFO order = %v, want [exposure survival]", closeOrder)
	}
	if len(reg.ActiveModules()) != 0 {
		t.Fatalf("expected 0 active modules after CloseAll, got %d", len(reg.ActiveModules()))
	}
}

func TestModuleRegistryRollbackOnInitError(t *testing.T) {
	ctx := context.Background()
	var closeOrder []string

	m1 := &stubCollectorModule{name: "m1", closeOrder: &closeOrder}
	m2 := &stubCollectorModule{name: "m2", initErr: errors.New("boom"), closeOrder: &closeOrder}
	m3 := &stubCollectorModule{name: "m3", closeOrder: &closeOrder}

	reg := NewModuleRegistry()
	_ = reg.Register(m1)
	_ = reg.Register(m2)
	_ = reg.Register(m3)

	err := reg.InitEnabled(ctx, *config.DefaultConfig(), ModuleDeps{})
	if err == nil {
		t.Fatal("expected InitEnabled to propagate init error")
	}
	if m1.closeCalls.Load() != 1 {
		t.Fatalf("expected already-initialized m1 closed on init rollback, got %d", m1.closeCalls.Load())
	}
	if m3.initCalls.Load() != 0 {
		t.Fatalf("expected m3 never initialized after m2 error, got %d", m3.initCalls.Load())
	}
	if len(reg.ActiveModules()) != 0 {
		t.Fatalf("expected no active modules after failed InitEnabled, got %v", reg.ActiveNames())
	}
}

func TestDefaultCollectorModulesDisabledNeverInitHostResources(t *testing.T) {
	ctx := context.Background()
	surv := NewSurvivalModule()
	exp := NewExposureModule()
	intr := NewIntrusionModule()
	ddos := NewDDOSModule()
	vulns := NewVulnsModule()
	cronMod := NewCronModule()

	reg := NewModuleRegistry()
	for _, m := range []Module{surv, exp, intr, ddos, vulns, cronMod} {
		if err := reg.Register(m); err != nil {
			t.Fatalf("Register(%s): %v", m.Name(), err)
		}
	}

	// Disable intrusion, vulns, and cron; keep survival, exposure, ddos enabled.
	cfg := *config.DefaultConfig()
	cfg.Intervals.IntrusionSec = 0
	cfg.Intervals.VulnsHours = 0
	cfg.DataDir = t.TempDir()

	deps := ModuleDeps{
		NodeID:          "edge-modular",
		DataDir:         cfg.DataDir,
		DisabledModules: map[string]bool{"cron": true},
		StartWatchers:   true, // even with StartWatchers=true, disabled intrusion MUST NOT init or open FDs!
	}

	if err := reg.InitEnabled(ctx, cfg, deps); err != nil {
		t.Fatalf("InitEnabled failed: %v", err)
	}
	defer func() { _ = reg.CloseAll() }()

	if got := reg.ActiveNames(); !reflect.DeepEqual(got, []string{"survival", "exposure", "ddos"}) {
		t.Fatalf("ActiveNames() = %v, want [survival exposure ddos]", got)
	}
	if intr.Collector() != nil {
		t.Fatal("disabled IntrusionModule must leave underlying collector nil")
	}
	if vulns.Collector() != nil {
		t.Fatal("disabled VulnsModule must leave underlying collector nil")
	}
	if cronMod.Collector() != nil {
		t.Fatal("disabled CronModule must leave underlying collector nil")
	}
	if surv.Collector() == nil || exp.Collector() == nil || ddos.Collector() == nil {
		t.Fatal("enabled survival/exposure/ddos modules must initialize their collectors")
	}

	// Calling Collect directly on an uninitialized module fails closed.
	if _, err := intr.Collect(ctx); !errors.Is(err, ErrModuleNotInitialized) {
		t.Fatalf("intr.Collect() on disabled module = %v, want ErrModuleNotInitialized", err)
	}

	// Strict opt-in allowlist mode via EnabledModules: only vulns & cron enabled.
	cfgAll := *config.DefaultConfig()
	cfgAll.DataDir = t.TempDir()
	if err := reg.InitEnabled(ctx, cfgAll, ModuleDeps{
		NodeID:         "edge-optin",
		DataDir:        cfgAll.DataDir,
		EnabledModules: map[string]bool{"vulns": true, "cron": true},
	}); err != nil {
		t.Fatalf("InitEnabled opt-in failed: %v", err)
	}
	if got := reg.ActiveNames(); !reflect.DeepEqual(got, []string{"vulns", "cron"}) {
		t.Fatalf("opt-in ActiveNames() = %v, want [vulns cron]", got)
	}
	if intr.Collector() != nil || surv.Collector() != nil {
		t.Fatal("previously active modules must be closed/cleared when excluded from opt-in set")
	}
	if vulns.Collector() == nil || cronMod.Collector() == nil {
		t.Fatal("opt-in vulns and cron modules must be initialized")
	}

	if err := reg.CloseAll(); err != nil {
		t.Fatalf("CloseAll failed: %v", err)
	}
	if vulns.Collector() != nil || cronMod.Collector() != nil {
		t.Fatal("CloseAll must clear underlying module collectors")
	}
}

func TestNewDefaultModuleRegistryRegistersAllSixDomains(t *testing.T) {
	ctx := context.Background()
	reg := NewDefaultModuleRegistry()
	cfg := *config.DefaultConfig()
	cfg.DataDir = t.TempDir()

	if err := reg.InitEnabled(ctx, cfg, ModuleDeps{
		NodeID:        "solo-all",
		DataDir:       cfg.DataDir,
		StartWatchers: false,
	}); err != nil {
		t.Fatalf("InitEnabled(all) failed: %v", err)
	}
	want := []string{"survival", "exposure", "intrusion", "ddos", "vulns", "cron"}
	if got := reg.ActiveNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ActiveNames() = %v, want %v", got, want)
	}
	if err := reg.CloseAll(); err != nil {
		t.Fatalf("CloseAll failed: %v", err)
	}
}
