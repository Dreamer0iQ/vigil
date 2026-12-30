//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
)

func TestBuildAgentCollectorsSkipsDisabledModules(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-modular"
	cfg.DataDir = dataDir
	cfg.Intervals.SurvivalSec = 10
	cfg.Intervals.ExposureSec = 30
	cfg.Intervals.ServicesSec = 0
	cfg.Intervals.IntrusionSec = 0
	cfg.Intervals.VulnsHours = 0
	cfg.Intervals.DDOSec = 0

	guard := policy.NewGuard(cfg)
	cols, err := buildAgentCollectors(ctx, cfg, filepath.Join(dataDir, "config.yaml"), "edge-modular", guard)
	if err != nil {
		t.Fatalf("buildAgentCollectors failed: %v", err)
	}
	defer func() {
		if err := cols.Close(); err != nil {
			t.Fatalf("cols.Close() failed: %v", err)
		}
	}()

	if cols.Intrusion != nil {
		t.Fatal("expected Intrusion to be nil when IntrusionSec=0")
	}
	if cols.Vulns != nil {
		t.Fatal("expected Vulns to be nil when VulnsHours=0")
	}
	if cols.DDOSLogs != nil {
		t.Fatal("expected DDOSLogs to be nil when DDOSec=0")
	}
	if cols.Services != nil {
		t.Fatal("expected Services to be nil when ServicesSec=0")
	}
	if cols.Cron != nil {
		t.Fatal("expected Cron to be nil when ServicesSec=0 and IntrusionSec=0")
	}
	if cols.Survival == nil || cols.Exposure == nil {
		t.Fatalf("expected Survival and Exposure initialized, got survival=%v exposure=%v", cols.Survival, cols.Exposure)
	}
	if got := cols.Modules.ActiveNames(); !reflect.DeepEqual(got, []string{"survival", "exposure"}) {
		t.Fatalf("ActiveNames() = %v, want [survival exposure]", got)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "baselines.json")); !os.IsNotExist(err) {
		t.Fatalf("expected baselines.json untouched when intrusion disabled, stat err=%v", err)
	}

	mgr := collector.NewManager(nil, bus.New(), time.Minute)
	cols.RegisterWith(mgr)
	if len(mgr.Collectors()) != 2 {
		t.Fatalf("registered collectors = %d, want 2", len(mgr.Collectors()))
	}

	snap := buildAgentSnapshot(ctx, "edge-modular", cols)
	if snap == nil || snap.NodeID != "edge-modular" || len(snap.Services) != 0 || len(snap.CronJobs) != 0 {
		t.Fatalf("unexpected snapshot with disabled collectors: %+v", snap)
	}

	// Nil collectors struct must also safely build an empty snapshot without panicking.
	emptySnap := buildAgentSnapshot(ctx, "edge-nil", nil)
	if emptySnap == nil || emptySnap.NodeID != "edge-nil" {
		t.Fatalf("unexpected snapshot for nil collectors: %+v", emptySnap)
	}

	if err := cols.Close(); err != nil {
		t.Fatalf("cols.Close() failed: %v", err)
	}
	if len(cols.Modules.ActiveNames()) != 0 {
		t.Fatalf("expected 0 active modules after Close, got %v", cols.Modules.ActiveNames())
	}
}

func TestBuildAgentCollectorsInitializesEnabledOptionalServices(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-full"
	cfg.DataDir = tmp
	cfg.Security.WatchLogPaths = []string{filepath.Join(tmp, "auth.log")}

	cols, err := buildAgentCollectors(ctx, cfg, filepath.Join(tmp, "config.yaml"), "edge-full", policy.NewGuard(cfg))
	if err != nil {
		t.Fatalf("buildAgentCollectors failed: %v", err)
	}
	defer func() { _ = cols.Close() }()

	if cols.Survival == nil || cols.Exposure == nil || cols.Services == nil ||
		cols.Intrusion == nil || cols.Vulns == nil || cols.DDOSLogs == nil || cols.Cron == nil {
		t.Fatalf("expected all collectors initialized when intervals > 0, got %+v", cols)
	}

	mgr := collector.NewManager(nil, bus.New(), time.Minute)
	cols.RegisterWith(mgr)
	if len(mgr.Collectors()) != 7 {
		t.Fatalf("registered collectors = %d, want 7", len(mgr.Collectors()))
	}
}

func TestLoadAgentConfigDataDirDefaults(t *testing.T) {
	tmp := t.TempDir()

	missingCfg, err := loadAgentConfig(filepath.Join(tmp, "missing.yaml"))
	if err != nil {
		t.Fatalf("loadAgentConfig missing: %v", err)
	}
	if missingCfg.DataDir != "/var/lib/vigil-agent" {
		t.Fatalf("missing config DataDir = %q, want /var/lib/vigil-agent", missingCfg.DataDir)
	}

	omittedPath := filepath.Join(tmp, "omitted.yaml")
	if err := os.WriteFile(omittedPath, []byte("hub:\n  url: https://hub.example.com:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	omittedCfg, err := loadAgentConfig(omittedPath)
	if err != nil {
		t.Fatalf("loadAgentConfig omitted: %v", err)
	}
	if omittedCfg.DataDir != "/var/lib/vigil-agent" {
		t.Fatalf("omitted data_dir DataDir = %q, want /var/lib/vigil-agent", omittedCfg.DataDir)
	}

	emptyPath := filepath.Join(tmp, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("data_dir: \"\"\nhub:\n  url: https://hub.example.com:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCfg, err := loadAgentConfig(emptyPath)
	if err != nil {
		t.Fatalf("loadAgentConfig empty: %v", err)
	}
	if emptyCfg.DataDir != "/var/lib/vigil-agent" {
		t.Fatalf("empty data_dir DataDir = %q, want /var/lib/vigil-agent", emptyCfg.DataDir)
	}

	customDir := filepath.Join(tmp, "custom-agent")
	customPath := filepath.Join(tmp, "custom.yaml")
	if err := os.WriteFile(customPath, []byte("data_dir: "+customDir+"\nhub:\n  url: https://hub.example.com:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customCfg, err := loadAgentConfig(customPath)
	if err != nil {
		t.Fatalf("loadAgentConfig custom: %v", err)
	}
	if customCfg.DataDir != customDir {
		t.Fatalf("custom data_dir DataDir = %q, want %q", customCfg.DataDir, customDir)
	}
}

func TestNewAgentLocalJournalSkippedWhenExecdConfigured(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataDir = tmp

	if j := newAgentLocalJournal(cfg, filepath.Join(tmp, "config.yaml"), "edge-1", "/run/vigil/execd.sock"); j != nil {
		j.Close()
		t.Fatal("expected nil local journal when execd-socket is configured")
	}
	if _, err := os.Stat(filepath.Join(tmp, "snapshots")); !os.IsNotExist(err) {
		t.Fatalf("expected snapshots dir NOT created when execd-socket is configured, stat err=%v", err)
	}

	j := newAgentLocalJournal(cfg, filepath.Join(tmp, "config.yaml"), "edge-1", "")
	if j == nil {
		t.Fatal("expected non-nil local journal when execd-socket is empty")
	}
	j.Close()
}

func TestAgentTelemetryLoopHandlesNilSurvivalAndVulns(t *testing.T) {
	tmp := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:     "wss://127.0.0.1:1/ws",
		NodeID:     "edge-nil-telemetry",
		PrivateKey: priv,
		WALPath:    filepath.Join(tmp, "pending.jsonl"),
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		agentTelemetryLoop(ctx, client, nil, nil, func(sCtx context.Context) *core.NodeSnapshot {
			return buildAgentSnapshot(sCtx, "edge-nil-telemetry", nil)
		}, time.Millisecond, 10*time.Millisecond)
	}()
	<-done
}
