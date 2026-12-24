//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/app"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
)

func TestRunUndoFreshFallbackTimeoutAfterPrimaryStarvation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	dataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.DataDir = dataDir
	cfg.NodeName = "undo-timeout-test"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	// Create a real file-snapshot journal record on disk so UndoAction can revert it cleanly.
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}
	actionID := "act-r6-timeout-1"
	exp := time.Now().UTC().Add(time.Hour)
	rec := core.ActionRecord{
		ID:            actionID,
		NodeID:        cfg.NodeName,
		ActionType:    "test_noop_revert",
		Target:        "demo-target",
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &exp,
		CreatedAt:     time.Now().UTC(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapshotsDir, actionID+".json"), raw, 0o600); err != nil {
		t.Fatalf("write rollback snapshot: %v", err)
	}

	origPrimary := undoPrimaryTimeout
	origFallback := undoFallbackTimeout
	origBuild := undoBuildSubsystems
	defer func() {
		undoPrimaryTimeout = origPrimary
		undoFallbackTimeout = origFallback
		undoBuildSubsystems = origBuild
	}()

	undoPrimaryTimeout = 40 * time.Millisecond
	undoFallbackTimeout = 5 * time.Second

	var primaryTimedOut bool
	var fallbackRemaining time.Duration
	undoBuildSubsystems = func(ctx context.Context, c *config.Config, path string, withDB bool) (*app.Subsystems, error) {
		if withDB {
			// Simulate a TCP-blackholed PostgreSQL host exhausting the entire primary sub-context.
			<-ctx.Done()
			primaryTimedOut = true
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			t.Fatalf("fallback context already canceled: %v", ctx.Err())
		}
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatalf("expected deadline on fallback context")
		}
		fallbackRemaining = time.Until(dl)
		sub, bErr := app.BuildSubsystems(ctx, c, path, false)
		if bErr != nil {
			return nil, bErr
		}
		sub.Journal.RegisterReverter("test_noop_revert", func(rCtx context.Context, _ core.ActionRecord) error {
			if rCtx.Err() != nil {
				return rCtx.Err()
			}
			return nil
		})
		return sub, nil
	}

	if err := runUndo(cfgPath, []string{actionID}); err != nil {
		t.Fatalf("runUndo failed after primary DB timeout starvation: %v", err)
	}
	if !primaryTimedOut {
		t.Fatalf("expected primary DB build attempt to time out first")
	}
	if fallbackRemaining < 2*time.Second {
		t.Fatalf("expected fresh fallback deadline >= 2s, got %v", fallbackRemaining)
	}
}

func TestRunNodesRePinFreshFallbackTimeoutAfterHungDaemon(t *testing.T) {
	// Start a local HTTP server that hangs until released (simulating a hung local daemon).
	release := make(chan struct{})
	hungSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(release)
		hungSrv.Close()
	}()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Web.Listen = strings.TrimPrefix(hungSrv.URL, "http://")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	newSHA := strings.Repeat("c3", 32)
	fakeSt := &fakeRePinStore{
		nodes: map[string]*core.NodeInfo{
			"edge-hung": {
				ID:           "edge-hung",
				Name:         "edge-hung",
				Status:       core.NodeStatusTampered,
				BinarySHA256: strings.Repeat("00", 32),
			},
		},
		incidents: map[string]core.Incident{},
	}

	origPrimary := rePinPrimaryTimeout
	origFallback := rePinFallbackTimeout
	origOpen := rePinStoreOpenFn
	defer func() {
		rePinPrimaryTimeout = origPrimary
		rePinFallbackTimeout = origFallback
		rePinStoreOpenFn = origOpen
	}()

	rePinPrimaryTimeout = 50 * time.Millisecond
	rePinFallbackTimeout = 5 * time.Second
	var fbRemaining time.Duration
	rePinStoreOpenFn = func(ctx context.Context, _ string) (rePinStore, error) {
		if ctx.Err() != nil {
			t.Fatalf("offline fallback context already canceled: %v", ctx.Err())
		}
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatalf("expected deadline on offline fallback context")
		}
		fbRemaining = time.Until(dl)
		return fakeSt, nil
	}

	if err := runNodesRePin(cfgPath, []string{"edge-hung", "--sha256", newSHA}); err != nil {
		t.Fatalf("runNodesRePin fallback failed after hung daemon: %v", err)
	}
	if fbRemaining < 2*time.Second {
		t.Fatalf("expected fresh fallback deadline >= 2s, got %v", fbRemaining)
	}
	if got := fakeSt.nodes["edge-hung"].BinarySHA256; got != newSHA {
		t.Fatalf("node BinarySHA256 = %q, want %q", got, newSHA)
	}
	if got := fakeSt.nodes["edge-hung"].Status; got != core.NodeStatusOffline {
		t.Fatalf("node Status = %q, want offline", got)
	}
}

type fakeStatusStoreR6 struct {
	counts map[string]int
}

func (f *fakeStatusStoreR6) CountIncidentsByStatus(_ context.Context) (map[string]int, error) {
	return f.counts, nil
}

func (f *fakeStatusStoreR6) GetDailySpend(_ context.Context, _ string) (*core.DailySpend, error) {
	return nil, nil
}

func (f *fakeStatusStoreR6) Close() error { return nil }

func TestRunStatusTextDisplaysOpenIncidents(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "status-text-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatalf("mkdir data dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "vigil.db"), nil, 0o600); err != nil {
		t.Fatalf("touch vigil.db: %v", err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save config: %v", err)
	}

	origOpen := statusStoreOpenFn
	defer func() { statusStoreOpenFn = origOpen }()
	statusStoreOpenFn = func(_ context.Context, _ string) (statusStore, error) {
		return &fakeStatusStoreR6{
			counts: map[string]int{
				core.IncidentStatusOpen:      3,
				core.IncidentStatusResolving: 1,
				core.IncidentStatusResolved:  12,
			},
		}, nil
	}

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, nil)
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus text failed: %v", runErr)
	}
	out := buf.String()
	if !strings.Contains(out, "Open incidents") || !strings.Contains(out, "4") {
		t.Fatalf("expected vigil status text output to display Open incidents = 4, got:\n%s", out)
	}
}

func TestRunDoctorNodeRoleDiagnostics(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "node.yaml")
	dataDir := filepath.Join(tmp, "data")

	// 1. Healthy node configuration: hub.url reachable, Ed25519 key present with 0600 perms.
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "node-doc-1"
	cfg.DataDir = dataDir
	cfg.Hub.URL = "wss://" + ln.Addr().String()
	keyPath := app.NodeKeyPath(cfg)
	cfg.Hub.KeyPath = keyPath
	if _, _, kErr := hub.LoadOrCreateKeyPair(keyPath); kErr != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", kErr)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod key 0600: %v", err)
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save node config: %v", err)
	}
	if err := runDoctor(cfgPath); err != nil {
		t.Fatalf("expected healthy node doctor to pass, got: %v", err)
	}

	// 2. Loose key permissions (0644) must fail doctor.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod key 0644: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail with 0644 Ed25519 key permissions")
	}
	_ = os.Chmod(keyPath, 0o600)

	// 3. Unreachable hub endpoint must fail doctor.
	cfg.Hub.URL = "wss://127.0.0.1:1"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save unreachable config: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail when hub endpoint is unreachable")
	}

	// 4. Empty hub.url must fail doctor.
	cfg.Hub.URL = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("save empty hub.url config: %v", err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected node doctor to fail when hub.url is empty")
	}
}

func TestRunSetupTGLangAndAllPresets(t *testing.T) {
	tmp := t.TempDir()

	// 1. Setup with ollama preset and --tg-lang ru.
	cfgPath1 := filepath.Join(tmp, "ollama.yaml")
	if err := runSetup(cfgPath1, []string{
		"--role", "solo",
		"--provider", "ollama",
		"--tg-lang", "ru",
		"--no-systemd",
		"--non-interactive",
	}); err != nil {
		t.Fatalf("runSetup ollama + tg-lang ru failed: %v", err)
	}
	loaded1, err := config.Load(cfgPath1)
	if err != nil {
		t.Fatalf("load config 1: %v", err)
	}
	if loaded1.Provider.Preset != "ollama" {
		t.Fatalf("preset = %q, want ollama", loaded1.Provider.Preset)
	}
	if loaded1.Provider.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("base_url = %q, want http://127.0.0.1:11434/v1", loaded1.Provider.BaseURL)
	}
	if loaded1.Telegram.Lang != "ru" {
		t.Fatalf("telegram.lang = %q, want ru", loaded1.Telegram.Lang)
	}

	// 2. Setup with custom + loopback base-url zeroes default openrouter pricing and accepts --tg-lang en.
	cfgPath2 := filepath.Join(tmp, "custom.yaml")
	if err := runSetup(cfgPath2, []string{
		"--role", "solo",
		"--provider", "custom",
		"--base-url", "http://127.0.0.1:11434/v1",
		"--tg-lang", "en",
		"--no-systemd",
		"--non-interactive",
	}); err != nil {
		t.Fatalf("runSetup custom loopback + tg-lang en failed: %v", err)
	}
	loaded2, err := config.Load(cfgPath2)
	if err != nil {
		t.Fatalf("load config 2: %v", err)
	}
	if loaded2.Provider.InputCostPerM != 0 || loaded2.Provider.OutputCostPerM != 0 {
		t.Fatalf("expected $0 pricing for custom loopback setup, got in=%v out=%v",
			loaded2.Provider.InputCostPerM, loaded2.Provider.OutputCostPerM)
	}
	if loaded2.Telegram.Lang != "en" {
		t.Fatalf("telegram.lang = %q, want en", loaded2.Telegram.Lang)
	}

	// 3. Invalid --tg-lang must return error.
	cfgPath3 := filepath.Join(tmp, "badlang.yaml")
	if err := runSetup(cfgPath3, []string{
		"--role", "solo",
		"--tg-lang", "fr",
		"--no-systemd",
		"--non-interactive",
	}); err == nil {
		t.Fatalf("expected error for invalid --tg-lang fr, got nil")
	}
}
