package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
)

func TestHubVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errBuf bytes.Buffer
		if err := run(args, &out, &errBuf); err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out.String(), "vigil-hub ") {
			t.Fatalf("run(%v) stdout = %q, want vigil-hub version", args, out.String())
		}
	}

	var out, errBuf bytes.Buffer
	if err := run([]string{"--help"}, &out, &errBuf); err != nil {
		t.Fatalf("run(--help) error: %v", err)
	}
	if !strings.Contains(out.String(), "--config") {
		t.Fatalf("help missing --config: %q", out.String())
	}
	if !strings.Contains(out.String(), "--execd-socket") {
		t.Fatalf("help missing --execd-socket: %q", out.String())
	}
}

func TestHubFlagsExecdSocketAndEnvFallback(t *testing.T) {
	t.Setenv("VIGIL_EXECD_SOCKET", "")
	var out bytes.Buffer
	opts, helped, err := parseFlags([]string{}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags empty err=%v helped=%v", err, helped)
	}
	if opts.ExecdSocket != "" {
		t.Fatalf("expected default empty ExecdSocket, got %q", opts.ExecdSocket)
	}

	t.Setenv("VIGIL_EXECD_SOCKET", "/run/vigil/env-execd.sock")
	optsEnv, helped, err := parseFlags([]string{"--allow-solo"}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags env err=%v helped=%v", err, helped)
	}
	if optsEnv.ExecdSocket != "/run/vigil/env-execd.sock" || !optsEnv.AllowSolo {
		t.Fatalf("unexpected env opts: %+v", optsEnv)
	}

	optsFlag, helped, err := parseFlags([]string{"--config", "/etc/vigil/hub.yaml", "--execd-socket", "/run/vigil/flag-execd.sock"}, &out)
	if err != nil || helped {
		t.Fatalf("parseFlags flag err=%v helped=%v", err, helped)
	}
	if optsFlag.ConfigPath != "/etc/vigil/hub.yaml" || optsFlag.ExecdSocket != "/run/vigil/flag-execd.sock" {
		t.Fatalf("unexpected flag opts: %+v", optsFlag)
	}
	sampleCfg := &config.Config{DataDir: "/var/lib/vigil-hub"}
	runOpts := buildHubRunOptions(optsFlag, sampleCfg)
	if runOpts.ExecdSocket != "/run/vigil/flag-execd.sock" {
		t.Fatalf("buildHubRunOptions.ExecdSocket = %q, want /run/vigil/flag-execd.sock", runOpts.ExecdSocket)
	}
	wantState := filepath.Join("/var/lib/vigil-hub", config.HubRuntimeStateFilename)
	if runOpts.HubStatePath != wantState {
		t.Fatalf("buildHubRunOptions.HubStatePath = %q, want %q", runOpts.HubStatePath, wantState)
	}
}

func TestHubLoadConfigDataDirIsolationAndRoleChecks(t *testing.T) {
	tmp := t.TempDir()

	// 1. Missing config defaults DataDir to /var/lib/vigil-hub.
	missingCfg, exists, err := loadHubConfig(filepath.Join(tmp, "missing.yaml"))
	if err != nil {
		t.Fatalf("loadHubConfig missing: %v", err)
	}
	if exists || missingCfg.DataDir != defaultHubDataDir {
		t.Fatalf("missing config got exists=%v DataDir=%q, want exists=false DataDir=%q", exists, missingCfg.DataDir, defaultHubDataDir)
	}

	// 2. Existing config omitting data_dir defaults DataDir to /var/lib/vigil-hub.
	omittedPath := filepath.Join(tmp, "omitted.yaml")
	if err := os.WriteFile(omittedPath, []byte("role: hub\nnode_name: hub-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	omittedCfg, exists, err := loadHubConfig(omittedPath)
	if err != nil {
		t.Fatalf("loadHubConfig omitted: %v", err)
	}
	if !exists || omittedCfg.DataDir != defaultHubDataDir {
		t.Fatalf("omitted data_dir got exists=%v DataDir=%q, want exists=true DataDir=%q", exists, omittedCfg.DataDir, defaultHubDataDir)
	}

	// 3. Explicit empty data_dir defaults DataDir to /var/lib/vigil-hub.
	emptyPath := filepath.Join(tmp, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("role: solo\ndata_dir: \"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyCfg, exists, err := loadHubConfig(emptyPath)
	if err != nil {
		t.Fatalf("loadHubConfig empty: %v", err)
	}
	if !exists || emptyCfg.DataDir != defaultHubDataDir {
		t.Fatalf("empty data_dir got exists=%v DataDir=%q, want exists=true DataDir=%q", exists, emptyCfg.DataDir, defaultHubDataDir)
	}
	if err := applyHubRole(emptyCfg, false); err != nil || emptyCfg.Role != core.RoleHub {
		t.Fatalf("applyHubRole solo->hub got role=%q err=%v", emptyCfg.Role, err)
	}

	// 4. Explicit custom data_dir is preserved.
	customDir := filepath.Join(tmp, "custom-hub-data")
	customPath := filepath.Join(tmp, "custom.yaml")
	if err := os.WriteFile(customPath, []byte("role: node\ndata_dir: "+customDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	customCfg, exists, err := loadHubConfig(customPath)
	if err != nil {
		t.Fatalf("loadHubConfig custom: %v", err)
	}
	if !exists || customCfg.DataDir != customDir {
		t.Fatalf("custom data_dir got exists=%v DataDir=%q, want %q", exists, customCfg.DataDir, customDir)
	}
	if err := applyHubRole(customCfg, false); err == nil {
		t.Fatal("expected applyHubRole to reject role=node")
	}

	// 5. Existing <DataDir>/hub-state.yaml overlays provider/autonomous_mode onto config.yaml.
	hubStateDir := filepath.Join(tmp, "hub-with-state")
	if err := os.MkdirAll(hubStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseCfgPath := filepath.Join(tmp, "base-hub.yaml")
	if err := os.WriteFile(baseCfgPath, []byte("role: hub\ndata_dir: "+hubStateDir+"\nprovider:\n  preset: openrouter\n  model: old-model\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(hubStateDir, config.HubRuntimeStateFilename)
	if err := os.WriteFile(stateFile, []byte("provider:\n  preset: deepseek\n  base_url: https://api.deepseek.com/v1\n  model: deepseek-reasoner\n  ai_mode: deep\npolicy:\n  autonomous_mode: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	overlaidCfg, exists, err := loadHubConfig(baseCfgPath)
	if err != nil || !exists {
		t.Fatalf("loadHubConfig with hub-state.yaml: exists=%v err=%v", exists, err)
	}
	if overlaidCfg.Provider.Model != "deepseek-reasoner" || overlaidCfg.Provider.AIMode != core.AIModeDeep || !overlaidCfg.Policy.AutonomousMode {
		t.Fatalf("expected hub-state.yaml overlay applied, got provider=%+v autonomous=%v", overlaidCfg.Provider, overlaidCfg.Policy.AutonomousMode)
	}
	if ro := buildHubRunOptions(hubOptions{}, overlaidCfg); ro.HubStatePath != stateFile {
		t.Fatalf("buildHubRunOptions.HubStatePath = %q, want %q", ro.HubStatePath, stateFile)
	}
}

func TestHubNonLinuxGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux guard applies only when GOOS != linux")
	}
	var out, errBuf bytes.Buffer
	err := run([]string{"--config", "/tmp/config.yaml"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "Linux hosts only") {
		t.Fatalf("expected Linux-only error, got %v", err)
	}
}
