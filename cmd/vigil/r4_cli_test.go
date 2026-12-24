//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/app"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
)

type noopCloser struct{ closed bool }

func (n *noopCloser) Close() error {
	n.closed = true
	return nil
}

func TestSetupHubURLAndNodeTLSFPFlags(t *testing.T) {
	tmp := t.TempDir()

	// 1. Hub setup with --hub-url persists hub.url so /addnode works on first run.
	hubCfgPath := filepath.Join(tmp, "hub.yaml")
	if err := runSetup(hubCfgPath, []string{
		"--role", "hub",
		"--hub-listen", "0.0.0.0:8443",
		"--hub-url", "wss://hub.example.com:8443",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("hub setup with --hub-url failed: %v", err)
	}
	hubCfg, _, err := app.LoadConfigOrDefault(hubCfgPath)
	if err != nil {
		t.Fatalf("load hub config: %v", err)
	}
	if hubCfg.Role != core.RoleHub || hubCfg.Hub.URL != "wss://hub.example.com:8443" {
		t.Fatalf("unexpected hub config: role=%q hub.url=%q", hubCfg.Role, hubCfg.Hub.URL)
	}

	// 2. Node setup with --tls-fp normalizes and persists hub.hub_tls_cert_fp AND <keys>/hub_tls_fp (0600).
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	rawHex := strings.Repeat("AB", 32) // 64 uppercase hex chars -> normalized to "SHA256:<lowercase>"
	wantNorm := "SHA256:" + strings.Repeat("ab", 32)
	if err := runSetup(nodeCfgPath, []string{
		"--join", "wss://hub.example.com:8443",
		"--token", "join-secret-123",
		"--node-name", "edge-eu-1",
		"--hub-fp", "SHA256:hubed25519keyfp",
		"--tls-fp", rawHex,
		"--no-systemd",
	}); err != nil {
		t.Fatalf("node setup with --tls-fp failed: %v", err)
	}
	nodeCfg, _, err := app.LoadConfigOrDefault(nodeCfgPath)
	if err != nil {
		t.Fatalf("load node config: %v", err)
	}
	if nodeCfg.Hub.HubTLSCertFP != wantNorm {
		t.Fatalf("cfg.Hub.HubTLSCertFP = %q, want %q", nodeCfg.Hub.HubTLSCertFP, wantNorm)
	}
	tlsFPFile := filepath.Join(filepath.Dir(app.NodeKeyPath(nodeCfg)), "hub_tls_fp")
	rawPinned, err := os.ReadFile(tlsFPFile)
	if err != nil {
		t.Fatalf("expected persisted hub_tls_fp file at %s: %v", tlsFPFile, err)
	}
	if strings.TrimSpace(string(rawPinned)) != wantNorm {
		t.Fatalf("hub_tls_fp content = %q, want %q", strings.TrimSpace(string(rawPinned)), wantNorm)
	}
	if fi, err := os.Stat(tlsFPFile); err == nil && fi.Mode().Perm() != 0o600 {
		t.Fatalf("hub_tls_fp mode = %o, want 0600", fi.Mode().Perm())
	}

	// 3. Malformed --tls-fp is rejected cleanly.
	badCfgPath := filepath.Join(tmp, "node-bad.yaml")
	if err := runSetup(badCfgPath, []string{
		"--join", "wss://hub.example.com:8443",
		"--tls-fp", "not-a-valid-sha256",
		"--no-systemd",
	}); err == nil || !strings.Contains(err.Error(), "invalid --tls-fp") {
		t.Fatalf("expected invalid --tls-fp error, got: %v", err)
	}
}

func TestRunMigrateCommand(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.Database.DSN = "postgres://vigil_migrator:secret@127.0.0.1:5432/vigil?sslmode=disable"
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	origOpen := migrateOpenFn
	t.Cleanup(func() { migrateOpenFn = origOpen })

	var capturedDSN string
	closer := &noopCloser{}
	migrateOpenFn = func(_ context.Context, dsn string) (interface{ Close() error }, error) {
		capturedDSN = dsn
		return closer, nil
	}

	if err := runMigrate(cfgPath, nil); err != nil {
		t.Fatalf("runMigrate failed: %v", err)
	}
	if !closer.closed {
		t.Fatalf("expected store to be closed after migrate")
	}
	if !strings.Contains(capturedDSN, "vigil_migrator") {
		t.Fatalf("unexpected DSN passed to migrateOpenFn: %q", capturedDSN)
	}

	// --db-url override works even on role: node config.
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeCfg := config.DefaultConfig()
	nodeCfg.Role = core.RoleNode
	if err := nodeCfg.Save(nodeCfgPath); err != nil {
		t.Fatal(err)
	}
	if err := runMigrate(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "role=node") {
		t.Fatalf("expected role=node error without --db-url, got: %v", err)
	}
	if err := runMigrate(nodeCfgPath, []string{"--db-url", "postgres://override:pw@127.0.0.1:5432/vigil?sslmode=disable"}); err != nil {
		t.Fatalf("runMigrate with --db-url failed: %v", err)
	}
	if !strings.Contains(capturedDSN, "override") {
		t.Fatalf("expected overridden DSN, got %q", capturedDSN)
	}

	// Propagates DB open error cleanly without leaking password.
	migrateOpenFn = func(_ context.Context, _ string) (interface{ Close() error }, error) {
		return nil, errors.New("connection refused")
	}
	err := runMigrate(cfgPath, nil)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("expected connection refused error, got: %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaked DB password: %v", err)
	}
}

func TestHealthcheckRoleAwareNodeAndDB503(t *testing.T) {
	tmp := t.TempDir()
	nodeCfgPath := filepath.Join(tmp, "node.yaml")
	nodeDataDir := filepath.Join(tmp, "data")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.DataDir = nodeDataDir
	cfg.Hub.URL = "wss://hub.example.com:8443"
	cfg.Hub.KeyPath = app.NodeKeyPath(cfg)
	if err := cfg.Save(nodeCfgPath); err != nil {
		t.Fatal(err)
	}

	fakeProc := filepath.Join(tmp, "proc")
	if err := os.MkdirAll(fakeProc, 0o755); err != nil {
		t.Fatal(err)
	}
	origProc := nodeHealthcheckProcRoot
	nodeHealthcheckProcRoot = fakeProc
	t.Cleanup(func() { nodeHealthcheckProcRoot = origProc })

	// Missing node key -> fails.
	if err := runHealthcheck(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "node key missing") {
		t.Fatalf("expected missing node key error, got: %v", err)
	}

	// Create node keypair, but no vigil start process -> fails.
	if _, _, err := hub.LoadOrCreateKeyPair(cfg.Hub.KeyPath); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err == nil || !strings.Contains(err.Error(), "no running vigil start") {
		t.Fatalf("expected no running vigil start error, got: %v", err)
	}

	// Zombie vigil start process -> still fails.
	pidDir := filepath.Join(fakeProc, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte("/bin/vigil\x00start\x00--config\x00/etc/vigil/config.yaml\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (vigil) Z 1 1 1 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err == nil {
		t.Fatalf("expected zombie vigil process to fail healthcheck")
	}

	// Live sleeping/running vigil start process -> passes!
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte("4242 (vigil) S 1 1 1 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(nodeCfgPath, nil); err != nil {
		t.Fatalf("expected healthy node healthcheck to pass, got: %v", err)
	}

	// Solo/hub healthcheck fails when /api/health returns 503 (DB unreachable).
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok":false,"db":"unreachable"}`))
	}))
	defer ts.Close()
	soloCfgPath := filepath.Join(tmp, "solo.yaml")
	soloCfg := config.DefaultConfig()
	soloCfg.Role = core.RoleSolo
	soloCfg.Web.Listen = strings.TrimPrefix(ts.URL, "http://")
	if err := soloCfg.Save(soloCfgPath); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(soloCfgPath, nil); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("expected HTTP 503 failure on solo healthcheck, got: %v", err)
	}
}

func TestGlobalLogLevelFlagAndEnv(t *testing.T) {
	cfgPath, _, lvl, logFmt, rest, err := extractGlobalFlags([]string{"--log-level", "debug", "--log-format", "json", "-c", "/tmp/a.yaml", "start"})
	if err != nil {
		t.Fatalf("extractGlobalFlags: %v", err)
	}
	if cfgPath != "/tmp/a.yaml" || lvl != "debug" || logFmt != "json" || len(rest) != 1 || rest[0] != "start" {
		t.Fatalf("unexpected extracted flags: cfg=%q lvl=%q fmt=%q rest=%v", cfgPath, lvl, logFmt, rest)
	}

	_, _, lvl, logFmt, rest, err = extractGlobalFlags([]string{"start", "--log-level=warn", "--log-format=text"})
	if err != nil || lvl != "warn" || logFmt != "text" || len(rest) != 1 || rest[0] != "start" {
		t.Fatalf("unexpected --log-level=warn result: lvl=%q fmt=%q rest=%v err=%v", lvl, logFmt, rest, err)
	}

	if _, _, _, _, _, err := extractGlobalFlags([]string{"--log-level"}); err == nil {
		t.Fatalf("expected error for dangling --log-level")
	}
	if _, _, _, _, _, err := extractGlobalFlags([]string{"--log-format"}); err == nil {
		t.Fatalf("expected error for dangling --log-format")
	}

	t.Setenv("VIGIL_LOG_LEVEL", "error")
	if err := configureLogger("", ""); err != nil {
		t.Fatalf("configureLogger env error: %v", err)
	}
	if slog.Default().Enabled(context.Background(), slog.LevelWarn) || !slog.Default().Enabled(context.Background(), slog.LevelError) {
		t.Fatalf("expected slog level=error from VIGIL_LOG_LEVEL")
	}

	// Flag overrides env.
	if err := configureLogger("debug", "json"); err != nil {
		t.Fatalf("configureLogger flag debug/json: %v", err)
	}
	if !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		t.Fatalf("expected slog level=debug from flag")
	}

	// Restore default info/text level.
	if err := configureLogger("info", "text"); err != nil {
		t.Fatalf("configureLogger info: %v", err)
	}
	if err := configureLogger("verbose", ""); err == nil {
		t.Fatalf("expected error for invalid log level")
	}
	if err := configureLogger("info", "xml"); err == nil {
		t.Fatalf("expected error for invalid log format")
	}
}

func TestStatusJSONOutput(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "node.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-json-1"
	cfg.DataDir = filepath.Join(tmp, "data")
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := runStatus(cfgPath, []string{"--json"})
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	_ = r.Close()

	if runErr != nil {
		t.Fatalf("runStatus --json failed: %v", runErr)
	}
	var out map[string]any
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid json output %q: %v", buf.String(), err)
	}
	if out["role"] != "node" || out["node_name"] != "edge-json-1" || out["data_dir"] != cfg.DataDir {
		t.Fatalf("unexpected status --json identity fields: %v", out)
	}
	for _, key := range []string{"status", "cpu_pct", "mem_pct", "disk_pct", "listening_ports"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("status --json missing %q key: %v", key, out)
		}
	}
}
