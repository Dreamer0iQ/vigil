//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/app"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestSetupSQLiteDefaultsConflictsAndEnvJoinToken(t *testing.T) {
	tmp := t.TempDir()

	// 1. Solo defaults to SQLite when no DB flags are given.
	soloCfgPath := filepath.Join(tmp, "solo-sqlite.yaml")
	if err := runSetup(soloCfgPath, []string{
		"--role", "solo",
		"--node-name", "vps-solo-1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("solo setup failed: %v", err)
	}
	soloCfg, _, err := app.LoadConfigOrDefault(soloCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if soloCfg.EffectiveDBDriver() != "sqlite" {
		t.Fatalf("solo EffectiveDBDriver = %q, want sqlite", soloCfg.EffectiveDBDriver())
	}

	// 2. --db-path implies sqlite and sets custom path.
	customDB := filepath.Join(tmp, "custom-db", "my.db")
	customCfgPath := filepath.Join(tmp, "custom-sqlite.yaml")
	if err := runSetup(customCfgPath, []string{
		"--role", "solo",
		"--db-path", customDB,
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("solo setup --db-path failed: %v", err)
	}
	customCfg, _, err := app.LoadConfigOrDefault(customCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if customCfg.Database.Driver != "sqlite" || customCfg.Database.Path != customDB {
		t.Fatalf("custom sqlite config = (driver=%q, path=%q), want (sqlite, %q)", customCfg.Database.Driver, customCfg.Database.Path, customDB)
	}

	// 3. hub + sqlite succeeds and emits homelab warning.
	hubSQLitePath := filepath.Join(tmp, "hub-sqlite.yaml")
	out, err := captureStdout(t, func() error {
		return runSetup(hubSQLitePath, []string{
			"--role", "hub",
			"--db-driver", "sqlite",
			"--db-path", filepath.Join(tmp, "hub.db"),
			"--non-interactive",
			"--no-systemd",
		})
	})
	if err != nil {
		t.Fatalf("hub+sqlite setup failed: %v", err)
	}
	if !strings.Contains(out, "homelab") || !strings.Contains(out, "PostgreSQL 16") {
		t.Fatalf("expected homelab warning for hub+sqlite, got:\n%s", out)
	}

	// 4. Conflicting DB flags are rejected cleanly.
	for _, bad := range [][]string{
		{"--role", "solo", "--db-path", "/tmp/a.db", "--db-url", "postgres://u:p@127.0.0.1/v", "--no-systemd"},
		{"--role", "solo", "--db-driver", "sqlite", "--db-host", "127.0.0.1", "--no-systemd"},
		{"--role", "solo", "--db-driver", "postgres", "--db-path", "/tmp/a.db", "--no-systemd"},
		{"--role", "solo", "--db-driver", "mysql", "--no-systemd"},
	} {
		if err := runSetup(filepath.Join(tmp, "bad.yaml"), bad); err == nil {
			t.Fatalf("expected conflict/invalid driver error for args %v, got nil", bad)
		}
	}

	// 5. VIGIL_JOIN_TOKEN env var is consumed atomically with 0600 perms (no argv secret required).
	t.Setenv("VIGIL_JOIN_TOKEN", "env-secret-join-tok-999")
	nodeCfgPath := filepath.Join(tmp, "node-env.yaml")
	if err := runSetup(nodeCfgPath, []string{
		"--join", "wss://hub.example.com:8443",
		"--node-name", "edge-env-1",
		"--tls-fp", strings.Repeat("cd", 32),
		"--no-systemd",
	}); err != nil {
		t.Fatalf("node setup with VIGIL_JOIN_TOKEN failed: %v", err)
	}
	nodeCfg, _, err := app.LoadConfigOrDefault(nodeCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	tokPath := app.JoinTokenPath(nodeCfg)
	rawTok, err := os.ReadFile(tokPath)
	if err != nil {
		t.Fatalf("read join token: %v", err)
	}
	if strings.TrimSpace(string(rawTok)) != "env-secret-join-tok-999" {
		t.Fatalf("join token = %q, want env-secret-join-tok-999", strings.TrimSpace(string(rawTok)))
	}
	if fi, err := os.Stat(tokPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("join token mode = %v (err=%v), want 0600", fi.Mode().Perm(), err)
	}
	if dfi, err := os.Stat(filepath.Dir(tokPath)); err != nil || dfi.Mode().Perm() != 0o700 {
		t.Fatalf("keys dir mode = %v (err=%v), want 0700", dfi.Mode().Perm(), err)
	}

	// 6. shouldRunInteractive respects --db-driver and --db-path.
	if shouldRunInteractive(true, false, map[string]bool{"role": true, "db-driver": true}) {
		t.Fatal("--role + --db-driver must disable interactive mode")
	}
	if shouldRunInteractive(true, false, map[string]bool{"role": true, "db-path": true}) {
		t.Fatal("--role + --db-path must disable interactive mode")
	}
}

func TestSystemdHardeningValidationAndZeroSelfTamperLifecycle(t *testing.T) {
	// 1. Validate kernel hardening directives, EnvironmentFile, After, and custom SQLite ReadWritePaths.
	unit, err := renderSystemdUnitChecked("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo, "/srv/vigil-db")
	if err != nil {
		t.Fatalf("renderSystemdUnitChecked failed: %v", err)
	}
	for _, want := range []string{
		"After=network-online.target postgresql.service docker.service",
		"EnvironmentFile=-/etc/vigil/vigil.env",
		"ProtectKernelModules=yes",
		"ProtectKernelTunables=yes",
		"ProtectClock=yes",
		"LockPersonality=yes",
		"RestrictRealtime=yes",
		"SystemCallArchitectures=native",
		"ProtectControlGroups=false",
		"/srv/vigil-db",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}

	// 2. Reject newline/control-character injection in paths.
	for _, bad := range []string{
		"/etc/vigil/config.yaml\nExecStartPost=/bin/evil",
		"/etc/vigil/config\r.yaml",
		"/etc/vigil/bad\x00path.yaml",
	} {
		if _, err := renderSystemdUnitChecked("/usr/local/bin/vigil", bad, core.RoleSolo); err == nil {
			t.Fatalf("expected error for control char path %q", bad)
		}
	}

	// 3. Active vigil.service is stopped BEFORE config.yaml is written, then daemon-reload -> enable -> restart.
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	var unitWritten string
	var callOrder []string

	origIsRoot := setupIsRootFn
	origActive := setupServiceActiveFn
	origSysctl := setupSystemctlFn
	origWriteUnit := setupWriteUnitFileFn
	t.Cleanup(func() {
		setupIsRootFn = origIsRoot
		setupServiceActiveFn = origActive
		setupSystemctlFn = origSysctl
		setupWriteUnitFileFn = origWriteUnit
	})

	setupIsRootFn = func() bool { return true }
	setupServiceActiveFn = func() bool { return true }
	setupSystemctlFn = func(args ...string) ([]byte, error) {
		cmdStr := strings.Join(args, " ")
		if cmdStr == "stop vigil" {
			if _, err := os.Stat(cfgPath); err == nil {
				t.Errorf("config.yaml was written BEFORE systemctl stop vigil!")
			}
		}
		callOrder = append(callOrder, cmdStr)
		return nil, nil
	}
	setupWriteUnitFileFn = func(_ string, data []byte) error {
		unitWritten = string(data)
		callOrder = append(callOrder, "write-unit")
		return nil
	}

	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--db-path", filepath.Join(tmp, "db", "vigil.db"),
		"--non-interactive",
	}); err != nil {
		t.Fatalf("runSetup with active service failed: %v", err)
	}

	wantOrder := []string{"stop vigil", "write-unit", "daemon-reload", "enable vigil", "restart vigil"}
	if strings.Join(callOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("systemd call order = %v, want %v", callOrder, wantOrder)
	}
	if !strings.Contains(unitWritten, filepath.Join(tmp, "db")) {
		t.Fatalf("expected custom sqlite dir in ReadWritePaths:\n%s", unitWritten)
	}
}

func TestDetectAuthorizedKeysIncludesSudoUser(t *testing.T) {
	tmp := t.TempDir()
	rootHome := filepath.Join(tmp, "root")
	sudoHome := filepath.Join(tmp, "home", "alice")
	if err := os.MkdirAll(filepath.Join(sudoHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	sudoKeys := filepath.Join(sudoHome, ".ssh", "authorized_keys")
	if err := os.WriteFile(sudoKeys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataForTestingOnly1234567890 alice@laptop\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	found := detectAuthorizedKeysFilesWithEnv(rootHome, "alice", func(u string) string {
		if u == "alice" {
			return sudoHome
		}
		return ""
	})
	matched := false
	for _, p := range found {
		if p == sudoKeys {
			matched = true
		}
	}
	if !matched {
		t.Fatalf("expected SUDO_USER authorized_keys %q in %v", sudoKeys, found)
	}
}

func TestStatusSQLiteDoesNotCreateMissingDBAndReadsExisting(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "data", "vigil.db")
	cfgPath := filepath.Join(tmp, "solo.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "sqlite-status-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 1. Missing SQLite file: vigil status --json must NOT create vigil.db!
	out, err := captureStdout(t, func() error {
		return runStatus(cfgPath, []string{"--json"})
	})
	if err != nil {
		t.Fatalf("runStatus missing sqlite failed: %v", err)
	}
	if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("vigil status created empty SQLite file at %s (statErr=%v)", dbPath, statErr)
	}
	var report statusJSONReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if report.OpenIncidents != nil {
		t.Fatalf("expected nil OpenIncidents when sqlite DB missing, got %v", *report.OpenIncidents)
	}

	// 2. Seed SQLite DB with an open incident and verify vigil status reads it read-only.
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-sq-1",
		NodeID:      "sqlite-status-node",
		Title:       "Test SQLite incident",
		Fingerprint: "fp-sq-1",
		Severity:    core.SeverityWarn,
		Status:      core.IncidentStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	out2, err := captureStdout(t, func() error {
		return runStatus(cfgPath, []string{"--json"})
	})
	if err != nil {
		t.Fatalf("runStatus existing sqlite failed: %v", err)
	}
	var report2 statusJSONReport
	if err := json.Unmarshal([]byte(out2), &report2); err != nil {
		t.Fatalf("decode status json: %v", err)
	}
	if report2.OpenIncidents == nil || *report2.OpenIncidents != 1 {
		t.Fatalf("expected OpenIncidents=1 from SQLite, got %v", report2.OpenIncidents)
	}
}

func TestDoctorSQLiteAndKeyPermissionsAndMigrateSQLite(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "data", "vigil.db")
	cfgPath := filepath.Join(tmp, "solo.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "sqlite-doc-node"
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 1. vigil migrate --db-driver sqlite --db-path <path> creates & migrates DB.
	migOut, err := captureStdout(t, func() error {
		return runMigrate(cfgPath, []string{"--db-driver", "sqlite", "--db-path", dbPath})
	})
	if err != nil {
		t.Fatalf("runMigrate sqlite failed: %v", err)
	}
	if !strings.Contains(migOut, "SQLite schema up to date") {
		t.Fatalf("unexpected migrate output:\n%s", migOut)
	}

	// 2. Conflicting migrate flags are rejected.
	if err := runMigrate(cfgPath, []string{"--db-path", dbPath, "--db-url", "postgres://u:p@127.0.0.1/v"}); err == nil {
		t.Fatalf("expected error on --db-path + --db-url in migrate")
	}

	// 3. vigil doctor succeeds on SQLite solo config and reports WAL mode.
	docOut, err := captureStdout(t, func() error {
		return runDoctor(cfgPath)
	})
	if err != nil {
		t.Fatalf("runDoctor sqlite failed: %v\n%s", err, docOut)
	}
	if !strings.Contains(docOut, "SQLite reachable") || !strings.Contains(docOut, "WAL mode") {
		t.Fatalf("expected SQLite WAL mode check in doctor output:\n%s", docOut)
	}

	// 4. Loose TLS key (0644) under <DataDir>/tls/*.key MUST fail doctor.
	tlsDir := filepath.Join(cfg.DataDir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badKey := filepath.Join(tlsDir, "tls.key")
	if err := os.WriteFile(badKey, []byte("dummy-key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runDoctor(cfgPath); err == nil {
		t.Fatalf("expected doctor to fail on 0644 TLS private key")
	}
}

func TestLocalWebAPIClientNoProxyNoRedirectAndFailClosedTLS(t *testing.T) {
	// 1. Unreadable web.tls_cert_path must fail closed BEFORE dialing (never fallback to InsecureSkipVerify).
	hitCount := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cfg := config.DefaultConfig()
	cfg.Web.Listen = strings.TrimPrefix(ts.URL, "https://")
	cfg.Web.TLSCertPath = filepath.Join(t.TempDir(), "missing-cert.pem")

	baseURL, _, cli := localWebAPIClient(cfg, 2*time.Second)
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")
	if _, err := cli.Do(req); err == nil || !strings.Contains(err.Error(), "refusing unverified TLS") {
		t.Fatalf("expected fail-closed TLS error, got: %v", err)
	}
	if hitCount != 0 {
		t.Fatalf("fail-closed client still dialed TLS server (%d hits)!", hitCount)
	}

	// 2. HTTP client disables proxy env vars and refuses redirects.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/leaked", http.StatusFound)
			return
		}
		t.Errorf("client followed redirect to %s!", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirSrv.Close()

	cfgHTTP := config.DefaultConfig()
	cfgHTTP.Web.Listen = strings.TrimPrefix(redirSrv.URL, "http://")
	httpBase, _, httpCli := localWebAPIClient(cfgHTTP, 2*time.Second)
	resp, err := httpCli.Get(httpBase + "/redirect")
	if err != nil {
		t.Fatalf("localWebAPIClient should ignore HTTP_PROXY and not follow redirect: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 ErrUseLastResponse without following redirect, got %d", resp.StatusCode)
	}
}

func TestNodesRePinAllAndSetCloudHardening(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "hub.db")
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write ephemeral_web_token to verify set-cloud & re-pin read it when web.auth_token is unset.
	if err := os.WriteFile(filepath.Join(dataDir, "ephemeral_web_token"), []byte("eph-tok-abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	shaOld := strings.Repeat("11", 32)
	shaNew := strings.Repeat("22", 32)

	// 1. Seed real SQLite hub DB with 2 nodes (one healthy pinned, one tampered).
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	now := time.Now().UTC()
	for _, n := range []*core.NodeInfo{
		{ID: "node-healthy", Name: "node-healthy", Status: core.NodeStatusOnline, BinarySHA256: shaOld, UpdatedAt: now},
		{ID: "node-tampered", Name: "node-tampered", Status: core.NodeStatusTampered, BinarySHA256: shaOld, UpdatedAt: now},
	} {
		if err := st.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	cfgPath := filepath.Join(tmp, "hub.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = dataDir
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	cfg.Web.Listen = "127.0.0.1:1" // unreachable -> offline SQLite fallback
	cfg.Hub.NodeCloudBindings = map[string]config.CloudBindingConfig{
		"node-healthy": {Provider: "hetzner", InstanceID: "99999"},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// 2. Reject --all combined with node-id.
	if err := runNodesRePin(cfgPath, []string{"node-healthy", "--all", "--sha256", shaNew}); err == nil {
		t.Fatalf("expected error combining --all with node-id")
	}

	// 3. Bulk offline re-pin --all over SQLite stages PendingBinarySHA256 on healthy node and re-pins tampered node.
	if err := runNodesRePin(cfgPath, []string{"--all", "--sha256", shaNew}); err != nil {
		t.Fatalf("runNodesRePin --all offline failed: %v", err)
	}
	stCheck, err := store.OpenSQLiteReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	healthyAfter, err := stCheck.GetNode(ctx, "node-healthy")
	if err != nil {
		t.Fatal(err)
	}
	if healthyAfter.BinarySHA256 != shaOld || healthyAfter.PendingBinarySHA256 != shaNew || healthyAfter.PendingBinaryUntil == nil {
		t.Fatalf("expected PendingBinarySHA256=%s staged on healthy node, got current=%q pending=%q until=%v",
			shaNew, healthyAfter.BinarySHA256, healthyAfter.PendingBinarySHA256, healthyAfter.PendingBinaryUntil)
	}
	tamperedAfter, err := stCheck.GetNode(ctx, "node-tampered")
	if err != nil {
		t.Fatal(err)
	}
	if tamperedAfter.BinarySHA256 != shaNew || tamperedAfter.Status != core.NodeStatusOffline {
		t.Fatalf("expected tampered node directly re-pinned to %s / offline, got %q / %q",
			shaNew, tamperedAfter.BinarySHA256, tamperedAfter.Status)
	}
	_ = stCheck.Close()

	// 4. set-cloud rejects invalid Hetzner/Proxmox instance IDs via ValidateCloudInstanceID.
	if err := runNodesSetCloud(cfgPath, []string{"node-healthy", "--provider", "hetzner", "--instance", "not-a-number"}); err == nil {
		t.Fatalf("expected ValidateCloudInstanceID error for invalid hetzner ID")
	}
	if err := runNodesSetCloud(cfgPath, []string{"node-healthy", "--provider", "proxmox", "--instance", "../bad/100"}); err == nil {
		t.Fatalf("expected ValidateCloudInstanceID error for invalid proxmox ID")
	}

	// 5. set-cloud sends ephemeral_web_token and warns on --clear when static hub.node_cloud_bindings exists.
	var gotAuth string
	var repinHits []string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/nodes":
			_ = json.NewEncoder(w).Encode([]core.NodeInfo{{ID: "node-a"}, {ID: "node-b"}})
		case "/api/nodes/node-a/repin", "/api/nodes/node-b/repin":
			repinHits = append(repinHits, r.URL.Path)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "node": core.NodeInfo{ID: "node-a", PendingBinarySHA256: shaNew, BinarySHA256: shaOld, Status: core.NodeStatusOnline}})
		case "/api/nodes/node-healthy/cloud":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	cfg.Web.Listen = strings.TrimPrefix(apiSrv.URL, "http://")
	cfg.Web.AuthToken = ""
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	clearOut, err := captureStdout(t, func() error {
		return runNodesSetCloud(cfgPath, []string{"node-healthy", "--clear"})
	})
	if err != nil {
		t.Fatalf("set-cloud --clear HTTP failed: %v", err)
	}
	if gotAuth != "Bearer eph-tok-abc" {
		t.Fatalf("expected ephemeral_web_token Bearer header, got %q", gotAuth)
	}
	if !strings.Contains(clearOut, "hub.node_cloud_bindings") {
		t.Fatalf("expected static binding warning on --clear, got:\n%s", clearOut)
	}

	// 6. Bulk re-pin --all over HTTP hits /api/nodes then /api/nodes/{id}/repin for every node.
	if err := runNodesRePin(cfgPath, []string{"--all", "--sha256", shaNew}); err != nil {
		t.Fatalf("runNodesRePin --all HTTP failed: %v", err)
	}
	if len(repinHits) != 2 {
		t.Fatalf("expected 2 per-node repin HTTP calls, got %v", repinHits)
	}
}

func TestChainVerifyAndArchiveChainSQLite(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "chain.db")
	cfgPath := filepath.Join(tmp, "hub.yaml")

	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	nodeID := "witness-node-1"
	if err := st.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}

	prevHash := ""
	for seq := int64(1); seq <= 3; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      nodeID,
			EventType:   "signal",
			PrevHash:    prevHash,
			PayloadJSON: fmt.Sprintf(`{"seq":%d}`, seq),
			TS:          time.Now().UTC().Add(time.Duration(seq) * time.Second).Truncate(time.Second),
		}
		if err := hub.SignEvent(priv, &ev); err != nil {
			t.Fatalf("SignEvent seq %d: %v", seq, err)
		}
		if err := st.AppendSignedEvent(ctx, &ev); err != nil {
			t.Fatalf("AppendSignedEvent seq %d: %v", seq, err)
		}
		prevHash = ev.Hash
	}
	_ = st.Close()

	// 1. vigil chain verify succeeds on valid 3-event Ed25519 hash chain.
	verifyOut, err := captureStdout(t, func() error {
		return runChain(cfgPath, []string{"verify", nodeID})
	})
	if err != nil {
		t.Fatalf("vigil chain verify failed: %v\n%s", err, verifyOut)
	}
	if !strings.Contains(verifyOut, "verified 3 signed event(s)") {
		t.Fatalf("unexpected chain verify output:\n%s", verifyOut)
	}

	// 2. vigil archive-chain --through-seq 2 writes verified JSONL with 0600 perms and matching SHA-256.
	archivePath := filepath.Join(tmp, "archives", "node1.jsonl")
	archOut, err := captureStdout(t, func() error {
		return runArchiveChain(cfgPath, []string{nodeID, "--through-seq", "2", "--out", archivePath, "--json"})
	})
	if err != nil {
		t.Fatalf("vigil archive-chain failed: %v", err)
	}
	var parsed struct {
		Output string                        `json:"output"`
		Result store.EventChainArchiveResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(archOut), &parsed); err != nil {
		t.Fatalf("decode archive-chain json: %v\n%s", err, archOut)
	}
	if parsed.Result.Count != 2 || parsed.Result.MinSeq != 1 || parsed.Result.MaxSeq != 2 {
		t.Fatalf("unexpected archive result: %+v", parsed.Result)
	}
	rawArchive, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatalf("read archive file: %v", err)
	}
	if fi, err := os.Stat(archivePath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("archive file mode = %v (err=%v), want 0600", fi.Mode().Perm(), err)
	}
	sum := sha256.Sum256(rawArchive)
	if hex.EncodeToString(sum[:]) != parsed.Result.SHA256 {
		t.Fatalf("archive file SHA256 mismatch: file=%s result=%s", hex.EncodeToString(sum[:]), parsed.Result.SHA256)
	}
	lines := strings.Split(strings.TrimSpace(string(rawArchive)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSONL lines in archive, got %d", len(lines))
	}

	// 3. Mismatched pinned pubkey causes vigil chain verify to FAIL.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SetBaseline(ctx, hubNodePubkeyBaselinePrefix+nodeID, hub.EncodePublicKey(otherPub)); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()

	if err := runChain(cfgPath, []string{"verify", nodeID}); err == nil {
		t.Fatalf("expected chain verify to fail with wrong pinned pubkey")
	}
}

func TestDeadmanRevertCLIEnforcesAppliedOnly(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	dbPath := filepath.Join(dataDir, "vigil.db")
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a harmless sleep process and SIGSTOP it so freeze_process reverter can SIGCONT it.
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP sleep: %v", err)
	}

	cfgPath := filepath.Join(tmp, "solo.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "dm-node-1"
	cfg.DataDir = dataDir
	cfg.Database.Driver = "sqlite"
	cfg.Database.Path = dbPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// Seed an applied action AND an already-confirmed action in SQLite + snapshots.
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	undoExp := time.Now().UTC().Add(1 * time.Hour)
	childStartTime := readTestProcStartTime(t, cmd.Process.Pid)
	appliedRec := &core.ActionRecord{
		ID:            "act-dm-applied",
		NodeID:        "dm-node-1",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	confirmedRec := &core.ActionRecord{
		ID:            "act-dm-confirmed",
		NodeID:        "dm-node-1",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusConfirmed,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	if err := st.SaveAction(ctx, appliedRec); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAction(ctx, confirmedRec); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 1. deadman-revert MUST refuse already-confirmed action!
	err = runDeadmanRevert(cfgPath, []string{"act-dm-confirmed"})
	if !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for confirmed action, got: %v", err)
	}

	// 2. deadman-revert succeeds on applied action and marks it auto_reverted.
	if err := runDeadmanRevert(cfgPath, []string{"act-dm-applied"}); err != nil {
		t.Fatalf("runDeadmanRevert applied failed: %v", err)
	}
	st2, err := store.OpenSQLiteReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.GetAction(ctx, "act-dm-applied")
	_ = st2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("status = %q, want %q", got.Status, core.ActionStatusAutoReverted)
	}
}

func TestInteractiveSetupSQLiteDSNRedactionAndTelegramPairingNonce(t *testing.T) {
	origTTY := setupIsStdinTTYFn
	origWait := setupWaitForPairedChatIDFn
	t.Cleanup(func() {
		setupIsStdinTTYFn = origTTY
		setupWaitForPairedChatIDFn = origWait
	})
	setupIsStdinTTYFn = func() bool { return true }

	runInteractive := func(t *testing.T, cfgPath, stdinData string, args []string) (string, error) {
		t.Helper()
		rIn, wIn, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wIn.WriteString(stdinData)
		_ = wIn.Close()

		origStdin := os.Stdin
		os.Stdin = rIn
		defer func() {
			os.Stdin = origStdin
			_ = rIn.Close()
		}()
		return captureStdout(t, func() error {
			return runSetup(cfgPath, args)
		})
	}

	tmp := t.TempDir()

	// 1. Interactive SQLite + Telegram pairing nonce: rejects when operator presses Enter (default N), accepts when 'y'.
	var capturedNonce string
	setupWaitForPairedChatIDFn = func(_ context.Context, _, nonce string) (int64, string, error) {
		capturedNonce = nonce
		return 777001, "@ops\x1b[31m_admin", nil
	}

	sqliteCfgPath := filepath.Join(tmp, "interactive-sqlite.yaml")
	sqliteDB := filepath.Join(tmp, "interactive.db")
	// Prompts: role, db driver, sqlite path, llm preset, api key, tg token, tg lang, authorize [y/N] -> "n"
	inReject := strings.Join([]string{
		"solo",
		"sqlite",
		sqliteDB,
		"openrouter",
		"",
		"123:tg-secret",
		"en",
		"", // default N -> must NOT authorize chat
	}, "\n") + "\n"
	outReject, err := runInteractive(t, sqliteCfgPath, inReject, []string{"--no-systemd"})
	if err != nil {
		t.Fatalf("interactive sqlite setup (reject) failed: %v\n%s", err, outReject)
	}
	if len(capturedNonce) != 32 {
		t.Fatalf("expected 32-hex pairing nonce passed to WaitForPairedChatID, got %q", capturedNonce)
	}
	if !strings.Contains(outReject, "/start "+capturedNonce) {
		t.Fatalf("expected '/start <nonce>' instructions in output:\n%s", outReject)
	}
	if strings.ContainsRune(outReject, '\x1b') {
		t.Fatalf("raw ANSI escape leaked from Telegram username: %q", outReject)
	}
	if !strings.Contains(outReject, "SQLite database ready") {
		t.Fatalf("expected SQLite readiness confirmation in output:\n%s", outReject)
	}
	cfgRej, _, err := app.LoadConfigOrDefault(sqliteCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgRej.Telegram.AllowedChatIDs) != 0 {
		t.Fatalf("expected chat 777001 rejected on default [y/N], got %v", cfgRej.Telegram.AllowedChatIDs)
	}

	// Re-run and answer "y" to authorize chat 777001.
	inAccept := strings.Join([]string{
		"solo",
		"sqlite",
		sqliteDB,
		"openrouter",
		"",
		"en",
		"y",
	}, "\n") + "\n"
	if _, err := runInteractive(t, sqliteCfgPath, inAccept, []string{"--no-systemd"}); err != nil {
		t.Fatalf("interactive sqlite setup (accept) failed: %v", err)
	}
	cfgAcc, _, err := app.LoadConfigOrDefault(sqliteCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfgAcc.Telegram.AllowedChatIDs) != 1 || cfgAcc.Telegram.AllowedChatIDs[0] != 777001 {
		t.Fatalf("expected authorized chat 777001 after confirming 'y', got %v", cfgAcc.Telegram.AllowedChatIDs)
	}

	// 2. Interactive Postgres with pre-existing DSN must NEVER echo raw password to stdout.
	pgCfgPath := filepath.Join(tmp, "interactive-pg.yaml")
	pgCfg := config.DefaultConfig()
	pgCfg.Role = core.RoleHub
	pgCfg.DataDir = filepath.Join(tmp, "pg-data")
	pgCfg.Database.Driver = "postgres"
	pgCfg.Database.DSN = "postgres://vigil:ULTRA_SECRET_PG_PASS@127.0.0.1:5432/vigil?sslmode=disable"
	if err := pgCfg.Save(pgCfgPath); err != nil {
		t.Fatal(err)
	}
	// Prompts: role, driver(postgres), keep existing DSN (y), test PG (n), llm preset, api key, tg token, public hub URL
	inPG := strings.Join([]string{
		"hub",
		"postgres",
		"y",
		"n",
		"openrouter",
		"",
		"",
		"",
	}, "\n") + "\n"
	outPG, err := runInteractive(t, pgCfgPath, inPG, []string{"--no-systemd"})
	if err != nil {
		t.Fatalf("interactive postgres setup failed: %v\n%s", err, outPG)
	}
	if strings.Contains(outPG, "ULTRA_SECRET_PG_PASS") {
		t.Fatalf("plaintext PostgreSQL DSN password leaked to stdout during interactive setup!\n%s", outPG)
	}
}

// Keep bytes import used cleanly for future helpers.
var _ = bytes.NewBuffer
