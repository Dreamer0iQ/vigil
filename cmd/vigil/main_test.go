package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/app"
)

func buildOpenSSHED25519Line(t *testing.T, seed byte, options, comment string) (line, wantFP string) {
	t.Helper()
	seedBytes := make([]byte, ed25519.SeedSize)
	for i := range seedBytes {
		seedBytes[i] = seed + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seedBytes)
	pub := priv.Public().(ed25519.PublicKey)

	keyType := "ssh-ed25519"
	var wire []byte
	appendStr := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		wire = append(wire, l[:]...)
		wire = append(wire, b...)
	}
	appendStr([]byte(keyType))
	appendStr(pub)

	b64 := base64.StdEncoding.EncodeToString(wire)
	sum := sha256.Sum256(wire)
	wantFP = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	parts := []string{}
	if options != "" {
		parts = append(parts, options)
	}
	parts = append(parts, keyType, b64)
	if comment != "" {
		parts = append(parts, comment)
	}
	return strings.Join(parts, " "), wantFP
}

func TestParseSSHPublicKeyFingerprint(t *testing.T) {
	plainLine, want1 := buildOpenSSHED25519Line(t, 1, "", "owner@laptop")
	optLine, want2 := buildOpenSSHED25519Line(t, 9, `no-port-forwarding,command="/bin/echo hi"`, "ops@jump")

	got, ok := parseSSHPublicKeyFingerprint(plainLine)
	if !ok || got != want1 {
		t.Fatalf("plain key: got (%q, %v), want (%q, true)", got, ok, want1)
	}

	got, ok = parseSSHPublicKeyFingerprint(optLine)
	if !ok || got != want2 {
		t.Fatalf("options key: got (%q, %v), want (%q, true)", got, ok, want2)
	}

	for _, bad := range []string{"", "# comment", "ssh-ed25519 !!!invalid!!!", "unknown-algo AAAA"} {
		if fp, ok := parseSSHPublicKeyFingerprint(bad); ok {
			t.Fatalf("expected invalid line %q to fail, got %q", bad, fp)
		}
	}

	tmp := t.TempDir()
	ak := filepath.Join(tmp, "authorized_keys")
	content := strings.Join([]string{"# header", plainLine, plainLine, optLine, ""}, "\n")
	if err := os.WriteFile(ak, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	fps := parseSSHAuthorizedKeysFiles([]string{ak})
	if len(fps) != 2 || fps[0] != want1 || fps[1] != want2 {
		t.Fatalf("deduped fingerprints: got %v, want [%s %s]", fps, want1, want2)
	}
}

func TestRenderSystemdUnitHardening(t *testing.T) {
	unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml")
	for _, want := range []string{
		"ExecStart=/usr/local/bin/vigil start --config /etc/vigil/config.yaml",
		"MemoryMax=128M",
		"CPUQuota=15%",
		"OOMScoreAdjust=-500",
		"ProtectSystem=full",
		"ReadWritePaths=/var/lib/vigil /etc/vigil",
		"PrivateTmp=true",
		"LimitNOFILE=65536",
		"Restart=always",
		"RestartSec=5",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}
}

func TestResolveConfigPathAndGlobalFlag(t *testing.T) {
	explicit := "/custom/path/vigil.yaml"
	if got := app.ResolveConfigPath(explicit); got != explicit {
		t.Fatalf("ResolveConfigPath explicit: got %q, want %q", got, explicit)
	}

	if got := app.ResolveConfigPath(""); got == "" {
		t.Fatalf("ResolveConfigPath default returned empty path")
	}

	flagPath, rest, err := extractGlobalConfigFlag([]string{"status", "--config", "/tmp/c.yaml"})
	if err != nil || flagPath != "/tmp/c.yaml" || len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("extractGlobalConfigFlag trailing: got (%q, %v, %v)", flagPath, rest, err)
	}

	flagPath, rest, err = extractGlobalConfigFlag([]string{"-c=/tmp/d.yaml", "scan"})
	if err != nil || flagPath != "/tmp/d.yaml" || len(rest) != 1 || rest[0] != "scan" {
		t.Fatalf("extractGlobalConfigFlag equals: got (%q, %v, %v)", flagPath, rest, err)
	}

	for _, bad := range [][]string{
		{"status", "--config"},
		{"status", "-c"},
		{"--config", "--help"},
		{"--config=", "status"},
		{"-c=", "status"},
	} {
		if _, _, err := extractGlobalConfigFlag(bad); err == nil {
			t.Fatalf("expected error for dangling config flag %v", bad)
		}
	}
}

func TestSetupDBComponentFlagsClearStaleDSN(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")

	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--db-url", "postgres://olduser:oldpass@oldhost:5432/olddb?sslmode=disable",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("initial setup with db-url failed: %v", err)
	}

	if err := runSetup(cfgPath, []string{
		"--db-host", "10.0.0.5",
		"--db-pass", "newpass",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("re-setup with db-host/db-pass failed: %v", err)
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Database.DSN != "" {
		t.Fatalf("expected stale cfg.Database.DSN to be cleared, got %q", cfg.Database.DSN)
	}
	if cfg.Database.Host != "10.0.0.5" || cfg.Database.Password != "newpass" {
		t.Fatalf("unexpected DB fields: host=%q pass=%q", cfg.Database.Host, cfg.Database.Password)
	}
}

func TestGenerateHexToken(t *testing.T) {
	a, err := app.GenerateHexToken(32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := app.GenerateHexToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 || len(b) != 64 {
		t.Fatalf("expected 64 hex chars, got %d and %d", len(a), len(b))
	}
	if a == b {
		t.Fatal("expected distinct random tokens")
	}
}

func TestSetupPreservesAutoFreeze(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")

	// Enable auto-freeze initially.
	if err := runSetup(cfgPath, []string{"--role", "solo", "--auto-freeze", "--no-systemd"}); err != nil {
		t.Fatalf("initial setup failed: %v", err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if !cfg.Security.AutoFreezeEnabled {
		t.Fatal("expected auto_freeze_enabled=true after --auto-freeze")
	}

	// Re-run without --auto-freeze: must preserve true.
	if err := runSetup(cfgPath, []string{"--node-name", "renamed-node", "--no-systemd"}); err != nil {
		t.Fatalf("re-run setup failed: %v", err)
	}
	cfg, _, err = app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if !cfg.Security.AutoFreezeEnabled {
		t.Fatal("expected auto_freeze_enabled to remain true when --auto-freeze is omitted")
	}
	if cfg.NodeName != "renamed-node" {
		t.Fatalf("expected node_name=renamed-node, got %q", cfg.NodeName)
	}

	// Explicit --auto-freeze=false must disable it.
	if err := runSetup(cfgPath, []string{"--auto-freeze=false", "--no-systemd"}); err != nil {
		t.Fatalf("disable setup failed: %v", err)
	}
	cfg, _, err = app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("reload config after disable: %v", err)
	}
	if cfg.Security.AutoFreezeEnabled {
		t.Fatal("expected auto_freeze_enabled=false when --auto-freeze=false is passed")
	}
}

func TestSetupPreservesDatabaseFields(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")

	if err := runSetup(cfgPath, []string{
		"--role", "hub",
		"--db-host", "db.internal",
		"--db-port", "5433",
		"--db-user", "sentinel",
		"--db-pass", "s3cr3t",
		"--db-name", "vigil_prod",
		"--db-sslmode", "require",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("initial hub setup failed: %v", err)
	}

	// Re-run without any --db-* flags: all DB fields must remain intact.
	if err := runSetup(cfgPath, []string{"--node-name", "hub-eu-1", "--no-systemd"}); err != nil {
		t.Fatalf("re-run hub setup failed: %v", err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if cfg.Database.Host != "db.internal" || cfg.Database.Port != 5433 ||
		cfg.Database.User != "sentinel" || cfg.Database.Password != "s3cr3t" ||
		cfg.Database.Name != "vigil_prod" || cfg.Database.SSLMode != "require" {
		t.Fatalf("database fields not preserved: %+v", cfg.Database)
	}

	// Explicit --db-url updates DSN.
	dsn := "postgres://u:p@pg.local:5432/v?sslmode=verify-full"
	if err := runSetup(cfgPath, []string{"--db-url", dsn, "--no-systemd"}); err != nil {
		t.Fatalf("db-url setup failed: %v", err)
	}
	cfg, _, err = app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("reload config after db-url: %v", err)
	}
	if cfg.Database.DSN != dsn {
		t.Fatalf("expected DSN %q, got %q", dsn, cfg.Database.DSN)
	}
}

func TestLocalDialAddrAndRunWorkAPI(t *testing.T) {
	if got := localDialAddr("0.0.0.0:9090"); got != "127.0.0.1:9090" {
		t.Fatalf("expected 127.0.0.1:9090, got %q", got)
	}
	if got := localDialAddr("[::]:9090"); got != "[::1]:9090" {
		t.Fatalf("expected [::1]:9090, got %q", got)
	}
	if got := localDialAddr("127.0.0.1:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("expected 127.0.0.1:8080, got %q", got)
	}

	var gotAuth string
	var gotMinutes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/work" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Minutes int `json:"minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotMinutes = body.Minutes
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"phase":"deploying","until":"2026-12-20T13:00:00Z"}`))
	}))
	defer srv.Close()

	listen := strings.TrimPrefix(srv.URL, "http://")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--web-listen", listen,
		"--web-token", "test-tok-123",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	if err := runWork(cfgPath, []string{"45m"}); err != nil {
		t.Fatalf("runWork failed: %v", err)
	}
	if gotAuth != "Bearer test-tok-123" {
		t.Fatalf("expected Bearer test-tok-123, got %q", gotAuth)
	}
	if gotMinutes != 45 {
		t.Fatalf("expected minutes=45, got %d", gotMinutes)
	}
}

func TestRunNodesRePinAPI(t *testing.T) {
	var gotAuth, gotPath, gotSHA string
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var body struct {
			BinarySHA256 string `json:"binary_sha256"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotSHA = body.BinarySHA256
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"node": map[string]any{
				"id":            "msk-node-1",
				"status":        "online",
				"binary_sha256": body.BinarySHA256,
			},
		})
	}))
	defer srv.Close()

	listen := strings.TrimPrefix(srv.URL, "http://")
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "hub",
		"--web-listen", listen,
		"--web-token", "hub-tok-456",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}

	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1", "--sha256", "abc123def"}); err != nil {
		t.Fatalf("vigil nodes re-pin with --sha256 failed: %v", err)
	}
	if calls != 1 || gotAuth != "Bearer hub-tok-456" || gotPath != "/api/nodes/msk-node-1/repin" || gotSHA != "abc123def" {
		t.Fatalf("unexpected first call: calls=%d auth=%q path=%q sha=%q", calls, gotAuth, gotPath, gotSHA)
	}

	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1"}); err != nil {
		t.Fatalf("vigil nodes re-pin without --sha256 failed: %v", err)
	}
	if calls != 2 || gotSHA != "" {
		t.Fatalf("unexpected second call: calls=%d sha=%q", calls, gotSHA)
	}
}
