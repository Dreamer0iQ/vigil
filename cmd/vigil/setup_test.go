//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"vigil/internal/app"
	"vigil/internal/config"
	"vigil/internal/core"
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
	unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/vigil start --config /etc/vigil/config.yaml",
		"MemoryMax=512M",
		"CPUQuota=15%",
		"OOMScoreAdjust=-500",
		"ProtectSystem=full",
		"ReadWritePaths=/var/lib/vigil /etc/vigil -/etc/ufw -/etc/nftables.conf",
		"PrivateTmp=false",
		"LimitNOFILE=65536",
		"Restart=always",
		"RestartSec=5",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("systemd unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "PrivateTmp=true") {
		t.Errorf("systemd unit must not set PrivateTmp=true (blinds host /tmp inspection):\n%s", unit)
	}
	hubUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleHub)
	if !strings.Contains(hubUnit, "MemoryMax=512M\n") {
		t.Errorf("hub systemd unit should set MemoryMax=512M:\n%s", hubUnit)
	}
	nodeUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleNode)
	if !strings.Contains(nodeUnit, "MemoryMax=192M\n") {
		t.Errorf("node systemd unit should set MemoryMax=192M:\n%s", nodeUnit)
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

func TestShouldRunInteractiveAndSecretPrompt(t *testing.T) {
	if shouldRunInteractive(false, false, map[string]bool{}) {
		t.Fatal("non-TTY stdin must never be interactive")
	}
	if shouldRunInteractive(true, true, map[string]bool{}) {
		t.Fatal("--non-interactive must disable interactive mode even on TTY")
	}
	if shouldRunInteractive(true, false, map[string]bool{"join": true}) {
		t.Fatal("--join must auto-skip interactive prompts")
	}
	if shouldRunInteractive(true, false, map[string]bool{"hub": true}) {
		t.Fatal("--hub must auto-skip interactive prompts")
	}
	if shouldRunInteractive(true, false, map[string]bool{"role": true, "db-url": true}) {
		t.Fatal("--role + --db-url must auto-skip interactive prompts")
	}
	if !shouldRunInteractive(true, false, map[string]bool{}) {
		t.Fatal("plain TTY run with no flags must be interactive")
	}

	var out bytes.Buffer
	secret := promptSecret(bufio.NewReader(strings.NewReader("my-s3cr3t-pass\n")), &out, "PostgreSQL password", true)
	if secret != "my-s3cr3t-pass" {
		t.Fatalf("promptSecret got %q, want %q", secret, "my-s3cr3t-pass")
	}
	if !strings.Contains(out.String(), "*** (enter to keep)") {
		t.Fatalf("expected existing-secret hint in prompt, got %q", out.String())
	}

	empty := promptSecret(bufio.NewReader(strings.NewReader("\n")), &out, "LLM API key", false)
	if empty != "" {
		t.Fatalf("expected empty secret on blank line, got %q", empty)
	}

	if got := promptDefault(bufio.NewReader(strings.NewReader("\n")), "Host", "127.0.0.1"); got != "127.0.0.1" {
		t.Fatalf("promptDefault blank got %q", got)
	}
	if got := promptDefault(bufio.NewReader(strings.NewReader("10.0.0.2\n")), "Host", "127.0.0.1"); got != "10.0.0.2" {
		t.Fatalf("promptDefault custom got %q", got)
	}
}

func TestSetupNodeRoleAndValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "node.yaml")

	// Node setup via --hub alias + --non-interactive + cloud flags.
	if err := runSetup(cfgPath, []string{
		"--hub", "https://hub.example.com:8443",
		"--token", "join-secret-123",
		"--hub-fp", "SHA256:abcdef",
		"--node-name", "edge-de-1",
		"--cloud-provider", "hetzner",
		"--cloud-token", "hz-tok",
		"--cloud-endpoint", "https://api.hetzner.cloud",
		"--cloud-instance-id", "42",
		"--cloud-webhook-url", "https://hooks.example.com/kill",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("node setup failed: %v", err)
	}

	cfg, exists, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil || !exists {
		t.Fatalf("load node config: exists=%v err=%v", exists, err)
	}
	if cfg.Role != core.RoleNode || cfg.Hub.URL != "https://hub.example.com:8443" || cfg.Hub.PinnedHubFP != "SHA256:abcdef" {
		t.Fatalf("unexpected node hub config: %+v", cfg.Hub)
	}
	if cfg.Cloud.Provider != "hetzner" || cfg.Cloud.InstanceID != "42" {
		t.Fatalf("unexpected cloud config: %+v", cfg.Cloud)
	}
	tokBytes, err := os.ReadFile(app.JoinTokenPath(cfg))
	if err != nil || strings.TrimSpace(string(tokBytes)) != "join-secret-123" {
		t.Fatalf("join token file mismatch: data=%q err=%v", string(tokBytes), err)
	}

	// Missing --join for node role must fail.
	if err := runSetup(filepath.Join(tmp, "bad-node.yaml"), []string{"--role", "node", "--no-systemd"}); err == nil {
		t.Fatal("expected error when node role lacks --join")
	}
	// Invalid role must fail.
	if err := runSetup(filepath.Join(tmp, "bad-role.yaml"), []string{"--role", "wizard", "--no-systemd"}); err == nil {
		t.Fatal("expected error for invalid role")
	}
	// Solo setup with provider, api-key, tg-token, tg-chat-id.
	soloPath := filepath.Join(tmp, "solo.yaml")
	if err := runSetup(soloPath, []string{
		"--role", "solo",
		"--provider", "deepseek",
		"--base-url", "https://api.deepseek.com/v1",
		"--model", "deepseek-flash",
		"--api-key", "sk-test-key",
		"--tg-token", "123:abc",
		"--tg-chat-id", "999001",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("solo setup failed: %v", err)
	}
	soloCfg, _, err := app.LoadConfigOrDefault(soloPath)
	if err != nil {
		t.Fatal(err)
	}
	if soloCfg.Provider.Preset != "deepseek" || soloCfg.Provider.APIKey != "sk-test-key" || len(soloCfg.Telegram.AllowedChatIDs) != 1 {
		t.Fatalf("unexpected solo config: provider=%+v tg=%+v", soloCfg.Provider, soloCfg.Telegram)
	}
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

func TestRenderSystemdUnitDisablesPrivateTmpForHostInspection(t *testing.T) {
	unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo)
	if !strings.Contains(unit, "PrivateTmp=false\n") {
		t.Fatalf("expected PrivateTmp=false on its own line in rendered systemd unit:\n%s", unit)
	}
	if strings.Contains(unit, "PrivateTmp=true") {
		t.Fatalf("rendered systemd unit must not set PrivateTmp=true:\n%s", unit)
	}
	if !strings.Contains(unit, "/tmp") || !strings.Contains(unit, "/var/tmp") {
		t.Fatalf("expected explanatory comment mentioning /tmp and /var/tmp in systemd unit:\n%s", unit)
	}
}

func TestRenderSystemdUnitRoleMemoryMax(t *testing.T) {
	cases := []struct {
		name    string
		role    core.Role
		wantMem string
	}{
		{name: "solo", role: core.RoleSolo, wantMem: "MemoryMax=512M\n"},
		{name: "hub", role: core.RoleHub, wantMem: "MemoryMax=512M\n"},
		{name: "node", role: core.RoleNode, wantMem: "MemoryMax=192M\n"},
		{name: "default_empty", role: "", wantMem: "MemoryMax=512M\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", tc.role)
			if !strings.Contains(unit, tc.wantMem) {
				t.Fatalf("role %q: expected %q in systemd unit:\n%s", tc.role, tc.wantMem, unit)
			}
			if strings.Contains(unit, "MemoryMax=128M") {
				t.Fatalf("role %q: unexpected legacy MemoryMax=128M:\n%s", tc.role, unit)
			}
			if !strings.Contains(unit, "PrivateTmp=false\n") {
				t.Fatalf("role %q: expected PrivateTmp=false:\n%s", tc.role, unit)
			}
		})
	}
}

func TestApplyRoleMemoryLimitAndSystemdGoMemLimit(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prev)

	// Unset GOMEMLIMIT: role-aware defaults apply.
	t.Setenv("GOMEMLIMIT", "")
	if lim, ok := applyRoleMemoryLimit(core.RoleNode); !ok || lim != defaultNodeGoMemLimitBytes {
		t.Fatalf("node limit = (%d, %v), want (%d, true)", lim, ok, defaultNodeGoMemLimitBytes)
	}
	if got := debug.SetMemoryLimit(-1); got != defaultNodeGoMemLimitBytes {
		t.Fatalf("runtime memory limit for node = %d, want %d", got, defaultNodeGoMemLimitBytes)
	}

	if lim, ok := applyRoleMemoryLimit(core.RoleHub); !ok || lim != defaultHubGoMemLimitBytes {
		t.Fatalf("hub limit = (%d, %v), want (%d, true)", lim, ok, defaultHubGoMemLimitBytes)
	}
	if got := debug.SetMemoryLimit(-1); got != defaultHubGoMemLimitBytes {
		t.Fatalf("runtime memory limit for hub = %d, want %d", got, defaultHubGoMemLimitBytes)
	}

	// Explicit GOMEMLIMIT env takes precedence.
	t.Setenv("GOMEMLIMIT", "256MiB")
	if lim, ok := applyRoleMemoryLimit(core.RoleNode); ok || lim != 0 {
		t.Fatalf("expected GOMEMLIMIT env to skip override, got (%d, %v)", lim, ok)
	}

	// Systemd unit emits matching Environment=GOMEMLIMIT=...
	nodeUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleNode)
	if !strings.Contains(nodeUnit, "Environment=GOMEMLIMIT=128MiB\n") {
		t.Fatalf("node systemd unit missing Environment=GOMEMLIMIT=128MiB:\n%s", nodeUnit)
	}
	hubUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleHub)
	if !strings.Contains(hubUnit, "Environment=GOMEMLIMIT=384MiB\n") {
		t.Fatalf("hub systemd unit missing Environment=GOMEMLIMIT=384MiB:\n%s", hubUnit)
	}
	soloUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo)
	if !strings.Contains(soloUnit, "Environment=GOMEMLIMIT=384MiB\n") {
		t.Fatalf("solo systemd unit missing Environment=GOMEMLIMIT=384MiB:\n%s", soloUnit)
	}
}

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

func TestV052SetupDetectsVigilAuthorizedKeys(t *testing.T) {
	root := t.TempDir()
	vigilHome := filepath.Join(root, "home", "vigil")
	vigilKeys := filepath.Join(vigilHome, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(vigilKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vigilKeys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestVigilKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	userHome := filepath.Join(root, "home", "op")
	userKeys := filepath.Join(userHome, ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(userKeys), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userKeys, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestOpKey\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := detectAuthorizedKeysFilesWithEnv(filepath.Join(root, "root"), "op", func(u string) string {
		if u == "vigil" {
			return vigilHome
		}
		if u == "op" {
			return userHome
		}
		return ""
	})
	if !slices.Contains(got, vigilKeys) {
		t.Fatalf("expected detectAuthorizedKeysFilesWithEnv to include %q, got %v", vigilKeys, got)
	}
	if !slices.Contains(got, userKeys) {
		t.Fatalf("expected detectAuthorizedKeysFilesWithEnv to include %q, got %v", userKeys, got)
	}
}
