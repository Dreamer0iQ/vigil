//go:build linux

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/app"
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

func TestResolveConfigPathAndGlobalFlag(t *testing.T) {
	explicit := "/custom/path/vigil.yaml"
	if got := app.ResolveConfigPath(explicit); got != explicit {
		t.Fatalf("ResolveConfigPath explicit: got %q, want %q", got, explicit)
	}

	if got := app.ResolveConfigPath(""); got == "" {
		t.Fatalf("ResolveConfigPath default returned empty path")
	}

	flagPath, _, _, _, rest, err := extractGlobalFlags([]string{"status", "--config", "/tmp/c.yaml"})
	if err != nil || flagPath != "/tmp/c.yaml" || len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("extractGlobalFlags trailing: got (%q, %v, %v)", flagPath, rest, err)
	}

	flagPath, _, _, _, rest, err = extractGlobalFlags([]string{"-c=/tmp/d.yaml", "scan"})
	if err != nil || flagPath != "/tmp/d.yaml" || len(rest) != 1 || rest[0] != "scan" {
		t.Fatalf("extractGlobalFlags equals: got (%q, %v, %v)", flagPath, rest, err)
	}

	for _, bad := range [][]string{
		{"status", "--config"},
		{"status", "-c"},
		{"--config", "--help"},
		{"--config=", "status"},
		{"-c=", "status"},
	} {
		if _, _, _, _, _, err := extractGlobalFlags(bad); err == nil {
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

	validSHA := strings.Repeat("a1", 32)
	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1", "--sha256", "abc123def"}); err == nil {
		t.Fatalf("expected invalid short --sha256 to be rejected")
	}
	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1", "--sha256", validSHA}); err != nil {
		t.Fatalf("vigil nodes re-pin with --sha256 failed: %v", err)
	}
	if calls != 1 || gotAuth != "Bearer hub-tok-456" || gotPath != "/api/nodes/msk-node-1/repin" || gotSHA != validSHA {
		t.Fatalf("unexpected first call: calls=%d auth=%q path=%q sha=%q", calls, gotAuth, gotPath, gotSHA)
	}

	if err := run([]string{"-c", cfgPath, "nodes", "re-pin", "msk-node-1"}); err != nil {
		t.Fatalf("vigil nodes re-pin without --sha256 failed: %v", err)
	}
	if calls != 2 || gotSHA != "" {
		t.Fatalf("unexpected second call: calls=%d sha=%q", calls, gotSHA)
	}
}

func TestStyleGlyphAndFormattingHelpers(t *testing.T) {
	if glyphBrand != "◎" {
		t.Fatalf("expected Sentinel Radar glyphBrand ◎, got %q", glyphBrand)
	}

	var buf bytes.Buffer
	st := styler{color: true}
	st.header(&buf, "test")
	st.header(&buf, "")
	st.ok(&buf, "ready %d", 1)
	st.info(&buf, "note %s", "x")
	st.warn(&buf, "caution")
	st.fail(&buf, "error")
	st.section(&buf, "Section")
	out := buf.String()
	if !strings.Contains(out, "◎") || !strings.Contains(out, "\x1b[32m") || !strings.Contains(out, "\x1b[31m") {
		t.Fatalf("unexpected styled output: %q", out)
	}

	// Non-TTY buffer must disable colors.
	plain := newStyler(&buf)
	if plain.color {
		t.Fatalf("expected color=false for bytes.Buffer")
	}
	if got := plain.wrap("31", "text"); got != "text" {
		t.Fatalf("expected plain text, got %q", got)
	}

	// Verify humanBytes across units.
	cases := []struct {
		in   uint64
		want string
	}{
		{512, "512B"},
		{2048, "2K"},
		{5 * 1024 * 1024, "5M"},
		{2 * 1024 * 1024 * 1024, "2.0G"},
		{3 * 1024 * 1024 * 1024 * 1024, "3.0T"},
	}
	for _, tc := range cases {
		if got := humanBytes(tc.in); got != tc.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Verify severityBadge & truncate.
	for _, sev := range []string{"critical", "high", "warn", "info"} {
		if b := severityBadge(plain, sev); !strings.Contains(b, strings.ToUpper(sev)) {
			t.Errorf("severityBadge(%q) = %q", sev, b)
		}
	}
	if got := truncate("hello world\nline2", 10); got != "hello w..." {
		t.Errorf("truncate = %q, want %q", got, "hello w...")
	}
	if got := truncate("short", 20); got != "short" {
		t.Errorf("truncate short = %q", got)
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

func TestCLICommandsDispatchAndDiagnostics(t *testing.T) {
	hubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen local hub stub: %v", err)
	}
	defer hubLn.Close()
	go func() {
		for {
			c, aErr := hubLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	tmp := t.TempDir()
	nodeCfg := filepath.Join(tmp, "node.yaml")
	if err := runSetup(nodeCfg, []string{
		"--join", "wss://" + hubLn.Addr().String(),
		"--node-name", "diag-node",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}

	// Main CLI dispatch smoke tests (offline-safe; no outbound OSV/LLM/PG network calls).
	for _, args := range [][]string{
		{},
		{"version"},
		{"--version"},
		{"help"},
		{"-h"},
		{"-c", nodeCfg, "doctor"},
		{"-c", nodeCfg, "status"},
		{"-c", nodeCfg, "work", "15m"},
	} {
		if err := run(args); err != nil {
			t.Errorf("run(%v) failed: %v", args, err)
		}
	}

	// probeFanotify runs cleanly on Linux (returns nil or EPERM/ENOSYS).
	_ = probeFanotify()

	// Error paths for main/work/undo/nodes.
	for _, args := range [][]string{
		{"nonexistent-cmd"},
		{"-c", nodeCfg, "work", "not-a-dur"},
		{"-c", nodeCfg, "work", "-5m"},
		{"-c", nodeCfg, "undo"},
		{"-c", nodeCfg, "nodes"},
		{"-c", nodeCfg, "nodes", "unknown-sub"},
		{"-c", nodeCfg, "nodes", "re-pin"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "--sha256"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "--bad-flag"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1", "extra-arg"},
		{"-c", nodeCfg, "nodes", "re-pin", "n1"}, // node role cannot re-pin
	} {
		if err := run(args); err == nil {
			t.Errorf("expected error for run(%v), got nil", args)
		}
	}

	// Unreachable daemon for runWork on solo role must return a non-zero error.
	soloCfg := filepath.Join(tmp, "solo-work.yaml")
	if err := runSetup(soloCfg, []string{
		"--role", "solo",
		"--web-listen", "127.0.0.1:1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runWork(soloCfg, []string{"10m"}); err == nil {
		t.Fatalf("expected runWork to return non-zero error when daemon is unreachable, got nil")
	}
}

func TestDoctorReturnsNonZeroErrorOnFailure(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "doctor-fail.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--db-host", "127.0.0.1",
		"--db-port", "1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	err := runDoctor(cfgPath)
	if err == nil {
		t.Fatalf("expected runDoctor to return non-zero error when PostgreSQL check fails, got nil")
	}
	if !strings.Contains(err.Error(), "failing check") {
		t.Fatalf("unexpected error message from runDoctor: %v", err)
	}
}

func TestWorkAndRePinUseHTTPSWhenTLSCertConfigured(t *testing.T) {
	var workCalled, repinCalled bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tls-cli-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/work":
			workCalled = true
			_ = json.NewEncoder(w).Encode(map[string]any{"phase": "work", "until": "2026-12-20T19:00:00Z"})
		case "/api/nodes/edge-tls-1/repin":
			repinCalled = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":   true,
				"node": core.NodeInfo{ID: "edge-tls-1", Status: core.NodeStatusOnline, BinarySHA256: strings.Repeat("ab", 32)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "web.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: ts.Certificate().Raw,
	})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "hub-tls.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "hub",
		"--web-listen", strings.TrimPrefix(ts.URL, "https://"),
		"--web-token", "tls-cli-secret",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Web.TLSCertPath = certPath
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	if err := runWork(cfgPath, []string{"20m"}); err != nil {
		t.Fatalf("runWork over HTTPS failed: %v", err)
	}
	if !workCalled {
		t.Fatalf("expected runWork to hit HTTPS /api/work")
	}

	if err := runNodesRePin(cfgPath, []string{"edge-tls-1", "--sha256", strings.Repeat("ab", 32)}); err != nil {
		t.Fatalf("runNodesRePin over HTTPS failed: %v", err)
	}
	if !repinCalled {
		t.Fatalf("expected runNodesRePin to hit HTTPS /api/nodes/edge-tls-1/repin")
	}
}

func TestRunUndoFallsBackToDiskWhenPostgresUnreachable(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	snapshotsDir := filepath.Join(dataDir, "snapshots")
	if err := os.MkdirAll(snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Start a harmless sleep child process and pause it so the real freeze_process reverter can SIGCONT it.
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP child: %v", err)
	}

	childStartTime := readTestProcStartTime(t, cmd.Process.Pid)
	actionID := "act-deadman-pg-down"
	undoExp := time.Now().UTC().Add(1 * time.Hour)
	rec := core.ActionRecord{
		ID:            actionID,
		NodeID:        "solo-host",
		ActionType:    "freeze_process",
		Target:        fmt.Sprintf("pid:%d", cmd.Process.Pid),
		ParamsJSON:    fmt.Sprintf(`{"pid":%d,"op":"freeze"}`, cmd.Process.Pid),
		SnapshotJSON:  fmt.Sprintf(`{"pid":%d,"op":"freeze","starttime":%d}`, cmd.Process.Pid, childStartTime),
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(snapshotsDir, actionID+".json")
	if err := os.WriteFile(snapPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Configure solo role pointing at an unreachable PostgreSQL port.
	cfgPath := filepath.Join(tmp, "solo-undo.yaml")
	if err := runSetup(cfgPath, []string{
		"--role", "solo",
		"--node-name", "solo-host",
		"--db-host", "127.0.0.1",
		"--db-port", "1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DataDir = dataDir
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// runUndo must succeed by falling back to disk-snapshot Journal when PostgreSQL is unreachable.
	if err := runUndo(cfgPath, []string{actionID}); err != nil {
		t.Fatalf("runUndo failed when Postgres unreachable: %v", err)
	}

	updatedRaw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read updated snapshot: %v", err)
	}
	var updated core.ActionRecord
	if err := json.Unmarshal(updatedRaw, &updated); err != nil {
		t.Fatalf("unmarshal updated snapshot: %v", err)
	}
	if updated.Status != core.ActionStatusUndone {
		t.Fatalf("expected action status %q after disk fallback undo, got %q", core.ActionStatusUndone, updated.Status)
	}
}

func TestRunHealthcheckHTTPAndHTTPSAndErrors(t *testing.T) {
	tmp := t.TempDir()

	// 1. Healthy HTTP /api/health -> exit 0 (nil error).
	httpOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer httpOK.Close()

	cfgHTTP := filepath.Join(tmp, "http-ok.yaml")
	if err := runSetup(cfgHTTP, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(httpOK.URL, "http://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-c", cfgHTTP, "healthcheck", "--timeout", "2s"}); err != nil {
		t.Fatalf("expected HTTP healthcheck to succeed, got %v", err)
	}

	// 2. Unhealthy HTTP 503 -> non-zero error.
	http503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer http503.Close()

	cfg503 := filepath.Join(tmp, "http-503.yaml")
	if err := runSetup(cfg503, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(http503.URL, "http://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfg503, nil); err == nil {
		t.Fatalf("expected HTTP 503 healthcheck to fail, got nil")
	}

	// 3. Healthy HTTPS with pinned local TLS certificate -> exit 0 (nil error).
	httpsOK := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer httpsOK.Close()

	certPath := filepath.Join(tmp, "health.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpsOK.Certificate().Raw})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgHTTPS := filepath.Join(tmp, "https-ok.yaml")
	if err := runSetup(cfgHTTPS, []string{
		"--role", "solo",
		"--web-listen", strings.TrimPrefix(httpsOK.URL, "https://"),
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := app.LoadConfigOrDefault(cfgHTTPS)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Web.TLSCertPath = certPath
	if err := cfg.Save(cfgHTTPS); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfgHTTPS, []string{"--timeout=2s"}); err != nil {
		t.Fatalf("expected HTTPS healthcheck to succeed, got %v", err)
	}

	// 4. Unreachable daemon & bad flags -> non-zero error.
	cfgDown := filepath.Join(tmp, "down.yaml")
	if err := runSetup(cfgDown, []string{
		"--role", "solo",
		"--web-listen", "127.0.0.1:1",
		"--non-interactive",
		"--no-systemd",
	}); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck(cfgDown, nil); err == nil {
		t.Fatalf("expected unreachable healthcheck to fail, got nil")
	}
	if err := runHealthcheck(cfgHTTP, []string{"--bad-flag"}); err == nil {
		t.Fatalf("expected invalid flag to fail, got nil")
	}
	if err := runHealthcheck(cfgHTTP, []string{"--timeout", "not-a-dur"}); err == nil {
		t.Fatalf("expected invalid timeout to fail, got nil")
	}
}

func readTestProcStartTime(t *testing.T, pid int) uint64 {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/stat: %v", pid, err)
	}
	line := strings.TrimSpace(string(raw))
	idx := strings.LastIndexByte(line, ')')
	if idx < 0 || idx+1 >= len(line) {
		t.Fatalf("malformed /proc/%d/stat: %q", pid, line)
	}
	fields := strings.Fields(line[idx+1:])
	if len(fields) <= 19 {
		t.Fatalf("truncated /proc/%d/stat (%d fields)", pid, len(fields))
	}
	st, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || st == 0 {
		t.Fatalf("invalid starttime %q in /proc/%d/stat: %v", fields[19], pid, err)
	}
	return st
}
