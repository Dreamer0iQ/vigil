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
	if got := resolveConfigPath(explicit); got != explicit {
		t.Fatalf("resolveConfigPath explicit: got %q, want %q", got, explicit)
	}

	if got := resolveConfigPath(""); got == "" {
		t.Fatalf("resolveConfigPath default returned empty path")
	}

	flagPath, rest := extractGlobalConfigFlag([]string{"status", "--config", "/tmp/c.yaml"})
	if flagPath != "/tmp/c.yaml" || len(rest) != 1 || rest[0] != "status" {
		t.Fatalf("extractGlobalConfigFlag trailing: got (%q, %v)", flagPath, rest)
	}

	flagPath, rest = extractGlobalConfigFlag([]string{"-c=/tmp/d.yaml", "scan"})
	if flagPath != "/tmp/d.yaml" || len(rest) != 1 || rest[0] != "scan" {
		t.Fatalf("extractGlobalConfigFlag equals: got (%q, %v)", flagPath, rest)
	}
}

func TestGenerateHexToken(t *testing.T) {
	a, err := generateHexToken(32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := generateHexToken(32)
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

func TestShouldSuppressInDeployPhase(t *testing.T) {
	warnSig := core.Signal{Source: "services", Severity: core.SeverityWarn, Title: "service restarted"}
	if shouldSuppressInDeployPhase(core.DeployNormal, warnSig) {
		t.Fatal("should not suppress warn in normal phase")
	}
	if !shouldSuppressInDeployPhase(core.DeployDeploying, warnSig) {
		t.Fatal("should suppress non-critical service restart during deploy window")
	}

	critSig := core.Signal{Source: "exposure", Severity: core.SeverityCritical, Title: "open proxy"}
	if shouldSuppressInDeployPhase(core.DeployDeploying, critSig) {
		t.Fatal("must never suppress critical signal")
	}

	canarySig := core.Signal{Source: "intrusion", Severity: core.SeverityHigh, Title: "canary touched", Fingerprint: "canary:/etc/secret"}
	if shouldSuppressInDeployPhase(core.DeploySettling, canarySig) {
		t.Fatal("must never suppress canary signal")
	}
}

func TestSetupPreservesAutoFreeze(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.yaml")

	// Enable auto-freeze initially.
	if err := runSetup(cfgPath, []string{"--role", "solo", "--auto-freeze", "--no-systemd"}); err != nil {
		t.Fatalf("initial setup failed: %v", err)
	}
	cfg, _, err := loadConfigOrDefault(cfgPath)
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
	cfg, _, err = loadConfigOrDefault(cfgPath)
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
	cfg, _, err = loadConfigOrDefault(cfgPath)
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
	cfg, _, err := loadConfigOrDefault(cfgPath)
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
	cfg, _, err = loadConfigOrDefault(cfgPath)
	if err != nil {
		t.Fatalf("reload config after db-url: %v", err)
	}
	if cfg.Database.DSN != dsn {
		t.Fatalf("expected DSN %q, got %q", dsn, cfg.Database.DSN)
	}
}

func TestExtractServiceUnitAndTargets(t *testing.T) {
	incJSON := &core.Incident{
		ID:       "inc-1",
		Title:    "Suspicious exposed service",
		Evidence: `{"unit":"nginx.service","pid":4242,"ip":"203.0.113.10"}`,
	}
	unit, err := extractServiceUnit(incJSON)
	if err != nil || unit != "nginx.service" {
		t.Fatalf("expected nginx.service, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(incJSON); pid != 4242 {
		t.Fatalf("expected pid 4242, got %d", pid)
	}
	if ip := extractTargetIP(incJSON); ip != "203.0.113.10" {
		t.Fatalf("expected ip 203.0.113.10, got %q", ip)
	}

	incPlan := &core.Incident{
		ID:           "inc-2",
		Title:        "High CPU on worker",
		ProposedPlan: "Disable suspicious cron helper via systemctl disable evil-miner.service",
	}
	unit, err = extractServiceUnit(incPlan)
	if err != nil || unit != "evil-miner.service" {
		t.Fatalf("expected evil-miner.service from plan, got (%q, %v)", unit, err)
	}

	incBad := &core.Incident{
		ID:       "inc-3",
		Title:    "Alert: multiple words without unit!",
		Evidence: `{"unit":"-dangerous"}`,
	}
	if _, err := extractServiceUnit(incBad); err == nil {
		t.Fatal("expected error when no safe unit name exists")
	}
}

func TestBuildRemoteActionRequestUsesOpKey(t *testing.T) {
	inc := &core.Incident{
		ID:       "inc-r1",
		NodeID:   "prod-1",
		Title:    "Exposed vulnerable proxy",
		Evidence: `{"unit":"tinyproxy.service","pid":9001,"ip":"198.51.100.7"}`,
	}

	req, status, err := buildRemoteActionRequest(inc, core.ActionDisableService)
	if err != nil {
		t.Fatalf("disable_service: %v", err)
	}
	if req.Action != "systemd_action" || req.Params["op"] != "disable" || req.Params["unit"] != "tinyproxy.service" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected disable_service req: %+v status=%s", req, status)
	}
	if _, hasOld := req.Params["action"]; hasOld {
		t.Fatalf("must not use legacy 'action' key: %+v", req.Params)
	}

	req, status, err = buildRemoteActionRequest(inc, core.ActionFreeze)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 9001 || status != core.IncidentStatusContained {
		t.Fatalf("unexpected freeze req: %+v status=%s", req, status)
	}

	req, status, err = buildRemoteActionRequest(inc, core.ActionContain)
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	if req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "198.51.100.7" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain req: %+v status=%s", req, status)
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

