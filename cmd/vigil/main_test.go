package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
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

