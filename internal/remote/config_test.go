package remote

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDefaultRemotesPathEnvOverride(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom", "remotes.yaml")
	t.Setenv(EnvRemotesPath, custom)

	got := DefaultRemotesPath()
	if got != custom {
		t.Fatalf("DefaultRemotesPath() = %q, want %q", got, custom)
	}
}

func TestRemotesStorePersistenceAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vigil-cfg")
	path := filepath.Join(dir, "remotes.yaml")

	// Missing file loads cleanly as empty config.
	cfg, err := LoadRemotes(path)
	if err != nil {
		t.Fatalf("LoadRemotes missing: %v", err)
	}
	if len(cfg.List()) != 0 || cfg.Active != "" {
		t.Fatalf("expected empty config, got active=%q len=%d", cfg.Active, len(cfg.List()))
	}

	// Dynamic profile must NEVER persist AuthToken to disk.
	added := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	if err := cfg.AddOrUpdate(RemoteProfile{
		Name:           "prod-hub",
		SSHHost:        "203.0.113.10",
		SSHUser:        "ops",
		SSHAlias:       "prod",
		HostKeyFP:      "SHA256:abc123",
		AuthToken:      "should-not-be-persisted",
		TokenMode:      TokenModeDynamic,
		LastHubVersion: "v0.3.1",
		AddedAt:        added,
	}); err != nil {
		t.Fatalf("AddOrUpdate prod-hub: %v", err)
	}

	// Cached profile preserves AuthToken.
	if err := cfg.AddOrUpdate(RemoteProfile{
		Name:      "edge-hub",
		SSHHost:   "198.51.100.22",
		SSHPort:   2222,
		SSHUser:   "root",
		RemoteURL: "https://127.0.0.1:9443",
		TokenMode: TokenModeCached,
		AuthToken: "cached-secret-token",
	}); err != nil {
		t.Fatalf("AddOrUpdate edge-hub: %v", err)
	}

	if cfg.Active != "prod-hub" {
		t.Fatalf("Active = %q, want prod-hub", cfg.Active)
	}

	if err := SaveRemotes(path, cfg); err != nil {
		t.Fatalf("SaveRemotes: %v", err)
	}

	// Verify 0700 dir and 0600 file permissions on Unix.
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("dir perm = %04o, want 0700", perm)
		}
		fileInfo, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat file: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file perm = %04o, want 0600", perm)
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved yaml: %v", err)
	}
	if strings.Contains(string(raw), "should-not-be-persisted") {
		t.Fatalf("dynamic profile AuthToken leaked to disk:\n%s", string(raw))
	}

	reloaded, err := LoadRemotes(path)
	if err != nil {
		t.Fatalf("LoadRemotes reload: %v", err)
	}
	if reloaded.Active != "prod-hub" {
		t.Fatalf("reloaded.Active = %q, want prod-hub", reloaded.Active)
	}

	list := reloaded.List()
	if len(list) != 2 || list[0].Name != "edge-hub" || list[1].Name != "prod-hub" {
		t.Fatalf("unexpected sorted list: %+v", list)
	}

	p, err := reloaded.Resolve("")
	if err != nil {
		t.Fatalf("Resolve active: %v", err)
	}
	if p.Name != "prod-hub" || p.SSHPort != 22 || p.RemoteURL != DefaultRemoteURL || p.AuthToken != "" {
		t.Fatalf("unexpected resolved active profile: %+v", p)
	}

	// Resolve by SSH alias.
	byAlias, err := reloaded.Resolve("prod")
	if err != nil || byAlias.Name != "prod-hub" {
		t.Fatalf("Resolve by alias failed: p=%+v err=%v", byAlias, err)
	}

	// Switch active and remove.
	if err := reloaded.SetActive("edge-hub"); err != nil {
		t.Fatalf("SetActive: %v", err)
	}
	edge, err := reloaded.Resolve("")
	if err != nil || edge.Name != "edge-hub" || edge.AuthToken != "cached-secret-token" || edge.SSHPort != 2222 {
		t.Fatalf("unexpected edge profile: %+v err=%v", edge, err)
	}

	if err := reloaded.Remove("edge-hub"); err != nil {
		t.Fatalf("Remove edge-hub: %v", err)
	}
	if reloaded.Active != "prod-hub" {
		t.Fatalf("expected fallback Active=prod-hub after removing edge-hub, got %q", reloaded.Active)
	}

	if err := reloaded.SetActive("missing"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound, got %v", err)
	}
	if _, err := reloaded.Resolve("missing"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("expected ErrProfileNotFound on Resolve, got %v", err)
	}
}

func TestRemoteProfileValidationAndFormatting(t *testing.T) {
	p := RemoteProfile{
		Name:    "box",
		SSHHost: "10.0.0.5",
		SSHUser: "admin",
		SSHPort: 2200,
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("unexpected Validate error: %v", err)
	}
	if got := p.SSHTarget(); got != "admin@10.0.0.5:2200" {
		t.Fatalf("SSHTarget() = %q, want admin@10.0.0.5:2200", got)
	}

	badMode := p
	badMode.TokenMode = "password"
	if err := badMode.Validate(); err == nil {
		t.Fatal("expected error for invalid token_mode")
	}

	badURL := p
	badURL.RemoteURL = "ftp://127.0.0.1:9090"
	if err := badURL.Validate(); err == nil {
		t.Fatal("expected error for invalid remote_url scheme")
	}
}
