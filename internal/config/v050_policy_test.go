package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyAutoBanSSHBruteDefaultAndYAMLOptOut(t *testing.T) {
	// 1. DefaultConfig and zero-value PolicyConfig default AutoBanSSHBruteEnabled() to true.
	if !(PolicyConfig{}).AutoBanSSHBruteEnabled() {
		t.Fatal("zero-value PolicyConfig.AutoBanSSHBruteEnabled() = false, want true")
	}
	def := DefaultConfig()
	if def.Policy.AutoBanSSHBrute != nil {
		t.Fatalf("DefaultConfig().Policy.AutoBanSSHBrute = %v, want nil", *def.Policy.AutoBanSSHBrute)
	}
	if !def.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("DefaultConfig().Policy.AutoBanSSHBruteEnabled() = false, want true")
	}

	dir := t.TempDir()

	// 2. Existing YAML config without policy section gets safe auto-ban enabled out-of-the-box.
	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("role: solo\nnode_name: vps-1\n"), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	legacyCfg, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy config: %v", err)
	}
	if !legacyCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("legacy config without policy block should enable auto_ban_ssh_brute by default")
	}

	// 3. Explicit policy.auto_ban_ssh_brute: false opts out cleanly and round-trips via Save/Load.
	optOutPath := filepath.Join(dir, "optout.yaml")
	if err := os.WriteFile(optOutPath, []byte("role: solo\nnode_name: vps-2\npolicy:\n  auto_ban_ssh_brute: false\n"), 0o600); err != nil {
		t.Fatalf("write optout config: %v", err)
	}
	optOutCfg, err := Load(optOutPath)
	if err != nil {
		t.Fatalf("Load optout config: %v", err)
	}
	if optOutCfg.Policy.AutoBanSSHBrute == nil || *optOutCfg.Policy.AutoBanSSHBrute {
		t.Fatalf("expected Policy.AutoBanSSHBrute = false, got %+v", optOutCfg.Policy.AutoBanSSHBrute)
	}
	if optOutCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("expected AutoBanSSHBruteEnabled() == false when opted out")
	}

	savedPath := filepath.Join(dir, "saved.yaml")
	if err := optOutCfg.Save(savedPath); err != nil {
		t.Fatalf("Save optout config: %v", err)
	}
	reloaded, err := Load(savedPath)
	if err != nil {
		t.Fatalf("Load saved optout config: %v", err)
	}
	if reloaded.Policy.AutoBanSSHBruteEnabled() {
		t.Fatal("expected reloaded config to preserve auto_ban_ssh_brute: false")
	}

	// 4. Explicit policy.auto_ban_ssh_brute: true round-trips as enabled.
	optInPath := filepath.Join(dir, "optin.yaml")
	if err := os.WriteFile(optInPath, []byte("role: solo\nnode_name: vps-3\npolicy:\n  auto_ban_ssh_brute: true\n"), 0o600); err != nil {
		t.Fatalf("write optin config: %v", err)
	}
	optInCfg, err := Load(optInPath)
	if err != nil {
		t.Fatalf("Load optin config: %v", err)
	}
	if optInCfg.Policy.AutoBanSSHBrute == nil || !*optInCfg.Policy.AutoBanSSHBrute || !optInCfg.Policy.AutoBanSSHBruteEnabled() {
		t.Fatalf("expected explicit auto_ban_ssh_brute: true, got %+v", optInCfg.Policy.AutoBanSSHBrute)
	}
}
