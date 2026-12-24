package remote

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSSHConfigAndWildcards(t *testing.T) {
	raw := `
# Global comment
Host prod-hub
    HostName 203.0.113.10
    User ops
    Port 2222
    IdentityFile ~/.ssh/prod_ed25519
    ProxyJump bastion

Host bastion
    HostName=198.51.100.5
    User jumpuser

Host app1 app2
    HostName %n.internal.example
    User deploy

Match host *.matchignored
    User should-not-apply

Host *.example !app2
    Port 2202

Host *
    User fallbackuser
    IdentityFile ~/.ssh/common_id_ed25519
`
	hosts := ParseSSHConfig(strings.NewReader(raw))
	if len(hosts) != 4 {
		t.Fatalf("expected 4 concrete hosts, got %d: %+v", len(hosts), hosts)
	}

	byAlias := make(map[string]DiscoveredHost, len(hosts))
	for _, h := range hosts {
		byAlias[h.Alias] = h
	}

	prod := byAlias["prod-hub"]
	if prod.HostName != "203.0.113.10" || prod.User != "ops" || prod.Port != 2222 || prod.ProxyJump != "bastion" || prod.Source != HostSourceSSHConfig {
		t.Fatalf("unexpected prod-hub entry: %+v", prod)
	}
	if len(prod.IdentityFiles) != 2 {
		t.Fatalf("expected 2 accumulated identity files for prod-hub, got %v", prod.IdentityFiles)
	}
	if !strings.HasSuffix(prod.IdentityFiles[0], "prod_ed25519") || !strings.HasSuffix(prod.IdentityFiles[1], "common_id_ed25519") {
		t.Fatalf("unexpected identity file order: %v", prod.IdentityFiles)
	}

	bastion := byAlias["bastion"]
	if bastion.HostName != "198.51.100.5" || bastion.User != "jumpuser" || bastion.Port != 22 {
		t.Fatalf("unexpected bastion entry: %+v", bastion)
	}

	app1 := byAlias["app1"]
	if app1.HostName != "app1.internal.example" || app1.User != "deploy" {
		t.Fatalf("unexpected app1 entry: %+v", app1)
	}
}

func TestParseKnownHosts(t *testing.T) {
	raw := `
# comment
example.com,203.0.113.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData1
[198.51.100.7]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData2
|1|hashedSalt=|hashedHost= ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData3
@revoked revoked.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData4
@cert-authority *.ca.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData5
*.wildcard.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData6
`
	hosts := ParseKnownHosts(strings.NewReader(raw))
	if len(hosts) != 3 {
		t.Fatalf("expected 3 unhashed non-wildcard known_hosts entries, got %d: %+v", len(hosts), hosts)
	}
	if hosts[0].HostName != "example.com" || hosts[0].Port != 22 || hosts[0].Source != HostSourceKnownHosts {
		t.Fatalf("unexpected host[0]: %+v", hosts[0])
	}
	if hosts[1].HostName != "203.0.113.10" || hosts[1].Port != 22 {
		t.Fatalf("unexpected host[1]: %+v", hosts[1])
	}
	if hosts[2].HostName != "198.51.100.7" || hosts[2].Port != 2222 || hosts[2].Alias != "198.51.100.7:2222" {
		t.Fatalf("unexpected host[2]: %+v", hosts[2])
	}
}

func TestDiscoverAndResolveSSHHostWithHomeOverride(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh/config.d: %v", err)
	}

	incCfg := `
Host eu-hub
    HostName 203.0.113.40
    User vigilops
    Port 2244
    IdentityFile ~/.ssh/eu_key
`
	if err := os.WriteFile(filepath.Join(incDir, "eu.conf"), []byte(incCfg), 0o600); err != nil {
		t.Fatalf("write included config: %v", err)
	}

	mainCfg := `
Include config.d/*.conf

Host *
    User defaultuser
`
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatalf("write ssh config: %v", err)
	}

	kh := `
203.0.113.40 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey1
[203.0.113.40]:2244 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey2
198.51.100.99 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey3
`
	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(kh), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	discovered := DiscoverSSHHosts()
	// Expect eu-hub (port 2244 from config), 203.0.113.40 (port 22 from known_hosts), and 198.51.100.99 (port 22 from known_hosts);
	// [203.0.113.40]:2244 is deduplicated against eu-hub!
	if len(discovered) != 3 {
		t.Fatalf("expected 3 discovered hosts, got %d: %+v", len(discovered), discovered)
	}
	if discovered[0].Alias != "eu-hub" || discovered[0].Source != HostSourceSSHConfig {
		t.Fatalf("expected first discovered host to be eu-hub, got %+v", discovered[0])
	}

	// Resolve alias directly.
	r1 := ResolveSSHHost("eu-hub")
	if r1.HostName != "203.0.113.40" || r1.User != "vigilops" || r1.Port != 2244 || r1.Alias != "eu-hub" {
		t.Fatalf("ResolveSSHHost(eu-hub) = %+v", r1)
	}
	// Explicit user overrides config User.
	r2 := ResolveSSHHost("root@eu-hub")
	if r2.HostName != "203.0.113.40" || r2.User != "root" || r2.Port != 2244 {
		t.Fatalf("ResolveSSHHost(root@eu-hub) = %+v", r2)
	}
	// Explicit user@host:port.
	r3 := ResolveSSHHost("alice@10.20.30.40:2201")
	if r3.HostName != "10.20.30.40" || r3.User != "alice" || r3.Port != 2201 {
		t.Fatalf("ResolveSSHHost(alice@10.20.30.40:2201) = %+v", r3)
	}
	// Explicit host:port inherits wildcard User from Host *.
	r4 := ResolveSSHHost("10.20.30.40:2299")
	if r4.HostName != "10.20.30.40" || r4.User != "defaultuser" || r4.Port != 2299 {
		t.Fatalf("ResolveSSHHost(10.20.30.40:2299) = %+v", r4)
	}
	// ssh:// URL format.
	r5 := ResolveSSHHost("ssh://bob@10.0.0.2:2222")
	if r5.HostName != "10.0.0.2" || r5.User != "bob" || r5.Port != 2222 {
		t.Fatalf("ResolveSSHHost(ssh://...) = %+v", r5)
	}
}
