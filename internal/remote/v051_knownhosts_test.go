package remote

import (
	"strings"
	"testing"
)

func TestV051KnownHostsCustomPortAndIPv6TargetResolutionAndNameSanitization(t *testing.T) {
	kh := strings.NewReader(`
[198.51.100.10]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey1
[2001:db8::1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey2
2001:db8::2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey3
`)
	hosts := ParseKnownHosts(kh)
	if len(hosts) != 3 {
		t.Fatalf("ParseKnownHosts count = %d, want 3: %+v", len(hosts), hosts)
	}

	if hosts[0].HostName != "198.51.100.10" || hosts[0].Port != 2222 || hosts[0].Target() != "198.51.100.10:2222" {
		t.Fatalf("host[0] mismatch: %+v target=%q", hosts[0], hosts[0].Target())
	}
	if hosts[1].HostName != "2001:db8::1" || hosts[1].Port != 2222 || hosts[1].Target() != "[2001:db8::1]:2222" {
		t.Fatalf("host[1] mismatch: %+v target=%q", hosts[1], hosts[1].Target())
	}
	if hosts[2].HostName != "2001:db8::2" || hosts[2].Port != 22 || hosts[2].Target() != "2001:db8::2" {
		t.Fatalf("host[2] mismatch: %+v target=%q", hosts[2], hosts[2].Target())
	}

	// Verify ResolveSSHHost parses Target() cleanly and chooseProfileName yields valid profile names.
	for _, h := range hosts {
		res := ResolveSSHHost(h.Target())
		if res.HostName != h.HostName || res.Port != h.Port {
			t.Fatalf("ResolveSSHHost(%q) = (host=%q port=%d), want (%q, %d)", h.Target(), res.HostName, res.Port, h.HostName, h.Port)
		}
		derived := chooseProfileName("", "", "", res.HostName)
		if !IsValidProfileName(derived) {
			t.Fatalf("chooseProfileName for %q produced invalid name %q", res.HostName, derived)
		}
	}
}
