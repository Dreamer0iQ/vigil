package policy

import (
	"errors"
	"net/netip"
	"testing"

	"vigil/internal/config"
)

func TestIsKnownCDNIPAndGuardBlocksCDNBan(t *testing.T) {
	cdnCases := []string{
		"104.23.229.56",        // Cloudflare IPv4 (live MSK log example)
		"172.71.232.146",       // Cloudflare IPv4
		"162.158.10.20",        // Cloudflare IPv4
		"2606:4700:4700::1111", // Cloudflare IPv6
		"151.101.1.69",         // Fastly IPv4
		"2a04:4e42::644",       // Fastly IPv6
		"13.35.12.34",          // CloudFront IPv4
		"2600:9000:2000::1",    // CloudFront IPv6
		"104.23.229.0/24",      // CIDR overlapping Cloudflare
	}
	for _, ip := range cdnCases {
		if !IsKnownCDNIP(ip) {
			t.Errorf("IsKnownCDNIP(%q) = false, want true", ip)
		}
	}

	nonCDNCases := []string{
		"",
		"not-an-ip",
		"198.51.100.42",
		"203.0.113.7",
		"185.220.101.5",
		"127.0.0.1",
		"2001:db8::1",
	}
	for _, ip := range nonCDNCases {
		if IsKnownCDNIP(ip) {
			t.Errorf("IsKnownCDNIP(%q) = true, want false", ip)
		}
	}

	cfg := config.DefaultConfig()
	cfg.Web.TrustedProxies = []string{"192.0.2.10", "198.18.0.0/24"}
	g := NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })

	// Guard must reject blocking CDN edge IPs across all firewall block actions.
	for _, tc := range []struct {
		action string
		target string
		params map[string]any
	}{
		{"block_ip", "104.23.229.56", nil},
		{"ban_ip", "", map[string]any{"ip": "172.71.232.146"}},
		{"firewall_action", "104.23.229.56", map[string]any{"op": "block_ip"}},
		{"firewall_action", "", map[string]any{"op": "block_ip", "ip": "151.101.1.69"}},
		{"firewall_action", "192.0.2.10", map[string]any{"op": "block_ip"}},
		{"firewall_action", "198.18.0.55", map[string]any{"op": "block_ip"}},
	} {
		err := g.CheckAction(tc.action, tc.target, tc.params)
		if !errors.Is(err, ErrAntiLockout) {
			t.Errorf("CheckAction(%q, %q, %v) = %v, want ErrAntiLockout", tc.action, tc.target, tc.params, err)
		}
	}

	// Non-CDN, non-owner public attacker IP remains blockable.
	if err := g.CheckAction("firewall_action", "198.51.100.99", map[string]any{"op": "block_ip"}); err != nil {
		t.Errorf("expected regular public attacker IP to be blockable, got %v", err)
	}
}
