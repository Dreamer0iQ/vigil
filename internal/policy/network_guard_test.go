package policy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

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

func TestGuardWireGuardExactSubnets(t *testing.T) {
	// Parse real *net.IPNet addresses as returned by net.Interface.Addrs().
	mustIPNet := func(cidr string) *net.IPNet {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}

	// wg0 has 10.99.0.1/24, fd99::1/64, plus overly broad /0, /4 IPv4, and /8 IPv6 routes that MUST be skipped.
	filtered := filterWireGuardAddrs([]net.Addr{
		mustIPNet("10.99.0.1/24"),
		mustIPNet("fd99::1/64"),
		mustIPNet("0.0.0.0/0"),
		mustIPNet("10.0.0.1/4"),
		mustIPNet("::/0"),
		mustIPNet("fd00::1/8"),
	})
	if len(filtered) != 2 {
		t.Fatalf("expected exactly 2 valid narrow WireGuard subnets, got %v", filtered)
	}

	g := NewGuard(config.DefaultConfig())
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return filtered })

	// Exact assigned WireGuard subnets MUST be whitelisted.
	for _, allowed := range []string{"10.99.0.1", "10.99.0.5", "10.99.0.254", "fd99::42"} {
		if !g.IsOwnerIP(allowed) {
			t.Fatalf("expected %s inside wg0 subnet to be whitelisted", allowed)
		}
	}

	// Other RFC1918 and ULA IPv6 ranges MUST NOT be whitelisted!
	for _, disallowed := range []string{"192.168.1.50", "172.17.0.5", "10.0.0.5", "10.99.1.5", "fd00::42", "fc00::1"} {
		if g.IsOwnerIP(disallowed) {
			t.Fatalf("expected %s outside wg0 subnet NOT to be whitelisted", disallowed)
		}
	}
}

func TestGuardRevokeOwnerIPTTLAndEmptyFingerprintsWhoRestriction(t *testing.T) {
	baseNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	curNow := baseNow

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyABC"}
	g := NewGuard(cfg)
	g.SetNowFunc(func() time.Time { return curNow })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.mu.Lock()
	g.whoOutputFn = func() (string, error) {
		return "owner pts/0 2026-12-24 12:00 (203.0.113.77)\n", nil
	}
	g.mu.Unlock()

	// 1. Stolen key logs in from 203.0.113.77 -> auto-whitelisted.
	line := "Dec 24 12:00:01 host sshd[100]: Accepted publickey for owner from 203.0.113.77 port 50000 ssh2: ED25519 SHA256:OwnerKeyABC"
	if ip, matched, isNew := g.ProcessSSHLogLine(line); !matched || !isNew || ip != "203.0.113.77" {
		t.Fatalf("ProcessSSHLogLine = (%q, %v, %v), want (203.0.113.77, true, true)", ip, matched, isNew)
	}
	if !g.IsOwnerIP("203.0.113.77") {
		t.Fatal("expected 203.0.113.77 whitelisted initially")
	}

	// 2. Owner clicks "Not Me! Ban IP" -> RevokeOwnerIP overrides even active `who` session!
	g.RevokeOwnerIP("203.0.113.77")
	if g.IsOwnerIP("203.0.113.77") {
		t.Fatal("revoked IP must NOT be protected by IsOwnerIP even while active in `who`")
	}
	if err := g.CheckAction("block_ip", "203.0.113.77", nil); err != nil {
		t.Fatalf("expected block_ip on revoked IP to succeed, got %v", err)
	}
	// Replaying the stolen key login during the 24h revoke window must NOT re-whitelist it.
	if _, matched, _ := g.ProcessSSHLogLine(line); matched || g.IsOwnerIP("203.0.113.77") {
		t.Fatal("revoked IP must NOT be re-whitelisted by ProcessSSHLogLine during 24h revoke window")
	}

	// Loopback and link-local MUST NEVER be revocable.
	for _, lo := range []string{"127.0.0.1", "::1", "fe80::1"} {
		g.RevokeOwnerIP(lo)
		if !g.IsOwnerIP(lo) {
			t.Fatalf("loopback/link-local %s must remain protected after RevokeOwnerIP", lo)
		}
	}

	// 3. Verify 4h TTL on ownerKeyLoginIPs.
	g2 := NewGuard(cfg)
	g2.SetNowFunc(func() time.Time { return curNow })
	g2.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g2.SetTailscaleActiveFunc(func() bool { return false })
	g2.mu.Lock()
	g2.whoOutputFn = func() (string, error) {
		return "owner pts/0 2026-12-24 12:00 (203.0.113.88)\n", nil
	}
	g2.mu.Unlock()
	line2 := "Dec 24 12:00:01 host sshd[101]: Accepted publickey for owner from 203.0.113.88 port 50001 ssh2: ED25519 SHA256:OwnerKeyABC"
	g2.ProcessSSHLogLine(line2)
	curNow = baseNow.Add(3*time.Hour + 50*time.Minute)
	if !g2.IsOwnerIP("203.0.113.88") {
		t.Fatal("expected ownerKeyLoginIPs still valid at 3h50m (< 4h TTL)")
	}
	curNow = baseNow.Add(4*time.Hour + 5*time.Minute)
	if g2.IsOwnerIP("203.0.113.88") {
		t.Fatal("expected ownerKeyLoginIPs expired after 4h TTL")
	}

	// 4. Empty owner_ssh_fingerprints must NOT blindly trust unprivileged SSH users in `who`,
	//    while still protecting root interactive TTY and explicit owner CIDRs.
	gNoFP := NewGuard(config.DefaultConfig())
	gNoFP.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	gNoFP.SetTailscaleActiveFunc(func() bool { return false })
	gNoFP.AddOwnerCIDRs("198.51.100.0/24")
	gNoFP.mu.Lock()
	gNoFP.whoOutputFn = func() (string, error) {
		return "root     pts/0 2026-12-24 12:00 (203.0.113.10)\n" +
			"attacker pts/1 2026-12-24 12:01 (203.0.113.99)\n", nil
	}
	gNoFP.mu.Unlock()

	if gNoFP.IsOwnerIP("203.0.113.99") {
		t.Fatal("unprivileged user in `who` must NOT be auto-whitelisted when owner_ssh_fingerprints is empty")
	}
	if !gNoFP.IsOwnerIP("203.0.113.10") {
		t.Fatal("root interactive TTY in `who` should remain protected when owner_ssh_fingerprints is empty")
	}
	if !gNoFP.IsOwnerIP("198.51.100.42") {
		t.Fatal("explicit owner CIDR 198.51.100.0/24 must be protected")
	}
}

func TestGuardProtectedPortsMultiSSHAndConfDropIns(t *testing.T) {
	// Parse multiple Port directives across main sshd_config + sshd_config.d/*.conf.
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "sshd_config.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "10-custom.conf"), []byte("# comment\nPort 2222 # primary\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainConf := filepath.Join(tmp, "sshd_config")
	if err := os.WriteFile(mainConf, []byte("Port 22\nPort 22022\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ports := ParseSSHPortsFromFiles(mainConf, confDir)
	if len(ports) != 3 || ports[0] != 2222 || ports[1] != 22 || ports[2] != 22022 {
		t.Fatalf("ParseSSHPortsFromFiles = %v, want [2222 22 22022]", ports)
	}

	cfg := config.DefaultConfig()
	cfg.Hub.Listen = "0.0.0.0:8443"
	cfg.Web.Listen = "127.0.0.1:9090"
	cfg.Database.Port = 5433
	g := NewGuard(cfg)
	g.AddProtectedPorts(6443)

	for _, p := range []int{22, 51820, 41641, 8443, 9090, 5432, 5433, 6443} {
		if err := g.CheckAction("firewall_action", strconv.Itoa(p), map[string]any{"op": "close_port", "port": p}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout closing protected port %d, got %v", p, err)
		}
	}
	if err := g.CheckAction("firewall_action", "8080", map[string]any{"op": "close_port", "port": 8080}); err != nil {
		t.Fatalf("expected non-protected port 8080 allowed, got %v", err)
	}
}

func TestGuardNetworkParseSSHPortsDSNPortAndDockerFailClosed(t *testing.T) {
	// 1. ParseSSHPorts handles Port, ListenAddress host:port, and [ipv6]:port.
	sshdCfg := `
# Commented Port 9999
Port 2200
Port=2201
ListenAddress 0.0.0.0:2222
ListenAddress [::]:2223
ListenAddress [2001:db8::1]:2224
ListenAddress=10.0.0.5:2225
ListenAddress 0.0.0.0
ListenAddress ::
ListenAddress 2001:db8::2
`
	gotPorts := ParseSSHPorts(sshdCfg)
	wantPorts := map[int]bool{2200: true, 2201: true, 2222: true, 2223: true, 2224: true, 2225: true}
	if len(gotPorts) != len(wantPorts) {
		t.Fatalf("ParseSSHPorts = %v, want %v", gotPorts, wantPorts)
	}
	for _, p := range gotPorts {
		if !wantPorts[p] {
			t.Fatalf("unexpected SSH port %d in %v", p, gotPorts)
		}
	}

	// 2. parseDSNPort handles URL, URL query, and libpq key=value port=...
	dsnCases := []struct {
		dsn  string
		want int
	}{
		{"postgres://vigil:secret@127.0.0.1:5433/vigil", 5433},
		{"postgres://vigil:secret@127.0.0.1/vigil?port=5434", 5434},
		{"host=127.0.0.1 port=5435 user=vigil dbname=vigil sslmode=disable", 5435},
		{"password='my port=9999 pass' port='5436' host=localhost", 5436},
		{`host=localhost port="5437" dbname=vigil`, 5437},
		{"host=localhost dbname=vigil", 0},
	}
	for _, tc := range dsnCases {
		if got := parseDSNPort(tc.dsn); got != tc.want {
			t.Fatalf("parseDSNPort(%q) = %d, want %d", tc.dsn, got, tc.want)
		}
	}

	// 3. IsProtectedDockerTarget catches 1-5 char hex prefixes of selfCID, and checkDockerTarget fails closed on inspect errors!
	selfCID := "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff"
	for _, shortHex := range []string{"a", "a1", "a1b", "a1b2", "a1b2c"} {
		if !IsHexContainerID(shortHex) {
			t.Fatalf("IsHexContainerID(%q) = false, want true", shortHex)
		}
		if !IsProtectedDockerTarget(shortHex, selfCID) {
			t.Fatalf("IsProtectedDockerTarget(%q, selfCID) = false, want true", shortHex)
		}
	}

	g := NewGuard(config.DefaultConfig())
	g.SetSelfCgroupFunc(func() string { return "" })
	g.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		return "", "", "", errors.New("docker daemon timeout")
	})
	for _, target := range []string{"f3", "dead", "alias-for-vigil", "ordinary-name"} {
		if err := g.CheckAction("docker_action", target, map[string]any{"op": "stop", "container": target}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected fail-closed ErrAntiLockout on docker inspect error for %q, got %v", target, err)
		}
	}
}

func TestR10GuardZonedIPv6LinkLocalProtected(t *testing.T) {
	g := NewGuard(config.DefaultConfig())

	for _, ip := range []string{"fe80::1%eth0", "fe80::abcd:1234%ens3", "fe80::1"} {
		if !g.IsOwnerIP(ip) {
			t.Errorf("IsOwnerIP(%q) = false, want true (link-local anti-lockout)", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); !errors.Is(err, ErrAntiLockout) {
			t.Errorf("CheckAction(block_ip, %q) = %v, want ErrAntiLockout", ip, err)
		}
	}
}

func TestGuardTailscaleWhitelistRequiresActiveInterface(t *testing.T) {
	mustIPNet := func(cidr string) *net.IPNet {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}

	// Verify hasTailscaleCGNATAddr helper directly.
	if !hasTailscaleCGNATAddr([]net.Addr{mustIPNet("100.80.12.34/32")}) {
		t.Fatal("expected 100.80.12.34/32 to satisfy hasTailscaleCGNATAddr")
	}
	if hasTailscaleCGNATAddr([]net.Addr{mustIPNet("10.0.0.1/24"), mustIPNet("192.168.1.5/24"), mustIPNet("fd7a:115c:a1e0::1/128")}) {
		t.Fatal("expected non-100.64.0.0/10 addresses not to satisfy hasTailscaleCGNATAddr")
	}

	g := NewGuard(config.DefaultConfig())
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })

	// Tailscale inactive -> 100.64.0.0/10 MUST NOT be whitelisted and banning is allowed.
	g.SetTailscaleActiveFunc(func() bool { return false })
	for _, ip := range []string{"100.64.0.10", "100.100.100.100", "100.127.255.254"} {
		if g.IsOwnerIP(ip) {
			t.Fatalf("expected %s NOT to be whitelisted when tailscale interface is inactive", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); err != nil {
			t.Fatalf("expected block_ip(%s) allowed when tailscale is inactive, got %v", ip, err)
		}
	}

	// Tailscale active -> 100.64.0.0/10 IS protected against anti-lockout bans.
	g.SetTailscaleActiveFunc(func() bool { return true })
	for _, ip := range []string{"100.64.0.10", "100.100.100.100"} {
		if !g.IsOwnerIP(ip) {
			t.Fatalf("expected %s to be whitelisted when tailscale interface is active", ip)
		}
		if err := g.CheckAction("block_ip", ip, nil); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected ErrAntiLockout for %s when tailscale is active, got %v", ip, err)
		}
	}
}

func TestNormalizeBlockTarget(t *testing.T) {
	cases := []struct {
		raw       string
		wantCanon string
		wantCIDR  bool
		wantV6    bool
		wantOK    bool
	}{
		{"203.0.113.42", "203.0.113.42", false, false, true},
		{" [2001:0db8:0001::0005] ", "2001:db8:1::5", false, true, true},
		{"2001:db8:abcd:1234::99/64", "2001:db8:abcd:1234::/64", true, true, true},
		{"[2001:db8:abcd:1234:ffff::1]/64", "2001:db8:abcd:1234::/64", true, true, true},
		{"::ffff:198.51.100.7", "198.51.100.7", false, false, true},
		// Disallowed CIDRs & invalid inputs
		{"0.0.0.0/0", "", false, false, false},
		{"::/0", "", false, false, false},
		{"2001:db8::/32", "", false, false, false},
		{"2001:db8:abcd::/48", "", false, false, false},
		{"2001:db8:abcd:1::1/128", "", false, false, false},
		{"198.51.100.0/24", "", false, false, false},
		{"198.51.100.1/32", "", false, false, false},
		{"not-an-ip", "", false, false, false},
		{"", "", false, false, false},
	}

	for _, tc := range cases {
		canon, isCIDR, isV6, ok := NormalizeBlockTarget(tc.raw)
		if canon != tc.wantCanon || isCIDR != tc.wantCIDR || isV6 != tc.wantV6 || ok != tc.wantOK {
			t.Errorf("NormalizeBlockTarget(%q) = (%q, cidr=%v, v6=%v, ok=%v), want (%q, cidr=%v, v6=%v, ok=%v)",
				tc.raw, canon, isCIDR, isV6, ok, tc.wantCanon, tc.wantCIDR, tc.wantV6, tc.wantOK)
		}
	}
}

func TestGuardIsOwnerIPWithIPv6CIDR(t *testing.T) {
	newCleanGuard := func() *Guard {
		cfg := config.DefaultConfig()
		g := NewGuard(cfg)
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		return g
	}

	t.Run("overlaps reserved, owner IP, owner CIDR, active SSH, or WireGuard", func(t *testing.T) {
		g := newCleanGuard()
		// Loopback / link-local / ULA /0 overlaps:
		for _, reservedCIDR := range []string{"::/64", "fe80::/64", "fc00::/64", "fd12:3456:789a::/64"} {
			if !g.IsOwnerIP(reservedCIDR) {
				t.Errorf("IsOwnerIP(%q) = false, want true (reserved overlap)", reservedCIDR)
			}
		}

		// Explicit owner IP inside a public /64:
		g.WhitelistOwnerIP("2001:db8:cafe:1::42", time.Hour, "owner test")
		if !g.IsOwnerIP("2001:db8:cafe:1::/64") {
			t.Fatal("expected IsOwnerIP to protect /64 containing whitelisted owner IP")
		}
		// Revoking the owner IP removes /64 overlap unless another protection exists:
		g.RevokeOwnerIP("2001:db8:cafe:1::42")
		if g.IsOwnerIP("2001:db8:cafe:1::/64") {
			t.Fatal("expected revoked owner IP /64 to no longer match IsOwnerIP")
		}

		// Owner CIDR (configured /48 overlapping /64, or /80 inside /64):
		g.AddOwnerCIDRs("2001:db8:beef::/48", "2001:db8:feed:2:abcd::/80")
		if !g.IsOwnerIP("2001:db8:beef:99::/64") {
			t.Fatal("expected /64 inside owner /48 to be protected")
		}
		if !g.IsOwnerIP("2001:db8:feed:2::/64") {
			t.Fatal("expected /64 overlapping owner /80 to be protected")
		}

		// Active SSH IP inside /64:
		g.SetActiveSSHIPsFunc(func() []string { return []string{"2001:db8:aa11:2233::dead:beef"} })
		if !g.IsOwnerIP("2001:db8:aa11:2233::/64") {
			t.Fatal("expected /64 overlapping active SSH session IP to be protected")
		}

		// WireGuard subnet overlapping /64:
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("2001:db8:9988:7766::/64")}
		})
		if !g.IsOwnerIP("2001:db8:9988:7766::/64") {
			t.Fatal("expected /64 overlapping WireGuard subnet to be protected")
		}

		// Unrelated public /64 remains blockable, AND CheckAction allows it while blocking protected /64:
		if g.IsOwnerIP("2001:db8:d00d:1::/64") {
			t.Fatal("expected unrelated public /64 to return false")
		}
		if err := g.CheckAction("firewall_action", "2001:db8:d00d:1::/64", map[string]any{"op": "block_ip"}); err != nil {
			t.Fatalf("expected CheckAction to allow public IPv6 /64, got %v", err)
		}
		if err := g.CheckAction("firewall_action", "2001:db8:aa11:2233::/64", map[string]any{"op": "block_ip"}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected CheckAction on owner-overlapping /64 to fail with ErrAntiLockout, got %v", err)
		}
	})
}

func TestGuardInfraIPsNeverBypassedByRevokeOwnerIP(t *testing.T) {
	cfg := config.DefaultConfig()
	g := NewGuard(cfg)
	g.SetActiveSSHIPsFunc(func() []string { return []string{"198.51.100.77"} })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24")}
	})
	g.SetTailscaleActiveFunc(func() bool { return true })
	g.AddOwnerCIDRs("198.51.100.0/24")
	g.AddProtectedInfraIPs("203.0.113.200", "203.0.113.201:8443", "[2001:db8:cafe::10]:443")
	g.AddProtectedInfraHostURLs(context.Background(), "https://203.0.113.202:9090/ws")

	// Static owner CIDR, Tailscale, WireGuard, and infra IPs MUST remain protected even if RevokeOwnerIP is called.
	for _, protected := range []string{
		"198.51.100.50",
		"198.51.100.77",
		"100.64.0.12",
		"10.66.0.5",
		"203.0.113.200",
		"203.0.113.201",
		"2001:db8:cafe::10",
		"203.0.113.202",
	} {
		g.RevokeOwnerIP(protected)
		if !g.IsStaticOwnerOrInfraIP(protected) {
			t.Fatalf("IsStaticOwnerOrInfraIP(%q) = false, want true", protected)
		}
		if !g.IsOwnerIP(protected) {
			t.Fatalf("IsOwnerIP(%q) = false after RevokeOwnerIP, want true", protected)
		}
		if err := g.CheckAction("crowdsec_ban", protected, nil); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("CheckAction(crowdsec_ban, %q) = %v, want ErrAntiLockout", protected, err)
		}
	}

	// Dynamic whitelisted owner IP (outside static CIDRs) IS still revocable via "Not Me! Ban IP".
	g.WhitelistOwnerIP("203.0.113.99", time.Hour, "stolen key test")
	if !g.IsOwnerIP("203.0.113.99") {
		t.Fatal("expected dynamic owner IP 203.0.113.99 protected before revoke")
	}
	g.RevokeOwnerIP("203.0.113.99")
	if g.IsOwnerIP("203.0.113.99") {
		t.Fatal("expected dynamic owner IP 203.0.113.99 revoked after RevokeOwnerIP")
	}
}

func encodeTestProcIPv4Port(ipStr string, port uint16) string {
	addr := netip.MustParseAddr(ipStr).As4()
	v := binary.NativeEndian.Uint32(addr[:])
	return fmt.Sprintf("%08X:%04X", v, port)
}

func TestOwnerVerifiedSession12hTTLPreserves4hKeyLoginAndRevoke(t *testing.T) {
	procRoot := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string) {
		d := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "status"), []byte(fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t0\t0\t0\t0\n", comm, ppid)), 0o644)
		_ = os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644)
		if exeTarget != "" {
			_ = os.Symlink(exeTarget, filepath.Join(d, "exe"))
		}
	}
	mkProc(7000, 1, "sshd", "/usr/sbin/sshd")
	_ = os.Symlink("socket:[70001]", filepath.Join(procRoot, "7000", "fd", "3"))
	mkProc(7001, 7000, "vim", "/usr/bin/vim")
	_ = os.MkdirAll(filepath.Join(procRoot, "net"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "net", "tcp"), []byte(
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: "+encodeTestProcIPv4Port("10.0.0.1", 22)+" "+encodeTestProcIPv4Port("203.0.113.55", 50001)+" 01 00000000:00000000 00:00000000 00000000     0        0 70001 1 0000000000000000\n",
	), 0o644)

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:TestOwnerKey12h"}
	g := NewGuard(cfg)
	g.SetProcRoot(procRoot)
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	g.SetTailscaleActiveFunc(func() bool { return false })
	g.nowFn = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	line := "Dec 27 08:00:00 host sshd[7000]: Accepted publickey for vigil from 203.0.113.55 port 50001 ssh2: ED25519 SHA256:TestOwnerKey12h"
	ip, matched, _ := g.ProcessSSHLogLine(line)
	if !matched || ip != "203.0.113.55" {
		t.Fatalf("ProcessSSHLogLine = (%q, %v), want 203.0.113.55/true", ip, matched)
	}

	// At +5h: dynamic 2h IsOwnerIP & 4h ownerKeyLoginIPs expired, but 12h IsVerifiedOwnerSSHProcess stays true!
	clockMu.Lock()
	now = now.Add(5 * time.Hour)
	clockMu.Unlock()
	if g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected IsOwnerIP expired after 5h without active `who` session")
	}
	if !g.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("expected IsVerifiedOwnerSSHProcess to remain true at +5h (within 12h TTL)")
	}

	// RevokeOwnerIP immediately revokes BOTH IsOwnerIP and 12h IsVerifiedOwnerSSHProcess!
	g.RevokeOwnerIP("203.0.113.55")
	if g.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("expected RevokeOwnerIP to revoke verified SSH session immediately")
	}

	// H3 regression: loopback, protectedInfraIPs, Tailscale, WireGuard, and generic activeSSHIPsFn
	// MUST NEVER satisfy IsVerifiedOwnerSSHProcess (blocking loopback SSH bounce & sibling-node bypass).
	g.AddProtectedInfraIPs("198.51.100.200")
	wgSubnet := netip.MustParsePrefix("10.8.0.0/24")
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return []netip.Prefix{wgSubnet} })
	g.SetTailscaleActiveFunc(func() bool { return true })
	g.SetActiveSSHIPsFunc(func() []string { return []string{"192.0.2.88"} })

	for idx, tc := range []struct {
		name string
		ip   string
		v6   bool
	}{
		{"loopback_v4", "127.0.0.1", false},
		{"protected_infra", "198.51.100.200", false},
		{"tailscale_cgnat", "100.64.5.6", false},
		{"wireguard_subnet", "10.8.0.5", false},
		{"generic_active_who_session", "192.0.2.88", false},
	} {
		sshdPID := 7100 + idx*10
		childPID := sshdPID + 1
		inode := 71000 + idx
		mkProc(sshdPID, 1, "sshd", "/usr/sbin/sshd")
		_ = os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(procRoot, strconv.Itoa(sshdPID), "fd", "3"))
		mkProc(childPID, sshdPID, "cat", "/bin/cat")
		tcpLine := "   1: " + encodeTestProcIPv4Port("10.0.0.1", 22) + " " + encodeTestProcIPv4Port(tc.ip, uint16(51000+idx)) + fmt.Sprintf(" 01 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000\n", inode)
		fTCP, fErr := os.OpenFile(filepath.Join(procRoot, "net", "tcp"), os.O_APPEND|os.O_WRONLY, 0o644)
		if fErr != nil {
			t.Fatal(fErr)
		}
		_, _ = fTCP.WriteString(tcpLine)
		_ = fTCP.Close()

		if g.IsVerifiedOwnerSSHProcess(childPID) {
			t.Fatalf("%s (%s) MUST NOT pass IsVerifiedOwnerSSHProcess", tc.name, tc.ip)
		}
		if !g.CanAutoFreeze(childPID, "cat", false) {
			t.Fatalf("%s (%s) MUST NOT gain CanAutoFreeze immunity", tc.name, tc.ip)
		}
	}

	// Broad /24 ownerCIDRs (e.g. shared office/VPN/NAT subnet) MUST NOT pass
	// IsVerifiedOwnerSSHProcess, even without configured key fingerprints.
	gCIDR := NewGuard(config.DefaultConfig())
	gCIDR.SetProcRoot(procRoot)
	gCIDR.AddOwnerCIDRs("203.0.113.0/24")
	if gCIDR.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("broad /24 ownerCIDRs MUST NOT satisfy IsVerifiedOwnerSSHProcess")
	}

	// Single-host /32 CIDR passes only when no owner SSH key fingerprints are configured.
	gSingle := NewGuard(config.DefaultConfig())
	gSingle.SetProcRoot(procRoot)
	gSingle.AddOwnerCIDRs("203.0.113.55/32")
	if !gSingle.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("explicit /32 ownerCIDRs without ownerKeyFingerprints should satisfy IsVerifiedOwnerSSHProcess")
	}
	cfgKeysOnly := config.DefaultConfig()
	cfgKeysOnly.Security.OwnerSSHFingerprints = []string{"SHA256:TestOwnerKey12h"}
	gKeyCIDR := NewGuard(cfgKeysOnly)
	gKeyCIDR.SetProcRoot(procRoot)
	gKeyCIDR.AddOwnerCIDRs("203.0.113.55/32")
	if gKeyCIDR.IsVerifiedOwnerSSHProcess(7001) {
		t.Fatal("single-host /32 CIDR without verified key login MUST NOT satisfy IsVerifiedOwnerSSHProcess when owner_ssh_fingerprints is set")
	}
}
