package policy

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/execsafe"
)

var (
	tailscalePrefix    = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalV4        = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6        = netip.MustParsePrefix("fe80::/10")
	reservedCIDRGuards = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
	}

	// Anchored immediately after syslog header + sshd[pid]: / sshd-session[pid]: and end-anchored
	// so attacker-controlled usernames cannot inject a fake "Accepted publickey" line.
	reSSHAcceptedKey = regexp.MustCompile(`^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+)?sshd(?:-session)?\[\d+\]:\s+Accepted\s+publickey\s+for\s+([^\s:]+)\s+from\s+([0-9a-fA-F.:]+)\s+port\s+\d+\s+ssh\d?:\s+[^\s:]+\s+(SHA256:[A-Za-z0-9+/=]+)\s*$`)

	// Hex container ID matcher (1-64 hex characters; Docker accepts prefixes as short as 1 char).
	reHexContainerID = regexp.MustCompile(`^[0-9a-fA-F]{1,64}$`)

	// Extract 64-hex container IDs from /proc/self/cgroup or /proc/self/mountinfo.
	reCgroupContainerID = regexp.MustCompile(`(?:docker[-/]|docker/containers/|containerd[-/]|cri-containerd-|libpod[-/]|kubepods[^/\s]*/[^/\s]*/)([0-9a-fA-F]{64})(?:[^0-9a-fA-F]|$)`)

	// Well-known CDN / reverse-proxy edge CIDR ranges (Cloudflare, Fastly, AWS CloudFront)
	// that must never be host-firewall-blocked by automated containment.
	knownCDNPrefixes = []netip.Prefix{
		// Cloudflare IPv4
		netip.MustParsePrefix("173.245.48.0/20"),
		netip.MustParsePrefix("103.21.244.0/22"),
		netip.MustParsePrefix("103.22.200.0/22"),
		netip.MustParsePrefix("103.31.4.0/22"),
		netip.MustParsePrefix("141.101.64.0/18"),
		netip.MustParsePrefix("108.162.192.0/18"),
		netip.MustParsePrefix("190.93.240.0/20"),
		netip.MustParsePrefix("188.114.96.0/20"),
		netip.MustParsePrefix("197.234.240.0/22"),
		netip.MustParsePrefix("198.41.128.0/17"),
		netip.MustParsePrefix("162.158.0.0/15"),
		netip.MustParsePrefix("104.16.0.0/13"),
		netip.MustParsePrefix("104.24.0.0/14"),
		netip.MustParsePrefix("172.64.0.0/13"),
		netip.MustParsePrefix("131.0.72.0/22"),
		// Cloudflare IPv6
		netip.MustParsePrefix("2400:cb00::/32"),
		netip.MustParsePrefix("2606:4700::/32"),
		netip.MustParsePrefix("2803:f800::/32"),
		netip.MustParsePrefix("2405:b500::/32"),
		netip.MustParsePrefix("2405:8100::/32"),
		netip.MustParsePrefix("2a06:98c0::/29"),
		netip.MustParsePrefix("2c0f:f248::/32"),
		// Fastly IPv4
		netip.MustParsePrefix("23.235.32.0/20"),
		netip.MustParsePrefix("43.249.72.0/22"),
		netip.MustParsePrefix("103.244.50.0/24"),
		netip.MustParsePrefix("103.245.222.0/23"),
		netip.MustParsePrefix("103.245.224.0/24"),
		netip.MustParsePrefix("104.156.80.0/20"),
		netip.MustParsePrefix("140.248.64.0/18"),
		netip.MustParsePrefix("140.248.128.0/17"),
		netip.MustParsePrefix("146.75.0.0/17"),
		netip.MustParsePrefix("151.101.0.0/16"),
		netip.MustParsePrefix("157.52.64.0/18"),
		netip.MustParsePrefix("167.82.0.0/17"),
		netip.MustParsePrefix("167.82.128.0/20"),
		netip.MustParsePrefix("167.82.160.0/20"),
		netip.MustParsePrefix("167.82.224.0/20"),
		netip.MustParsePrefix("172.111.64.0/18"),
		netip.MustParsePrefix("185.31.16.0/22"),
		netip.MustParsePrefix("199.27.72.0/21"),
		netip.MustParsePrefix("199.232.0.0/16"),
		// Fastly IPv6
		netip.MustParsePrefix("2a04:4e40::/32"),
		netip.MustParsePrefix("2a04:4e42::/32"),
		// AWS CloudFront IPv4
		netip.MustParsePrefix("13.32.0.0/15"),
		netip.MustParsePrefix("13.35.0.0/16"),
		netip.MustParsePrefix("13.224.0.0/14"),
		netip.MustParsePrefix("13.249.0.0/16"),
		netip.MustParsePrefix("18.64.0.0/14"),
		netip.MustParsePrefix("18.154.0.0/15"),
		netip.MustParsePrefix("18.160.0.0/15"),
		netip.MustParsePrefix("18.164.0.0/15"),
		netip.MustParsePrefix("18.172.0.0/15"),
		netip.MustParsePrefix("18.238.0.0/15"),
		netip.MustParsePrefix("18.244.0.0/15"),
		netip.MustParsePrefix("52.84.0.0/15"),
		netip.MustParsePrefix("54.182.0.0/16"),
		netip.MustParsePrefix("54.192.0.0/16"),
		netip.MustParsePrefix("54.230.0.0/16"),
		netip.MustParsePrefix("54.239.128.0/18"),
		netip.MustParsePrefix("64.252.64.0/18"),
		netip.MustParsePrefix("64.252.128.0/18"),
		netip.MustParsePrefix("65.8.0.0/16"),
		netip.MustParsePrefix("65.9.0.0/17"),
		netip.MustParsePrefix("70.132.0.0/18"),
		netip.MustParsePrefix("99.84.0.0/16"),
		netip.MustParsePrefix("99.86.0.0/16"),
		netip.MustParsePrefix("108.138.0.0/15"),
		netip.MustParsePrefix("108.156.0.0/14"),
		netip.MustParsePrefix("116.129.226.0/24"),
		netip.MustParsePrefix("130.176.0.0/16"),
		netip.MustParsePrefix("143.204.0.0/16"),
		netip.MustParsePrefix("144.220.0.0/16"),
		netip.MustParsePrefix("204.246.164.0/22"),
		netip.MustParsePrefix("204.246.168.0/22"),
		netip.MustParsePrefix("204.246.174.0/23"),
		netip.MustParsePrefix("204.246.176.0/20"),
		netip.MustParsePrefix("205.251.192.0/19"),
		netip.MustParsePrefix("205.251.249.0/24"),
		netip.MustParsePrefix("205.251.250.0/23"),
		netip.MustParsePrefix("205.251.252.0/23"),
		netip.MustParsePrefix("205.251.254.0/24"),
		netip.MustParsePrefix("216.137.32.0/19"),
		// AWS CloudFront IPv6
		netip.MustParsePrefix("2600:9000::/28"),
	}
)

const (
	ownerKeyLoginTTL        = 4 * time.Hour
	ownerVerifiedSessionTTL = 12 * time.Hour
	revokedOwnerIPTTL       = 24 * time.Hour

	defaultWireGuardPort = 51820
	defaultTailscalePort = 41641
	defaultPostgresPort  = 5432
)

type whitelistEntry struct {
	expiresAt time.Time
	reason    string
}

// AddOwnerCIDRs registers explicit owner CIDR prefixes (or single IPs) protected against bans.
func (g *Guard) AddOwnerCIDRs(cidrs ...string) {
	var parsed []netip.Prefix
	for _, raw := range cidrs {
		s := strings.Trim(strings.TrimSpace(raw), "[]")
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			parsed = append(parsed, pfx.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			u := addr.Unmap().WithZone("")
			parsed = append(parsed, netip.PrefixFrom(u, u.BitLen()))
		}
	}
	if len(parsed) == 0 {
		return
	}
	g.mu.Lock()
	g.ownerCIDRs = append(g.ownerCIDRs, parsed...)
	g.mu.Unlock()
}

// AddProtectedPorts registers additional TCP/UDP ports that close_port must never block.
func (g *Guard) AddProtectedPorts(ports ...int) {
	g.mu.Lock()
	if g.protectedPorts == nil {
		g.protectedPorts = make(map[int]string)
	}
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			if _, exists := g.protectedPorts[p]; !exists {
				g.protectedPorts[p] = "protected"
			}
		}
	}
	g.mu.Unlock()
}

// IsProtectedPort reports whether port is protected from firewall close_port actions.
func (g *Guard) IsProtectedPort(port int) (bool, string) {
	if port <= 0 || port > 65535 {
		return false, ""
	}
	if port == 22 {
		return true, "SSH"
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if port == g.sshPort {
		return true, "SSH"
	}
	for _, sp := range g.sshPorts {
		if port == sp {
			return true, "SSH"
		}
	}
	if reason, ok := g.protectedPorts[port]; ok {
		return true, reason
	}
	return false, ""
}

// SetSSHPort overrides the detected SSH port.
func (g *Guard) SetSSHPort(port int) {
	g.mu.Lock()
	if port > 0 && port <= 65535 {
		g.sshPort = port
		if g.protectedPorts == nil {
			g.protectedPorts = make(map[int]string)
		}
		g.protectedPorts[port] = "SSH"
		found := false
		for _, p := range g.sshPorts {
			if p == port {
				found = true
				break
			}
		}
		if !found {
			g.sshPorts = append(g.sshPorts, port)
		}
	}
	g.mu.Unlock()
}

// SSHPort returns the active SSH daemon port (dynamically parsed via sshd -T with fallback 22).
func (g *Guard) SSHPort() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.sshPort <= 0 {
		return 22
	}
	return g.sshPort
}

// SSHPorts returns all configured SSH daemon ports (defaulting to [22]).
func (g *Guard) SSHPorts() []int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if len(g.sshPorts) == 0 {
		if g.sshPort > 0 {
			return []int{g.sshPort}
		}
		return []int{22}
	}
	out := make([]int, len(g.sshPorts))
	copy(out, g.sshPorts)
	return out
}

// ParseSSHPorts extracts all valid Port and ListenAddress host:port / [ipv6]:port
// directives from `sshd -T` or sshd_config text.
func ParseSSHPorts(output string) []int {
	var ports []int
	seen := make(map[int]struct{})
	addPort := func(p int) {
		if p > 0 && p <= 65535 {
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				ports = append(ports, p)
			}
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		// sshd_config permits whitespace or '=' between directive keyword and value.
		var key, val string
		if fields := strings.Fields(line); len(fields) >= 2 && !strings.Contains(fields[0], "=") {
			key, val = fields[0], fields[1]
		} else if k, v, ok := strings.Cut(line, "="); ok {
			key = strings.TrimSpace(k)
			if vf := strings.Fields(v); len(vf) > 0 {
				val = vf[0]
			}
		} else {
			continue
		}
		switch {
		case strings.EqualFold(key, "port"):
			if p, err := strconv.Atoi(val); err == nil {
				addPort(p)
			}
		case strings.EqualFold(key, "listenaddress"):
			if _, portStr, err := net.SplitHostPort(val); err == nil {
				if p, pErr := strconv.Atoi(strings.TrimSpace(portStr)); pErr == nil {
					addPort(p)
				}
			}
		}
	}
	return ports
}

// ParseSSHPort extracts the first port number from `sshd -T` output, defaulting to 22.
func ParseSSHPort(output string) int {
	if ports := ParseSSHPorts(output); len(ports) > 0 {
		return ports[0]
	}
	return 22
}

// ParseSSHPortsFromFiles parses all Port directives from mainConfigPath and drop-in *.conf
// files under confDir (e.g. /etc/ssh/sshd_config and /etc/ssh/sshd_config.d).
func ParseSSHPortsFromFiles(mainConfigPath, confDir string) []int {
	var ports []int
	seen := make(map[int]struct{})
	add := func(list []int) {
		for _, p := range list {
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				ports = append(ports, p)
			}
		}
	}

	if confDir != "" {
		if entries, err := os.ReadDir(confDir); err == nil {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, name := range names {
				if data, rErr := os.ReadFile(filepath.Join(confDir, name)); rErr == nil {
					add(ParseSSHPorts(string(data)))
				}
			}
		}
	}
	if mainConfigPath != "" {
		if data, err := os.ReadFile(mainConfigPath); err == nil {
			add(ParseSSHPorts(string(data)))
		}
	}
	return ports
}

func detectSSHPorts() []int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if cmd, err := execsafe.CommandContext(ctx, []string{"sshd"}, "sshd", "-T"); err == nil {
		if out, err := cmd.Output(); err == nil {
			if ports := ParseSSHPorts(string(out)); len(ports) > 0 {
				return ports
			}
		}
	}
	// Fallback: parse /etc/ssh/sshd_config.d/*.conf and /etc/ssh/sshd_config directly.
	if ports := ParseSSHPortsFromFiles("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"); len(ports) > 0 {
		return ports
	}
	return []int{22}
}

func parseListenPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

func parseDSNPort(dsn string) int {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return 0
	}
	if strings.Contains(dsn, "://") {
		if u, err := url.Parse(dsn); err == nil {
			if portStr := strings.TrimSpace(u.Port()); portStr != "" {
				if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
					return p
				}
			}
			if qp := strings.TrimSpace(u.Query().Get("port")); qp != "" {
				if p, pErr := strconv.Atoi(qp); pErr == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	return parseLibpqDSNPort(dsn)
}

// parseLibpqDSNPort parses key=value libpq connection strings (respecting single/double
// quoted values and backslash escapes) and returns the first valid port= value.
func parseLibpqDSNPort(dsn string) int {
	i := 0
	n := len(dsn)
	for i < n {
		for i < n && (dsn[i] == ' ' || dsn[i] == '\t' || dsn[i] == '\n' || dsn[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && dsn[i] != '=' && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\n' && dsn[i] != '\r' {
			i++
		}
		key := strings.TrimSpace(dsn[kStart:i])
		for i < n && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		if i >= n || dsn[i] != '=' {
			for i < n && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\n' && dsn[i] != '\r' {
				i++
			}
			continue
		}
		i++ // skip '='
		for i < n && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		var val strings.Builder
		if i < n && (dsn[i] == '\'' || dsn[i] == '"') {
			q := dsn[i]
			i++
			for i < n {
				if dsn[i] == '\\' && i+1 < n {
					val.WriteByte(dsn[i+1])
					i += 2
					continue
				}
				if dsn[i] == q {
					i++
					break
				}
				val.WriteByte(dsn[i])
				i++
			}
		} else {
			for i < n && dsn[i] != ' ' && dsn[i] != '\t' && dsn[i] != '\n' && dsn[i] != '\r' {
				if dsn[i] == '\\' && i+1 < n {
					val.WriteByte(dsn[i+1])
					i += 2
					continue
				}
				val.WriteByte(dsn[i])
				i++
			}
		}
		if strings.EqualFold(key, "port") {
			if p, err := strconv.Atoi(strings.TrimSpace(val.String())); err == nil && p > 0 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}

func normalizeSSHFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	if fp == "" {
		return ""
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		if strings.HasPrefix(strings.ToUpper(fp), "SHA256:") {
			return "SHA256:" + fp[7:]
		}
		return fp
	}
	return fp
}

// WhitelistOwnerIP adds an IP to the dynamic owner whitelist for ttl (defaults to 2h if <= 0).
func (g *Guard) WhitelistOwnerIP(ip string, ttl time.Duration, reason string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	norm := addr.Unmap().WithZone("").String()

	g.mu.Lock()
	now := g.nowFn()
	delete(g.revokedOwnerIPs, norm)
	g.ownerIPs[norm] = whitelistEntry{
		expiresAt: now.Add(ttl),
		reason:    reason,
	}
	sessTTL := ownerVerifiedSessionTTL
	if ttl > sessTTL {
		sessTTL = ttl
	}
	if g.ownerSessionIPs == nil {
		g.ownerSessionIPs = make(map[string]time.Time)
	}
	g.ownerSessionIPs[norm] = now.Add(sessTTL)
	if _, seen := g.ownerSeenEver[norm]; !seen {
		g.ownerSeenEver[norm] = now
	}
	g.mu.Unlock()
}

// RevokeOwnerIP removes ip from dynamic owner whitelists (ownerIPs and ownerKeyLoginIPs)
// and records a 24h revoke override taking precedence over activeSSHIPsFn (while never
// revoking loopback or link-local anti-lockout protections). Used by Telegram "Not Me! Ban IP".
func (g *Guard) RevokeOwnerIP(ip string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || linkLocalV4.Contains(addr) || linkLocalV6.Contains(addr) {
		return
	}
	norm := addr.String()
	if g.IsStaticOwnerOrInfraIP(norm) {
		return
	}

	g.mu.Lock()
	now := g.nowFn()
	delete(g.ownerIPs, norm)
	delete(g.ownerKeyLoginIPs, norm)
	delete(g.ownerSessionIPs, norm)
	delete(g.ownerSeenEver, norm)
	if g.revokedOwnerIPs == nil {
		g.revokedOwnerIPs = make(map[string]time.Time)
	}
	g.revokedOwnerIPs[norm] = now.Add(revokedOwnerIPTTL)
	g.mu.Unlock()
}

// ProcessSSHLogLine checks an auth/sshd log line for an accepted owner public key.
// If matched, it auto-whitelists the source IP for 2h (and confirms key login for 4h)
// and returns (ip, true, isNewIP). Revoked IPs are never re-whitelisted during their revoke TTL.
func (g *Guard) ProcessSSHLogLine(line string) (ip string, matched bool, isNewIP bool) {
	m := reSSHAcceptedKey.FindStringSubmatch(line)
	if len(m) < 4 {
		return "", false, false
	}
	user, rawIP, fp := m[1], m[2], normalizeSSHFingerprint(m[3])

	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.ownerFPs) == 0 {
		return "", false, false
	}
	if _, ok := g.ownerFPs[fp]; !ok {
		return "", false, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", false, false
	}
	norm := addr.Unmap().WithZone("").String()
	now := g.nowFn()
	if revExp, revoked := g.revokedOwnerIPs[norm]; revoked && now.Before(revExp) {
		return "", false, false
	}
	_, seen := g.ownerSeenEver[norm]
	isNewIP = !seen
	g.ownerSeenEver[norm] = now
	g.ownerKeyLoginIPs[norm] = now.Add(ownerKeyLoginTTL)
	if g.ownerSessionIPs == nil {
		g.ownerSessionIPs = make(map[string]time.Time)
	}
	g.ownerSessionIPs[norm] = now.Add(ownerVerifiedSessionTTL)
	g.ownerIPs[norm] = whitelistEntry{
		expiresAt: now.Add(2 * time.Hour),
		reason:    fmt.Sprintf("owner ssh key %s user=%s", fp, user),
	}
	return norm, true, isNewIP
}

func stripBracketsAddrOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		host := strings.Trim(strings.TrimSpace(s[:idx]), "[]")
		return host + "/" + strings.TrimSpace(s[idx+1:])
	}
	return strings.Trim(s, "[]")
}

// NormalizeBlockTarget validates and canonicalizes a single IPv4/IPv6 address or
// an IPv6 /64 CIDR prefix for firewall/CrowdSec containment. Non-/64 prefixes and IPv4
// CIDRs are rejected to prevent overly broad blocks.
func NormalizeBlockTarget(raw string) (canonical string, isCIDR bool, isV6 bool, ok bool) {
	s := stripBracketsAddrOrCIDR(raw)
	if s == "" {
		return "", false, false, false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap().WithZone("")
		if !addr.IsValid() {
			return "", false, false, false
		}
		return addr.String(), false, addr.Is6(), true
	}
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr := pfx.Addr().Unmap().WithZone("")
		if !addr.Is6() || addr.Is4In6() || pfx.Bits() != 64 {
			return "", false, false, false
		}
		masked := netip.PrefixFrom(addr, 64).Masked()
		return masked.String(), true, true, true
	}
	return "", false, false, false
}

// AddProtectedInfraIPs registers critical control-plane / peer / infrastructure
// IP addresses or CIDR prefixes (Hub, enrolled nodes, Telegram, LLM, Cloud, webhook)
// so automated or panic bans can never lock out the control plane.
func (g *Guard) AddProtectedInfraIPs(ips ...string) {
	if g == nil || len(ips) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.protectedInfraIPs == nil {
		g.protectedInfraIPs = make(map[string]struct{})
	}
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		s = stripBracketsAddrOrCIDR(s)
		if s == "" {
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap().WithZone("")
			if addr.IsValid() {
				g.protectedInfraIPs[addr.String()] = struct{}{}
			}
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			addr := pfx.Addr().Unmap().WithZone("")
			if addr.IsValid() && pfx.Bits() > 0 {
				masked := netip.PrefixFrom(addr, pfx.Bits()).Masked()
				already := false
				for _, existing := range g.protectedInfraPFX {
					if existing == masked {
						already = true
						break
					}
				}
				if !already {
					g.protectedInfraPFX = append(g.protectedInfraPFX, masked)
				}
			}
		}
	}
}

// AddProtectedInfraHostURLs extracts host literals from configured URLs synchronously
// and performs a bounded DNS lookup (<=2s per host) so control-plane API IPs cannot
// be accidentally banned by SSH brute-force auto-ban or confused-deputy callbacks.
func (g *Guard) AddProtectedInfraHostURLs(ctx context.Context, rawURLs ...string) {
	if g == nil || len(rawURLs) == 0 {
		return
	}
	var hostnames []string
	var literalIPs []string
	seenHost := make(map[string]struct{})
	for _, raw := range rawURLs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		host := raw
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil {
				host = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(raw); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), ".")
		if host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			literalIPs = append(literalIPs, host)
			continue
		}
		if _, err := netip.ParsePrefix(host); err == nil {
			literalIPs = append(literalIPs, host)
			continue
		}
		lower := strings.ToLower(host)
		if _, dup := seenHost[lower]; !dup {
			seenHost[lower] = struct{}{}
			hostnames = append(hostnames, host)
		}
	}
	if len(literalIPs) > 0 {
		g.AddProtectedInfraIPs(literalIPs...)
	}
	if len(hostnames) == 0 {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var resolved []string
	for _, h := range hostnames {
		dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(dCtx, h)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipStr := strings.TrimSpace(a.IP.String()); ipStr != "" {
				resolved = append(resolved, ipStr)
			}
		}
	}
	if len(resolved) > 0 {
		g.AddProtectedInfraIPs(resolved...)
	}
}

// IsStaticOwnerOrInfraIP reports whether ip (single address or CIDR prefix) matches
// non-revocable anti-lockout protections: loopback, link-local, configured ownerCIDRs,
// active Tailscale/WireGuard subnets, or registered control-plane infrastructure IPs.
func (g *Guard) IsStaticOwnerOrInfraIP(ip string) bool {
	if g == nil {
		return false
	}
	ip = stripBracketsAddrOrCIDR(ip)
	if ip == "" {
		return false
	}
	if pfx, err := netip.ParsePrefix(ip); err == nil {
		addr := pfx.Addr().Unmap().WithZone("")
		if !addr.IsValid() || pfx.Bits() == 0 {
			return true
		}
		pfx = netip.PrefixFrom(addr, pfx.Bits()).Masked()
		for _, r := range reservedCIDRGuards {
			if r.Overlaps(pfx) {
				return true
			}
		}
		g.mu.RLock()
		cidrs := append([]netip.Prefix(nil), g.ownerCIDRs...)
		infraPFX := append([]netip.Prefix(nil), g.protectedInfraPFX...)
		infraIPs := make([]string, 0, len(g.protectedInfraIPs))
		for k := range g.protectedInfraIPs {
			infraIPs = append(infraIPs, k)
		}
		wgFn := g.wgSubnetsFn
		tsFn := g.tailscaleActiveFn
		g.mu.RUnlock()

		if tailscalePrefix.Overlaps(pfx) && tsFn != nil && tsFn() {
			return true
		}
		for _, oc := range cidrs {
			if oc.Overlaps(pfx) {
				return true
			}
		}
		for _, ipfx := range infraPFX {
			if ipfx.Overlaps(pfx) {
				return true
			}
		}
		for _, s := range infraIPs {
			if ia, aErr := netip.ParseAddr(s); aErr == nil && pfx.Contains(ia.Unmap().WithZone("")) {
				return true
			}
		}
		if wgFn != nil {
			for _, wg := range wgFn() {
				if isAllowedWireGuardPrefix(wg) && wg.Overlaps(pfx) {
					return true
				}
			}
		}
		return false
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || linkLocalV4.Contains(addr) || linkLocalV6.Contains(addr) {
		return true
	}

	norm := addr.String()
	g.mu.RLock()
	cidrs := append([]netip.Prefix(nil), g.ownerCIDRs...)
	infraPFX := append([]netip.Prefix(nil), g.protectedInfraPFX...)
	_, isInfra := g.protectedInfraIPs[norm]
	wgFn := g.wgSubnetsFn
	tsFn := g.tailscaleActiveFn
	g.mu.RUnlock()

	if isInfra {
		return true
	}
	for _, pfx := range cidrs {
		if pfx.Contains(addr) {
			return true
		}
	}
	for _, pfx := range infraPFX {
		if pfx.Contains(addr) {
			return true
		}
	}
	if tailscalePrefix.Contains(addr) && tsFn != nil && tsFn() {
		return true
	}
	if wgFn != nil {
		for _, pfx := range wgFn() {
			if isAllowedWireGuardPrefix(pfx) && pfx.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// IsOwnerIP returns true if ip (single address or CIDR prefix) is protected by
// anti-lockout rules: loopback, link-local, explicit owner CIDRs, Tailscale
// 100.64.0.0/10, active WireGuard subnets, registered infrastructure IPs, active
// verified SSH session IPs, or dynamically whitelisted via owner SSH key. Revoked IPs
// (via RevokeOwnerIP) override ONLY dynamic owner/active-SSH whitelists for 24h while
// static owner CIDRs, Tailscale, WireGuard, loopback, link-local, and infrastructure IPs
// always remain protected.
func (g *Guard) IsOwnerIP(ip string) bool {
	if g.IsStaticOwnerOrInfraIP(ip) {
		return true
	}
	ip = stripBracketsAddrOrCIDR(ip)
	if ip == "" {
		return false
	}
	if pfx, err := netip.ParsePrefix(ip); err == nil {
		addr := pfx.Addr().Unmap().WithZone("")
		if !addr.IsValid() || pfx.Bits() == 0 {
			return true
		}
		pfx = netip.PrefixFrom(addr, pfx.Bits()).Masked()
		g.mu.RLock()
		now := g.nowFn()
		revokedCopy := make(map[string]time.Time, len(g.revokedOwnerIPs))
		for k, v := range g.revokedOwnerIPs {
			revokedCopy[k] = v
		}
		ownerEntries := make(map[string]whitelistEntry, len(g.ownerIPs))
		for k, v := range g.ownerIPs {
			ownerEntries[k] = v
		}
		activeFn := g.activeSSHIPsFn
		g.mu.RUnlock()

		for oip, entry := range ownerEntries {
			if !now.Before(entry.expiresAt) {
				continue
			}
			if revExp, rev := revokedCopy[oip]; rev && now.Before(revExp) {
				continue
			}
			if oa, oErr := netip.ParseAddr(oip); oErr == nil && pfx.Contains(oa.Unmap().WithZone("")) {
				return true
			}
		}
		if activeFn != nil {
			for _, sip := range activeFn() {
				sa, sErr := netip.ParseAddr(strings.TrimSpace(sip))
				if sErr != nil {
					continue
				}
				sa = sa.Unmap().WithZone("")
				if revExp, rev := revokedCopy[sa.String()]; rev && now.Before(revExp) {
					continue
				}
				if pfx.Contains(sa) {
					return true
				}
			}
		}
		return false
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	norm := addr.String()

	g.mu.RLock()
	now := g.nowFn()
	revExp, revoked := g.revokedOwnerIPs[norm]
	entry, ok := g.ownerIPs[norm]
	activeFn := g.activeSSHIPsFn
	g.mu.RUnlock()

	if revoked && now.Before(revExp) {
		return false
	}
	if ok && now.Before(entry.expiresAt) {
		return true
	}
	if activeFn != nil {
		for _, sip := range activeFn() {
			if sa, err := netip.ParseAddr(strings.TrimSpace(sip)); err == nil && sa.Unmap().WithZone("") == addr {
				return true
			}
		}
	}
	return false
}

// isVerifiedOwnerSessionPeerIP checks whether an SSH peer IP belongs to a
// cryptographically/explicitly verified owner session (`ownerSessionIPs`, active
// `ownerIPs` whitelist, or single-host `ownerCIDRs` when no SSH key fingerprints
// are configured) and has not been revoked. Loopback, link-local, broad CIDR
// subnets, infrastructure peer IPs, Tailscale, WireGuard, and generic
// `activeSSHIPsFn` sessions are NEVER trusted here.
func (g *Guard) isVerifiedOwnerSessionPeerIP(ip string) bool {
	if g == nil {
		return false
	}
	trimmed := strings.Trim(strings.TrimSpace(ip), "[]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		linkLocalV4.Contains(addr) ||
		linkLocalV6.Contains(addr) {
		return false
	}
	norm := addr.String()

	g.mu.RLock()
	now := g.nowFn()
	revExp, revoked := g.revokedOwnerIPs[norm]
	if revoked && now.Before(revExp) {
		g.mu.RUnlock()
		return false
	}
	if sessExp, hasSess := g.ownerSessionIPs[norm]; hasSess && now.Before(sessExp) {
		g.mu.RUnlock()
		return true
	}
	if entry, hasOwner := g.ownerIPs[norm]; hasOwner && now.Before(entry.expiresAt) {
		g.mu.RUnlock()
		return true
	}
	// Never trust broad shared subnets (/24 VPN/office/NAT) for fanotify / freeze
	// suppression, and when owner SSH key fingerprints are configured, require a
	// cryptographic key-login / explicit runtime owner session rather than any CIDR.
	if len(g.ownerFPs) == 0 {
		for _, pfx := range g.ownerCIDRs {
			if pfx.Bits() == addr.BitLen() && pfx.Contains(addr) {
				g.mu.RUnlock()
				return true
			}
		}
	}
	g.mu.RUnlock()
	return false
}

// IsKnownCDNIP reports whether ip (or CIDR prefix) falls within well-known CDN /
// reverse-proxy edge ranges (Cloudflare, Fastly, AWS CloudFront).
func IsKnownCDNIP(ip string) bool {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return false
	}
	trimmed = strings.Trim(trimmed, "[]")
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		addr = addr.Unmap().WithZone("")
		for _, pfx := range knownCDNPrefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		for _, cdnPfx := range knownCDNPrefixes {
			if cdnPfx.Overlaps(pfx) {
				return true
			}
		}
	}
	return false
}

// IsTrustedProxyIP reports whether ip matches any configured cfg.Web.TrustedProxies
// entry (single IP or CIDR prefix).
func (g *Guard) IsTrustedProxyIP(ip string) bool {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return false
	}
	trimmed = strings.Trim(trimmed, "[]")
	addr, addrErr := netip.ParseAddr(trimmed)
	var pfx netip.Prefix
	var pfxErr error
	if addrErr == nil {
		addr = addr.Unmap().WithZone("")
	} else {
		pfx, pfxErr = netip.ParsePrefix(trimmed)
		if pfxErr != nil {
			return false
		}
	}

	g.mu.RLock()
	var entries []string
	if g.cfg != nil && len(g.cfg.Web.TrustedProxies) > 0 {
		entries = append([]string(nil), g.cfg.Web.TrustedProxies...)
	}
	g.mu.RUnlock()

	for _, raw := range entries {
		raw = strings.Trim(strings.TrimSpace(raw), "[]")
		if raw == "" {
			continue
		}
		if tp, err := netip.ParsePrefix(raw); err == nil {
			if addrErr == nil && tp.Contains(addr) {
				return true
			}
			if addrErr != nil && tp.Overlaps(pfx) {
				return true
			}
			continue
		}
		if ta, err := netip.ParseAddr(raw); err == nil {
			ta = ta.Unmap().WithZone("")
			if addrErr == nil && ta == addr {
				return true
			}
			if addrErr != nil && pfx.Contains(ta) {
				return true
			}
		}
	}
	return false
}

func (g *Guard) checkBlockIPTarget(ip string) error {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return nil
	}
	if g.IsOwnerIP(ip) {
		return fmt.Errorf("%w: refusing to ban protected/owner IP %q", ErrAntiLockout, ip)
	}
	if IsKnownCDNIP(ip) {
		return fmt.Errorf("%w: refusing to ban CDN edge IP %q (configure real-IP headers / block at CDN WAF instead)", ErrAntiLockout, ip)
	}
	if g.IsTrustedProxyIP(ip) {
		return fmt.Errorf("%w: refusing to ban trusted reverse-proxy IP %q", ErrAntiLockout, ip)
	}
	return nil
}

func (g *Guard) checkDockerTarget(op, target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	g.mu.RLock()
	selfFn := g.selfCgroupFn
	inspectFn := g.dockerInspectFn
	g.mu.RUnlock()

	selfCID := ""
	if selfFn != nil {
		selfCID = selfFn()
	}
	if IsProtectedDockerTarget(target, selfCID) {
		return fmt.Errorf("%w: refusing to %s protected container %q", ErrAntiLockout, op, target)
	}
	if inspectFn == nil {
		return fmt.Errorf("%w: refusing to %s unverified container %q (docker inspect unavailable)", ErrAntiLockout, op, target)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	name, image, id, err := inspectFn(ctx, target)
	cancel()
	if err != nil {
		// Fail closed on ALL docker inspect errors (whether short/long hex ID or alias name)
		// so callers cannot bypass protected container checks when inspection fails.
		return fmt.Errorf("%w: refusing to %s unverified container %q (docker inspect failed: %v)", ErrAntiLockout, op, target, err)
	}
	if IsProtectedDockerMeta(name, image, id, selfCID) {
		return fmt.Errorf("%w: refusing to %s protected container %q (resolved name=%q image=%q id=%q)", ErrAntiLockout, op, target, name, image, shortContainerID(id))
	}
	return nil
}

// IsHexContainerID reports whether s looks like a Docker hex container ID (1-64 hex chars).
func IsHexContainerID(s string) bool {
	return reHexContainerID.MatchString(strings.TrimSpace(s))
}

// ParseSelfContainerID extracts a 64-char hex container ID from /proc/self/cgroup
// (or /proc/self/mountinfo) text, returning "" if not running inside a container.
func ParseSelfContainerID(data string) string {
	if m := reCgroupContainerID.FindStringSubmatch(data); len(m) >= 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

func (g *Guard) defaultSelfContainerID() string {
	g.mu.RLock()
	procRoot := g.procRoot
	g.mu.RUnlock()
	if data, err := os.ReadFile(filepath.Join(procRoot, "self", "cgroup")); err == nil {
		if cid := ParseSelfContainerID(string(data)); cid != "" {
			return cid
		}
	}
	if data, err := os.ReadFile(filepath.Join(procRoot, "self", "mountinfo")); err == nil {
		if cid := ParseSelfContainerID(string(data)); cid != "" {
			return cid
		}
	}
	return ""
}

func defaultDockerInspect(ctx context.Context, target string) (string, string, string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return "", "", "", err
	}
	args := execsafe.WithEndOfOptions([]string{"inspect", "--format", "{{.Name}}|{{.Config.Image}}|{{.Id}}"}, target)
	cmd, err := execsafe.CommandContext(ctx, []string{"docker"}, "docker", args...)
	if err != nil {
		return "", "", "", err
	}
	out, err := cmd.Output()
	if err != nil {
		return "", "", "", err
	}
	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 3)
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("unexpected docker inspect output")
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), nil
}

// IsProtectedDockerTarget checks a raw container target name or hex ID against
// protected names (vigil, vigil-postgres, vigil-pg) and selfContainerID.
func IsProtectedDockerTarget(target, selfContainerID string) bool {
	norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), "/")
	if norm == "" {
		return false
	}
	if norm == "vigil" || norm == "vigil-postgres" || norm == "vigil-pg" || strings.Contains(norm, "vigil") {
		return true
	}
	selfCID := strings.ToLower(strings.TrimSpace(selfContainerID))
	if selfCID != "" && IsHexContainerID(norm) {
		if norm == selfCID || strings.HasPrefix(selfCID, norm) || strings.HasPrefix(norm, selfCID) {
			return true
		}
	}
	return false
}

// IsProtectedDockerMeta checks resolved Docker inspect metadata (Name, Config.Image, Id)
// against protected container names (vigil, vigil-postgres, vigil-pg) and selfContainerID.
func IsProtectedDockerMeta(name, image, id, selfContainerID string) bool {
	n := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "/")
	img := strings.ToLower(strings.TrimSpace(image))
	cid := strings.ToLower(strings.TrimSpace(id))
	selfCID := strings.ToLower(strings.TrimSpace(selfContainerID))

	if n == "vigil" || n == "vigil-postgres" || n == "vigil-pg" || strings.Contains(n, "vigil") {
		return true
	}
	if strings.Contains(img, "vigil") {
		return true
	}
	if selfCID != "" && cid != "" {
		if cid == selfCID || (len(cid) >= 12 && strings.HasPrefix(selfCID, cid)) || (len(selfCID) >= 12 && strings.HasPrefix(cid, selfCID)) {
			return true
		}
	}
	return false
}

func shortContainerID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

var reWhoParenIP = regexp.MustCompile(`\(([0-9a-fA-F.:]+)\)`)

func defaultWhoOutput() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cmd, err := execsafe.CommandContext(ctx, []string{"who"}, "who")
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (g *Guard) defaultActiveSSHIPs() []string {
	g.mu.RLock()
	now := g.nowFn()
	hasFPs := len(g.ownerFPs) > 0
	selfUID := g.selfUID
	revoked := make(map[string]time.Time, len(g.revokedOwnerIPs))
	for ip, exp := range g.revokedOwnerIPs {
		if now.Before(exp) {
			revoked[ip] = exp
		}
	}
	var confirmed map[string]struct{}
	if hasFPs {
		confirmed = make(map[string]struct{}, len(g.ownerKeyLoginIPs))
		for ip, exp := range g.ownerKeyLoginIPs {
			if now.Before(exp) {
				if _, isRev := revoked[ip]; !isRev {
					confirmed[ip] = struct{}{}
				}
			}
		}
	}
	whoFn := g.whoOutputFn
	g.mu.RUnlock()

	if hasFPs && len(confirmed) == 0 {
		return nil
	}

	var ips []string
	seen := make(map[string]struct{})
	add := func(s string) {
		if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			norm := addr.Unmap().WithZone("").String()
			if _, isRev := revoked[norm]; isRev {
				return
			}
			if hasFPs {
				if _, ok := confirmed[norm]; !ok {
					return
				}
			}
			if _, ok := seen[norm]; !ok {
				seen[norm] = struct{}{}
				ips = append(ips, norm)
			}
		}
	}
	if hasFPs || selfUID == 0 {
		if v := os.Getenv("SSH_CONNECTION"); v != "" {
			if f := strings.Fields(v); len(f) > 0 {
				add(f[0])
			}
		}
		if v := os.Getenv("SSH_CLIENT"); v != "" {
			if f := strings.Fields(v); len(f) > 0 {
				add(f[0])
			}
		}
	}
	// Inspect `who` output for active SSH sessions:
	// - When owner_ssh_fingerprints is configured: only IPs previously confirmed by owner key login (within 4h TTL).
	// - When owner_ssh_fingerprints is empty: ONLY interactive root TTY sessions (never arbitrary unprivileged SSH users).
	if whoFn != nil {
		if out, err := whoFn(); err == nil {
			scanner := bufio.NewScanner(strings.NewReader(out))
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if line == "" {
					continue
				}
				if !hasFPs {
					fields := strings.Fields(line)
					if len(fields) < 2 || fields[0] != "root" {
						continue
					}
					tty := fields[1]
					if !strings.HasPrefix(tty, "pts/") && !strings.HasPrefix(tty, "tty") {
						continue
					}
				}
				for _, m := range reWhoParenIP.FindAllStringSubmatch(line, -1) {
					if len(m) > 1 {
						add(m[1])
					}
				}
			}
		}
	}
	return ips
}

func isAllowedWireGuardPrefix(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return false
	}
	bits := pfx.Bits()
	if bits <= 0 {
		return false
	}
	addr := pfx.Addr().Unmap()
	if addr.Is4() {
		return bits >= 8
	}
	if addr.Is6() {
		return bits >= 16
	}
	return false
}

// filterWireGuardAddrs extracts exact assigned *net.IPNet subnets from WireGuard interface addresses,
// skipping /0 default routes and overly broad prefixes (< /8 IPv4 or < /16 IPv6).
func filterWireGuardAddrs(addrs []net.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet == nil || ipNet.IP == nil || ipNet.Mask == nil {
			continue
		}
		ones, totalBits := ipNet.Mask.Size()
		if totalBits == 0 || ones == 0 {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() && totalBits == 128 {
			ones -= 96
			if ones <= 0 {
				continue
			}
		}
		pfx := netip.PrefixFrom(addr, ones).Masked()
		if !isAllowedWireGuardPrefix(pfx) {
			continue
		}
		out = append(out, pfx)
	}
	return out
}

func defaultWireGuardSubnets() []netip.Prefix {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var prefixes []netip.Prefix
	for _, iface := range ifaces {
		if !strings.HasPrefix(iface.Name, "wg") {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		prefixes = append(prefixes, filterWireGuardAddrs(addrs)...)
	}
	return prefixes
}

// hasTailscaleCGNATAddr reports whether addrs contains at least one IPv4 address
// in the Tailscale CGNAT range 100.64.0.0/10.
func hasTailscaleCGNATAddr(addrs []net.Addr) bool {
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			if v != nil {
				ip = v.IP
			}
		case *net.IPAddr:
			if v != nil {
				ip = v.IP
			}
		}
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok && tailscalePrefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func defaultTailscaleActive() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if !strings.HasPrefix(iface.Name, "tailscale") {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		if hasTailscaleCGNATAddr(addrs) {
			return true
		}
	}
	return false
}
