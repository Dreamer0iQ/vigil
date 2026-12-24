package policy

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
)

var (
	// ErrAntiLockout indicates an action violates a hard-coded anti-lockout invariant.
	ErrAntiLockout = errors.New("policy: anti-lockout invariant violated")
	// ErrDangerousAction indicates an action contains disallowed raw shell or destructive patterns.
	ErrDangerousAction = errors.New("policy: dangerous or raw-shell action rejected")
)

var (
	tailscalePrefix = netip.MustParsePrefix("100.64.0.0/10")
	linkLocalV4     = netip.MustParsePrefix("169.254.0.0/16")
	linkLocalV6     = netip.MustParsePrefix("fe80::/10")

	trustedSystemExePrefixes = []string{
		"/usr/sbin/",
		"/usr/bin/",
		"/sbin/",
		"/bin/",
		"/usr/lib/systemd/",
		"/lib/systemd/",
		"/usr/libexec/",
		"/usr/lib/openssh/",
		"/usr/lib/postgresql/",
		"/usr/pgsql-",
	}

	// Anchored immediately after syslog header + sshd[pid]: / sshd-session[pid]: and end-anchored
	// so attacker-controlled usernames cannot inject a fake "Accepted publickey" line.
	reSSHAcceptedKey = regexp.MustCompile(`^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+)?sshd(?:-session)?\[\d+\]:\s+Accepted\s+publickey\s+for\s+([^\s:]+)\s+from\s+([0-9a-fA-F.:]+)\s+port\s+\d+\s+ssh\d?:\s+[^\s:]+\s+(SHA256:[A-Za-z0-9+/=]+)\s*$`)

	// Strict systemd unit identifier (rejects shell/systemd globs *, ?, [, ], whitespace).
	reValidSystemdUnit = regexp.MustCompile(`^[A-Za-z0-9@_.:-]+$`)

	// Hex container ID matcher (6-64 hex characters).
	reHexContainerID = regexp.MustCompile(`^[0-9a-fA-F]{6,64}$`)

	// Extract 64-hex container IDs from /proc/self/cgroup or /proc/self/mountinfo.
	reCgroupContainerID = regexp.MustCompile(`(?:docker[-/]|docker/containers/|containerd[-/]|cri-containerd-|libpod[-/]|kubepods[^/\s]*/[^/\s]*/)([0-9a-fA-F]{64})(?:[^0-9a-fA-F]|$)`)

	// Strict Debian/Ubuntu/Linux package name without trailing '-' or '+' apt-get removal modifiers.
	reStrictPkgName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)

	// Destructive / raw shell signatures strictly forbidden inside action targets/params.
	dangerousPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r`),
		regexp.MustCompile(`(?i)\bmkfs(\.[a-z0-9]+)?\b`),
		regexp.MustCompile(`(?i)\bdd\s+if=`),
		regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`),
		regexp.MustCompile(`(?i)(>|>>|rm\s|mv\s|truncate\s).*/etc/shadow`),
		regexp.MustCompile(`(?i)\b(sh|bash|zsh|dash)\s+-c\b`),
		regexp.MustCompile(`(?i)\bcurl\b.*\|\s*(sh|bash)\b`),
		regexp.MustCompile(`(?i)\bwget\b.*\|\s*(sh|bash)\b`),
		regexp.MustCompile(`(?i)\bchmod\s+777\s+/`),
		regexp.MustCompile(`(?i)\b(reboot|poweroff|halt|shutdown|init\s+0)\b`),
	}

	protectedProcNames = map[string]struct{}{
		"systemd":          {},
		"init":             {},
		"sshd":             {},
		"sshd-session":     {},
		"vigil":            {},
		"tailscaled":       {},
		"journald":         {},
		"systemd-jour":     {},
		"systemd-journald": {},
		"systemd-networkd": {},
		"systemd-resolved": {},
		"systemd-logind":   {},
		"dbus-daemon":      {},
		"dbus-broker":      {},
		"dockerd":          {},
		"containerd":       {},
		"containerd-shim":  {},
		"crowdsec":         {},
		"fail2ban-server":  {},
		"networkmanager":   {},
		"postgres":         {},
		"postmaster":       {},
	}

	protectedServices = map[string]struct{}{
		"ssh":                               {},
		"sshd":                              {},
		"ssh.service":                       {},
		"sshd.service":                      {},
		"ssh.socket":                        {},
		"sshd.socket":                       {},
		"systemd":                           {},
		"systemd-journald":                  {},
		"systemd-journald.socket":           {},
		"systemd-networkd":                  {},
		"systemd-networkd.socket":           {},
		"systemd-resolved":                  {},
		"systemd-logind":                    {},
		"systemd-logind.service":            {},
		"dbus":                              {},
		"dbus.socket":                       {},
		"dbus-broker":                       {},
		"dbus-broker.service":               {},
		"vigil":                             {},
		"vigil.service":                     {},
		"tailscaled":                        {},
		"tailscaled.service":                {},
		"networking":                        {},
		"networkmanager":                    {},
		"ufw":                               {},
		"ufw.service":                       {},
		"nftables":                          {},
		"nftables.service":                  {},
		"firewalld":                         {},
		"firewalld.service":                 {},
		"netfilter-persistent":              {},
		"netfilter-persistent.service":      {},
		"crowdsec":                          {},
		"crowdsec.service":                  {},
		"crowdsec-firewall-bouncer":         {},
		"crowdsec-firewall-bouncer.service": {},
		"fail2ban":                          {},
		"fail2ban.service":                  {},
		"docker":                            {},
		"docker.service":                    {},
		"docker.socket":                     {},
		"dockerd":                           {},
		"dockerd.service":                   {},
		"containerd":                        {},
		"containerd.service":                {},
		"postgresql":                        {},
		"postgresql.service":                {},
	}

	// Systemd unit types disallowed for systemd_action (only .service, .socket, .timer, or unsuffixed service names are permitted).
	disallowedSystemdUnitSuffixes = []string{
		".target",
		".slice",
		".mount",
		".automount",
		".swap",
		".scope",
		".device",
		".path",
		".snapshot",
		".busname",
	}

	// Dangerous systemd transition/emergency services that must never be started/restarted.
	dangerousSystemdUnits = map[string]struct{}{
		"emergency":                      {},
		"rescue":                         {},
		"systemd-poweroff":               {},
		"systemd-reboot":                 {},
		"systemd-halt":                   {},
		"systemd-kexec":                  {},
		"systemd-suspend":                {},
		"systemd-hibernate":              {},
		"systemd-hybrid-sleep":           {},
		"systemd-suspend-then-hibernate": {},
	}

	// Critical packages that must never be removed by package management actions.
	protectedPackages = map[string]struct{}{
		"openssh-server": {},
		"systemd":        {},
		"ufw":            {},
		"nftables":       {},
		"iptables":       {},
		"vigil":          {},
	}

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
	ownerKeyLoginTTL  = 4 * time.Hour
	revokedOwnerIPTTL = 24 * time.Hour

	defaultWireGuardPort = 51820
	defaultTailscalePort = 41641
	defaultPostgresPort  = 5432
)

type whitelistEntry struct {
	expiresAt time.Time
	reason    string
}

// Guard implements core.PolicyGuard with hard-coded anti-lockout invariants,
// owner SSH key fingerprint whitelisting, and TTY/PPID lineage protection.
type Guard struct {
	mu                sync.RWMutex
	cfg               *config.Config
	ownerIPs          map[string]whitelistEntry
	ownerSeenEver     map[string]time.Time
	ownerKeyLoginIPs  map[string]time.Time
	revokedOwnerIPs   map[string]time.Time
	ownerCIDRs        []netip.Prefix
	ownerFPs          map[string]struct{}
	activeSSHIPsFn    func() []string
	whoOutputFn       func() (string, error)
	wgSubnetsFn       func() []netip.Prefix
	tailscaleActiveFn func() bool
	dockerInspectFn   func(ctx context.Context, target string) (name, image, id string, err error)
	selfCgroupFn      func() string
	sshPort           int
	sshPorts          []int
	protectedPorts    map[int]string
	procRoot          string
	nowFn             func() time.Time
	selfPID           int
	selfUID           int
	selfExe           string
}

var _ core.PolicyGuard = (*Guard)(nil)

// NewGuard initializes a PolicyGuard from configuration.
func NewGuard(cfg *config.Config) *Guard {
	sshPorts := detectSSHPorts()
	primarySSH := 22
	if len(sshPorts) > 0 {
		primarySSH = sshPorts[0]
	}

	g := &Guard{
		cfg:              cfg,
		ownerIPs:         make(map[string]whitelistEntry),
		ownerSeenEver:    make(map[string]time.Time),
		ownerKeyLoginIPs: make(map[string]time.Time),
		revokedOwnerIPs:  make(map[string]time.Time),
		ownerFPs:         make(map[string]struct{}),
		procRoot:         "/proc",
		nowFn:            time.Now,
		selfPID:          os.Getpid(),
		selfUID:          os.Getuid(),
		selfExe:          resolveSelfExe(),
		sshPort:          primarySSH,
		sshPorts:         sshPorts,
		protectedPorts:   make(map[int]string),
		whoOutputFn:      defaultWhoOutput,
		dockerInspectFn:  defaultDockerInspect,
	}

	// Hard-coded anti-lockout ports: SSH, WireGuard, Tailscale, local PostgreSQL.
	g.protectedPorts[22] = "SSH"
	for _, p := range sshPorts {
		g.protectedPorts[p] = "SSH"
	}
	g.protectedPorts[defaultWireGuardPort] = "WireGuard"
	g.protectedPorts[defaultTailscalePort] = "Tailscale"
	g.protectedPorts[defaultPostgresPort] = "PostgreSQL"

	if cfg != nil {
		for _, fp := range cfg.Security.OwnerSSHFingerprints {
			norm := normalizeSSHFingerprint(fp)
			if norm != "" {
				g.ownerFPs[norm] = struct{}{}
			}
		}
		if p := parseListenPort(cfg.Hub.Listen); p > 0 {
			g.protectedPorts[p] = "Hub WS"
		}
		if p := parseListenPort(cfg.Web.Listen); p > 0 {
			g.protectedPorts[p] = "Web UI"
		}
		if cfg.Database.Port > 0 && cfg.Database.Port <= 65535 {
			g.protectedPorts[cfg.Database.Port] = "PostgreSQL"
		}
		if p := parseDSNPort(cfg.Database.DSN); p > 0 {
			g.protectedPorts[p] = "PostgreSQL"
		}
	}
	g.activeSSHIPsFn = g.defaultActiveSSHIPs
	g.wgSubnetsFn = defaultWireGuardSubnets
	g.tailscaleActiveFn = defaultTailscaleActive
	g.selfCgroupFn = g.defaultSelfContainerID
	return g
}

func resolveSelfExe() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(exe)
}

// SetProcRoot overrides /proc path (primarily for unit tests).
func (g *Guard) SetProcRoot(root string) {
	g.mu.Lock()
	g.procRoot = root
	g.mu.Unlock()
}

// SetSelfExe overrides vigil's resolved executable path (primarily for unit tests).
func (g *Guard) SetSelfExe(path string) {
	g.mu.Lock()
	if strings.TrimSpace(path) == "" {
		g.selfExe = ""
	} else {
		g.selfExe = filepath.Clean(path)
	}
	g.mu.Unlock()
}

// SetNowFunc overrides time source (primarily for unit tests).
func (g *Guard) SetNowFunc(fn func() time.Time) {
	g.mu.Lock()
	g.nowFn = fn
	g.mu.Unlock()
}

// SetActiveSSHIPsFunc overrides active SSH session IP discovery.
func (g *Guard) SetActiveSSHIPsFunc(fn func() []string) {
	g.mu.Lock()
	g.activeSSHIPsFn = fn
	g.mu.Unlock()
}

// SetWireGuardSubnetsFunc overrides assigned WireGuard interface subnet discovery.
func (g *Guard) SetWireGuardSubnetsFunc(fn func() []netip.Prefix) {
	g.mu.Lock()
	g.wgSubnetsFn = fn
	g.mu.Unlock()
}

// SetTailscaleActiveFunc overrides active Tailscale interface discovery.
func (g *Guard) SetTailscaleActiveFunc(fn func() bool) {
	g.mu.Lock()
	g.tailscaleActiveFn = fn
	g.mu.Unlock()
}

// SetDockerInspectFunc overrides Docker container metadata inspection (for unit tests).
func (g *Guard) SetDockerInspectFunc(fn func(ctx context.Context, target string) (name, image, id string, err error)) {
	g.mu.Lock()
	g.dockerInspectFn = fn
	g.mu.Unlock()
}

// SetSelfCgroupFunc overrides own container ID lookup from /proc/self/cgroup (for unit tests).
func (g *Guard) SetSelfCgroupFunc(fn func() string) {
	g.mu.Lock()
	g.selfCgroupFn = fn
	g.mu.Unlock()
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

// ParseSSHPorts extracts all valid Port directives from `sshd -T` or sshd_config text.
func ParseSSHPorts(output string) []int {
	var ports []int
	seen := make(map[int]struct{})
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "port") {
			if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 && p <= 65535 {
				if _, dup := seen[p]; !dup {
					seen[p] = struct{}{}
					ports = append(ports, p)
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
	if out, err := exec.CommandContext(ctx, "sshd", "-T").Output(); err == nil {
		if ports := ParseSSHPorts(string(out)); len(ports) > 0 {
			return ports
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
	u, err := url.Parse(dsn)
	if err != nil || u.Port() == "" {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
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

	g.mu.Lock()
	now := g.nowFn()
	delete(g.ownerIPs, norm)
	delete(g.ownerKeyLoginIPs, norm)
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
	g.ownerIPs[norm] = whitelistEntry{
		expiresAt: now.Add(2 * time.Hour),
		reason:    fmt.Sprintf("owner ssh key %s user=%s", fp, user),
	}
	return norm, true, isNewIP
}

// IsOwnerIP returns true if ip is protected by anti-lockout rules:
// loopback, link-local, explicit owner CIDRs, Tailscale 100.64.0.0/10, active verified
// SSH session IPs, active WireGuard subnets, or dynamically whitelisted via owner SSH key.
// Revoked IPs (via RevokeOwnerIP) override dynamic/active SSH protection for 24h while
// loopback and link-local addresses always remain protected.
func (g *Guard) IsOwnerIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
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
	now := g.nowFn()
	revExp, revoked := g.revokedOwnerIPs[norm]
	entry, ok := g.ownerIPs[norm]
	cidrs := append([]netip.Prefix(nil), g.ownerCIDRs...)
	activeFn := g.activeSSHIPsFn
	wgFn := g.wgSubnetsFn
	tsFn := g.tailscaleActiveFn
	g.mu.RUnlock()

	if revoked && now.Before(revExp) {
		return false
	}
	if ok && now.Before(entry.expiresAt) {
		return true
	}
	for _, pfx := range cidrs {
		if pfx.Contains(addr) {
			return true
		}
	}
	if tailscalePrefix.Contains(addr) && tsFn != nil && tsFn() {
		return true
	}
	if activeFn != nil {
		for _, sip := range activeFn() {
			if sa, err := netip.ParseAddr(strings.TrimSpace(sip)); err == nil && sa.Unmap().WithZone("") == addr {
				return true
			}
		}
	}
	if wgFn != nil {
		for _, pfx := range wgFn() {
			if !isAllowedWireGuardPrefix(pfx) {
				continue
			}
			if pfx.Contains(addr) {
				return true
			}
		}
	}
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

// CheckAction enforces anti-lockout invariants and rejects raw-shell or destructive commands.
func (g *Guard) CheckAction(action, target string, params map[string]any) error {
	act := strings.ToLower(strings.TrimSpace(action))
	tgt := strings.TrimSpace(target)

	// Reject raw shell / arbitrary command execution tools outright.
	switch act {
	case "bash", "sh", "shell", "exec", "raw_shell", "run_command", "eval":
		return fmt.Errorf("%w: action %q is forbidden", ErrDangerousAction, action)
	}

	// Scan target and string params for destructive patterns.
	if err := scanDangerous(tgt); err != nil {
		return err
	}
	for k, v := range params {
		if err := scanDangerous(k); err != nil {
			return err
		}
		if s, ok := v.(string); ok {
			if err := scanDangerous(s); err != nil {
				return err
			}
		}
	}

	switch act {
	case "block_ip", "firewall_block", "ban_ip", "crowdsec_ban":
		if err := g.checkBlockIPTarget(tgt); err != nil {
			return err
		}
		if ipVal, ok := params["ip"].(string); ok {
			if err := g.checkBlockIPTarget(ipVal); err != nil {
				return err
			}
		}

	case "close_port", "firewall_close_port":
		port := parsePortTarget(tgt, params)
		if protected, reason := g.IsProtectedPort(port); protected {
			return fmt.Errorf("%w: refusing to close protected %s port %d", ErrAntiLockout, reason, port)
		}

	case "firewall_action":
		op := strings.ToLower(strings.TrimSpace(stringParam(params, "op")))
		if op == "" {
			op = strings.ToLower(strings.TrimSpace(stringParam(params, "action")))
		}
		if op == "block_ip" {
			if err := g.checkBlockIPTarget(tgt); err != nil {
				return err
			}
			if ipVal := strings.TrimSpace(stringParam(params, "ip")); ipVal != "" {
				if err := g.checkBlockIPTarget(ipVal); err != nil {
					return err
				}
			}
		}
		if op == "close_port" {
			port := parsePortTarget(tgt, params)
			if protected, reason := g.IsProtectedPort(port); protected {
				return fmt.Errorf("%w: refusing to close protected %s port %d", ErrAntiLockout, reason, port)
			}
		}

	case "systemd_action":
		op := strings.ToLower(strings.TrimSpace(stringParam(params, "op")))
		if op == "" {
			op = strings.ToLower(strings.TrimSpace(stringParam(params, "action")))
		}
		unitParam := strings.TrimSpace(stringParam(params, "unit"))
		for _, u := range []string{tgt, unitParam} {
			if u == "" {
				continue
			}
			if !IsValidSystemdUnit(u) {
				return fmt.Errorf("%w: invalid systemd unit %q", ErrDangerousAction, u)
			}
			if !IsAllowedSystemdActionUnit(u) {
				return fmt.Errorf("%w: systemd unit type %q is not permitted (only .service, .socket, .timer allowed)", ErrAntiLockout, u)
			}
			if isDangerousSystemdUnit(u) {
				return fmt.Errorf("%w: refusing to %s dangerous systemd unit %q", ErrAntiLockout, op, u)
			}
			if op == "restart" && isVigilService(u) {
				return fmt.Errorf("%w: refusing to restart vigil service %q", ErrAntiLockout, u)
			}
			if op == "stop" || op == "disable" || op == "mask" {
				if isProtectedService(u) {
					return fmt.Errorf("%w: refusing to %s critical service %q", ErrAntiLockout, op, u)
				}
			}
		}

	case "stop_service", "disable_service":
		if tgt != "" && !IsValidSystemdUnit(tgt) {
			return fmt.Errorf("%w: invalid systemd unit %q", ErrDangerousAction, tgt)
		}
		if tgt != "" && !IsAllowedSystemdActionUnit(tgt) {
			return fmt.Errorf("%w: systemd unit type %q is not permitted", ErrAntiLockout, tgt)
		}
		if isProtectedService(tgt) {
			return fmt.Errorf("%w: refusing to stop/disable critical service %q", ErrAntiLockout, tgt)
		}

	case "kill_process", "freeze_process", "sigstop", "sigkill":
		pid := parsePIDTarget(tgt, params)
		name := stringParam(params, "name")
		isInteractive := boolParam(params, "is_interactive")
		if pid > 0 && g.IsInteractiveOwnerProcess(pid) {
			isInteractive = true
		}
		if g.IsProtectedProcess(pid, name, isInteractive) {
			return fmt.Errorf("%w: refusing to %s protected process pid=%d name=%q interactive=%v", ErrAntiLockout, act, pid, name, isInteractive)
		}

	case "docker_action":
		op := strings.ToLower(strings.TrimSpace(stringParam(params, "op")))
		if op == "stop" || op == "pause" || op == "kill" || op == "restart" {
			candidates := make([]string, 0, 2)
			if tgt != "" {
				candidates = append(candidates, tgt)
			}
			if ctr := strings.TrimSpace(stringParam(params, "container")); ctr != "" && ctr != tgt {
				candidates = append(candidates, ctr)
			}
			for _, cand := range candidates {
				if err := g.checkDockerTarget(op, cand); err != nil {
					return err
				}
			}
		}

	case "patch_package", "remove_package":
		op := strings.ToLower(strings.TrimSpace(stringParam(params, "op")))
		if act == "remove_package" || op == "remove" || op == "purge" || op == "uninstall" || op == "erase" || op == "autoremove" {
			for _, rawPkg := range []string{tgt, strings.TrimSpace(stringParam(params, "package"))} {
				if rawPkg == "" {
					continue
				}
				base := strings.TrimRight(strings.ToLower(rawPkg), "-+")
				if isProtectedPackage(base) {
					return fmt.Errorf("%w: refusing to remove critical package %q", ErrAntiLockout, base)
				}
			}
			return fmt.Errorf("%w: package removal operation %q is forbidden", ErrDangerousAction, op)
		}
		for _, rawPkg := range []string{tgt, strings.TrimSpace(stringParam(params, "package"))} {
			if rawPkg == "" {
				continue
			}
			if strings.HasSuffix(rawPkg, "-") || strings.HasSuffix(rawPkg, "+") {
				base := strings.TrimRight(strings.ToLower(rawPkg), "-+")
				if isProtectedPackage(base) {
					return fmt.Errorf("%w: refusing package modifier %q on critical package %q", ErrAntiLockout, rawPkg, base)
				}
				return fmt.Errorf("%w: package removal/install modifier %q is forbidden", ErrDangerousAction, rawPkg)
			}
			if !reStrictPkgName.MatchString(rawPkg) {
				return fmt.Errorf("%w: invalid package name %q", ErrDangerousAction, rawPkg)
			}
		}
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
	if inspectFn != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		name, image, id, err := inspectFn(ctx, target)
		cancel()
		if err == nil {
			if IsProtectedDockerMeta(name, image, id, selfCID) {
				return fmt.Errorf("%w: refusing to %s protected container %q (resolved name=%q image=%q id=%q)", ErrAntiLockout, op, target, name, image, shortContainerID(id))
			}
		} else if IsHexContainerID(target) {
			// Fail closed for hex container IDs when inspection fails so callers cannot
			// bypass container-name protection by passing a raw hex ID.
			return fmt.Errorf("%w: refusing to %s unverified hex container ID %q (docker inspect failed: %v)", ErrAntiLockout, op, target, err)
		}
	}
	return nil
}

// IsHexContainerID reports whether s looks like a Docker hex container ID (6-64 hex chars).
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
	out, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Name}}|{{.Config.Image}}|{{.Id}}", "--", target).Output()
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

// IsProtectedProcess returns true for PID <= 1, self, verified system/root instances of
// systemd/sshd/vigil/tailscaled/dockerd/containerd/crowdsec/fail2ban-server/postgres/etc.,
// and interactive owner SSH session processes.
//
// Security: it NEVER trusts caller-supplied name or /proc/<pid>/status Name: alone (prctl-spoofable).
// It inspects /proc/<pid>/exe, falls back to kernel-controlled /proc/<pid>/cgroup (protected systemd
// units) and /proc/<pid>/comm for upgraded "(deleted)" binaries or interpreter-backed protected services,
// and FAILS CLOSED on EACCES/EPERM (only permitting non-existent ENOENT or verified non-protected PIDs).
func (g *Guard) IsProtectedProcess(pid int, _ string, isInteractive bool) bool {
	if pid <= 1 || (g.selfPID > 0 && pid == g.selfPID) {
		return true
	}
	if isInteractive {
		return true
	}

	g.mu.RLock()
	procRoot := g.procRoot
	selfExe := g.selfExe
	selfUID := g.selfUID
	g.mu.RUnlock()

	exePath := filepath.Join(procRoot, strconv.Itoa(pid), "exe")
	exe, err := os.Readlink(exePath)
	if err != nil {
		// Fail CLOSED on EACCES/EPERM or any non-ENOENT error reading /proc/<pid>/exe.
		if isPermissionErr(err) {
			return true
		}
		if !isNotExistErr(err) {
			return true
		}
		// ENOENT: if the process itself exists in a protected systemd unit cgroup, protect it;
		// otherwise allow non-existent PIDs or synthetic test entries without exe/protected cgroup.
		realUID, effUID, uidOK, uidErr := readProcUIDsErr(procRoot, pid)
		if isPermissionErr(uidErr) {
			return true
		}
		cgProt, cgErr := isProtectedCgroup(procRoot, pid)
		if isPermissionErr(cgErr) {
			return true
		}
		if cgProt && uidOK && isSystemOrSelfUID(realUID, effUID, selfUID) {
			return true
		}
		return g.IsInteractiveOwnerProcess(pid)
	}

	realUID, effUID, uidOK, uidErr := readProcUIDsErr(procRoot, pid)
	if isPermissionErr(uidErr) {
		return true
	}

	if strings.HasSuffix(exe, " (deleted)") {
		// Upgraded legitimate daemons (e.g. sshd/postgres/vigil after package upgrade) have
		// " (deleted)" on /proc/<pid>/exe. Verify via kernel-managed /proc/<pid>/cgroup +
		// stripped exe base or /proc/<pid>/comm rather than blindly trusting a bare deleted path.
		cgProt, cgErr := isProtectedCgroup(procRoot, pid)
		if isPermissionErr(cgErr) {
			return true
		}
		if cgProt && uidOK && isSystemOrSelfUID(realUID, effUID, selfUID) {
			stripped := filepath.Clean(strings.TrimSuffix(exe, " (deleted)"))
			if selfExe != "" && stripped == selfExe {
				return true
			}
			if filepath.IsAbs(stripped) && hasTrustedSystemPrefix(stripped) && isProtectedProcBase(filepath.Base(stripped)) {
				return true
			}
			if comm := readProcComm(procRoot, pid); isProtectedProcBase(comm) {
				return true
			}
		}
		return g.IsInteractiveOwnerProcess(pid)
	}

	cleanExe := filepath.Clean(exe)
	if filepath.IsAbs(cleanExe) && uidOK {
		// Vigil's own resolved executable running as root or vigil's own UID.
		if selfExe != "" && cleanExe == selfExe &&
			(realUID == 0 || realUID == selfUID) &&
			(effUID == 0 || effUID == selfUID) {
			return true
		}
		// Trusted system binary running as root or a system service UID (< 1000).
		if hasTrustedSystemPrefix(cleanExe) &&
			isSystemOrRootUID(realUID) &&
			isSystemOrRootUID(effUID) &&
			isProtectedProcBase(filepath.Base(cleanExe)) {
			return true
		}
		// Interpreter-backed protected services (e.g. /usr/bin/python3 running fail2ban-server
		// inside system.slice/fail2ban.service): verify via kernel-controlled cgroup + system UID.
		if hasTrustedSystemPrefix(cleanExe) && isSystemOrSelfUID(realUID, effUID, selfUID) {
			cgProt, cgErr := isProtectedCgroup(procRoot, pid)
			if isPermissionErr(cgErr) {
				return true
			}
			if cgProt {
				return true
			}
		}
	}

	if g.IsInteractiveOwnerProcess(pid) {
		return true
	}
	return false
}

func isPermissionErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrPermission) || os.IsPermission(err)
}

func isNotExistErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such process")
}

func isSystemOrSelfUID(realUID, effUID, selfUID int) bool {
	return (isSystemOrRootUID(realUID) || realUID == selfUID) &&
		(isSystemOrRootUID(effUID) || effUID == selfUID)
}

// isProtectedCgroup parses /proc/<pid>/cgroup and returns true if any systemd unit
// segment in the process's cgroup path matches protectedServices.
func isProtectedCgroup(procRoot string, pid int) (bool, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false, err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 3 {
			continue
		}
		cgPath := strings.TrimSpace(parts[2])
		for _, seg := range strings.Split(cgPath, "/") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			lower := strings.ToLower(seg)
			if strings.HasSuffix(lower, ".service") || strings.HasSuffix(lower, ".socket") {
				if isProtectedService(seg) {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func isSSHServiceCgroup(procRoot string, pid int) bool {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		parts := strings.SplitN(strings.TrimSpace(scanner.Text()), ":", 3)
		if len(parts) < 3 {
			continue
		}
		for _, seg := range strings.Split(parts[2], "/") {
			switch strings.ToLower(strings.TrimSpace(seg)) {
			case "ssh.service", "sshd.service", "ssh.socket", "sshd.socket":
				return true
			}
		}
	}
	return false
}

func readProcComm(procRoot string, pid int) string {
	if data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm")); err == nil {
		if s := strings.TrimSpace(string(data)); s != "" {
			return s
		}
	}
	if data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status")); err == nil {
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "Name:") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			}
		}
	}
	return ""
}

func hasTrustedSystemPrefix(cleanAbsPath string) bool {
	for _, pfx := range trustedSystemExePrefixes {
		if strings.HasPrefix(cleanAbsPath, pfx) {
			return true
		}
	}
	return false
}

func isSystemOrRootUID(uid int) bool {
	return uid >= 0 && uid < 1000
}

func isProtectedProcBase(base string) bool {
	b := strings.ToLower(strings.TrimSpace(base))
	if b == "" {
		return false
	}
	if _, ok := protectedProcNames[b]; ok {
		return true
	}
	if strings.HasPrefix(b, "sshd:") || strings.HasPrefix(b, "sshd-") || strings.HasPrefix(b, "systemd-") || strings.HasPrefix(b, "containerd-shim") {
		return true
	}
	return false
}

// CanAutoFreeze strictly forbids Auto-Freeze on protected system processes or
// interactive owner SSH sessions (pts/* with sshd lineage).
func (g *Guard) CanAutoFreeze(pid int, procName string, isInteractive bool) bool {
	if pid <= 1 {
		return false
	}
	if g.IsProtectedProcess(pid, procName, isInteractive) {
		return false
	}
	if g.IsInteractiveOwnerProcess(pid) {
		return false
	}
	return true
}

// IsInteractiveOwnerProcess inspects /proc/<pid> TTY and PPID lineage to detect
// processes attached to an interactive SSH pseudo-terminal (pts/*).
func (g *Guard) IsInteractiveOwnerProcess(pid int) bool {
	if pid <= 1 {
		return false
	}
	g.mu.RLock()
	procRoot := g.procRoot
	g.mu.RUnlock()

	if hasPTY(procRoot, pid) {
		if g.hasSSHLineage(procRoot, pid) {
			return true
		}
	}
	return false
}

func hasPTY(procRoot string, pid int) bool {
	// Fast check: fd/0, fd/1, fd/2 pointing to /dev/pts/*
	for _, fd := range []string{"0", "1", "2"} {
		target, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "fd", fd))
		if err == nil && strings.Contains(target, "/dev/pts/") {
			return true
		}
	}
	// Fallback: check synthetic/test tty file if present.
	if data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "tty")); err == nil {
		s := strings.TrimSpace(string(data))
		if strings.HasPrefix(s, "pts/") || strings.Contains(s, "/dev/pts/") {
			return true
		}
	}
	return false
}

var trustedSSHDBinaries = map[string]struct{}{
	"/usr/sbin/sshd":                    {},
	"/usr/bin/sshd":                     {},
	"/sbin/sshd":                        {},
	"/bin/sshd":                         {},
	"/usr/lib/openssh/sshd-session":     {},
	"/usr/libexec/openssh/sshd-session": {},
	"/usr/libexec/sshd-session":         {},
}

func isTrustedRootSSHD(procRoot string, pid int) bool {
	if pid <= 1 {
		return false
	}
	exe, err := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe"))
	if err != nil {
		return false
	}
	if strings.HasSuffix(exe, " (deleted)") {
		// Only accept an upgraded "(deleted)" sshd binary when kernel-managed /proc/<pid>/cgroup
		// proves it belongs to ssh.service/sshd.service (preventing deleted-binary spoofing).
		stripped := filepath.Clean(strings.TrimSuffix(exe, " (deleted)"))
		if !filepath.IsAbs(stripped) {
			return false
		}
		if _, ok := trustedSSHDBinaries[stripped]; !ok {
			return false
		}
		if !isSSHServiceCgroup(procRoot, pid) {
			return false
		}
		realUID, effUID, uidOK := readProcUIDs(procRoot, pid)
		return uidOK && realUID == 0 && effUID == 0
	}
	cleanExe := filepath.Clean(exe)
	if !filepath.IsAbs(cleanExe) {
		return false
	}
	if _, ok := trustedSSHDBinaries[cleanExe]; !ok {
		return false
	}
	realUID, effUID, uidOK := readProcUIDs(procRoot, pid)
	return uidOK && realUID == 0 && effUID == 0
}

func (g *Guard) hasSSHLineage(procRoot string, pid int) bool {
	// Never trust /proc/<pid>/status Name: (prctl-spoofable), never trust child/shell
	// /proc/<pid>/environ SSH_CONNECTION (spoofable via `exec env SSH_CONNECTION="127.0.0.1 ..."`),
	// and never inspect cur == pid at depth 0; walk strict ancestors starting from ppid (depth >= 1).
	ppid, err := readProcPPID(procRoot, pid)
	if err != nil || ppid <= 1 || ppid == pid {
		return false
	}
	visited := map[int]struct{}{pid: {}}
	cur := ppid
	sshdPID := 0
	for depth := 1; depth <= 16 && cur > 1; depth++ {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}

		if isTrustedRootSSHD(procRoot, cur) {
			sshdPID = cur
			break
		}

		nextPPID, err := readProcPPID(procRoot, cur)
		if err != nil || nextPPID <= 1 || nextPPID == cur {
			break
		}
		cur = nextPPID
	}
	if sshdPID <= 1 {
		return false
	}

	// Extract the real SSH client peer IP from the verified root sshd ancestor's
	// actual established TCP socket fd (/proc/<sshd_pid>/fd/* -> socket:[inode]
	// matched in /proc/net/tcp and /proc/net/tcp6).
	peerIPs := readSSHDPeerIPs(procRoot, sshdPID, g.SSHPorts())
	if len(peerIPs) > 0 {
		for _, peerIP := range peerIPs {
			if !g.IsOwnerIP(peerIP) {
				return false
			}
		}
		return true
	}

	// No established TCP socket inode found on the verified root sshd ancestor:
	// fail closed when owner key fingerprints are configured.
	g.mu.RLock()
	hasFPs := len(g.ownerFPs) > 0
	g.mu.RUnlock()
	return !hasFPs
}

func readProcPPID(procRoot string, pid int) (int, error) {
	statusPath := filepath.Join(procRoot, strconv.Itoa(pid), "status")
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "PPid:") {
			ppid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
			if err != nil {
				return 0, err
			}
			return ppid, nil
		}
	}
	return 0, fmt.Errorf("PPid not found in %s", statusPath)
}

// readProcUIDs parses the real and effective UIDs from /proc/<pid>/status ("Uid:\t<r> <e> <s> <fs>").
func readProcUIDs(procRoot string, pid int) (realUID, effUID int, ok bool) {
	r, e, ok, _ := readProcUIDsErr(procRoot, pid)
	return r, e, ok
}

func readProcUIDsErr(procRoot string, pid int) (realUID, effUID int, ok bool, err error) {
	statusPath := filepath.Join(procRoot, strconv.Itoa(pid), "status")
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return -1, -1, false, err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) < 2 {
			return -1, -1, false, nil
		}
		r, err1 := strconv.Atoi(fields[0])
		e, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || r < 0 || e < 0 {
			return -1, -1, false, nil
		}
		return r, e, true, nil
	}
	return -1, -1, false, nil
}

// readSSHDPeerIPs resolves established TCP peer IPs owned by sshdPID by inspecting
// /proc/<sshdPID>/fd/* for `socket:[inode]` links and matching those inodes against
// /proc/<sshdPID>/net/tcp{,6} (falling back to /proc/net/tcp{,6}).
func readSSHDPeerIPs(procRoot string, sshdPID int, sshPorts []int) []string {
	fdDir := filepath.Join(procRoot, strconv.Itoa(sshdPID), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil || len(entries) == 0 {
		return nil
	}
	inodes := make(map[string]struct{})
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inode := target[len("socket:[") : len(target)-1]
			if inode != "" && inode != "0" {
				inodes[inode] = struct{}{}
			}
		}
	}
	if len(inodes) == 0 {
		return nil
	}

	sshPortSet := map[int]struct{}{22: {}}
	for _, p := range sshPorts {
		if p > 0 && p <= 65535 {
			sshPortSet[p] = struct{}{}
		}
	}

	var sshPortPeers []string
	var allPeers []string
	seenSSH := make(map[string]struct{})
	seenAll := make(map[string]struct{})

	readTable := func(name string, ipv6 bool) {
		data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(sshdPID), "net", name))
		if err != nil {
			data, err = os.ReadFile(filepath.Join(procRoot, "net", name))
			if err != nil {
				return
			}
		}
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		first := true
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if first {
				first = false
				if strings.HasPrefix(line, "sl") {
					continue
				}
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			// Column 3 is TCP state ("01" = TCP_ESTABLISHED); column 9 is socket inode.
			if fields[3] != "01" {
				continue
			}
			if _, ok := inodes[fields[9]]; !ok {
				continue
			}
			_, localPort, lOK := parseProcNetAddr(fields[1], ipv6)
			remAddr, remPort, rOK := parseProcNetAddr(fields[2], ipv6)
			if !lOK || !rOK || remPort == 0 || !remAddr.IsValid() || remAddr.IsUnspecified() {
				continue
			}
			peerIP := remAddr.Unmap().String()
			if _, dup := seenAll[peerIP]; !dup {
				seenAll[peerIP] = struct{}{}
				allPeers = append(allPeers, peerIP)
			}
			if _, isSSHPort := sshPortSet[int(localPort)]; isSSHPort {
				if _, dup := seenSSH[peerIP]; !dup {
					seenSSH[peerIP] = struct{}{}
					sshPortPeers = append(sshPortPeers, peerIP)
				}
			}
		}
	}

	readTable("tcp", false)
	readTable("tcp6", true)

	if len(sshPortPeers) > 0 {
		return sshPortPeers
	}
	return allPeers
}

func parseProcNetAddr(hexAddrPort string, ipv6 bool) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(hexAddrPort, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !ipv6 {
		if len(ipHex) != 8 {
			return netip.Addr{}, 0, false
		}
		v, err := strconv.ParseUint(ipHex, 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrFrom4(b), uint16(portVal), true
	}
	if len(ipHex) != 32 {
		return netip.Addr{}, 0, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		w, err := strconv.ParseUint(ipHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(b[i*4:i*4+4], uint32(w))
	}
	return netip.AddrFrom16(b).Unmap(), uint16(portVal), true
}

var reWhoParenIP = regexp.MustCompile(`\(([0-9a-fA-F.:]+)\)`)

func defaultWhoOutput() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "who").Output()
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

func scanDangerous(s string) error {
	if s == "" {
		return nil
	}
	for _, re := range dangerousPatterns {
		if re.MatchString(s) {
			return fmt.Errorf("%w: matched forbidden pattern in %q", ErrDangerousAction, s)
		}
	}
	return nil
}

// IsValidSystemdUnit validates that unit is a literal systemd unit identifier
// without leading dashes, path traversal, or shell/systemd globs (*, ?, [, ]).
func IsValidSystemdUnit(unit string) bool {
	u := strings.TrimSpace(unit)
	if u == "" || strings.HasPrefix(u, "-") || u == "." || u == ".." || strings.Contains(u, "..") {
		return false
	}
	return reValidSystemdUnit.MatchString(u)
}

// IsAllowedSystemdActionUnit validates that unit is a valid systemd identifier
// restricted to .service, .socket, .timer (or unsuffixed service names) — explicitly
// rejecting .target, .slice, .mount, .scope, and other host-wide unit types.
func IsAllowedSystemdActionUnit(unit string) bool {
	if !IsValidSystemdUnit(unit) {
		return false
	}
	u := strings.ToLower(strings.TrimSpace(unit))
	if strings.HasSuffix(u, ".service") || strings.HasSuffix(u, ".socket") || strings.HasSuffix(u, ".timer") {
		return true
	}
	for _, bad := range disallowedSystemdUnitSuffixes {
		if strings.HasSuffix(u, bad) {
			return false
		}
	}
	return true
}

func stripSystemdActionSuffix(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".service")
	n = strings.TrimSuffix(n, ".socket")
	n = strings.TrimSuffix(n, ".timer")
	return n
}

func isProtectedService(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if _, ok := protectedServices[n]; ok {
		return true
	}
	trimmed := stripSystemdActionSuffix(n)
	if _, ok := protectedServices[trimmed]; ok {
		return true
	}
	if strings.HasPrefix(trimmed, "wg-quick@") ||
		strings.HasPrefix(trimmed, "postgresql@") ||
		strings.HasPrefix(trimmed, "postgresql-") {
		return true
	}
	return false
}

func isDangerousSystemdUnit(name string) bool {
	trimmed := stripSystemdActionSuffix(name)
	_, ok := dangerousSystemdUnits[trimmed]
	return ok
}

func isVigilService(name string) bool {
	trimmed := stripSystemdActionSuffix(name)
	return trimmed == "vigil"
}

func isProtectedPackage(pkg string) bool {
	_, ok := protectedPackages[strings.ToLower(strings.TrimSpace(pkg))]
	return ok
}

func parsePortTarget(target string, params map[string]any) int {
	if p, ok := params["port"]; ok {
		switch v := p.(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return int(n)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(target)); err == nil {
		return n
	}
	return 0
}

func parsePIDTarget(target string, params map[string]any) int {
	if p, ok := params["pid"]; ok {
		switch v := p.(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return int(n)
			}
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(target)); err == nil {
		return n
	}
	return 0
}

func stringParam(params map[string]any, key string) string {
	if params == nil {
		return ""
	}
	if v, ok := params[key].(string); ok {
		return v
	}
	return ""
}

func boolParam(params map[string]any, key string) bool {
	if params == nil {
		return false
	}
	if v, ok := params[key].(bool); ok {
		return v
	}
	return false
}
