package policy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execsafe"
)

var (
	// ErrAntiLockout indicates an action violates a hard-coded anti-lockout invariant.
	ErrAntiLockout = errors.New("policy: anti-lockout invariant violated")
	// ErrDangerousAction indicates an action contains disallowed raw shell or destructive patterns.
	ErrDangerousAction = errors.New("policy: dangerous or raw-shell action rejected")
)

var (
	// Strict systemd unit identifier (rejects shell/systemd globs *, ?, [, ], whitespace).
	reValidSystemdUnit = regexp.MustCompile(`^[A-Za-z0-9@_.:-]+$`)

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

	protectedServices = map[string]struct{}{
		"ssh":                                   {},
		"sshd":                                  {},
		"ssh.service":                           {},
		"sshd.service":                          {},
		"ssh.socket":                            {},
		"sshd.socket":                           {},
		"systemd":                               {},
		"systemd-journald":                      {},
		"systemd-journald.socket":               {},
		"systemd-networkd":                      {},
		"systemd-networkd.socket":               {},
		"systemd-resolved":                      {},
		"systemd-logind":                        {},
		"systemd-logind.service":                {},
		"dbus":                                  {},
		"dbus.socket":                           {},
		"dbus-broker":                           {},
		"dbus-broker.service":                   {},
		"dbus-org.freedesktop.network1":         {},
		"dbus-org.freedesktop.network1.service": {},
		"dbus-org.freedesktop.resolve1":         {},
		"dbus-org.freedesktop.resolve1.service": {},
		"dbus-org.freedesktop.login1":           {},
		"dbus-org.freedesktop.login1.service":   {},
		"vigil":                                 {},
		"vigil.service":                         {},
		"vigil-execd":                           {},
		"vigil-execd.service":                   {},
		"vigil-agent":                           {},
		"vigil-agent.service":                   {},
		"vigil-hub":                             {},
		"vigil-hub.service":                     {},
		"tailscaled":                            {},
		"tailscaled.service":                    {},
		"networking":                            {},
		"networkmanager":                        {},
		"ufw":                                   {},
		"ufw.service":                           {},
		"nftables":                              {},
		"nftables.service":                      {},
		"firewalld":                             {},
		"firewalld.service":                     {},
		"netfilter-persistent":                  {},
		"netfilter-persistent.service":          {},
		"crowdsec":                              {},
		"crowdsec.service":                      {},
		"crowdsec-firewall-bouncer":             {},
		"crowdsec-firewall-bouncer.service":     {},
		"fail2ban":                              {},
		"fail2ban.service":                      {},
		"docker":                                {},
		"docker.service":                        {},
		"docker.socket":                         {},
		"dockerd":                               {},
		"dockerd.service":                       {},
		"containerd":                            {},
		"containerd.service":                    {},
		"postgresql":                            {},
		"postgresql.service":                    {},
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
)

// Guard implements core.PolicyGuard with hard-coded anti-lockout invariants,
// owner SSH key fingerprint whitelisting, and TTY/PPID lineage protection.
type Guard struct {
	mu                sync.RWMutex
	cfg               *config.Config
	ownerIPs          map[string]whitelistEntry
	ownerSeenEver     map[string]time.Time
	ownerKeyLoginIPs  map[string]time.Time
	ownerSessionIPs   map[string]time.Time
	revokedOwnerIPs   map[string]time.Time
	ownerCIDRs        []netip.Prefix
	protectedInfraIPs map[string]struct{}
	protectedInfraPFX []netip.Prefix
	ownerFPs          map[string]struct{}
	activeSSHIPsFn    func() []string
	whoOutputFn       func() (string, error)
	wgSubnetsFn       func() []netip.Prefix
	tailscaleActiveFn func() bool
	dockerInspectFn   func(ctx context.Context, target string) (name, image, id string, err error)
	systemdShowFn     func(ctx context.Context, unit string) (id string, names []string, err error)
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
		cfg:               cfg,
		ownerIPs:          make(map[string]whitelistEntry),
		ownerSeenEver:     make(map[string]time.Time),
		ownerKeyLoginIPs:  make(map[string]time.Time),
		ownerSessionIPs:   make(map[string]time.Time),
		revokedOwnerIPs:   make(map[string]time.Time),
		protectedInfraIPs: make(map[string]struct{}),
		ownerFPs:          make(map[string]struct{}),
		procRoot:          "/proc",
		nowFn:             time.Now,
		selfPID:           os.Getpid(),
		selfUID:           os.Getuid(),
		selfExe:           resolveSelfExe(),
		sshPort:           primarySSH,
		sshPorts:          sshPorts,
		protectedPorts:    make(map[int]string),
		whoOutputFn:       defaultWhoOutput,
		dockerInspectFn:   defaultDockerInspect,
		systemdShowFn:     defaultSystemdShow,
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

// ProcRoot returns the configured /proc root directory (defaults to "/proc").
func (g *Guard) ProcRoot() string {
	g.mu.RLock()
	root := g.procRoot
	g.mu.RUnlock()
	if strings.TrimSpace(root) == "" {
		return "/proc"
	}
	return root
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

// SetSystemdShowFunc overrides systemd unit alias resolution (`systemctl show --property=Id,Names --value -- <unit>`).
func (g *Guard) SetSystemdShowFunc(fn func(ctx context.Context, unit string) (id string, names []string, err error)) {
	g.mu.Lock()
	g.systemdShowFn = fn
	g.mu.Unlock()
}

// SetSelfCgroupFunc overrides own container ID lookup from /proc/self/cgroup (for unit tests).
func (g *Guard) SetSelfCgroupFunc(fn func() string) {
	g.mu.Lock()
	g.selfCgroupFn = fn
	g.mu.Unlock()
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
		seenUnits := make(map[string]struct{}, 2)
		for _, u := range []string{tgt, unitParam} {
			if u == "" {
				continue
			}
			if _, dup := seenUnits[u]; dup {
				continue
			}
			seenUnits[u] = struct{}{}
			if err := g.checkSystemdUnit(op, u); err != nil {
				return err
			}
		}

	case "stop_service", "disable_service":
		if tgt != "" {
			op := "stop"
			if act == "disable_service" {
				op = "disable"
			}
			if err := g.checkSystemdUnit(op, tgt); err != nil {
				return err
			}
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
			if IsKernelPackageName(rawPkg) {
				return fmt.Errorf("%w: kernel package %q requires manual maintenance upgrade & host reboot", ErrDangerousAction, rawPkg)
			}
		}
	}

	return nil
}

// IsValidPackageName reports whether pkg is a strict Linux package name
// without trailing apt-get modifiers ('-' / '+') or shell/flag characters.
func IsValidPackageName(pkg string) bool {
	return reStrictPkgName.MatchString(pkg)
}

// IsKernelPackageName reports whether pkg refers to a host OS kernel image/headers
// package whose upgrade requires a host reboot rather than a live service-safe patch.
func IsKernelPackageName(pkg string) bool {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if p == "" {
		return false
	}
	switch p {
	case "linux", "kernel", "pve-kernel", "proxmox-kernel", "proxmox-default-kernel":
		return true
	}
	for _, prefix := range []string{
		// Debian / Ubuntu core & flavor kernels
		"linux-image",
		"linux-headers",
		"linux-generic",
		"linux-virtual",
		"linux-modules",
		"linux-signed",
		"linux-base",
		"linux-aws",
		"linux-gcp",
		"linux-gke",
		"linux-azure",
		"linux-hwe",
		"linux-cloud-tools",
		"linux-tools",
		"linux-kvm",
		"linux-lowlatency",
		"linux-oem",
		"linux-oracle",
		"linux-raspi",
		"linux-ibm",
		"linux-intel",
		"linux-nvidia",
		"linux-realtime",
		"linux-starfive",
		// Alpine / Arch kernel flavors
		"linux-lts",
		"linux-virt",
		"linux-edge",
		"linux-rpi",
		"linux-vanilla",
		"linux-hardened",
		"linux-zen",
		// Proxmox VE kernels
		"pve-kernel-",
		"proxmox-kernel-",
		"proxmox-default-kernel",
		// RHEL / Rocky / Alma / Fedora / SUSE kernels
		"kernel-",
	} {
		if strings.HasPrefix(p, prefix) {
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
		strings.HasPrefix(trimmed, "postgresql-") ||
		strings.HasPrefix(trimmed, "vigil@") ||
		strings.HasPrefix(trimmed, "vigil-execd@") ||
		strings.HasPrefix(trimmed, "vigil-agent@") ||
		strings.HasPrefix(trimmed, "vigil-hub@") ||
		strings.HasPrefix(trimmed, "sshd@") ||
		strings.HasPrefix(trimmed, "ssh@") {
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
	return trimmed == "vigil" ||
		trimmed == "vigil-execd" ||
		trimmed == "vigil-agent" ||
		trimmed == "vigil-hub" ||
		strings.HasPrefix(trimmed, "vigil@") ||
		strings.HasPrefix(trimmed, "vigil-execd@") ||
		strings.HasPrefix(trimmed, "vigil-agent@") ||
		strings.HasPrefix(trimmed, "vigil-hub@")
}

func defaultSystemdShow(ctx context.Context, unit string) (string, []string, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", nil, err
	}
	args := execsafe.WithEndOfOptions([]string{"show", "--property=Id,Names", "--value"}, unit)
	cmd, err := execsafe.CommandContext(ctx, []string{"systemctl"}, "systemctl", args...)
	if err != nil {
		return "", nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return "", nil, err
	}
	id, names := ParseSystemdShowOutput(string(out))
	if id == "" && len(names) == 0 {
		return "", nil, fmt.Errorf("empty systemctl show output for %q", unit)
	}
	return id, names, nil
}

// ParseSystemdShowOutput parses output of `systemctl show --property=Id,Names --value -- <unit>`
// into canonical Id and all space-separated Names aliases.
func ParseSystemdShowOutput(raw string) (string, []string) {
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return "", nil
	}
	id := strings.TrimSpace(strings.TrimPrefix(lines[0], "Id="))
	var names []string
	seen := make(map[string]struct{})
	addName := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" {
			return
		}
		if _, dup := seen[n]; dup {
			return
		}
		seen[n] = struct{}{}
		names = append(names, n)
	}
	if id != "" {
		// Guard against unexpected spaces in line 0.
		if f := strings.Fields(id); len(f) > 0 {
			id = f[0]
			for _, extra := range f {
				addName(extra)
			}
		}
	}
	for _, line := range lines[1:] {
		cleaned := strings.TrimSpace(strings.TrimPrefix(line, "Names="))
		for _, tok := range strings.Fields(cleaned) {
			addName(tok)
		}
	}
	return id, names
}

func checkSingleSystemdName(op, requestedUnit, cand string) error {
	if !IsValidSystemdUnit(cand) {
		return fmt.Errorf("%w: invalid systemd unit %q", ErrDangerousAction, cand)
	}
	if !IsAllowedSystemdActionUnit(cand) {
		return fmt.Errorf("%w: systemd unit type %q is not permitted (only .service, .socket, .timer allowed)", ErrAntiLockout, cand)
	}
	if isDangerousSystemdUnit(cand) {
		return fmt.Errorf("%w: refusing to %s dangerous systemd unit %q (requested %q)", ErrAntiLockout, op, cand, requestedUnit)
	}
	if op == "restart" && isVigilService(cand) {
		return fmt.Errorf("%w: refusing to restart vigil service %q (requested %q)", ErrAntiLockout, cand, requestedUnit)
	}
	if op == "stop" || op == "disable" || op == "mask" {
		if isProtectedService(cand) {
			return fmt.Errorf("%w: refusing to %s critical service %q (requested %q)", ErrAntiLockout, op, cand, requestedUnit)
		}
	}
	return nil
}

// CheckResolvedSystemdUnit validates requestedUnit together with its resolved canonical Id
// and ALL space-separated Names aliases against protected, vigil, and dangerous unit rules.
// Fails closed if neither id nor names is populated.
func CheckResolvedSystemdUnit(op, requestedUnit, id string, names []string) error {
	op = strings.ToLower(strings.TrimSpace(op))
	req := strings.TrimSpace(requestedUnit)
	if err := checkSingleSystemdName(op, req, req); err != nil {
		return err
	}

	candidates := make([]string, 0, 1+len(names))
	seen := map[string]struct{}{req: {}}
	addCand := func(raw string) {
		for _, tok := range strings.Fields(raw) {
			if tok == "" {
				continue
			}
			if _, dup := seen[tok]; dup {
				continue
			}
			seen[tok] = struct{}{}
			candidates = append(candidates, tok)
		}
	}
	addCand(id)
	for _, n := range names {
		addCand(n)
	}
	if strings.TrimSpace(id) == "" && len(names) == 0 {
		return fmt.Errorf("%w: refusing to %s systemd unit %q (unresolved alias metadata)", ErrAntiLockout, op, req)
	}
	for _, cand := range candidates {
		if err := checkSingleSystemdName(op, req, cand); err != nil {
			return err
		}
	}
	return nil
}

func (g *Guard) checkSystemdUnit(op, unit string) error {
	op = strings.ToLower(strings.TrimSpace(op))
	u := strings.TrimSpace(unit)
	if err := checkSingleSystemdName(op, u, u); err != nil {
		return err
	}

	g.mu.RLock()
	showFn := g.systemdShowFn
	g.mu.RUnlock()
	if showFn == nil {
		return fmt.Errorf("%w: refusing to %s systemd unit %q (systemd alias resolver unavailable)", ErrAntiLockout, op, u)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	id, names, err := showFn(ctx, u)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: refusing to %s systemd unit %q (alias resolution failed: %v)", ErrAntiLockout, op, u, err)
	}
	return CheckResolvedSystemdUnit(op, u, id, names)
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
