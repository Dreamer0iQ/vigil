package policy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var (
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

	protectedProcNames = map[string]struct{}{
		"systemd":          {},
		"init":             {},
		"sshd":             {},
		"sshd-session":     {},
		"vigil":            {},
		"vigil-execd":      {},
		"vigil-agent":      {},
		"vigil-hub":        {},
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
)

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
		stripped := filepath.Clean(strings.TrimSuffix(exe, " (deleted)"))
		if cgProt && uidOK && isSystemOrSelfUID(realUID, effUID, selfUID) {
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
		// Per-connection sshd / sshd-session processes moved into pam_systemd's session-*.scope
		// retain anti-lockout protection across `patch_package openssh-server` upgrades when
		// running as root or a system UID (<1000) from a trusted system sshd binary path.
		inSess, sessErr := isSessionScopeCgroup(procRoot, pid)
		if isPermissionErr(sessErr) {
			return true
		}
		if inSess && uidOK && isSystemOrRootUID(realUID) && isSystemOrRootUID(effUID) && filepath.IsAbs(stripped) {
			if _, ok := trustedSSHDBinaries[stripped]; ok {
				return true
			}
			if hasTrustedSystemPrefix(stripped) && (isSSHDProcName(filepath.Base(stripped)) || isSSHDProcName(readProcComm(procRoot, pid))) {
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
			lower := strings.ToLower(strings.TrimSpace(seg))
			switch lower {
			case "ssh.service", "sshd.service", "ssh.socket", "sshd.socket":
				return true
			}
			if (strings.HasSuffix(lower, ".service") || strings.HasSuffix(lower, ".socket")) &&
				(strings.HasPrefix(lower, "ssh@") || strings.HasPrefix(lower, "sshd@")) {
				return true
			}
		}
	}
	return false
}

// isSessionScopeCgroup reports whether /proc/<pid>/cgroup belongs to a systemd-logind
// session-*.scope cgroup (where pam_systemd places per-connection sshd/sshd-session processes).
func isSessionScopeCgroup(procRoot string, pid int) (bool, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false, err
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		parts := strings.SplitN(strings.TrimSpace(scanner.Text()), ":", 3)
		if len(parts) < 3 {
			continue
		}
		for _, seg := range strings.Split(parts[2], "/") {
			lower := strings.ToLower(strings.TrimSpace(seg))
			if strings.HasPrefix(lower, "session-") && strings.HasSuffix(lower, ".scope") && len(lower) > len("session-.scope") {
				return true, nil
			}
		}
	}
	return false, nil
}

func isSSHDProcName(name string) bool {
	b := strings.ToLower(strings.TrimSpace(name))
	if b == "sshd" || b == "sshd-session" {
		return true
	}
	return strings.HasPrefix(b, "sshd:") || strings.HasPrefix(b, "sshd-")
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

// CanAutoFreeze strictly forbids Auto-Freeze on protected system processes,
// interactive owner SSH sessions, or verified owner SSH descendant processes.
func (g *Guard) CanAutoFreeze(pid int, procName string, isInteractive bool) bool {
	if pid <= 1 {
		return false
	}
	if g.IsProtectedProcess(pid, procName, isInteractive) {
		return false
	}
	if g.IsInteractiveOwnerProcess(pid) || g.IsVerifiedOwnerSSHProcess(pid) {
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

// IsVerifiedOwnerSSHProcess strictly checks (without trusting PTY/comm/env)
// whether pid is a descendant of a verified root sshd process whose live
// established TCP peer socket IP(s) all belong to verified owner SSH sessions
// or explicit ownerCIDRs (never loopback, infra peers, or generic VPN ranges).
// Fails closed on missing sshd lineage, EACCES, or empty socket peer list.
func (g *Guard) IsVerifiedOwnerSSHProcess(pid int) bool {
	if pid <= 1 {
		return false
	}
	g.mu.RLock()
	procRoot := g.procRoot
	g.mu.RUnlock()

	sshdPID := g.findTrustedSSHDLineage(procRoot, pid)
	if sshdPID <= 1 {
		return false
	}
	peerIPs, peerErr := readSSHDPeerIPs(procRoot, sshdPID, g.SSHPorts())
	if peerErr != nil || len(peerIPs) == 0 {
		return false
	}
	for _, peerIP := range peerIPs {
		if !g.isVerifiedOwnerSessionPeerIP(peerIP) {
			return false
		}
	}
	return true
}

func (g *Guard) findTrustedSSHDLineage(procRoot string, pid int) int {
	// Never trust /proc/<pid>/status Name: (prctl-spoofable), never trust child/shell
	// /proc/<pid>/environ SSH_CONNECTION (spoofable via `exec env SSH_CONNECTION="127.0.0.1 ..."`),
	// and never inspect cur == pid at depth 0; walk strict ancestors starting from ppid (depth >= 1).
	ppid, err := readProcPPID(procRoot, pid)
	if err != nil || ppid <= 1 || ppid == pid {
		return 0
	}
	visited := map[int]struct{}{pid: {}}
	cur := ppid
	for depth := 1; depth <= 16 && cur > 1; depth++ {
		if _, seen := visited[cur]; seen {
			break
		}
		visited[cur] = struct{}{}

		if isTrustedRootSSHD(procRoot, cur) {
			return cur
		}

		nextPPID, err := readProcPPID(procRoot, cur)
		if err != nil || nextPPID <= 1 || nextPPID == cur {
			break
		}
		cur = nextPPID
	}
	return 0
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
		// Accept an upgraded "(deleted)" sshd/sshd-session binary when kernel-managed
		// /proc/<pid>/cgroup proves it belongs to ssh.service/sshd.service or pam_systemd's
		// session-*.scope (preventing deleted-binary spoofing outside those cgroups).
		stripped := filepath.Clean(strings.TrimSuffix(exe, " (deleted)"))
		if !filepath.IsAbs(stripped) {
			return false
		}
		if _, ok := trustedSSHDBinaries[stripped]; !ok {
			return false
		}
		inSess, _ := isSessionScopeCgroup(procRoot, pid)
		if !isSSHServiceCgroup(procRoot, pid) && !inSess {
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
	peerIPs, peerErr := readSSHDPeerIPs(procRoot, sshdPID, g.SSHPorts())
	if isPermissionErr(peerErr) {
		// Fail CLOSED on EACCES/EPERM reading /proc/<sshdPID>/fd so anti-lockout protects
		// interactive sessions under a verified root sshd ancestor rather than risking lockout.
		return true
	}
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
func readSSHDPeerIPs(procRoot string, sshdPID int, sshPorts []int) ([]string, error) {
	fdDir := filepath.Join(procRoot, strconv.Itoa(sshdPID), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		if isPermissionErr(err) {
			return nil, err
		}
		return nil, nil
	}
	if len(entries) == 0 {
		return nil, nil
	}
	inodes := make(map[string]struct{})
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fdDir, e.Name()))
		if err != nil {
			if isPermissionErr(err) {
				return nil, err
			}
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
		return nil, nil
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
		return sshPortPeers, nil
	}
	return allPeers, nil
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
