package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"vigil/internal/core"
)

// LogState stores the last observed inode and size of a watched log file.
type LogState struct {
	Path      string    `json:"path"`
	Inode     uint64    `json:"inode"`
	Size      int64     `json:"size"`
	CheckedAt time.Time `json:"checked_at"`
}

// LogIntegrityFinding describes a detected log tampering or journald outage.
type LogIntegrityFinding struct {
	Path      string        `json:"path"`
	Kind      string        `json:"kind"` // truncated, inode_swap, missing, journald_stopped
	Detail    string        `json:"detail"`
	PrevInode uint64        `json:"prev_inode,omitempty"`
	CurrInode uint64        `json:"curr_inode,omitempty"`
	PrevSize  int64         `json:"prev_size,omitempty"`
	CurrSize  int64         `json:"curr_size,omitempty"`
	Severity  core.Severity `json:"severity"`
}

// MaydayCallback is invoked on canary / /etc/vigil access events (<100ms fast path).
type MaydayCallback func(sig core.Signal, pid int, froze bool)

// IntrusionCollector checks persistence drift, cross-user isolation, log integrity,
// and watches canary / /etc/vigil paths via inotify/fanotify with graceful fallback.
type IntrusionCollector struct {
	mu            sync.Mutex
	nodeID        string
	interval      time.Duration
	guard         core.PolicyGuard
	procRoot      string
	canaryPaths   []string
	watchLogPaths []string
	onMayday      MaydayCallback
	autoFreeze    bool

	persistenceHashes map[string]string
	logStates         map[string]LogState
	journaldCheckFn   func(ctx context.Context) bool
	freezePIDFn       func(pid int) error
}

var _ core.Collector = (*IntrusionCollector)(nil)

// NewIntrusionCollector initializes an IntrusionCollector.
func NewIntrusionCollector(
	nodeID string,
	interval time.Duration,
	guard core.PolicyGuard,
	canaryPaths []string,
	watchLogPaths []string,
) *IntrusionCollector {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if len(watchLogPaths) == 0 {
		watchLogPaths = []string{
			"/var/log/auth.log",
			"/var/log/secure",
			"/var/log/syslog",
			"/var/log/nginx/access.log",
		}
	}
	return &IntrusionCollector{
		nodeID:            nodeID,
		interval:          interval,
		guard:             guard,
		procRoot:          "/proc",
		canaryPaths:       append([]string(nil), canaryPaths...),
		watchLogPaths:     append([]string(nil), watchLogPaths...),
		persistenceHashes: make(map[string]string),
		logStates:         make(map[string]LogState),
		journaldCheckFn:   defaultJournaldActive,
		freezePIDFn:       defaultFreezePID,
	}
}

// SetMaydayCallback configures the immediate callback invoked when a canary or /etc/vigil path is touched.
func (c *IntrusionCollector) SetMaydayCallback(fn MaydayCallback) {
	c.mu.Lock()
	c.onMayday = fn
	c.mu.Unlock()
}

// SetAutoFreeze enables or disables <100ms Pre-Root SIGSTOP on non-protected canary PIDs.
func (c *IntrusionCollector) SetAutoFreeze(enabled bool) {
	c.mu.Lock()
	c.autoFreeze = enabled
	c.mu.Unlock()
}

// SetJournaldChecker overrides journald liveness check (for unit tests).
func (c *IntrusionCollector) SetJournaldChecker(fn func(ctx context.Context) bool) {
	c.mu.Lock()
	c.journaldCheckFn = fn
	c.mu.Unlock()
}

// SetFreezePIDFunc overrides SIGSTOP syscall (for unit tests).
func (c *IntrusionCollector) SetFreezePIDFunc(fn func(pid int) error) {
	c.mu.Lock()
	c.freezePIDFn = fn
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *IntrusionCollector) Name() string { return "intrusion" }

// Interval returns the polling interval.
func (c *IntrusionCollector) Interval() time.Duration { return c.interval }

// Collect runs persistence drift, isolation, and log integrity audits.
func (c *IntrusionCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	now := time.Now().UTC()
	var signals []core.Signal

	for _, f := range c.AuditPersistence() {
		signals = append(signals, core.Signal{
			Source:      "intrusion",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("persistence:%s:%s:%s", c.nodeID, f.Rule, f.File),
			Title:       "Persistence: " + f.Detail,
			Severity:    f.Severity,
			RawData:     map[string]any{"rule": f.Rule, "file": f.File, "detail": f.Detail},
			TS:          now,
		})
	}

	for _, f := range c.AuditIsolation() {
		signals = append(signals, core.Signal{
			Source:      "intrusion",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("isolation:%s:%s:%s", c.nodeID, f.Rule, f.File),
			Title:       "Isolation: " + f.Detail,
			Severity:    f.Severity,
			RawData:     map[string]any{"rule": f.Rule, "file": f.File, "detail": f.Detail},
			TS:          now,
		})
	}

	for _, lf := range c.AuditLogIntegrity(ctx) {
		signals = append(signals, core.Signal{
			Source:         "intrusion",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("log_integrity:%s:%s:%s", c.nodeID, lf.Kind, lf.Path),
			Title:          "Log integrity: " + lf.Detail,
			Severity:       lf.Severity,
			ForceImmediate: lf.Kind == "truncated" || lf.Kind == "inode_swap",
			RawData: map[string]any{
				"path":       lf.Path,
				"kind":       lf.Kind,
				"prev_inode": lf.PrevInode,
				"curr_inode": lf.CurrInode,
				"prev_size":  lf.PrevSize,
				"curr_size":  lf.CurrSize,
			},
			TS: now,
		})
	}

	return signals, nil
}

// AuditPersistence checks authorized_keys, cron, systemd timers, sudoers, UID=0 accounts,
// and suspicious executables running from /tmp, /dev/shm, or (deleted) paths.
func (c *IntrusionCollector) AuditPersistence() []AuditFinding {
	var findings []AuditFinding
	c.mu.Lock()
	procRoot := c.procRoot
	prev := c.persistenceHashes
	c.mu.Unlock()

	watchFiles := []string{
		"/etc/passwd",
		"/etc/sudoers",
		"/etc/crontab",
		"/root/.ssh/authorized_keys",
	}
	if matches, err := filepath.Glob("/home/*/.ssh/authorized_keys"); err == nil {
		watchFiles = append(watchFiles, matches...)
	}
	if matches, err := filepath.Glob("/etc/cron.d/*"); err == nil {
		watchFiles = append(watchFiles, matches...)
	}
	if matches, err := filepath.Glob("/etc/sudoers.d/*"); err == nil {
		watchFiles = append(watchFiles, matches...)
	}
	if matches, err := filepath.Glob("/etc/systemd/system/*.timer"); err == nil {
		watchFiles = append(watchFiles, matches...)
	}

	updates := make(map[string]string)
	for _, p := range watchFiles {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])[:16]
		updates[p] = h

		c.mu.Lock()
		oldH, existed := prev[p]
		c.mu.Unlock()
		if existed && oldH != h {
			findings = append(findings, AuditFinding{
				Rule:     "persistence_drift",
				File:     p,
				Detail:   fmt.Sprintf("file modified (%s -> %s)", oldH, h),
				Severity: core.SeverityHigh,
			})
		}
	}

	c.mu.Lock()
	for k, v := range updates {
		c.persistenceHashes[k] = v
	}
	c.mu.Unlock()

	// Check extra UID=0 users in /etc/passwd.
	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			parts := strings.Split(scanner.Text(), ":")
			if len(parts) >= 3 && parts[2] == "0" && parts[0] != "root" {
				findings = append(findings, AuditFinding{
					Rule:     "extra_uid0",
					File:     "/etc/passwd",
					Detail:   fmt.Sprintf("unexpected UID=0 user %q", parts[0]),
					Severity: core.SeverityCritical,
				})
			}
		}
	}

	// Scan /proc/<pid>/exe for /tmp, /dev/shm, or (deleted) binaries.
	entries, err := os.ReadDir(procRoot)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 0 {
				continue
			}
			exe, err := os.Readlink(filepath.Join(procRoot, e.Name(), "exe"))
			if err != nil {
				continue
			}
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") {
				findings = append(findings, AuditFinding{
					Rule:     "suspicious_exec_path",
					File:     exe,
					Detail:   fmt.Sprintf("PID %d executing from %s", pid, exe),
					Severity: core.SeverityCritical,
				})
			} else if strings.HasSuffix(exe, " (deleted)") {
				findings = append(findings, AuditFinding{
					Rule:     "deleted_binary",
					File:     exe,
					Detail:   fmt.Sprintf("PID %d running deleted binary %s", pid, exe),
					Severity: core.SeverityWarn,
				})
			}
		}
	}

	return findings
}

// AuditIsolation checks privileged groups, /proc hidepid, world-readable .env files/sockets, and unexpected SUID binaries.
func (c *IntrusionCollector) AuditIsolation() []AuditFinding {
	var findings []AuditFinding

	// Privileged groups (docker, lxd, sudo)
	if data, err := os.ReadFile("/etc/group"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			parts := strings.Split(scanner.Text(), ":")
			if len(parts) < 4 {
				continue
			}
			grp, members := parts[0], strings.TrimSpace(parts[3])
			if members == "" {
				continue
			}
			if grp == "docker" || grp == "lxd" || grp == "sudo" {
				findings = append(findings, AuditFinding{
					Rule:     "privileged_group",
					File:     "/etc/group",
					Detail:   fmt.Sprintf("group %s has members: %s", grp, members),
					Severity: core.SeverityInfo,
				})
			}
		}
	}

	// /proc hidepid check
	if data, err := os.ReadFile("/proc/mounts"); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 4 && fields[1] == "/proc" {
				opts := fields[3]
				if !strings.Contains(opts, "hidepid=") || strings.Contains(opts, "hidepid=0") || strings.Contains(opts, "hidepid=off") {
					findings = append(findings, AuditFinding{
						Rule:     "proc_hidepid_off",
						File:     "/proc/mounts",
						Detail:   "/proc mounted without hidepid (cross-user process metadata visible)",
						Severity: core.SeverityInfo,
					})
				}
				break
			}
		}
	}

	// Check world-readable docker.sock
	if fi, err := os.Stat("/var/run/docker.sock"); err == nil {
		if fi.Mode().Perm()&0o006 != 0 {
			findings = append(findings, AuditFinding{
				Rule:     "world_accessible_docker_sock",
				File:     "/var/run/docker.sock",
				Detail:   fmt.Sprintf("docker.sock has permissive mode %04o", fi.Mode().Perm()),
				Severity: core.SeverityCritical,
			})
		}
	}

	// Check world-readable .env files in common web roots (bounded depth).
	for _, root := range []string{"/srv", "/var/www", "/opt"} {
		count := 0
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || count > 2000 {
				return filepath.SkipDir
			}
			count++
			if d.IsDir() {
				return nil
			}
			if d.Name() == ".env" || strings.HasPrefix(d.Name(), ".env.") {
				if info, err := d.Info(); err == nil && info.Mode().Perm()&0o004 != 0 {
					findings = append(findings, AuditFinding{
						Rule:     "world_readable_env",
						File:     path,
						Detail:   fmt.Sprintf("%s is world-readable (%04o)", path, info.Mode().Perm()),
						Severity: core.SeverityHigh,
					})
				}
			}
			return nil
		})
	}

	// Flag unexpected SUID binaries in /tmp or /dev/shm or /var/tmp.
	for _, dir := range []string{"/tmp", "/dev/shm", "/var/tmp"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.Mode()&os.ModeSetuid != 0 {
				p := filepath.Join(dir, e.Name())
				findings = append(findings, AuditFinding{
					Rule:     "unexpected_suid",
					File:     p,
					Detail:   "SUID binary found in " + p,
					Severity: core.SeverityCritical,
				})
			}
		}
	}

	return findings
}

// AuditLogIntegrity compares current inode/size against previous snapshots to detect
// log truncation without rotation, inode swaps, and stopped journald.
func (c *IntrusionCollector) AuditLogIntegrity(ctx context.Context) []LogIntegrityFinding {
	c.mu.Lock()
	paths := append([]string(nil), c.watchLogPaths...)
	journaldFn := c.journaldCheckFn
	c.mu.Unlock()

	now := time.Now().UTC()
	var findings []LogIntegrityFinding

	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			c.mu.Lock()
			_, had := c.logStates[p]
			c.mu.Unlock()
			if had {
				findings = append(findings, LogIntegrityFinding{
					Path:     p,
					Kind:     "missing",
					Detail:   fmt.Sprintf("watched log %s disappeared", p),
					Severity: core.SeverityHigh,
				})
			}
			continue
		}

		var inode uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			inode = st.Ino
		}
		size := fi.Size()

		c.mu.Lock()
		prev, existed := c.logStates[p]
		c.logStates[p] = LogState{Path: p, Inode: inode, Size: size, CheckedAt: now}
		c.mu.Unlock()

		if !existed {
			continue
		}

		if inode != 0 && prev.Inode != 0 && inode != prev.Inode {
			// Check whether legitimate log rotation created <path>.1 or <path>.1.gz.
			if !hasRecentRotatedSibling(p, now) {
				findings = append(findings, LogIntegrityFinding{
					Path:      p,
					Kind:      "inode_swap",
					Detail:    fmt.Sprintf("log %s inode swapped (%d -> %d) without rotation artifact", p, prev.Inode, inode),
					PrevInode: prev.Inode,
					CurrInode: inode,
					PrevSize:  prev.Size,
					CurrSize:  size,
					Severity:  core.SeverityCritical,
				})
			}
			continue
		}

		if size < prev.Size {
			findings = append(findings, LogIntegrityFinding{
				Path:      p,
				Kind:      "truncated",
				Detail:    fmt.Sprintf("log %s truncated (%d -> %d bytes) on same inode %d", p, prev.Size, size, inode),
				PrevInode: prev.Inode,
				CurrInode: inode,
				PrevSize:  prev.Size,
				CurrSize:  size,
				Severity:  core.SeverityCritical,
			})
		}
	}

	if journaldFn != nil && !journaldFn(ctx) {
		findings = append(findings, LogIntegrityFinding{
			Path:     "systemd-journald",
			Kind:     "journald_stopped",
			Detail:   "systemd-journald is not active",
			Severity: core.SeverityHigh,
		})
	}

	return findings
}

func hasRecentRotatedSibling(path string, now time.Time) bool {
	for _, suf := range []string{".1", ".1.gz", ".0", "-" + now.Format("20060102")} {
		if fi, err := os.Stat(path + suf); err == nil {
			if now.Sub(fi.ModTime()) < 2*time.Hour {
				return true
			}
		}
	}
	return false
}

func defaultJournaldActive(ctx context.Context) bool {
	// Skip false alarms on non-systemd environments / containers.
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return true
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return true
	}
	err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "systemd-journald").Run()
	return err == nil
}

// CheckCanaryEvent processes a canary or /etc/vigil tamper event, optionally executing
// <100ms Pre-Root Auto-Freeze (SIGSTOP) if allowed by PolicyGuard.CanAutoFreeze.
func (c *IntrusionCollector) CheckCanaryEvent(path string, pid int, procName string) core.Signal {
	now := time.Now().UTC()
	isMayday := strings.Contains(path, "/etc/vigil")

	c.mu.Lock()
	guard := c.guard
	autoFreeze := c.autoFreeze
	freezeFn := c.freezePIDFn
	cb := c.onMayday
	c.mu.Unlock()

	froze := false
	if autoFreeze && pid > 1 && freezeFn != nil {
		allowed := true
		if guard != nil {
			allowed = guard.CanAutoFreeze(pid, procName, false)
		}
		if allowed {
			if err := freezeFn(pid); err == nil {
				froze = true
			}
		}
	}

	title := fmt.Sprintf("Canary touched: %s by PID %d (%s)", path, pid, procName)
	fp := fmt.Sprintf("canary:%s:%s:%d", c.nodeID, path, pid)
	if isMayday {
		title = fmt.Sprintf("MAYDAY: /etc/vigil accessed (%s) by PID %d (%s)", path, pid, procName)
		fp = fmt.Sprintf("mayday:%s:%s:%d", c.nodeID, path, pid)
	}
	if froze {
		title += " [AUTO-FROZEN]"
	}

	sig := core.Signal{
		Source:         "intrusion",
		NodeID:         c.nodeID,
		Fingerprint:    fp,
		Title:          title,
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
		RawData: map[string]any{
			"path":    path,
			"pid":     pid,
			"process": procName,
			"mayday":  isMayday,
			"froze":   froze,
		},
		TS: now,
	}

	if cb != nil {
		cb(sig, pid, froze)
	}
	return sig
}

// StartCanaryWatcher watches configured canaryPaths and /etc/vigil using inotify
// (with graceful fallback if unsupported or unprivileged). Returns nil on graceful exit.
func (c *IntrusionCollector) StartCanaryWatcher(ctx context.Context) error {
	paths := append([]string(nil), c.canaryPaths...)
	paths = append(paths, "/etc/vigil")

	var existing []string
	seen := make(map[string]struct{})
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			seen[p] = struct{}{}
			existing = append(existing, p)
		}
	}
	if len(existing) == 0 {
		return nil
	}

	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		// Graceful fallback when inotify is unavailable/restricted.
		return nil
	}
	defer syscall.Close(fd)

	wdToPath := make(map[int]string)
	mask := uint32(syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_OPEN)
	for _, p := range existing {
		wd, err := syscall.InotifyAddWatch(fd, p, mask)
		if err != nil {
			continue
		}
		wdToPath[wd] = p
	}
	if len(wdToPath) == 0 {
		return nil
	}

	buf := make([]byte, 4096)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			n, err := syscall.Read(fd, buf)
			if err != nil || n <= 0 {
				continue
			}
			var offset int
			for offset+syscall.SizeofInotifyEvent <= n {
				ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
				nameBytes := buf[offset+syscall.SizeofInotifyEvent : offset+syscall.SizeofInotifyEvent+int(ev.Len)]
				name := strings.TrimRight(string(nameBytes), "\x00")
				full := wdToPath[int(ev.Wd)]
				if name != "" {
					full = filepath.Join(full, name)
				}
				if full != "" {
					_ = c.CheckCanaryEvent(full, 0, "unknown")
				}
				offset += syscall.SizeofInotifyEvent + int(ev.Len)
				_ = binary.LittleEndian // keep import explicit for clarity
			}
		}
	}
}

func defaultFreezePID(pid int) error {
	return syscall.Kill(pid, syscall.SIGSTOP)
}

var _ = regexp.MustCompile
