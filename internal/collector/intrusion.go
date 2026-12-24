package collector

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
	mu             sync.Mutex
	nodeID         string
	interval       time.Duration
	guard          core.PolicyGuard
	procRoot       string
	envRoots       []string
	canaryPaths    []string
	keyPaths       []string
	vigilConfigDir string
	defaultKeyDir  string
	defaultTLSDir  string
	watchLogPaths  []string
	onMayday       MaydayCallback
	autoFreeze     bool

	baselineStore          core.BaselineStore
	baselineLoaded         bool
	persistenceHashes      map[string]string
	persistenceInitialized bool
	persistenceGlobs       []string
	logStates              map[string]LogState
	selfWriteUntil         map[string]time.Time
	recentFanotifyEvents   map[string]time.Time
	journaldCheckFn        func(ctx context.Context) bool
	freezePIDFn            func(pid int) error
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
		nodeID:               nodeID,
		interval:             interval,
		guard:                guard,
		procRoot:             "/proc",
		envRoots:             []string{"/srv", "/var/www", "/opt"},
		canaryPaths:          append([]string(nil), canaryPaths...),
		vigilConfigDir:       "/etc/vigil",
		defaultKeyDir:        "/var/lib/vigil/keys",
		defaultTLSDir:        "/var/lib/vigil/tls",
		watchLogPaths:        append([]string(nil), watchLogPaths...),
		persistenceHashes:    make(map[string]string),
		logStates:            make(map[string]LogState),
		selfWriteUntil:       make(map[string]time.Time),
		recentFanotifyEvents: make(map[string]time.Time),
		journaldCheckFn:      defaultJournaldActive,
		freezePIDFn:          defaultFreezePID,
	}
}

// SetConfigDir configures the vigil config directory (such as filepath.Dir(cfgPath))
// watched by StartCanaryWatcher. Defaults to /etc/vigil when empty.
func (c *IntrusionCollector) SetConfigDir(dir string) {
	c.mu.Lock()
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		c.vigilConfigDir = "/etc/vigil"
	} else {
		c.vigilConfigDir = filepath.Clean(trimmed)
	}
	c.mu.Unlock()
}

// SetDataDir configures the vigil data directory whose keys/ and tls/ subdirectories
// are watched by StartCanaryWatcher for immediate MAYDAY alerts.
func (c *IntrusionCollector) SetDataDir(dir string) {
	c.mu.Lock()
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		c.defaultKeyDir = "/var/lib/vigil/keys"
		c.defaultTLSDir = "/var/lib/vigil/tls"
	} else {
		clean := filepath.Clean(trimmed)
		c.defaultKeyDir = filepath.Join(clean, "keys")
		c.defaultTLSDir = filepath.Join(clean, "tls")
	}
	c.mu.Unlock()
}

// SetKeyPath configures an Ed25519 identity key file or directory (such as cfg.Hub.KeyPath)
// whose directory is watched by StartCanaryWatcher for immediate MAYDAY alerts.
func (c *IntrusionCollector) SetKeyPath(keyPath string) {
	c.mu.Lock()
	trimmed := strings.TrimSpace(keyPath)
	if trimmed == "" {
		c.keyPaths = nil
	} else {
		c.keyPaths = []string{trimmed}
	}
	c.mu.Unlock()
}

// AddKeyPaths appends additional Ed25519/TLS key files or directories (such as <DataDir>/keys
// and <DataDir>/tls) to watch alongside /etc/vigil and /var/lib/vigil/{keys,tls}.
func (c *IntrusionCollector) AddKeyPaths(paths ...string) {
	c.mu.Lock()
	for _, p := range paths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			c.keyPaths = append(c.keyPaths, trimmed)
		}
	}
	c.mu.Unlock()
}

// SetBaselineStore attaches an optional persistent BaselineStore for saving and reloading
// persistence hash baselines ("persistence_hashes:" + nodeID) across daemon restarts.
func (c *IntrusionCollector) SetBaselineStore(s core.BaselineStore) {
	c.mu.Lock()
	c.baselineStore = s
	c.baselineLoaded = false
	c.mu.Unlock()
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

// defaultPersistencePaths returns the built-in static paths and globs monitored by AuditPersistence.
func defaultPersistencePaths() (staticPaths, globs []string) {
	return []string{
			"/etc/passwd",
			"/etc/sudoers",
			"/etc/crontab",
			"/etc/ld.so.preload",
			"/root/.ssh/authorized_keys",
		}, []string{
			"/home/*/.ssh/authorized_keys",
			"/etc/cron.d/*",
			"/var/spool/cron/crontabs/*",
			"/etc/sudoers.d/*",
			"/etc/systemd/system/*.timer",
			"/etc/systemd/system/*.service",
		}
}

func (c *IntrusionCollector) persistenceBaselineKey() string {
	return "persistence_hashes:" + c.nodeID
}

// AuditPersistence checks authorized_keys, cron/crontabs, systemd services/timers, ld.so.preload,
// sudoers, UID=0 accounts, and suspicious executables running from /tmp, /dev/shm, /memfd:, or (deleted) paths.
func (c *IntrusionCollector) AuditPersistence() []AuditFinding {
	findings := make([]AuditFinding, 0)
	c.mu.Lock()
	procRoot := c.procRoot
	bStore := c.baselineStore
	bLoaded := c.baselineLoaded
	customGlobs := append([]string(nil), c.persistenceGlobs...)
	c.mu.Unlock()

	if bStore != nil && !bLoaded {
		bctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		b, err := bStore.GetBaseline(bctx, c.persistenceBaselineKey())
		cancel()
		c.mu.Lock()
		if err == nil && b != nil && b.ValueJSON != "" {
			var loaded map[string]string
			if jerr := json.Unmarshal([]byte(b.ValueJSON), &loaded); jerr == nil && len(loaded) > 0 {
				for k, v := range loaded {
					if _, exists := c.persistenceHashes[k]; !exists {
						c.persistenceHashes[k] = v
					}
				}
				c.persistenceInitialized = true
			}
		}
		c.baselineLoaded = true
		c.mu.Unlock()
	}

	c.mu.Lock()
	initialized := c.persistenceInitialized
	prev := make(map[string]string, len(c.persistenceHashes))
	for k, v := range c.persistenceHashes {
		prev[k] = v
	}
	c.mu.Unlock()

	var watchFiles []string
	seenPath := make(map[string]struct{})
	addWatch := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seenPath[p]; dup {
			return
		}
		seenPath[p] = struct{}{}
		watchFiles = append(watchFiles, p)
	}
	if len(customGlobs) > 0 {
		for _, g := range customGlobs {
			if matches, err := filepath.Glob(g); err == nil {
				for _, m := range matches {
					addWatch(m)
				}
			}
		}
	} else {
		staticPaths, globs := defaultPersistencePaths()
		for _, p := range staticPaths {
			addWatch(p)
		}
		for _, g := range globs {
			if matches, err := filepath.Glob(g); err == nil {
				for _, m := range matches {
					addWatch(m)
				}
			}
		}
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

		oldH, existed := prev[p]
		if existed && oldH != h {
			findings = append(findings, AuditFinding{
				Rule:     "persistence_drift",
				File:     p,
				Detail:   fmt.Sprintf("file modified (%s -> %s)", oldH, h),
				Severity: core.SeverityHigh,
			})
		} else if !existed && initialized {
			findings = append(findings, AuditFinding{
				Rule:     "persistence_drift",
				File:     p,
				Detail:   fmt.Sprintf("new persistence file detected (%s)", h),
				Severity: core.SeverityHigh,
			})
		}
	}

	var snapshot map[string]string
	changed := !initialized && len(updates) > 0
	c.mu.Lock()
	for k, v := range updates {
		if c.persistenceHashes[k] != v {
			changed = true
		}
		c.persistenceHashes[k] = v
	}
	c.persistenceInitialized = true
	if bStore != nil && changed && len(c.persistenceHashes) > 0 {
		snapshot = make(map[string]string, len(c.persistenceHashes))
		for k, v := range c.persistenceHashes {
			snapshot[k] = v
		}
	}
	c.mu.Unlock()

	if bStore != nil && len(snapshot) > 0 {
		if encoded, err := json.Marshal(snapshot); err == nil {
			bctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = bStore.SetBaseline(bctx, c.persistenceBaselineKey(), string(encoded))
			cancel()
		}
	}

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

	// Scan /proc/<pid>/exe for /tmp, /dev/shm, /memfd:, or (deleted) binaries.
	selfPID := os.Getpid()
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
			if pid == selfPID {
				continue
			}
			exeLink := filepath.Join(procRoot, e.Name(), "exe")
			exe, err := os.Readlink(exeLink)
			if err != nil {
				continue
			}
			if sameFileIdentity("/proc/self/exe", exe) || sameFileIdentity("/proc/self/exe", exeLink) {
				continue
			}
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") ||
				strings.HasPrefix(exe, "/memfd:") || strings.HasPrefix(exe, "memfd:") {
				findings = append(findings, AuditFinding{
					Rule:     "suspicious_exec_path",
					File:     exe,
					Detail:   fmt.Sprintf("PID %d executing from %s", pid, exe),
					Severity: core.SeverityCritical,
				})
			} else if strings.HasSuffix(exe, " (deleted)") {
				basePath := strings.TrimSpace(strings.TrimSuffix(exe, " (deleted)"))
				if basePath == "" || basePath == "/" || filepath.Clean(basePath) == "/" {
					continue
				}
				comm := "unknown"
				if data, cerr := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm")); cerr == nil {
					if s := strings.TrimSpace(string(data)); s != "" {
						comm = s
					}
				}
				findings = append(findings, AuditFinding{
					Rule:     "deleted_binary",
					File:     exe,
					Detail:   fmt.Sprintf("PID %d (%s) running deleted binary %s", pid, comm, exe),
					Severity: core.SeverityInfo,
				})
			}
		}
	}

	return findings
}

var skippedEnvScanDirs = map[string]struct{}{
	"node_modules": {},
	".git":         {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"__pycache__":  {},
}

// AuditIsolation checks privileged groups, /proc hidepid, world-readable .env files/sockets, and unexpected SUID binaries.
func (c *IntrusionCollector) AuditIsolation() []AuditFinding {
	findings := make([]AuditFinding, 0)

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

	// Check world-readable .env files in common web roots (bounded depth & file budget).
	c.mu.Lock()
	envRoots := append([]string(nil), c.envRoots...)
	c.mu.Unlock()
	if len(envRoots) == 0 {
		envRoots = []string{"/srv", "/var/www", "/opt"}
	}
	const maxEnvWalkDepth = 4
	for _, root := range envRoots {
		cleanRoot := filepath.Clean(root)
		count := 0
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
			if count > 2000 {
				return filepath.SkipAll
			}
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			count++
			if d.IsDir() {
				if path != cleanRoot {
					if _, skip := skippedEnvScanDirs[d.Name()]; skip {
						return filepath.SkipDir
					}
					if rel, rerr := filepath.Rel(cleanRoot, path); rerr == nil {
						depth := strings.Count(rel, string(filepath.Separator)) + 1
						if depth > maxEnvWalkDepth {
							return filepath.SkipDir
						}
					}
				}
				return nil
			}
			if isSensitiveEnvFile(d.Name()) {
				// Use os.Stat (not d.Info/Lstat) so symlinks are checked by their resolved target mode.
				if info, serr := os.Stat(path); serr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o004 != 0 {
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

var envSensitiveTokens = map[string]struct{}{
	"local":      {},
	"prod":       {},
	"production": {},
	"staging":    {},
	"secret":     {},
	"secrets":    {},
	"live":       {},
}

var envTemplateTokens = map[string]struct{}{
	"example":   {},
	"examples":  {},
	"sample":    {},
	"samples":   {},
	"template":  {},
	"templates": {},
	"tmpl":      {},
	"dist":      {},
	"mock":      {},
	"mocks":     {},
	"schema":    {},
	"default":   {},
	"defaults":  {},
}

// isSensitiveEnvFile returns true for real .env files while ignoring
// template/example/sample/mock/dist/schema/default files. Any suffix containing
// an explicit live/secret environment token (local/prod/production/staging/secret/live)
// is never skipped.
func isSensitiveEnvFile(name string) bool {
	lower := strings.ToLower(name)
	if lower == ".env" {
		return true
	}
	if !strings.HasPrefix(lower, ".env.") {
		return false
	}
	suffix := lower[len(".env."):]
	if suffix == "" {
		return true
	}
	tokens := strings.FieldsFunc(suffix, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
	for _, tok := range tokens {
		if _, sensitive := envSensitiveTokens[tok]; sensitive {
			return true
		}
	}
	for _, tok := range tokens {
		if _, skip := envTemplateTokens[tok]; skip {
			return false
		}
	}
	return true
}

// AuditLogIntegrity compares current inode/size against previous snapshots to detect
// log truncation without rotation, inode swaps, and stopped journald.
func (c *IntrusionCollector) AuditLogIntegrity(ctx context.Context) []LogIntegrityFinding {
	c.mu.Lock()
	paths := append([]string(nil), c.watchLogPaths...)
	journaldFn := c.journaldCheckFn
	c.mu.Unlock()

	now := time.Now().UTC()
	findings := make([]LogIntegrityFinding, 0)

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
			if !hasRecentRotatedSibling(p, now, inode, prev.Size) {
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
			// Handle logrotate copytruncate: if a freshly rotated sibling exists within 120s,
			// treat the size reset as legitimate rotation rather than malicious truncation.
			if !hasRotatedSiblingWithin(p, now, 120*time.Second, inode, prev.Size) {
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

func hasRecentRotatedSibling(path string, now time.Time, liveInode uint64, prevSize int64) bool {
	return hasRotatedSiblingWithin(path, now, 2*time.Hour, liveInode, prevSize)
}

func isCompressedLogSibling(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".gz") ||
		strings.HasSuffix(lower, ".xz") ||
		strings.HasSuffix(lower, ".zst") ||
		strings.HasSuffix(lower, ".bz2")
}

func openRegularReadOnly(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, os.ErrInvalid
	}
	return f, nil
}

// minGzipUncompressedBytes computes the minimum number of real decompressed bytes a
// rotated .gz/.bz2 sibling must yield so 20-byte magic stubs and empty archives are rejected.
func minGzipUncompressedBytes(prevSize int64) int64 {
	if prevSize < 256 {
		req := prevSize / 2
		if req < 16 {
			req = 16
		}
		return req
	}
	req := prevSize / 4
	if req < 256 {
		req = 256
	}
	if req > 65536 {
		req = 65536
	}
	return req
}

func readMinUncompressedBytes(r io.Reader, minReq int64) bool {
	var total int64
	buf := make([]byte, 8192)
	for total < minReq {
		want := minReq - total
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, rerr := r.Read(buf[:want])
		if n > 0 {
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total >= minReq
			}
			return false
		}
	}
	return total >= minReq
}

// hasValidGzipSibling opens path as a regular file, decompresses it via compress/gzip.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without header or DEFLATE stream errors. Reading is bounded to minRequired bytes (<=64 KiB)
// so large rotated logs or gzip bombs cannot cause excessive CPU or memory usage.
func hasValidGzipSibling(path string, prevSize int64) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer func() { _ = gz.Close() }()

	return readMinUncompressedBytes(gz, minGzipUncompressedBytes(prevSize))
}

// hasValidBzip2Sibling opens path as a regular file, decompresses it via compress/bzip2.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without bzip2 header or stream errors (bounded to <=64 KiB).
func hasValidBzip2Sibling(path string, prevSize int64) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	bz := bzip2.NewReader(f)
	return readMinUncompressedBytes(bz, minGzipUncompressedBytes(prevSize))
}

const (
	compressedEntropySampleBytes = 65536
	minCompressedPayloadEntropy  = 5.0
	maxCompressedPayloadZeroRate = 0.50
)

// shannonEntropyAndZeroRatio computes the Shannon entropy (in bits/byte, 0..8) and zero-byte
// fraction (0..1) of payload.
func shannonEntropyAndZeroRatio(payload []byte) (entropy float64, zeroRatio float64) {
	n := len(payload)
	if n == 0 {
		return 0, 1
	}
	var freq [256]int
	for _, b := range payload {
		freq[b]++
	}
	nf := float64(n)
	zeroRatio = float64(freq[0]) / nf
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / nf
		entropy -= p * math.Log2(p)
	}
	return entropy, zeroRatio
}

// hasValidHighEntropyCompressedSibling verifies magic bytes for .zst/.xz rotated siblings
// and checks up to 64 KiB of compressed payload past the header for realistic Shannon entropy
// (>= 5.0 bits/byte) and zero-byte ratio (<= 50%), defeating magic+zeros / repeated-byte stubs.
func hasValidHighEntropyCompressedSibling(path string) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	var hdr [6]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false
	}
	lower := strings.ToLower(path)
	var magicLen int
	switch {
	case strings.HasSuffix(lower, ".xz"):
		if n < 6 || !bytes.Equal(hdr[:6], []byte{0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00}) {
			return false
		}
		magicLen = 6
	case strings.HasSuffix(lower, ".zst"):
		if n < 4 || !bytes.Equal(hdr[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) {
			return false
		}
		magicLen = 4
	default:
		return false
	}

	payload := make([]byte, 0, compressedEntropySampleBytes)
	if n > magicLen {
		payload = append(payload, hdr[magicLen:n]...)
	}
	rest := make([]byte, compressedEntropySampleBytes-len(payload))
	nr, rerr := io.ReadFull(f, rest)
	if nr > 0 {
		payload = append(payload, rest[:nr]...)
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return false
	}
	if len(payload) == 0 {
		return false
	}

	entropy, zeroRatio := shannonEntropyAndZeroRatio(payload)
	return zeroRatio <= maxCompressedPayloadZeroRate && entropy >= minCompressedPayloadEntropy
}

// minCompressedSiblingSize computes the minimum on-disk compressed byte floor for
// non-gzip rotated siblings (.zst/.xz) so tiny header-only stubs are rejected.
func minCompressedSiblingSize(prevSize int64) int64 {
	req := int64(128)
	if prevSize > 4096 {
		scaled := prevSize / 64
		if scaled > 4096 {
			scaled = 4096
		}
		if scaled > req {
			req = scaled
		}
	}
	return req
}

func hasRotatedSiblingWithin(path string, now time.Time, maxAge time.Duration, liveInode uint64, prevSize int64) bool {
	today := now.Format("20060102")
	yesterday := now.AddDate(0, 0, -1).Format("20060102")
	candidates := []string{
		path + ".1",
		path + ".1.gz",
		path + ".1.xz",
		path + ".1.zst",
		path + ".1.bz2",
		path + ".0",
		path + "-" + today,
		path + "-" + yesterday,
	}
	for _, pat := range []string{
		path + "-" + today + "*",
		path + "-" + yesterday + "*",
	} {
		if matches, err := filepath.Glob(pat); err == nil {
			candidates = append(candidates, matches...)
		}
	}
	minUncompressed := prevSize / 4
	if minUncompressed < 1 {
		minUncompressed = 1
	}
	for _, cand := range candidates {
		fi, err := os.Lstat(cand)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && liveInode != 0 && st.Ino == liveInode {
			continue
		}
		age := now.Sub(fi.ModTime())
		if age < -time.Minute || age > maxAge {
			continue
		}
		if isCompressedLogSibling(cand) {
			lowerCand := strings.ToLower(cand)
			switch {
			case strings.HasSuffix(lowerCand, ".gz"):
				if !hasValidGzipSibling(cand, prevSize) {
					continue
				}
				return true
			case strings.HasSuffix(lowerCand, ".bz2"):
				if !hasValidBzip2Sibling(cand, prevSize) {
					continue
				}
				return true
			default: // .zst, .xz
				if fi.Size() < minCompressedSiblingSize(prevSize) || !hasValidHighEntropyCompressedSibling(cand) {
					continue
				}
				return true
			}
		}
		if fi.Size() < minUncompressed {
			continue
		}
		return true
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

// CheckCanaryEvent processes a canary, /etc/vigil, or Ed25519 key tamper event, optionally executing
// <100ms Pre-Root Auto-Freeze (cgroup.freeze / SIGSTOP) if allowed by PolicyGuard.CanAutoFreeze.
// Direct callers default to treating the event as a write/tamper access; kernel watchers call
// CheckCanaryEventWithAccess to distinguish read-only config.yaml opens from writes/metadata changes.
func (c *IntrusionCollector) CheckCanaryEvent(path string, pid int, procName string) core.Signal {
	return c.CheckCanaryEventWithAccess(path, pid, procName, true)
}

// CheckCanaryEventWithAccess processes a canary, vigil config, or key access event with explicit
// write/metadata vs read-only classification.
//
// Security invariants:
//   - vigil.env, keys/*, *.key, *.pem, explicit canary paths, and any write/metadata change
//     ALWAYS remain SeverityCritical with ForceImmediate=true and invoke the MAYDAY fast-path.
//   - Read-only opens of config.yaml (or its parent config dir) downgrade to non-ForceImmediate
//     SeverityInfo with a coalesced fingerprint (without ephemeral :pid) and do NOT auto-freeze
//     or invoke the critical MAYDAY callback.
func (c *IntrusionCollector) CheckCanaryEventWithAccess(path string, pid int, procName string, isWriteOrMeta bool) core.Signal {
	now := time.Now().UTC()
	isConfigMayday := c.isWatchedConfigPath(path)
	isKeyMayday := c.isProtectedKeyPath(path)
	isConfigReadOnly := !isWriteOrMeta && c.isWatchedConfigReadSafePath(path) && !c.isPrivateKeyOrKeysDirPath(path)
	isMayday := (isConfigMayday || isKeyMayday) && !isConfigReadOnly

	c.mu.Lock()
	guard := c.guard
	autoFreeze := c.autoFreeze
	freezeFn := c.freezePIDFn
	cb := c.onMayday
	c.mu.Unlock()

	froze := false
	if autoFreeze && !isConfigReadOnly && pid > 1 && freezeFn != nil {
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

	accessKind := "write"
	if !isWriteOrMeta {
		accessKind = "read"
	}

	severity := core.SeverityCritical
	forceImmediate := true
	title := fmt.Sprintf("Canary touched: %s by PID %d (%s)", path, pid, procName)
	fp := fmt.Sprintf("canary:%s:%s:%d", c.nodeID, path, pid)
	if isConfigReadOnly {
		severity = core.SeverityInfo
		forceImmediate = false
		title = fmt.Sprintf("Config read: %s by PID %d (%s)", path, pid, procName)
		fp = fmt.Sprintf("mayday:%s:%s:read", c.nodeID, filepath.Clean(path))
	} else if isConfigMayday {
		title = fmt.Sprintf("MAYDAY: /etc/vigil accessed (%s) by PID %d (%s)", path, pid, procName)
		fp = fmt.Sprintf("mayday:%s:%s:%d", c.nodeID, path, pid)
	} else if isKeyMayday {
		if c.isPublicTLSCertPath(path) {
			title = fmt.Sprintf("MAYDAY: vigil TLS cert modified (%s) by PID %d (%s)", path, pid, procName)
		} else if c.isProtectedTLSPath(path) {
			title = fmt.Sprintf("MAYDAY: vigil TLS key accessed (%s) by PID %d (%s)", path, pid, procName)
		} else {
			title = fmt.Sprintf("MAYDAY: vigil Ed25519 key accessed (%s) by PID %d (%s)", path, pid, procName)
		}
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
		Severity:       severity,
		ForceImmediate: forceImmediate,
		RawData: map[string]any{
			"path":    path,
			"pid":     pid,
			"process": procName,
			"access":  accessKind,
			"mayday":  isMayday,
			"froze":   froze,
		},
		TS: now,
	}

	if isConfigReadOnly {
		slog.Debug("vigil config read-only access", "path", path, "pid", pid, "process", procName)
		return sig
	}
	if cb != nil {
		cb(sig, pid, froze)
	}
	return sig
}

// Linux fanotify constants (from <linux/fanotify.h>).
const (
	fanModify        = 0x00000002
	fanOpen          = 0x00000020
	fanEventOnChild  = 0x08000000
	fanCloexec       = 0x00000001
	fanNonblock      = 0x00000002
	fanClassNotif    = 0x00000000
	fanMarkAdd       = 0x00000001
	fanMarkDontFoll  = 0x00000004
	fanNoFD          = -1
	fanAtFDCWD       = -100
	fanMetadataVer   = 3
	fanEventMetaSize = 24
)

type fanotifyEventMetadata struct {
	EventLen    uint32
	Vers        uint8
	Reserved    uint8
	MetadataLen uint16
	Mask        uint64
	FD          int32
	PID         int32
}

func fanotifySyscalls() (initNR, markNR uintptr, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 300, 301, true
	case "arm64":
		return 262, 263, true
	case "386":
		return 338, 339, true
	case "arm":
		return 367, 368, true
	default:
		return 0, 0, false
	}
}

func sysFanotifyInit(flags, eventFFlags uintptr) (int, error) {
	initNR, _, ok := fanotifySyscalls()
	if !ok {
		return -1, syscall.ENOSYS
	}
	fd, _, errno := syscall.Syscall(initNR, flags, eventFFlags, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func sysFanotifyMark(fd int, flags uint, mask uint64, dirfd int, path string) error {
	_, markNR, ok := fanotifySyscalls()
	if !ok {
		return syscall.ENOSYS
	}
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		_, _, errno := syscall.Syscall6(
			markNR,
			uintptr(fd),
			uintptr(flags),
			uintptr(mask),
			uintptr(dirfd),
			uintptr(unsafe.Pointer(p)),
			0,
		)
		if errno != 0 {
			return errno
		}
		return nil
	}
	// 32-bit architectures split 64-bit mask across two registers (little-endian).
	_, _, errno := syscall.Syscall6(
		markNR,
		uintptr(fd),
		uintptr(flags),
		uintptr(mask&0xffffffff),
		uintptr(mask>>32),
		uintptr(dirfd),
		uintptr(unsafe.Pointer(p)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func pathWithinDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	cleanPath := filepath.Clean(path)
	cleanDir := filepath.Clean(dir)
	if cleanPath == cleanDir {
		return true
	}
	if cleanDir == string(filepath.Separator) {
		return false
	}
	return strings.HasPrefix(cleanPath, cleanDir+string(filepath.Separator))
}

func isVigilConfigPath(p string) bool {
	return pathWithinDir(p, "/etc/vigil")
}

func isVigilKeyPath(p string) bool {
	return pathWithinDir(p, "/var/lib/vigil/keys") || pathWithinDir(p, "/var/lib/vigil/tls")
}

func isVigilConfigReadSafePath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	return clean == "/etc/vigil" || clean == "/etc/vigil/config.yaml"
}

// isKeyDirectoryPath reports whether raw represents a directory path (such as <DataDir>/keys
// or <DataDir>/tls) rather than an individual key file path (such as /custom/node.key).
func isKeyDirectoryPath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if strings.HasSuffix(trimmed, string(filepath.Separator)) {
		return true
	}
	clean := filepath.Clean(trimmed)
	if fi, err := os.Stat(clean); err == nil {
		return fi.IsDir()
	}
	base := strings.ToLower(filepath.Base(clean))
	return base == "keys" || base == "tls" || base == "certs"
}

func (c *IntrusionCollector) isWatchedConfigPath(p string) bool {
	if isVigilConfigPath(p) {
		return true
	}
	c.mu.Lock()
	vigilDir := c.vigilConfigDir
	c.mu.Unlock()
	return vigilDir != "" && pathWithinDir(p, vigilDir)
}

func (c *IntrusionCollector) isProtectedTLSPath(p string) bool {
	if p == "" {
		return false
	}
	if pathWithinDir(p, "/var/lib/vigil/tls") {
		return true
	}
	c.mu.Lock()
	defaultTLSDir := c.defaultTLSDir
	keyPaths := append([]string(nil), c.keyPaths...)
	c.mu.Unlock()
	if defaultTLSDir != "" && pathWithinDir(p, defaultTLSDir) {
		return true
	}
	for _, kp := range keyPaths {
		kp = strings.TrimSpace(kp)
		if kp == "" {
			continue
		}
		cleanKP := filepath.Clean(kp)
		if strings.EqualFold(filepath.Base(cleanKP), "tls") && pathWithinDir(p, cleanKP) {
			return true
		}
	}
	return false
}

func (c *IntrusionCollector) isPublicTLSCertPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if !strings.HasSuffix(strings.ToLower(clean), ".crt") {
		return false
	}
	return c.isProtectedTLSPath(clean)
}

func (c *IntrusionCollector) isProtectedKeyPath(p string) bool {
	if p == "" {
		return false
	}
	if isVigilKeyPath(p) {
		return true
	}
	c.mu.Lock()
	defaultKeyDir := c.defaultKeyDir
	defaultTLSDir := c.defaultTLSDir
	keyPaths := append([]string(nil), c.keyPaths...)
	c.mu.Unlock()
	if defaultKeyDir != "" && pathWithinDir(p, defaultKeyDir) {
		return true
	}
	if defaultTLSDir != "" && pathWithinDir(p, defaultTLSDir) {
		return true
	}
	for _, kp := range keyPaths {
		kp = strings.TrimSpace(kp)
		if kp == "" {
			continue
		}
		cleanKP := filepath.Clean(kp)
		if pathWithinDir(p, cleanKP) {
			return true
		}
		if isKeyDirectoryPath(kp) {
			continue
		}
		parent := filepath.Dir(cleanKP)
		if parent != "" && parent != "." && parent != string(filepath.Separator) && pathWithinDir(p, parent) {
			return true
		}
	}
	return false
}

func sameFileIdentity(a, b string) bool {
	fiA, err := os.Stat(a)
	if err != nil {
		return false
	}
	fiB, err := os.Stat(b)
	if err != nil {
		return false
	}
	stA, okA := fiA.Sys().(*syscall.Stat_t)
	stB, okB := fiB.Sys().(*syscall.Stat_t)
	if !okA || !okB {
		return false
	}
	return stA.Dev == stB.Dev && stA.Ino == stB.Ino
}

func isDefaultPublicTLSCertPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	return strings.HasSuffix(strings.ToLower(clean), ".crt") && pathWithinDir(clean, "/var/lib/vigil/tls")
}

// shouldIgnoreFanotifyEvent evaluates whether a fanotify event should be suppressed as a
// verified self-access or public TLS certificate read.
// Modifications (fanModify), canary files outside /etc/vigil, Ed25519 key files
// (/var/lib/vigil/keys/*, /etc/vigil/keys/*, /etc/vigil/*.key, env), and short-lived
// external PIDs whose /proc/<pid>/exe has already vanished are NEVER ignored.
func shouldIgnoreFanotifyEvent(procRoot, selfExePath, path string, mask uint64, evPID, selfPID int) (ignore bool, comm string) {
	if selfPID > 0 && evPID == selfPID {
		return true, ""
	}
	comm = "unknown"
	if evPID > 0 {
		if data, rerr := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(evPID), "comm")); rerr == nil {
			if s := strings.TrimSpace(string(data)); s != "" {
				comm = s
			}
		}
	}

	if mask&fanModify == 0 && isDefaultPublicTLSCertPath(path) {
		return true, comm
	}

	if isVigilConfigReadSafePath(path) && mask&fanModify == 0 {
		if evPID == 0 {
			// When kernel/pid-ns cannot attribute a PID (evPID == 0), skip ONLY read-only
			// opens of /etc/vigil or /etc/vigil/config.yaml; keys, env, and canaries ALWAYS alert.
			return true, comm
		}
		if evPID > 0 {
			exePath := filepath.Join(procRoot, strconv.Itoa(evPID), "exe")
			if sameFileIdentity(selfExePath, exePath) {
				return true, comm
			}
		}
	}

	return false, comm
}

func (c *IntrusionCollector) shouldIgnoreFanotify(procRoot, selfExePath, path string, mask uint64, evPID, selfPID int, now time.Time) (ignore bool, comm string) {
	if selfPID > 0 && evPID == selfPID {
		return true, ""
	}
	if c.isSelfWriteSuppressed(path, now) {
		return true, ""
	}
	if c.isBenignAtomicTempPath(path) {
		return true, ""
	}
	comm = "unknown"
	if evPID > 0 {
		if data, rerr := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(evPID), "comm")); rerr == nil {
			if s := strings.TrimSpace(string(data)); s != "" {
				comm = s
			}
		}
	}
	if mask&fanModify == 0 && c.isPublicTLSCertPath(path) {
		return true, comm
	}
	if c.isWatchedConfigReadSafePath(path) && mask&fanModify == 0 {
		if evPID == 0 {
			return true, comm
		}
		if evPID > 0 {
			exePath := filepath.Join(procRoot, strconv.Itoa(evPID), "exe")
			if sameFileIdentity(selfExePath, exePath) {
				return true, comm
			}
		}
	}
	return false, comm
}

type pollFD struct {
	FD      int32
	Events  int16
	Revents int16
}

const pollIN = 0x0001

// waitFDReadable blocks in Linux ppoll(2) for up to timeout waiting for fd to become readable,
// avoiding busy-polling timers while keeping instant event wakeup and clean cancellation checks.
func waitFDReadable(fd int, timeout time.Duration) (bool, error) {
	if fd < 0 || fd > math.MaxInt32 {
		return false, syscall.EBADF
	}
	pfd := pollFD{
		FD:     int32(fd),
		Events: pollIN,
	}
	ts := syscall.NsecToTimespec(timeout.Nanoseconds())
	n, _, errno := syscall.Syscall6(
		syscall.SYS_PPOLL,
		uintptr(unsafe.Pointer(&pfd)),
		1,
		uintptr(unsafe.Pointer(&ts)),
		0,
		0,
		0,
	)
	if errno != 0 {
		if errno == syscall.EINTR {
			return false, nil
		}
		return false, errno
	}
	return int(n) > 0 && (pfd.Revents&pollIN) != 0, nil
}

// candidateCanaryWatchPaths returns the deduplicated candidate paths that should be monitored
// by fanotify/inotify: configured canaryPaths, /etc/vigil and its existing immediate subdirectories,
// <DataDir>/keys and <DataDir>/tls (and any immediate subdirectories), and any configured KeyPath dirs.
func (c *IntrusionCollector) candidateCanaryWatchPaths() []string {
	c.mu.Lock()
	canaryPaths := append([]string(nil), c.canaryPaths...)
	keyPaths := append([]string(nil), c.keyPaths...)
	vigilDir := c.vigilConfigDir
	defaultKeyDir := c.defaultKeyDir
	defaultTLSDir := c.defaultTLSDir
	c.mu.Unlock()

	if vigilDir == "" {
		vigilDir = "/etc/vigil"
	}
	if defaultKeyDir == "" {
		defaultKeyDir = "/var/lib/vigil/keys"
	}
	if defaultTLSDir == "" {
		defaultTLSDir = "/var/lib/vigil/tls"
	}

	var candidates []string
	seen := make(map[string]struct{})
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		candidates = append(candidates, clean)
	}
	addDirAndSubdirs := func(dir string) {
		add(dir)
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(filepath.Join(dir, e.Name()))
				}
			}
		}
	}

	for _, p := range canaryPaths {
		add(p)
	}
	addDirAndSubdirs(vigilDir)
	addDirAndSubdirs(defaultKeyDir)
	addDirAndSubdirs(defaultTLSDir)

	for _, kp := range keyPaths {
		clean := filepath.Clean(kp)
		if isKeyDirectoryPath(kp) {
			addDirAndSubdirs(clean)
			continue
		}
		parent := filepath.Dir(clean)
		if parent != "" && parent != "." && parent != string(filepath.Separator) {
			add(parent)
		} else {
			add(clean)
		}
	}

	return candidates
}

// resolveCanaryWatchPaths returns the deduplicated list of existing paths to watch with
// fanotify/inotify, covering canaryPaths, /etc/vigil + immediate subdirectories,
// /var/lib/vigil/keys, and any configured keyPath parent directories.
func (c *IntrusionCollector) resolveCanaryWatchPaths() []string {
	candidates := c.candidateCanaryWatchPaths()
	var existing []string
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			existing = append(existing, p)
		}
	}
	return existing
}

// StartCanaryWatcher watches configured canaryPaths, /etc/vigil (plus immediate subdirectories),
// /var/lib/vigil/keys, and any configured key directories using Linux fanotify for real kernel
// PID attribution (ignoring self PID), gracefully falling back to inotify when fanotify is
// unavailable or unprivileged. Returns nil on graceful exit.
func (c *IntrusionCollector) StartCanaryWatcher(ctx context.Context) error {
	existing := c.resolveCanaryWatchPaths()
	if len(existing) == 0 {
		return nil
	}

	if c.runFanotifyWatcher(ctx, existing) {
		return nil
	}
	slog.Warn("canary watcher falling back to inotify without PID attribution; /etc/vigil/config.yaml read-only opens cannot distinguish self")
	return c.runInotifyWatcher(ctx, existing, false)
}

func (c *IntrusionCollector) runFanotifyWatcher(ctx context.Context, existing []string) bool {
	eventFFlags := uintptr(syscall.O_RDONLY | syscall.O_CLOEXEC)
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "386" {
		eventFFlags |= 0x8000 // O_LARGEFILE
	}
	fd, err := sysFanotifyInit(fanCloexec|fanNonblock|fanClassNotif, eventFFlags)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)

	marked := 0
	for _, p := range existing {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		mask := uint64(fanOpen | fanModify)
		if fi.IsDir() {
			mask |= fanEventOnChild
		}
		if err := sysFanotifyMark(fd, fanMarkAdd|fanMarkDontFoll, mask, fanAtFDCWD, p); err == nil {
			marked++
		}
	}
	if marked == 0 {
		return false
	}
	slog.Info("canary watcher active", "backend", "fanotify", "paths", marked)

	// Run auxiliary tamper/evasion inotify watcher (IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF,
	// IN_MOVED_FROM, IN_MOVED_TO, IN_ATTRIB) alongside fanotify so deletions, renames/atomic swaps,
	// permission/metadata tampering (chmod/chown), and watch-target evictions on /etc/vigil, key
	// directories, and canary paths are caught. Vigil's own atomic config.Save() and Auto-TLS
	// rotations suppress expected target/temp-file events via SuppressSelfWrite.
	var auxWG sync.WaitGroup
	auxWG.Add(1)
	go func() {
		defer auxWG.Done()
		_ = c.runInotifyWatcher(ctx, existing, true)
	}()
	defer auxWG.Wait()

	selfPID := os.Getpid()
	c.mu.Lock()
	procRoot := c.procRoot
	c.mu.Unlock()
	if procRoot == "" {
		procRoot = "/proc"
	}

	buf := make([]byte, 8192)
	const pollTimeout = 250 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return true
		}
		ready, perr := waitFDReadable(fd, pollTimeout)
		if ctx.Err() != nil {
			return true
		}
		if perr != nil || !ready {
			continue
		}
		for {
			n, err := syscall.Read(fd, buf)
			if err != nil || n < fanEventMetaSize {
				break
			}
			var offset int
			for offset+fanEventMetaSize <= n {
				meta := (*fanotifyEventMetadata)(unsafe.Pointer(&buf[offset]))
				evLen := int(meta.EventLen)
				if evLen < fanEventMetaSize || offset+evLen > n {
					break
				}
				evFD := int(meta.FD)
				evPID := int(meta.PID)
				path := ""
				if evFD >= 0 {
					if resolved, rerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", evFD)); rerr == nil {
						path = resolved
					}
					_ = syscall.Close(evFD)
				}
				// Ignore vigil's own accesses (and read-only CLI opens of config.yaml / public TLS certs)
				// so /etc/vigil never triggers self-inflicted MAYDAY storms.
				if meta.Vers == fanMetadataVer && path != "" {
					evNow := time.Now()
					ignore, comm := c.shouldIgnoreFanotify(procRoot, "/proc/self/exe", path, meta.Mask, evPID, selfPID, evNow)
					if !ignore {
						isWrite := meta.Mask&fanModify != 0
						sig := c.CheckCanaryEventWithAccess(path, evPID, comm, isWrite)
						if sig.Severity == core.SeverityCritical {
							c.recordFanotifyEvent(path, evNow)
						}
					}
				}
				offset += evLen
			}
		}
	}
}

const fanotifyAuxDedupWindow = 2 * time.Second

func isSensitiveEnvFileName(base string) bool {
	lower := strings.ToLower(strings.TrimSpace(base))
	return lower == "env" || lower == ".env" || strings.HasSuffix(lower, ".env") || strings.HasPrefix(lower, ".env.")
}

func (c *IntrusionCollector) recordFanotifyEvent(path string, now time.Time) {
	if path == "" {
		return
	}
	clean := filepath.Clean(path)
	isSensitive := c.isPrivateKeyOrKeysDirPath(clean) || isSensitiveEnvFileName(filepath.Base(clean))
	c.mu.Lock()
	if c.recentFanotifyEvents == nil {
		c.recentFanotifyEvents = make(map[string]time.Time)
	}
	if len(c.recentFanotifyEvents) > 128 {
		for k, ts := range c.recentFanotifyEvents {
			if now.Sub(ts) > fanotifyAuxDedupWindow {
				delete(c.recentFanotifyEvents, k)
			}
		}
	}
	c.recentFanotifyEvents[clean] = now
	if !isSensitive {
		if dir := filepath.Dir(clean); dir != "" && dir != "." && dir != string(filepath.Separator) {
			c.recentFanotifyEvents[dir] = now
		}
	}
	c.mu.Unlock()
}

func (c *IntrusionCollector) hasRecentFanotifyEvent(path string, now time.Time) bool {
	if path == "" {
		return false
	}
	clean := filepath.Clean(path)
	isSensitive := c.isPrivateKeyOrKeysDirPath(clean) || isSensitiveEnvFileName(filepath.Base(clean))
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.recentFanotifyEvents) == 0 {
		return false
	}
	check := func(key string) bool {
		ts, ok := c.recentFanotifyEvents[key]
		if !ok {
			return false
		}
		if now.Before(ts) || now.Sub(ts) <= fanotifyAuxDedupWindow {
			return true
		}
		delete(c.recentFanotifyEvents, key)
		return false
	}
	if check(clean) {
		return true
	}
	if !isSensitive {
		if dir := filepath.Dir(clean); dir != "" && dir != "." && dir != string(filepath.Separator) {
			if check(dir) {
				return true
			}
		}
	}
	return false
}

// SuppressSelfWrite temporarily suppresses inotify and fanotify MAYDAY alerts for path (and its atomic
// temp-file siblings) for window while vigil performs self-initiated atomic writes such as
// config.Save() or Auto-TLS rotations. Safe for concurrent use.
func (c *IntrusionCollector) SuppressSelfWrite(path string, window time.Duration) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || window <= 0 {
		return
	}
	clean := filepath.Clean(trimmed)
	now := time.Now()
	exp := now.Add(window)

	c.mu.Lock()
	if c.selfWriteUntil == nil {
		c.selfWriteUntil = make(map[string]time.Time)
	}
	for k, v := range c.selfWriteUntil {
		if now.After(v) {
			delete(c.selfWriteUntil, k)
		}
	}
	if prev, ok := c.selfWriteUntil[clean]; !ok || exp.After(prev) {
		c.selfWriteUntil[clean] = exp
	}
	c.mu.Unlock()
}

func isSedTempFileName(base string) bool {
	trimmed := strings.TrimSpace(base)
	if len(trimmed) != 9 || !strings.HasPrefix(trimmed, "sed") {
		return false
	}
	for i := 3; i < len(trimmed); i++ {
		ch := trimmed[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return false
		}
	}
	return true
}

func isAtomicTempFileName(base string) bool {
	trimmed := strings.TrimSpace(base)
	if trimmed == "" {
		return false
	}
	if isSedTempFileName(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	return strings.Index(lower, ".tmp") > 0
}

func (c *IntrusionCollector) isSelfWriteSuppressed(path string, now time.Time) bool {
	if path == "" {
		return false
	}
	clean := filepath.Clean(path)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.selfWriteUntil) == 0 {
		return false
	}
	if exp, ok := c.selfWriteUntil[clean]; ok {
		if !now.After(exp) {
			return true
		}
		delete(c.selfWriteUntil, clean)
	}
	base := filepath.Base(clean)
	isTemp := isAtomicTempFileName(base)
	lowerBase := strings.ToLower(base)
	dir := filepath.Dir(clean)
	for target, exp := range c.selfWriteUntil {
		if now.After(exp) {
			delete(c.selfWriteUntil, target)
			continue
		}
		// Match both exact paths and directory-scoped suppressions (e.g. <DataDir>/tls
		// during Auto-TLS startup/rotation); file targets never match sibling files.
		if pathWithinDir(clean, target) {
			return true
		}
		if !isTemp {
			continue
		}
		if strings.HasPrefix(clean, target+".tmp") {
			return true
		}
		if filepath.Dir(target) == dir &&
			(strings.HasPrefix(lowerBase, ".vigil-config-") || strings.HasPrefix(lowerBase, ".vigil-key-")) {
			return true
		}
	}
	return false
}

func (c *IntrusionCollector) isWatchedConfigReadSafePath(p string) bool {
	if isVigilConfigReadSafePath(p) {
		return true
	}
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	c.mu.Lock()
	vigilDir := c.vigilConfigDir
	c.mu.Unlock()
	if vigilDir == "" {
		return false
	}
	cleanDir := filepath.Clean(vigilDir)
	return clean == cleanDir || clean == filepath.Join(cleanDir, "config.yaml")
}

func (c *IntrusionCollector) isPrivateKeyOrKeysDirPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	base := strings.ToLower(filepath.Base(clean))
	if strings.Contains(base, ".key") || strings.Contains(base, ".pem") {
		return true
	}
	if pathWithinDir(clean, "/var/lib/vigil/keys") {
		return true
	}
	for _, seg := range strings.Split(filepath.ToSlash(clean), "/") {
		if strings.EqualFold(seg, "keys") {
			return true
		}
	}
	c.mu.Lock()
	defaultKeyDir := c.defaultKeyDir
	keyPaths := append([]string(nil), c.keyPaths...)
	c.mu.Unlock()
	if defaultKeyDir != "" && pathWithinDir(clean, defaultKeyDir) {
		return true
	}
	for _, kp := range keyPaths {
		kp = strings.TrimSpace(kp)
		if kp == "" {
			continue
		}
		cleanKP := filepath.Clean(kp)
		if strings.EqualFold(filepath.Base(cleanKP), "tls") {
			continue
		}
		if pathWithinDir(clean, cleanKP) {
			return true
		}
	}
	return false
}

// isBenignAtomicTempPath reports whether p is a benign atomic temp file (*.tmp* or sedXXXXXX)
// for a watched vigil config file or public TLS certificate (*.crt.tmp*),
// NEVER matching private key files (*.key, *.pem) or anything under keys/*.
func (c *IntrusionCollector) isBenignAtomicTempPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if c.isPrivateKeyOrKeysDirPath(clean) {
		return false
	}
	base := filepath.Base(clean)
	if !isAtomicTempFileName(base) {
		return false
	}
	if c.isWatchedConfigPath(clean) {
		return true
	}
	if c.isProtectedTLSPath(clean) && strings.Contains(strings.ToLower(base), ".crt") {
		return true
	}
	return false
}

const (
	inotifyWriteOrMetaMask = syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO
	inotifyAuxTamperMask = syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB
)

func inotifyWatchMask(metadataOnly bool) uint32 {
	if metadataOnly {
		// When fanotify is active (providing kernel PID-attributed OPEN/MODIFY), auxiliary
		// inotify watches for deletions, renames/atomic swaps (IN_MOVED_FROM/IN_MOVED_TO),
		// permission/metadata changes (IN_ATTRIB), and watch-target evictions that fanotify
		// does not report. Vigil's own atomic config.Save() and Auto-TLS rotations suppress
		// expected events via SuppressSelfWrite.
		return inotifyAuxTamperMask
	}
	return syscall.IN_MODIFY | syscall.IN_OPEN | inotifyWriteOrMetaMask
}

func (c *IntrusionCollector) shouldIgnoreInotifyEvent(full string, mask uint32, metadataOnly bool, now time.Time) bool {
	if full == "" {
		return true
	}
	// 1. Suppress vigil's own atomic config.Save() / Auto-TLS rotation target & temp paths.
	if c.isSelfWriteSuppressed(full, now) {
		return true
	}
	if metadataOnly && mask&inotifyAuxTamperMask == 0 {
		return true
	}
	// 2. Ignore benign .tmp / sedXXXXXX creation/metadata/cleanup strictly on config or public *.crt temp
	// files (never keys/*, *.key, *.pem, or final targets like config.yaml / tls.crt).
	if c.isBenignAtomicTempPath(full) {
		return true
	}
	// 3. When running auxiliary inotify alongside fanotify, suppress duplicate PID 0 (unknown)
	// events within 2s of an already-emitted fanotify event for the same path/dir.
	if metadataOnly && c.hasRecentFanotifyEvent(full, now) {
		return true
	}
	// inotify cannot attribute PIDs; avoid false MAYDAY storms on read-only opens of
	// /etc/vigil/config.yaml or public *.crt certs, while ALWAYS alerting on private
	// key reads (keys/*, tls/*.key) and any modify/create/delete/move/attrib event.
	if (c.isWatchedConfigReadSafePath(full) || c.isPublicTLSCertPath(full)) && mask&syscall.IN_OPEN != 0 && mask&inotifyWriteOrMetaMask == 0 {
		return true
	}
	return false
}

func (c *IntrusionCollector) runInotifyWatcher(ctx context.Context, existing []string, metadataOnly bool) error {
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		// Graceful fallback when inotify is unavailable/restricted.
		return nil
	}
	defer syscall.Close(fd)

	wdToPath := make(map[int]string)
	mask := inotifyWatchMask(metadataOnly)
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
	if !metadataOnly {
		slog.Info("canary watcher active", "backend", "inotify", "paths", len(wdToPath))
	}

	buf := make([]byte, 4096)
	const pollTimeout = 250 * time.Millisecond

	for {
		if ctx.Err() != nil {
			return nil
		}
		ready, perr := waitFDReadable(fd, pollTimeout)
		if ctx.Err() != nil {
			return nil
		}
		if perr != nil || !ready {
			continue
		}
		for {
			n, err := syscall.Read(fd, buf)
			if err != nil || n <= 0 {
				break
			}
			var offset int
			for offset+syscall.SizeofInotifyEvent <= n {
				ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[offset]))
				nameLen := int(ev.Len)
				end := offset + syscall.SizeofInotifyEvent + nameLen
				if nameLen < 0 || end > n {
					break
				}
				nameBytes := buf[offset+syscall.SizeofInotifyEvent : end]
				name := strings.TrimRight(string(nameBytes), "\x00")
				full := wdToPath[int(ev.Wd)]
				if name != "" {
					full = filepath.Join(full, name)
				}
				if full != "" && !c.shouldIgnoreInotifyEvent(full, ev.Mask, metadataOnly, time.Now()) {
					_ = c.CheckCanaryEventWithAccess(full, 0, "unknown", ev.Mask&inotifyWriteOrMetaMask != 0)
				}
				offset = end
				_ = binary.LittleEndian // keep import explicit for clarity
			}
		}
	}
}

// defaultFreezePID attempts cgroup v2 freezer when the target sits in an isolated
// single-process cgroup, falling back immediately to SIGSTOP.
func defaultFreezePID(pid int) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to freeze pid %d", pid)
	}
	if tryCgroupFreeze(pid) {
		return nil
	}
	return syscall.Kill(pid, syscall.SIGSTOP)
}

func tryCgroupFreeze(pid int) bool {
	cgData, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	var rel string
	for _, line := range strings.Split(string(cgData), "\n") {
		if strings.HasPrefix(line, "0::/") {
			rel = strings.TrimSpace(strings.TrimPrefix(line, "0::"))
			break
		}
	}
	if rel == "" || rel == "/" || strings.Contains(rel, "..") {
		return false
	}
	lower := strings.ToLower(rel)
	if strings.Contains(lower, "init.scope") || strings.Contains(lower, "ssh") || strings.Contains(lower, "vigil") {
		return false
	}
	rel = strings.TrimPrefix(filepath.Clean("/"+rel), "/")
	if rel == "" || strings.Contains(rel, "..") {
		return false
	}
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return false
	}
	defer root.Close()
	procsData, err := root.ReadFile(filepath.Join(rel, "cgroup.procs"))
	if err != nil {
		return false
	}
	procs := strings.Fields(string(procsData))
	if len(procs) != 1 || procs[0] != strconv.Itoa(pid) {
		return false
	}
	if err := root.WriteFile(filepath.Join(rel, "cgroup.freeze"), []byte("1"), 0o600); err != nil {
		return false
	}
	return true
}

var _ = regexp.MustCompile
