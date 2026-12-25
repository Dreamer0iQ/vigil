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
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"vigil/internal/config"
	"vigil/internal/core"
)

const (
	maxPersistenceFileBytes          = 16 << 20 // 16 MiB streaming SHA-256 ceiling
	maxSystemMetaFileBytes           = 2 * 1024 * 1024
	logHashSampleBytes               = 4096
	externalDecompressTimeout        = 2 * time.Second
	maydayQueueCap                   = 64
	persistenceBaselineSchemaKey     = "__vigil_persistence_schema__"
	currentPersistenceBaselineSchema = "v3"
)

var (
	logFullHashMaxBytes int64 = 16 << 20 // Full streaming SHA-256 up to 16 MiB; 25/50/75% checkpoints above.

	// Raised AuditIsolation walk budgets with per-directory caps to prevent single-dir starvation.
	maxEnvWalkDepth    = 6
	maxEnvWalkEntries  = 20000
	maxEnvDirEntries   = 4000
	maxSUIDWalkDepth   = 6
	maxSUIDWalkEntries = 50000
	maxSUIDDirEntries  = 5000
)

// selfExeIdentity caches the daemon's own /proc/self/exe (dev, ino) and SHA-256 digest.
type selfExeIdentity struct {
	dev    uint64
	ino    uint64
	sha256 [32]byte
	valid  bool
}

var (
	cachedSelfExeOnce sync.Once
	cachedSelfExe     selfExeIdentity
)

func computeExeIdentity(path string) (selfExeIdentity, error) {
	if strings.TrimSpace(path) == "" {
		return selfExeIdentity{}, errors.New("empty exe path")
	}
	f, err := os.Open(path)
	if err != nil {
		return selfExeIdentity{}, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return selfExeIdentity{}, err
	}
	if !fi.Mode().IsRegular() {
		return selfExeIdentity{}, errors.New("exe is not a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return selfExeIdentity{}, errors.New("missing stat metadata")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return selfExeIdentity{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return selfExeIdentity{
		dev:    uint64(st.Dev),
		ino:    st.Ino,
		sha256: sum,
		valid:  true,
	}, nil
}

func defaultSelfExeIdentity() selfExeIdentity {
	cachedSelfExeOnce.Do(func() {
		if id, err := computeExeIdentity("/proc/self/exe"); err == nil {
			cachedSelfExe = id
		}
	})
	return cachedSelfExe
}

// LogHashCheckpoint stores a fixed-offset sample hash inside a large (>16 MiB) log file.
type LogHashCheckpoint struct {
	Offset int64  `json:"offset"`
	Len    int64  `json:"len"`
	Hash   string `json:"hash"`
}

// LogState stores the last observed inode, size, prefix/tail hashes, and full/checkpoint
// hashes of a watched log file.
type LogState struct {
	Path           string              `json:"path"`
	Inode          uint64              `json:"inode"`
	Size           int64               `json:"size"`
	PrefixHash     string              `json:"prefix_hash,omitempty"`
	PrefixLen      int64               `json:"prefix_len,omitempty"`
	TailOffset     int64               `json:"tail_offset,omitempty"`
	TailHash       string              `json:"tail_hash,omitempty"`
	TailLen        int64               `json:"tail_len,omitempty"`
	FullHash       string              `json:"full_hash,omitempty"`
	FullLen        int64               `json:"full_len,omitempty"`
	MidCheckpoints []LogHashCheckpoint `json:"mid_checkpoints,omitempty"`
	CheckedAt      time.Time           `json:"checked_at"`
}

// LogIntegrityFinding describes a detected log tampering or journald outage.
type LogIntegrityFinding struct {
	Path      string        `json:"path"`
	Kind      string        `json:"kind"` // truncated, inode_swap, in_place_tamper, missing, journald_stopped
	Detail    string        `json:"detail"`
	PrevInode uint64        `json:"prev_inode,omitempty"`
	CurrInode uint64        `json:"curr_inode,omitempty"`
	PrevSize  int64         `json:"prev_size,omitempty"`
	CurrSize  int64         `json:"curr_size,omitempty"`
	Severity  core.Severity `json:"severity"`
}

// MaydayCallback is invoked on canary / /etc/vigil access events (<100ms fast path).
type MaydayCallback func(sig core.Signal, pid int, froze bool)

type maydayDispatch struct {
	sig   core.Signal
	pid   int
	froze bool
}

type rotatedSiblingID struct {
	ino       uint64
	size      int64
	mtimeNano int64
}

// IntrusionCollector checks persistence drift, cross-user isolation, log integrity,
// and watches canary / /etc/vigil paths via inotify/fanotify with graceful fallback.
type IntrusionCollector struct {
	mu             sync.Mutex
	logAuditMu     sync.Mutex
	nodeID         string
	interval       time.Duration
	guard          core.PolicyGuard
	procRoot       string
	passwdPath     string
	groupPath      string
	envRoots       []string
	suidScanDirs   []string
	canaryPaths    []string
	keyPaths       []string
	vigilConfigDir string
	defaultDataDir string
	defaultKeyDir  string
	defaultTLSDir  string
	watchLogPaths  []string
	onMayday       MaydayCallback
	autoFreeze     bool

	baselineStore            core.BaselineStore
	baselineLoaded           bool
	persistenceHashes        map[string]string
	pendingPersistenceHashes map[string]string
	persistenceInitialized   bool
	persistenceGlobs         []string
	privGroupMembers         map[string]string
	privGroupsInitialized    bool
	logStates                map[string]LogState
	consumedRotatedSiblings  map[rotatedSiblingID]time.Time
	selfWriteUntil           map[string]time.Time
	recentFanotifyEvents     map[string]time.Time
	configSecretsCache       map[string]configSecretsCacheEntry
	journaldCheckFn          func(ctx context.Context) bool
	freezePIDFn              func(pid int) error
	selfExeIdentityFn        func() selfExeIdentity
	exeHashFn                func(path string) ([32]byte, error)
}

type configSecretsCacheEntry struct {
	dev        uint64
	ino        uint64
	size       int64
	mtimeNano  int64
	ctimeNano  int64
	hasSecrets bool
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
	_ = defaultSelfExeIdentity()
	return &IntrusionCollector{
		nodeID:                   nodeID,
		interval:                 interval,
		guard:                    guard,
		procRoot:                 "/proc",
		passwdPath:               "/etc/passwd",
		groupPath:                "/etc/group",
		envRoots:                 []string{"/srv", "/var/www", "/opt"},
		suidScanDirs:             []string{"/tmp", "/dev/shm", "/var/tmp"},
		canaryPaths:              append([]string(nil), canaryPaths...),
		vigilConfigDir:           "/etc/vigil",
		defaultDataDir:           "/var/lib/vigil",
		defaultKeyDir:            "/var/lib/vigil/keys",
		defaultTLSDir:            "/var/lib/vigil/tls",
		watchLogPaths:            append([]string(nil), watchLogPaths...),
		persistenceHashes:        make(map[string]string),
		pendingPersistenceHashes: make(map[string]string),
		privGroupMembers:         make(map[string]string),
		logStates:                make(map[string]LogState),
		consumedRotatedSiblings:  make(map[rotatedSiblingID]time.Time),
		selfWriteUntil:           make(map[string]time.Time),
		recentFanotifyEvents:     make(map[string]time.Time),
		configSecretsCache:       make(map[string]configSecretsCacheEntry),
		journaldCheckFn:          defaultJournaldActive,
		freezePIDFn:              defaultFreezePID,
		selfExeIdentityFn:        defaultSelfExeIdentity,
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

// SetDataDir configures the vigil data directory whose keys/, tls/, and ephemeral_web_token
// are watched by StartCanaryWatcher for immediate MAYDAY alerts.
func (c *IntrusionCollector) SetDataDir(dir string) {
	c.mu.Lock()
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		c.defaultDataDir = "/var/lib/vigil"
		c.defaultKeyDir = "/var/lib/vigil/keys"
		c.defaultTLSDir = "/var/lib/vigil/tls"
	} else {
		clean := filepath.Clean(trimmed)
		c.defaultDataDir = clean
		c.defaultKeyDir = filepath.Join(clean, "keys")
		c.defaultTLSDir = filepath.Join(clean, "tls")
	}
	c.mu.Unlock()
}

// SetKeyPath configures an Ed25519 identity key file or directory (such as cfg.Hub.KeyPath)
// whose directory and file inode are watched by StartCanaryWatcher for immediate MAYDAY alerts.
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

// SetSelfExeIdentityFunc overrides cached self-binary identity lookup (for unit tests).
func (c *IntrusionCollector) SetSelfExeIdentityFunc(fn func() selfExeIdentity) {
	c.mu.Lock()
	c.selfExeIdentityFn = fn
	c.mu.Unlock()
}

// SetExeHashFunc overrides /proc/<pid>/exe SHA-256 digest computation (for unit tests).
func (c *IntrusionCollector) SetExeHashFunc(fn func(path string) ([32]byte, error)) {
	c.mu.Lock()
	c.exeHashFn = fn
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *IntrusionCollector) Name() string { return "intrusion" }

// Interval returns the polling interval.
func (c *IntrusionCollector) Interval() time.Duration { return c.interval }

// OnSignalDelivery is invoked by Manager after Accept returns so drifted persistence hashes
// (and symlink/deletion baseline transitions) are committed to memory and BaselineStore ONLY
// when signal delivery actually succeeded.
func (c *IntrusionCollector) OnSignalDelivery(sig core.Signal, accepted bool) {
	if !accepted || sig.Source != "intrusion" || sig.RawData == nil {
		return
	}
	rule, _ := sig.RawData["rule"].(string)
	file, _ := sig.RawData["file"].(string)
	if file == "" || file == persistenceBaselineSchemaKey {
		return
	}
	switch rule {
	case "persistence_drift", "persistence_symlink":
		hash, _ := sig.RawData["hash"].(string)
		if hash == "" {
			return
		}
		c.commitPersistenceHash(file, hash)
	case "persistence_deleted":
		c.deletePersistenceHash(file)
	}
}

func (c *IntrusionCollector) commitPersistenceHash(file, hash string) {
	if file == "" || hash == "" || file == persistenceBaselineSchemaKey {
		return
	}
	c.mu.Lock()
	if c.persistenceHashes == nil {
		c.persistenceHashes = make(map[string]string)
	}
	c.persistenceHashes[file] = hash
	if c.persistenceHashes[persistenceBaselineSchemaKey] == "" {
		c.persistenceHashes[persistenceBaselineSchemaKey] = currentPersistenceBaselineSchema
	}
	delete(c.pendingPersistenceHashes, file)
	bStore := c.baselineStore
	var snapshot map[string]string
	if bStore != nil && len(c.persistenceHashes) > 0 {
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
}

func (c *IntrusionCollector) deletePersistenceHash(file string) {
	if file == "" || file == persistenceBaselineSchemaKey {
		return
	}
	c.mu.Lock()
	if c.persistenceHashes == nil {
		c.mu.Unlock()
		return
	}
	if _, exists := c.persistenceHashes[file]; !exists {
		c.mu.Unlock()
		return
	}
	delete(c.persistenceHashes, file)
	delete(c.pendingPersistenceHashes, file)
	if c.persistenceHashes[persistenceBaselineSchemaKey] == "" {
		c.persistenceHashes[persistenceBaselineSchemaKey] = currentPersistenceBaselineSchema
	}
	bStore := c.baselineStore
	var snapshot map[string]string
	if bStore != nil && len(c.persistenceHashes) > 0 {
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
}

// Collect runs persistence drift, isolation, and log integrity audits.
func (c *IntrusionCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	now := time.Now().UTC()
	var signals []core.Signal

	pFindings, pHashes, pPrevHashes := c.auditPersistenceInternal(true)
	for _, f := range pFindings {
		raw := map[string]any{"rule": f.Rule, "file": f.File, "detail": f.Detail}
		force := false
		switch f.Rule {
		case "persistence_drift", "persistence_symlink":
			force = true
			if h := pHashes[f.File]; h != "" {
				raw["hash"] = h
			}
			if prevH := pPrevHashes[f.File]; prevH != "" {
				raw["prev_hash"] = prevH
			}
		case "persistence_deleted":
			force = true
			raw["hash"] = "deleted"
			if prevH := pPrevHashes[f.File]; prevH != "" {
				raw["prev_hash"] = prevH
			}
		}
		signals = append(signals, core.Signal{
			Source:         "intrusion",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("persistence:%s:%s:%s", c.nodeID, f.Rule, f.File),
			Title:          "Persistence: " + f.Detail,
			Severity:       f.Severity,
			ForceImmediate: force,
			RawData:        raw,
			TS:             now,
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
			ForceImmediate: lf.Kind == "truncated" || lf.Kind == "inode_swap" || lf.Kind == "in_place_tamper",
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
			"/etc/group",
			"/etc/shadow",
			"/etc/sudoers",
			"/etc/crontab",
			"/etc/anacrontab",
			"/etc/ld.so.preload",
			"/etc/ssh/sshd_config",
			"/etc/ssh/sshrc",
			"/etc/profile",
			"/etc/bash.bashrc",
			"/etc/rc.local",
			"/root/.ssh/authorized_keys",
			"/root/.ssh/rc",
			"/root/.bashrc",
			"/root/.profile",
		}, []string{
			"/home/*/.ssh/authorized_keys",
			"/home/*/.ssh/rc",
			"/etc/ssh/sshd_config.d/*.conf",
			"/etc/cron.d/*",
			"/etc/cron.hourly/*",
			"/etc/cron.daily/*",
			"/etc/cron.weekly/*",
			"/etc/cron.monthly/*",
			"/var/spool/cron/crontabs/*",
			"/var/spool/cron/*",
			"/var/spool/at/*",
			"/etc/sudoers.d/*",
			"/etc/pam.d/*",
			"/etc/profile.d/*",
			"/etc/ld.so.conf.d/*",
			"/etc/udev/rules.d/*",
			"/etc/systemd/system/*.timer",
			"/etc/systemd/system/*.service",
			"/etc/systemd/system/*.socket",
			"/etc/systemd/system/*.path",
			"/etc/systemd/system/*.service.d/*.conf",
			"/etc/systemd/user/*.service",
			"/etc/systemd/user/*.timer",
			"/etc/systemd/system-generators/*",
			"/usr/local/lib/systemd/system/*.service",
			"/usr/local/lib/systemd/system/*.timer",
			"/usr/local/lib/systemd/system/*.service.d/*.conf",
			"/run/systemd/system/*.service",
			"/run/systemd/system/*.service.d/*.conf",
			"/var/lib/systemd/linger/*",
			"/etc/init.d/*",
			"/etc/modules-load.d/*",
			"/etc/modprobe.d/*",
			"/etc/network/if-up.d/*",
			"/etc/apt/apt.conf.d/*",
		}
}

func passwdSSHAuthorizedKeysPaths(passwdPath string) []string {
	data, err := readRegularFileLimited(passwdPath, maxSystemMetaFileBytes)
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 6 {
			continue
		}
		home := filepath.Clean(strings.TrimSpace(parts[5]))
		if home == "" || !strings.HasPrefix(home, "/") {
			continue
		}
		switch home {
		case "/", "/nonexistent", "/dev/null", "/bin", "/sbin", "/usr/sbin", "/usr/bin", "/proc", "/sys":
			continue
		}
		for _, rel := range []string{".ssh/authorized_keys", ".ssh/rc"} {
			p := filepath.Join(home, rel)
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out
}

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if maxBytes <= 0 {
		maxBytes = maxSystemMetaFileBytes
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func hashRegularFileStreaming(path string, maxBytes int64) (hashHex string, truncated bool, err error) {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	if maxBytes <= 0 {
		maxBytes = maxPersistenceFileBytes
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes))
	if err != nil {
		return "", false, err
	}
	if n == maxBytes {
		var extra [1]byte
		if en, _ := f.Read(extra[:]); en > 0 {
			truncated = true
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16], truncated, nil
}

func isSystemDeletedBinaryPath(basePath string) bool {
	clean := filepath.Clean(strings.TrimSpace(basePath))
	for _, prefix := range []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	return false
}

func (c *IntrusionCollector) persistenceBaselineKey() string {
	return "persistence_hashes:" + c.nodeID
}

// AuditPersistence checks authorized_keys, sshd_config, cron/crontabs, systemd units/drop-ins,
// pam.d, ld.so.preload/ld.so.conf.d, profile.d, sudoers, init.d, modules/modprobe, if-up.d,
// apt.conf.d, UID=0 accounts, and suspicious executables running from /tmp, /var/tmp, /dev/shm,
// /run, /memfd:, or (deleted) paths.
func (c *IntrusionCollector) AuditPersistence() []AuditFinding {
	findings, _, _ := c.auditPersistenceInternal(false)
	return findings
}

func (c *IntrusionCollector) auditPersistenceInternal(deferDriftCommit bool) ([]AuditFinding, map[string]string, map[string]string) {
	findings := make([]AuditFinding, 0)
	fileHashes := make(map[string]string)
	prevHashes := make(map[string]string)

	c.mu.Lock()
	procRoot := c.procRoot
	passwdPath := c.passwdPath
	if passwdPath == "" {
		passwdPath = "/etc/passwd"
	}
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

	hasExistingPaths := false
	for k := range prev {
		if k != persistenceBaselineSchemaKey {
			hasExistingPaths = true
			break
		}
	}
	hasBaseline := initialized || hasExistingPaths
	schemaUpgrading := hasBaseline && prev[persistenceBaselineSchemaKey] != currentPersistenceBaselineSchema

	var watchFiles []string
	seenPath := make(map[string]struct{})
	addWatch := func(p string) {
		if p == "" || p == persistenceBaselineSchemaKey {
			return
		}
		clean := filepath.Clean(p)
		if clean == persistenceBaselineSchemaKey {
			return
		}
		if _, dup := seenPath[clean]; dup {
			return
		}
		seenPath[clean] = struct{}{}
		watchFiles = append(watchFiles, clean)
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
		for _, p := range passwdSSHAuthorizedKeysPaths(passwdPath) {
			addWatch(p)
		}
	}

	updates := make(map[string]string)
	drifted := make(map[string]string)
	deletedPaths := make(map[string]struct{})
	schemaAdded := 0
	for _, p := range watchFiles {
		if p == persistenceBaselineSchemaKey {
			continue
		}
		lfi, lerr := os.Lstat(p)
		if lerr != nil {
			continue
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			target, _ := os.Readlink(p)
			symHash := "symlink:" + hashSliceHex16([]byte(target))
			fileHashes[p] = symHash

			oldH, existed := prev[p]
			if existed && oldH != symHash {
				prevHashes[p] = oldH
				drifted[p] = symHash
				findings = append(findings, AuditFinding{
					Rule:     "persistence_symlink",
					File:     p,
					Detail:   fmt.Sprintf("persistence path is a symlink -> %s (%s -> %s)", target, oldH, symHash),
					Severity: core.SeverityHigh,
				})
			} else if !existed && hasBaseline {
				if schemaUpgrading {
					updates[p] = symHash
					schemaAdded++
				} else {
					drifted[p] = symHash
					findings = append(findings, AuditFinding{
						Rule:     "persistence_symlink",
						File:     p,
						Detail:   fmt.Sprintf("new persistence symlink detected -> %s (%s)", target, symHash),
						Severity: core.SeverityHigh,
					})
				}
			} else {
				updates[p] = symHash
			}
			continue
		}
		if !lfi.Mode().IsRegular() {
			continue
		}

		h, truncated, err := hashRegularFileStreaming(p, maxPersistenceFileBytes)
		if err != nil {
			continue
		}
		if truncated {
			slog.Warn("persistence file exceeds maximum hash ceiling; hashing prefix only", "path", p, "size", lfi.Size(), "max_bytes", maxPersistenceFileBytes)
		}
		fileHashes[p] = h

		oldH, existed := prev[p]
		if existed && oldH != h {
			prevHashes[p] = oldH
			drifted[p] = h
			findings = append(findings, AuditFinding{
				Rule:     "persistence_drift",
				File:     p,
				Detail:   fmt.Sprintf("file modified (%s -> %s)", oldH, h),
				Severity: core.SeverityHigh,
			})
		} else if !existed && hasBaseline {
			if schemaUpgrading {
				updates[p] = h
				schemaAdded++
			} else {
				drifted[p] = h
				findings = append(findings, AuditFinding{
					Rule:     "persistence_drift",
					File:     p,
					Detail:   fmt.Sprintf("new persistence file detected (%s)", h),
					Severity: core.SeverityHigh,
				})
			}
		} else {
			updates[p] = h
		}
	}

	// Diff previously baselined persistence paths against current filesystem state to catch deletions.
	if hasBaseline {
		var missingCandidates []string
		for k := range prev {
			if k == persistenceBaselineSchemaKey {
				continue
			}
			if _, ok := fileHashes[k]; !ok {
				missingCandidates = append(missingCandidates, k)
			}
		}
		sort.Strings(missingCandidates)
		for _, p := range missingCandidates {
			_, lerr := os.Lstat(p)
			if errors.Is(lerr, os.ErrNotExist) || errors.Is(lerr, syscall.ENOENT) || errors.Is(lerr, syscall.ENOTDIR) {
				oldH := prev[p]
				prevHashes[p] = oldH
				deletedPaths[p] = struct{}{}
				findings = append(findings, AuditFinding{
					Rule:     "persistence_deleted",
					File:     p,
					Detail:   fmt.Sprintf("baselined persistence file deleted (prev %s)", oldH),
					Severity: core.SeverityHigh,
				})
			}
		}
	}

	var snapshot map[string]string
	changed := !initialized && len(updates) > 0
	c.mu.Lock()
	if c.persistenceHashes == nil {
		c.persistenceHashes = make(map[string]string)
	}
	for k, v := range updates {
		if c.persistenceHashes[k] != v {
			changed = true
		}
		c.persistenceHashes[k] = v
	}
	if deferDriftCommit {
		if c.pendingPersistenceHashes == nil {
			c.pendingPersistenceHashes = make(map[string]string)
		}
		for k, v := range drifted {
			c.pendingPersistenceHashes[k] = v
		}
	} else {
		for k, v := range drifted {
			if c.persistenceHashes[k] != v {
				changed = true
			}
			c.persistenceHashes[k] = v
		}
		for k := range deletedPaths {
			if _, exists := c.persistenceHashes[k]; exists {
				delete(c.persistenceHashes, k)
				changed = true
			}
		}
	}
	if c.persistenceHashes[persistenceBaselineSchemaKey] != currentPersistenceBaselineSchema {
		c.persistenceHashes[persistenceBaselineSchemaKey] = currentPersistenceBaselineSchema
		changed = true
	}
	c.persistenceInitialized = true
	if bStore != nil && changed && len(c.persistenceHashes) > 0 {
		snapshot = make(map[string]string, len(c.persistenceHashes))
		for k, v := range c.persistenceHashes {
			snapshot[k] = v
		}
	}
	c.mu.Unlock()

	if schemaUpgrading {
		slog.Info("seeded expanded default persistence paths on schema upgrade", "added", schemaAdded)
	}

	if bStore != nil && len(snapshot) > 0 {
		if encoded, err := json.Marshal(snapshot); err == nil {
			bctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = bStore.SetBaseline(bctx, c.persistenceBaselineKey(), string(encoded))
			cancel()
		}
	}

	// Check extra UID=0 users in /etc/passwd.
	if data, err := readRegularFileLimited(passwdPath, maxSystemMetaFileBytes); err == nil {
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			parts := strings.Split(scanner.Text(), ":")
			if len(parts) >= 3 && parts[2] == "0" && parts[0] != "root" {
				findings = append(findings, AuditFinding{
					Rule:     "extra_uid0",
					File:     passwdPath,
					Detail:   fmt.Sprintf("unexpected UID=0 user %q", parts[0]),
					Severity: core.SeverityCritical,
				})
			}
		}
	}

	// Scan /proc/<pid>/exe for /tmp, /var/tmp, /dev/shm, /run, /memfd:, or (deleted) binaries.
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
			if strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") ||
				strings.HasPrefix(exe, "/dev/shm/") || strings.HasPrefix(exe, "/run/") ||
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
				sev := core.SeverityHigh
				if isSystemDeletedBinaryPath(basePath) {
					sev = core.SeverityInfo
				}
				findings = append(findings, AuditFinding{
					Rule:     "deleted_binary",
					File:     exe,
					Detail:   fmt.Sprintf("PID %d (%s) running deleted binary %s", pid, comm, exe),
					Severity: sev,
				})
			}
		}
	}

	return findings, fileHashes, prevHashes
}

var skippedEnvScanDirs = map[string]struct{}{
	"node_modules": {},
	".git":         {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"__pycache__":  {},
}

var privilegedGroupNames = map[string]struct{}{
	"docker": {},
	"lxd":    {},
	"sudo":   {},
	"wheel":  {},
	"root":   {},
	"adm":    {},
	"shadow": {},
	"disk":   {},
}

// AuditIsolation checks privileged groups (with drift detection), /proc hidepid,
// world-readable .env files/sockets, and unexpected SUID/SGID binaries recursively in writable dirs.
func (c *IntrusionCollector) AuditIsolation() []AuditFinding {
	findings := make([]AuditFinding, 0)

	c.mu.Lock()
	groupPath := c.groupPath
	if groupPath == "" {
		groupPath = "/etc/group"
	}
	envRoots := append([]string(nil), c.envRoots...)
	suidDirs := append([]string(nil), c.suidScanDirs...)
	prevGroupsInit := c.privGroupsInitialized
	prevGroups := make(map[string]string, len(c.privGroupMembers))
	for k, v := range c.privGroupMembers {
		prevGroups[k] = v
	}
	c.mu.Unlock()

	// Privileged groups (docker, lxd, sudo, wheel, root, adm, shadow, disk)
	if data, err := readRegularFileLimited(groupPath, maxSystemMetaFileBytes); err == nil {
		currGroups := make(map[string]string)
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
			if _, ok := privilegedGroupNames[grp]; !ok {
				continue
			}
			currGroups[grp] = members
			sev := core.SeverityInfo
			detail := fmt.Sprintf("group %s has members: %s", grp, members)
			if prevGroupsInit && prevGroups[grp] != members {
				sev = core.SeverityHigh
				detail = fmt.Sprintf("privileged group %s membership changed (%q -> %q)", grp, prevGroups[grp], members)
			}
			findings = append(findings, AuditFinding{
				Rule:     "privileged_group",
				File:     groupPath + ":" + grp,
				Detail:   detail,
				Severity: sev,
			})
		}
		c.mu.Lock()
		c.privGroupMembers = currGroups
		c.privGroupsInitialized = true
		c.mu.Unlock()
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

	// Check world-readable .env files in common web roots (BFS with raised total & per-dir budgets).
	if len(envRoots) == 0 {
		envRoots = []string{"/srv", "/var/www", "/opt"}
	}
	for _, root := range envRoots {
		walkIsolationDirBFS(root, maxEnvWalkDepth, maxEnvWalkEntries, maxEnvDirEntries, skippedEnvScanDirs, func(path string, d fs.DirEntry) {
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
		})
	}

	// Recursively walk /tmp, /dev/shm, /var/tmp (BFS with raised total & per-dir budgets) for unexpected SUID/SGID regular binaries.
	if len(suidDirs) == 0 {
		suidDirs = []string{"/tmp", "/dev/shm", "/var/tmp"}
	}
	for _, dir := range suidDirs {
		walkIsolationDirBFS(dir, maxSUIDWalkDepth, maxSUIDWalkEntries, maxSUIDDirEntries, nil, func(path string, d fs.DirEntry) {
			// DirEntry uses Lstat/d_type and never follows symlinks.
			if d.Type()&os.ModeSymlink != 0 {
				return
			}
			info, ierr := d.Info()
			if ierr != nil || !info.Mode().IsRegular() {
				return
			}
			isSUID := info.Mode()&os.ModeSetuid != 0
			isSGID := info.Mode()&os.ModeSetgid != 0
			if isSUID || isSGID {
				kind := "SUID"
				if isSUID && isSGID {
					kind = "SUID/SGID"
				} else if isSGID {
					kind = "SGID"
				}
				findings = append(findings, AuditFinding{
					Rule:     "unexpected_suid",
					File:     path,
					Detail:   fmt.Sprintf("%s binary found in %s", kind, path),
					Severity: core.SeverityCritical,
				})
			}
		})
	}

	return findings
}

// walkIsolationDirBFS traverses root breadth-first with both a per-directory entry cap and a
// total entry cap, logging warnings if either cap is hit so one crowded directory can never
// silently starve sibling directories. Symlinks to directories are never followed.
func walkIsolationDirBFS(
	root string,
	maxDepth, maxTotal, maxPerDir int,
	skipDirNames map[string]struct{},
	onFile func(path string, d fs.DirEntry),
) {
	cleanRoot := filepath.Clean(root)
	if cleanRoot == "" || cleanRoot == "." {
		return
	}
	if maxDepth < 0 {
		maxDepth = 0
	}
	if maxTotal <= 0 {
		maxTotal = 20000
	}
	if maxPerDir <= 0 {
		maxPerDir = 4000
	}

	type queueItem struct {
		path  string
		depth int
	}
	queue := []queueItem{{path: cleanRoot, depth: 0}}
	total := 0
	dirCapWarned := 0

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		var f *os.File
		var err error
		if cur.depth == 0 {
			f, err = os.Open(cur.path)
		} else {
			f, err = os.OpenFile(cur.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		}
		if err != nil {
			continue
		}
		if cur.depth == 0 {
			fi, serr := f.Stat()
			if serr != nil || !fi.IsDir() {
				_ = f.Close()
				continue
			}
		}

		entries, rerr := f.ReadDir(maxPerDir + 1)
		_ = f.Close()
		if rerr != nil && !errors.Is(rerr, io.EOF) && len(entries) == 0 {
			continue
		}

		if len(entries) > maxPerDir {
			dirCapWarned++
			if dirCapWarned <= 5 {
				slog.Warn("AuditIsolation walk reached per-directory entry cap; skipping remainder of directory",
					"root", cleanRoot, "dir", cur.path, "per_dir_cap", maxPerDir)
			}
			entries = entries[:maxPerDir]
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, d := range entries {
			if total >= maxTotal {
				slog.Warn("AuditIsolation walk reached total entry cap",
					"root", cleanRoot, "cap", maxTotal, "remaining_dirs", len(queue))
				return
			}
			total++
			full := filepath.Join(cur.path, d.Name())
			if d.IsDir() {
				if skipDirNames != nil {
					if _, skip := skipDirNames[d.Name()]; skip {
						continue
					}
				}
				if cur.depth+1 <= maxDepth {
					queue = append(queue, queueItem{path: full, depth: cur.depth + 1})
				}
				continue
			}
			onFile(full, d)
		}
	}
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

// AuditLogIntegrity compares current inode, size, and rolling prefix/tail hashes against
// previous snapshots to detect truncation without rotation, inode swaps, equal-size in-place
// scrubbing, missing logs, and stopped journald. Serialized for concurrent callers.
func (c *IntrusionCollector) AuditLogIntegrity(ctx context.Context) []LogIntegrityFinding {
	c.logAuditMu.Lock()
	defer c.logAuditMu.Unlock()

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
		c.mu.Unlock()

		prefixHash, prefixLen, tailOffset, tailHash, tailLen, fullHash, fullLen, midCheckpoints := snapshotLogHashes(p, size)
		nextState := LogState{
			Path:           p,
			Inode:          inode,
			Size:           size,
			PrefixHash:     prefixHash,
			PrefixLen:      prefixLen,
			TailOffset:     tailOffset,
			TailHash:       tailHash,
			TailLen:        tailLen,
			FullHash:       fullHash,
			FullLen:        fullLen,
			MidCheckpoints: midCheckpoints,
			CheckedAt:      now,
		}

		if !existed {
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		if inode != 0 && prev.Inode != 0 && inode != prev.Inode {
			// Check whether legitimate log rotation created <path>.1 or <path>.1.gz with inode/content continuity.
			if !c.hasRecentRotatedSiblingForState(p, now, inode, prev) {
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
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		if size < prev.Size {
			// Handle logrotate copytruncate: if a freshly rotated sibling exists within 120s
			// with verified continuity, treat the size reset as legitimate rotation.
			if !c.hasRotatedSiblingForStateWithin(p, now, 120*time.Second, inode, prev) {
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
			c.mu.Lock()
			c.logStates[p] = nextState
			c.mu.Unlock()
			continue
		}

		// Same inode and size >= prev.Size: verify prefix, tail, and full/checkpoint hashes at prev.Size
		// to catch equal-size or larger in-place scrubbing/overwrites anywhere in prior log history.
		if prev.Size > 0 && !verifyLogStateContinuity(p, prev) {
			findings = append(findings, LogIntegrityFinding{
				Path:      p,
				Kind:      "in_place_tamper",
				Detail:    fmt.Sprintf("log %s modified in-place on same inode %d (size %d -> %d)", p, inode, prev.Size, size),
				PrevInode: prev.Inode,
				CurrInode: inode,
				PrevSize:  prev.Size,
				CurrSize:  size,
				Severity:  core.SeverityCritical,
			})
		}

		c.mu.Lock()
		c.logStates[p] = nextState
		c.mu.Unlock()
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

func hashSliceHex16(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
}

func snapshotLogHashes(path string, size int64) (
	prefixHash string, prefixLen int64,
	tailOffset int64, tailHash string, tailLen int64,
	fullHash string, fullLen int64,
	midCheckpoints []LogHashCheckpoint,
) {
	if size <= 0 {
		return
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	if size <= logFullHashMaxBytes {
		// Single streaming pass over [0..size): compute prefix (first 4 KiB),
		// tail (last 4 KiB), and full streaming SHA-256 without buffering the file.
		fullH := sha256.New()
		pCap := size
		if pCap > logHashSampleBytes {
			pCap = logHashSampleBytes
		}
		prefixBuf := make([]byte, 0, pCap)
		tailBuf := make([]byte, 0, logHashSampleBytes)
		buf := make([]byte, 32*1024)
		var total int64
		lr := io.LimitReader(f, size)
		for {
			n, rerr := lr.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = fullH.Write(chunk)
				if int64(len(prefixBuf)) < pCap {
					need := int(pCap) - len(prefixBuf)
					if need > n {
						need = n
					}
					prefixBuf = append(prefixBuf, chunk[:need]...)
				}
				if n >= logHashSampleBytes {
					tailBuf = append(tailBuf[:0], chunk[n-logHashSampleBytes:]...)
				} else if len(tailBuf)+n <= logHashSampleBytes {
					tailBuf = append(tailBuf, chunk...)
				} else {
					drop := len(tailBuf) + n - logHashSampleBytes
					copy(tailBuf, tailBuf[drop:])
					tailBuf = append(tailBuf[:len(tailBuf)-drop], chunk...)
				}
				total += int64(n)
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				return "", 0, 0, "", 0, "", 0, nil
			}
		}
		if total > 0 {
			fullLen = total
			fullHash = hex.EncodeToString(fullH.Sum(nil))[:16]
			if len(prefixBuf) > 0 {
				prefixHash = hashSliceHex16(prefixBuf)
				prefixLen = int64(len(prefixBuf))
			}
			if len(tailBuf) > 0 {
				tailLen = int64(len(tailBuf))
				tailOffset = total - tailLen
				tailHash = hashSliceHex16(tailBuf)
			}
		}
		return
	}

	// Large log (> 16 MiB): hash prefix 4 KiB, tail 4 KiB, and middle checkpoints at 25%, 50%, 75%.
	pBuf := make([]byte, logHashSampleBytes)
	if n, rerr := f.ReadAt(pBuf, 0); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
		prefixHash = hashSliceHex16(pBuf[:n])
		prefixLen = int64(n)
	}

	tOff := size - logHashSampleBytes
	if tOff < 0 {
		tOff = 0
	}
	tBuf := make([]byte, size-tOff)
	if n, rerr := f.ReadAt(tBuf, tOff); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
		tailOffset = tOff
		tailHash = hashSliceHex16(tBuf[:n])
		tailLen = int64(n)
	}

	for _, off := range []int64{size / 4, size / 2, (size * 3) / 4} {
		want := int64(logHashSampleBytes)
		if off+want > size {
			want = size - off
		}
		if off < 0 || want <= 0 {
			continue
		}
		cpBuf := make([]byte, want)
		if n, rerr := f.ReadAt(cpBuf, off); n > 0 && (rerr == nil || errors.Is(rerr, io.EOF)) {
			midCheckpoints = append(midCheckpoints, LogHashCheckpoint{
				Offset: off,
				Len:    int64(n),
				Hash:   hashSliceHex16(cpBuf[:n]),
			})
		}
	}
	return
}

func verifyLogStateContinuity(path string, prev LogState) bool {
	if prev.PrefixHash == "" && prev.TailHash == "" && prev.FullHash == "" && len(prev.MidCheckpoints) == 0 {
		return true
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		// Fail closed: an unreadable, symlink-swapped, or non-regular tracked log is tamper.
		return false
	}
	defer func() { _ = f.Close() }()

	if prev.PrefixLen > 0 && prev.PrefixHash != "" {
		buf := make([]byte, prev.PrefixLen)
		n, rerr := f.ReadAt(buf, 0)
		if int64(n) < prev.PrefixLen || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != prev.PrefixHash {
			return false
		}
	}
	if prev.TailLen > 0 && prev.TailHash != "" {
		buf := make([]byte, prev.TailLen)
		n, rerr := f.ReadAt(buf, prev.TailOffset)
		if int64(n) < prev.TailLen || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != prev.TailHash {
			return false
		}
	}
	if prev.FullLen > 0 && prev.FullHash != "" {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return false
		}
		h := sha256.New()
		n, cerr := io.CopyN(h, f, prev.FullLen)
		if cerr != nil || n < prev.FullLen {
			return false
		}
		if hex.EncodeToString(h.Sum(nil))[:16] != prev.FullHash {
			return false
		}
	}
	for _, cp := range prev.MidCheckpoints {
		if cp.Len <= 0 || cp.Hash == "" {
			continue
		}
		buf := make([]byte, cp.Len)
		n, rerr := f.ReadAt(buf, cp.Offset)
		if int64(n) < cp.Len || (rerr != nil && !errors.Is(rerr, io.EOF)) {
			return false
		}
		if hashSliceHex16(buf) != cp.Hash {
			return false
		}
	}
	return true
}

func hasMatchingFilePrefix(path string, prefixHash string, prefixLen int64) bool {
	if prefixHash == "" || prefixLen <= 0 {
		return true
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, prefixLen)
	n, rerr := io.ReadFull(f, buf)
	if int64(n) < prefixLen || (rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF)) {
		return false
	}
	return hashSliceHex16(buf) == prefixHash
}

func (c *IntrusionCollector) isConsumedRotatedSibling(id rotatedSiblingID, now time.Time) bool {
	if id.ino == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.consumedRotatedSiblings) == 0 {
		return false
	}
	if ts, ok := c.consumedRotatedSiblings[id]; ok {
		if now.Sub(ts) <= 24*time.Hour {
			return true
		}
		delete(c.consumedRotatedSiblings, id)
	}
	return false
}

func (c *IntrusionCollector) markConsumedRotatedSibling(id rotatedSiblingID, now time.Time) {
	if id.ino == 0 {
		return
	}
	c.mu.Lock()
	if c.consumedRotatedSiblings == nil {
		c.consumedRotatedSiblings = make(map[rotatedSiblingID]time.Time)
	}
	if len(c.consumedRotatedSiblings) > 256 {
		for k, ts := range c.consumedRotatedSiblings {
			if now.Sub(ts) > 24*time.Hour {
				delete(c.consumedRotatedSiblings, k)
			}
		}
	}
	c.consumedRotatedSiblings[id] = now
	c.mu.Unlock()
}

func (c *IntrusionCollector) hasRecentRotatedSiblingForState(path string, now time.Time, liveInode uint64, prev LogState) bool {
	return c.hasRotatedSiblingForStateWithin(path, now, 2*time.Hour, liveInode, prev)
}

func (c *IntrusionCollector) hasRotatedSiblingForStateWithin(path string, now time.Time, maxAge time.Duration, liveInode uint64, prev LogState) bool {
	ok, sid := hasRotatedSiblingWithinChecked(path, now, maxAge, liveInode, prev, func(id rotatedSiblingID) bool {
		return c.isConsumedRotatedSibling(id, now)
	})
	if ok {
		c.markConsumedRotatedSibling(sid, now)
	}
	return ok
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

func readMinUncompressedBytesWithPrefix(r io.Reader, minReq int64, prefixHash string, prefixLen int64) bool {
	need := minReq
	if prefixHash != "" && prefixLen > need {
		need = prefixLen
	}
	var total int64
	var prefixBuf []byte
	if prefixHash != "" && prefixLen > 0 {
		prefixBuf = make([]byte, 0, prefixLen)
	}
	buf := make([]byte, 8192)
	for total < need {
		want := need - total
		if want > int64(len(buf)) {
			want = int64(len(buf))
		}
		n, rerr := r.Read(buf[:want])
		if n > 0 {
			if len(prefixBuf) < cap(prefixBuf) {
				rem := cap(prefixBuf) - len(prefixBuf)
				take := n
				if take > rem {
					take = rem
				}
				prefixBuf = append(prefixBuf, buf[:take]...)
			}
			total += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return false
		}
	}
	if total < minReq {
		return false
	}
	if prefixHash != "" && prefixLen > 0 {
		if int64(len(prefixBuf)) < prefixLen || hashSliceHex16(prefixBuf) != prefixHash {
			return false
		}
	}
	return true
}

// hasValidGzipSiblingContinuity opens path as a regular file, decompresses it via compress/gzip.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without header or DEFLATE stream errors. Reading is bounded to minRequired bytes (<=64 KiB)
// so large rotated logs or gzip bombs cannot cause excessive CPU or memory usage.
func hasValidGzipSiblingContinuity(path string, prevSize int64, prefixHash string, prefixLen int64) bool {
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

	return readMinUncompressedBytesWithPrefix(gz, minGzipUncompressedBytes(prevSize), prefixHash, prefixLen)
}

// hasValidBzip2SiblingContinuity opens path as a regular file, decompresses it via compress/bzip2.NewReader,
// and confirms it yields at least minGzipUncompressedBytes(prevSize) real uncompressed bytes
// without bzip2 header or stream errors (bounded to <=64 KiB).
func hasValidBzip2SiblingContinuity(path string, prevSize int64, prefixHash string, prefixLen int64) bool {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	bz := bzip2.NewReader(f)
	return readMinUncompressedBytesWithPrefix(bz, minGzipUncompressedBytes(prevSize), prefixHash, prefixLen)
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

// hasValidExternalCompressedSiblingContinuity invokes `<bin> -dc` (zstd or xz) with a
// bounded 2s timeout when installed, feeding the regular file over stdin (no path flag
// injection or symlink TOCTOU) and reading at most 4 KiB via io.LimitReader to verify
// actual prefix hash continuity against prev.PrefixHash. Returns handled=false only when
// the binary is not installed on PATH; when installed, fails closed on any decompression
// error or prefix hash mismatch (defeating magic+random-bytes decoys).
func hasValidExternalCompressedSiblingContinuity(path, bin string, prevSize int64, prefixHash string, prefixLen int64) (handled bool, valid bool) {
	binPath, err := exec.LookPath(bin)
	if err != nil {
		return false, false
	}
	f, err := openRegularReadOnly(path)
	if err != nil {
		return true, false
	}
	defer func() { _ = f.Close() }()

	want := prefixLen
	if prefixHash == "" || want <= 0 {
		want = minGzipUncompressedBytes(prevSize)
	}
	if want > logHashSampleBytes {
		want = logHashSampleBytes
	}
	if want <= 0 {
		want = 16
	}

	ctx, cancel := context.WithTimeout(context.Background(), externalDecompressTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "-dc") // #nosec G204 -- bin is hardcoded "zstd" or "xz" resolved via exec.LookPath; input passed via Stdin
	cmd.Stdin = f
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return true, false
	}
	if err := cmd.Start(); err != nil {
		return true, false
	}

	buf := make([]byte, want)
	n, readErr := io.ReadFull(io.LimitReader(stdout, want), buf)
	// Stop the decompressor once the prefix sample has been read so huge rotated logs return immediately.
	cancel()
	waitErr := cmd.Wait()

	if int64(n) < want {
		return true, false
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return true, false
	}
	if prefixHash != "" && prefixLen > 0 {
		cmpLen := prefixLen
		if cmpLen > int64(n) {
			return true, false
		}
		return true, hashSliceHex16(buf[:cmpLen]) == prefixHash
	}
	// When no prefix hash was recorded, require clean decompression or sufficient decompressed output.
	_ = waitErr
	return true, true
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

func hasRotatedSiblingWithinChecked(
	path string,
	now time.Time,
	maxAge time.Duration,
	liveInode uint64,
	prev LogState,
	isConsumed func(rotatedSiblingID) bool,
) (bool, rotatedSiblingID) {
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
	prevSize := prev.Size
	minUncompressed := prevSize / 4
	if minUncompressed < 1 {
		minUncompressed = 1
	}
	for _, cand := range candidates {
		fi, err := os.Lstat(cand)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
			continue
		}
		var candIno uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			candIno = st.Ino
			if liveInode != 0 && candIno == liveInode {
				continue
			}
		}
		sid := rotatedSiblingID{ino: candIno, size: fi.Size(), mtimeNano: fi.ModTime().UnixNano()}
		if isConsumed != nil && isConsumed(sid) {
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
				if !hasValidGzipSiblingContinuity(cand, prevSize, prev.PrefixHash, prev.PrefixLen) {
					continue
				}
				return true, sid
			case strings.HasSuffix(lowerCand, ".bz2"):
				if !hasValidBzip2SiblingContinuity(cand, prevSize, prev.PrefixHash, prev.PrefixLen) {
					continue
				}
				return true, sid
			case strings.HasSuffix(lowerCand, ".zst"):
				if handled, ok := hasValidExternalCompressedSiblingContinuity(cand, "zstd", prevSize, prev.PrefixHash, prev.PrefixLen); handled {
					if !ok {
						continue
					}
					return true, sid
				}
				if fi.Size() < minCompressedSiblingSize(prevSize) || !hasValidHighEntropyCompressedSibling(cand) {
					continue
				}
				return true, sid
			default: // .xz
				if handled, ok := hasValidExternalCompressedSiblingContinuity(cand, "xz", prevSize, prev.PrefixHash, prev.PrefixLen); handled {
					if !ok {
						continue
					}
					return true, sid
				}
				if fi.Size() < minCompressedSiblingSize(prevSize) || !hasValidHighEntropyCompressedSibling(cand) {
					continue
				}
				return true, sid
			}
		}
		if fi.Size() < minUncompressed {
			continue
		}
		// Require either exact inode continuity (rename rotation) or verified content prefix continuity.
		if prev.Inode != 0 && candIno == prev.Inode {
			return true, sid
		}
		if prev.PrefixHash != "" && prev.PrefixLen > 0 {
			if !hasMatchingFilePrefix(cand, prev.PrefixHash, prev.PrefixLen) {
				continue
			}
		}
		return true, sid
	}
	return false, rotatedSiblingID{}
}

func defaultJournaldActive(ctx context.Context) bool {
	// Skip false alarms on non-systemd environments / containers.
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return true
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return true
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := exec.CommandContext(tctx, "systemctl", "is-active", "--quiet", "systemd-journald").Run()
	return err == nil
}

// CheckCanaryEvent processes a canary, /etc/vigil, or Ed25519 key tamper event, optionally executing
// <100ms Pre-Root Auto-Freeze (cgroup.freeze / SIGSTOP) if allowed by PolicyGuard.CanAutoFreeze.
// Direct callers default to treating the event as a write/tamper access; kernel watchers call
// CheckCanaryEventWithAccess to distinguish read-only secret-free config.yaml opens from writes/metadata changes.
func (c *IntrusionCollector) CheckCanaryEvent(path string, pid int, procName string) core.Signal {
	return c.CheckCanaryEventWithAccess(path, pid, procName, true)
}

// CheckCanaryEventWithAccess processes a canary, vigil config, or key access event with explicit
// write/metadata vs read-only classification.
//
// Security invariants:
//   - config.yaml containing plaintext secrets, vigil.env, ephemeral_web_token, keys/*, *.key, *.pem,
//     explicit canary paths, and any write/metadata change ALWAYS remain SeverityCritical with
//     ForceImmediate=true and invoke Auto-Freeze & onMayday.
//   - Read-only opens of config.yaml ONLY downgrade to SeverityInfo when config.yaml has ZERO
//     plaintext secrets (verified via config.ConfigHasPlaintextSecrets).
func (c *IntrusionCollector) CheckCanaryEventWithAccess(path string, pid int, procName string, isWriteOrMeta bool) core.Signal {
	return c.checkCanaryEventInternal(path, pid, procName, isWriteOrMeta, nil)
}

func isSensitiveSecretFilePath(p string) bool {
	if p == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(filepath.Clean(p)))
	return base == "ephemeral_web_token" || isSensitiveEnvFileName(base) ||
		strings.Contains(base, ".key") || strings.Contains(base, ".pem")
}

func (c *IntrusionCollector) checkCanaryEventInternal(
	path string,
	pid int,
	procName string,
	isWriteOrMeta bool,
	asyncDispatch func(sig core.Signal, pid int, froze bool),
) core.Signal {
	now := time.Now().UTC()
	isSecretFile := isSensitiveSecretFilePath(path)
	isConfigMayday := c.isWatchedConfigPath(path)
	isKeyMayday := c.isProtectedKeyPath(path)
	isConfigReadOnly := !isWriteOrMeta && !isSecretFile && c.isWatchedConfigReadSafePath(path) && !c.isPrivateKeyOrKeysDirPath(path)
	isMayday := (isConfigMayday || isKeyMayday || isSecretFile) && !isConfigReadOnly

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
	cleanBase := strings.ToLower(filepath.Base(filepath.Clean(path)))
	if isConfigReadOnly {
		severity = core.SeverityInfo
		forceImmediate = false
		title = fmt.Sprintf("Config read: %s by PID %d (%s)", path, pid, procName)
		fp = fmt.Sprintf("mayday:%s:%s:read", c.nodeID, filepath.Clean(path))
	} else if cleanBase == "ephemeral_web_token" {
		title = fmt.Sprintf("MAYDAY: vigil ephemeral_web_token accessed (%s) by PID %d (%s)", path, pid, procName)
		fp = fmt.Sprintf("mayday:%s:%s:%d", c.nodeID, path, pid)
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
	} else if isSecretFile {
		title = fmt.Sprintf("MAYDAY: vigil secret file accessed (%s) by PID %d (%s)", path, pid, procName)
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
	if asyncDispatch != nil {
		asyncDispatch(sig, pid, froze)
	} else if cb != nil {
		cb(sig, pid, froze)
	}
	return sig
}

func (c *IntrusionCollector) emitWatcherAlert(
	kind, backend, path, detail string,
	asyncDispatch func(sig core.Signal, pid int, froze bool),
) core.Signal {
	now := time.Now().UTC()
	fp := fmt.Sprintf("mayday:%s:watcher_%s:%s", c.nodeID, kind, backend)
	if path != "" {
		fp += ":" + filepath.Clean(path)
	}
	sig := core.Signal{
		Source:         "intrusion",
		NodeID:         c.nodeID,
		Fingerprint:    fp,
		Title:          fmt.Sprintf("MAYDAY: %s canary watcher %s (%s)", backend, kind, detail),
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
		RawData: map[string]any{
			"backend": backend,
			"kind":    kind,
			"path":    path,
			"detail":  detail,
			"mayday":  true,
		},
		TS: now,
	}
	if asyncDispatch != nil {
		asyncDispatch(sig, 0, false)
	} else {
		c.mu.Lock()
		cb := c.onMayday
		c.mu.Unlock()
		if cb != nil {
			cb(sig, 0, false)
		}
	}
	return sig
}

type asyncMaydayQueue struct {
	ch   chan maydayDispatch
	done chan struct{}
	once sync.Once
}

func (c *IntrusionCollector) newAsyncMaydayQueue() *asyncMaydayQueue {
	q := &asyncMaydayQueue{
		ch:   make(chan maydayDispatch, maydayQueueCap),
		done: make(chan struct{}),
	}
	go func() {
		defer close(q.done)
		for item := range q.ch {
			c.mu.Lock()
			cb := c.onMayday
			c.mu.Unlock()
			if cb == nil {
				continue
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						slog.Error("mayday callback panicked", "panic", r)
					}
				}()
				cb(item.sig, item.pid, item.froze)
			}()
		}
	}()
	return q
}

func (q *asyncMaydayQueue) dispatch(sig core.Signal, pid int, froze bool) {
	select {
	case q.ch <- maydayDispatch{sig: sig, pid: pid, froze: froze}:
	default:
		slog.Warn("mayday async dispatch queue full; dropping excess event", "fingerprint", sig.Fingerprint)
	}
}

func (q *asyncMaydayQueue) closeAndWait() {
	q.once.Do(func() {
		close(q.ch)
	})
	<-q.done
}

// Linux fanotify constants (from <linux/fanotify.h>).
const (
	fanAccess          = 0x00000001
	fanModify          = 0x00000002
	fanAttrib          = 0x00000004
	fanCloseWrite      = 0x00000008
	fanCloseNoWrite    = 0x00000010
	fanOpen            = 0x00000020
	fanMovedFrom       = 0x00000040
	fanMovedTo         = 0x00000080
	fanCreate          = 0x00000100
	fanDelete          = 0x00000200
	fanDeleteSelf      = 0x00000400
	fanMoveSelf        = 0x00000800
	fanQOverflow       = 0x00004000
	fanEventOnChild    = 0x08000000
	fanWriteOrMetaMask = fanModify | fanCloseWrite | fanAttrib |
		fanMovedFrom | fanMovedTo | fanCreate | fanDelete | fanDeleteSelf | fanMoveSelf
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

func fanotifyMaskIsReadOnly(mask uint64) bool {
	return mask&fanWriteOrMetaMask == 0 && mask&(fanOpen|fanAccess|fanCloseNoWrite) != 0
}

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
	clean := filepath.Clean(p)
	return pathWithinDir(clean, "/var/lib/vigil/keys") ||
		pathWithinDir(clean, "/var/lib/vigil/tls") ||
		clean == "/var/lib/vigil/ephemeral_web_token"
}

func isVigilConfigReadSafePath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if clean == "/etc/vigil" {
		return true
	}
	if clean == "/etc/vigil/config.yaml" {
		return !config.ConfigHasPlaintextSecrets(clean)
	}
	return false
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
	clean := filepath.Clean(p)
	if isVigilKeyPath(clean) {
		return true
	}
	c.mu.Lock()
	defaultDataDir := c.defaultDataDir
	defaultKeyDir := c.defaultKeyDir
	defaultTLSDir := c.defaultTLSDir
	keyPaths := append([]string(nil), c.keyPaths...)
	c.mu.Unlock()
	if defaultDataDir != "" && clean == filepath.Join(defaultDataDir, "ephemeral_web_token") {
		return true
	}
	if defaultKeyDir != "" && pathWithinDir(clean, defaultKeyDir) {
		return true
	}
	if defaultTLSDir != "" && pathWithinDir(clean, defaultTLSDir) {
		return true
	}
	for _, kp := range keyPaths {
		kp = strings.TrimSpace(kp)
		if kp == "" {
			continue
		}
		cleanKP := filepath.Clean(kp)
		if pathWithinDir(clean, cleanKP) {
			return true
		}
		if isKeyDirectoryPath(kp) {
			continue
		}
		parent := filepath.Dir(cleanKP)
		if parent != "" && parent != "." && parent != string(filepath.Separator) && pathWithinDir(clean, parent) {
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

func procStatusIsRootUID(statusData []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(statusData))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
		if len(fields) < 2 {
			return false
		}
		if fields[0] != "0" || fields[1] != "0" {
			return false
		}
		if len(fields) >= 4 && fields[3] != "0" {
			return false
		}
		return true
	}
	return false
}

func isDefaultCLIReadableConfigOrTokenPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	base := strings.ToLower(filepath.Base(clean))
	if strings.Contains(base, ".key") || strings.Contains(base, ".pem") || isSensitiveEnvFileName(base) {
		return false
	}
	switch clean {
	case "/etc/vigil/config.yaml", "/var/lib/vigil/ephemeral_web_token", "/etc/vigil/ephemeral_web_token":
		return true
	default:
		return false
	}
}

func (c *IntrusionCollector) isCLIReadableConfigOrTokenPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	base := strings.ToLower(filepath.Base(clean))
	if strings.Contains(base, ".key") || strings.Contains(base, ".pem") || isSensitiveEnvFileName(base) {
		return false
	}
	if base != "config.yaml" && base != "ephemeral_web_token" {
		return false
	}
	if isDefaultCLIReadableConfigOrTokenPath(clean) {
		return true
	}

	c.mu.Lock()
	vigilDir := c.vigilConfigDir
	defaultDataDir := c.defaultDataDir
	c.mu.Unlock()

	if base == "config.yaml" {
		return vigilDir != "" && clean == filepath.Join(filepath.Clean(vigilDir), "config.yaml")
	}
	if defaultDataDir != "" && clean == filepath.Join(filepath.Clean(defaultDataDir), "ephemeral_web_token") {
		return true
	}
	return vigilDir != "" && clean == filepath.Join(filepath.Clean(vigilDir), "ephemeral_web_token")
}

func verifySelfBinaryPID(procRoot string, evPID int, selfID selfExeIdentity, hashFn func(string) ([32]byte, error)) bool {
	if !selfID.valid || evPID <= 0 {
		return false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	pidDir := filepath.Join(procRoot, strconv.Itoa(evPID))
	statusData, err := os.ReadFile(filepath.Join(pidDir, "status"))
	if err != nil || !procStatusIsRootUID(statusData) {
		return false
	}

	exeLink := filepath.Join(pidDir, "exe")
	target, err := os.Readlink(exeLink)
	if err != nil || target == "" || strings.HasSuffix(target, " (deleted)") {
		return false
	}

	fi, err := os.Stat(exeLink)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != selfID.dev || st.Ino != selfID.ino {
		return false
	}

	if hashFn != nil {
		sum, herr := hashFn(exeLink)
		return herr == nil && sum == selfID.sha256
	}

	f, err := os.Open(exeLink)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	openFI, err := f.Stat()
	if err != nil || !openFI.Mode().IsRegular() {
		return false
	}
	openST, ok := openFI.Sys().(*syscall.Stat_t)
	if !ok || uint64(openST.Dev) != selfID.dev || openST.Ino != selfID.ino {
		return false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum == selfID.sha256
}

func (c *IntrusionCollector) resolveSelfExeIdentity(selfExePath string) selfExeIdentity {
	c.mu.Lock()
	fn := c.selfExeIdentityFn
	c.mu.Unlock()
	if selfExePath != "" && selfExePath != "/proc/self/exe" {
		if id, err := computeExeIdentity(selfExePath); err == nil {
			return id
		}
		return selfExeIdentity{}
	}
	if fn != nil {
		return fn()
	}
	return defaultSelfExeIdentity()
}

// isVerifiedSelfBinaryReadOnly returns true ONLY when evPID is a live uid=0 instance of the
// exact same vigil binary (non-deleted /proc/<pid>/exe matching cached (dev, ino) AND SHA-256)
// performing a read-only open on a CLI-readable config/token file (config.yaml or ephemeral_web_token).
// Write/metadata events, non-root UIDs, modified/copied/deleted binaries, and private keys/env files
// ALWAYS return false.
func (c *IntrusionCollector) isVerifiedSelfBinaryReadOnly(evPID int, path string, isReadOnly bool) bool {
	c.mu.Lock()
	procRoot := c.procRoot
	c.mu.Unlock()
	return c.isVerifiedSelfBinaryReadOnlyWithProc(procRoot, "/proc/self/exe", evPID, path, isReadOnly)
}

func (c *IntrusionCollector) isVerifiedSelfBinaryReadOnlyWithProc(procRoot, selfExePath string, evPID int, path string, isReadOnly bool) bool {
	if !isReadOnly || evPID <= 0 {
		return false
	}
	if !c.isCLIReadableConfigOrTokenPath(path) {
		return false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	c.mu.Lock()
	hashFn := c.exeHashFn
	c.mu.Unlock()
	selfID := c.resolveSelfExeIdentity(selfExePath)
	return verifySelfBinaryPID(procRoot, evPID, selfID, hashFn)
}

// shouldIgnoreFanotifyEvent evaluates whether a fanotify event should be suppressed as a
// verified self-access or public TLS certificate read.
// Modifications (fanModify/fanCloseWrite/meta), canary files outside /etc/vigil, Ed25519 key files
// (/var/lib/vigil/keys/*, /etc/vigil/keys/*, /etc/vigil/*.key, env), non-root UIDs, modified/copied
// binaries, and short-lived external PIDs whose /proc/<pid>/exe has already vanished are NEVER ignored.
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

	isReadOnly := fanotifyMaskIsReadOnly(mask)
	if isReadOnly && isDefaultPublicTLSCertPath(path) {
		return true, comm
	}

	if isReadOnly && evPID > 0 && isDefaultCLIReadableConfigOrTokenPath(path) {
		var selfID selfExeIdentity
		if selfExePath == "" || selfExePath == "/proc/self/exe" {
			selfID = defaultSelfExeIdentity()
		} else if id, err := computeExeIdentity(selfExePath); err == nil {
			selfID = id
		}
		if verifySelfBinaryPID(procRoot, evPID, selfID, nil) {
			slog.Debug("suppressed verified self-binary read-only config/token open", "path", path, "pid", evPID, "process", comm)
			return true, comm
		}
	}

	if isReadOnly && isVigilConfigReadSafePath(path) {
		if evPID == 0 {
			// When kernel/pid-ns cannot attribute a PID (evPID == 0), skip ONLY read-only
			// opens of /etc/vigil or secret-free /etc/vigil/config.yaml; keys, env, and canaries ALWAYS alert.
			return true, comm
		}
	}

	return false, comm
}

func (c *IntrusionCollector) shouldIgnoreFanotify(procRoot, selfExePath, path string, mask uint64, evPID, selfPID int, now time.Time) (ignore bool, comm string) {
	_ = now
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
	isReadOnly := fanotifyMaskIsReadOnly(mask)
	if isReadOnly && c.isPublicTLSCertPath(path) {
		return true, comm
	}
	if isReadOnly && c.isVerifiedSelfBinaryReadOnlyWithProc(procRoot, selfExePath, evPID, path, isReadOnly) {
		slog.Debug("suppressed verified self-binary read-only config/token open", "path", path, "pid", evPID, "process", comm)
		return true, comm
	}
	if isReadOnly && c.isWatchedConfigReadSafePath(path) {
		if evPID == 0 {
			return true, comm
		}
		if evPID > 0 {
			c.mu.Lock()
			hashFn := c.exeHashFn
			c.mu.Unlock()
			if verifySelfBinaryPID(procRoot, evPID, c.resolveSelfExeIdentity(selfExePath), hashFn) {
				slog.Debug("suppressed verified self-binary read-only config dir open", "path", path, "pid", evPID, "process", comm)
				return true, comm
			}
		}
	}
	return false, comm
}

func (c *IntrusionCollector) handleFanotifyEvent(
	procRoot, selfExePath, path string,
	mask uint64,
	evPID, selfPID int,
	evNow time.Time,
	asyncDispatch func(sig core.Signal, pid int, froze bool),
) (core.Signal, bool) {
	if path == "" {
		return core.Signal{}, true
	}
	ignore, comm := c.shouldIgnoreFanotify(procRoot, selfExePath, path, mask, evPID, selfPID, evNow)
	if ignore {
		return core.Signal{}, true
	}
	isReadOnly := fanotifyMaskIsReadOnly(mask)
	if c.isVerifiedSelfBinaryReadOnlyWithProc(procRoot, selfExePath, evPID, path, isReadOnly) {
		slog.Debug("suppressed verified self-binary read-only config/token open", "path", path, "pid", evPID, "process", comm)
		return core.Signal{}, true
	}
	sig := c.checkCanaryEventInternal(path, evPID, comm, !isReadOnly, asyncDispatch)
	if sig.Severity == core.SeverityCritical {
		c.recordFanotifyEvent(path, evNow)
	}
	return sig, false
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

func isSensitiveWatchTargetName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	switch lower {
	case "node.key", "hub.key", "vigil.env", "ephemeral_web_token", "ca.key", "tls.key", "config.yaml":
		return true
	}
	return isSensitiveEnvFileName(lower) || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pem")
}

func (c *IntrusionCollector) shouldDirectWatchFile(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if isSensitiveWatchTargetName(filepath.Base(clean)) {
		return true
	}
	return c.isPrivateKeyOrKeysDirPath(clean)
}

// candidateCanaryWatchPaths returns the deduplicated candidate paths that should be monitored
// by fanotify/inotify: configured canaryPaths, /etc/vigil and its existing immediate subdirectories,
// <DataDir>/keys, <DataDir>/tls, <DataDir>/ephemeral_web_token, configured KeyPath files & dirs,
// AND direct file inode paths for sensitive files (node.key, hub.key, vigil.env, ephemeral_web_token,
// ca.key, tls.key, config.yaml, *.key, *.pem) to defeat same-FS hardlink evasion.
func (c *IntrusionCollector) candidateCanaryWatchPaths() []string {
	c.mu.Lock()
	canaryPaths := append([]string(nil), c.canaryPaths...)
	keyPaths := append([]string(nil), c.keyPaths...)
	vigilDir := c.vigilConfigDir
	defaultDataDir := c.defaultDataDir
	defaultKeyDir := c.defaultKeyDir
	defaultTLSDir := c.defaultTLSDir
	c.mu.Unlock()

	if vigilDir == "" {
		vigilDir = "/etc/vigil"
	}
	if defaultDataDir == "" {
		defaultDataDir = "/var/lib/vigil"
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
	addSensitiveFilesInDir := func(dir string, watchAllRegular bool) {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				full := filepath.Join(dir, e.Name())
				if e.IsDir() {
					add(full)
					if subEntries, serr := os.ReadDir(full); serr == nil {
						for _, se := range subEntries {
							if se.IsDir() {
								continue
							}
							if watchAllRegular || isSensitiveWatchTargetName(se.Name()) {
								add(filepath.Join(full, se.Name()))
							}
						}
					}
					continue
				}
				if watchAllRegular || isSensitiveWatchTargetName(e.Name()) {
					add(full)
				}
			}
		}
	}
	addDirAndSubdirs := func(dir string, watchAllRegular bool, explicitFiles ...string) {
		add(dir)
		addSensitiveFilesInDir(dir, watchAllRegular)
		for _, f := range explicitFiles {
			add(filepath.Join(dir, f))
		}
	}

	for _, p := range canaryPaths {
		add(p)
		if realTarget, err := filepath.EvalSymlinks(p); err == nil && realTarget != "" {
			add(realTarget)
		}
	}
	addDirAndSubdirs(vigilDir, false, "config.yaml", "vigil.env", "ephemeral_web_token", "node.key", "hub.key")
	addDirAndSubdirs(defaultKeyDir, true, "node.key", "hub.key")
	addDirAndSubdirs(defaultTLSDir, false, "ca.key", "tls.key")
	add(filepath.Join(defaultDataDir, "ephemeral_web_token"))

	for _, kp := range keyPaths {
		clean := filepath.Clean(kp)
		if isKeyDirectoryPath(kp) {
			watchAll := strings.EqualFold(filepath.Base(clean), "keys")
			addDirAndSubdirs(clean, watchAll)
			continue
		}
		// Watch BOTH the parent directory AND the direct sensitive file inode!
		parent := filepath.Dir(clean)
		if parent != "" && parent != "." && parent != string(filepath.Separator) {
			add(parent)
		}
		add(clean)
	}

	return candidates
}

// resolveCanaryWatchPaths returns the deduplicated list of existing paths to watch with
// fanotify/inotify, covering canaryPaths, /etc/vigil + immediate subdirectories,
// /var/lib/vigil/keys, /var/lib/vigil/tls, ephemeral_web_token, configured keyPaths,
// and direct file inodes for sensitive files.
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

func makeReadySignaler(ready []chan struct{}) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, ch := range ready {
				if ch != nil {
					close(ch)
				}
			}
		})
	}
}

// StartCanaryWatcher watches configured canaryPaths, /etc/vigil (plus immediate subdirectories
// and sensitive file inodes), /var/lib/vigil/keys, /var/lib/vigil/tls, ephemeral_web_token, and
// any configured key files/directories using Linux fanotify for real kernel PID attribution
// (ignoring self PID), gracefully falling back to inotify when fanotify is unavailable or
// unprivileged. Optional ready channels are closed once kernel watches are registered.
func (c *IntrusionCollector) StartCanaryWatcher(ctx context.Context, ready ...chan struct{}) error {
	signalReady := makeReadySignaler(ready)
	defer signalReady()

	existing := c.resolveCanaryWatchPaths()
	if len(existing) == 0 {
		return nil
	}

	if c.runFanotifyWatcher(ctx, existing, signalReady) {
		return nil
	}
	slog.Warn("canary watcher falling back to inotify without PID attribution; secret-free config.yaml read-only opens cannot distinguish self")
	return c.runInotifyWatcherInternal(ctx, existing, false, nil, signalReady)
}

func (c *IntrusionCollector) runFanotifyWatcher(ctx context.Context, existing []string, onReady func()) bool {
	eventFFlags := uintptr(syscall.O_RDONLY | syscall.O_CLOEXEC)
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "386" {
		eventFFlags |= 0x8000 // O_LARGEFILE
	}
	fd, err := sysFanotifyInit(fanCloexec|fanNonblock|fanClassNotif, eventFFlags)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)

	maydayQ := c.newAsyncMaydayQueue()
	defer maydayQ.closeAndWait()

	var markMu sync.Mutex
	addMark := func(p string) error {
		fi, serr := os.Stat(p)
		if serr != nil {
			return serr
		}
		mask := uint64(fanOpen | fanModify | fanCloseWrite)
		if fi.IsDir() {
			mask |= fanEventOnChild
		}
		// Do NOT use FAN_MARK_DONT_FOLLOW so symlinks resolve and mark the real target inode.
		markMu.Lock()
		merr := sysFanotifyMark(fd, fanMarkAdd, mask, fanAtFDCWD, p)
		markMu.Unlock()
		return merr
	}

	marked := 0
	for _, p := range existing {
		if merr := addMark(p); merr == nil {
			marked++
		} else if !errors.Is(merr, os.ErrNotExist) && !errors.Is(merr, syscall.ENOENT) {
			slog.Error("fanotify mark registration failed", "path", p, "err", merr)
			c.emitWatcherAlert("watch_error", "fanotify", p, merr.Error(), maydayQ.dispatch)
		}
	}
	if marked == 0 {
		return false
	}
	slog.Info("canary watcher active", "backend", "fanotify", "paths", marked)

	// Run auxiliary tamper/evasion inotify watcher (IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF,
	// IN_MOVED_FROM, IN_MOVED_TO, IN_ATTRIB) alongside fanotify so creations, deletions, renames/swaps,
	// permission/metadata tampering (chmod/chown), and watch-target evictions are caught and new
	// subdirectories/sensitive file inodes dynamically gain fanotify marks.
	auxReady := make(chan struct{})
	var auxWG sync.WaitGroup
	auxWG.Add(1)
	go func() {
		defer auxWG.Done()
		_ = c.runInotifyWatcherInternal(ctx, existing, true, func(newPath string) {
			if merr := addMark(newPath); merr != nil && !errors.Is(merr, os.ErrNotExist) && !errors.Is(merr, syscall.ENOENT) {
				slog.Error("fanotify dynamic mark failed", "path", newPath, "err", merr)
				c.emitWatcherAlert("watch_error", "fanotify", newPath, merr.Error(), maydayQ.dispatch)
			}
		}, func() {
			close(auxReady)
		})
	}()
	defer auxWG.Wait()

	select {
	case <-auxReady:
	case <-ctx.Done():
		return true
	}
	if onReady != nil {
		onReady()
	}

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
				hdr := buf[offset : offset+fanEventMetaSize]
				meta := fanotifyEventMetadata{
					EventLen:    binary.NativeEndian.Uint32(hdr[0:4]),
					Vers:        hdr[4],
					Reserved:    hdr[5],
					MetadataLen: binary.NativeEndian.Uint16(hdr[6:8]),
					Mask:        binary.NativeEndian.Uint64(hdr[8:16]),
					FD:          int32(binary.NativeEndian.Uint32(hdr[16:20])), // #nosec G115 -- Linux kernel ABI defines fanotify_event_metadata.fd as signed __s32 (FAN_NOFD=-1)
					PID:         int32(binary.NativeEndian.Uint32(hdr[20:24])), // #nosec G115 -- Linux kernel ABI defines fanotify_event_metadata.pid as signed __s32
				}
				evLen := int(meta.EventLen)
				if evLen < fanEventMetaSize || offset+evLen > n {
					break
				}
				evFD := int(meta.FD)
				evPID := int(meta.PID)
				if meta.Vers == fanMetadataVer && (evFD == fanNoFD || meta.Mask&fanQOverflow != 0) {
					slog.Error("fanotify event queue overflow detected; security events may have been lost")
					c.emitWatcherAlert("queue_overflow", "fanotify", "", "FAN_Q_OVERFLOW: fanotify event queue overflowed", maydayQ.dispatch)
					offset += evLen
					continue
				}
				path := ""
				if evFD >= 0 {
					if resolved, rerr := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", evFD)); rerr == nil {
						path = resolved
					}
					_ = syscall.Close(evFD)
				}
				// Ignore vigil's own accesses (selfPID, public TLS cert reads, and verified
				// uid=0 same-binary CLI read-only opens of config.yaml / ephemeral_web_token).
				if meta.Vers == fanMetadataVer && path != "" {
					c.handleFanotifyEvent(procRoot, "/proc/self/exe", path, meta.Mask, evPID, selfPID, time.Now(), maydayQ.dispatch)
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

// SuppressSelfWrite temporarily suppresses inotify MAYDAY alerts for path (and its atomic
// temp-file siblings) for window while vigil performs self-initiated atomic writes such as
// config.Save() or Auto-TLS rotations. When given a TLS directory path, suppression is
// narrowed strictly to tls.crt and tls.key rather than blanket-suppressing the entire
// directory. Safe for concurrent use.
// Note: fanotify uses kernel PID attribution (evPID == selfPID) exclusively and never uses
// SuppressSelfWrite so external processes cannot ride vigil's self-write windows.
func (c *IntrusionCollector) SuppressSelfWrite(path string, window time.Duration) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || window <= 0 {
		return
	}
	clean := filepath.Clean(trimmed)
	targets := []string{clean}
	if c.isProtectedTLSPath(clean) && isKeyDirectoryPath(trimmed) {
		targets = []string{
			filepath.Join(clean, "tls.crt"),
			filepath.Join(clean, "tls.key"),
		}
	}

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
	for _, t := range targets {
		if prev, ok := c.selfWriteUntil[t]; !ok || exp.After(prev) {
			c.selfWriteUntil[t] = exp
		}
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

// hasActiveSelfWriteForTemp reports whether there is an active (unexpired) SuppressSelfWrite
// targeting a file in path's directory (used to gate benign temp suppression in inotify so
// external temp-file creation outside self-write windows ALWAYS alerts).
func (c *IntrusionCollector) hasActiveSelfWriteForTemp(path string, now time.Time) bool {
	if path == "" {
		return false
	}
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	c.mu.Lock()
	defer c.mu.Unlock()
	for target, exp := range c.selfWriteUntil {
		if now.After(exp) {
			delete(c.selfWriteUntil, target)
			continue
		}
		if filepath.Dir(target) == dir {
			return true
		}
	}
	return false
}

func (c *IntrusionCollector) configHasPlaintextSecretsCached(clean string) bool {
	fi, err := os.Stat(clean)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		// File exists or stat failed for non-ENOENT reason: fail closed.
		return true
	}
	var key configSecretsCacheEntry
	key.size = fi.Size()
	key.mtimeNano = fi.ModTime().UnixNano()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		key.dev = uint64(st.Dev)
		key.ino = st.Ino
		key.ctimeNano = st.Ctim.Nano()
	}

	c.mu.Lock()
	if cached, ok := c.configSecretsCache[clean]; ok &&
		cached.dev == key.dev &&
		cached.ino == key.ino &&
		cached.size == key.size &&
		cached.mtimeNano == key.mtimeNano &&
		cached.ctimeNano == key.ctimeNano {
		c.mu.Unlock()
		return cached.hasSecrets
	}
	c.mu.Unlock()

	hasSecrets := config.ConfigHasPlaintextSecrets(clean)
	key.hasSecrets = hasSecrets

	c.mu.Lock()
	if c.configSecretsCache == nil {
		c.configSecretsCache = make(map[string]configSecretsCacheEntry)
	}
	c.configSecretsCache[clean] = key
	c.mu.Unlock()
	return hasSecrets
}

func (c *IntrusionCollector) isWatchedConfigReadSafePath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if clean == "/etc/vigil" {
		return true
	}
	if clean == "/etc/vigil/config.yaml" {
		return !c.configHasPlaintextSecretsCached(clean)
	}
	c.mu.Lock()
	vigilDir := c.vigilConfigDir
	c.mu.Unlock()
	if vigilDir == "" {
		return false
	}
	cleanDir := filepath.Clean(vigilDir)
	if clean == cleanDir {
		return true
	}
	if clean == filepath.Join(cleanDir, "config.yaml") {
		return !c.configHasPlaintextSecretsCached(clean)
	}
	return false
}

func (c *IntrusionCollector) isPrivateKeyOrKeysDirPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	base := strings.ToLower(filepath.Base(clean))
	if strings.Contains(base, ".key") || strings.Contains(base, ".pem") || base == "ephemeral_web_token" {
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
	inotifyAuxTamperMask = syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF |
		syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_ATTRIB
)

func inotifyWatchMask(metadataOnly bool) uint32 {
	if metadataOnly {
		// When fanotify is active (providing kernel PID-attributed OPEN/MODIFY), auxiliary
		// inotify watches for creations (new subdirs/files), deletions, renames/atomic swaps,
		// permission/metadata changes (IN_ATTRIB), and watch-target evictions that fanotify
		// does not report.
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
	// 2. Ignore benign .tmp / sedXXXXXX creation/metadata/cleanup strictly when an active
	// SuppressSelfWrite covers that target's directory (never keys/*, *.key, *.pem, or unsuppressed writes).
	if c.isBenignAtomicTempPath(full) && c.hasActiveSelfWriteForTemp(full, now) {
		return true
	}
	// 3. When running auxiliary inotify alongside fanotify, suppress duplicate PID 0 (unknown)
	// events within 2s of an already-emitted fanotify event for the same path/dir.
	if metadataOnly && c.hasRecentFanotifyEvent(full, now) {
		return true
	}
	// inotify cannot attribute PIDs; avoid false MAYDAY storms on read-only opens of
	// secret-free config.yaml or public *.crt certs, while ALWAYS alerting on config.yaml
	// containing plaintext secrets, vigil.env, ephemeral_web_token, private keys, and any write/meta event.
	if (c.isWatchedConfigReadSafePath(full) || c.isPublicTLSCertPath(full)) && mask&syscall.IN_OPEN != 0 && mask&inotifyWriteOrMetaMask == 0 {
		return true
	}
	return false
}

func (c *IntrusionCollector) runInotifyWatcher(ctx context.Context, existing []string, metadataOnly bool, ready ...chan struct{}) error {
	signalReady := makeReadySignaler(ready)
	defer signalReady()
	return c.runInotifyWatcherInternal(ctx, existing, metadataOnly, nil, signalReady)
}

func (c *IntrusionCollector) runInotifyWatcherInternal(
	ctx context.Context,
	existing []string,
	metadataOnly bool,
	onDynamicPath func(path string),
	onReady func(),
) error {
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		// Graceful fallback when inotify is unavailable/restricted.
		if onReady != nil {
			onReady()
		}
		return nil
	}
	defer syscall.Close(fd)

	// Pre-warm config.yaml plaintext-secret metadata cache BEFORE registering IN_OPEN watches
	// so checking isWatchedConfigReadSafePath on IN_OPEN never opens config.yaml recursively.
	c.mu.Lock()
	cfgDir := c.vigilConfigDir
	c.mu.Unlock()
	if cfgDir != "" {
		_ = c.configHasPlaintextSecretsCached(filepath.Join(cfgDir, "config.yaml"))
	}
	_ = c.configHasPlaintextSecretsCached("/etc/vigil/config.yaml")

	maydayQ := c.newAsyncMaydayQueue()
	defer maydayQ.closeAndWait()

	wdToPath := make(map[int]string)
	pathToWD := make(map[string]int)
	mask := inotifyWatchMask(metadataOnly)

	addWatch := func(p string, alertOnErr bool) {
		clean := filepath.Clean(p)
		if clean == "" {
			return
		}
		wd, werr := syscall.InotifyAddWatch(fd, clean, mask)
		if werr != nil {
			if alertOnErr && !errors.Is(werr, os.ErrNotExist) && !errors.Is(werr, syscall.ENOENT) {
				slog.Error("inotify watch registration failed", "path", clean, "err", werr)
				c.emitWatcherAlert("watch_error", "inotify", clean, werr.Error(), maydayQ.dispatch)
			}
			return
		}
		if prevWD, exists := pathToWD[clean]; exists && prevWD != wd {
			delete(wdToPath, prevWD)
		}
		wdToPath[wd] = clean
		pathToWD[clean] = wd
	}

	for _, p := range existing {
		addWatch(p, true)
	}
	if len(wdToPath) == 0 {
		if onReady != nil {
			onReady()
		}
		return nil
	}
	if !metadataOnly {
		slog.Info("canary watcher active", "backend", "inotify", "paths", len(wdToPath))
	}
	if onReady != nil {
		onReady()
	}

	buf := make([]byte, 8192)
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
			batchSeen := make(map[string]uint32)
			var offset int
			for offset+syscall.SizeofInotifyEvent <= n {
				hdr := buf[offset : offset+syscall.SizeofInotifyEvent]
				ev := syscall.InotifyEvent{
					Wd:     int32(binary.NativeEndian.Uint32(hdr[0:4])), // #nosec G115 -- Linux kernel ABI defines inotify_event.wd as signed __s32 (-1 on IN_Q_OVERFLOW)
					Mask:   binary.NativeEndian.Uint32(hdr[4:8]),
					Cookie: binary.NativeEndian.Uint32(hdr[8:12]),
					Len:    binary.NativeEndian.Uint32(hdr[12:16]),
				}
				nameLen := int(ev.Len)
				end := offset + syscall.SizeofInotifyEvent + nameLen
				if nameLen < 0 || end > n {
					break
				}
				if ev.Wd == -1 || ev.Mask&syscall.IN_Q_OVERFLOW != 0 {
					slog.Error("inotify event queue overflow detected; security events may have been lost")
					c.emitWatcherAlert("queue_overflow", "inotify", "", "IN_Q_OVERFLOW: inotify event queue overflowed", maydayQ.dispatch)
					offset = end
					continue
				}

				nameBytes := buf[offset+syscall.SizeofInotifyEvent : end]
				name := strings.TrimRight(string(nameBytes), "\x00")
				watchedPath := wdToPath[int(ev.Wd)]
				full := watchedPath
				if name != "" {
					full = filepath.Join(watchedPath, name)
				}

				// Handle watch eviction/re-attachment (e.g., atomic rename replacing a directly watched inode).
				if ev.Mask&syscall.IN_IGNORED != 0 {
					delete(wdToPath, int(ev.Wd))
					if watchedPath != "" {
						if curWD, ok := pathToWD[watchedPath]; ok && curWD == int(ev.Wd) {
							delete(pathToWD, watchedPath)
						}
						if _, serr := os.Stat(watchedPath); serr == nil {
							addWatch(watchedPath, false)
							if onDynamicPath != nil {
								onDynamicPath(watchedPath)
							}
						}
					}
					offset = end
					continue
				}

				// Dynamically attach watches to newly created subdirectories and newly created/replaced sensitive files.
				if full != "" && ev.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
					if fi, serr := os.Stat(full); serr == nil {
						if fi.IsDir() {
							// Enumerate existing children BEFORE adding the dir watch so os.ReadDir
							// does not trigger a self-induced IN_OPEN event on the newly watched dir.
							entries, derr := os.ReadDir(full)
							addWatch(full, false)
							if onDynamicPath != nil {
								onDynamicPath(full)
							}
							if derr == nil {
								for _, e := range entries {
									child := filepath.Join(full, e.Name())
									if !e.IsDir() && c.shouldDirectWatchFile(child) {
										addWatch(child, false)
										if onDynamicPath != nil {
											onDynamicPath(child)
										}
									}
								}
							}
						} else if c.shouldDirectWatchFile(full) {
							addWatch(full, false)
							if onDynamicPath != nil {
								onDynamicPath(full)
							}
						}
					}
				}

				// Deduplicate identical (full, mask) kernel echoes emitted within the same read batch
				// when both a parent directory and a direct sensitive file inode are watched.
				effMask := ev.Mask & (syscall.IN_OPEN | inotifyWriteOrMetaMask)
				if full != "" && (effMask == 0 || batchSeen[full]&effMask != effMask) {
					batchSeen[full] |= effMask
					if !c.shouldIgnoreInotifyEvent(full, ev.Mask, metadataOnly, time.Now()) {
						_ = c.checkCanaryEventInternal(full, 0, "unknown", ev.Mask&inotifyWriteOrMetaMask != 0, maydayQ.dispatch)
					}
				}

				// If a watched target was moved or unlinked in place, re-attach if replaced on disk.
				if ev.Mask&(syscall.IN_DELETE_SELF|syscall.IN_MOVE_SELF) != 0 && watchedPath != "" {
					if _, serr := os.Stat(watchedPath); serr == nil {
						addWatch(watchedPath, false)
						if onDynamicPath != nil {
							onDynamicPath(watchedPath)
						}
					}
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
