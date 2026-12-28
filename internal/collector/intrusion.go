package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"vigil/internal/core"
)

const (
	persistenceBaselineSchemaKey     = "__vigil_persistence_schema__"
	currentPersistenceBaselineSchema = "v3"
)

// selfExeIdentity caches the daemon's own /proc/self/exe (dev, ino), inode metadata, and SHA-256 digest.
type selfExeIdentity struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeNano int64
	ctimeNano int64
	sha256    [32]byte
	valid     bool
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
		dev:       uint64(st.Dev),
		ino:       st.Ino,
		size:      fi.Size(),
		mtimeNano: fi.ModTime().UnixNano(),
		ctimeNano: statCtimeNano(st),
		sha256:    sum,
		valid:     true,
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

// LogHashCheckpoint stores a fixed-offset sample hash inside a large (>256 MiB) log file.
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

func (c *IntrusionCollector) persistenceBaselineKey() string {
	return "persistence_hashes:" + c.nodeID
}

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

func hashSliceHex16(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])[:16]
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

var _ = regexp.MustCompile
