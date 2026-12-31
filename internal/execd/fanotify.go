package execd

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vigil/internal/actions"
)

const (
	defaultMaydaySubscriberBuf = 64
	defaultPeerRefreshTTL      = 2 * time.Minute
	defaultAgentConfigPath     = "/etc/vigil/config.yaml"
	defaultAgentDataDir        = "/var/lib/vigil-agent"
	defaultExecdStateDir       = "/var/lib/vigil-execd"

	// Linux fanotify bitmask constants (<linux/fanotify.h>) shared across platforms
	// so read-only vs write/meta filtering can be tested deterministically everywhere.
	fanAccess          = 0x00000001
	fanModify          = 0x00000002
	fanAttrib          = 0x00000004
	fanCloseWrite      = 0x00000008
	fanCloseNoWrite    = 0x00000010
	fanOpen            = 0x00000020
	fanQOverflow       = 0x00004000
	fanEventOnChild    = 0x08000000
	fanWriteOrMetaMask = fanModify | fanCloseWrite | fanAttrib
)

type allowedPeerEntry struct {
	pid       int
	startTime uint64
	exePath   string
	refCount  int
	expiresAt time.Time
}

// FanotifyRelay hosts the privileged kernel file-access watcher (on Linux) and
// fans out MaydayEvent alerts to subscribed vigil-agent RPC streams.
type FanotifyRelay struct {
	mu            sync.RWMutex
	watchPaths    []string
	available     bool
	active        bool
	backend       string
	lastError     string
	subscribers   map[uint64]chan MaydayEvent
	nextSubID     uint64
	allowedPeers  map[int]allowedPeerEntry
	configPath    string
	agentDataDirs []string
	procRoot      string
	nowFn         func() time.Time

	emitted atomic.Uint64
	dropped atomic.Uint64
}

// NewFanotifyRelay creates a relay watching the provided sensitive file/directory paths.
func NewFanotifyRelay(watchPaths []string) *FanotifyRelay {
	seen := make(map[string]struct{}, len(watchPaths))
	clean := make([]string, 0, len(watchPaths))
	for _, p := range watchPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		c := filepath.Clean(p)
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		clean = append(clean, c)
	}
	sort.Strings(clean)
	return &FanotifyRelay{
		watchPaths:    clean,
		backend:       "idle",
		subscribers:   make(map[uint64]chan MaydayEvent),
		allowedPeers:  make(map[int]allowedPeerEntry),
		configPath:    defaultAgentConfigPath,
		agentDataDirs: []string{defaultAgentDataDir},
		procRoot:      "/proc",
		nowFn:         time.Now,
	}
}

// SetAllowedReadPaths configures the exact config file and agent data directories
// whose read-only opens by SO_PEERCRED-verified vigil-agent peers may be suppressed
// (strictly limited to configPath and <agentDataDir>/{keys,tls}/*; NEVER vigil.env
// or ephemeral_web_token).
func (r *FanotifyRelay) SetAllowedReadPaths(configPath string, agentDataDirs ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if cfg := strings.TrimSpace(configPath); cfg != "" {
		cleanCfg := filepath.Clean(cfg)
		if !isNeverSuppressedPath(cleanCfg) {
			r.configPath = cleanCfg
		}
	}
	seen := map[string]struct{}{defaultAgentDataDir: {}}
	dirs := []string{defaultAgentDataDir}
	for _, d := range agentDataDirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		cleanDir := filepath.Clean(d)
		if cleanDir == defaultExecdStateDir || cleanDir == "/" || cleanDir == "." {
			continue
		}
		if _, dup := seen[cleanDir]; dup {
			continue
		}
		seen[cleanDir] = struct{}{}
		dirs = append(dirs, cleanDir)
	}
	sort.Strings(dirs)
	r.agentDataDirs = dirs
}

// SetProcRoot overrides /proc root used for peer starttime/exe verification (unit tests).
func (r *FanotifyRelay) SetProcRoot(procRoot string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if strings.TrimSpace(procRoot) == "" {
		r.procRoot = "/proc"
	} else {
		r.procRoot = filepath.Clean(procRoot)
	}
	r.mu.Unlock()
}

// AllowPeerPID registers an SO_PEERCRED-verified peer PID together with its
// /proc/<pid>/stat starttime and optional executable path so read-only fanotify
// events on config.yaml and agent keys/tls from that live process are suppressed.
// Refuses startTime == 0 to prevent PID-reuse bypasses.
func (r *FanotifyRelay) AllowPeerPID(pid int, startTime uint64, exePath string) {
	if r == nil || pid <= 0 || startTime == 0 {
		return
	}
	cleanExe := ""
	if strings.TrimSpace(exePath) != "" {
		cleanExe = filepath.Clean(strings.TrimSpace(exePath))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.allowedPeers[pid]; ok && cur.startTime == startTime {
		cur.refCount++
		if cleanExe != "" {
			cur.exePath = cleanExe
		}
		r.allowedPeers[pid] = cur
		return
	}
	r.allowedPeers[pid] = allowedPeerEntry{
		pid:       pid,
		startTime: startTime,
		exePath:   cleanExe,
		refCount:  1,
	}
}

// RefreshPeerPID records or extends a bounded lease for an SO_PEERCRED-verified
// peer PID observed on short-lived RPCs (Ping / ExecuteAction) without overriding
// active stream refCounts.
func (r *FanotifyRelay) RefreshPeerPID(pid int, startTime uint64, exePath string, ttl time.Duration) {
	if r == nil || pid <= 0 || startTime == 0 {
		return
	}
	if ttl <= 0 {
		ttl = defaultPeerRefreshTTL
	}
	cleanExe := ""
	if strings.TrimSpace(exePath) != "" {
		cleanExe = filepath.Clean(strings.TrimSpace(exePath))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	exp := r.nowFn().Add(ttl)
	if cur, ok := r.allowedPeers[pid]; ok && cur.startTime == startTime {
		if exp.After(cur.expiresAt) {
			cur.expiresAt = exp
		}
		if cleanExe != "" {
			cur.exePath = cleanExe
		}
		r.allowedPeers[pid] = cur
		return
	}
	r.allowedPeers[pid] = allowedPeerEntry{
		pid:       pid,
		startTime: startTime,
		exePath:   cleanExe,
		expiresAt: exp,
	}
}

// RevokePeerPID decrements or removes a previously registered peer PID.
func (r *FanotifyRelay) RevokePeerPID(pid int) {
	if r == nil || pid <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.allowedPeers[pid]
	if !ok {
		return
	}
	if cur.refCount > 1 {
		cur.refCount--
		r.allowedPeers[pid] = cur
		return
	}
	delete(r.allowedPeers, pid)
}

func (r *FanotifyRelay) readPeerIdentity(pid int) (uint64, string, bool) {
	if r == nil || pid <= 0 {
		return 0, "", false
	}
	r.mu.RLock()
	procRoot := r.procRoot
	r.mu.RUnlock()
	if procRoot == "" {
		procRoot = "/proc"
	}
	st, err := actions.ReadProcStartTime(procRoot, pid)
	if err != nil || st == 0 {
		return 0, "", false
	}
	exe := ""
	if link, lErr := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe")); lErr == nil && strings.TrimSpace(link) != "" {
		exe = filepath.Clean(link)
	}
	return st, exe, true
}

func isNeverSuppressedPath(clean string) bool {
	base := strings.ToLower(filepath.Base(clean))
	if base == "vigil.env" || base == ".env" || base == "ephemeral_web_token" ||
		strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true
	}
	return false
}

func (r *FanotifyRelay) isAllowedAgentReadPathLocked(eventPath string) bool {
	clean := filepath.Clean(strings.TrimSpace(eventPath))
	if clean == "" || !filepath.IsAbs(clean) {
		return false
	}
	if isNeverSuppressedPath(clean) {
		return false
	}
	if r.configPath != "" && clean == r.configPath {
		return true
	}
	for _, dir := range r.agentDataDirs {
		if dir == "" {
			continue
		}
		for _, sub := range []string{"keys", "tls"} {
			prefix := filepath.Clean(filepath.Join(dir, sub))
			if clean == prefix || strings.HasPrefix(clean, prefix+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

// shouldSuppressReadOnlyEvent reports whether a fanotify event is a verified,
// read-only access by an active SO_PEERCRED-authenticated vigil-agent peer on
// strictly allowlisted config/keys/tls paths. Fails open to alerting (returns false)
// on any write/metadata mask, disallowed path (including vigil.env), unknown PID,
// expired lease, starttime mismatch (PID reuse), or executable path mismatch.
func (r *FanotifyRelay) shouldSuppressReadOnlyEvent(pid int, mask uint64, eventPath string) bool {
	if r == nil || pid <= 0 || strings.TrimSpace(eventPath) == "" {
		return false
	}
	// NEVER suppress write, metadata, or queue-overflow events.
	if mask == 0 || mask&fanWriteOrMetaMask != 0 || mask&fanQOverflow != 0 {
		return false
	}

	r.mu.RLock()
	if !r.isAllowedAgentReadPathLocked(eventPath) {
		r.mu.RUnlock()
		return false
	}
	entry, ok := r.allowedPeers[pid]
	procRoot := r.procRoot
	now := r.nowFn()
	r.mu.RUnlock()

	if !ok || entry.startTime == 0 {
		return false
	}
	if entry.refCount <= 0 && (entry.expiresAt.IsZero() || now.After(entry.expiresAt)) {
		return false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}

	// Re-verify live /proc/<pid>/stat starttime to defeat PID reuse.
	curStart, err := actions.ReadProcStartTime(procRoot, pid)
	if err != nil || curStart != entry.startTime {
		return false
	}
	// Re-verify live /proc/<pid>/exe when captured at registration time.
	if entry.exePath != "" {
		curExe, lErr := os.Readlink(filepath.Join(procRoot, strconv.Itoa(pid), "exe"))
		if lErr != nil || filepath.Clean(curExe) != entry.exePath {
			return false
		}
	}
	return true
}

// Status returns a point-in-time snapshot of the fanotify watcher state.
func (r *FanotifyRelay) Status() FanotifyStatus {
	if r == nil {
		return FanotifyStatus{Backend: "disabled"}
	}
	r.mu.RLock()
	paths := append([]string(nil), r.watchPaths...)
	st := FanotifyStatus{
		Available:     r.available,
		Active:        r.active,
		Backend:       r.backend,
		WatchedPaths:  paths,
		EventsEmitted: r.emitted.Load(),
		DroppedEvents: r.dropped.Load(),
		LastError:     r.lastError,
	}
	r.mu.RUnlock()
	return st
}

// Subscribe registers a non-blocking subscriber channel for MaydayEvent notifications.
// The returned unsubscribe function closes and removes the subscriber channel.
func (r *FanotifyRelay) Subscribe(bufSize int) (<-chan MaydayEvent, func()) {
	if bufSize <= 0 {
		bufSize = defaultMaydaySubscriberBuf
	}
	ch := make(chan MaydayEvent, bufSize)
	r.mu.Lock()
	r.nextSubID++
	id := r.nextSubID
	r.subscribers[id] = ch
	r.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			r.mu.Lock()
			if c, ok := r.subscribers[id]; ok {
				delete(r.subscribers, id)
				close(c)
			}
			r.mu.Unlock()
		})
	}
	return ch, unsub
}

// Emit broadcasts a MaydayEvent to all active subscribers without blocking the watcher.
func (r *FanotifyRelay) Emit(ev MaydayEvent) {
	if r == nil {
		return
	}
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "critical"
	}
	r.emitted.Add(1)

	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ch := range r.subscribers {
		select {
		case ch <- ev:
		default:
			r.dropped.Add(1)
		}
	}
}

func (r *FanotifyRelay) setState(available, active bool, backend, lastErr string) {
	r.mu.Lock()
	r.available = available
	r.active = active
	r.backend = backend
	r.lastError = lastErr
	r.mu.Unlock()
}

// Run starts the platform watcher loop and blocks until ctx is canceled.
func (r *FanotifyRelay) Run(ctx context.Context) error {
	if r == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return r.runPlatform(ctx)
}
