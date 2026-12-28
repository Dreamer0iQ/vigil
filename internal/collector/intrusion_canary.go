package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"vigil/internal/config"
	"vigil/internal/core"
)

const maydayQueueCap = 64

type maydayDispatch struct {
	sig   core.Signal
	pid   int
	froze bool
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

type ownerSSHProcessChecker interface {
	IsVerifiedOwnerSSHProcess(pid int) bool
}

func (c *IntrusionCollector) isOwnerConfigOrEnvPath(p string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	base := filepath.Base(clean)
	lowerBase := strings.ToLower(strings.TrimSpace(base))
	// Private keys, PEM certs/keys, and anything under keys/ MUST ALWAYS alert.
	if strings.Contains(lowerBase, ".key") || strings.Contains(lowerBase, ".pem") || pathWithinDir(clean, "/var/lib/vigil/keys") {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(clean), "/") {
		if strings.EqualFold(seg, "keys") {
			return false
		}
	}

	c.mu.Lock()
	vigilDir := c.vigilConfigDir
	defaultDataDir := c.defaultDataDir
	defaultKeyDir := c.defaultKeyDir
	keyPaths := append([]string(nil), c.keyPaths...)
	c.mu.Unlock()

	if defaultKeyDir != "" && pathWithinDir(clean, defaultKeyDir) {
		return false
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
			return false
		}
	}

	switch clean {
	case "/etc/vigil", "/etc/vigil/config.yaml", "/etc/vigil/vigil.env", "/etc/vigil/ephemeral_web_token", "/var/lib/vigil/ephemeral_web_token":
		return true
	}
	if defaultDataDir != "" && clean == filepath.Join(filepath.Clean(defaultDataDir), "ephemeral_web_token") {
		return true
	}
	if vigilDir != "" {
		cleanDir := filepath.Clean(vigilDir)
		switch clean {
		case cleanDir,
			filepath.Join(cleanDir, "config.yaml"),
			filepath.Join(cleanDir, "vigil.env"),
			filepath.Join(cleanDir, "ephemeral_web_token"):
			return true
		}
		if isAtomicTempFileName(base) && filepath.Dir(clean) == cleanDir {
			return true
		}
	}
	if isAtomicTempFileName(base) && filepath.Dir(clean) == "/etc/vigil" {
		return true
	}
	return false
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
	if selfID.size > 0 && selfID.ctimeNano != 0 && selfID.mtimeNano != 0 &&
		openFI.Size() == selfID.size &&
		openFI.ModTime().UnixNano() == selfID.mtimeNano &&
		statCtimeNano(openST) == selfID.ctimeNano {
		return true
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
	if evPID > 0 && c.isOwnerConfigOrEnvPath(path) {
		c.mu.Lock()
		guard := c.guard
		c.mu.Unlock()
		if checker, ok := guard.(ownerSSHProcessChecker); ok && checker.IsVerifiedOwnerSSHProcess(evPID) {
			c.SuppressSelfWrite(path, 5*time.Second)
			slog.Info("suppressed authorized owner SSH access to vigil config/env", "path", path, "pid", evPID, "process", comm, "read_only", isReadOnly)
			return true, comm
		}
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

// isSensitiveWatchTargetName reports whether name is a sensitive file basename.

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

func isEditorSwapFileName(base string) bool {
	trimmed := strings.TrimSpace(base)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, ".key") || strings.Contains(lower, ".pem") {
		return false
	}
	if trimmed == "4913" || strings.HasSuffix(trimmed, "~") || strings.HasPrefix(trimmed, ".#") {
		return true
	}
	if len(trimmed) > 2 && strings.HasPrefix(trimmed, "#") && strings.HasSuffix(trimmed, "#") {
		return true
	}
	for _, ext := range []string{".swp", ".swo", ".swx", ".bak", ".save"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isAtomicTempFileName(base string) bool {
	trimmed := strings.TrimSpace(base)
	if trimmed == "" {
		return false
	}
	if isSedTempFileName(trimmed) || isEditorSwapFileName(trimmed) {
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
		key.ctimeNano = statCtimeNano(st)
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
