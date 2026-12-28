package collector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vigil/internal/core"
)

const (
	maxPersistenceFileBytes = 16 << 20 // 16 MiB streaming SHA-256 ceiling
	maxSystemMetaFileBytes  = 2 * 1024 * 1024
)

var (
	// Raised AuditIsolation walk budgets with per-directory caps to prevent single-dir starvation.
	maxEnvWalkDepth    = 6
	maxEnvWalkEntries  = 20000
	maxEnvDirEntries   = 4000
	maxSUIDWalkDepth   = 6
	maxSUIDWalkEntries = 50000
	maxSUIDDirEntries  = 5000
)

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
				if schemaUpgrading && !strings.HasPrefix(oldH, "symlink:") {
					updates[p] = symHash
					schemaAdded++
				} else {
					prevHashes[p] = oldH
					drifted[p] = symHash
					findings = append(findings, AuditFinding{
						Rule:     "persistence_symlink",
						File:     p,
						Detail:   fmt.Sprintf("persistence path is a symlink -> %s (%s -> %s)", target, oldH, symHash),
						Severity: core.SeverityHigh,
					})
				}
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
