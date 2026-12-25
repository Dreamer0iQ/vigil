package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	diskScanMaxEntries          = 3000
	tmpCleanMaxEntries          = 50000
	diskScanTimeout             = 2 * time.Second
	openFDScanTimeout           = 1500 * time.Millisecond
	dockerDFTimeout             = 2500 * time.Millisecond
	protectedScanTimeout        = 2 * time.Second
	openFDMaxEntries            = 4000
	openFDPerPIDCap             = 1000
	openFDGlobalSafetyCap       = 32000
	minCacheCandidateBytes      = 1 << 20 // 1 MiB
	minProtectedDirBytes        = 10 << 20
	defaultJournalKeepMB        = 50
	minJournalKeepMB            = 20
	maxJournalKeepMB            = 500
	defaultTmpStaleMinAgeDay    = 7
	defaultVarTmpStaleMinAgeDay = 30
	minTmpStaleMinAgeDay        = 1
	maxTmpStaleMinAgeDay        = 365
)

var (
	// Allowlisted package/build cache subdirectories under /root/.cache and /home/<user>/.cache.
	// Runtime browser binaries (playwright, cypress) are intentionally excluded because deleting
	// them permanently breaks installed Playwright/Cypress runtimes.
	allowedCacheSubdirs = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"npm":         {},
		"yarn":        {},
		"pnpm":        {},
		"go-build":    {},
		"huggingface": {},
		"torch":       {},
		"node-gyp":    {},
	}

	reValidLinuxUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// Strict Debian/Ubuntu/Linux package name forbidding trailing '-' or '+' apt-get modifiers.
	reValidAptPkg = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)
	reHumanSize   = regexp.MustCompile(`^\s*([0-9]+(?:\.[0-9]+)?)\s*([kKmMgGtTpP]?i?[bB]?)\s*$`)

	// Overridable in tests.
	diskHygieneFSRoot        = ""
	procMountsPath           = "/proc/mounts"
	statfsFn                 = syscall.Statfs
	readOpenFDsFn            func() (map[string]struct{}, bool)
	scanOpenFilesFn          func(ctx context.Context) openFileSnapshot
	mapsScannerMaxTokenBytes = 256 * 1024
	diskHygieneNowFn         = time.Now
)

type fileDevIno struct {
	dev uint64
	ino uint64
}

type openFileSnapshot struct {
	paths          map[string]struct{}
	devInos        map[fileDevIno]struct{}
	overflowedUIDs map[uint32]struct{}
	truncated      bool
}

func (s openFileSnapshot) hasPath(p string) bool {
	if len(s.paths) == 0 {
		return false
	}
	_, ok := s.paths[p]
	return ok
}

func (s openFileSnapshot) hasDevIno(dev, ino uint64) bool {
	if len(s.devInos) == 0 || ino == 0 {
		return false
	}
	_, ok := s.devInos[fileDevIno{dev: dev, ino: ino}]
	return ok
}

func (s openFileSnapshot) isUIDOverflowed(uid uint32) bool {
	if len(s.overflowedUIDs) == 0 {
		return false
	}
	_, ok := s.overflowedUIDs[uid]
	return ok
}

// isFileOverflowProtected fails closed whenever fileUID itself OR any other UID
// overflowed the open-FD/maps scan cap, preventing deletion of active cross-UID files
// in shared directories like /tmp and /var/tmp.
func (s openFileSnapshot) isFileOverflowProtected(fileUID uint32) bool {
	if len(s.overflowedUIDs) == 0 {
		return false
	}
	if _, ok := s.overflowedUIDs[fileUID]; ok {
		return true
	}
	return true
}

func scanOpenFiles(ctx context.Context) openFileSnapshot {
	if scanOpenFilesFn != nil {
		return scanOpenFilesFn(ctx)
	}
	if readOpenFDsFn != nil {
		paths, trunc := readOpenFDsFn()
		if paths == nil {
			paths = make(map[string]struct{})
		}
		return openFileSnapshot{
			paths:     paths,
			truncated: trunc,
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fdCtx, cancel := context.WithTimeout(ctx, openFDScanTimeout)
	defer cancel()
	return collectOpenFilesCtx(fdCtx, "/proc", openFDMaxEntries)
}

// DiskFilesystemInfo summarizes space usage on a mounted filesystem.
type DiskFilesystemInfo struct {
	Mount      string  `json:"mount"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	FreeBytes  uint64  `json:"free_bytes"`
	UsedPct    float64 `json:"used_pct"`
}

// DiskCacheCandidate represents a strictly categorized reclaimable cache/temp target.
type DiskCacheCandidate struct {
	Op              string `json:"op"`
	Target          string `json:"target"`
	SizeBytes       int64  `json:"size_bytes"`
	Safety          string `json:"safety"`
	Description     string `json:"description"`
	InUseSkippedCnt int    `json:"in_use_skipped_count,omitempty"`
}

// DiskProtectedDir reports a large live/data directory explicitly excluded from cleanup.
type DiskProtectedDir struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Safety    string `json:"safety"`
}

// DiskHygieneReport is the structured output of inspect_disk_usage.
type DiskHygieneReport struct {
	Filesystem            DiskFilesystemInfo   `json:"filesystem"`
	Filesystems           []DiskFilesystemInfo `json:"filesystems,omitempty"`
	Candidates            []DiskCacheCandidate `json:"candidates"`
	ProtectedDataDirs     []DiskProtectedDir   `json:"protected_data_dirs"`
	ReclaimableTotalBytes int64                `json:"reclaimable_total_bytes"`
	OpenFDScanTruncated   bool                 `json:"open_fd_scan_truncated,omitempty"`
	Note                  string               `json:"note"`
}

// InspectDiskUsage collects bounded disk usage across local writable mounts, known safe caches,
// Docker reclaimable artifacts (dangling images & build cache), stale /tmp & /var/tmp files
// (excluding open FDs, mmap'd files, and protected entries), and large protected data directories.
func InspectDiskUsage(ctx context.Context) (DiskHygieneReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	mounts := collectLocalMountInfos()
	primaryFS := readRootFSInfo("/")
	if len(mounts) > 0 {
		primaryFS = mounts[0]
	}

	report := DiskHygieneReport{
		Filesystem:        primaryFS,
		Filesystems:       mounts,
		Candidates:        make([]DiskCacheCandidate, 0),
		ProtectedDataDirs: make([]DiskProtectedDir, 0),
		Note:              "Active containers, Docker volumes, databases, and open/mapped files are NEVER marked safe to delete.",
	}

	openSnap := scanOpenFiles(ctx)
	report.OpenFDScanTruncated = openSnap.truncated
	rootPrefix := diskHygieneFSRoot
	now := diskHygieneNowFn()

	// 1. systemd-journald persistent logs (reclaimable = total - defaultJournalKeepMB).
	journalCtx, cancelJournal := context.WithTimeout(ctx, diskScanTimeout)
	journalDir := filepath.Join(rootPrefix, "var/log/journal")
	journalSz := dirSizeBounded(journalCtx, journalDir, diskScanMaxEntries, nil)
	cancelJournal()
	keepBytes := int64(defaultJournalKeepMB) << 20
	if journalSz > keepBytes && journalSz-keepBytes >= minCacheCandidateBytes {
		report.Candidates = append(report.Candidates, DiskCacheCandidate{
			Op:          "journal_vacuum",
			Target:      "/var/log/journal",
			SizeBytes:   journalSz - keepBytes,
			Safety:      "safe_system_cache",
			Description: fmt.Sprintf("Old rotated systemd-journald logs above %d MiB kept floor.", defaultJournalKeepMB),
		})
	}

	// 2. APT downloaded .deb archive cache.
	aptCtx, cancelApt := context.WithTimeout(ctx, diskScanTimeout)
	aptDir := filepath.Join(rootPrefix, "var/cache/apt/archives")
	aptSz := dirSizeBounded(aptCtx, aptDir, diskScanMaxEntries, func(name string, d fs.DirEntry) bool {
		return !d.IsDir() && strings.HasSuffix(strings.ToLower(name), ".deb")
	})
	cancelApt()
	if aptSz >= minCacheCandidateBytes {
		report.Candidates = append(report.Candidates, DiskCacheCandidate{
			Op:          "apt_clean",
			Target:      "/var/cache/apt/archives",
			SizeBytes:   aptSz,
			Safety:      "safe_system_cache",
			Description: "Cached APT .deb packages already installed.",
		})
	}

	// 3. Docker reclaimable Build Cache & dangling-only Images + active protected Docker usage.
	var dockerProtected []DiskProtectedDir
	if _, err := lookPathFn("docker"); err == nil && rootPrefix == "" {
		dockerRoot := detectDockerRootDir(ctx)
		dfCtx, cancelDF := context.WithTimeout(ctx, dockerDFTimeout)
		out, dfErr := runCmdFn(dfCtx, "docker", "system", "df", "--format", "{{json .}}")
		cancelDF()
		if dfErr == nil {
			danglingBytes := int64(-1)
			imgCtx, cancelImg := context.WithTimeout(ctx, dockerDFTimeout)
			if imgOut, imgErr := runCmdFn(imgCtx, "docker", "images", "-f", "dangling=true", "--format", "{{.Size}}"); imgErr == nil {
				danglingBytes = parseDockerDanglingImagesSize(imgOut)
			}
			cancelImg()
			cands, prot := parseDockerSystemDFWithDangling(out, dockerRoot, danglingBytes)
			report.Candidates = append(report.Candidates, cands...)
			dockerProtected = append(dockerProtected, prot...)
		}
	}

	// 4. Allowlisted package/build caches under /root and /home/<user>.
	pkgCtx, cancelPkg := context.WithTimeout(ctx, diskScanTimeout)
	for _, absCache := range discoverPkgCacheDirs(rootPrefix) {
		if pkgCtx.Err() != nil {
			break
		}
		fsPath := absCache
		if rootPrefix != "" {
			fsPath = filepath.Join(rootPrefix, strings.TrimPrefix(absCache, "/"))
		}
		if sz := dirSizeBounded(pkgCtx, fsPath, diskScanMaxEntries, nil); sz >= minCacheCandidateBytes {
			safety := "safe_build_cache"
			desc := "Allowlisted package/build cache directory (safe to regenerate)."
			base := filepath.Base(absCache)
			if base == "huggingface" || base == "torch" {
				safety = "manual_confirm_cache"
				desc = "Large ML model/weights cache directory — confirm manually before deleting."
			}
			report.Candidates = append(report.Candidates, DiskCacheCandidate{
				Op:          "pkg_cache_clean",
				Target:      absCache,
				SizeBytes:   sz,
				Safety:      safety,
				Description: desc,
			})
		}
	}
	cancelPkg()

	// 5. Stale files in /tmp (7d default) and /var/tmp (30d default), skipping open/mapped & protected files.
	if !openSnap.truncated {
		tmpSpecs := []struct {
			dir     string
			ageDays int
		}{
			{"/tmp", defaultTmpStaleMinAgeDay},
			{"/var/tmp", defaultVarTmpStaleMinAgeDay},
		}
		for _, spec := range tmpSpecs {
			tmpCtx, cancelTmp := context.WithTimeout(ctx, diskScanTimeout)
			fsTmp := spec.dir
			if rootPrefix != "" {
				fsTmp = filepath.Join(rootPrefix, strings.TrimPrefix(spec.dir, "/"))
			}
			cutoff := now.Add(-time.Duration(spec.ageDays) * 24 * time.Hour)
			sz, skipped := scanStaleTmpBytes(tmpCtx, fsTmp, spec.dir, cutoff, openSnap, diskScanMaxEntries)
			cancelTmp()
			if sz >= minCacheCandidateBytes {
				report.Candidates = append(report.Candidates, DiskCacheCandidate{
					Op:              "tmp_stale_clean",
					Target:          spec.dir,
					SizeBytes:       sz,
					Safety:          "safe_stale_tmp",
					Description:     fmt.Sprintf("Unreferenced regular files older than %d days (open/mapped files, sockets, locks, vigil*, systemd-private-* skipped).", spec.ageDays),
					InUseSkippedCnt: skipped,
				})
			}
		}
	}

	var total int64
	for _, c := range report.Candidates {
		total += c.SizeBytes
	}
	report.ReclaimableTotalBytes = total

	// 6. Top-5 largest live/data directories marked strictly protected_data_do_not_delete.
	protCtx, cancelProt := context.WithTimeout(ctx, protectedScanTimeout)
	defer cancelProt()
	report.ProtectedDataDirs = collectProtectedDataDirs(protCtx, rootPrefix, 5, dockerProtected)
	return report, nil
}

func detectDockerRootDir(ctx context.Context) string {
	if _, err := lookPathFn("docker"); err != nil {
		return "/var/lib/docker"
	}
	infoCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := runCmdFn(infoCtx, "docker", "info", "--format", "{{.DockerRootDir}}")
	if err != nil {
		return "/var/lib/docker"
	}
	root := filepath.Clean(strings.TrimSpace(string(out)))
	if root == "" || root == "." || !filepath.IsAbs(root) || strings.ContainsAny(root, "\r\n") {
		return "/var/lib/docker"
	}
	return root
}

func parseDockerDanglingImagesSize(raw []byte) int64 {
	var total int64
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		total += parseHumanBytes(line)
	}
	return total
}

func readRootFSInfo(mount string) DiskFilesystemInfo {
	logical := filepath.Clean(strings.TrimSpace(mount))
	if logical == "" || !strings.HasPrefix(logical, "/") {
		logical = "/"
	}
	target := logical
	if diskHygieneFSRoot != "" {
		if logical == "/" {
			target = diskHygieneFSRoot
		} else {
			target = filepath.Join(diskHygieneFSRoot, strings.TrimPrefix(logical, "/"))
		}
	}
	var st syscall.Statfs_t
	err := statfsFn(target, &st)
	if err != nil && logical != "/" {
		fallback := "/"
		if diskHygieneFSRoot != "" {
			fallback = diskHygieneFSRoot
		}
		err = statfsFn(fallback, &st)
		logical = "/"
	}
	if err != nil || st.Blocks == 0 || st.Bsize <= 0 {
		return DiskFilesystemInfo{Mount: logical}
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	avail := st.Bavail * bsize
	used := uint64(0)
	if st.Blocks > st.Bfree {
		used = (st.Blocks - st.Bfree) * bsize
	}
	pct := 0.0
	if usable := used + avail; usable > 0 {
		pct = float64(used) / float64(usable) * 100.0
	}
	return DiskFilesystemInfo{
		Mount:      logical,
		TotalBytes: total,
		UsedBytes:  used,
		FreeBytes:  avail,
		UsedPct:    float64(int(pct*10+0.5)) / 10.0,
	}
}

type procMountEntry struct {
	device  string
	target  string
	fstype  string
	options string
}

func parseProcMountsFile(path string) []procMountEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []procMountEntry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		entries = append(entries, procMountEntry{
			device:  fields[0],
			target:  filepath.Clean(unescapeMountPath(fields[1])),
			fstype:  strings.ToLower(fields[2]),
			options: fields[3],
		})
	}
	return entries
}

func unescapeMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	replacer := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return replacer.Replace(s)
}

func isNetworkOrFUSEFSType(fstype string) bool {
	ft := strings.ToLower(strings.TrimSpace(fstype))
	if strings.HasPrefix(ft, "fuse") {
		return true
	}
	switch ft {
	case "nfs", "nfs4", "cifs", "smb", "smb3", "smbfs", "sshfs", "glusterfs",
		"ceph", "lustre", "davfs", "afs", "ncpfs", "autofs", "9p":
		return true
	}
	return false
}

func isPseudoOrVirtualFSType(fstype string) bool {
	ft := strings.ToLower(strings.TrimSpace(fstype))
	switch ft {
	case "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
		"pstore", "debugfs", "tracefs", "securityfs", "bpf", "configfs",
		"hugetlbfs", "mqueue", "rpc_pipefs", "nsfs", "squashfs", "iso9660",
		"ramfs", "efivarfs", "binfmt_misc", "selinuxfs", "overlay", "autofs":
		return true
	}
	return false
}

func mountHasROOption(opts string) bool {
	for _, tok := range strings.Split(opts, ",") {
		if strings.TrimSpace(tok) == "ro" {
			return true
		}
	}
	return false
}

func loadSkippedMountTargets() map[string]struct{} {
	if diskHygieneFSRoot != "" {
		// In synthetic test roots, only honor procMountsPath if explicitly redirected by a test.
		if procMountsPath == "/proc/mounts" {
			return nil
		}
	}
	entries := parseProcMountsFile(procMountsPath)
	if len(entries) == 0 {
		return nil
	}
	out := make(map[string]struct{})
	for _, e := range entries {
		if e.target == "" || e.target == "/" {
			continue
		}
		if isNetworkOrFUSEFSType(e.fstype) {
			out[e.target] = struct{}{}
			continue
		}
		switch e.fstype {
		case "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
			"debugfs", "tracefs", "securityfs", "pstore", "bpf", "configfs",
			"hugetlbfs", "mqueue", "rpc_pipefs", "nsfs":
			out[e.target] = struct{}{}
		}
	}
	return out
}

func collectLocalMountInfos() []DiskFilesystemInfo {
	if diskHygieneFSRoot != "" && procMountsPath == "/proc/mounts" {
		return []DiskFilesystemInfo{readRootFSInfo("/")}
	}
	entries := parseProcMountsFile(procMountsPath)
	if len(entries) == 0 {
		return []DiskFilesystemInfo{readRootFSInfo("/")}
	}

	type mountCandidate struct {
		target string
	}
	byDev := make(map[uint64]mountCandidate)
	var ordered []string
	seenTarget := make(map[string]struct{})

	for _, e := range entries {
		if e.target == "" || !strings.HasPrefix(e.target, "/") {
			continue
		}
		if mountHasROOption(e.options) || isNetworkOrFUSEFSType(e.fstype) {
			continue
		}
		// Keep "/" even if overlay inside containers, skip virtual/pseudo mounts elsewhere.
		if e.target != "/" {
			if isPseudoOrVirtualFSType(e.fstype) {
				continue
			}
			skipPrefixes := []string{"/proc", "/sys", "/dev", "/run", "/snap", "/boot/efi", "/var/lib/docker/overlay2", "/var/lib/containerd"}
			skip := false
			for _, pfx := range skipPrefixes {
				if e.target == pfx || strings.HasPrefix(e.target, pfx+"/") {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
		}
		if _, dup := seenTarget[e.target]; dup {
			continue
		}
		seenTarget[e.target] = struct{}{}

		statPath := e.target
		if diskHygieneFSRoot != "" {
			if e.target == "/" {
				statPath = diskHygieneFSRoot
			} else {
				statPath = filepath.Join(diskHygieneFSRoot, strings.TrimPrefix(e.target, "/"))
			}
		}
		var st syscall.Stat_t
		if err := syscall.Stat(statPath, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			continue
		}
		if prev, exists := byDev[st.Dev]; exists {
			// Prefer "/" or the shorter canonical mount point for the same backing block device.
			if prev.target == "/" || (e.target != "/" && len(e.target) >= len(prev.target)) {
				continue
			}
		}
		byDev[st.Dev] = mountCandidate{target: e.target}
	}

	for _, c := range byDev {
		ordered = append(ordered, c.target)
	}
	if len(ordered) == 0 {
		return []DiskFilesystemInfo{readRootFSInfo("/")}
	}

	infos := make([]DiskFilesystemInfo, 0, len(ordered))
	for _, m := range ordered {
		info := readRootFSInfo(m)
		if info.TotalBytes > 0 {
			infos = append(infos, info)
		}
	}
	if len(infos) == 0 {
		return []DiskFilesystemInfo{readRootFSInfo("/")}
	}
	sort.Slice(infos, func(i, j int) bool {
		if infos[i].UsedPct != infos[j].UsedPct {
			return infos[i].UsedPct > infos[j].UsedPct
		}
		return infos[i].Mount < infos[j].Mount
	})
	return infos
}

func isProtectedTmpName(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasPrefix(name, "vigil") ||
		strings.HasPrefix(name, "systemd-private-") ||
		strings.HasPrefix(name, "ssh-") ||
		strings.HasPrefix(name, "tmux-") ||
		strings.HasPrefix(name, ".s.PGSQL.") ||
		strings.HasPrefix(name, "krb5cc_") ||
		name == ".X11-unix" ||
		name == ".ICE-unix" ||
		name == ".XIM-unix" ||
		name == ".font-unix" {
		return true
	}
	if strings.HasSuffix(lower, ".pid") ||
		strings.HasSuffix(lower, ".lock") ||
		strings.HasSuffix(lower, ".sock") {
		return true
	}
	return false
}

func isSkippedSystemOpenPath(clean string) bool {
	for _, pfx := range []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(clean, pfx) {
			return true
		}
	}
	return false
}

func isOpenPermErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)
}

func isOpenNotExistErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)
}

func linuxMakeDev(major, minor uint64) uint64 {
	return (minor & 0xff) | ((major & 0xfff) << 8) | ((minor &^ 0xff) << 12) | ((major &^ 0xfff) << 32)
}

func parseMapsDevHex(devStr string) (uint64, bool) {
	majHex, minHex, ok := strings.Cut(devStr, ":")
	if !ok {
		return 0, false
	}
	maj, err1 := strconv.ParseUint(majHex, 16, 64)
	min, err2 := strconv.ParseUint(minHex, 16, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return linuxMakeDev(maj, min), true
}

// collectOpenFilesCtx scans numeric PIDs under procRoot for open file descriptors (/proc/<pid>/fd)
// AND memory-mapped files (/proc/<pid>/maps), tracking both canonical paths and (st_dev, st_ino).
//
// Fail-closed guarantees:
//   - Returns truncated=true immediately on EACCES/EPERM reading /proc/<pid>/fd or /proc/<pid>/maps,
//     on ctx cancellation, or on unreadable procRoot.
//   - Uses per-UID and per-PID caps so one unprivileged user holding thousands of open files only
//     marks that UID in overflowedUIDs (skipping only that user's files) instead of disabling /tmp
//     hygiene globally.
func collectOpenFilesCtx(ctx context.Context, procRoot string, perUIDCap int) openFileSnapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	snap := openFileSnapshot{
		paths:          make(map[string]struct{}),
		devInos:        make(map[fileDevIno]struct{}),
		overflowedUIDs: make(map[uint32]struct{}),
	}
	if ctx.Err() != nil {
		snap.truncated = true
		return snap
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		snap.truncated = true
		return snap
	}
	if perUIDCap <= 0 {
		perUIDCap = openFDMaxEntries
	}
	perPIDCap := openFDPerPIDCap
	if perPIDCap > perUIDCap {
		perPIDCap = perUIDCap
	}
	globalCap := openFDGlobalSafetyCap
	if perUIDCap*8 > globalCap {
		globalCap = perUIDCap * 8
	}

	uidCounts := make(map[uint32]int)

	for _, e := range entries {
		if ctx.Err() != nil {
			snap.truncated = true
			return snap
		}
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		pidDir := filepath.Join(procRoot, e.Name())
		var pidUID uint32
		hasUID := false
		if fi, sErr := os.Stat(pidDir); sErr == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				pidUID = st.Uid
				hasUID = true
			}
		} else if isOpenNotExistErr(sErr) {
			continue
		} else {
			snap.truncated = true
			return snap
		}

		if hasUID {
			if _, over := snap.overflowedUIDs[pidUID]; over {
				continue
			}
		}

		pidAdded := 0
		recordEntry := func(cleanPath string, dev, ino uint64) (stopPID bool, stopGlobal bool) {
			addedNew := false
			if cleanPath != "" {
				if _, exists := snap.paths[cleanPath]; !exists {
					addedNew = true
				}
			}
			if ino != 0 {
				if _, exists := snap.devInos[fileDevIno{dev: dev, ino: ino}]; !exists {
					addedNew = true
				}
			}
			if !addedNew {
				return false, false
			}
			if hasUID && (pidAdded >= perPIDCap || uidCounts[pidUID] >= perUIDCap) {
				snap.overflowedUIDs[pidUID] = struct{}{}
				return true, false
			}
			if len(snap.paths)+len(snap.devInos) >= globalCap {
				snap.truncated = true
				return true, true
			}
			if cleanPath != "" {
				snap.paths[cleanPath] = struct{}{}
			}
			if ino != 0 {
				snap.devInos[fileDevIno{dev: dev, ino: ino}] = struct{}{}
			}
			pidAdded++
			if hasUID {
				uidCounts[pidUID]++
			}
			return false, false
		}

		// 1. Scan /proc/<pid>/fd/*
		fdDir := filepath.Join(pidDir, "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if isOpenPermErr(err) {
				snap.truncated = true
				return snap
			}
			if isOpenNotExistErr(err) {
				continue
			}
			snap.truncated = true
			return snap
		}
		pidOverflowed := false
		for _, fd := range fds {
			if ctx.Err() != nil {
				snap.truncated = true
				return snap
			}
			fdPath := filepath.Join(fdDir, fd.Name())
			link, rErr := os.Readlink(fdPath)
			if rErr != nil {
				if isOpenPermErr(rErr) {
					snap.truncated = true
					return snap
				}
				continue
			}
			if !strings.HasPrefix(link, "/") {
				continue
			}
			clean := filepath.Clean(strings.TrimSuffix(link, " (deleted)"))
			if isSkippedSystemOpenPath(clean) {
				continue
			}
			var dev, ino uint64
			if fi, sErr := os.Stat(fdPath); sErr == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok && fi.Mode().IsRegular() {
					dev, ino = st.Dev, st.Ino
				}
			}
			stopPID, stopGlobal := recordEntry(clean, dev, ino)
			if stopGlobal {
				return snap
			}
			if stopPID {
				pidOverflowed = true
				break
			}
		}
		if pidOverflowed {
			continue
		}

		// 2. Scan /proc/<pid>/maps for mmap-only files (fd closed after mmap).
		mapsPath := filepath.Join(pidDir, "maps")
		mf, mErr := os.Open(mapsPath)
		if mErr != nil {
			if isOpenNotExistErr(mErr) {
				// Missing /proc/<pid>/maps (exited PID or synthetic test without maps) is non-fatal.
				continue
			}
			snap.truncated = true
			return snap
		}
		scanner := bufio.NewScanner(mf)
		maxTok := mapsScannerMaxTokenBytes
		if maxTok < 4096 {
			maxTok = 4096
		}
		bufSize := 64 * 1024
		if bufSize > maxTok {
			bufSize = maxTok
		}
		scanner.Buffer(make([]byte, 0, bufSize), maxTok)
		mapsStoppedPID := false
		for scanner.Scan() {
			if ctx.Err() != nil {
				_ = mf.Close()
				snap.truncated = true
				return snap
			}
			line := strings.TrimSpace(scanner.Text())
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			ino, iErr := strconv.ParseUint(fields[4], 10, 64)
			if iErr != nil || ino == 0 {
				continue
			}
			dev, devOK := parseMapsDevHex(fields[3])
			cleanPath := ""
			if len(fields) >= 6 {
				// Reconstruct pathname (which may contain spaces).
				rawPath := strings.TrimSpace(strings.Join(fields[5:], " "))
				if strings.HasPrefix(rawPath, "/") {
					cleanPath = filepath.Clean(strings.TrimSuffix(rawPath, " (deleted)"))
					if isSkippedSystemOpenPath(cleanPath) {
						continue
					}
				}
			}
			if cleanPath == "" && !devOK {
				continue
			}
			if !devOK {
				ino = 0
			}
			stopPID, stopGlobal := recordEntry(cleanPath, dev, ino)
			if stopGlobal {
				_ = mf.Close()
				return snap
			}
			if stopPID {
				mapsStoppedPID = true
				break
			}
		}
		scanErr := scanner.Err()
		_ = mf.Close()
		if !mapsStoppedPID && scanErr != nil && !isOpenNotExistErr(scanErr) {
			snap.truncated = true
			return snap
		}
	}
	return snap
}

// collectOpenFDPathsCtx scans numeric PIDs under procRoot for open/mapped files,
// failing closed (truncated=true) on EACCES/EPERM, ctx expiration, or unreadable procRoot.
func collectOpenFDPathsCtx(ctx context.Context, procRoot string, maxTmpPaths int) (map[string]struct{}, bool) {
	snap := collectOpenFilesCtx(ctx, procRoot, maxTmpPaths)
	return snap.paths, snap.truncated
}

func dirSizeBounded(ctx context.Context, root string, maxEntries int, filter func(name string, d fs.DirEntry) bool) int64 {
	if ctx != nil && ctx.Err() != nil {
		return 0
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return 0
	}
	skippedMounts := loadSkippedMountTargets()
	cleanRoot := filepath.Clean(root)
	if _, badMount := skippedMounts[cleanRoot]; badMount {
		return 0
	}
	var rootDev uint64
	rootDevOK := false
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		rootDev = st.Dev
		rootDevOK = true
	}

	var total int64
	count := 0
	seenIno := make(map[fileDevIno]struct{})

	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		count++
		if count > maxEntries {
			return filepath.SkipAll
		}
		if path == root {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			// Evaluate filter BEFORE descending so excluded directories (e.g. ".cache") are skipped.
			if filter != nil && !filter(d.Name(), d) {
				return filepath.SkipDir
			}
			if _, badMount := skippedMounts[filepath.Clean(path)]; badMount {
				return filepath.SkipDir
			}
			if di, serr := d.Info(); serr == nil {
				if st, ok := di.Sys().(*syscall.Stat_t); ok && rootDevOK && st.Dev != rootDev {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if filter != nil && !filter(d.Name(), d) {
			return nil
		}
		fi, serr := d.Info()
		if serr != nil || !fi.Mode().IsRegular() {
			return nil
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if st.Nlink > 1 {
				key := fileDevIno{dev: st.Dev, ino: st.Ino}
				if _, dup := seenIno[key]; dup {
					return nil
				}
				seenIno[key] = struct{}{}
			}
			total += st.Blocks * 512
		} else {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func parseDockerSystemDF(raw []byte) ([]DiskCacheCandidate, []DiskProtectedDir) {
	return parseDockerSystemDFWithDangling(raw, "/var/lib/docker", -1)
}

func parseDockerSystemDFWithDangling(raw []byte, dockerRootDir string, danglingImageBytes int64) ([]DiskCacheCandidate, []DiskProtectedDir) {
	if strings.TrimSpace(dockerRootDir) == "" {
		dockerRootDir = "/var/lib/docker"
	}
	var cands []DiskCacheCandidate
	var activeDockerBytes int64
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row struct {
			Type        string `json:"Type"`
			Size        string `json:"Size"`
			Reclaimable string `json:"Reclaimable"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		sizeBytes := parseHumanBytes(row.Size)
		// Docker formats Reclaimable as e.g. "1.23GB (45%)" or "0B".
		reclaimToken := strings.TrimSpace(row.Reclaimable)
		if idx := strings.IndexByte(reclaimToken, '('); idx > 0 {
			reclaimToken = strings.TrimSpace(reclaimToken[:idx])
		}
		reclaimBytes := parseHumanBytes(reclaimToken)

		switch strings.ToLower(strings.TrimSpace(row.Type)) {
		case "build cache":
			if reclaimBytes >= minCacheCandidateBytes {
				cands = append(cands, DiskCacheCandidate{
					Op:          "docker_builder_prune",
					Target:      "docker:build_cache",
					SizeBytes:   reclaimBytes,
					Safety:      "safe_docker_cache",
					Description: "Unused Docker Buildx/builder cache (active containers and volumes untouched).",
				})
			}
		case "images":
			imgReclaim := reclaimBytes
			if danglingImageBytes >= 0 {
				imgReclaim = danglingImageBytes
			}
			if imgReclaim >= minCacheCandidateBytes {
				cands = append(cands, DiskCacheCandidate{
					Op:          "docker_image_prune",
					Target:      "docker:unused_images",
					SizeBytes:   imgReclaim,
					Safety:      "safe_docker_cache",
					Description: "Dangling Docker images (untagged layers; named rollback images, containers, and volumes untouched).",
				})
			}
			if sizeBytes > imgReclaim {
				activeDockerBytes += sizeBytes - imgReclaim
			}
		case "containers", "local volumes":
			if sizeBytes > 0 {
				activeDockerBytes += sizeBytes
			}
		}
	}
	var prot []DiskProtectedDir
	if activeDockerBytes >= minProtectedDirBytes {
		prot = append(prot, DiskProtectedDir{
			Path:      dockerRootDir,
			SizeBytes: activeDockerBytes,
			Safety:    "protected_data_do_not_delete",
		})
	}
	return cands, prot
}

func parseHumanBytes(s string) int64 {
	m := reHumanSize.FindStringSubmatch(s)
	if len(m) != 3 {
		return 0
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil || val < 0 {
		return 0
	}
	unit := strings.ToLower(m[2])
	var mult float64 = 1
	switch unit {
	case "", "b":
		mult = 1
	case "kb", "k":
		mult = 1e3
	case "kib":
		mult = 1024
	case "mb", "m":
		mult = 1e6
	case "mib":
		mult = 1 << 20
	case "gb", "g":
		mult = 1e9
	case "gib":
		mult = 1 << 30
	case "tb", "t":
		mult = 1e12
	case "tib":
		mult = 1 << 40
	default:
		return 0
	}
	return int64(val * mult)
}

func discoverPkgCacheDirs(rootPrefix string) []string {
	homes := []string{"/root"}
	homeBase := filepath.Join(rootPrefix, "home")
	if entries, err := os.ReadDir(homeBase); err == nil {
		for _, e := range entries {
			if e.IsDir() && reValidLinuxUser.MatchString(e.Name()) {
				homes = append(homes, "/home/"+e.Name())
			}
		}
	}
	var out []string
	names := make([]string, 0, len(allowedCacheSubdirs))
	for k := range allowedCacheSubdirs {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, h := range homes {
		for _, sub := range names {
			out = append(out, filepath.Join(h, ".cache", sub))
		}
		out = append(out,
			filepath.Join(h, ".npm", "_cacache"),
			filepath.Join(h, "go", "pkg", "mod", "cache"),
		)
	}
	return out
}

// isAllowedPkgCachePath strictly validates that raw refers to an allowlisted package/build
// cache directory under /root or /home/<user> with no traversal or symlink escapes.
func isAllowedPkgCachePath(raw string) (string, bool) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, "..") {
		return "", false
	}
	clean := filepath.Clean(raw)
	if !filepath.IsAbs(clean) || clean != raw {
		return "", false
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	allowed := false
	switch {
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".cache":
		_, allowed = allowedCacheSubdirs[parts[2]]
	case len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".cache":
		_, allowed = allowedCacheSubdirs[parts[3]]
	case len(parts) == 3 && parts[0] == "root" && parts[1] == ".npm" && parts[2] == "_cacache":
		allowed = true
	case len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".npm" && parts[3] == "_cacache":
		allowed = true
	case len(parts) == 5 && parts[0] == "root" && parts[1] == "go" && parts[2] == "pkg" && parts[3] == "mod" && parts[4] == "cache":
		allowed = true
	case len(parts) == 6 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == "go" && parts[3] == "pkg" && parts[4] == "mod" && parts[5] == "cache":
		allowed = true
	}
	if !allowed {
		return "", false
	}
	return clean, true
}

func statMaxTime(st *syscall.Stat_t) time.Time {
	m := time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec))
	a := time.Unix(int64(st.Atim.Sec), int64(st.Atim.Nsec))
	c := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	maxT := m
	if a.After(maxT) {
		maxT = a
	}
	if c.After(maxT) {
		maxT = c
	}
	return maxT
}

func scanStaleTmpBytes(ctx context.Context, fsRoot, logicalRoot string, cutoff time.Time, openSnap openFileSnapshot, maxEntries int) (int64, int) {
	if ctx != nil && ctx.Err() != nil {
		return 0, 0
	}
	rootInfo, err := os.Lstat(fsRoot)
	if err != nil || !rootInfo.IsDir() {
		return 0, 0
	}
	var rootDev uint64
	rootDevOK := false
	if st, ok := rootInfo.Sys().(*syscall.Stat_t); ok {
		rootDev = st.Dev
		rootDevOK = true
	}
	skippedMounts := loadSkippedMountTargets()
	seenIno := make(map[fileDevIno]struct{})

	var total int64
	skipped := 0
	count := 0
	_ = filepath.WalkDir(fsRoot, func(path string, d fs.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		if path == fsRoot {
			return nil
		}
		count++
		if count > maxEntries {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(fsRoot, path)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		if isProtectedTmpName(filepath.Base(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			skipped++
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if _, badMount := skippedMounts[filepath.Clean(path)]; badMount {
				return filepath.SkipDir
			}
			if di, serr := d.Info(); serr == nil {
				if st, ok := di.Sys().(*syscall.Stat_t); ok && rootDevOK && st.Dev != rootDev {
					return filepath.SkipDir
				}
			}
			return nil
		}
		fi, serr := d.Info()
		if serr != nil || !fi.Mode().IsRegular() {
			return nil
		}
		st, hasStat := fi.Sys().(*syscall.Stat_t)
		if hasStat {
			if !statMaxTime(st).Before(cutoff) {
				return nil
			}
			if openSnap.isFileOverflowProtected(st.Uid) || openSnap.hasDevIno(st.Dev, st.Ino) {
				skipped++
				return nil
			}
		} else if !fi.ModTime().Before(cutoff) {
			return nil
		}
		logicalPath := filepath.Clean(filepath.Join(logicalRoot, rel))
		if openSnap.hasPath(logicalPath) {
			skipped++
			return nil
		}
		if hasStat {
			if st.Nlink > 1 {
				key := fileDevIno{dev: st.Dev, ino: st.Ino}
				if _, dup := seenIno[key]; dup {
					return nil
				}
				seenIno[key] = struct{}{}
			}
			total += st.Blocks * 512
		} else {
			total += fi.Size()
		}
		return nil
	})
	return total, skipped
}

func collectProtectedDataDirs(ctx context.Context, rootPrefix string, limit int, seeded []DiskProtectedDir) []DiskProtectedDir {
	if limit <= 0 {
		limit = 5
	}
	byPath := make(map[string]DiskProtectedDir, len(seeded))
	for _, s := range seeded {
		if s.Path != "" && s.SizeBytes >= minProtectedDirBytes {
			byPath[s.Path] = s
		}
	}
	skippedMounts := loadSkippedMountTargets()
	for _, base := range []string{"/var/lib", "/opt", "/srv", "/home"} {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		fsBase := filepath.Join(rootPrefix, strings.TrimPrefix(base, "/"))
		if _, badMount := skippedMounts[filepath.Clean(fsBase)]; badMount {
			continue
		}
		entries, err := os.ReadDir(fsBase)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if ctx != nil && ctx.Err() != nil {
				break
			}
			if !e.IsDir() || e.Name() == ".cache" {
				continue
			}
			logical := filepath.Join(base, e.Name())
			fullEntry := filepath.Join(fsBase, e.Name())
			if _, badMount := skippedMounts[filepath.Clean(fullEntry)]; badMount {
				continue
			}
			if existing, ok := byPath[logical]; ok && existing.SizeBytes >= minProtectedDirBytes {
				// Already accurately accounted for (e.g. /var/lib/docker via docker system df);
				// skip expensive overlay2 walk so remaining directories get full scan budget.
				continue
			}
			sz := dirSizeBounded(ctx, fullEntry, diskScanMaxEntries, func(name string, _ fs.DirEntry) bool {
				return name != ".cache"
			})
			if sz >= minProtectedDirBytes {
				byPath[logical] = DiskProtectedDir{
					Path:      logical,
					SizeBytes: sz,
					Safety:    "protected_data_do_not_delete",
				}
			}
		}
	}
	found := make([]DiskProtectedDir, 0, len(byPath))
	for _, d := range byPath {
		found = append(found, d)
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].SizeBytes != found[j].SizeBytes {
			return found[i].SizeBytes > found[j].SizeBytes
		}
		return found[i].Path < found[j].Path
	})
	if len(found) > limit {
		found = found[:limit]
	}
	return found
}

// hasOpenOrMappedFileAtFD checks recursively (strictly via O_NOFOLLOW directory FDs,
// without crossing mount points) whether any file under dirfd is currently open,
// memory-mapped, or potentially referenced by an overflowed UID. Fails closed on
// readdir/stat/openat/fstat errors so unreadable entries are never deleted blindly.
func hasOpenOrMappedFileAtFD(ctx context.Context, dirfd int, logicalPrefix string, rootDev uint64, openSnap openFileSnapshot, depth int) (string, bool) {
	if depth > maxFDWalkDepth || (ctx != nil && ctx.Err() != nil) {
		return logicalPrefix, true
	}
	names, err := readdirnamesAtFD(dirfd)
	if err != nil {
		return logicalPrefix, true
	}
	for _, name := range names {
		if name == "." || name == ".." || name == "" {
			continue
		}
		childLogical := filepath.Clean(filepath.Join(logicalPrefix, name))
		var st syscall.Stat_t
		if err := fstatatNoFollow(dirfd, name, &st); err != nil {
			if isOpenNotExistErr(err) {
				continue
			}
			return childLogical, true
		}
		ftype := st.Mode & syscall.S_IFMT
		if ftype == syscall.S_IFDIR {
			if st.Dev != rootDev {
				continue
			}
			subFD, err := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err != nil {
				if isOpenNotExistErr(err) {
					continue
				}
				return childLogical, true
			}
			var subSt syscall.Stat_t
			if fErr := syscall.Fstat(subFD, &subSt); fErr != nil {
				_ = syscall.Close(subFD)
				return childLogical, true
			}
			if subSt.Dev != rootDev {
				_ = syscall.Close(subFD)
				continue
			}
			hit, found := hasOpenOrMappedFileAtFD(ctx, subFD, childLogical, rootDev, openSnap, depth+1)
			_ = syscall.Close(subFD)
			if found {
				return hit, true
			}
			continue
		}
		if ftype == syscall.S_IFLNK {
			continue
		}
		if openSnap.isFileOverflowProtected(st.Uid) || openSnap.hasPath(childLogical) || openSnap.hasDevIno(st.Dev, st.Ino) {
			return childLogical, true
		}
	}
	return "", false
}

// cleanAllowedPkgCache removes entries INSIDE an allowlisted package cache directory
// using strictly fd-pinned openat(O_NOFOLLOW|O_DIRECTORY) + unlinkat, refusing cleanup
// if any file under target is currently open or memory-mapped (or open-FD scan failed).
func cleanAllowedPkgCache(logicalTarget string) (int, error) {
	return cleanAllowedPkgCacheCtx(context.Background(), logicalTarget)
}

func cleanAllowedPkgCacheCtx(ctx context.Context, logicalTarget string) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clean, ok := isAllowedPkgCachePath(logicalTarget)
	if !ok {
		return 0, fmt.Errorf("cache path %q is not in allowed package cache list", logicalTarget)
	}
	openSnap := scanOpenFiles(ctx)
	if openSnap.truncated {
		return 0, fmt.Errorf("refusing pkg_cache_clean %q: open-FD/maps scan was incomplete", clean)
	}

	baseFS := "/"
	if diskHygieneFSRoot != "" {
		baseFS = diskHygieneFSRoot
	}
	segments := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	dirFD, err := openNoFollowDirFD(baseFS, segments)
	if err != nil {
		if isOpenNotExistErr(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("refusing to clean cache path %q: %w", clean, err)
	}
	defer syscall.Close(dirFD)

	var rootSt syscall.Stat_t
	if err := syscall.Fstat(dirFD, &rootSt); err != nil {
		return 0, fmt.Errorf("fstat cache path %q: %w", clean, err)
	}

	if inUsePath, inUse := hasOpenOrMappedFileAtFD(ctx, dirFD, clean, rootSt.Dev, openSnap, 0); inUse {
		return 0, fmt.Errorf("refusing pkg_cache_clean %q: file %q is currently open or memory-mapped", clean, inUsePath)
	}

	return removeDirContentsAtFD(dirFD, rootSt.Dev, 0)
}

// cleanStaleTmp deletes ONLY regular files inside /tmp or /var/tmp whose max(mtime, atime, ctime)
// is older than minAgeDays (default 7d for /tmp, 30d for /var/tmp), that are not referenced by any
// open FD or memory mapping and not protected. Uses strictly fd-pinned O_NOFOLLOW traversal and
// unlinkat so symlink swaps (even targeting paths inside /tmp) can NEVER redirect unlinks.
// Fails closed if open-FD/maps enumeration was truncated or unreadable.
func cleanStaleTmp(ctx context.Context, logicalTarget string, minAgeDays int) (int, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clean := filepath.Clean(logicalTarget)
	if clean != "/tmp" && clean != "/var/tmp" {
		return 0, 0, fmt.Errorf("tmp_stale_clean target must be /tmp or /var/tmp, got %q", logicalTarget)
	}
	if minAgeDays < minTmpStaleMinAgeDay {
		if clean == "/var/tmp" {
			minAgeDays = defaultVarTmpStaleMinAgeDay
		} else {
			minAgeDays = defaultTmpStaleMinAgeDay
		}
	}
	if minAgeDays > maxTmpStaleMinAgeDay {
		minAgeDays = maxTmpStaleMinAgeDay
	}

	openSnap := scanOpenFiles(ctx)
	if openSnap.truncated {
		return 0, 0, fmt.Errorf("refusing tmp_stale_clean: open-FD scan was incomplete")
	}

	baseFS := "/"
	if diskHygieneFSRoot != "" {
		baseFS = diskHygieneFSRoot
	}
	rootFD, err := openNoFollowDirFD(baseFS, strings.Split(strings.TrimPrefix(clean, "/"), "/"))
	if err != nil {
		return 0, 0, err
	}
	defer syscall.Close(rootFD)

	var rootSt syscall.Stat_t
	if err := syscall.Fstat(rootFD, &rootSt); err != nil {
		return 0, 0, err
	}

	cutoff := diskHygieneNowFn().Add(-time.Duration(minAgeDays) * 24 * time.Hour)
	removed := 0
	skipped := 0
	seen := 0

	var walkFD func(dirfd int, relDir string, depth int)
	walkFD = func(dirfd int, relDir string, depth int) {
		if depth > maxFDWalkDepth || ctx.Err() != nil || seen >= tmpCleanMaxEntries {
			return
		}
		names, err := readdirnamesAtFD(dirfd)
		if err != nil {
			return
		}
		for _, name := range names {
			if ctx.Err() != nil || seen >= tmpCleanMaxEntries {
				return
			}
			if name == "." || name == ".." || name == "" {
				continue
			}
			seen++
			if isProtectedTmpName(name) {
				skipped++
				continue
			}
			var st syscall.Stat_t
			if err := fstatatNoFollow(dirfd, name, &st); err != nil {
				continue
			}
			ftype := st.Mode & syscall.S_IFMT
			if ftype == syscall.S_IFLNK {
				continue
			}
			if ftype == syscall.S_IFDIR {
				if st.Dev != rootSt.Dev {
					continue
				}
				subFD, oErr := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
				if oErr != nil {
					continue
				}
				var subSt syscall.Stat_t
				if fErr := syscall.Fstat(subFD, &subSt); fErr != nil || subSt.Dev != rootSt.Dev {
					_ = syscall.Close(subFD)
					continue
				}
				nextRel := name
				if relDir != "" {
					nextRel = filepath.Join(relDir, name)
				}
				walkFD(subFD, nextRel, depth+1)
				_ = syscall.Close(subFD)
				continue
			}
			if ftype != syscall.S_IFREG {
				continue
			}
			if !statMaxTime(&st).Before(cutoff) {
				continue
			}
			logicalPath := filepath.Clean(filepath.Join(clean, relDir, name))
			if openSnap.isFileOverflowProtected(st.Uid) || openSnap.hasPath(logicalPath) || openSnap.hasDevIno(st.Dev, st.Ino) {
				skipped++
				continue
			}
			// Re-verify immediately before unlinkat on the pinned dirfd to defeat race swaps.
			var st2 syscall.Stat_t
			if err := fstatatNoFollow(dirfd, name, &st2); err != nil {
				continue
			}
			if st2.Mode&syscall.S_IFMT != syscall.S_IFREG || st2.Dev != st.Dev || st2.Ino != st.Ino || !statMaxTime(&st2).Before(cutoff) {
				continue
			}
			if rmErr := unlinkatWithFlags(dirfd, name, 0); rmErr == nil {
				removed++
			}
		}
	}

	walkFD(rootFD, "", 0)
	return removed, skipped, nil
}
