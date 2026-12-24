package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
	diskScanMaxEntries       = 3000
	diskScanTimeout          = 2 * time.Second
	openFDScanTimeout        = 1500 * time.Millisecond
	dockerDFTimeout          = 2500 * time.Millisecond
	protectedScanTimeout     = 2 * time.Second
	openFDMaxEntries         = 4000
	minCacheCandidateBytes   = 1 << 20 // 1 MiB
	minProtectedDirBytes     = 10 << 20
	defaultJournalKeepMB     = 50
	minJournalKeepMB         = 20
	maxJournalKeepMB         = 500
	defaultTmpStaleMinAgeDay = 7
	minTmpStaleMinAgeDay     = 1
	maxTmpStaleMinAgeDay     = 365
)

var (
	allowedCacheSubdirs = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"npm":         {},
		"yarn":        {},
		"pnpm":        {},
		"go-build":    {},
		"huggingface": {},
		"torch":       {},
		"playwright":  {},
		"cypress":     {},
		"node-gyp":    {},
	}

	reValidLinuxUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	reValidAptPkg    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	reHumanSize      = regexp.MustCompile(`^\s*([0-9]+(?:\.[0-9]+)?)\s*([kKmMgGtTpP]?i?[bB]?)\s*$`)

	// Overridable in tests.
	diskHygieneFSRoot = ""
	statfsFn          = syscall.Statfs
	readOpenFDsFn     func() (map[string]struct{}, bool)
)

func scanOpenFDs(ctx context.Context) (map[string]struct{}, bool) {
	if readOpenFDsFn != nil {
		return readOpenFDsFn()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fdCtx, cancel := context.WithTimeout(ctx, openFDScanTimeout)
	defer cancel()
	return collectOpenFDPathsCtx(fdCtx, "/proc", openFDMaxEntries)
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
	Candidates            []DiskCacheCandidate `json:"candidates"`
	ProtectedDataDirs     []DiskProtectedDir   `json:"protected_data_dirs"`
	ReclaimableTotalBytes int64                `json:"reclaimable_total_bytes"`
	OpenFDScanTruncated   bool                 `json:"open_fd_scan_truncated,omitempty"`
	Note                  string               `json:"note"`
}

// InspectDiskUsage collects bounded disk usage across known safe caches, Docker reclaimable
// artifacts, stale /tmp files (excluding open FDs), and large protected data directories.
func InspectDiskUsage(ctx context.Context) (DiskHygieneReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cacheCtx, cancelCache := context.WithTimeout(ctx, diskScanTimeout)
	defer cancelCache()

	report := DiskHygieneReport{
		Filesystem:        readRootFSInfo("/"),
		Candidates:        make([]DiskCacheCandidate, 0),
		ProtectedDataDirs: make([]DiskProtectedDir, 0),
		Note:              "Active containers, Docker volumes, databases, and open files are NEVER marked safe to delete.",
	}

	openFDs, fdTruncated := scanOpenFDs(ctx)
	report.OpenFDScanTruncated = fdTruncated
	rootPrefix := diskHygieneFSRoot

	// 1. systemd-journald persistent logs.
	journalDir := filepath.Join(rootPrefix, "var/log/journal")
	if sz := dirSizeBounded(cacheCtx, journalDir, diskScanMaxEntries, nil); sz >= minCacheCandidateBytes {
		report.Candidates = append(report.Candidates, DiskCacheCandidate{
			Op:          "journal_vacuum",
			Target:      "/var/log/journal",
			SizeBytes:   sz,
			Safety:      "safe_system_cache",
			Description: "Old rotated systemd-journald logs (keeps recent 50 MiB).",
		})
	}

	// 2. APT downloaded .deb archive cache.
	aptDir := filepath.Join(rootPrefix, "var/cache/apt/archives")
	if sz := dirSizeBounded(cacheCtx, aptDir, diskScanMaxEntries, func(name string, d fs.DirEntry) bool {
		return !d.IsDir() && strings.HasSuffix(strings.ToLower(name), ".deb")
	}); sz >= minCacheCandidateBytes {
		report.Candidates = append(report.Candidates, DiskCacheCandidate{
			Op:          "apt_clean",
			Target:      "/var/cache/apt/archives",
			SizeBytes:   sz,
			Safety:      "safe_system_cache",
			Description: "Cached APT .deb packages already installed.",
		})
	}

	// 3. Docker reclaimable Build Cache & dangling Images + active protected Images/Containers/Volumes
	//    (dedicated sub-timeout so docker system df never starves filesystem/protected scans).
	var dockerProtected []DiskProtectedDir
	if _, err := lookPathFn("docker"); err == nil && rootPrefix == "" {
		dfCtx, cancelDF := context.WithTimeout(ctx, dockerDFTimeout)
		out, dfErr := runCmdFn(dfCtx, "docker", "system", "df", "--format", "{{json .}}")
		cancelDF()
		if dfErr == nil {
			cands, prot := parseDockerSystemDF(out)
			report.Candidates = append(report.Candidates, cands...)
			dockerProtected = append(dockerProtected, prot...)
		}
	}

	// 4. Allowlisted package/build caches under /root and /home/<user>.
	for _, absCache := range discoverPkgCacheDirs(rootPrefix) {
		fsPath := absCache
		if rootPrefix != "" {
			fsPath = filepath.Join(rootPrefix, strings.TrimPrefix(absCache, "/"))
		}
		if sz := dirSizeBounded(cacheCtx, fsPath, diskScanMaxEntries, nil); sz >= minCacheCandidateBytes {
			desc := "Allowlisted package/build cache directory (safe to regenerate)."
			base := filepath.Base(absCache)
			if base == "huggingface" || base == "torch" {
				desc = "Large ML model/cache directory — re-downloading may take time; confirm before deleting."
			}
			report.Candidates = append(report.Candidates, DiskCacheCandidate{
				Op:          "pkg_cache_clean",
				Target:      absCache,
				SizeBytes:   sz,
				Safety:      "safe_build_cache",
				Description: desc,
			})
		}
	}

	// 5. Stale files in /tmp and /var/tmp older than 7 days (skip open FDs and protected subdirs).
	if !fdTruncated {
		cutoff := time.Now().Add(-time.Duration(defaultTmpStaleMinAgeDay) * 24 * time.Hour)
		for _, tmpDir := range []string{"/tmp", "/var/tmp"} {
			fsTmp := tmpDir
			if rootPrefix != "" {
				fsTmp = filepath.Join(rootPrefix, strings.TrimPrefix(tmpDir, "/"))
			}
			sz, skipped := scanStaleTmpBytes(cacheCtx, fsTmp, tmpDir, cutoff, openFDs, diskScanMaxEntries)
			if sz >= minCacheCandidateBytes {
				report.Candidates = append(report.Candidates, DiskCacheCandidate{
					Op:              "tmp_stale_clean",
					Target:          tmpDir,
					SizeBytes:       sz,
					Safety:          "safe_stale_tmp",
					Description:     "Unreferenced regular files older than 7 days (open FDs, vigil*, systemd-private-* skipped).",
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

	// 6. Top-5 largest live/data directories marked strictly protected_data_do_not_delete
	//    (fresh dedicated sub-timeout + merged active Docker usage).
	protCtx, cancelProt := context.WithTimeout(ctx, protectedScanTimeout)
	defer cancelProt()
	report.ProtectedDataDirs = collectProtectedDataDirs(protCtx, rootPrefix, 5, dockerProtected)
	return report, nil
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

func isProtectedTmpSubdir(name string) bool {
	return strings.HasPrefix(name, "vigil") ||
		strings.HasPrefix(name, "systemd-private-") ||
		strings.HasPrefix(name, "ssh-") ||
		strings.HasPrefix(name, "tmux-") ||
		name == ".X11-unix" ||
		name == ".ICE-unix" ||
		name == ".XIM-unix" ||
		name == ".font-unix"
}

// collectOpenFDPathsCtx scans numeric PIDs under procRoot for open file descriptors pointing
// into /tmp/ or /var/tmp/, stopping fail-closed (truncated=true) if ctx expires, procRoot
// cannot be read, or maxTmpPaths is exceeded.
func collectOpenFDPathsCtx(ctx context.Context, procRoot string, maxTmpPaths int) (map[string]struct{}, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	out := make(map[string]struct{})
	if ctx.Err() != nil {
		return out, true
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return out, true
	}
	if maxTmpPaths <= 0 {
		maxTmpPaths = openFDMaxEntries
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return out, true
		}
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fdDir := filepath.Join(procRoot, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if ctx.Err() != nil {
				return out, true
			}
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "/") {
				continue
			}
			link = strings.TrimSuffix(link, " (deleted)")
			clean := filepath.Clean(link)
			if !strings.HasPrefix(clean, "/tmp/") && !strings.HasPrefix(clean, "/var/tmp/") {
				continue
			}
			if _, exists := out[clean]; exists {
				continue
			}
			if len(out) >= maxTmpPaths {
				return out, true
			}
			out[clean] = struct{}{}
		}
	}
	return out, false
}

func dirSizeBounded(ctx context.Context, root string, maxEntries int, filter func(name string, d fs.DirEntry) bool) int64 {
	if ctx != nil && ctx.Err() != nil {
		return 0
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return 0
	}
	var total int64
	count := 0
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
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if filter != nil && !filter(d.Name(), d) {
			return nil
		}
		if fi, serr := d.Info(); serr == nil && fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func parseDockerSystemDF(raw []byte) ([]DiskCacheCandidate, []DiskProtectedDir) {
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
			if reclaimBytes >= minCacheCandidateBytes {
				cands = append(cands, DiskCacheCandidate{
					Op:          "docker_image_prune",
					Target:      "docker:unused_images",
					SizeBytes:   reclaimBytes,
					Safety:      "safe_docker_cache",
					Description: "Dangling Docker images (untagged layers; named rollback images, containers, and volumes untouched).",
				})
			}
			if sizeBytes > reclaimBytes {
				activeDockerBytes += sizeBytes - reclaimBytes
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
			Path:      "/var/lib/docker",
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

func scanStaleTmpBytes(ctx context.Context, fsRoot, logicalRoot string, cutoff time.Time, openFDs map[string]struct{}, maxEntries int) (int64, int) {
	if ctx != nil && ctx.Err() != nil {
		return 0, 0
	}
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
		if isProtectedTmpSubdir(filepath.Base(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			skipped++
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, serr := d.Info()
		if serr != nil || !fi.Mode().IsRegular() {
			return nil
		}
		if !fi.ModTime().Before(cutoff) {
			return nil
		}
		logicalPath := filepath.Clean(filepath.Join(logicalRoot, rel))
		if _, inUse := openFDs[logicalPath]; inUse {
			skipped++
			return nil
		}
		total += fi.Size()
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
	for _, base := range []string{"/var/lib", "/opt", "/srv", "/home"} {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		fsBase := filepath.Join(rootPrefix, strings.TrimPrefix(base, "/"))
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
			if existing, ok := byPath[logical]; ok && existing.SizeBytes >= minProtectedDirBytes {
				// Already accurately accounted for (e.g. /var/lib/docker via docker system df);
				// skip expensive overlay2 walk so remaining directories get full scan budget.
				continue
			}
			sz := dirSizeBounded(ctx, filepath.Join(fsBase, e.Name()), diskScanMaxEntries, func(name string, _ fs.DirEntry) bool {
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

// openNoFollowDirRoot walks every directory component from baseFS using os.Root,
// rejecting any intermediate or leaf symlink to eliminate TOCTOU/LPE traversal.
func openNoFollowDirRoot(baseFS string, segments []string) (*os.Root, error) {
	if baseFS == "" {
		baseFS = "/"
	}
	cur, err := os.OpenRoot(baseFS)
	if err != nil {
		return nil, err
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, '/') {
			_ = cur.Close()
			return nil, fmt.Errorf("invalid path segment %q", seg)
		}
		info, lErr := cur.Lstat(seg)
		if lErr != nil {
			_ = cur.Close()
			return nil, lErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			_ = cur.Close()
			return nil, fmt.Errorf("refusing symlink or non-directory component %q", seg)
		}
		next, oErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if oErr != nil {
			return nil, oErr
		}
		cur = next
	}
	return cur, nil
}

// cleanAllowedPkgCache removes entries INSIDE an allowlisted package cache directory
// by walking every component via openNoFollowDirRoot and listing via root.Open(".")
// to prevent intermediate symlink traversal and TOCTOU races.
func cleanAllowedPkgCache(logicalTarget string) (int, error) {
	clean, ok := isAllowedPkgCachePath(logicalTarget)
	if !ok {
		return 0, fmt.Errorf("cache path %q is not in allowed package cache list", logicalTarget)
	}
	baseFS := "/"
	if diskHygieneFSRoot != "" {
		baseFS = diskHygieneFSRoot
	}
	segments := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	root, err := openNoFollowDirRoot(baseFS, segments)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("refusing to clean cache path %q: %w", clean, err)
	}
	defer root.Close()

	dirFile, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		if err := root.RemoveAll(e.Name()); err == nil {
			removed++
		}
	}
	return removed, nil
}

// cleanStaleTmp deletes ONLY regular files inside /tmp or /var/tmp older than minAgeDays
// that are not referenced by any open FD and not inside protected subdirectories.
// Fails closed if open-FD enumeration was truncated or unreadable.
func cleanStaleTmp(ctx context.Context, logicalTarget string, minAgeDays int) (int, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	clean := filepath.Clean(logicalTarget)
	if clean != "/tmp" && clean != "/var/tmp" {
		return 0, 0, fmt.Errorf("tmp_stale_clean target must be /tmp or /var/tmp, got %q", logicalTarget)
	}
	if minAgeDays < minTmpStaleMinAgeDay {
		minAgeDays = defaultTmpStaleMinAgeDay
	}
	if minAgeDays > maxTmpStaleMinAgeDay {
		minAgeDays = maxTmpStaleMinAgeDay
	}
	openFDs, truncated := scanOpenFDs(ctx)
	if truncated {
		return 0, 0, fmt.Errorf("refusing tmp_stale_clean: open-FD scan was incomplete")
	}

	baseFS := "/"
	if diskHygieneFSRoot != "" {
		baseFS = diskHygieneFSRoot
	}
	root, err := openNoFollowDirRoot(baseFS, strings.Split(strings.TrimPrefix(clean, "/"), "/"))
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()

	fsRoot := clean
	if diskHygieneFSRoot != "" {
		fsRoot = filepath.Join(diskHygieneFSRoot, strings.TrimPrefix(clean, "/"))
	}
	cutoff := time.Now().Add(-time.Duration(minAgeDays) * 24 * time.Hour)

	removed := 0
	skipped := 0
	seen := 0
	_ = filepath.WalkDir(fsRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == fsRoot {
			return nil
		}
		if ctx.Err() != nil {
			return filepath.SkipAll
		}
		seen++
		if seen > diskScanMaxEntries {
			return filepath.SkipAll
		}
		rel, rerr := filepath.Rel(fsRoot, path)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		if isProtectedTmpSubdir(filepath.Base(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			skipped++
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, serr := d.Info()
		if serr != nil || !fi.Mode().IsRegular() || !fi.ModTime().Before(cutoff) {
			return nil
		}
		logicalPath := filepath.Clean(filepath.Join(clean, rel))
		if _, inUse := openFDs[logicalPath]; inUse {
			skipped++
			return nil
		}
		if rmErr := root.Remove(rel); rmErr == nil {
			removed++
		}
		return nil
	})
	return removed, skipped, nil
}
