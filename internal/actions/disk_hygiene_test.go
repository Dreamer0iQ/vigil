package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestIsAllowedPkgCachePath(t *testing.T) {
	accepted := []string{
		"/root/.cache/pip",
		"/home/alice/.npm/_cacache",
		"/home/alice/.cache/go-build",
		"/home/alice/go/pkg/mod/cache",
		"/root/.npm/_cacache",
		"/root/go/pkg/mod/cache",
		"/home/deploy_1/.cache/uv",
	}
	for _, p := range accepted {
		if got, ok := isAllowedPkgCachePath(p); !ok || got != p {
			t.Errorf("isAllowedPkgCachePath(%q) = (%q, %v), want (%q, true)", p, got, ok, p)
		}
	}

	rejected := []string{
		"",
		"/etc",
		"/var/lib/postgresql",
		"/root/.cache/../.ssh",
		"/home/alice/projects",
		"/home/alice/.npm",
		"relative/.cache/pip",
		"/root/.cache/pip/",
		"/root/.cache/unknown",
		"/root/.cache/playwright",
		"/home/alice/.cache/cypress",
		"/home/Alice/.cache/pip",
	}
	for _, p := range rejected {
		if got, ok := isAllowedPkgCachePath(p); ok {
			t.Errorf("isAllowedPkgCachePath(%q) = (%q, true), want rejected", p, got)
		}
	}
}

func TestInspectDiskUsageAndSafeCleanup(t *testing.T) {
	root := t.TempDir()
	oldRoot := diskHygieneFSRoot
	oldOpenFDs := readOpenFDsFn
	oldRunCmd := runCmdFn
	oldNow := diskHygieneNowFn
	diskHygieneFSRoot = root
	defer func() {
		diskHygieneFSRoot = oldRoot
		readOpenFDsFn = oldOpenFDs
		runCmdFn = oldRunCmd
		diskHygieneNowFn = oldNow
	}()

	// Create >= 1 MiB APT .deb archive.
	aptDir := filepath.Join(root, "var/cache/apt/archives")
	if err := os.MkdirAll(aptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 1<<20+4096)
	if err := os.WriteFile(filepath.Join(aptDir, "nginx.deb"), blob, 0o644); err != nil {
		t.Fatal(err)
	}

	// Create >= 1 MiB allowlisted pip cache.
	pipDir := filepath.Join(root, "root/.cache/pip")
	if err := os.MkdirAll(pipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pipDir, "wheel.whl"), blob, 0o644); err != nil {
		t.Fatal(err)
	}

	// Create stale, fresh, vigil-prefixed, systemd-private, and open-FD files in /tmp.
	// Advance diskHygieneNowFn +10d so files created at real time T0 have authentic
	// max(mtime, atime, ctime) == T0 < cutoff (T0+3d), while freshFile is bumped to T0+9d.
	t0 := time.Now()
	diskHygieneNowFn = func() time.Time { return t0.Add(10 * 24 * time.Hour) }

	tmpDir := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(tmpDir, "old-dump.bin")
	freshFile := filepath.Join(tmpDir, "fresh.bin")
	vigilFile := filepath.Join(tmpDir, "vigil-keep.tmp")
	openFile := filepath.Join(tmpDir, "in-use.tmp")
	systemdPrivDir := filepath.Join(tmpDir, "systemd-private-abc")
	if err := os.MkdirAll(systemdPrivDir, 0o755); err != nil {
		t.Fatal(err)
	}
	systemdPrivFile := filepath.Join(systemdPrivDir, "old.tmp")
	for _, f := range []string{staleFile, freshFile, vigilFile, openFile, systemdPrivFile} {
		if err := os.WriteFile(f, blob, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	freshTime := t0.Add(9 * 24 * time.Hour)
	if err := os.Chtimes(freshFile, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	readOpenFDsFn = func() (map[string]struct{}, bool) {
		return map[string]struct{}{
			"/tmp/in-use.tmp": {},
		}, false
	}

	rep, err := InspectDiskUsage(context.Background())
	if err != nil {
		t.Fatalf("InspectDiskUsage: %v", err)
	}
	seen := map[string]DiskCacheCandidate{}
	for _, c := range rep.Candidates {
		seen[c.Op+":"+c.Target] = c
	}
	if _, ok := seen["apt_clean:/var/cache/apt/archives"]; !ok {
		t.Fatalf("expected apt_clean candidate, got %+v", rep.Candidates)
	}
	if _, ok := seen["pkg_cache_clean:/root/.cache/pip"]; !ok {
		t.Fatalf("expected pkg_cache_clean candidate, got %+v", rep.Candidates)
	}
	tmpCand, ok := seen["tmp_stale_clean:/tmp"]
	if !ok {
		t.Fatalf("expected tmp_stale_clean:/tmp candidate, got %+v", rep.Candidates)
	}
	if tmpCand.InUseSkippedCnt < 1 {
		t.Fatalf("expected at least 1 skipped open-FD/vigil file, got %+v", tmpCand)
	}
	if rep.ReclaimableTotalBytes < 3*int64(len(blob)) {
		t.Fatalf("expected reclaimable bytes >= %d, got %d", 3*int64(len(blob)), rep.ReclaimableTotalBytes)
	}

	// Clean stale /tmp and verify only old-dump.bin is removed.
	removed, skipped, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil {
		t.Fatalf("cleanStaleTmp: %v", err)
	}
	if removed != 1 || skipped < 1 {
		t.Fatalf("cleanStaleTmp = (removed=%d, skipped=%d), want (1, >=1)", removed, skipped)
	}
	if _, err := os.Stat(staleFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale file deleted, stat err=%v", err)
	}
	for _, keep := range []string{freshFile, vigilFile, openFile, systemdPrivFile} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("expected %s to be preserved, err=%v", keep, err)
		}
	}

	// Truncated FD scan must fail closed for cleanStaleTmp and skip tmp_stale_clean in InspectDiskUsage.
	readOpenFDsFn = func() (map[string]struct{}, bool) { return nil, true }
	if _, _, err := cleanStaleTmp(context.Background(), "/tmp", 7); err == nil || !strings.Contains(err.Error(), "open-FD scan was incomplete") {
		t.Fatalf("expected fail-closed truncated FD error, got %v", err)
	}
	truncRep, err := InspectDiskUsage(context.Background())
	if err != nil || !truncRep.OpenFDScanTruncated {
		t.Fatalf("expected OpenFDScanTruncated=true, got rep=%+v err=%v", truncRep, err)
	}
	for _, c := range truncRep.Candidates {
		if c.Op == "tmp_stale_clean" {
			t.Fatalf("expected tmp_stale_clean skipped when FD scan truncated, got %+v", c)
		}
	}
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }

	// Clean allowlisted package cache.
	n, err := cleanAllowedPkgCache("/root/.cache/pip")
	if err != nil || n != 1 {
		t.Fatalf("cleanAllowedPkgCache = (%d, %v), want (1, nil)", n, err)
	}

	// Refuse leaf symlink cache path.
	realOutside := t.TempDir()
	symlinkCache := filepath.Join(root, "home/alice/.cache/uv")
	if err := os.MkdirAll(filepath.Dir(symlinkCache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realOutside, symlinkCache); err != nil {
		t.Fatal(err)
	}
	if _, err := cleanAllowedPkgCache("/home/alice/.cache/uv"); err == nil {
		t.Fatalf("expected leaf symlink cache path to be refused")
	}

	// Refuse INTERMEDIATE parent symlink (/home/bob/.cache -> outsideDir).
	outsideParent := t.TempDir()
	outsidePip := filepath.Join(outsideParent, "pip")
	if err := os.MkdirAll(outsidePip, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outsidePip, "keep-me.whl")
	if err := os.WriteFile(victim, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	bobHome := filepath.Join(root, "home/bob")
	if err := os.MkdirAll(bobHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideParent, filepath.Join(bobHome, ".cache")); err != nil {
		t.Fatal(err)
	}
	if _, err := cleanAllowedPkgCache("/home/bob/.cache/pip"); err == nil {
		t.Fatalf("expected intermediate parent symlink to be refused")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("expected file behind intermediate symlink to stay intact, err=%v", err)
	}

	// Clean stale /var/tmp (multi-segment path) and verify stale file is removed.
	varTmpDir := filepath.Join(root, "var/tmp")
	if err := os.MkdirAll(varTmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	varStale := filepath.Join(varTmpDir, "old-var.bin")
	if err := os.WriteFile(varStale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if vr, _, vErr := cleanStaleTmp(context.Background(), "/var/tmp", 7); vErr != nil || vr != 1 {
		t.Fatalf("cleanStaleTmp(/var/tmp) = (removed=%d, err=%v), want (1, nil)", vr, vErr)
	}
	if _, err := os.Stat(varStale); !os.IsNotExist(err) {
		t.Fatalf("expected /var/tmp/old-var.bin deleted, stat err=%v", err)
	}

	// Action tool validation checks.
	reg := newTestRegistry(Deps{NodeID: "test-node"})

	cleanTool, ok := reg.Get("clean_cache")
	if !ok {
		t.Fatal("clean_cache tool not registered")
	}
	if _, err := cleanTool.Execute(context.Background(), json.RawMessage(`{"op":"rm_rf","target":"/"}`)); err == nil {
		t.Fatalf("expected unsupported clean_cache op to fail")
	}
	if _, err := cleanTool.Execute(context.Background(), json.RawMessage(`{"op":"pkg_cache_clean","target":"/etc"}`)); err == nil {
		t.Fatalf("expected disallowed pkg_cache_clean target to fail")
	}

	patchTool, ok := reg.Get("patch_package")
	if !ok {
		t.Fatal("patch_package tool not registered")
	}
	for _, bad := range []string{`; rm -rf /`, `-y`, `../foo`, `curl;id`, `openssh-server-`, `a.+`, `nginx+`} {
		args, _ := json.Marshal(map[string]string{"package": bad})
		if _, err := patchTool.Execute(context.Background(), args); err == nil || !strings.Contains(err.Error(), "invalid package name") {
			t.Fatalf("expected patch_package(%q) invalid package error, got %v", bad, err)
		}
	}
}

func TestAdversarialDiskHygieneSymlinksPostgresLocksMapsAndFUSE(t *testing.T) {
	oldRoot := diskHygieneFSRoot
	oldOpenFDs := readOpenFDsFn
	oldNow := diskHygieneNowFn
	oldMounts := procMountsPath
	oldLook := lookPathFn
	oldRun := runCmdFn
	t.Cleanup(func() {
		diskHygieneFSRoot = oldRoot
		readOpenFDsFn = oldOpenFDs
		diskHygieneNowFn = oldNow
		procMountsPath = oldMounts
		lookPathFn = oldLook
		runCmdFn = oldRun
	})

	root := t.TempDir()
	diskHygieneFSRoot = root
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }

	t0 := time.Now()
	// Advance simulated clock 12 days ahead of creation time T0.
	diskHygieneNowFn = func() time.Time { return t0.Add(12 * 24 * time.Hour) }

	// 1. Symlink inside /tmp pointing to a sibling directory inside /tmp MUST NOT be followed!
	tmpDir := filepath.Join(root, "tmp")
	victimDir := filepath.Join(tmpDir, "vigil-victim") // protected name
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "precious.dat")
	if err := os.WriteFile(victimFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Attacker creates /tmp/sneaky-link -> /tmp/vigil-victim (same root!).
	if err := os.Symlink("vigil-victim", filepath.Join(tmpDir, "sneaky-link")); err != nil {
		t.Fatal(err)
	}

	// 2. Live Postgres locks, PID/lock/sock files, and Kerberos ccaches MUST be preserved!
	protectedFiles := []string{
		".s.PGSQL.5432.lock",
		".s.PGSQL.5432",
		"worker.pid",
		"db.lock",
		"agent.sock",
		"krb5cc_1000",
	}
	for _, name := range protectedFiles {
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte("live"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// 3. File with old mtime but FRESH atime MUST be preserved (max(mtime, atime, ctime) < cutoff)!
	freshAtime := filepath.Join(tmpDir, "fresh-atime.bin")
	if err := os.WriteFile(freshAtime, []byte("read-recently"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(freshAtime, t0.Add(11*24*time.Hour), t0); err != nil {
		t.Fatal(err)
	}

	// 4. Genuine stale file (> 7d across mtime/atime/ctime) MUST be removed.
	staleOK := filepath.Join(tmpDir, "stale-ok.bin")
	if err := os.WriteFile(staleOK, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	removed, skipped, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil {
		t.Fatalf("cleanStaleTmp: %v", err)
	}
	if removed != 1 || skipped < len(protectedFiles) {
		t.Fatalf("cleanStaleTmp = (removed=%d, skipped=%d), want (1, >=%d)", removed, skipped, len(protectedFiles))
	}
	if _, err := os.Stat(staleOK); !os.IsNotExist(err) {
		t.Fatalf("expected stale-ok.bin deleted")
	}
	if _, err := os.Stat(victimFile); err != nil {
		t.Fatalf("symlink-targeted sibling victimFile was deleted! err=%v", err)
	}
	if _, err := os.Stat(freshAtime); err != nil {
		t.Fatalf("file with fresh atime was prematurely deleted! err=%v", err)
	}
	for _, name := range protectedFiles {
		if _, err := os.Stat(filepath.Join(tmpDir, name)); err != nil {
			t.Fatalf("protected file %s was deleted! err=%v", name, err)
		}
	}

	// 5. Backdated file with REAL fresh ctime MUST be preserved when clock is at real time!
	diskHygieneNowFn = time.Now
	backdated := filepath.Join(tmpDir, "backdated-ctime.bin")
	if err := os.WriteFile(backdated, []byte("touch-backdated"), 0o600); err != nil {
		t.Fatal(err)
	}
	ancient := time.Now().Add(-30 * 24 * time.Hour)
	if err := os.Chtimes(backdated, ancient, ancient); err != nil {
		t.Fatal(err)
	}
	if rem, _, err := cleanStaleTmp(context.Background(), "/tmp", 7); err != nil || rem != 0 {
		t.Fatalf("backdated file with fresh ctime was deleted! rem=%d err=%v", rem, err)
	}
	if _, err := os.Stat(backdated); err != nil {
		t.Fatalf("expected backdated-ctime.bin preserved due to fresh ctime, err=%v", err)
	}

	// 6. /var/tmp defaults to 30 days (12-day-old file preserved when minAgeDays=0; 35-day-old deleted).
	varTmpDir := filepath.Join(root, "var/tmp")
	if err := os.MkdirAll(varTmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	varTmpFile := filepath.Join(varTmpDir, "ten-days.bin")
	if err := os.WriteFile(varTmpFile, []byte("keep-until-30d"), 0o600); err != nil {
		t.Fatal(err)
	}
	diskHygieneNowFn = func() time.Time { return t0.Add(12 * 24 * time.Hour) }
	if rem, _, err := cleanStaleTmp(context.Background(), "/var/tmp", 0); err != nil || rem != 0 {
		t.Fatalf("expected /var/tmp default 30d to preserve 12d file, got rem=%d err=%v", rem, err)
	}
	diskHygieneNowFn = func() time.Time { return t0.Add(35 * 24 * time.Hour) }
	if rem, _, err := cleanStaleTmp(context.Background(), "/var/tmp", 0); err != nil || rem != 1 {
		t.Fatalf("expected /var/tmp default 30d to remove 35d file, got rem=%d err=%v", rem, err)
	}

	// 7. cleanAllowedPkgCache refuses when ANY file under target is open/mapped,
	//    and never follows internal symlinks pointing outside.
	pipDir := filepath.Join(root, "home/alice/.cache/pip")
	if err := os.MkdirAll(pipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	openCacheFile := filepath.Join(pipDir, "active.whl")
	if err := os.WriteFile(openCacheFile, []byte("in-use"), 0o600); err != nil {
		t.Fatal(err)
	}
	readOpenFDsFn = func() (map[string]struct{}, bool) {
		return map[string]struct{}{"/home/alice/.cache/pip/active.whl": {}}, false
	}
	if _, err := cleanAllowedPkgCache("/home/alice/.cache/pip"); err == nil || !strings.Contains(err.Error(), "open or memory-mapped") {
		t.Fatalf("expected cleanAllowedPkgCache to refuse open cache file, got %v", err)
	}

	// Internal symlink pointing to outside dir: symlink itself removed, outside dir untouched!
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "precious.txt")
	if err := os.WriteFile(outsideFile, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(pipDir, "escape-link")); err != nil {
		t.Fatal(err)
	}
	if n, err := cleanAllowedPkgCache("/home/alice/.cache/pip"); err != nil || n != 2 {
		t.Fatalf("cleanAllowedPkgCache = (%d, %v), want (2, nil)", n, err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("file behind internal cache symlink was deleted! err=%v", err)
	}

	// 8. dirSizeBounded fixes dead .cache filter, skips FUSE mounts from procMountsPath,
	//    deduplicates hardlinks, and accounts allocated blocks (ignoring sparse holes).
	aliceHome := filepath.Join(root, "home/alice")
	aliceCache := filepath.Join(aliceHome, ".cache")
	aliceData := filepath.Join(aliceHome, "data")
	fuseMount := filepath.Join(aliceHome, "remote-s3")
	for _, d := range []string{aliceCache, aliceData, fuseMount} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	big2M := make([]byte, 2<<20)
	// Put 12 MiB inside .cache (must be excluded by filter!) and 12 MiB inside FUSE mount (must be excluded!).
	for i := 0; i < 6; i++ {
		_ = os.WriteFile(filepath.Join(aliceCache, fmt.Sprintf("c%d.bin", i)), big2M, 0o600)
		_ = os.WriteFile(filepath.Join(fuseMount, fmt.Sprintf("f%d.bin", i)), big2M, 0o600)
	}
	// Put 1 hardlinked 2 MiB file (2 links -> counts ONCE = 2 MiB) + 50 MiB sparse file (0 allocated blocks!).
	hlA := filepath.Join(aliceData, "hl-a.bin")
	hlB := filepath.Join(aliceData, "hl-b.bin")
	if err := os.WriteFile(hlA, big2M, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlA, hlB); err != nil {
		t.Fatal(err)
	}
	sparseFile := filepath.Join(aliceData, "sparse.img")
	sf, err := os.Create(sparseFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = sf.Truncate(50 << 20)
	_ = sf.Close()

	mountsFile := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(mountsFile, []byte("s3fs "+fuseMount+" fuse.s3fs rw 0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	procMountsPath = mountsFile

	sz := dirSizeBounded(context.Background(), aliceHome, diskScanMaxEntries, func(name string, _ os.DirEntry) bool {
		return name != ".cache"
	})
	if sz < 2<<20 || sz > 3<<20 {
		t.Fatalf("dirSizeBounded(aliceHome excluding .cache & fuse.s3fs, hardlink dedup, sparse=0) = %d, want ~2 MiB", sz)
	}

	// 9. huggingface/torch tagged manual_confirm_cache & journal_vacuum subtracts 50 MiB keep floor.
	hfDir := filepath.Join(root, "root/.cache/huggingface")
	jDir := filepath.Join(root, "var/log/journal")
	for _, d := range []string{hfDir, jDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(hfDir, "model.safetensors"), big2M, 0o600)
	// Write 10 MiB to journal (< 50 MiB keep floor) -> must NOT propose journal_vacuum!
	_ = os.WriteFile(filepath.Join(jDir, "small.journal"), make([]byte, 10<<20), 0o600)
	rep, err := InspectDiskUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundHF := false
	for _, c := range rep.Candidates {
		if c.Op == "journal_vacuum" {
			t.Fatalf("journal_vacuum proposed for 10 MiB journal (<= 50 MiB keep floor): %+v", c)
		}
		if c.Target == "/root/.cache/huggingface" {
			foundHF = true
			if c.Safety != "manual_confirm_cache" {
				t.Fatalf("huggingface safety = %q, want manual_confirm_cache", c.Safety)
			}
		}
	}
	if !foundHF {
		t.Fatalf("expected huggingface candidate in %+v", rep.Candidates)
	}
	// Add 55 MiB more (total 65 MiB -> ~15 MiB reclaimable above 50 MiB floor).
	_ = os.WriteFile(filepath.Join(jDir, "big.journal"), make([]byte, 55<<20), 0o600)
	rep2, err := InspectDiskUsage(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundJV := false
	for _, c := range rep2.Candidates {
		if c.Op == "journal_vacuum" {
			foundJV = true
			if c.SizeBytes < 14<<20 || c.SizeBytes > 16<<20 {
				t.Fatalf("journal_vacuum reclaimable = %d, want ~15 MiB (65 MiB - 50 MiB keep floor)", c.SizeBytes)
			}
		}
	}
	if !foundJV {
		t.Fatalf("expected journal_vacuum candidate when journal > 50 MiB")
	}
}

func TestCollectOpenFilesEACCESMapsDevInoAndPerUIDCap(t *testing.T) {
	// 1. EACCES reading /proc/<pid>/fd MUST fail closed (truncated=true).
	if os.Getuid() != 0 {
		procDir := t.TempDir()
		fdDir := filepath.Join(procDir, "1234", "fd")
		if err := os.MkdirAll(fdDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fdDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(fdDir, 0o700) })

		snap := collectOpenFilesCtx(context.Background(), procDir, 100)
		if !snap.truncated {
			t.Fatal("expected collectOpenFilesCtx to fail closed (truncated=true) on EACCES reading /proc/<pid>/fd")
		}
	}

	// 2. /proc/<pid>/maps tracking via (st_dev, st_ino) protects mmap-only bind-mounted files.
	procDir := t.TempDir()
	fdDir := filepath.Join(procDir, "2001", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(t.TempDir(), "mapped.dat")
	if err := os.WriteFile(realFile, []byte("mmap-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(realFile)
	if err != nil {
		t.Fatal(err)
	}
	st := fi.Sys().(*syscall.Stat_t)
	dev := statDevUint64(st)
	// Encode dev back to major:minor hex as Linux /proc/<pid>/maps emits it.
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff)
	minor := (dev & 0xff) | ((dev >> 12) &^ 0xff)
	mapsLine := fmt.Sprintf("7f0000000000-7f0000001000 r--p 00000000 %02x:%02x %d /container/bindmount/mapped.dat\n", major, minor, st.Ino)
	if err := os.WriteFile(filepath.Join(procDir, "2001", "maps"), []byte(mapsLine), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := collectOpenFilesCtx(context.Background(), procDir, 100)
	if snap.truncated {
		t.Fatal("unexpected truncation on clean synthetic procDir")
	}
	if !snap.hasDevIno(dev, st.Ino) {
		t.Fatalf("expected (dev=%d, ino=%d) from /proc/2001/maps tracked in openFileSnapshot", dev, st.Ino)
	}

	// 3. Per-UID cap overflow marks ONLY that UID in overflowedUIDs WITHOUT setting truncated=true globally!
	capProc := t.TempDir()
	capFD := filepath.Join(capProc, "3001", "fd")
	if err := os.MkdirAll(capFD, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := os.Symlink(fmt.Sprintf("/tmp/flood-%d.tmp", i), filepath.Join(capFD, fmt.Sprintf("%d", i+3))); err != nil {
			t.Fatal(err)
		}
	}
	capSnap := collectOpenFilesCtx(context.Background(), capProc, 5)
	if capSnap.truncated {
		t.Fatal("single-UID cap overflow must NOT globally disable /tmp hygiene (truncated should be false)")
	}
	if !capSnap.isUIDOverflowed(uint32(os.Getuid())) {
		t.Fatalf("expected overflowing UID %d marked in overflowedUIDs", os.Getuid())
	}
}

func TestDiskHygieneMapsScannerErrHasOpenFailClosedAndCrossUIDOverflow(t *testing.T) {
	origMaxTok := mapsScannerMaxTokenBytes
	origRoot := diskHygieneFSRoot
	origScan := scanOpenFilesFn
	origRead := readOpenFDsFn
	origNow := diskHygieneNowFn
	t.Cleanup(func() {
		mapsScannerMaxTokenBytes = origMaxTok
		diskHygieneFSRoot = origRoot
		scanOpenFilesFn = origScan
		readOpenFDsFn = origRead
		diskHygieneNowFn = origNow
	})

	// 1. Overlong line in /proc/<pid>/maps triggers scanner.Err() -> snap.truncated = true (fail closed).
	mapsScannerMaxTokenBytes = 4096
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "7777", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	hugeLine := "7f0000000000-7f0000001000 r--p 00000000 08:01 12345 /tmp/" + strings.Repeat("a", 5000) + "\n"
	if err := os.WriteFile(filepath.Join(procDir, "7777", "maps"), []byte(hugeLine), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := collectOpenFilesCtx(context.Background(), procDir, 100)
	if !snap.truncated {
		t.Fatal("expected collectOpenFilesCtx to fail closed (truncated=true) on /proc/<pid>/maps scanner.Err()")
	}

	// 2. hasOpenOrMappedFileAtFD fails closed on invalid dirfd (readdir error) and unreadable subdir (EACCES).
	if hit, found := hasOpenOrMappedFileAtFD(context.Background(), -1, "/root/.cache/pip", 0, openFileSnapshot{}, 0); !found || hit == "" {
		t.Fatalf("expected hasOpenOrMappedFileAtFD to fail closed on readdir error, got hit=%q found=%v", hit, found)
	}
	if os.Getuid() != 0 {
		dir := t.TempDir()
		sub := filepath.Join(dir, "locked")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })

		fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		var rootSt syscall.Stat_t
		if err := syscall.Fstat(fd, &rootSt); err != nil {
			t.Fatal(err)
		}
		if _, found := hasOpenOrMappedFileAtFD(context.Background(), fd, "/root/.cache/pip", statDevUint64(&rootSt), openFileSnapshot{}, 0); !found {
			t.Fatal("expected hasOpenOrMappedFileAtFD to fail closed on EACCES opening subdir")
		}
	}

	// 3. Cross-UID overflow: when a NON-SELF UID (e.g. 9999) overflows open-FD cap,
	//    stale /tmp files owned by current UID MUST NOT be deleted or counted as reclaimable!
	fsRoot := t.TempDir()
	tmpDir := filepath.Join(fsRoot, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(tmpDir, "cross-uid-stale.dat")
	if err := os.WriteFile(staleFile, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(20 * 24 * time.Hour)
	oldTime := time.Now().Add(-15 * 24 * time.Hour)
	if err := os.Chtimes(staleFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	diskHygieneFSRoot = fsRoot
	diskHygieneNowFn = func() time.Time { return now }
	otherUID := uint32(os.Getuid()) + 999
	scanOpenFilesFn = func(_ context.Context) openFileSnapshot {
		return openFileSnapshot{
			paths:          map[string]struct{}{},
			devInos:        map[fileDevIno]struct{}{},
			overflowedUIDs: map[uint32]struct{}{otherUID: {}},
			truncated:      false,
		}
	}
	removed, skipped, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil {
		t.Fatalf("cleanStaleTmp: %v", err)
	}
	if removed != 0 || skipped < 1 {
		t.Fatalf("cross-UID overflow allowed deletion or missed skip! removed=%d skipped=%d", removed, skipped)
	}
	if _, err := os.Stat(staleFile); err != nil {
		t.Fatalf("stale /tmp file was deleted despite non-self UID overflow: %v", err)
	}
	// Positive control: once overflow clears, the stale file IS cleanly removed.
	scanOpenFilesFn = func(_ context.Context) openFileSnapshot {
		return openFileSnapshot{
			paths:          map[string]struct{}{},
			devInos:        map[fileDevIno]struct{}{},
			overflowedUIDs: map[uint32]struct{}{},
			truncated:      false,
		}
	}
	removed2, _, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil || removed2 != 1 {
		t.Fatalf("positive control cleanStaleTmp without overflow = (%d, %v), want (1, nil)", removed2, err)
	}
}

func TestDiskHygieneProtectedDataDirsDockerDFAndGNUDFAlignment(t *testing.T) {
	// 1. parseDockerSystemDF extracts both reclaimable cache candidates and active protected /var/lib/docker bytes.
	dfJSON := strings.Join([]string{
		`{"Type":"Images","Size":"2.81GB","Reclaimable":"78.41MB (2%)"}`,
		`{"Type":"Containers","Size":"120MB","Reclaimable":"0B (0%)"}`,
		`{"Type":"Local Volumes","Size":"1.5GB","Reclaimable":"0B (0%)"}`,
		`{"Type":"Build Cache","Size":"159.2MB","Reclaimable":"159.2MB"}`,
	}, "\n")
	cands, prot := parseDockerSystemDF([]byte(dfJSON))
	if len(cands) != 2 {
		t.Fatalf("expected 2 reclaimable candidates, got %+v", cands)
	}
	if len(prot) != 1 || prot[0].Path != "/var/lib/docker" || prot[0].SizeBytes < 4_000_000_000 {
		t.Fatalf("expected /var/lib/docker >= 4GB in protected dirs, got %+v", prot)
	}

	// 2. Canceled context aborts dirSizeBounded & collectOpenFDPathsCtx immediately (fail-closed).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if sz := dirSizeBounded(canceledCtx, t.TempDir(), 1000, nil); sz != 0 {
		t.Fatalf("expected 0 from canceled dirSizeBounded, got %d", sz)
	}
	if _, trunc := collectOpenFDPathsCtx(canceledCtx, "/proc", 100); !trunc {
		t.Fatal("expected collectOpenFDPathsCtx to fail closed (truncated=true) on canceled ctx")
	}

	// 3. GNU df alignment: used = (Blocks - Bfree) * Bsize, pct = used / (used + Bavail) * 100.
	oldStatfs := statfsFn
	defer func() { statfsFn = oldStatfs }()
	statfsFn = func(_ string, st *syscall.Statfs_t) error {
		st.Bsize = 4096
		st.Blocks = 2557911 // ~10.477 GB
		st.Bfree = 144803   // ~593 MB (incl 5% root reserved)
		st.Bavail = 22767   // ~93.25 MB usable free
		return nil
	}
	fsInfo := readRootFSInfo("/")
	// used = (2557911 - 144803) * 4096 = 9,884,090,368; avail = 93,253,632; used/(used+avail) = 99.065% -> 99.1%
	if fsInfo.UsedPct < 99.0 || fsInfo.UsedPct > 99.2 {
		t.Fatalf("readRootFSInfo UsedPct = %.1f%%, want ~99.1%% (GNU df aligned)", fsInfo.UsedPct)
	}

	// 4. Dangling-only image size overrides total Reclaimable so named rollback images are never counted.
	dfDangling := `{"Type":"Images","Size":"3.0GB","Reclaimable":"2.0GB (66%)"}` + "\n" +
		`{"Type":"Containers","Size":"100MB","Reclaimable":"0B"}`
	danglingSz := parseDockerDanglingImagesSize([]byte("25MB\n15MB\n"))
	dCands, dProt := parseDockerSystemDFWithDangling([]byte(dfDangling), "/mnt/docker-data", danglingSz)
	if len(dCands) != 1 || dCands[0].Op != "docker_image_prune" || dCands[0].SizeBytes != 40_000_000 {
		t.Fatalf("expected dangling-only 40MB image candidate, got %+v", dCands)
	}
	if len(dProt) != 1 || dProt[0].Path != "/mnt/docker-data" {
		t.Fatalf("expected custom DockerRootDir /mnt/docker-data in protected dirs, got %+v", dProt)
	}
}

func TestCleanCacheParentAndLeafSymlinkRejection(t *testing.T) {
	oldOpenFDs := readOpenFDsFn
	readOpenFDsFn = func() (map[string]struct{}, bool) { return map[string]struct{}{}, false }
	defer func() { readOpenFDsFn = oldOpenFDs }()

	baseTmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	fakeRoot := filepath.Join(baseTmp, "rootfs")
	outsideDir := filepath.Join(baseTmp, "protected-outside")
	if err := os.MkdirAll(filepath.Join(outsideDir, "pip"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outsideDir, ".cache", "pip"), 0o700); err != nil {
		t.Fatal(err)
	}

	preciousParent := filepath.Join(outsideDir, "pip", "precious.txt")
	preciousAncestor := filepath.Join(outsideDir, ".cache", "pip", "precious_anc.txt")
	preciousLeaf := filepath.Join(outsideDir, "precious_leaf.txt")
	for _, f := range []string{preciousParent, preciousAncestor, preciousLeaf} {
		if err := os.WriteFile(f, []byte("keep-me"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	alicePip := filepath.Join(fakeRoot, "home", "alice", ".cache", "pip")
	if err := os.MkdirAll(alicePip, 0o700); err != nil {
		t.Fatal(err)
	}
	staleWheel := filepath.Join(alicePip, "old.whl")
	if err := os.WriteFile(staleWheel, []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}

	bobHome := filepath.Join(fakeRoot, "home", "bob")
	if err := os.MkdirAll(bobHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(bobHome, ".cache")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(fakeRoot, "home", "dave")); err != nil {
		t.Fatal(err)
	}
	carolCache := filepath.Join(fakeRoot, "home", "carol", ".cache")
	if err := os.MkdirAll(carolCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(carolCache, "pip")); err != nil {
		t.Fatal(err)
	}

	guard := policy.NewGuard(config.DefaultConfig())
	reg := newTestRegistry(Deps{
		NodeID:      "node-cache",
		Guard:       guard,
		CacheFSRoot: fakeRoot,
	})
	ctx := context.Background()

	okRes := reg.Execute(ctx, core.ToolCall{
		ID:        "cc-ok",
		Name:      "clean_cache",
		Arguments: `{"op":"pkg_cache_clean","target":"/home/alice/.cache/pip"}`,
	}, true)
	if okRes.IsError {
		t.Fatalf("expected valid pkg_cache_clean to succeed, got: %s", okRes.Content)
	}
	if _, err := os.Stat(staleWheel); !os.IsNotExist(err) {
		t.Fatalf("expected stale wheel to be removed, stat err=%v", err)
	}

	for _, target := range []string{
		"/home/bob/.cache/pip",
		"/home/dave/.cache/pip",
		"/home/carol/.cache/pip",
	} {
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "cc-sym",
			Name:      "clean_cache",
			Arguments: `{"op":"pkg_cache_clean","target":"` + target + `"}`,
		}, true)
		if !res.IsError {
			t.Fatalf("clean_cache MUST reject symlinked target %q, got success: %s", target, res.Content)
		}
	}
	for _, keep := range []string{preciousParent, preciousAncestor, preciousLeaf} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("protected file %q was deleted or missing: %v", keep, err)
		}
	}
}
