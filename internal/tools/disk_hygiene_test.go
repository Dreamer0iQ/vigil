package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
	reg := NewRegistry(Deps{NodeID: "test-node"})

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

func TestResolveAptTargetsSourceToBinary(t *testing.T) {
	oldRunCmd := runCmdFn
	defer func() { runCmdFn = oldRunCmd }()
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		return []byte(strings.Join([]string{
			"install ok installed\tlibc6\tglibc (2.35-0ubuntu3)",
			"install ok installed\tlibc-bin\tglibc",
			"install ok installed\topenssl\t",
			"install ok installed\tlibssl3\topenssl (3.0.2-0ubuntu1)",
			"hold ok installed\tnginx\t",
		}, "\n") + "\n"), nil
	}
	gotSrc, err := resolveAptTargets(context.Background(), "glibc")
	if err != nil || !slices.Equal(gotSrc, []string{"libc6", "libc-bin"}) {
		t.Fatalf("resolveAptTargets(glibc) = (%v, %v), want ([libc6 libc-bin], nil)", gotSrc, err)
	}
	gotOpenSSL, err := resolveAptTargets(context.Background(), "openssl")
	if err != nil || !slices.Equal(gotOpenSSL, []string{"openssl", "libssl3"}) {
		t.Fatalf("resolveAptTargets(openssl) = (%v, %v), want ([openssl libssl3], nil)", gotOpenSSL, err)
	}
	gotBin, err := resolveAptTargets(context.Background(), "libc6")
	if err != nil || !slices.Equal(gotBin, []string{"libc6"}) {
		t.Fatalf("resolveAptTargets(libc6) = (%v, %v), want ([libc6], nil)", gotBin, err)
	}
	// Held packages (hold ok installed) MUST also resolve cleanly.
	gotHeld, err := resolveAptTargets(context.Background(), "nginx")
	if err != nil || !slices.Equal(gotHeld, []string{"nginx"}) {
		t.Fatalf("resolveAptTargets(held nginx) = (%v, %v), want ([nginx], nil)", gotHeld, err)
	}
	// Uninstalled / unknown package MUST FAIL CLOSED (never fall back to raw []string{pkg}).
	if gotUnk, err := resolveAptTargets(context.Background(), "not-installed-pkg"); err == nil || len(gotUnk) != 0 {
		t.Fatalf("expected fail-closed error for uninstalled package, got (%v, %v)", gotUnk, err)
	}
}
