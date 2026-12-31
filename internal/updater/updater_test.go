package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/execsafe"
)

func TestCompareVersionsAndIsUpdateAvailable(t *testing.T) {
	cmpCases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"v0.5.1", "v0.5.0", 1, true},
		{"v0.5.0", "v0.5.1", -1, true},
		{"v0.5.1", "v0.5.1", 0, true},
		{"v0.5.1", "v0.5.1-rc1", 1, true},
		{"v0.5.1-rc2", "v0.5.1-rc1", 1, true},
		{"v1.0.0", "v0.9.99", 1, true},
		{"dev", "v0.5.1", 0, false},
		{"0.5.1", "v0.5.0", 0, false},
	}
	for _, tc := range cmpCases {
		got, ok := CompareVersions(tc.a, tc.b)
		if got != tc.want || ok != tc.ok {
			t.Errorf("CompareVersions(%q, %q) = (%d, %v), want (%d, %v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}

	if IsUpdateAvailable("dev", "v0.5.1") {
		t.Fatal("dev build must never advertise updates")
	}
	if IsUpdateAvailable("", "v0.5.1") {
		t.Fatal("empty version must never advertise updates")
	}
	if IsUpdateAvailable("v0.5.1", "v0.5.1") {
		t.Fatal("equal version should not advertise update")
	}
	if !IsUpdateAvailable("v0.5.0", "v0.5.1") {
		t.Fatal("v0.5.0 -> v0.5.1 should advertise update")
	}
}

func TestCheckLatestRedirectAndSecurityValidation(t *testing.T) {
	t.Run("head_redirect_parsed_strictly", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/Dreamer0iQ/vigil/releases/latest" {
				w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/v0.5.1")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		tag, err := cli.CheckLatest(context.Background())
		if err != nil || tag != "v0.5.1" {
			t.Fatalf("CheckLatest = (%q, %v), want (v0.5.1, nil)", tag, err)
		}
	})

	t.Run("falls_back_to_get_on_405_and_rejects_bad_tags", func(t *testing.T) {
		var srv *httptest.Server
		locPath := "/Dreamer0iQ/vigil/releases/tag/v0.6.0-rc1"
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Location", srv.URL+locPath)
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		tag, err := cli.CheckLatest(context.Background())
		if err != nil || tag != "v0.6.0-rc1" {
			t.Fatalf("CheckLatest GET fallback = (%q, %v), want (v0.6.0-rc1, nil)", tag, err)
		}

		locPath = "/Dreamer0iQ/vigil/releases/tag/not-semver;rm-rf"
		if badTag, err := cli.CheckLatest(context.Background()); err == nil {
			t.Fatalf("expected invalid tag rejected, got %q", badTag)
		}
	})

	t.Run("host_allowlist_and_https_enforced", func(t *testing.T) {
		cli := NewClient()
		for _, allowed := range []string{
			"https://github.com/Dreamer0iQ/vigil/releases/latest",
			"https://objects.githubusercontent.com/abc",
			"https://release-assets.githubusercontent.com/def",
		} {
			if err := cli.validateURL(allowed); err != nil {
				t.Errorf("validateURL(%q) unexpected error: %v", allowed, err)
			}
		}
		for _, denied := range []string{
			"http://github.com/Dreamer0iQ/vigil/releases/latest",
			"https://evil.example/vigil.tar.gz",
			"https://169.254.169.254/latest/meta-data/",
		} {
			if err := cli.validateURL(denied); err == nil {
				t.Errorf("validateURL(%q) should have been rejected", denied)
			}
		}
	})
}

func makeTestTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     0o755,
			Size:     int64(len(e.body)),
			Linkname: e.linkname,
		}
		if e.typeflag == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTestZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDownloadAndExtractVerificationAndSafety(t *testing.T) {
	binPayload := []byte("#!/bin/sh\necho 'vigil v0.5.1'\n")
	targz := makeTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     []byte
		linkname string
	}{
		{name: "vigil", typeflag: tar.TypeReg, body: binPayload},
	})
	sumBytes := sha256.Sum256(targz)
	archiveSHA := hex.EncodeToString(sumBytes[:])
	winZip := makeTestZip(t, map[string][]byte{"vigil.exe": binPayload})
	winSum := sha256.Sum256(winZip)
	winSHA := hex.EncodeToString(winSum[:])

	checksumsTxt := fmt.Sprintf("%s  vigil-linux-amd64.tar.gz\n%s  vigil-windows-amd64.zip\n", archiveSHA, winSHA)
	bundleBody := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle"}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Dreamer0iQ/vigil/releases/download/v0.5.1/vigil-linux-amd64.tar.gz":
			_, _ = w.Write(targz)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.1/vigil-windows-amd64.zip":
			_, _ = w.Write(winZip)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.1/checksums.txt":
			_, _ = w.Write([]byte(checksumsTxt))
		case "/Dreamer0iQ/vigil/releases/download/v0.5.1/checksums.txt.bundle":
			_, _ = w.Write(bundleBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Run("cosign_verified_and_cosign_failure_aborts", func(t *testing.T) {
		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		cli.LookPathFn = func(file string) (string, error) {
			if file == "cosign" {
				return "/usr/bin/cosign", nil
			}
			return "", os.ErrNotExist
		}
		var sawRegex string
		cli.RunCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--certificate-identity-regexp" {
					sawRegex = args[i+1]
				}
			}
			return []byte("Verified OK"), nil
		}

		res, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "linux", GOARCH: "amd64", RequireSignature: true,
		})
		if err != nil {
			t.Fatalf("DownloadAndExtract cosign pass: %v", err)
		}
		defer func() { _ = os.RemoveAll(res.TempDir) }()
		if res.SigStatus != SignatureCosign || res.ArchiveSHA256 != archiveSHA {
			t.Fatalf("unexpected DownloadResult: %+v", res)
		}
		if !strings.Contains(sawRegex, `github\.com`) || !strings.Contains(sawRegex, `release\.yml`) || !strings.HasSuffix(sawRegex, `@refs/tags/v0\.5\.1$`) {
			t.Fatalf("expected tag-anchored cosign cert regex, got %q", sawRegex)
		}

		// Failed cosign must fail closed even when SHA-256 matches!
		cli.RunCmdFn = func(context.Context, string, ...string) ([]byte, error) {
			return []byte("invalid signature"), errors.New("exit 1")
		}
		if _, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "linux", GOARCH: "amd64",
		}); err == nil {
			t.Fatal("expected failed cosign verification to abort")
		}
	})

	t.Run("gh_attestation_and_warn_by_default_vs_require_signature", func(t *testing.T) {
		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		cli.LookPathFn = func(file string) (string, error) {
			if file == "gh" {
				return "/usr/bin/gh", nil
			}
			return "", os.ErrNotExist
		}
		var sawSourceRef string
		cli.RunCmdFn = func(_ context.Context, _ string, args ...string) ([]byte, error) {
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--source-ref" {
					sawSourceRef = args[i+1]
				}
			}
			return []byte("verified"), nil
		}
		res, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "windows", GOARCH: "amd64", RequireSignature: true,
		})
		if err != nil {
			t.Fatalf("DownloadAndExtract gh pass on windows zip: %v", err)
		}
		_ = os.RemoveAll(res.TempDir)
		if res.SigStatus != SignatureGHAttestation || !strings.HasSuffix(res.BinaryPath, "vigil.exe") {
			t.Fatalf("unexpected windows gh result: %+v", res)
		}
		if sawSourceRef != "refs/tags/v0.5.1" {
			t.Fatalf("expected --source-ref refs/tags/v0.5.1, got %q", sawSourceRef)
		}

		// Neither cosign nor gh: warn-by-default succeeds with SignatureSkippedWarning; --require-signature fails!
		cli.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }
		resWarn, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "linux", GOARCH: "amd64",
		})
		if err != nil {
			t.Fatalf("warn-by-default without cosign/gh should succeed, got %v", err)
		}
		_ = os.RemoveAll(resWarn.TempDir)
		if resWarn.SigStatus != SignatureSkippedWarning {
			t.Fatalf("SigStatus = %q, want skipped_warning", resWarn.SigStatus)
		}

		if _, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "linux", GOARCH: "amd64", RequireSignature: true,
		}); err == nil {
			t.Fatal("expected --require-signature without cosign/gh to fail closed")
		}
	})

	t.Run("checksum_mismatch_rejected", func(t *testing.T) {
		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		cli.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }
		if _, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
			Tag: "v0.5.1", GOOS: "linux", GOARCH: "amd64",
			ExpectedSHA256: strings.Repeat("0", 64),
		}); err == nil {
			t.Fatal("expected SHA-256 mismatch error")
		}
	})

	t.Run("rejects_tar_traversal_and_symlinks_and_zip_traversal", func(t *testing.T) {
		badDir := t.TempDir()
		symTar := filepath.Join(badDir, "sym.tar.gz")
		_ = os.WriteFile(symTar, makeTestTarGz(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "vigil", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		}), 0o600)
		if _, _, err := extractBinaryFromTarGz(symTar, badDir, DefaultBinaryName, "linux", "amd64"); err == nil {
			t.Fatal("expected symlink tar entry rejected")
		}

		travTar := filepath.Join(badDir, "trav.tar.gz")
		_ = os.WriteFile(travTar, makeTestTarGz(t, []struct {
			name     string
			typeflag byte
			body     []byte
			linkname string
		}{
			{name: "../../evil", typeflag: tar.TypeReg, body: binPayload},
		}), 0o600)
		if _, _, err := extractBinaryFromTarGz(travTar, badDir, DefaultBinaryName, "linux", "amd64"); err == nil {
			t.Fatal("expected path traversal tar entry rejected")
		}

		travZip := filepath.Join(badDir, "trav.zip")
		_ = os.WriteFile(travZip, makeTestZip(t, map[string][]byte{"../vigil.exe": binPayload}), 0o600)
		if _, _, err := extractBinaryFromZip(travZip, badDir, DefaultBinaryName, "windows", "amd64"); err == nil {
			t.Fatal("expected zip slip traversal rejected")
		}
	})
}

func TestReplaceExecutableAndRollbackAndCache(t *testing.T) {
	t.Run("replace_and_self_check_rollback", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "vigil")
		newBin := filepath.Join(dir, "downloaded-vigil")
		_ = os.WriteFile(target, []byte("OLD_BINARY"), 0o755)
		_ = os.WriteFile(newBin, []byte("NEW_BINARY"), 0o755)

		// Roll back when post-swap check fails.
		var calls int
		_, err := ReplaceExecutable(target, newBin, func(p string) error {
			calls++
			if calls == 2 {
				return errors.New("post-swap failure")
			}
			return nil
		})
		if err == nil {
			t.Fatal("expected error on failed post-swap check")
		}
		gotAfterRB, _ := os.ReadFile(target)
		if string(gotAfterRB) != "OLD_BINARY" {
			t.Fatalf("expected OLD_BINARY restored after rollback, got %q", string(gotAfterRB))
		}

		// Clean replacement succeeds and leaves backup.
		backup, err := ReplaceExecutable(target, newBin, func(string) error { return nil })
		if err != nil {
			t.Fatalf("ReplaceExecutable: %v", err)
		}
		gotNew, _ := os.ReadFile(target)
		if string(gotNew) != "NEW_BINARY" {
			t.Fatalf("target = %q, want NEW_BINARY", string(gotNew))
		}
		if _, statErr := os.Stat(backup); statErr != nil {
			t.Fatalf("expected backup file at %q: %v", backup, statErr)
		}
		CleanStaleBackups(target)
		if _, statErr := os.Stat(backup); !os.IsNotExist(statErr) {
			t.Fatalf("expected CleanStaleBackups to remove %q", backup)
		}
	})

	t.Run("cache_ttl_and_no_update_check_env", func(t *testing.T) {
		var srv *httptest.Server
		hits := 0
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/v0.5.1")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		cli := NewClient()
		cli.BaseURL = srv.URL
		cli.AllowTestURL = true
		cachePath := filepath.Join(t.TempDir(), "update_check.json")

		// First check hits server and populates 0600 cache.
		cr1, err := cli.CachedCheck(context.Background(), "v0.5.0", cachePath, 12*time.Hour)
		if err != nil || !cr1.UpdateAvailable || cr1.LatestVersion != "v0.5.1" || hits != 1 {
			t.Fatalf("first CachedCheck = (%+v, %v, hits=%d)", cr1, err, hits)
		}
		// Second check uses local cache without hitting HTTP server.
		cr2, err := cli.CachedCheck(context.Background(), "v0.5.0", cachePath, 12*time.Hour)
		if err != nil || !cr2.UpdateAvailable || hits != 1 {
			t.Fatalf("cached hit failed: (%+v, %v, hits=%d)", cr2, err, hits)
		}
		if rcr, ok := ReadCachedCheck("v0.5.0", cachePath, 12*time.Hour); !ok || rcr.LatestVersion != "v0.5.1" {
			t.Fatalf("ReadCachedCheck = (%+v, %v)", rcr, ok)
		}

		// After upgrading to v0.5.1, UpdateAvailable becomes false.
		if rcr2, ok := ReadCachedCheck("v0.5.1", cachePath, 12*time.Hour); !ok || rcr2.UpdateAvailable {
			t.Fatalf("expected UpdateAvailable=false on v0.5.1, got (%+v, %v)", rcr2, ok)
		}

		t.Setenv("VIGIL_NO_UPDATE_CHECK", "1")
		if _, ok := ReadCachedCheck("v0.5.0", cachePath, 12*time.Hour); ok {
			t.Fatal("expected VIGIL_NO_UPDATE_CHECK=1 to suppress ReadCachedCheck")
		}
		crDis, err := cli.CachedCheck(context.Background(), "v0.5.0", cachePath, 12*time.Hour)
		if err != nil || crDis.UpdateAvailable || hits != 1 {
			t.Fatalf("expected VIGIL_NO_UPDATE_CHECK=1 to skip check, got (%+v, %v, hits=%d)", crDis, err, hits)
		}
	})

	t.Run("h4_verify_version_self_check_bomb_cap_and_env_sig", func(t *testing.T) {
		dir := t.TempDir()
		script := filepath.Join(dir, "vigil-ver")
		_ = os.WriteFile(script, []byte("#!/bin/sh\necho 'vigil v0.5.10 (abc, 2026-12-27)'\n"), 0o755)
		if err := VerifyVersionSelfCheck("v0.5.10")(script); err != nil {
			t.Fatalf("exact expected tag v0.5.10 should pass: %v", err)
		}
		if err := VerifyVersionSelfCheck("v0.5.1")(script); err == nil {
			t.Fatal("substring prefix mismatch v0.5.1 vs v0.5.10 MUST fail self-check")
		}
		if err := VerifyVersionSelfCheck("v0.5.11")(script); err == nil {
			t.Fatal("wrong version tag MUST fail self-check")
		}

		// Gzip bomb / bounded decompressed stream test.
		var bombBuf bytes.Buffer
		br := &boundedArchiveReader{
			r:         bytes.NewReader(bytes.Repeat([]byte("A"), 20)),
			remaining: 8,
		}
		tmp := make([]byte, 32)
		if _, err := br.Read(tmp); err != nil {
			t.Fatalf("first bounded read failed: %v", err)
		}
		if _, err := br.Read(tmp); err == nil {
			t.Fatal("expected boundedArchiveReader error after exceeding limit")
		}
		_ = bombBuf

		// Pre-existing file / symlink refused by openExclusiveExecutable.
		sym := filepath.Join(dir, "planted-link")
		_ = os.Symlink(filepath.Join(dir, "target"), sym)
		if f, err := openExclusiveExecutable(sym); err == nil {
			_ = f.Close()
			t.Fatal("expected openExclusiveExecutable to refuse pre-planted symlink")
		}

		// VIGIL_REQUIRE_SIGNATURE env helper.
		t.Setenv("VIGIL_REQUIRE_SIGNATURE", "1")
		if !RequireSignatureFromEnv() {
			t.Fatal("expected RequireSignatureFromEnv() == true for VIGIL_REQUIRE_SIGNATURE=1")
		}
	})
}

func TestClientExecSafeAllowlistBlocksDisallowedBinaries(t *testing.T) {
	cli := NewClient()
	if _, err := cli.runCmd(context.Background(), "sh", "-c", "echo pwn"); !errors.Is(err, execsafe.ErrShellDisallowed) {
		t.Fatalf("expected ErrShellDisallowed for sh, got %v", err)
	}
	if _, err := cli.runCmd(context.Background(), "curl", "https://evil.example"); !errors.Is(err, execsafe.ErrBinaryNotAllowed) {
		t.Fatalf("expected ErrBinaryNotAllowed for curl, got %v", err)
	}
}

func TestAssetNameForBinaryAndVigilCLIDownload(t *testing.T) {
	cases := []struct {
		binary, goos, goarch string
		want                 string
		ok                   bool
	}{
		{"", "linux", "amd64", "vigil-linux-amd64.tar.gz", true},
		{"vigil", "darwin", "arm64", "vigil-darwin-arm64.tar.gz", true},
		{"vigil", "windows", "amd64", "vigil-windows-amd64.zip", true},
		{"vigil-cli", "linux", "amd64", "vigil-cli-linux-amd64.tar.gz", true},
		{"vigil-cli", "linux", "arm64", "vigil-cli-linux-arm64.tar.gz", true},
		{"vigil-cli", "darwin", "arm64", "vigil-cli-darwin-arm64.tar.gz", true},
		{"vigil-cli", "darwin", "amd64", "vigil-cli-darwin-amd64.tar.gz", true},
		{"vigil-cli", "windows", "amd64", "vigil-cli-windows-amd64.zip", true},
		{"vigil-cli", "freebsd", "amd64", "", false},
		{"../evil", "linux", "amd64", "", false},
		{"vigil-hub", "linux", "amd64", "", false},
	}
	for _, tc := range cases {
		got, ok := AssetNameForBinary(tc.binary, tc.goos, tc.goarch)
		if got != tc.want || ok != tc.ok {
			t.Errorf("AssetNameForBinary(%q, %q, %q) = (%q, %v), want (%q, %v)",
				tc.binary, tc.goos, tc.goarch, got, ok, tc.want, tc.ok)
		}
	}

	cliPayload := []byte("#!/bin/sh\necho 'vigil-cli v0.5.4'\n")
	cliTar := makeTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     []byte
		linkname string
	}{
		{name: "vigil-cli", typeflag: tar.TypeReg, body: cliPayload},
	})
	cliSum := sha256.Sum256(cliTar)
	cliSHA := hex.EncodeToString(cliSum[:])

	cliWinZip := makeTestZip(t, map[string][]byte{"vigil-cli.exe": cliPayload})
	cliWinSum := sha256.Sum256(cliWinZip)
	cliWinSHA := hex.EncodeToString(cliWinSum[:])

	// Archive containing monolithic `vigil` instead of `vigil-cli` MUST be rejected when updating vigil-cli.
	wrongBinTar := makeTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     []byte
		linkname string
	}{
		{name: "vigil", typeflag: tar.TypeReg, body: []byte("MONOLITH")},
	})
	wrongSum := sha256.Sum256(wrongBinTar)
	wrongSHA := hex.EncodeToString(wrongSum[:])

	checksums := fmt.Sprintf("%s  vigil-cli-darwin-arm64.tar.gz\n%s  vigil-cli-windows-amd64.zip\n%s  vigil-cli-linux-amd64.tar.gz\n",
		cliSHA, cliWinSHA, wrongSHA)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Dreamer0iQ/vigil/releases/download/v0.5.4/vigil-cli-darwin-arm64.tar.gz":
			_, _ = w.Write(cliTar)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.4/vigil-cli-windows-amd64.zip":
			_, _ = w.Write(cliWinZip)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.4/vigil-cli-linux-amd64.tar.gz":
			_, _ = w.Write(wrongBinTar)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.4/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. DownloadOptions.BinaryName = "vigil-cli" on darwin/arm64 fetches vigil-cli-darwin-arm64.tar.gz.
	cli := NewClient()
	cli.BaseURL = srv.URL
	cli.AllowTestURL = true
	cli.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }

	res, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
		Tag: "v0.5.4", BinaryName: BinaryNameCLI, GOOS: "darwin", GOARCH: "arm64",
	})
	if err != nil {
		t.Fatalf("DownloadAndExtract vigil-cli darwin: %v", err)
	}
	defer func() { _ = os.RemoveAll(res.TempDir) }()
	if res.AssetName != "vigil-cli-darwin-arm64.tar.gz" || filepath.Base(res.BinaryPath) != "vigil-cli" {
		t.Fatalf("unexpected darwin result: %+v", res)
	}

	// 2. Client.BinaryName = "vigil-cli" on windows/amd64 fetches vigil-cli-windows-amd64.zip and extracts vigil-cli.exe.
	cliWin := NewClient()
	cliWin.BaseURL = srv.URL
	cliWin.AllowTestURL = true
	cliWin.BinaryName = BinaryNameCLI
	cliWin.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }

	resWin, err := cliWin.DownloadAndExtract(context.Background(), DownloadOptions{
		Tag: "v0.5.4", GOOS: "windows", GOARCH: "amd64",
	})
	if err != nil {
		t.Fatalf("DownloadAndExtract vigil-cli windows: %v", err)
	}
	defer func() { _ = os.RemoveAll(resWin.TempDir) }()
	if resWin.AssetName != "vigil-cli-windows-amd64.zip" || filepath.Base(resWin.BinaryPath) != "vigil-cli.exe" {
		t.Fatalf("unexpected windows result: %+v", resWin)
	}

	// 3. Mismatched binary inside archive (vigil instead of vigil-cli) fails extraction.
	if _, err := cli.DownloadAndExtract(context.Background(), DownloadOptions{
		Tag: "v0.5.4", BinaryName: BinaryNameCLI, GOOS: "linux", GOARCH: "amd64",
	}); err == nil {
		t.Fatal("expected archive lacking vigil-cli executable to be rejected")
	}

	// 4. VerifyBinaryVersionSelfCheck enforces both binary name and tag.
	dir := t.TempDir()
	cliScript := filepath.Join(dir, "vigil-cli")
	_ = os.WriteFile(cliScript, []byte("#!/bin/sh\necho '◎ vigil-cli v0.5.4 (abc, 2026-12-30)'\n"), 0o755)
	if err := VerifyBinaryVersionSelfCheck(BinaryNameCLI, "v0.5.4")(cliScript); err != nil {
		t.Fatalf("expected matching binary+tag self-check to pass: %v", err)
	}
	if err := VerifyBinaryVersionSelfCheck(DefaultBinaryName, "v0.5.4")(cliScript); err == nil {
		t.Fatal("expected mismatched binary self-check (vigil vs vigil-cli) to fail")
	}
}

func TestDefaultUpdaterLookPathHardening(t *testing.T) {
	// Rejects non-allowlisted or shell binaries before searching PATH.
	for _, bad := range []string{"", "sh", "curl", "/tmp/cosign", "bash"} {
		if _, err := defaultUpdaterLookPath(bad); err == nil {
			t.Fatalf("expected defaultUpdaterLookPath(%q) error", bad)
		}
	}

	// Poisoned temp directory ahead of PATH MUST NOT hijack cosign resolution.
	evilDir := t.TempDir()
	fakeCosign := filepath.Join(evilDir, "cosign")
	if err := os.WriteFile(fakeCosign, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evilDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if p, err := defaultUpdaterLookPath("cosign"); err == nil && filepath.Dir(p) == evilDir {
		t.Fatalf("SECURITY REGRESSION: defaultUpdaterLookPath resolved poisoned temp cosign at %q", p)
	}
}
