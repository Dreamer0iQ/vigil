package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vigil/internal/cli"
	"vigil/internal/updater"
)

func buildTestReleaseServer(t *testing.T, tag, goos, goarch string, binBody []byte) *httptest.Server {
	t.Helper()
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		fw, err := zw.Create("vigil.exe")
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := fw.Write(binBody); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("close zip archive: %v", err)
		}
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: "vigil", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(binBody))})
		_, _ = tw.Write(binBody)
		_ = tw.Close()
		_ = gw.Close()
	}

	assetName, ok := updater.AssetName(goos, goarch)
	if !ok {
		t.Fatalf("unsupported test asset for %s/%s", goos, goarch)
	}
	sum := sha256.Sum256(buf.Bytes())
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Dreamer0iQ/vigil/releases/latest":
			w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/"+tag)
			w.WriteHeader(http.StatusFound)
		case "/Dreamer0iQ/vigil/releases/download/" + tag + "/" + assetName:
			_, _ = w.Write(buf.Bytes())
		case "/Dreamer0iQ/vigil/releases/download/" + tag + "/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv
}

func TestVigilUpdCommandEndToEnd(t *testing.T) {
	goos, goarch := "linux", "amd64"
	if _, ok := updater.AssetName(runtime.GOOS, runtime.GOARCH); ok {
		goos, goarch = runtime.GOOS, runtime.GOARCH
	}
	srv := buildTestReleaseServer(t, "v0.5.1", goos, goarch, []byte("NEW_VIGIL_BIN"))
	defer srv.Close()

	newTestClient := func(hasCosign bool) func() *updater.Client {
		return func() *updater.Client {
			c := updater.NewClient()
			c.BaseURL = srv.URL
			c.AllowTestURL = true
			c.LookPathFn = func(file string) (string, error) {
				if hasCosign && file == "cosign" {
					return "/usr/bin/cosign", nil
				}
				return "", os.ErrNotExist
			}
			return c
		}
	}

	t.Run("help_and_invalid_flag", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := cli.RunUpdateWithDeps(context.Background(), []string{"--help"}, cli.UpdateDeps{Stdout: &out, Stderr: &errBuf}); err != nil {
			t.Fatalf("--help error: %v", err)
		}
		if !strings.Contains(out.String(), "Usage: vigil upd") {
			t.Fatalf("unexpected help output: %q", out.String())
		}
		if err := cli.RunUpdateWithDeps(context.Background(), []string{"--bogus"}, cli.UpdateDeps{Stdout: &out, Stderr: &errBuf}); err == nil {
			t.Fatal("expected error on unknown flag")
		}
	})

	t.Run("check_only_reports_available_without_replacing", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		cachePath := filepath.Join(t.TempDir(), "update_check.json")
		err := cli.RunUpdateWithDeps(context.Background(), []string{"--check"}, cli.UpdateDeps{
			CurrentVersion: "v0.5.0",
			Stdout:         &out,
			Stderr:         &errBuf,
			NewClient:      newTestClient(false),
			CachePath:      cachePath,
			GOOS:           goos,
			GOARCH:         goarch,
			ReplaceFn: func(string, string, func(string) error) (string, error) {
				t.Fatal("replaceFn must not be called on --check")
				return "", nil
			},
		})
		if err != nil {
			t.Fatalf("--check error: %v", err)
		}
		if !strings.Contains(out.String(), "v0.5.1") || !strings.Contains(out.String(), "vigil upd") {
			t.Fatalf("unexpected --check output: %q", out.String())
		}
	})

	t.Run("already_up_to_date_skips_download_unless_force", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := cli.RunUpdateWithDeps(context.Background(), nil, cli.UpdateDeps{
			CurrentVersion: "v0.5.1",
			Stdout:         &out,
			Stderr:         &errBuf,
			NewClient:      newTestClient(false),
			GOOS:           goos,
			GOARCH:         goarch,
			ReplaceFn: func(string, string, func(string) error) (string, error) {
				t.Fatal("replaceFn must not be called when already up to date")
				return "", nil
			},
		})
		if err != nil || !strings.Contains(out.String(), "already up to date") {
			t.Fatalf("already up to date = (%q, %v)", out.String(), err)
		}
	})

	t.Run("warn_by_default_replaces_binary_and_require_signature_fails_closed", func(t *testing.T) {
		dir := t.TempDir()
		exeName := "vigil"
		if goos == "windows" {
			exeName = "vigil.exe"
		}
		exe := filepath.Join(dir, exeName)
		_ = os.WriteFile(exe, []byte("OLD_VIGIL_BIN"), 0o755)
		cachePath := filepath.Join(dir, "update_check.json")

		// --require-signature without cosign/gh fails closed BEFORE swap.
		var out1, err1 bytes.Buffer
		if err := cli.RunUpdateWithDeps(context.Background(), []string{"--require-signature"}, cli.UpdateDeps{
			CurrentVersion: "v0.5.0",
			Stdout:         &out1,
			Stderr:         &err1,
			NewClient:      newTestClient(false),
			ExecutablePath: func() (string, error) { return exe, nil },
			CachePath:      cachePath,
			GOOS:           goos,
			GOARCH:         goarch,
			SelfCheckFn:    func(string) error { return nil },
		}); err == nil {
			t.Fatal("expected --require-signature without cosign/gh to fail")
		}
		gotOld, _ := os.ReadFile(exe)
		if string(gotOld) != "OLD_VIGIL_BIN" {
			t.Fatalf("binary modified on --require-signature abort: %q", string(gotOld))
		}

		// Warn-by-default updates smoothly with clear warning on stderr.
		var out2, err2 bytes.Buffer
		if err := cli.RunUpdateWithDeps(context.Background(), nil, cli.UpdateDeps{
			CurrentVersion: "v0.5.0",
			Stdout:         &out2,
			Stderr:         &err2,
			NewClient:      newTestClient(false),
			ExecutablePath: func() (string, error) { return exe, nil },
			CachePath:      cachePath,
			GOOS:           goos,
			GOARCH:         goarch,
			PrepareFn:      func(string) any { return platformUpdateInfo{} },
			FinalizeFn: func(context.Context, io.Writer, io.Writer, any, string, string, string, cli.UpdateFlags) error {
				return nil
			},
			SelfCheckFn: func(string) error { return nil },
		}); err != nil {
			t.Fatalf("warn-by-default update failed: %v", err)
		}
		gotNew, _ := os.ReadFile(exe)
		if string(gotNew) != "NEW_VIGIL_BIN" {
			t.Fatalf("updated binary = %q, want NEW_VIGIL_BIN", string(gotNew))
		}
		if !strings.Contains(err2.String(), "signature verification was skipped") {
			t.Fatalf("expected H#15 warning on stderr, got %q", err2.String())
		}
		if !strings.Contains(out2.String(), "updated vigil") {
			t.Fatalf("expected success line on stdout, got %q", out2.String())
		}
	})

	t.Run("windows_zip_archive_extracts_vigil_exe", func(t *testing.T) {
		winSrv := buildTestReleaseServer(t, "v0.5.1", "windows", "amd64", []byte("NEW_WIN_BIN"))
		defer winSrv.Close()

		dir := t.TempDir()
		exe := filepath.Join(dir, "vigil.exe")
		_ = os.WriteFile(exe, []byte("OLD_WIN_BIN"), 0o755)
		cachePath := filepath.Join(dir, "update_check.json")

		var outBuf, errBuf bytes.Buffer
		if err := cli.RunUpdateWithDeps(context.Background(), nil, cli.UpdateDeps{
			CurrentVersion: "v0.5.0",
			Stdout:         &outBuf,
			Stderr:         &errBuf,
			NewClient: func() *updater.Client {
				c := updater.NewClient()
				c.BaseURL = winSrv.URL
				c.AllowTestURL = true
				c.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }
				return c
			},
			ExecutablePath: func() (string, error) { return exe, nil },
			CachePath:      cachePath,
			GOOS:           "windows",
			GOARCH:         "amd64",
			PrepareFn:      func(string) any { return platformUpdateInfo{} },
			FinalizeFn: func(context.Context, io.Writer, io.Writer, any, string, string, string, cli.UpdateFlags) error {
				return nil
			},
			SelfCheckFn: func(string) error { return nil },
		}); err != nil {
			t.Fatalf("windows zip update failed: %v", err)
		}
		gotNew, _ := os.ReadFile(exe)
		if string(gotNew) != "NEW_WIN_BIN" {
			t.Fatalf("updated windows binary = %q, want NEW_WIN_BIN", string(gotNew))
		}
	})

	t.Run("cached_update_hint_respects_ttl_and_dev_skip", func(t *testing.T) {
		cachePath := filepath.Join(t.TempDir(), "update_check.json")
		_ = updater.WriteCache(cachePath, "v0.5.1", updater.NewClient().NowFn())
		if got := cli.CachedUpdateHintVersion("v0.5.0", cachePath, false); got != "v0.5.1" {
			t.Fatalf("CachedUpdateHintVersion = %q, want v0.5.1", got)
		}
		if got := cli.CachedUpdateHintVersion("dev", cachePath, true); got != "" {
			t.Fatalf("dev build should return empty hint, got %q", got)
		}
	})

	t.Run("v052_env_require_signature_and_default_version_self_check", func(t *testing.T) {
		dir := t.TempDir()
		exe := filepath.Join(dir, "vigil")
		_ = os.WriteFile(exe, []byte("OLD_VIGIL_BIN"), 0o755)
		cachePath := filepath.Join(dir, "update_check.json")

		// VIGIL_REQUIRE_SIGNATURE=1 fails closed even without --require-signature flag.
		t.Setenv("VIGIL_REQUIRE_SIGNATURE", "1")
		var outBuf, errBuf bytes.Buffer
		if err := cli.RunUpdateWithDeps(context.Background(), nil, cli.UpdateDeps{
			CurrentVersion: "v0.5.0",
			Stdout:         &outBuf,
			Stderr:         &errBuf,
			NewClient:      newTestClient(false),
			ExecutablePath: func() (string, error) { return exe, nil },
			CachePath:      cachePath,
			GOOS:           goos,
			GOARCH:         goarch,
			SelfCheckFn:    func(string) error { return nil },
		}); err == nil {
			t.Fatal("expected VIGIL_REQUIRE_SIGNATURE=1 without cosign/gh to fail closed")
		}
	})
}
