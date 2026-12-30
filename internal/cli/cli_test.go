package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/updater"
)

func TestMetadataDefaultsAndVersionLine(t *testing.T) {
	def := Metadata{}
	if def.EffectiveAppName() != "vigil" || def.EffectiveBinaryName() != "vigil" {
		t.Fatalf("unexpected defaults: app=%q bin=%q", def.EffectiveAppName(), def.EffectiveBinaryName())
	}
	if line := def.FormatVersionLine(); !strings.Contains(line, "◎ vigil dev (none, unknown)") {
		t.Fatalf("unexpected default version line: %q", line)
	}

	cliMeta := Metadata{
		AppName:    "vigil-cli",
		BinaryName: "vigil-cli",
		Version:    "v0.5.4",
		Commit:     "abc1234",
		BuildDate:  "2026-12-30T00:00:00Z",
	}
	if line := cliMeta.FormatVersionLine(); line != "◎ vigil-cli v0.5.4 (abc1234, 2026-12-30T00:00:00Z)" {
		t.Fatalf("unexpected vigil-cli version line: %q", line)
	}
}

func TestVigilCLIUpdateTargetsVigilCLIBinaryAndSelfCheck(t *testing.T) {
	makeArchive := func(goos string, body []byte) []byte {
		var buf bytes.Buffer
		if goos == "windows" {
			zw := zip.NewWriter(&buf)
			fw, err := zw.Create("vigil-cli.exe")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(body); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			gw := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gw)
			_ = tw.WriteHeader(&tar.Header{Name: "vigil-cli", Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))})
			_, _ = tw.Write(body)
			_ = tw.Close()
			_ = gw.Close()
		}
		return buf.Bytes()
	}

	unixBin := []byte("#!/bin/sh\necho '◎ vigil-cli v0.5.5 (deadbeef, 2026-12-30)'\n")
	winBin := []byte("WIN_CLI_EXE")
	darwinTar := makeArchive("darwin", unixBin)
	winZip := makeArchive("windows", winBin)

	darwinSum := sha256.Sum256(darwinTar)
	winSum := sha256.Sum256(winZip)
	checksums := fmt.Sprintf("%s  vigil-cli-darwin-arm64.tar.gz\n%s  vigil-cli-windows-amd64.zip\n",
		hex.EncodeToString(darwinSum[:]), hex.EncodeToString(winSum[:]))

	var requestedAssets []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Dreamer0iQ/vigil/releases/latest":
			w.Header().Set("Location", srv.URL+"/Dreamer0iQ/vigil/releases/tag/v0.5.5")
			w.WriteHeader(http.StatusFound)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.5/vigil-cli-darwin-arm64.tar.gz":
			requestedAssets = append(requestedAssets, r.URL.Path)
			_, _ = w.Write(darwinTar)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.5/vigil-cli-windows-amd64.zip":
			requestedAssets = append(requestedAssets, r.URL.Path)
			_, _ = w.Write(winZip)
		case "/Dreamer0iQ/vigil/releases/download/v0.5.5/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	newClient := func() *updater.Client {
		c := updater.NewClient()
		c.BaseURL = srv.URL
		c.AllowTestURL = true
		c.LookPathFn = func(string) (string, error) { return "", os.ErrNotExist }
		return c
	}

	dir := t.TempDir()
	exe := filepath.Join(dir, "vigil-cli")
	_ = os.WriteFile(exe, []byte("OLD_CLI"), 0o755)
	cachePath := filepath.Join(dir, "update_check.json")

	var outBuf, errBuf bytes.Buffer
	err := RunUpdateWithDeps(context.Background(), nil, UpdateDeps{
		AppName:        "vigil-cli",
		BinaryName:     updater.BinaryNameCLI,
		CurrentVersion: "v0.5.4",
		Stdout:         &outBuf,
		Stderr:         &errBuf,
		NewClient:      newClient,
		ExecutablePath: func() (string, error) { return exe, nil },
		CachePath:      cachePath,
		GOOS:           "darwin",
		GOARCH:         "arm64",
	})
	if err != nil {
		t.Fatalf("RunUpdateWithDeps vigil-cli darwin failed: %v", err)
	}
	gotBin, _ := os.ReadFile(exe)
	if !bytes.Equal(gotBin, unixBin) {
		t.Fatalf("expected updated vigil-cli binary, got %q", string(gotBin))
	}
	if !strings.Contains(outBuf.String(), "updated vigil-cli v0.5.4") {
		t.Fatalf("expected vigil-cli update message, got %q", outBuf.String())
	}

	// Verify Windows vigil-cli zip extraction too.
	winExe := filepath.Join(dir, "vigil-cli.exe")
	_ = os.WriteFile(winExe, []byte("OLD_WIN_CLI"), 0o755)
	outBuf.Reset()
	errBuf.Reset()
	err = RunUpdateWithDeps(context.Background(), nil, UpdateDeps{
		AppName:        "vigil-cli",
		BinaryName:     updater.BinaryNameCLI,
		CurrentVersion: "v0.5.4",
		Stdout:         &outBuf,
		Stderr:         &errBuf,
		NewClient:      newClient,
		ExecutablePath: func() (string, error) { return winExe, nil },
		CachePath:      cachePath,
		GOOS:           "windows",
		GOARCH:         "amd64",
		SelfCheckFn:    func(string) error { return nil },
	})
	if err != nil {
		t.Fatalf("RunUpdateWithDeps vigil-cli windows failed: %v", err)
	}
	gotWin, _ := os.ReadFile(winExe)
	if !bytes.Equal(gotWin, winBin) {
		t.Fatalf("expected updated vigil-cli.exe binary, got %q", string(gotWin))
	}
	if len(requestedAssets) != 2 ||
		!strings.HasSuffix(requestedAssets[0], "/vigil-cli-darwin-arm64.tar.gz") ||
		!strings.HasSuffix(requestedAssets[1], "/vigil-cli-windows-amd64.zip") {
		t.Fatalf("unexpected requested assets: %v", requestedAssets)
	}
}

func TestStylerAppHeaderAndShouldUseRemote(t *testing.T) {
	var buf bytes.Buffer
	st := NewStylerForApp(&buf, "vigil-cli")
	st.Header(&buf, "remote control")
	if !strings.Contains(buf.String(), "◎ vigil-cli  remote control") {
		t.Fatalf("unexpected app header: %q", buf.String())
	}

	if !ShouldUseRemote("prod", "", "", nil) {
		t.Fatal("expected explicit hubFlag to force remote routing")
	}
	if ShouldUseRemote("", "/etc/vigil/config.yaml", "/etc/vigil/config.yaml", nil) {
		t.Fatal("expected explicit cfgFlag to select local routing")
	}
}
