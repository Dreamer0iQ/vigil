package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = origStdout
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatalf("read captured stdout: %v", readErr)
	}
	return string(out), runErr
}

func TestCrossPlatformVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		out, err := captureStdout(t, func() error { return run(args) })
		if err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out, "vigil ") {
			t.Fatalf("run(%v) output = %q, want substring %q", args, out, "vigil ")
		}
	}

	for _, args := range [][]string{{}, {"help"}, {"-h"}, {"--help"}} {
		out, err := captureStdout(t, func() error { return run(args) })
		if err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out, "Usage:") {
			t.Fatalf("run(%v) output = %q, want substring %q", args, out, "Usage:")
		}
	}
}

func TestHasLocalConfig(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("role: solo\n"), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	if hasLocalConfig("") {
		t.Fatal("hasLocalConfig(\"\") = true, want false")
	}
	if hasLocalConfig(filepath.Join(tmp, "missing.yaml")) {
		t.Fatal("hasLocalConfig(missing) = true, want false")
	}
	if hasLocalConfig(tmp) {
		t.Fatal("hasLocalConfig(directory) = true, want false")
	}

	got := hasLocalConfig(cfgFile)
	want := runtime.GOOS == "linux"
	if got != want {
		t.Fatalf("hasLocalConfig(%q) = %v on %s, want %v", cfgFile, got, runtime.GOOS, want)
	}
}

func TestResolveConfigPathExplicit(t *testing.T) {
	want := filepath.Join(t.TempDir(), "custom.yaml")
	if got := resolveConfigPath(want); got != want {
		t.Fatalf("resolveConfigPath(%q) = %q, want %q", want, got, want)
	}
}

func TestNonLinuxDaemonGuard(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux daemon guard applies only when GOOS != linux")
	}
	for _, args := range [][]string{{"start"}, {"setup"}, {"migrate"}, {"doctor"}, {"token"}, {"healthcheck"}} {
		err := run(args)
		if err == nil {
			t.Fatalf("run(%v) expected Linux-only error on %s, got nil", args, runtime.GOOS)
		}
		if !strings.Contains(err.Error(), "Linux hosts only") {
			t.Fatalf("run(%v) error = %q, want Linux hosts only hint", args, err.Error())
		}
	}
}
