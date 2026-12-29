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

func TestNoArgsSubcommandsHelpAndUnknownFlagGuard(t *testing.T) {
	tmpDir := t.TempDir()
	missingCfg := filepath.Join(tmpDir, "must-not-be-created.yaml")

	subcommands := []string{"start", "scan", "hunt", "vulns", "doctor"}

	for _, sub := range subcommands {
		for _, helpFlag := range []string{"--help", "-h"} {
			t.Run(sub+"_"+strings.TrimLeft(helpFlag, "-"), func(t *testing.T) {
				args := []string{"-c", missingCfg, sub, helpFlag}
				out, err := captureStdout(t, func() error {
					return run(args)
				})
				if err != nil {
					t.Fatalf("run(%v) returned error: %v (output=%q)", args, err, out)
				}
				wantUsage := "Usage: vigil " + sub
				if !strings.Contains(out, wantUsage) {
					t.Fatalf("run(%v) output = %q, want substring %q", args, out, wantUsage)
				}
				if _, statErr := os.Stat(missingCfg); statErr == nil {
					t.Fatalf("run(%v) unexpectedly created config file %s", args, missingCfg)
				}
			})
		}

		for _, badArg := range []string{"--bogus", "unexpected-extra-arg"} {
			t.Run(sub+"_reject_"+badArg, func(t *testing.T) {
				args := []string{"-c", missingCfg, sub, badArg}
				out, err := captureStdout(t, func() error {
					return run(args)
				})
				if err == nil {
					t.Fatalf("run(%v) expected error for %q, got nil (output=%q)", args, badArg, out)
				}
				if !strings.Contains(err.Error(), badArg) {
					t.Fatalf("run(%v) error = %q, want mention of %q", args, err.Error(), badArg)
				}
			})
		}
	}
}

func TestV052ParseAutonomyArgs(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    string
		wantErr bool
		helped  bool
	}{
		{args: nil, want: "status"},
		{args: []string{"status"}, want: "status"},
		{args: []string{"on"}, want: "on"},
		{args: []string{"enable"}, want: "on"},
		{args: []string{"OFF"}, want: "off"},
		{args: []string{"disable"}, want: "off"},
		{args: []string{"--help"}, helped: true},
		{args: []string{"bogus"}, wantErr: true},
		{args: []string{"on", "extra"}, wantErr: true},
	} {
		got, helped, err := parseAutonomyArgs(tc.args)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseAutonomyArgs(%v) err=%v wantErr=%v", tc.args, err, tc.wantErr)
			continue
		}
		if helped != tc.helped || got != tc.want {
			t.Errorf("parseAutonomyArgs(%v) = (%q, %v), want (%q, %v)", tc.args, got, helped, tc.want, tc.helped)
		}
	}
}

func TestV052ParseAIModeArgs(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		want    string
		wantErr bool
		helped  bool
	}{
		{args: nil, want: "status"},
		{args: []string{"status"}, want: "status"},
		{args: []string{"ECO"}, want: "eco"},
		{args: []string{"balanced"}, want: "balanced"},
		{args: []string{"Deep"}, want: "deep"},
		{args: []string{"--help"}, helped: true},
		{args: []string{"turbo"}, wantErr: true},
		{args: []string{"eco", "extra"}, wantErr: true},
	} {
		got, helped, err := parseAIModeArgs(tc.args)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseAIModeArgs(%v) err=%v wantErr=%v", tc.args, err, tc.wantErr)
			continue
		}
		if helped != tc.helped || got != tc.want {
			t.Errorf("parseAIModeArgs(%v) = (%q, %v), want (%q, %v)", tc.args, got, helped, tc.want, tc.helped)
		}
	}
}
