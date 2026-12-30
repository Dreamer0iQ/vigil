package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"vigil/internal/cli"
)

func captureCLIStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatalf("read stdout: %v", readErr)
	}
	return string(out), runErr
}

func TestCLIVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		out, err := captureCLIStdout(t, func() error { return run(args) })
		if err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out, "vigil-cli ") {
			t.Fatalf("run(%v) output = %q, want vigil-cli version", args, out)
		}
	}

	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		out, err := captureCLIStdout(t, func() error { return run(args) })
		if err != nil {
			t.Fatalf("run(%v) error: %v", args, err)
		}
		if !strings.Contains(out, "Usage:") || !strings.Contains(out, "vigil-cli") {
			t.Fatalf("run(%v) output missing usage: %q", args, out)
		}
	}

	updHelp, err := captureCLIStdout(t, func() error { return run([]string{"upd", "--help"}) })
	if err != nil {
		t.Fatalf("run(upd --help) error: %v", err)
	}
	if !strings.Contains(updHelp, "Usage: vigil-cli upd") || !strings.Contains(updHelp, "prebuilt vigil-cli releases") {
		t.Fatalf("upd --help did not target vigil-cli: %q", updHelp)
	}
	if app := cliApp(); app.Meta.EffectiveBinaryName() != "vigil-cli" {
		t.Fatalf("EffectiveBinaryName = %q, want vigil-cli", app.Meta.EffectiveBinaryName())
	}
}

func TestCLIExtractGlobalFlags(t *testing.T) {
	gf, rest, err := cli.ExtractGlobalFlags([]string{"-H", "prod-hub", "--log-level", "debug", "--log-format", "json", "status", "--json"}, false)
	if err != nil {
		t.Fatalf("ExtractGlobalFlags: %v", err)
	}
	if gf.Hub != "prod-hub" || gf.LogLevel != "debug" || gf.LogFormat != "json" || len(rest) != 2 || rest[0] != "status" || rest[1] != "--json" {
		t.Fatalf("unexpected parse: gf=%+v rest=%v", gf, rest)
	}

	// Ensure ask preserves positional prompt tokens verbatim.
	_, askRest, err := cli.ExtractGlobalFlags([]string{"ask", "--node", "edge-1", "why", "is", "--hub", "mentioned"}, false)
	if err != nil {
		t.Fatalf("ask ExtractGlobalFlags: %v", err)
	}
	if len(askRest) != 7 || askRest[5] != "--hub" {
		t.Fatalf("ask prompt mutated: %v", askRest)
	}
}

func TestCLIUnknownCommandFails(t *testing.T) {
	if err := run([]string{"start"}); err == nil {
		t.Fatal("expected daemon-only 'start' command to be rejected by vigil-cli")
	}
}
