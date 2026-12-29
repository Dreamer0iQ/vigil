package main

import (
	"io"
	"os"
	"strings"
	"testing"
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
}

func TestCLIExtractGlobalFlags(t *testing.T) {
	hub, lvl, format, rest, err := extractGlobalFlags([]string{"-H", "prod-hub", "--log-level", "debug", "--log-format", "json", "status", "--json"})
	if err != nil {
		t.Fatalf("extractGlobalFlags: %v", err)
	}
	if hub != "prod-hub" || lvl != "debug" || format != "json" || len(rest) != 2 || rest[0] != "status" || rest[1] != "--json" {
		t.Fatalf("unexpected parse: hub=%q lvl=%q format=%q rest=%v", hub, lvl, format, rest)
	}

	// Ensure ask preserves positional prompt tokens verbatim.
	_, _, _, askRest, err := extractGlobalFlags([]string{"ask", "--node", "edge-1", "why", "is", "--hub", "mentioned"})
	if err != nil {
		t.Fatalf("ask extractGlobalFlags: %v", err)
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
