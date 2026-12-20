package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
