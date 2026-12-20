package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vigil/internal/core"
)

func TestRenderSystemdUnitRoleMemoryMax(t *testing.T) {
	cases := []struct {
		name    string
		role    core.Role
		wantMem string
	}{
		{name: "solo", role: core.RoleSolo, wantMem: "MemoryMax=512M\n"},
		{name: "hub", role: core.RoleHub, wantMem: "MemoryMax=512M\n"},
		{name: "node", role: core.RoleNode, wantMem: "MemoryMax=192M\n"},
		{name: "default_empty", role: "", wantMem: "MemoryMax=512M\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", tc.role)
			if !strings.Contains(unit, tc.wantMem) {
				t.Fatalf("role %q: expected %q in systemd unit:\n%s", tc.role, tc.wantMem, unit)
			}
			if strings.Contains(unit, "MemoryMax=128M") {
				t.Fatalf("role %q: unexpected legacy MemoryMax=128M:\n%s", tc.role, unit)
			}
			if !strings.Contains(unit, "PrivateTmp=false\n") {
				t.Fatalf("role %q: expected PrivateTmp=false:\n%s", tc.role, unit)
			}
		})
	}
}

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

func TestSubcommandHelpExitsZero(t *testing.T) {
	tmpDir := t.TempDir()
	missingCfg := filepath.Join(tmpDir, "must-not-be-created.yaml")

	cases := []struct {
		name      string
		args      []string
		wantUsage string
	}{
		{name: "status_long", args: []string{"-c", missingCfg, "status", "--help"}, wantUsage: "Usage: vigil status"},
		{name: "status_short", args: []string{"-c", missingCfg, "status", "-h"}, wantUsage: "Usage: vigil status"},
		{name: "migrate_long", args: []string{"-c", missingCfg, "migrate", "--help"}, wantUsage: "Usage: vigil migrate"},
		{name: "migrate_short", args: []string{"-c", missingCfg, "migrate", "-h"}, wantUsage: "Usage: vigil migrate"},
		{name: "healthcheck_long", args: []string{"-c", missingCfg, "healthcheck", "--help"}, wantUsage: "Usage: vigil healthcheck"},
		{name: "healthcheck_short", args: []string{"-c", missingCfg, "healthcheck", "-h"}, wantUsage: "Usage: vigil healthcheck"},
		{name: "nodes_long", args: []string{"-c", missingCfg, "nodes", "--help"}, wantUsage: "Usage: vigil nodes"},
		{name: "nodes_short", args: []string{"-c", missingCfg, "nodes", "-h"}, wantUsage: "Usage: vigil nodes"},
		{name: "nodes_repin_long", args: []string{"-c", missingCfg, "nodes", "re-pin", "--help"}, wantUsage: "Usage: vigil nodes re-pin"},
		{name: "nodes_repin_short", args: []string{"-c", missingCfg, "nodes", "re-pin", "-h"}, wantUsage: "Usage: vigil nodes re-pin"},
		{name: "nodes_setcloud_long", args: []string{"-c", missingCfg, "nodes", "set-cloud", "--help"}, wantUsage: "Usage: vigil nodes set-cloud"},
		{name: "nodes_setcloud_short", args: []string{"-c", missingCfg, "nodes", "set-cloud", "-h"}, wantUsage: "Usage: vigil nodes set-cloud"},
		{name: "setup_long", args: []string{"-c", missingCfg, "setup", "--help"}, wantUsage: "Usage: vigil setup"},
		{name: "setup_short", args: []string{"-c", missingCfg, "setup", "-h"}, wantUsage: "Usage: vigil setup"},
		{name: "work_long", args: []string{"-c", missingCfg, "work", "--help"}, wantUsage: "Usage: vigil work"},
		{name: "undo_long", args: []string{"-c", missingCfg, "undo", "--help"}, wantUsage: "Usage: vigil undo"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := captureStdout(t, func() error {
				return run(tc.args)
			})
			if err != nil {
				t.Fatalf("run(%v) returned error: %v (output=%q)", tc.args, err, out)
			}
			if !strings.Contains(out, tc.wantUsage) {
				t.Fatalf("run(%v) output = %q, want substring %q", tc.args, out, tc.wantUsage)
			}
			if _, statErr := os.Stat(missingCfg); statErr == nil {
				t.Fatalf("run(%v) unexpectedly created config file %s", tc.args, missingCfg)
			}
		})
	}

	// Unknown flags must still fail non-zero.
	for _, badArgs := range [][]string{
		{"-c", missingCfg, "status", "--bogus"},
		{"-c", missingCfg, "migrate", "--bogus"},
		{"-c", missingCfg, "healthcheck", "--bogus"},
		{"-c", missingCfg, "nodes", "re-pin", "--bogus"},
		{"-c", missingCfg, "nodes", "set-cloud", "--bogus"},
		{"-c", missingCfg, "setup", "--bogus"},
	} {
		if _, err := captureStdout(t, func() error { return run(badArgs) }); err == nil {
			t.Fatalf("run(%v) expected error for unknown flag, got nil", badArgs)
		}
	}
}
