//go:build linux

package main

import (
	"runtime/debug"
	"strings"
	"testing"

	"vigil/internal/core"
)

func TestApplyRoleMemoryLimitAndSystemdGoMemLimit(t *testing.T) {
	prev := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prev)

	// Unset GOMEMLIMIT: role-aware defaults apply.
	t.Setenv("GOMEMLIMIT", "")
	if lim, ok := applyRoleMemoryLimit(core.RoleNode); !ok || lim != defaultNodeGoMemLimitBytes {
		t.Fatalf("node limit = (%d, %v), want (%d, true)", lim, ok, defaultNodeGoMemLimitBytes)
	}
	if got := debug.SetMemoryLimit(-1); got != defaultNodeGoMemLimitBytes {
		t.Fatalf("runtime memory limit for node = %d, want %d", got, defaultNodeGoMemLimitBytes)
	}

	if lim, ok := applyRoleMemoryLimit(core.RoleHub); !ok || lim != defaultHubGoMemLimitBytes {
		t.Fatalf("hub limit = (%d, %v), want (%d, true)", lim, ok, defaultHubGoMemLimitBytes)
	}
	if got := debug.SetMemoryLimit(-1); got != defaultHubGoMemLimitBytes {
		t.Fatalf("runtime memory limit for hub = %d, want %d", got, defaultHubGoMemLimitBytes)
	}

	// Explicit GOMEMLIMIT env takes precedence.
	t.Setenv("GOMEMLIMIT", "256MiB")
	if lim, ok := applyRoleMemoryLimit(core.RoleNode); ok || lim != 0 {
		t.Fatalf("expected GOMEMLIMIT env to skip override, got (%d, %v)", lim, ok)
	}

	// Systemd unit emits matching Environment=GOMEMLIMIT=...
	nodeUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleNode)
	if !strings.Contains(nodeUnit, "Environment=GOMEMLIMIT=128MiB\n") {
		t.Fatalf("node systemd unit missing Environment=GOMEMLIMIT=128MiB:\n%s", nodeUnit)
	}
	hubUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleHub)
	if !strings.Contains(hubUnit, "Environment=GOMEMLIMIT=384MiB\n") {
		t.Fatalf("hub systemd unit missing Environment=GOMEMLIMIT=384MiB:\n%s", hubUnit)
	}
	soloUnit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo)
	if !strings.Contains(soloUnit, "Environment=GOMEMLIMIT=384MiB\n") {
		t.Fatalf("solo systemd unit missing Environment=GOMEMLIMIT=384MiB:\n%s", soloUnit)
	}
}
