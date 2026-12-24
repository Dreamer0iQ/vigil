//go:build linux

package main

import (
	"strings"
	"testing"

	"vigil/internal/core"
)

func TestRenderSystemdUnitDisablesPrivateTmpForHostInspection(t *testing.T) {
	unit := renderSystemdUnit("/usr/local/bin/vigil", "/etc/vigil/config.yaml", core.RoleSolo)
	if !strings.Contains(unit, "PrivateTmp=false\n") {
		t.Fatalf("expected PrivateTmp=false on its own line in rendered systemd unit:\n%s", unit)
	}
	if strings.Contains(unit, "PrivateTmp=true") {
		t.Fatalf("rendered systemd unit must not set PrivateTmp=true:\n%s", unit)
	}
	if !strings.Contains(unit, "/tmp") || !strings.Contains(unit, "/var/tmp") {
		t.Fatalf("expected explanatory comment mentioning /tmp and /var/tmp in systemd unit:\n%s", unit)
	}
}
