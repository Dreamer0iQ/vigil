package policy

import (
	"context"
	"errors"
	"testing"

	"vigil/internal/config"
)

func TestV050Low9SystemdTemplateUnitInstancesProtected(t *testing.T) {
	// 1. Direct helper checks for vigil@*, sshd@*, and ssh@* (including mixed case and suffixes).
	vigilCases := []string{
		"vigil",
		"vigil.service",
		"vigil@prod",
		"vigil@prod.service",
		"VIGIL@node-01.service",
		"vigil@.service",
		"vigil@edge.socket",
		"vigil@edge.timer",
	}
	for _, unit := range vigilCases {
		if !isVigilService(unit) {
			t.Errorf("isVigilService(%q) = false, want true", unit)
		}
		if !isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = false, want true", unit)
		}
	}

	sshTemplateCases := []string{
		"sshd@1-10.0.0.1:22-10.0.0.2:54321.service",
		"sshd@inst",
		"SSHD@Conn1.service",
		"sshd@.service",
		"sshd@custom.socket",
		"ssh@1-192.0.2.1:22-198.51.100.2:41234.service",
		"ssh@inst",
		"SSH@Conn2.service",
		"ssh@.socket",
	}
	for _, unit := range sshTemplateCases {
		if !isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = false, want true", unit)
		}
		if isVigilService(unit) {
			t.Errorf("isVigilService(%q) = true, want false", unit)
		}
	}

	nonProtectedCases := []string{
		"vigil-exporter.service",
		"vigilant@1.service",
		"ssh-agent.service",
		"sshd-exporter.service",
		"nginx@worker1.service",
	}
	for _, unit := range nonProtectedCases {
		if isProtectedService(unit) {
			t.Errorf("isProtectedService(%q) = true, want false", unit)
		}
		if isVigilService(unit) {
			t.Errorf("isVigilService(%q) = true, want false", unit)
		}
	}

	// 2. End-to-end Guard.CheckAction("systemd_action", ...) rejects:
	//    - restart/stop/disable/mask on vigil@*
	//    - stop/disable/mask on sshd@* and ssh@*
	//    - alias resolution mapping a benign-looking unit name to a template instance.
	g := NewGuard(config.DefaultConfig())
	g.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		if unit == "alias-to-vigil.service" {
			return "vigil@prod.service", []string{"vigil@prod.service", "alias-to-vigil.service"}, nil
		}
		if unit == "alias-to-sshd.service" {
			return "sshd@1-10.0.0.1:22.service", []string{"sshd@1-10.0.0.1:22.service", "alias-to-sshd.service"}, nil
		}
		return unit, []string{unit}, nil
	})

	blockedActions := []struct {
		op   string
		unit string
	}{
		{"restart", "vigil@prod.service"},
		{"restart", "VIGIL@edge1.service"},
		{"stop", "vigil@prod.service"},
		{"disable", "vigil@prod.service"},
		{"mask", "vigil@prod.service"},
		{"restart", "alias-to-vigil.service"},
		{"stop", "alias-to-vigil.service"},
		{"stop", "sshd@1-10.0.0.1:22-10.0.0.2:50000.service"},
		{"disable", "SSHD@custom.service"},
		{"mask", "sshd@custom.socket"},
		{"stop", "ssh@1-10.0.0.1:22-10.0.0.2:50001.service"},
		{"disable", "SSH@custom.service"},
		{"stop", "alias-to-sshd.service"},
	}
	for _, tc := range blockedActions {
		err := g.CheckAction("systemd_action", tc.unit, map[string]any{"op": tc.op, "unit": tc.unit})
		if !errors.Is(err, ErrAntiLockout) {
			t.Errorf("CheckAction(systemd_action, op=%q, unit=%q) = %v, want ErrAntiLockout", tc.op, tc.unit, err)
		}
	}

	// Non-protected template instance remains allowed.
	if err := g.CheckAction("systemd_action", "nginx@worker1.service", map[string]any{"op": "restart", "unit": "nginx@worker1.service"}); err != nil {
		t.Errorf("expected non-protected template nginx@worker1.service restart allowed, got %v", err)
	}
}
