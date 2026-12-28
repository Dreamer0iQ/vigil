package tui

import (
	"testing"

	"vigil/internal/core"
)

func TestV052HumanizeIncidentTitleAndThreatHuntReadiness(t *testing.T) {
	if got := humanizeIncidentTitle(core.Incident{
		Source:   "intrusion",
		Title:    "MAYDAY: /etc/vigil accessed (/etc/vigil/config.yaml) by PID 187337 (python3)",
		Evidence: `{"access":"read","pid":187337}`,
	}); got != "Vigil config accessed by python3" {
		t.Fatalf("got %q, want %q", got, "Vigil config accessed by python3")
	}

	if got := humanizeIncidentTitle(core.Incident{
		Source:   "intrusion",
		Title:    "MAYDAY: /var/lib/vigil/keys accessed (/var/lib/vigil/keys/node.key) by PID 44 (cat)",
		Evidence: `{"access":"write"}`,
	}); got != "Private key modified by cat" {
		t.Fatalf("got %q, want %q", got, "Private key modified by cat")
	}

	if got := humanizeIncidentTitle(core.Incident{
		Source:  "threat_hunt",
		NodeID:  "hub-de-1",
		Title:   "Threat Hunt: hub-de-1",
		Verdict: core.VerdictMisconfig,
		Summary: "Issues are hygiene: 5 unmanaged listeners",
	}); got != "Host hardening findings (hub-de-1)" {
		t.Fatalf("got %q, want %q", got, "Host hardening findings (hub-de-1)")
	}

	if got := humanizeIncidentTitle(core.Incident{
		Source:  "threat_hunt",
		NodeID:  "hub-de-1",
		Title:   "Threat Hunt: hub-de-1",
		Verdict: core.VerdictMisconfig,
		Summary: "Docker socket permissions too broad.",
	}); got != "Security hygiene report (hub-de-1)" {
		t.Fatalf("got %q, want %q", got, "Security hygiene report (hub-de-1)")
	}

	emptyHunt := core.Incident{
		Source:            "threat_hunt",
		Status:            core.IncidentStatusOpen,
		CanResolve:        true,
		RecommendedAction: core.ActionResolve,
		PlannedActions:    nil,
	}
	if incidentIsResolvable(emptyHunt) {
		t.Fatal("expected threat_hunt with empty PlannedActions NOT to be marked resolvable")
	}

	actionableHunt := emptyHunt
	actionableHunt.PlannedActions = []core.PlannedAction{{Tool: "systemd_action", Op: "restart", Target: "nginx"}}
	if !incidentIsResolvable(actionableHunt) {
		t.Fatal("expected threat_hunt with validated PlannedActions to be resolvable")
	}
}
