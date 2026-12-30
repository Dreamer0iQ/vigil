package core

import (
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// DefaultActionUndoTTL is the standard 24-hour rollback window for reversible actions.
const DefaultActionUndoTTL = 24 * time.Hour

// ActionDescriptor exposes canonical metadata for a vigil action type so policy,
// journal, actions, routing, and web UI share one pure-stdlib source of truth
// without import cycles.
type ActionDescriptor struct {
	Name            string        `json:"name"`
	CanonicalName   string        `json:"canonical_name,omitempty"`
	Reversible      bool          `json:"reversible"`
	DefaultUndoTTL  time.Duration `json:"default_undo_ttl"`
	RequiresDeadman bool          `json:"requires_deadman"`
}

// canonicalActionDescriptors is the single source of truth for all vigil action
// types, aliases, reversibility, default undo TTLs, and Dead-Man's Switch
// requirements.
var canonicalActionDescriptors = []ActionDescriptor{
	// Firewall & network containment (reversible + Dead-Man's Switch).
	{Name: "firewall_action", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "firewall_block", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "firewall_close_port", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "block_ip", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "nft_ban", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "ban_ip", CanonicalName: "firewall_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},
	{Name: "crowdsec_ban", CanonicalName: "crowdsec_ban", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: true},

	// Systemd unit control (stop/disable are reversible; restart is not).
	{Name: "systemd_action", CanonicalName: "systemd_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "systemd_stop", CanonicalName: "systemd_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "systemd_disable", CanonicalName: "systemd_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "disable_service", CanonicalName: "systemd_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "systemd_restart", CanonicalName: "systemd_action", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Docker container control (stop/start/pause are reversible; restart is not).
	{Name: "docker_action", CanonicalName: "docker_action", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "docker_restart", CanonicalName: "docker_action", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Process containment.
	{Name: "process_freeze", CanonicalName: "process_freeze", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "freeze_process", CanonicalName: "process_freeze", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "kill_process", CanonicalName: "kill_process", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Package patching & disk hygiene (irreversible).
	{Name: "patch_package", CanonicalName: "patch_package", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "clean_cache", CanonicalName: "clean_cache", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Vulnerability & node administrative actions (irreversible).
	{Name: "vuln_quarantine", CanonicalName: "vuln_quarantine", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "vuln_restore", CanonicalName: "vuln_restore", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "node_repin", CanonicalName: "node_repin", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "node_unquarantine", CanonicalName: "node_unquarantine", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "node_set_cloud", CanonicalName: "node_set_cloud", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Cloud controls: firewall lock is reversible when provider supports unlock
	// (snapshots flag reversible=false/non_reversible=true when unlock is unsupported);
	// snap/power/suspend are irreversible.
	{Name: "cloud_firewall_lock", CanonicalName: "cloud_firewall_lock", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "autonomous_cloud_lock", CanonicalName: "cloud_firewall_lock", Reversible: true, DefaultUndoTTL: DefaultActionUndoTTL, RequiresDeadman: false},
	{Name: "cloud_snap_off", CanonicalName: "cloud_snap_off", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "cloud_snapshot", CanonicalName: "cloud_snapshot", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "cloud_power_off", CanonicalName: "cloud_power_off", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "cloud_suspend", CanonicalName: "cloud_suspend", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},

	// Policy & AI configuration audit records (not 24h-undoable).
	{Name: "autonomy_toggle", CanonicalName: "autonomy_toggle", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
	{Name: "ai_mode_change", CanonicalName: "ai_mode_change", Reversible: false, DefaultUndoTTL: 0, RequiresDeadman: false},
}

func normalizeActionMetaName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

var canonicalActionDescriptorMap = func() map[string]ActionDescriptor {
	m := make(map[string]ActionDescriptor, len(canonicalActionDescriptors))
	for _, d := range canonicalActionDescriptors {
		m[normalizeActionMetaName(d.Name)] = d
	}
	return m
}()

// CanonicalActionDescriptors returns a sorted copy of all canonical vigil
// action descriptors.
func CanonicalActionDescriptors() []ActionDescriptor {
	out := make([]ActionDescriptor, len(canonicalActionDescriptors))
	copy(out, canonicalActionDescriptors)
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// IsReversibleActionType looks up actionType in the canonical vigil action
// catalog and reports whether it is reversible and whether it is known.
func IsReversibleActionType(actionType string) (reversible bool, known bool) {
	d, ok := canonicalActionDescriptorMap[normalizeActionMetaName(actionType)]
	if !ok {
		return false, false
	}
	return d.Reversible, true
}

// IsNonReversibleActionType reports whether actionType is explicitly cataloged
// as permanently non-reversible (known && !reversible). Unknown/custom action
// types return false so caller-registered custom reverters remain usable.
func IsNonReversibleActionType(actionType string) bool {
	rev, known := IsReversibleActionType(actionType)
	return known && !rev
}

// IsSnapshotMarkedNonReversible reports whether snapshotJSON explicitly sets
// {"reversible": false} or {"non_reversible": true}.
func IsSnapshotMarkedNonReversible(snapshotJSON string) bool {
	if strings.TrimSpace(snapshotJSON) == "" {
		return false
	}
	var obj struct {
		Reversible    *bool `json:"reversible"`
		NonReversible bool  `json:"non_reversible"`
	}
	if err := json.Unmarshal([]byte(snapshotJSON), &obj); err != nil {
		return false
	}
	return (obj.Reversible != nil && !*obj.Reversible) || obj.NonReversible
}

// NonReversibleActionTypes returns the sorted list of canonical action type
// names whose ActionDescriptor has Reversible == false.
func NonReversibleActionTypes() []string {
	var out []string
	for _, d := range canonicalActionDescriptors {
		if !d.Reversible {
			out = append(out, d.Name)
		}
	}
	sort.Strings(out)
	return out
}
