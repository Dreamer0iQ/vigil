// Package actions implements vigil's single canonical remediation action engine,
// journal reverters, disk hygiene inspection/cleanup, and descriptor metadata.
//
// It intentionally has zero net/http, collector, store, or control-plane imports
// so both internal/tools and root-privileged vigil-execd share one battle-tested
// action engine with zero duplication.
package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"vigil/internal/core"
)

// DefaultUndoTTL is the standard 24-hour rollback window for reversible actions.
const DefaultUndoTTL = core.DefaultActionUndoTTL

// Descriptor exposes canonical metadata for a vigil action type from internal/core.
type Descriptor = core.ActionDescriptor

var canonicalDescriptorMap = func() map[string]Descriptor {
	descs := core.CanonicalActionDescriptors()
	m := make(map[string]Descriptor, len(descs))
	for _, d := range descs {
		m[normalizeActionName(d.Name)] = d
	}
	return m
}()

func normalizeActionName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// AllDescriptors returns a sorted copy of all canonical vigil action descriptors.
func AllDescriptors() []Descriptor {
	return core.CanonicalActionDescriptors()
}

// Metadata returns a sorted copy of all canonical vigil action descriptors.
func Metadata() []Descriptor {
	return core.CanonicalActionDescriptors()
}

// DescriptorFor returns the canonical Descriptor for actionType.
func DescriptorFor(actionType string) (Descriptor, bool) {
	d, ok := canonicalDescriptorMap[normalizeActionName(actionType)]
	return d, ok
}

// IsReversibleActionType looks up actionType in the canonical vigil action
// catalog and reports whether it is reversible and whether it is known.
func IsReversibleActionType(actionType string) (reversible bool, known bool) {
	return core.IsReversibleActionType(actionType)
}

// IsNonReversibleActionType reports whether actionType is explicitly cataloged
// as permanently non-reversible (known && !reversible).
func IsNonReversibleActionType(actionType string) bool {
	return core.IsNonReversibleActionType(actionType)
}

// IsReversible reports whether actionType is known and reversible in the
// canonical vigil action catalog. Unknown action types fail closed.
func IsReversible(actionType string) bool {
	rev, known := core.IsReversibleActionType(actionType)
	return known && rev
}

// IsReversibleSnapshot checks both canonical action-type reversibility and
// per-snapshot flags (e.g. restart or cloud_firewall_lock with reversible=false).
func IsReversibleSnapshot(actionType, snapshotJSON string) bool {
	if !IsReversible(actionType) {
		return false
	}
	return !core.IsSnapshotMarkedNonReversible(snapshotJSON)
}

// NonReversibleActionTypes returns the sorted list of canonical action type
// names whose Descriptor has Reversible == false.
func NonReversibleActionTypes() []string {
	return core.NonReversibleActionTypes()
}

type funcTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (f *funcTool) Spec() core.ToolSpec { return f.spec }
func (f *funcTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return f.fn(ctx, args)
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("{\"error\":%q}", err.Error())
	}
	return string(b)
}
