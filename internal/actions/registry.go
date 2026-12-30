package actions

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"vigil/internal/core"
)

// canonicalDescriptors delegates to the pure-stdlib canonical catalog in
// internal/core so policy, actions, and web stay in sync without import cycles.
var canonicalDescriptors = func() []Descriptor {
	coreDescs := core.CanonicalActionDescriptors()
	out := make([]Descriptor, len(coreDescs))
	for i, d := range coreDescs {
		out[i] = Descriptor{
			Name:            d.Name,
			CanonicalName:   d.CanonicalName,
			Reversible:      d.Reversible,
			DefaultUndoTTL:  d.DefaultUndoTTL,
			RequiresDeadman: d.RequiresDeadman,
		}
	}
	return out
}()

var canonicalDescriptorMap = func() map[string]Descriptor {
	m := make(map[string]Descriptor, len(canonicalDescriptors))
	for _, d := range canonicalDescriptors {
		m[normalizeActionName(d.Name)] = d
	}
	return m
}()

// Registry stores Action implementations and provides canonical metadata and
// reversibility lookups.
type Registry struct {
	mu          sync.RWMutex
	actions     map[string]Action
	aliases     map[string]string
	descriptors map[string]Descriptor
}

// NewRegistry returns a Registry seeded with canonical vigil action descriptors
// and aliases, ready to register Action implementations.
func NewRegistry() *Registry {
	descs := make(map[string]Descriptor, len(canonicalDescriptors))
	aliases := make(map[string]string, len(canonicalDescriptors))
	for _, d := range canonicalDescriptors {
		key := normalizeActionName(d.Name)
		descs[key] = d
		canon := normalizeActionName(d.CanonicalName)
		if canon != "" && canon != key {
			aliases[key] = canon
		}
	}
	return &Registry{
		actions:     make(map[string]Action),
		aliases:     aliases,
		descriptors: descs,
	}
}

// NewDefaultRegistry returns a Registry pre-populated with all built-in domain
// action modules using default (unconfigured) constructors. Callers can replace
// any action via Register with wired executors.
func NewDefaultRegistry() *Registry {
	r := NewRegistry()
	for _, act := range []Action{
		NewFirewallAction(nil, nil),
		NewCrowdSecAction(nil, nil),
		NewSystemdAction(nil, nil),
		NewDockerAction(nil, nil),
		NewProcessFreezeAction(nil, nil),
		NewKillProcessAction(nil, nil),
		NewPackagePatchAction(nil, nil),
		NewCacheCleanAction(nil, nil),
		NewCloudLockAction(nil, nil),
	} {
		_ = r.Register(act)
	}
	return r
}

// Register registers (or replaces) an Action implementation under its normalized
// Name() and synchronizes its Descriptor entry.
func (r *Registry) Register(act Action) error {
	if act == nil {
		return fmt.Errorf("%w: action is nil", ErrInvalidParams)
	}
	name := normalizeActionName(act.Name())
	if name == "" {
		return fmt.Errorf("%w: action name must not be empty", ErrInvalidParams)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.actions[name] = act
	desc, exists := r.descriptors[name]
	if !exists {
		ttl := time.Duration(0)
		if act.Reversible() {
			ttl = DefaultUndoTTL
		}
		desc = Descriptor{
			Name:           name,
			CanonicalName:  name,
			Reversible:     act.Reversible(),
			DefaultUndoTTL: ttl,
		}
	} else {
		desc.Reversible = act.Reversible()
		if !desc.Reversible {
			desc.DefaultUndoTTL = 0
		} else if desc.DefaultUndoTTL <= 0 {
			desc.DefaultUndoTTL = DefaultUndoTTL
		}
	}
	r.descriptors[name] = desc
	return nil
}

// RegisterAlias maps alias to canonical action name target.
func (r *Registry) RegisterAlias(alias, target string) error {
	a := normalizeActionName(alias)
	t := normalizeActionName(target)
	if a == "" || t == "" {
		return fmt.Errorf("%w: alias and target must be non-empty", ErrInvalidParams)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.aliases[a] = t
	if _, exists := r.descriptors[a]; !exists {
		if base, ok := r.descriptors[t]; ok {
			base.Name = a
			base.CanonicalName = t
			r.descriptors[a] = base
		}
	}
	return nil
}

// Get looks up a registered Action by canonical name or registered alias.
func (r *Registry) Get(name string) (Action, bool) {
	key := normalizeActionName(name)
	if key == "" {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if act, ok := r.actions[key]; ok {
		return act, true
	}
	if canon, ok := r.aliases[key]; ok {
		if act, ok := r.actions[canon]; ok {
			return act, true
		}
	}
	return nil, false
}

// List returns all registered Action implementations sorted by Name().
func (r *Registry) List() []Action {
	r.mu.RLock()
	out := make([]Action, 0, len(r.actions))
	for _, act := range r.actions {
		out = append(out, act)
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return normalizeActionName(out[i].Name()) < normalizeActionName(out[j].Name())
	})
	return out
}

// Names returns the sorted canonical names of all registered Action implementations.
func (r *Registry) Names() []string {
	r.mu.RLock()
	out := make([]string, 0, len(r.actions))
	for name := range r.actions {
		out = append(out, name)
	}
	r.mu.RUnlock()

	sort.Strings(out)
	return out
}

// Descriptor returns the canonical Descriptor for actionType, if known.
func (r *Registry) Descriptor(actionType string) (Descriptor, bool) {
	key := normalizeActionName(actionType)
	if key == "" {
		return Descriptor{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if d, ok := r.descriptors[key]; ok {
		return d, true
	}
	if canon, ok := r.aliases[key]; ok {
		if d, ok := r.descriptors[canon]; ok {
			d.Name = key
			d.CanonicalName = canon
			return d, true
		}
	}
	return Descriptor{}, false
}

// IsReversible reports whether actionType is reversible according to registered
// actions and canonical descriptors. Unknown action types fail closed (false).
func (r *Registry) IsReversible(actionType string) bool {
	key := normalizeActionName(actionType)
	if key == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Descriptor takes precedence for aliases that override reversibility
	// (e.g. systemd_restart -> false even though canonical systemd_action -> true).
	if d, ok := r.descriptors[key]; ok {
		return d.Reversible
	}
	if act, ok := r.actions[key]; ok {
		return act.Reversible()
	}
	if canon, ok := r.aliases[key]; ok {
		if d, ok := r.descriptors[canon]; ok {
			return d.Reversible
		}
		if act, ok := r.actions[canon]; ok {
			return act.Reversible()
		}
	}
	return false
}

// IsReversibleSnapshot reports whether actionType combined with snapshotJSON
// is reversible. Actions like cloud_firewall_lock return true unless snapshotJSON
// explicitly flags reversible=false or non_reversible=true.
func (r *Registry) IsReversibleSnapshot(actionType, snapshotJSON string) bool {
	if !r.IsReversible(actionType) {
		return false
	}
	return !core.IsSnapshotMarkedNonReversible(snapshotJSON)
}

// Metadata returns all known action descriptors sorted by Name.
func (r *Registry) Metadata() []Descriptor {
	r.mu.RLock()
	out := make([]Descriptor, 0, len(r.descriptors))
	for _, d := range r.descriptors {
		out = append(out, d)
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// IsReversibleActionType looks up actionType in the canonical vigil action
// catalog and reports whether it is reversible and whether it is known.
func IsReversibleActionType(actionType string) (reversible bool, known bool) {
	return core.IsReversibleActionType(actionType)
}

// IsNonReversibleActionType reports whether actionType is explicitly cataloged
// as permanently non-reversible (known && !reversible). Unknown/custom action
// types return false so caller-registered custom reverters remain usable.
func IsNonReversibleActionType(actionType string) bool {
	return core.IsNonReversibleActionType(actionType)
}

// IsReversible is the package-level single-source-of-truth reversibility check
// against the canonical vigil action catalog. Unknown action types fail closed.
func IsReversible(actionType string) bool {
	rev, known := core.IsReversibleActionType(actionType)
	return known && rev
}

// IsReversibleSnapshot checks both canonical action-type reversibility and
// per-snapshot flags (e.g. cloud_firewall_lock with reversible=false).
func IsReversibleSnapshot(actionType, snapshotJSON string) bool {
	if !IsReversible(actionType) {
		return false
	}
	return !core.IsSnapshotMarkedNonReversible(snapshotJSON)
}

// DescriptorFor returns the canonical Descriptor for actionType.
func DescriptorFor(actionType string) (Descriptor, bool) {
	d, ok := canonicalDescriptorMap[normalizeActionName(actionType)]
	return d, ok
}

// AllDescriptors returns a sorted copy of all canonical vigil action descriptors.
func AllDescriptors() []Descriptor {
	return Metadata()
}

// Metadata returns a sorted copy of all canonical vigil action descriptors.
func Metadata() []Descriptor {
	out := make([]Descriptor, len(canonicalDescriptors))
	copy(out, canonicalDescriptors)
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// NonReversibleActionTypes returns the sorted list of canonical action type
// names whose Descriptor has Reversible == false.
func NonReversibleActionTypes() []string {
	return core.NonReversibleActionTypes()
}
