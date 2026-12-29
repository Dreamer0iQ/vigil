// Package actions defines the unified Action lifecycle contract, canonical
// reversibility registry, and domain remediation modules for vigil.
//
// It intentionally depends only on the Go standard library so policy, tools,
// app, web, and execd packages can all derive action metadata and reversibility
// from a single source of truth without import cycles.
package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// DefaultUndoTTL is the standard 24-hour rollback window for reversible actions.
const DefaultUndoTTL = 24 * time.Hour

// Sentinel errors returned by Action implementations and Registry lookups.
var (
	ErrNotReversible       = errors.New("actions: action is not reversible")
	ErrInvalidParams       = errors.New("actions: invalid parameters")
	ErrUnknownAction       = errors.New("actions: unknown action")
	ErrVerificationFailed  = errors.New("actions: post-apply verification failed")
	ErrExecutorUnavailable = errors.New("actions: executor not configured")
)

// PolicyCheckFunc allows callers (e.g. policy.Guard.CheckAction) to inject
// policy enforcement into domain actions without coupling actions to policy.
type PolicyCheckFunc func(actionType, target string, params Params) error

// Params holds typed-lookup remediation parameters passed through Validate,
// DryRun, Apply, and Verify.
type Params map[string]any

// String returns a trimmed string value for key, or "" if missing or non-string.
func (p Params) String(key string) string {
	if p == nil {
		return ""
	}
	v, ok := p[key]
	if !ok || v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return strings.TrimSpace(s)
	case fmt.Stringer:
		return strings.TrimSpace(s.String())
	default:
		return ""
	}
}

// Int returns an integer value for key, accepting integral numeric types,
// json.Number, or base-10 numeric strings.
func (p Params) Int(key string) (int, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return n, true
	case int8:
		return int(n), true
	case int16:
		return int(n), true
	case int32:
		return int(n), true
	case int64:
		if n < math.MinInt || n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case uint:
		if n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case uint32:
		return int(n), true
	case uint64:
		if n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < math.MinInt || n > math.MaxInt {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < math.MinInt || i > math.MaxInt {
			return 0, false
		}
		return int(i), true
	case string:
		i, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

// Bool returns a boolean value for key.
func (p Params) Bool(key string) (bool, bool) {
	if p == nil {
		return false, false
	}
	v, ok := p[key]
	if !ok || v == nil {
		return false, false
	}
	switch b := v.(type) {
	case bool:
		return b, true
	case string:
		parsed, err := strconv.ParseBool(strings.TrimSpace(b))
		if err != nil {
			return false, false
		}
		return parsed, true
	default:
		return false, false
	}
}

// Clone returns a shallow copy of p (non-nil map even when p is nil).
func (p Params) Clone() Params {
	out := make(Params, len(p))
	for k, v := range p {
		out[k] = v
	}
	return out
}

// Plan describes the simulated outcome and risks of an Action prior to Apply.
type Plan struct {
	Summary       string         `json:"summary"`
	Reversible    bool           `json:"reversible"`
	BreakingRisks []string       `json:"breaking_risks,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
}

// Snapshot captures the pre-mutation state required to audit or undo an Action.
type Snapshot struct {
	ActionType string         `json:"action_type"`
	Target     string         `json:"target"`
	Reversible bool           `json:"reversible"`
	Data       map[string]any `json:"data,omitempty"`
	RawJSON    string         `json:"raw_json,omitempty"`
}

// IsReversible reports whether this specific snapshot supports rollback.
// A snapshot is non-reversible if Reversible is false, Data marks reversible=false
// or non_reversible=true, or RawJSON flags reversible=false/non_reversible=true.
func (s Snapshot) IsReversible() bool {
	if !s.Reversible {
		return false
	}
	if s.Data != nil {
		if rev, ok := s.Data["reversible"].(bool); ok && !rev {
			return false
		}
		if nr, ok := s.Data["non_reversible"].(bool); ok && nr {
			return false
		}
	}
	if IsSnapshotMarkedNonReversible(s.RawJSON) {
		return false
	}
	return true
}

// MarshalRawJSON encodes s.Data into s.RawJSON when RawJSON is empty.
func (s *Snapshot) MarshalRawJSON() string {
	if s == nil {
		return "{}"
	}
	if strings.TrimSpace(s.RawJSON) != "" {
		return s.RawJSON
	}
	if s.Data == nil {
		s.RawJSON = "{}"
		return s.RawJSON
	}
	b, err := json.Marshal(s.Data)
	if err != nil {
		s.RawJSON = "{}"
		return s.RawJSON
	}
	s.RawJSON = string(b)
	return s.RawJSON
}

// DecodeData decodes snapshot payload into dst, preferring RawJSON when present
// and falling back to Data.
func (s Snapshot) DecodeData(dst any) error {
	if raw := strings.TrimSpace(s.RawJSON); raw != "" {
		return json.Unmarshal([]byte(raw), dst)
	}
	if s.Data == nil {
		return errors.New("actions: empty snapshot data")
	}
	b, err := json.Marshal(s.Data)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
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

// Descriptor exposes canonical metadata for a vigil action type so policy,
// journal, routing, and web UI can share one source of truth.
type Descriptor struct {
	Name            string        `json:"name"`
	CanonicalName   string        `json:"canonical_name,omitempty"`
	Reversible      bool          `json:"reversible"`
	DefaultUndoTTL  time.Duration `json:"default_undo_ttl"`
	RequiresDeadman bool          `json:"requires_deadman"`
}

// Action is the unified lifecycle contract implemented by every host/cloud
// remediation action: Validate -> DryRun -> Apply -> Verify -> Undo.
type Action interface {
	Name() string
	Reversible() bool
	Validate(params Params) error
	DryRun(ctx context.Context, params Params) (Plan, error)
	Apply(ctx context.Context, params Params) (Snapshot, error)
	Verify(ctx context.Context, params Params) error
	Undo(ctx context.Context, snap Snapshot) error
}

func normalizeActionName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func marshalSnapshotData(data map[string]any) string {
	if len(data) == 0 {
		return "{}"
	}
	b, err := json.Marshal(data)
	if err != nil {
		return "{}"
	}
	return string(b)
}
