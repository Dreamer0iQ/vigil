package execd

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"vigil/internal/actions"
	"vigil/internal/core"
	"vigil/internal/policy"
)

const maxToolOutputChars = 16384

// PrivilegedDeps bundles dependencies for the minimal zero-HTTP, zero-collector
// privileged action registry hosted inside vigil-execd.
type PrivilegedDeps struct {
	NodeID   string
	DataDir  string
	Guard    core.PolicyGuard
	Journal  *policy.Journal
	Redactor *policy.Redactor

	// Optional per-instance test hooks forwarded to internal/actions (nil uses real OS binaries).
	RunCmd                  func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath                func(file string) (string, error)
	EvidenceAllowedPrefixes []string
	CacheFSRoot             string
	MaxEvidenceFiles        int
	MaxEvidenceTotalBytes   int64
}

// PrivilegedRegistry implements core.ToolRegistry containing ONLY strictly
// allowlisted typed privileged remediation actions wired directly onto vigil's
// canonical internal/actions engine.
type PrivilegedRegistry struct {
	mu       sync.RWMutex
	tools    map[string]core.Tool
	guard    core.PolicyGuard
	redactor *policy.Redactor
}

var _ core.ToolRegistry = (*PrivilegedRegistry)(nil)

// NewPrivilegedRegistry constructs the minimal privileged action registry used
// by vigil-execd, delegating all tool and reverter logic to internal/actions.
func NewPrivilegedRegistry(deps PrivilegedDeps) *PrivilegedRegistry {
	red := deps.Redactor
	if red == nil {
		red = policy.NewRedactor()
	}
	r := &PrivilegedRegistry{
		tools:    make(map[string]core.Tool),
		guard:    deps.Guard,
		redactor: red,
	}
	actDeps := actions.Deps{
		NodeID:                  deps.NodeID,
		DataDir:                 deps.DataDir,
		Guard:                   deps.Guard,
		Journal:                 deps.Journal,
		Redactor:                red,
		RunCmd:                  deps.RunCmd,
		LookPath:                deps.LookPath,
		EvidenceAllowedPrefixes: deps.EvidenceAllowedPrefixes,
		CacheFSRoot:             deps.CacheFSRoot,
		MaxEvidenceFiles:        deps.MaxEvidenceFiles,
		MaxEvidenceTotalBytes:   deps.MaxEvidenceTotalBytes,
	}
	actions.RegisterActionTools(r, actDeps)
	if deps.Journal != nil {
		actions.RegisterDefaultRevertersWithDeps(deps.Journal, actDeps)
	}
	return r
}

func (r *PrivilegedRegistry) Register(t core.Tool) {
	if t == nil {
		return
	}
	r.mu.Lock()
	r.tools[t.Spec().Name] = t
	r.mu.Unlock()
}

func (r *PrivilegedRegistry) Get(name string) (core.Tool, bool) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	return t, ok
}

func (r *PrivilegedRegistry) List(mode core.ToolMode) []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []core.ToolSpec
	for _, t := range r.tools {
		s := t.Spec()
		if s.Mode == mode {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *PrivilegedRegistry) ListAll() []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]core.ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Spec())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Execute enforces allowAction, fail-closed PolicyGuard, strict lowercase JSON
// canonicalization, secret redaction, and UTF-8-safe output truncation.
func (r *PrivilegedRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	t, ok := r.Get(call.Name)
	if !ok {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: unknown privileged tool %q", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if !allowAction {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: privileged tool %q denied in read-only mode", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if r.guard == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    "error: policy guard unavailable",
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	rawArgs := json.RawMessage(call.Arguments)
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	params, canonicalArgs, err := policy.DecodeStrictLowerArgs(rawArgs)
	if err != nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: invalid JSON arguments: %v", err),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	for _, tgt := range extractActionTargets(params) {
		if err := r.guard.CheckAction(call.Name, tgt, params); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: policy denied: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}

	output, execErr := t.Execute(ctx, canonicalArgs)
	redacted, _ := r.redactor.Redact(output)
	if len(redacted) > maxToolOutputChars {
		redacted = truncateUTF8Bytes(redacted, maxToolOutputChars) + "\n...[truncated]"
	}
	if execErr != nil {
		errMsg, _ := r.redactor.Redact(execErr.Error())
		if redacted != "" {
			redacted += "\nerror: " + errMsg
		} else {
			redacted = "error: " + errMsg
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    redacted,
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    redacted,
		IsError:    false,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
