package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"vigil/internal/core"
	"vigil/internal/policy"
)

type testActionRegistry struct {
	mu       sync.RWMutex
	tools    map[string]core.Tool
	guard    core.PolicyGuard
	redactor *policy.Redactor
}

var _ core.ToolRegistry = (*testActionRegistry)(nil)

func newTestRegistry(deps Deps) *testActionRegistry {
	red := deps.Redactor
	if red == nil {
		red = policy.NewRedactor()
	}
	deps.Redactor = red
	r := &testActionRegistry{
		tools:    make(map[string]core.Tool),
		guard:    deps.Guard,
		redactor: red,
	}
	RegisterActionTools(r, deps)
	if deps.Journal != nil {
		RegisterDefaultRevertersWithDeps(deps.Journal, deps)
	}
	return r
}

func (r *testActionRegistry) Register(t core.Tool) {
	if t == nil {
		return
	}
	r.mu.Lock()
	r.tools[t.Spec().Name] = t
	r.mu.Unlock()
}

func (r *testActionRegistry) Get(name string) (core.Tool, bool) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	return t, ok
}

func (r *testActionRegistry) List(mode core.ToolMode) []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var specs []core.ToolSpec
	for _, t := range r.tools {
		s := t.Spec()
		if s.Mode == mode {
			specs = append(specs, s)
		}
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

func (r *testActionRegistry) ListAll() []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	specs := make([]core.ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		specs = append(specs, t.Spec())
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

func (r *testActionRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	t, ok := r.Get(call.Name)
	if !ok {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: unknown tool %q", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	spec := t.Spec()
	if spec.Mode == core.ToolModeAction && !allowAction {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: action tool %q denied in read-only mode", call.Name),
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
	if r.guard != nil && spec.Mode == core.ToolModeAction {
		var targets []string
		seen := make(map[string]struct{})
		for _, k := range []string{"target", "ip", "unit", "service", "container", "pid", "port", "path", "package"} {
			if v, ok := params[k]; ok && v != nil {
				tval := fmt.Sprintf("%v", v)
				if tval == "" {
					continue
				}
				if _, dup := seen[tval]; !dup {
					seen[tval] = struct{}{}
					targets = append(targets, tval)
				}
			}
		}
		if len(targets) == 0 {
			targets = []string{""}
		}
		for _, target := range targets {
			if err := r.guard.CheckAction(call.Name, target, params); err != nil {
				return core.ToolResult{
					CallID:     call.ID,
					Name:       call.Name,
					Content:    fmt.Sprintf("error: policy denied: %v", err),
					IsError:    true,
					DurationMS: time.Since(start).Milliseconds(),
				}
			}
		}
	}
	output, err := t.Execute(ctx, canonicalArgs)
	redacted, _ := r.redactor.Redact(output)
	if len(redacted) > 16384 {
		cut := 16384
		for cut > 0 && !utf8.RuneStart(redacted[cut]) {
			cut--
		}
		redacted = redacted[:cut] + "\n...[truncated]"
	}
	if err != nil {
		errMsg, _ := r.redactor.Redact(err.Error())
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

func makeSyntheticProcRoot(t *testing.T, procs map[int]struct {
	comm string
	exe  string
	uid  int
}) string {
	t.Helper()
	procDir := t.TempDir()
	for pid, info := range procs {
		d := filepath.Join(procDir, fmt.Sprintf("%d", pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\n", info.comm, info.uid, info.uid, info.uid, info.uid)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		statLine := fmt.Sprintf("%d (%s) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n", pid, info.comm, 100000+pid)
		if err := os.WriteFile(filepath.Join(d, "stat"), []byte(statLine), 0o644); err != nil {
			t.Fatal(err)
		}
		if info.exe != "" {
			if err := os.Symlink(info.exe, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return procDir
}

func stripIPTablesWaitArgs(t *testing.T, name string, args []string) []string {
	t.Helper()
	if len(args) < 2 || args[0] != "-w" || args[1] != "5" {
		t.Errorf("%s invocation missing -w 5 lock wait flag: %v", name, args)
		return args
	}
	return args[2:]
}
