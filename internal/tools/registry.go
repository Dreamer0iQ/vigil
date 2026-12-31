// Package tools implements the typed Go ToolRegistry wrapping every tool call
// with secret redaction, PolicyGuard anti-lockout enforcement, and reversible action journaling.
// There is intentionally NO arbitrary shell execution tool.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"vigil/internal/actions"
	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
)

var (
	reCmdlineJSONField    = regexp.MustCompile(`(?i)"cmdline"\s*:\s*(?:"(?:\\.|[^"\\])*"|null|true|false|-?\d+(?:\.\d+)?|\[[^\]]*\]|\{[^}]*\})`)
	reCmdlineUnterminated = regexp.MustCompile(`(?i)"cmdline"\s*:\s*(?:"(?:\\.|[^"\\])*|\[[^\]]*|\{[^}]*)$`)
)

type scrubCmdlineCtxKey struct{}

// WithScrubCmdline returns a context instructing Registry.Execute to strip attacker-controlled
// "cmdline" fields from tool outputs prior to the 16KB truncation cap even when allowAction is false
// (e.g. read-only tools invoked during remote PhaseResolve).
func WithScrubCmdline(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, scrubCmdlineCtxKey{}, true)
}

func scrubCmdlineFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(scrubCmdlineCtxKey{}).(bool)
	return v
}

type freshCollectCtxKey struct{}

// WithFreshCollect returns a context instructing read-only collector tools
// (get_survival, list_ports, list_services) to perform an immediate live Collect(ctx)
// rather than returning cached Latest*() snapshots (e.g. during post-action PhaseVerify).
func WithFreshCollect(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, freshCollectCtxKey{}, true)
}

// IsFreshCollect reports whether ctx requests immediate live collector execution
// (set via WithFreshCollect).
func IsFreshCollect(ctx context.Context) bool {
	return freshCollectFromContext(ctx)
}

func freshCollectFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(freshCollectCtxKey{}).(bool)
	return v
}

// Deps bundles subsystem dependencies injected into the default tool set.
type Deps struct {
	NodeID                  string
	DataDir                 string
	Store                   core.Store
	Guard                   core.PolicyGuard
	Journal                 *policy.Journal
	Redactor                *policy.Redactor
	Survival                *collector.SurvivalCollector
	Exposure                *collector.ExposureCollector
	Services                *collector.ServicesCollector
	Intrusion               *collector.IntrusionCollector
	Vulns                   *collector.VulnsCollector
	EvidenceAllowedPrefixes []string
}

// Registry implements core.ToolRegistry.
type Registry struct {
	mu       sync.RWMutex
	tools    map[string]core.Tool
	guard    core.PolicyGuard
	redactor *policy.Redactor
	journal  *policy.Journal
	store    core.Store
	nodeID   string
	dataDir  string
}

var _ core.ToolRegistry = (*Registry)(nil)

// NewRegistry creates a Registry populated with all built-in typed read-only and action tools.
func NewRegistry(deps Deps) *Registry {
	red := deps.Redactor
	if red == nil {
		red = policy.NewRedactor()
	}
	r := &Registry{
		tools:    make(map[string]core.Tool),
		guard:    deps.Guard,
		redactor: red,
		journal:  deps.Journal,
		store:    deps.Store,
		nodeID:   deps.NodeID,
		dataDir:  deps.DataDir,
	}
	registerReadOnlyTools(r, deps)
	actions.RegisterActionTools(r, actions.Deps{
		NodeID:                  deps.NodeID,
		DataDir:                 deps.DataDir,
		Store:                   deps.Store,
		Guard:                   deps.Guard,
		Journal:                 deps.Journal,
		Redactor:                red,
		CaptureSocketsFn:        captureProcSockets,
		EvidenceAllowedPrefixes: deps.EvidenceAllowedPrefixes,
	})
	if r.journal != nil {
		actions.RegisterDefaultReverters(r.journal, deps.Guard)
	}
	return r
}

func captureProcSockets(pid int) any {
	inodes := collector.BuildInodePIDMap("/proc")
	var socks []collector.TCPConn
	for _, f := range []struct{ path, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
		rows, _ := collector.ParseProcNetTCP(f.path, f.proto)
		for _, row := range rows {
			row.PID = inodes[row.Inode]
			if pid == 0 || row.PID == pid {
				socks = append(socks, row)
			}
			if len(socks) >= 100 {
				break
			}
		}
	}
	return socks
}

// NewEmptyRegistry creates a Registry with no pre-registered tools (useful for unit tests).
func NewEmptyRegistry(guard core.PolicyGuard, redactor *policy.Redactor) *Registry {
	if redactor == nil {
		redactor = policy.NewRedactor()
	}
	return &Registry{
		tools:    make(map[string]core.Tool),
		guard:    guard,
		redactor: redactor,
	}
}

// Register adds or replaces a tool in the registry.
func (r *Registry) Register(t core.Tool) {
	if t == nil {
		return
	}
	spec := t.Spec()
	r.mu.Lock()
	r.tools[spec.Name] = t
	r.mu.Unlock()
}

// Get looks up a tool by name.
func (r *Registry) Get(name string) (core.Tool, bool) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	return t, ok
}

// List returns tool specs filtered by ToolMode.
func (r *Registry) List(mode core.ToolMode) []core.ToolSpec {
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

// ListAll returns all registered tool specs sorted by name.
func (r *Registry) ListAll() []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	specs := make([]core.ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		specs = append(specs, t.Spec())
	}
	sort.Slice(specs, func(i, j int) bool { return specs[i].Name < specs[j].Name })
	return specs
}

// DecodeStrictLowerArgs validates raw JSON tool arguments strictly as a single JSON object
// with strictly lowercase keys and zero EqualFold duplicates, returning decoded params and
// canonical lowercase JSON bytes.
func DecodeStrictLowerArgs(raw json.RawMessage) (map[string]any, json.RawMessage, error) {
	return policy.DecodeStrictLowerArgs(raw)
}

// Execute invokes a registered tool enforcing allowAction, strict lowercase JSON argument
// canonicalization, PolicyGuard checks, and secret redaction.
func (r *Registry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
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

	params, canonicalArgs, err := DecodeStrictLowerArgs(rawArgs)
	if err != nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: invalid JSON arguments: %v", err),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	// Check PolicyGuard before invoking any action tool.
	if r.guard != nil && spec.Mode == core.ToolModeAction {
		var targets []string
		seenTarget := make(map[string]struct{})
		for _, k := range []string{"target", "ip", "unit", "service", "container", "pid", "port", "path", "package"} {
			if v, ok := params[k]; ok && v != nil {
				tval := fmt.Sprintf("%v", v)
				if tval == "" {
					continue
				}
				if _, dup := seenTarget[tval]; !dup {
					seenTarget[tval] = struct{}{}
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
	if allowAction || scrubCmdlineFromContext(ctx) {
		redacted = stripCmdlineFromOutput(redacted)
	}
	if len(redacted) > 16384 {
		if call.Name == "read_logs" {
			redacted = "...[earlier log lines truncated]\n" + truncateTailUTF8(redacted, 16384)
		} else {
			redacted = truncateUTF8(redacted, 16384) + "\n...[truncated]"
		}
	}
	if err != nil {
		errMsg, _ := r.redactor.Redact(err.Error())
		if redacted != "" {
			redacted = redacted + "\nerror: " + errMsg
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

func truncateUTF8(s string, maxBytes int) string {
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

func truncateTailUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	// Prefer starting cleanly at the next line boundary when available within the kept tail.
	if nl := strings.IndexByte(s[start:], '\n'); nl >= 0 && nl < len(s)-start-1 {
		start += nl + 1
	}
	return s[start:]
}

// stripCmdlineFromOutput recursively removes attacker-controlled "cmdline" keys from
// JSON tool outputs BEFORE truncation so >16KB payloads never truncate mid-cmdline and
// leak raw argv into action-capable LLM phases. Falls back to complete + unterminated-quote
// regex scrubbing if the output is not valid JSON.
func stripCmdlineFromOutput(content string) string {
	if !strings.Contains(strings.ToLower(content), "cmdline") {
		return content
	}
	var parsed any
	if err := json.Unmarshal([]byte(content), &parsed); err == nil {
		if !scrubCmdlineValue(parsed) {
			return content
		}
		if out, mErr := json.Marshal(parsed); mErr == nil {
			return string(out)
		}
	}
	cleaned := reCmdlineJSONField.ReplaceAllString(content, `"_scrubbed_":true`)
	cleaned = reCmdlineUnterminated.ReplaceAllString(cleaned, `"_scrubbed_":true`)
	return cleaned
}

func scrubCmdlineValue(v any) bool {
	changed := false
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if strings.EqualFold(k, "cmdline") {
				delete(node, k)
				changed = true
				continue
			}
			if scrubCmdlineValue(val) {
				changed = true
			}
		}
	case []any:
		for _, item := range node {
			if scrubCmdlineValue(item) {
				changed = true
			}
		}
	}
	return changed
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
