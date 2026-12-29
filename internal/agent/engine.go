// Package agent implements vigil's dual-pass prompt-injection-guarded AI engine
// for incident triage, threat hunting, vulnerability assessment, remediation, and chat.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/tools"
)

const (
	defaultMaxTurns             = 6
	defaultToolConcurrency      = 8
	defaultMaxToolOutputBytes   = 16384
	maxSanitizeInputBytes       = 24576
	defaultMaxTokens            = 4096
	sanitizeMaxTokens           = 2048
	chatMaxTokens               = 4096
	maxChatExchanges            = 6
	chatHistoryTTL              = 30 * time.Minute
	maxChatNodes                = 256
	maxChatAnswerBytes          = 4096
	maxToolCallsPerTurn         = 8
	maxReplayedReasoningBytes   = 2048
	maxReplayedToolCallArgBytes = 4096
	maxAskChatPromptBytes       = 4096
	maxLoopContextBytes         = 128 * 1024
)

// untrustedContentTools return raw attacker-controlled content (logs, HTTP bodies,
// arbitrary config snippets, or /proc/<pid>/cmdline argv).
// They are excluded during action-capable phases (PhaseResolve), wrapped inside
// escaped <untrusted_tool_output> delimiters in read-only phases, and taint AskChat
// responses so those replies are never replayed as trusted assistant history.
var untrustedContentTools = map[string]struct{}{
	"read_logs":           {},
	"http_probe":          {},
	"read_config_snippet": {},
	"inspect_process":     {},
}

// phaseResolveExcludedReadTools are read-only tools excluded from action-capable
// PhaseResolve because they expose raw or high-risk attacker-influenced free-text
// fields (paths, cron/unit details, HTTP status lines, OSV summaries, logs, argv).
var phaseResolveExcludedReadTools = map[string]struct{}{
	"read_logs":              {},
	"http_probe":             {},
	"read_config_snippet":    {},
	"inspect_process":        {},
	"check_persistence":      {},
	"audit_isolation":        {},
	"check_proxy":            {},
	"list_vulns":             {},
	"simulate_package_patch": {},
}

// partialUntrustedTools return structured telemetry that can still carry
// attacker-influenced strings (e.g. /proc/<pid>/cmdline, CWD/warnings, container Name/Image/WorkingDir,
// cron/unit paths, mount labels, OSV summaries, HTTP proxy status lines, firewall rule comments).
// Their outputs are wrapped inside escaped <untrusted_tool_output> delimiters in every phase
// and also taint AskChat replies so they are never replayed as trusted assistant history.
var partialUntrustedTools = map[string]struct{}{
	"get_survival":           {},
	"list_ports":             {},
	"list_services":          {},
	"check_persistence":      {},
	"audit_isolation":        {},
	"list_vulns":             {},
	"check_proxy":            {},
	"inspect_disk_usage":     {},
	"firewall_status":        {},
	"simulate_package_patch": {},
}

type chatScopeContextKey struct{}

// WithChatScope attaches an operator/session scope (for example "tg:12345" or "web:sess-1")
// to ctx so AskChat isolates per-operator rolling conversation history on the same node.
func WithChatScope(ctx context.Context, scope string) context.Context {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return ctx
	}
	return context.WithValue(ctx, chatScopeContextKey{}, scope)
}

func chatScopeFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(chatScopeContextKey{}).(string)
	return strings.TrimSpace(v)
}

func chatHistoryKey(nodeID, scope string) string {
	return nodeID + "\x00" + scope
}

type chatTurn struct {
	user      string
	assistant string
	ts        time.Time
}

type loopParams struct {
	incidentID               string
	nodeID                   string
	phase                    string
	systemPrompt             string
	hostPrefix               string
	priorMessages            []core.ChatMessage
	userPrompt               string
	allowAction              bool
	allowedActions           map[string]struct{}
	targetScope              *actionTargetScope
	mutatingActionsSucceeded *atomic.Int32
	readOnlyToolsExecuted    *atomic.Int32
	requireReadOnlyToolCall  bool
	evidenceCollector        *collectorEvidenceAccumulator
	escalate                 bool
	disableThinking          bool
	maxTokens                int
	maxTurns                 int
	maxToolOutputBytes       int
}

// LoopResult captures the final LLM response text together with mandatory
// prompt-injection taint state, detected signals, and untrusted-tool usage.
type LoopResult struct {
	Text              string
	Tainted           bool
	Signals           []string
	UsedUntrustedTool bool
}

func isJSONVerdictPhase(phase string) bool {
	switch phase {
	case core.PhaseTriage, core.PhaseHunt, core.PhaseVuln, core.PhaseVerify:
		return true
	default:
		return false
	}
}

// ErrPaused is returned when a workflow is invoked while the agent kill switch is paused.
var ErrPaused = errors.New("agent engine is paused")

// ErrMutatedThenFailed indicates ExecuteResolve already succeeded in at least one
// mutating action before a subsequent LLM, verification, or context error occurred.
// Callers (such as hubRoutingEngine) MUST NOT execute a Tier-0 fallback after this error.
var ErrMutatedThenFailed = errors.New("resolve failed after host mutation already occurred")

// SanitizedEvidence is the typed, instruction-stripped output of Pass 1 (PhaseSanitize).
type SanitizedEvidence struct {
	Summary          string   `json:"summary"`
	ObservedEntities []string `json:"observed_entities,omitempty"`
	ObservedPorts    []int    `json:"observed_ports,omitempty"`
	ObservedPaths    []string `json:"observed_paths,omitempty"`
	ObservedServices []string `json:"observed_services,omitempty"`
	ObservedIPs      []string `json:"observed_ips,omitempty"`
	InjectionSignals []string `json:"injection_signals,omitempty"`
	SuspectedKind    string   `json:"suspected_kind,omitempty"`
}

// VerdictResult is the structured verdict returned by triage, threat hunt, and vuln workflows.
type VerdictResult struct {
	Severity          core.Severity          `json:"severity"`
	Verdict           core.VerdictType       `json:"verdict"`
	Headline          string                 `json:"headline,omitempty"`
	Summary           string                 `json:"summary"`
	CanResolve        bool                   `json:"can_resolve"`
	RecommendedAction core.RecommendedAction `json:"recommended_action"`
	ProposedPlan      string                 `json:"proposed_plan"`
	PlannedActions    []core.PlannedAction   `json:"planned_actions,omitempty"`
	RiskLevel         string                 `json:"risk_level"`
}

// VerifyResult is the structured output of the mandatory post-action verification pass.
type VerifyResult struct {
	Verified bool   `json:"verified"`
	Summary  string `json:"summary"`
}

// Option configures an Engine instance.
type Option func(*Engine)

// WithMaxTurns sets the maximum LLM reasoning turns per workflow phase.
func WithMaxTurns(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.maxTurns = n
		}
	}
}

// WithToolConcurrency caps parallel tool calls executed within a single LLM turn.
func WithToolConcurrency(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.toolConcurrency = n
		}
	}
}

// WithMaxToolOutputBytes caps persisted and returned tool output length in bytes.
func WithMaxToolOutputBytes(n int) Option {
	return func(e *Engine) {
		if n > 0 {
			e.maxToolOutputBytes = n
		}
	}
}

// Engine implements core.AgentEngine with dual-pass prompt-injection defense,
// prompt-cache-friendly prefixes, parallel tool calling, Tier 2 escalation,
// graceful budget fallback, stateful multi-turn chat, and an immediate kill switch.
type Engine struct {
	routerMu sync.RWMutex
	router   *llm.Router

	tools    core.ToolRegistry
	store    core.Store
	bus      core.EventBus
	redactor *policy.Redactor
	now      func() time.Time

	maxTurns           int
	toolConcurrency    int
	maxToolOutputBytes int

	paused atomic.Bool

	activeMu sync.Mutex
	nextRun  uint64
	active   map[uint64]context.CancelFunc

	chatMu      sync.Mutex
	chatHistory map[string][]chatTurn
}

var _ core.AgentEngine = (*Engine)(nil)

// New constructs an Engine wired to router, tool registry, store, and event bus.
func New(router *llm.Router, tools core.ToolRegistry, store core.Store, bus core.EventBus, opts ...Option) *Engine {
	e := &Engine{
		router:             router,
		tools:              tools,
		store:              store,
		bus:                bus,
		redactor:           policy.NewRedactor(),
		now:                func() time.Time { return time.Now().UTC() },
		maxTurns:           defaultMaxTurns,
		toolConcurrency:    defaultToolConcurrency,
		maxToolOutputBytes: defaultMaxToolOutputBytes,
		active:             make(map[uint64]context.CancelFunc),
		chatHistory:        make(map[string][]chatTurn),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	return e
}

// SetRouter hot-swaps the active LLM router (e.g., when switching providers from the Web UI).
func (e *Engine) SetRouter(r *llm.Router) {
	e.routerMu.Lock()
	e.router = r
	e.routerMu.Unlock()
}

// Router returns the currently active LLM router.
func (e *Engine) Router() *llm.Router {
	e.routerMu.RLock()
	defer e.routerMu.RUnlock()
	return e.router
}

// SetPaused enables or disables execution of new agent runs.
func (e *Engine) SetPaused(paused bool) {
	e.paused.Store(paused)
}

// IsPaused reports whether the agent is currently paused.
func (e *Engine) IsPaused() bool {
	return e.paused.Load()
}

// CancelAll immediately cancels every in-flight agent run.
func (e *Engine) CancelAll() {
	e.activeMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(e.active))
	for id, fn := range e.active {
		cancels = append(cancels, fn)
		delete(e.active, id)
	}
	e.activeMu.Unlock()

	for _, fn := range cancels {
		fn()
	}
}

func (e *Engine) redactText(s string) string {
	if s == "" {
		return ""
	}
	if e.redactor != nil {
		out, _ := e.redactor.Redact(s)
		return out
	}
	out, _ := policy.Redact(s)
	return out
}

// ClearChatHistory removes stored /ask conversation history for nodeID (across all operator scopes) or all nodes if empty.
func (e *Engine) ClearChatHistory(nodeID string) {
	e.chatMu.Lock()
	defer e.chatMu.Unlock()
	if nodeID == "" {
		clear(e.chatHistory)
		return
	}
	prefix := nodeID + "\x00"
	for k := range e.chatHistory {
		if k == nodeID || strings.HasPrefix(k, prefix) {
			delete(e.chatHistory, k)
		}
	}
}

func (e *Engine) chatHistoryMessages(nodeID string) []core.ChatMessage {
	now := e.now()
	cutoff := now.Add(-chatHistoryTTL)

	e.chatMu.Lock()
	defer e.chatMu.Unlock()

	turns := e.chatHistory[nodeID]
	if len(turns) == 0 {
		return nil
	}
	kept := turns[:0]
	for _, t := range turns {
		if t.ts.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(e.chatHistory, nodeID)
		return nil
	}
	if len(kept) > maxChatExchanges {
		kept = kept[len(kept)-maxChatExchanges:]
	}
	e.chatHistory[nodeID] = kept

	msgs := make([]core.ChatMessage, 0, len(kept)*2)
	for _, t := range kept {
		msgs = append(msgs,
			core.ChatMessage{Role: "user", Content: t.user},
			core.ChatMessage{Role: "assistant", Content: t.assistant},
		)
	}
	return msgs
}

func (e *Engine) appendChatExchange(nodeID, redactedUser, assistantResp string) {
	if strings.TrimSpace(redactedUser) == "" || strings.TrimSpace(assistantResp) == "" {
		return
	}
	now := e.now()
	cutoff := now.Add(-chatHistoryTTL)

	e.chatMu.Lock()
	defer e.chatMu.Unlock()

	if e.chatHistory == nil {
		e.chatHistory = make(map[string][]chatTurn)
	}
	// Evict stale nodes if map approaches cap.
	if len(e.chatHistory) >= maxChatNodes {
		for k, v := range e.chatHistory {
			if len(v) == 0 || !v[len(v)-1].ts.After(cutoff) {
				delete(e.chatHistory, k)
			}
		}
		if len(e.chatHistory) >= maxChatNodes {
			var oldestKey string
			var oldestTS time.Time
			for k, v := range e.chatHistory {
				ts := time.Time{}
				if len(v) > 0 {
					ts = v[len(v)-1].ts
				}
				if oldestKey == "" || ts.Before(oldestTS) {
					oldestKey = k
					oldestTS = ts
				}
			}
			if oldestKey != "" {
				delete(e.chatHistory, oldestKey)
			}
		}
	}

	turns := e.chatHistory[nodeID]
	kept := make([]chatTurn, 0, len(turns)+1)
	for _, t := range turns {
		if t.ts.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, chatTurn{
		user:      truncateString(redactedUser, maxChatAnswerBytes),
		assistant: truncateString(assistantResp, maxChatAnswerBytes),
		ts:        now,
	})
	if len(kept) > maxChatExchanges {
		kept = kept[len(kept)-maxChatExchanges:]
	}
	e.chatHistory[nodeID] = kept
}

func (e *Engine) beginRun(ctx context.Context) (context.Context, func(), error) {
	if e.paused.Load() {
		return nil, nil, ErrPaused
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.activeMu.Lock()
	// Re-check paused under lock to avoid race with SetPaused(true) + CancelAll().
	if e.paused.Load() {
		e.activeMu.Unlock()
		cancel()
		return nil, nil, ErrPaused
	}
	e.nextRun++
	id := e.nextRun
	e.active[id] = cancel
	e.activeMu.Unlock()

	cleanup := func() {
		cancel()
		e.activeMu.Lock()
		delete(e.active, id)
		e.activeMu.Unlock()
	}
	return runCtx, cleanup, nil
}

func (e *Engine) runLoop(
	ctx context.Context,
	router *llm.Router,
	p loopParams,
	stepNum *int,
) (LoopResult, error) {
	excludeUntrusted := p.allowAction || p.phase == core.PhaseResolve
	var usedUntrusted atomic.Bool
	var tainted bool
	var signals []string
	seenSignals := make(map[string]struct{})
	addSignal := func(toolName, reason string) {
		tainted = true
		sig := strings.TrimSpace(reason)
		if toolName != "" && sig != "" {
			sig = toolName + ": " + sig
		}
		if sig == "" {
			return
		}
		if _, dup := seenSignals[sig]; dup {
			return
		}
		seenSignals[sig] = struct{}{}
		signals = append(signals, sig)
	}
	makeResult := func(text string) LoopResult {
		return LoopResult{
			Text:              text,
			Tainted:           tainted,
			Signals:           signals,
			UsedUntrustedTool: usedUntrusted.Load(),
		}
	}
	var toolSpecs []core.ToolSpec
	if e.tools != nil {
		for _, sp := range e.tools.List(core.ToolModeReadOnly) {
			if excludeUntrusted {
				if _, blocked := phaseResolveExcludedReadTools[sp.Name]; blocked {
					continue
				}
			}
			toolSpecs = append(toolSpecs, sp)
		}
		if p.allowAction && len(p.allowedActions) > 0 {
			for _, sp := range e.tools.List(core.ToolModeAction) {
				if _, ok := p.allowedActions[sp.Name]; ok {
					toolSpecs = append(toolSpecs, sp)
				}
			}
		}
		sort.Slice(toolSpecs, func(i, j int) bool { return toolSpecs[i].Name < toolSpecs[j].Name })
	}

	// Keep System strictly static across all nodes so Tools + System share a single
	// cross-node KV prefix cache; embed Stable Host Context (node_id) inside the
	// first user prompt without emitting consecutive user messages.
	fullSystem := p.systemPrompt
	userContent := p.userPrompt
	if strings.TrimSpace(p.hostPrefix) != "" {
		userContent = strings.TrimSpace(p.hostPrefix) + "\n\n" + p.userPrompt
	}

	messages := make([]core.ChatMessage, 0, len(p.priorMessages)+4)
	messages = append(messages, p.priorMessages...)
	messages = append(messages, core.ChatMessage{
		Role:    "user",
		Content: userContent,
	})

	maxTokens := p.maxTokens
	if maxTokens <= 0 {
		maxTokens = defaultMaxTokens
	}
	loopTurns := e.maxTurns
	if loopTurns <= 0 {
		loopTurns = defaultMaxTurns
	}
	if p.maxTurns > 0 && p.maxTurns < loopTurns {
		loopTurns = p.maxTurns
	}
	toolOutputCap := e.maxToolOutputBytes
	if toolOutputCap <= 0 {
		toolOutputCap = defaultMaxToolOutputBytes
	}
	if p.maxToolOutputBytes > 0 && p.maxToolOutputBytes < toolOutputCap {
		toolOutputCap = p.maxToolOutputBytes
	}
	jsonPhase := isJSONVerdictPhase(p.phase)
	verifyReprompted := false

	for turn := 0; turn < loopTurns; turn++ {
		if err := ctx.Err(); err != nil {
			return makeResult(""), err
		}

		isFinalTurn := turn == loopTurns-1
		// Keep Tools identical on the final turn to preserve KV prompt prefix cache.
		// After prior tool outputs (last role == "tool"), append a crisp final-turn directive
		// without ever emitting consecutive user messages.
		if isFinalTurn && len(toolSpecs) > 0 && len(messages) > 0 && messages[len(messages)-1].Role != "user" {
			directive := "Final turn reached. Do NOT call any more tools. Provide your concise final response now."
			if jsonPhase {
				directive = "Final turn reached. Do NOT call any more tools. Emit ONLY the required raw JSON object now."
			}
			messages = append(messages, core.ChatMessage{
				Role:    "user",
				Content: directive,
			})
		}

		// Enforce cumulative context byte budget across system + messages to prevent context-window overflow.
		messages = compactMessagesToBudget(len(fullSystem), messages, maxLoopContextBytes)

		reqCtx := ctx
		if jsonPhase && (isFinalTurn || len(toolSpecs) == 0) {
			reqCtx = llm.WithJSONObjectFormat(ctx)
		}

		start := time.Now()
		resp, err := router.Complete(reqCtx, core.LLMRequest{
			System:          fullSystem,
			Messages:        messages,
			Tools:           toolSpecs,
			MaxTokens:       maxTokens,
			DisableThinking: p.disableThinking,
		}, p.phase, p.escalate)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			return makeResult(""), err
		}

		e.recordStep(ctx, p.nodeID, &core.AgentStep{
			IncidentID:   p.incidentID,
			StepNum:      nextStep(stepNum),
			Phase:        p.phase,
			ToolOutput:   truncateString(e.redactText(resp.Content), toolOutputCap),
			Reasoning:    truncateString(e.redactText(resp.ReasoningContent), maxReplayedReasoningBytes),
			TokensIn:     resp.TokensIn,
			TokensOut:    resp.TokensOut,
			CachedTokens: resp.CachedTokens,
			CostUSD:      resp.CostUSD,
			DurationMS:   dur,
		})

		replayedReasoning := truncateString(resp.ReasoningContent, maxReplayedReasoningBytes)

		if len(resp.ToolCalls) == 0 {
			if p.requireReadOnlyToolCall &&
				p.readOnlyToolsExecuted != nil &&
				p.readOnlyToolsExecuted.Load() == 0 &&
				len(toolSpecs) > 0 &&
				!verifyReprompted &&
				!isFinalTurn &&
				parseVerifyResult(resp.Content).Verified {
				verifyReprompted = true
				messages = append(messages,
					core.ChatMessage{
						Role:             "assistant",
						Content:          resp.Content,
						ReasoningContent: replayedReasoning,
					},
					core.ChatMessage{
						Role:    "user",
						Content: "Verification rejected: you returned verified=true without executing any read-only verification tool. You MUST invoke at least one read-only tool to independently verify host state before returning your final JSON verdict.",
					},
				)
				continue
			}
			return makeResult(resp.Content), nil
		}
		if isFinalTurn {
			// Reject attempted tool calls cleanly on the final turn without executing them.
			break
		}

		// Cap tool calls per turn so a single LLM response cannot fan out unboundedly.
		turnCalls := resp.ToolCalls
		if len(turnCalls) > maxToolCallsPerTurn {
			turnCalls = turnCalls[:maxToolCallsPerTurn]
		}

		// Preserve bounded ReasoningContent and bounded ToolCalls[].Arguments on multi-turn exchanges.
		messages = append(messages, core.ChatMessage{
			Role:             "assistant",
			Content:          resp.Content,
			ReasoningContent: replayedReasoning,
			ToolCalls:        boundToolCallsArgs(turnCalls, maxReplayedToolCallArgBytes),
		})

		toolCtx := ctx
		if p.phase == core.PhaseVerify {
			toolCtx = tools.WithFreshCollect(ctx)
		}
		results := e.executeToolsParallel(toolCtx, p.incidentID, turnCalls, p.allowAction, excludeUntrusted, p.allowedActions, p.targetScope, p.mutatingActionsSucceeded, p.readOnlyToolsExecuted, &usedUntrusted)
		for i, res := range results {
			call := turnCalls[i]
			rawOut := res.Content
			if !res.IsError && p.evidenceCollector != nil && !p.allowAction {
				p.evidenceCollector.ObserveToolOutput(call.Name, rawOut)
			}
			if excludeUntrusted {
				// Strip raw /proc/<pid>/cmdline fields from full JSON BEFORE truncation
				// so large (>16KB) tool outputs are never truncated into invalid JSON first.
				rawOut = stripCmdlineFromJSON(rawOut)
			}
			out := truncateString(rawOut, toolOutputCap)
			e.recordStep(ctx, p.nodeID, &core.AgentStep{
				IncidentID: p.incidentID,
				StepNum:    nextStep(stepNum),
				Phase:      p.phase,
				ToolName:   call.Name,
				ToolArgs:   truncateString(e.redactText(call.Arguments), 4096),
				ToolOutput: truncateString(e.redactText(out), toolOutputCap),
				DurationMS: res.DurationMS,
			})
			msgContent := out
			if _, isPartial := partialUntrustedTools[call.Name]; isPartial {
				if injReason := detectUntrustedToolInjection(rawOut); injReason != "" {
					addSignal(call.Name, injReason)
					slog.Warn("prompt injection signals detected in pass-2 tool output",
						"incident_id", p.incidentID,
						"node_id", p.nodeID,
						"tool", call.Name,
						"reason", injReason,
					)
				}
				// Wrap telemetry tools carrying attacker-influenced strings in every phase (including PhaseResolve).
				msgContent = wrapUntrustedToolOutput(call.Name, msgContent)
			} else if !excludeUntrusted {
				if _, isUntrusted := untrustedContentTools[call.Name]; isUntrusted {
					if injReason := detectUntrustedToolInjection(rawOut); injReason != "" {
						addSignal(call.Name, injReason)
						slog.Warn("prompt injection signals detected in pass-2 tool output",
							"incident_id", p.incidentID,
							"node_id", p.nodeID,
							"tool", call.Name,
							"reason", injReason,
						)
					}
					// Wrap attacker-controlled tool outputs with breakout escaping in read-only phases.
					msgContent = wrapUntrustedToolOutput(call.Name, msgContent)
				}
			}
			messages = append(messages, core.ChatMessage{
				Role:       "tool",
				ToolCallID: call.ID,
				Name:       call.Name,
				Content:    msgContent,
			})
		}
	}

	return makeResult(""), fmt.Errorf("agent loop reached max turns (%d) in phase %s", loopTurns, p.phase)
}

func (e *Engine) effectiveAIMode(router *llm.Router) string {
	if router != nil {
		return router.Config().EffectiveAIMode()
	}
	return core.AIModeBalanced
}

func isCriticalOrIntrusionIncident(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(inc.Source)) {
	case "intrusion", "mayday", "tamper", "persistence":
		return true
	}
	return false
}

// isProtectedSecurityIncident reports whether inc belongs to vigil's Protected Security Core
// that ALWAYS receives LLM analysis regardless of the eco/balanced/deep AI mode.
func isProtectedSecurityIncident(inc *core.Incident) bool {
	if inc == nil {
		return false
	}
	if isCriticalOrIntrusionIncident(inc) {
		return true
	}
	src := strings.ToLower(strings.TrimSpace(inc.Source))
	if src == "cron" {
		return true
	}
	fp := strings.ToLower(strings.TrimSpace(inc.Fingerprint))
	for _, pfx := range []string{
		"mayday:", "canary:", "tamper:", "rootkit:", "extra_uid0:",
		"log_integrity:", "log_tampering:", "persistence:",
		"binary_sha256:", "binary_tamper:", "chain_tamper:", "node_identity_",
		"cron_suspicious:", "ssh_non_owner_login:", "docker_risk:",
		"open_proxy:", "ssrf:", "heartbeat_timeout:", "http_flood:",
	} {
		if strings.HasPrefix(fp, pfx) {
			if pfx == "http_flood:" && !strings.HasSuffix(fp, ":global") {
				continue
			}
			return true
		}
	}
	if src == "survival" && (strings.HasSuffix(fp, ":oom") || strings.Contains(fp, ":oom:")) {
		return true
	}
	if strings.HasPrefix(fp, "path_traversal:") && !isDDOSPathTraversalWithoutSuccess(inc) {
		return true
	}
	return false
}

func aiModePolicyFor(mode, phase string, protected bool) (disableThinking bool, maxTokens, maxTurns, maxToolBytes int) {
	switch mode {
	case core.AIModeDeep:
		if phase == core.PhaseChat {
			return false, chatMaxTokens, defaultMaxTurns, defaultMaxToolOutputBytes
		}
		return false, 0, defaultMaxTurns, defaultMaxToolOutputBytes
	case core.AIModeEco:
		switch phase {
		case core.PhaseTriage:
			if protected {
				return false, 2048, 5, 8192
			}
			return true, 1536, 4, 8192
		case core.PhaseHunt:
			return false, 2048, 5, 8192
		case core.PhaseVuln:
			if protected {
				return false, 2048, 4, 8192
			}
			return true, 1536, 4, 8192
		case core.PhaseResolve:
			return true, 1536, 4, 8192
		case core.PhaseVerify:
			return true, 512, 3, 8192
		case core.PhaseChat:
			return true, 2048, 5, 8192
		default:
			return true, 1536, 4, 8192
		}
	default: // core.AIModeBalanced
		switch phase {
		case core.PhaseTriage:
			if protected {
				return false, 3072, 6, 12288
			}
			return true, 2048, 5, 12288
		case core.PhaseHunt:
			return false, 3072, 6, 12288
		case core.PhaseVuln:
			if protected {
				return false, 3072, 5, 12288
			}
			return true, 2048, 5, 12288
		case core.PhaseResolve:
			return true, defaultMaxTokens, 5, 12288
		case core.PhaseVerify:
			return true, 768, 3, 8192
		case core.PhaseChat:
			return false, chatMaxTokens, 6, 12288
		default:
			return true, 2048, 5, 12288
		}
	}
}

func messageByteSize(m core.ChatMessage) int {
	n := len(m.Role) + len(m.Content) + len(m.ReasoningContent) + len(m.ToolCallID) + len(m.Name)
	for _, tc := range m.ToolCalls {
		n += len(tc.ID) + len(tc.Name) + len(tc.Arguments)
	}
	return n
}

func totalMessagesByteSize(systemBytes int, msgs []core.ChatMessage) int {
	total := systemBytes
	for _, m := range msgs {
		total += messageByteSize(m)
	}
	return total
}

func compactToolCallArguments(raw string, maxBytes int) string {
	if maxBytes <= 0 || len(raw) <= maxBytes {
		return raw
	}
	// Preserve valid JSON when truncating replayed tool_calls[].arguments so strict
	// OpenAI-compatible APIs do not reject subsequent turns with HTTP 400.
	const wrapperOverhead = 48
	previewCap := maxBytes - wrapperOverhead
	if previewCap < 16 {
		return `{"_truncated":true}`
	}
	b, err := json.Marshal(struct {
		Truncated string `json:"_truncated"`
	}{
		Truncated: truncateString(raw, previewCap),
	})
	if err != nil || len(b) > maxBytes {
		return `{"_truncated":true}`
	}
	return string(b)
}

func boundToolCallsArgs(calls []core.ToolCall, maxBytes int) []core.ToolCall {
	if len(calls) == 0 || maxBytes <= 0 {
		return calls
	}
	needsCopy := false
	for _, tc := range calls {
		if len(tc.Arguments) > maxBytes {
			needsCopy = true
			break
		}
	}
	if !needsCopy {
		return calls
	}
	cloned := make([]core.ToolCall, len(calls))
	for i, tc := range calls {
		tc.Arguments = compactToolCallArguments(tc.Arguments, maxBytes)
		cloned[i] = tc
	}
	return cloned
}

// compactToolContent truncates tool outputs while preserving the enclosing
// <untrusted_tool_output ...> ... </untrusted_tool_output> isolation boundary.
func compactToolContent(content string, maxBytes int, prefix string) string {
	const closeTag = "\n</untrusted_tool_output>"
	if strings.HasPrefix(content, "<untrusted_tool_output") && strings.HasSuffix(content, closeTag) {
		if headerEnd := strings.IndexByte(content, '\n'); headerEnd > 0 && headerEnd < len(content)-len(closeTag) {
			openTag := content[:headerEnd+1]
			inner := content[headerEnd+1 : len(content)-len(closeTag)]
			innerBudget := maxBytes - len(openTag) - len(closeTag) - len(prefix)
			if innerBudget < 64 {
				innerBudget = 64
			}
			return openTag + prefix + truncateString(inner, innerBudget) + closeTag
		}
	}
	return prefix + truncateString(content, maxBytes)
}

// compactMessagesToBudget trims older tool outputs, reasoning content, and oversized
// ToolCalls[].Arguments when cumulative context size exceeds maxBytes while preserving
// the most recent turn intact and keeping </untrusted_tool_output> delimiters closed.
func compactMessagesToBudget(systemBytes int, msgs []core.ChatMessage, maxBytes int) []core.ChatMessage {
	if maxBytes <= 0 {
		return msgs
	}
	// Always cap absurdly oversized ToolCalls[].Arguments even before hitting total maxBytes.
	for i := range msgs {
		if len(msgs[i].ToolCalls) > 0 {
			msgs[i].ToolCalls = boundToolCallsArgs(msgs[i].ToolCalls, maxReplayedToolCallArgBytes)
		}
	}
	if totalMessagesByteSize(systemBytes, msgs) <= maxBytes {
		return msgs
	}
	// Find start of the most recent assistant/tool exchange so we preserve it if possible.
	recentStart := len(msgs)
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "assistant" {
			recentStart = i
			break
		}
	}
	// Pass 1: compact older tool outputs (before recentStart) to 512 bytes, bound older tool args, and drop older reasoning.
	for i := 0; i < recentStart && totalMessagesByteSize(systemBytes, msgs) > maxBytes; i++ {
		if msgs[i].Role == "tool" && len(msgs[i].Content) > 512 {
			msgs[i].Content = compactToolContent(msgs[i].Content, 512, "[compacted earlier tool output] ")
		}
		if len(msgs[i].ToolCalls) > 0 {
			msgs[i].ToolCalls = boundToolCallsArgs(msgs[i].ToolCalls, 512)
		}
		if msgs[i].ReasoningContent != "" {
			msgs[i].ReasoningContent = ""
		}
	}
	// Pass 2: if still over budget, compact even recent tool outputs down to 2 KiB and tool args to 512 B.
	for i := 0; i < len(msgs) && totalMessagesByteSize(systemBytes, msgs) > maxBytes; i++ {
		if msgs[i].Role == "tool" && len(msgs[i].Content) > 2048 {
			msgs[i].Content = compactToolContent(msgs[i].Content, 2048, "")
		}
		if len(msgs[i].ToolCalls) > 0 {
			msgs[i].ToolCalls = boundToolCallsArgs(msgs[i].ToolCalls, 512)
		}
		if msgs[i].ReasoningContent != "" {
			msgs[i].ReasoningContent = ""
		}
	}
	// Pass 3: if STILL over budget (e.g. many large tool call arg payloads), trim tool args to minimal stub.
	for i := 0; i < len(msgs) && totalMessagesByteSize(systemBytes, msgs) > maxBytes; i++ {
		if len(msgs[i].ToolCalls) > 0 {
			msgs[i].ToolCalls = boundToolCallsArgs(msgs[i].ToolCalls, 32)
		}
	}
	return msgs
}

func (e *Engine) executeToolsParallel(
	ctx context.Context,
	incidentID string,
	calls []core.ToolCall,
	allowAction, excludeUntrusted bool,
	allowedActions map[string]struct{},
	targetScope *actionTargetScope,
	mutatingSucceeded *atomic.Int32,
	readOnlyExecuted *atomic.Int32,
	usedUntrustedTool *atomic.Bool,
) []core.ToolResult {
	results := make([]core.ToolResult, len(calls))
	if e.tools == nil {
		for i, c := range calls {
			results[i] = core.ToolResult{
				CallID:  c.ID,
				Name:    c.Name,
				Content: "error: tool registry not configured",
				IsError: true,
			}
		}
		return results
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(e.toolConcurrency)
	for i, c := range calls {
		i, c := i, c
		g.Go(func() error {
			if err := gctx.Err(); err != nil {
				results[i] = core.ToolResult{
					CallID:  c.ID,
					Name:    c.Name,
					Content: "canceled: " + err.Error(),
					IsError: true,
				}
				return nil
			}
			if excludeUntrusted {
				if _, blocked := phaseResolveExcludedReadTools[c.Name]; blocked {
					results[i] = core.ToolResult{
						CallID:  c.ID,
						Name:    c.Name,
						Content: fmt.Sprintf("error: tool %q is excluded during action-capable phase", c.Name),
						IsError: true,
					}
					return nil
				}
			}
			if usedUntrustedTool != nil {
				_, isUntrusted := untrustedContentTools[c.Name]
				_, isPartial := partialUntrustedTools[c.Name]
				if isUntrusted || isPartial {
					usedUntrustedTool.Store(true)
				}
			}
			callAllow := allowAction
			isMutatingAction := false
			isReadOnlyTool := false
			if t, ok := e.tools.Get(c.Name); ok {
				if t.Spec().Mode == core.ToolModeReadOnly {
					isReadOnlyTool = true
				} else if callAllow && t.Spec().Mode == core.ToolModeAction {
					isMutatingAction = c.Name != "save_evidence"
					if len(allowedActions) > 0 {
						if _, permitted := allowedActions[c.Name]; !permitted {
							results[i] = core.ToolResult{
								CallID:  c.ID,
								Name:    c.Name,
								Content: fmt.Sprintf("error: action tool %q is not permitted for the approved action scope", c.Name),
								IsError: true,
							}
							return nil
						}
					}
					// Strictly decode & canonicalize lowercase JSON keys ONCE before validation and dispatch,
					// preventing case-folding / duplicate-key parser differentials.
					_, canonArgs, argErr := policy.DecodeStrictLowerArgs(json.RawMessage(c.Arguments))
					if argErr != nil {
						results[i] = core.ToolResult{
							CallID:  c.ID,
							Name:    c.Name,
							Content: fmt.Sprintf("error: action tool %q rejected arguments: %v", c.Name, argErr),
							IsError: true,
						}
						return nil
					}
					c.Arguments = string(canonArgs)

					if targetScope != nil {
						if err := targetScope.verifyActionCall(gctx, e.store, incidentID, c); err != nil {
							results[i] = core.ToolResult{
								CallID:  c.ID,
								Name:    c.Name,
								Content: err.Error(),
								IsError: true,
							}
							return nil
						}
					}
					if incidentID != "" {
						injected, injErr := injectIncidentIDArg(c.Arguments, incidentID)
						if injErr != nil {
							results[i] = core.ToolResult{
								CallID:  c.ID,
								Name:    c.Name,
								Content: fmt.Sprintf("error: action tool %q rejected incident_id injection: %v", c.Name, injErr),
								IsError: true,
							}
							return nil
						}
						c.Arguments = injected
					}
				}
			}
			res := e.tools.Execute(gctx, c, callAllow)
			results[i] = res
			if callAllow && isMutatingAction && !res.IsError && mutatingSucceeded != nil {
				mutatingSucceeded.Add(1)
			}
			if isReadOnlyTool && !res.IsError && readOnlyExecuted != nil {
				readOnlyExecuted.Add(1)
			}
			return nil
		})
	}
	_ = g.Wait()
	return results
}

func injectIncidentIDArg(rawArgs, incidentID string) (string, error) {
	incidentID = strings.TrimSpace(incidentID)
	obj, canon, err := policy.DecodeStrictLowerArgs(json.RawMessage(rawArgs))
	if err != nil {
		return "", err
	}
	if incidentID == "" {
		return string(canon), nil
	}
	obj["incident_id"] = incidentID
	b, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// --- Persistence & event helpers ---

func (e *Engine) ensureIncidentDefaults(inc *core.Incident) {
	now := time.Now().UTC()
	if inc.ID == "" {
		inc.ID = newID("inc")
	}
	if inc.Status == "" {
		inc.Status = core.IncidentStatusOpen
	}
	if inc.Severity == "" {
		inc.Severity = core.SeverityWarn
	}
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	inc.UpdatedAt = now
}

func (e *Engine) recordStep(ctx context.Context, nodeID string, step *core.AgentStep) {
	if step.ID == "" {
		step.ID = newID("stp")
	}
	if step.CreatedAt.IsZero() {
		step.CreatedAt = time.Now().UTC()
	}
	if e.store != nil {
		_ = e.store.SaveAgentStep(ctx, step)
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "agent_step",
			NodeID:     nodeID,
			IncidentID: step.IncidentID,
			Payload:    *step,
			TS:         step.CreatedAt,
		})
	}
}

func (e *Engine) saveAndPublishIncident(ctx context.Context, inc *core.Incident) {
	if inc.UpdatedAt.IsZero() {
		inc.UpdatedAt = time.Now().UTC()
	}
	if e.store != nil {
		if err := e.store.SaveIncident(ctx, inc); err != nil {
			if errors.Is(err, context.Canceled) {
				slog.Debug("agent: save incident canceled", "incident_id", inc.ID, "err", err)
			} else {
				slog.Warn("agent: save incident failed", "incident_id", inc.ID, "err", err)
			}
		}
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     inc.NodeID,
			IncidentID: inc.ID,
			Payload:    *inc,
			TS:         inc.UpdatedAt,
		})
	}
}

func isActiveIncidentStatus(st string) bool {
	return st == core.IncidentStatusOpen || st == core.IncidentStatusResolving
}

func severityRank(s core.Severity) int {
	switch s {
	case core.SeverityCritical:
		return 4
	case core.SeverityHigh:
		return 3
	case core.SeverityWarn:
		return 2
	case core.SeverityInfo:
		return 1
	default:
		return 0
	}
}

// saveTriageAndPublishIncident persists triage/assessment updates using narrow
// IncidentAtomicStore.SaveTriageResult when the incident already exists so concurrent
// Resolve, Mute, Escalation, or TGMessageID writes are never clobbered.
func (e *Engine) saveTriageAndPublishIncident(ctx context.Context, inc *core.Incident) {
	if inc.UpdatedAt.IsZero() {
		inc.UpdatedAt = time.Now().UTC()
	}
	published := *inc
	if e.store != nil {
		existing, getErr := e.store.GetIncident(ctx, inc.ID)
		rowExists := getErr == nil && existing != nil
		if rowExists && !isActiveIncidentStatus(existing.Status) {
			// Concurrent resolve/contain/mute/ignore already closed this incident;
			// never overwrite or re-open it.
			return
		}
		if rowExists {
			if existing.Status != "" {
				published.Status = existing.Status
			}
			if existing.TGMessageID != 0 {
				published.TGMessageID = existing.TGMessageID
			}
			if severityRank(existing.Severity) > severityRank(published.Severity) {
				published.Severity = existing.Severity
			}
		}
		usedAtomic := false
		if atomicStore, ok := e.store.(core.IncidentAtomicStore); ok && rowExists {
			usedAtomic = true
			if err := atomicStore.SaveTriageResult(ctx, *inc); err != nil {
				if errors.Is(err, context.Canceled) {
					slog.Debug("agent: atomic save triage canceled", "incident_id", inc.ID, "err", err)
				} else {
					slog.Warn("agent: atomic save triage failed", "incident_id", inc.ID, "err", err)
				}
			}
		}
		if !usedAtomic {
			toSave := published
			if rowExists {
				// Non-atomic store fallback: preserve immutable/concurrently-updated columns on existing row.
				if !existing.CreatedAt.IsZero() {
					toSave.CreatedAt = existing.CreatedAt
				}
				if existing.Title != "" && toSave.Title == "" {
					toSave.Title = existing.Title
				}
				if existing.Fingerprint != "" {
					toSave.Fingerprint = existing.Fingerprint
				}
			}
			if err := e.store.SaveIncident(ctx, &toSave); err != nil {
				if errors.Is(err, context.Canceled) {
					slog.Debug("agent: save incident canceled", "incident_id", inc.ID, "err", err)
				} else {
					slog.Warn("agent: save incident failed", "incident_id", inc.ID, "err", err)
				}
			}
		}
	}
	if e.bus != nil {
		e.bus.Publish(core.BusEvent{
			Type:       "incident_updated",
			NodeID:     published.NodeID,
			IncidentID: published.ID,
			Payload:    published,
			TS:         published.UpdatedAt,
		})
	}
}

func nextStep(n *int) int {
	*n++
	return *n
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}
