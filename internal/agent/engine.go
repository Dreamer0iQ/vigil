// Package agent implements vigil's dual-pass prompt-injection-guarded AI engine
// for incident triage, threat hunting, vulnerability assessment, remediation, and chat.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"vigil/internal/core"
	"vigil/internal/llm"
	"vigil/internal/policy"
)

const (
	defaultMaxTurns           = 8
	defaultToolConcurrency    = 8
	defaultMaxToolOutputBytes = 16384
	maxSanitizeInputBytes     = 24576
)

// untrustedContentTools return raw attacker-controlled content (logs, HTTP bodies, arbitrary config)
// and are excluded during action-capable phases to preserve dual-pass prompt-injection isolation.
var untrustedContentTools = map[string]struct{}{
	"read_logs":           {},
	"http_probe":          {},
	"read_config_snippet": {},
}

// ErrPaused is returned when a workflow is invoked while the agent kill switch is paused.
var ErrPaused = errors.New("agent engine is paused")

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
	Summary           string                 `json:"summary"`
	CanResolve        bool                   `json:"can_resolve"`
	RecommendedAction core.RecommendedAction `json:"recommended_action"`
	ProposedPlan      string                 `json:"proposed_plan"`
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
// graceful budget fallback, and an immediate kill switch.
type Engine struct {
	routerMu sync.RWMutex
	router   *llm.Router

	tools    core.ToolRegistry
	store    core.Store
	bus      core.EventBus
	redactor *policy.Redactor

	maxTurns           int
	toolConcurrency    int
	maxToolOutputBytes int

	paused atomic.Bool

	activeMu sync.Mutex
	nextRun  uint64
	active   map[uint64]context.CancelFunc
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
		maxTurns:           defaultMaxTurns,
		toolConcurrency:    defaultToolConcurrency,
		maxToolOutputBytes: defaultMaxToolOutputBytes,
		active:             make(map[uint64]context.CancelFunc),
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
	incidentID, nodeID, phase, systemPrompt, hostPrefix, userPrompt string,
	allowAction bool,
	allowedActions map[string]struct{},
	escalate bool,
	stepNum *int,
) (string, error) {
	excludeUntrusted := allowAction || phase == core.PhaseResolve
	var toolSpecs []core.ToolSpec
	if e.tools != nil {
		for _, sp := range e.tools.List(core.ToolModeReadOnly) {
			if excludeUntrusted {
				if _, blocked := untrustedContentTools[sp.Name]; blocked {
					continue
				}
			}
			toolSpecs = append(toolSpecs, sp)
		}
		if allowAction && len(allowedActions) > 0 {
			for _, sp := range e.tools.List(core.ToolModeAction) {
				if _, ok := allowedActions[sp.Name]; ok {
					toolSpecs = append(toolSpecs, sp)
				}
			}
		}
		sort.Slice(toolSpecs, func(i, j int) bool { return toolSpecs[i].Name < toolSpecs[j].Name })
	}

	// Prompt-cache-friendly order: pinned system prompt -> stable host/trust prefix -> dynamic user prompt.
	messages := make([]core.ChatMessage, 0, 4)
	if hostPrefix != "" {
		messages = append(messages, core.ChatMessage{
			Role:    "user",
			Content: hostPrefix,
		})
	}
	messages = append(messages, core.ChatMessage{
		Role:    "user",
		Content: userPrompt,
	})

	for turn := 0; turn < e.maxTurns; turn++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		// Omit tools on the final turn so the model synthesizes a final answer
		// instead of issuing tool calls whose outputs it will never observe.
		turnTools := toolSpecs
		isFinalTurn := turn == e.maxTurns-1
		if isFinalTurn {
			turnTools = nil
		}

		start := time.Now()
		resp, err := router.Complete(ctx, core.LLMRequest{
			System:   systemPrompt,
			Messages: messages,
			Tools:    turnTools,
		}, phase, escalate)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			return "", err
		}

		e.recordStep(ctx, nodeID, &core.AgentStep{
			IncidentID:   incidentID,
			StepNum:      nextStep(stepNum),
			Phase:        phase,
			ToolOutput:   truncateString(resp.Content, e.maxToolOutputBytes),
			Reasoning:    resp.ReasoningContent,
			TokensIn:     resp.TokensIn,
			TokensOut:    resp.TokensOut,
			CachedTokens: resp.CachedTokens,
			CostUSD:      resp.CostUSD,
			DurationMS:   dur,
		})

		if len(resp.ToolCalls) == 0 {
			return resp.Content, nil
		}
		if isFinalTurn {
			// Do not execute tools on the final turn or return mid-loop tool narration as a verdict.
			break
		}

		// Preserve ReasoningContent verbatim on multi-turn tool-call exchanges.
		messages = append(messages, core.ChatMessage{
			Role:             "assistant",
			Content:          resp.Content,
			ReasoningContent: resp.ReasoningContent,
			ToolCalls:        resp.ToolCalls,
		})

		results := e.executeToolsParallel(ctx, resp.ToolCalls, allowAction, excludeUntrusted, allowedActions)
		for i, res := range results {
			call := resp.ToolCalls[i]
			out := truncateString(res.Content, e.maxToolOutputBytes)
			e.recordStep(ctx, nodeID, &core.AgentStep{
				IncidentID: incidentID,
				StepNum:    nextStep(stepNum),
				Phase:      phase,
				ToolName:   call.Name,
				ToolArgs:   truncateString(call.Arguments, 4096),
				ToolOutput: out,
				DurationMS: res.DurationMS,
			})
			messages = append(messages, core.ChatMessage{
				Role:       "tool",
				ToolCallID: call.ID,
				Name:       call.Name,
				Content:    out,
			})
		}
	}

	return "", fmt.Errorf("agent loop reached max turns (%d) in phase %s", e.maxTurns, phase)
}

func (e *Engine) executeToolsParallel(ctx context.Context, calls []core.ToolCall, allowAction, excludeUntrusted bool, allowedActions map[string]struct{}) []core.ToolResult {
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
				if _, blocked := untrustedContentTools[c.Name]; blocked {
					results[i] = core.ToolResult{
						CallID:  c.ID,
						Name:    c.Name,
						Content: fmt.Sprintf("error: tool %q is excluded during action-capable phase", c.Name),
						IsError: true,
					}
					return nil
				}
			}
			callAllow := allowAction
			if callAllow && len(allowedActions) > 0 {
				if t, ok := e.tools.Get(c.Name); ok && t.Spec().Mode == core.ToolModeAction {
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
			}
			results[i] = e.tools.Execute(gctx, c, callAllow)
			return nil
		})
	}
	_ = g.Wait()
	return results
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
			log.Printf("agent: save incident %s failed: %v", inc.ID, err)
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

func nextStep(n *int) int {
	*n++
	return *n
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}
