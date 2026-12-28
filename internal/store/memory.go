package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

type eventKey struct {
	nodeID string
	seq    int64
}

type metricsEntry struct {
	id      int64
	nodeID  string
	ts      time.Time
	payload []byte
}

// MemoryStore is a thread-safe in-memory implementation of core.Store matching PostgresStore
// and SQLiteStore semantics for fast unit tests without external database dependencies.
type MemoryStore struct {
	mu sync.RWMutex

	incidents  map[string]core.Incident
	agentSteps map[string]core.AgentStep
	actions    map[string]core.ActionRecord
	trustRules map[string]core.TrustRule
	baselines  map[string]core.Baseline
	vulns      map[string]core.VulnFinding
	nodes      map[string]core.NodeInfo
	snapshots  map[string]core.NodeSnapshot
	eventChain map[eventKey]core.SignedEvent
	llmUsage   map[string]core.LLMUsage
	evidence   map[string]core.EvidenceItem
	metrics    []metricsEntry
	metricsSeq int64
}

// NewMemoryStore initializes an empty thread-safe in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		incidents:  make(map[string]core.Incident),
		agentSteps: make(map[string]core.AgentStep),
		actions:    make(map[string]core.ActionRecord),
		trustRules: make(map[string]core.TrustRule),
		baselines:  make(map[string]core.Baseline),
		vulns:      make(map[string]core.VulnFinding),
		nodes:      make(map[string]core.NodeInfo),
		snapshots:  make(map[string]core.NodeSnapshot),
		eventChain: make(map[eventKey]core.SignedEvent),
		llmUsage:   make(map[string]core.LLMUsage),
		evidence:   make(map[string]core.EvidenceItem),
	}
}

// Ping always succeeds for an in-memory store.
func (m *MemoryStore) Ping(context.Context) error { return nil }

// Close is a no-op for an in-memory store.
func (m *MemoryStore) Close() error { return nil }

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func cloneIncident(inc core.Incident) core.Incident {
	inc.PlannedActions = clonePlannedActions(inc.PlannedActions)
	inc.CreatedAt = inc.CreatedAt.UTC()
	inc.UpdatedAt = inc.UpdatedAt.UTC()
	return inc
}

func cloneNode(n core.NodeInfo) core.NodeInfo {
	n.PendingBinaryUntil = cloneTimePtr(n.PendingBinaryUntil)
	n.LastHeartbeat = n.LastHeartbeat.UTC()
	n.UpdatedAt = n.UpdatedAt.UTC()
	return n
}

func cloneAction(rec core.ActionRecord) core.ActionRecord {
	rec.DeadmanExpiresAt = cloneTimePtr(rec.DeadmanExpiresAt)
	rec.UndoExpiresAt = cloneTimePtr(rec.UndoExpiresAt)
	rec.CreatedAt = rec.CreatedAt.UTC()
	return rec
}

func cloneTrustRule(r core.TrustRule) core.TrustRule {
	r.ExpiresAt = cloneTimePtr(r.ExpiresAt)
	r.CreatedAt = r.CreatedAt.UTC()
	return r
}

// --- Incidents ---

func isActiveIncidentStatus(status string) bool {
	return status == core.IncidentStatusOpen || status == core.IncidentStatusResolving
}

func (m *MemoryStore) SaveIncident(_ context.Context, inc *core.Incident) error {
	now := time.Now().UTC()
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	if inc.UpdatedAt.IsZero() {
		inc.UpdatedAt = now
	}
	if inc.Status == "" {
		inc.Status = core.IncidentStatusOpen
	}
	if inc.RecommendedAction == "" {
		inc.RecommendedAction = core.ActionNone
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	stored := cloneIncident(*inc)
	if existing, ok := m.incidents[inc.ID]; ok {
		if existing.NodeID != stored.NodeID {
			return fmt.Errorf("%w: incident %q belongs to another node", ErrCrossNodeConflict, inc.ID)
		}
		stored.CreatedAt = existing.CreatedAt
	}
	if stored.Fingerprint != "" && isActiveIncidentStatus(stored.Status) {
		for id, other := range m.incidents {
			if id == stored.ID {
				continue
			}
			if other.NodeID == stored.NodeID && other.Fingerprint == stored.Fingerprint && isActiveIncidentStatus(other.Status) {
				return fmt.Errorf("duplicate open incident fingerprint (%q, %q)", stored.NodeID, stored.Fingerprint)
			}
		}
	}
	m.incidents[inc.ID] = stored
	return nil
}

// UpsertSignalIncident atomically inserts a new open incident or updates only
// (title, evidence, updated_at, monotonic severity) on an existing open incident
// with the same (node_id, fingerprint), matching PostgresStore/SQLiteStore semantics.
func (m *MemoryStore) UpsertSignalIncident(_ context.Context, inc *core.Incident) (*core.Incident, bool, error) {
	now := time.Now().UTC()
	if inc.CreatedAt.IsZero() {
		inc.CreatedAt = now
	}
	if inc.UpdatedAt.IsZero() {
		inc.UpdatedAt = now
	}
	if inc.Status == "" {
		inc.Status = core.IncidentStatusOpen
	}
	if inc.RecommendedAction == "" {
		inc.RecommendedAction = core.ActionNone
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if inc.Fingerprint != "" {
		var matchID string
		var match core.Incident
		found := false
		for id, existing := range m.incidents {
			if existing.NodeID != inc.NodeID || existing.Fingerprint != inc.Fingerprint {
				continue
			}
			if !isActiveIncidentStatus(existing.Status) {
				continue
			}
			if !found || existing.UpdatedAt.After(match.UpdatedAt) {
				matchID = id
				match = existing
				found = true
			}
		}
		if found {
			incomingUpdated := inc.UpdatedAt.UTC()
			if inc.Source == "hub" && match.Source != "hub" {
				match.Source = inc.Source
				match.Title = inc.Title
				match.Severity = inc.Severity
				match.Verdict = inc.Verdict
				match.Summary = inc.Summary
				match.Evidence = inc.Evidence
				match.RecommendedAction = inc.RecommendedAction
				match.RiskLevel = inc.RiskLevel
				match.Status = core.IncidentStatusOpen
				match.UpdatedAt = incomingUpdated
			} else {
				if match.Status == core.IncidentStatusOpen &&
					!incomingUpdated.Before(match.UpdatedAt) &&
					severityRank(inc.Severity) >= severityRank(match.Severity) {
					match.Title = inc.Title
					match.Evidence = inc.Evidence
					match.UpdatedAt = incomingUpdated
				}
				if severityRank(inc.Severity) > severityRank(match.Severity) {
					match.Severity = inc.Severity
				}
			}
			m.incidents[matchID] = match
			cp := cloneIncident(match)
			return &cp, false, nil
		}
	}

	stored := cloneIncident(*inc)
	if existing, ok := m.incidents[inc.ID]; ok {
		stored.CreatedAt = existing.CreatedAt
	}
	m.incidents[inc.ID] = stored
	cp := cloneIncident(stored)
	return &cp, true, nil
}

func severityRank(s core.Severity) int {
	switch s {
	case core.SeverityInfo:
		return 1
	case core.SeverityWarn:
		return 2
	case core.SeverityHigh:
		return 3
	case core.SeverityCritical:
		return 4
	default:
		return 0
	}
}

func (m *MemoryStore) GetIncident(_ context.Context, id string) (*core.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inc, ok := m.incidents[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := cloneIncident(inc)
	return &cp, nil
}

func (m *MemoryStore) GetIncidentByFingerprint(_ context.Context, nodeID, fingerprint string) (*core.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *core.Incident
	for _, inc := range m.incidents {
		if inc.NodeID != nodeID || inc.Fingerprint != fingerprint {
			continue
		}
		if best == nil {
			cp := cloneIncident(inc)
			best = &cp
			continue
		}
		incActive := isActiveIncidentStatus(inc.Status)
		bestActive := isActiveIncidentStatus(best.Status)
		if (incActive && !bestActive) || (incActive == bestActive && inc.UpdatedAt.After(best.UpdatedAt)) {
			cp := cloneIncident(inc)
			best = &cp
		}
	}
	if best == nil {
		return nil, core.ErrNotFound
	}
	return best, nil
}

func (m *MemoryStore) ListIncidents(_ context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.Incident
	for _, inc := range m.incidents {
		if filter.NodeID != "" && inc.NodeID != filter.NodeID {
			continue
		}
		if filter.Status != "" && inc.Status != filter.Status {
			continue
		}
		if filter.Severity != "" && inc.Severity != filter.Severity {
			continue
		}
		if filter.Source != "" && inc.Source != filter.Source {
			continue
		}
		out = append(out, cloneIncident(inc))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if filter.Limit > 0 {
		if filter.Offset > 0 {
			if filter.Offset >= len(out) {
				return nil, nil
			}
			out = out[filter.Offset:]
		}
		if filter.Limit < len(out) {
			out = out[:filter.Limit]
		}
	}
	return out, nil
}

// CountIncidentsByStatus returns incident counts grouped by status.
func (m *MemoryStore) CountIncidentsByStatus(_ context.Context) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	counts := make(map[string]int)
	for _, inc := range m.incidents {
		counts[inc.Status]++
	}
	return counts, nil
}

// CountOpenCriticalIncidents returns the count of critical or compromise incidents
// in open or resolving status.
func (m *MemoryStore) CountOpenCriticalIncidents(_ context.Context) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, inc := range m.incidents {
		if (inc.Severity == core.SeverityCritical || inc.Verdict == core.VerdictCompromise) && isActiveIncidentStatus(inc.Status) {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) UpdateIncidentStatus(_ context.Context, id, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inc, ok := m.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.Status = status
	inc.UpdatedAt = time.Now().UTC()
	m.incidents[id] = inc
	return nil
}

// ResolveIncidentsByFingerprint marks active (open/resolving) incidents for nodeID whose
// fingerprint starts with fingerprintPrefix as resolved.
func (m *MemoryStore) ResolveIncidentsByFingerprint(_ context.Context, nodeID, fingerprintPrefix string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	fingerprintPrefix = strings.TrimSpace(fingerprintPrefix)
	if nodeID == "" || fingerprintPrefix == "" {
		return 0, nil
	}
	now := time.Now().UTC()
	var count int64
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, inc := range m.incidents {
		if inc.NodeID == nodeID && isActiveIncidentStatus(inc.Status) && strings.HasPrefix(inc.Fingerprint, fingerprintPrefix) {
			inc.Status = core.IncidentStatusResolved
			inc.UpdatedAt = now
			m.incidents[id] = inc
			count++
		}
	}
	return count, nil
}

// UpdateIncidentTGMessageID updates only tg_message_id for an incident without
// clobbering concurrent status, severity, triage, or evidence fields.
func (m *MemoryStore) UpdateIncidentTGMessageID(_ context.Context, id string, msgID int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	inc, ok := m.incidents[id]
	if !ok {
		return core.ErrNotFound
	}
	inc.TGMessageID = int64(msgID)
	m.incidents[id] = inc
	return nil
}

// UpdateActiveIncidentTitle updates only title for an active ('open' or 'resolving')
// incident without touching closed/muted/ignored rows.
func (m *MemoryStore) UpdateActiveIncidentTitle(_ context.Context, id, title string) error {
	trimmed := strings.TrimSpace(title)
	if trimmed == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	inc, ok := m.incidents[id]
	if !ok || (inc.Status != core.IncidentStatusOpen && inc.Status != core.IncidentStatusResolving) {
		return nil
	}
	inc.Title = trimmed
	m.incidents[id] = inc
	return nil
}

// ClaimIncidentForResolve atomically transitions an incident from 'open' to 'resolving'.
func (m *MemoryStore) ClaimIncidentForResolve(_ context.Context, id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inc, ok := m.incidents[id]
	if !ok || inc.Status != core.IncidentStatusOpen {
		return false, nil
	}
	inc.Status = core.IncidentStatusResolving
	inc.UpdatedAt = time.Now().UTC()
	m.incidents[id] = inc
	return true, nil
}

// ResetOrphanedResolvingIncidents resets stuck 'resolving' incidents back to 'open'.
func (m *MemoryStore) ResetOrphanedResolvingIncidents(_ context.Context) (int64, error) {
	now := time.Now().UTC()
	var count int64
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, inc := range m.incidents {
		if inc.Status == core.IncidentStatusResolving {
			inc.Status = core.IncidentStatusOpen
			inc.UpdatedAt = now
			m.incidents[id] = inc
			count++
		}
	}
	return count, nil
}

// SaveTriageResult updates triage and planning fields with monotonic severity
// upgrade only when the incident is still open.
func (m *MemoryStore) SaveTriageResult(ctx context.Context, inc core.Incident) error {
	_, err := m.SaveTriageResultIfOpen(ctx, inc)
	return err
}

// SaveTriageResultIfOpen updates triage and planning fields with monotonic severity
// upgrade only when the incident is still 'open'.
func (m *MemoryStore) SaveTriageResultIfOpen(_ context.Context, inc core.Incident) (bool, error) {
	updatedAt := inc.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	} else {
		updatedAt = updatedAt.UTC()
	}
	recAction := inc.RecommendedAction
	if recAction == "" {
		recAction = core.ActionNone
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.incidents[inc.ID]
	if !ok || existing.Status != core.IncidentStatusOpen {
		return false, nil
	}
	existing.Summary = inc.Summary
	existing.Verdict = inc.Verdict
	existing.CanResolve = inc.CanResolve
	existing.RecommendedAction = recAction
	existing.ProposedPlan = inc.ProposedPlan
	existing.PlannedActions = clonePlannedActions(inc.PlannedActions)
	existing.RiskLevel = inc.RiskLevel
	if updatedAt.After(existing.UpdatedAt) {
		existing.UpdatedAt = updatedAt
	}
	if severityRank(inc.Severity) > severityRank(existing.Severity) {
		existing.Severity = inc.Severity
	}
	m.incidents[inc.ID] = existing
	return true, nil
}

// SaveResolvingSummary annotates summary on an incident currently in 'resolving' state.
func (m *MemoryStore) SaveResolvingSummary(_ context.Context, id, summary string, updatedAt time.Time) (bool, error) {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	} else {
		updatedAt = updatedAt.UTC()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.incidents[id]
	if !ok || existing.Status != core.IncidentStatusResolving {
		return false, nil
	}
	existing.Summary = summary
	if updatedAt.After(existing.UpdatedAt) {
		existing.UpdatedAt = updatedAt
	}
	m.incidents[id] = existing
	return true, nil
}

// ListActiveTamperIncidents returns active ('open'/'resolving') incidents matching
// nodeID and fingerprints without loading full evidence blobs.
func (m *MemoryStore) ListActiveTamperIncidents(_ context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	nodeID = strings.TrimSpace(nodeID)
	fps := dedupeStrings(fingerprints)
	if nodeID == "" || len(fps) == 0 {
		return nil, nil
	}
	fpSet := make(map[string]struct{}, len(fps))
	for _, fp := range fps {
		fpSet[fp] = struct{}{}
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.Incident
	for _, inc := range m.incidents {
		if inc.NodeID != nodeID || !isActiveIncidentStatus(inc.Status) {
			continue
		}
		if _, ok := fpSet[inc.Fingerprint]; !ok {
			continue
		}
		cp := cloneIncident(inc)
		cp.Evidence = ""
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) DeleteIncident(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.incidents[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.incidents, id)
	return nil
}

// --- Agent steps ---

func (m *MemoryStore) SaveAgentStep(_ context.Context, step *core.AgentStep) error {
	if step.CreatedAt.IsZero() {
		step.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.agentSteps[step.ID]; ok {
		existing.ToolOutput = step.ToolOutput
		existing.Reasoning = step.Reasoning
		existing.TokensIn = step.TokensIn
		existing.TokensOut = step.TokensOut
		existing.CachedTokens = step.CachedTokens
		existing.CostUSD = step.CostUSD
		existing.DurationMS = step.DurationMS
		m.agentSteps[step.ID] = existing
		return nil
	}
	cp := *step
	cp.CreatedAt = cp.CreatedAt.UTC()
	m.agentSteps[step.ID] = cp
	return nil
}

func (m *MemoryStore) ListAgentSteps(_ context.Context, incidentID string) ([]core.AgentStep, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.AgentStep
	for _, st := range m.agentSteps {
		if st.IncidentID == incidentID {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StepNum != out[j].StepNum {
			return out[i].StepNum < out[j].StepNum
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// --- Audit actions ---

func (m *MemoryStore) SaveAction(_ context.Context, rec *core.ActionRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = core.ActionStatusApplied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.actions[rec.ID]; ok {
		if existing.NodeID != rec.NodeID {
			return fmt.Errorf("%w: action %q belongs to another node", ErrCrossNodeConflict, rec.ID)
		}
		existing.Status = rec.Status
		existing.SnapshotJSON = rec.SnapshotJSON
		existing.DeadmanExpiresAt = cloneTimePtr(rec.DeadmanExpiresAt)
		existing.UndoExpiresAt = cloneTimePtr(rec.UndoExpiresAt)
		m.actions[rec.ID] = existing
		return nil
	}
	m.actions[rec.ID] = cloneAction(*rec)
	return nil
}

func (m *MemoryStore) GetAction(_ context.Context, id string) (*core.ActionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.actions[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := cloneAction(rec)
	return &cp, nil
}

func (m *MemoryStore) ListActions(_ context.Context, incidentID, nodeID string, limit int) ([]core.ActionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.ActionRecord
	for _, rec := range m.actions {
		if incidentID != "" && rec.IncidentID != incidentID {
			continue
		}
		if nodeID != "" && rec.NodeID != nodeID {
			continue
		}
		out = append(out, cloneAction(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) ListExpiredDeadmanActions(_ context.Context, now time.Time) ([]core.ActionRecord, error) {
	cutoff := now.UTC()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.ActionRecord
	for _, rec := range m.actions {
		if rec.Status != core.ActionStatusApplied || rec.DeadmanExpiresAt == nil {
			continue
		}
		if !rec.DeadmanExpiresAt.After(cutoff) {
			out = append(out, cloneAction(rec))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeadmanExpiresAt.Before(*out[j].DeadmanExpiresAt)
	})
	return out, nil
}

// ListExpiredDeadmanActionsForNode returns expired applied Dead-Man's Switch actions
// scoped to nodeID (or legacy records with an empty node_id).
func (m *MemoryStore) ListExpiredDeadmanActionsForNode(_ context.Context, nodeID string, now time.Time) ([]core.ActionRecord, error) {
	cutoff := now.UTC()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.ActionRecord
	for _, rec := range m.actions {
		if rec.Status != core.ActionStatusApplied || rec.DeadmanExpiresAt == nil {
			continue
		}
		if rec.NodeID != nodeID && rec.NodeID != "" {
			continue
		}
		if !rec.DeadmanExpiresAt.After(cutoff) {
			out = append(out, cloneAction(rec))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeadmanExpiresAt.Before(*out[j].DeadmanExpiresAt)
	})
	return out, nil
}

func (m *MemoryStore) UpdateActionStatus(_ context.Context, id, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.actions[id]
	if !ok {
		return core.ErrNotFound
	}
	rec.Status = status
	m.actions[id] = rec
	return nil
}

// --- Trust rules ---

func (m *MemoryStore) saveTrustRuleLocked(rule *core.TrustRule) {
	if existing, ok := m.trustRules[rule.ID]; ok {
		existing.Scope = rule.Scope
		existing.MatchExpr = rule.MatchExpr
		existing.Note = rule.Note
		existing.ExpiresAt = cloneTimePtr(rule.ExpiresAt)
		m.trustRules[rule.ID] = existing
		return
	}
	m.trustRules[rule.ID] = cloneTrustRule(*rule)
}

func (m *MemoryStore) SaveTrustRule(_ context.Context, rule *core.TrustRule) error {
	if rule == nil {
		return fmt.Errorf("nil trust rule")
	}
	if err := core.ValidateTrustRuleMatchExpr(rule.MatchExpr); err != nil {
		return err
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saveTrustRuleLocked(rule)
	return nil
}

// SaveTrustRuleAndUpdateIncident validates rule, verifies incidentID exists, upserts rule,
// and updates incident status atomically under MemoryStore's write mutex.
func (m *MemoryStore) SaveTrustRuleAndUpdateIncident(_ context.Context, rule *core.TrustRule, incidentID, newStatus string) error {
	if rule == nil {
		return fmt.Errorf("nil trust rule")
	}
	if err := core.ValidateTrustRuleMatchExpr(rule.MatchExpr); err != nil {
		return err
	}
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	inc, ok := m.incidents[incidentID]
	if !ok {
		return core.ErrNotFound
	}
	inc.Status = newStatus
	inc.UpdatedAt = now
	m.incidents[incidentID] = inc
	m.saveTrustRuleLocked(rule)
	return nil
}

// SaveTrustRuleAndUpdateVuln validates rule, verifies vulnID exists, upserts rule,
// and updates vulnerability status atomically under MemoryStore's write mutex.
func (m *MemoryStore) SaveTrustRuleAndUpdateVuln(_ context.Context, rule *core.TrustRule, vulnID, newStatus string) error {
	if rule == nil {
		return fmt.Errorf("nil trust rule")
	}
	if err := core.ValidateTrustRuleMatchExpr(rule.MatchExpr); err != nil {
		return err
	}
	now := time.Now().UTC()
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = now
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vulns[vulnID]
	if !ok {
		return core.ErrNotFound
	}
	v.Status = newStatus
	v.UpdatedAt = now
	m.vulns[vulnID] = v
	m.saveTrustRuleLocked(rule)
	return nil
}

func (m *MemoryStore) GetTrustRule(_ context.Context, id string) (*core.TrustRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.trustRules[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := cloneTrustRule(r)
	return &cp, nil
}

func (m *MemoryStore) ListTrustRules(_ context.Context, scope string) ([]core.TrustRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.TrustRule
	for _, r := range m.trustRules {
		if scope != "" && r.Scope != scope {
			continue
		}
		out = append(out, cloneTrustRule(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) DeleteTrustRule(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.trustRules[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.trustRules, id)
	return nil
}

func (m *MemoryStore) IsTrusted(_ context.Context, scope, value string) (bool, error) {
	now := time.Now().UTC()
	var valAddr netip.Addr
	valIsIP := false
	if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		valAddr = addr.Unmap()
		valIsIP = true
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.trustRules {
		if r.Scope != scope && r.Scope != "*" {
			continue
		}
		if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			continue
		}
		if matchTrustExpr(r.MatchExpr, value, valAddr, valIsIP) {
			return true, nil
		}
	}
	return false, nil
}

// --- Baselines ---

func (m *MemoryStore) SetBaseline(_ context.Context, key, valueJSON string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.baselines[key] = core.Baseline{
		Key:       key,
		ValueJSON: valueJSON,
		UpdatedAt: time.Now().UTC(),
	}
	return nil
}

func (m *MemoryStore) GetBaseline(_ context.Context, key string) (*core.Baseline, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.baselines[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := b
	return &cp, nil
}

func (m *MemoryStore) ListBaselines(_ context.Context, prefix string) ([]core.Baseline, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.Baseline
	for _, b := range m.baselines {
		if prefix != "" && !strings.HasPrefix(b.Key, prefix) {
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (m *MemoryStore) DeleteBaseline(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.baselines[key]; !ok {
		return core.ErrNotFound
	}
	delete(m.baselines, key)
	return nil
}

// --- Vulnerabilities ---

func (m *MemoryStore) UpsertVuln(_ context.Context, v *core.VulnFinding) error {
	now := time.Now().UTC()
	if v.DetectedAt.IsZero() {
		v.DetectedAt = now
	}
	if v.UpdatedAt.IsZero() {
		v.UpdatedAt = now
	}
	if v.Status == "" {
		v.Status = core.VulnStatusOpen
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.upsertVulnLocked(*v)
}

// UpsertVulnsBatch atomically upserts all vulnerability findings under a single lock acquisition.
func (m *MemoryStore) UpsertVulnsBatch(_ context.Context, vulns []core.VulnFinding) error {
	if len(vulns) == 0 {
		return nil
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	// Pre-validate cross-node ownership so a rejected batch leaves state unchanged.
	for i := range vulns {
		v := vulns[i]
		if existing, ok := m.vulns[v.ID]; ok && existing.NodeID != v.NodeID {
			return fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, v.ID)
		}
	}
	for _, v := range vulns {
		if v.DetectedAt.IsZero() {
			v.DetectedAt = now
		}
		if v.UpdatedAt.IsZero() {
			v.UpdatedAt = now
		}
		if v.Status == "" {
			v.Status = core.VulnStatusOpen
		}
		if err := m.upsertVulnLocked(v); err != nil {
			return err
		}
	}
	return nil
}

func (m *MemoryStore) upsertVulnLocked(v core.VulnFinding) error {
	if existing, ok := m.vulns[v.ID]; ok {
		if existing.NodeID != v.NodeID {
			return fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, v.ID)
		}
		existing.KEV = v.KEV
		existing.CVSS = v.CVSS
		existing.Version = v.Version
		existing.Service = v.Service
		existing.Exposed = v.Exposed
		existing.PatchAvailable = v.PatchAvailable
		existing.PatchVersion = v.PatchVersion
		existing.Summary = v.Summary
		if !((existing.Status == core.VulnStatusAccepted || existing.Status == core.VulnStatusQuarantined) && v.Status == core.VulnStatusOpen) {
			existing.Status = v.Status
		}
		existing.UpdatedAt = v.UpdatedAt.UTC()
		m.vulns[v.ID] = existing
		return nil
	}
	cp := v
	cp.DetectedAt = cp.DetectedAt.UTC()
	cp.UpdatedAt = cp.UpdatedAt.UTC()
	m.vulns[v.ID] = cp
	return nil
}

func (m *MemoryStore) GetVuln(_ context.Context, id string) (*core.VulnFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.vulns[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := v
	return &cp, nil
}

func (m *MemoryStore) ListVulns(_ context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.VulnFinding
	for _, v := range m.vulns {
		if nodeID != "" && v.NodeID != nodeID {
			continue
		}
		if status != "" && v.Status != status {
			continue
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		if out[i].CVSS != out[j].CVSS {
			return out[i].CVSS > out[j].CVSS
		}
		return out[i].DetectedAt.After(out[j].DetectedAt)
	})
	if len(out) > defaultListVulnsLimit {
		out = out[:defaultListVulnsLimit]
	}
	return out, nil
}

// CountOpenVulnsBySeverity aggregates open vulnerabilities keyed by
// "open", "kev", "actionable", "critical", "high", "medium", and "low".
func (m *MemoryStore) CountOpenVulnsBySeverity(_ context.Context) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]int{
		"open":       0,
		"kev":        0,
		"actionable": 0,
		"critical":   0,
		"high":       0,
		"medium":     0,
		"low":        0,
	}
	for _, v := range m.vulns {
		if v.Status != core.VulnStatusOpen {
			continue
		}
		out["open"]++
		if v.KEV {
			out["kev"]++
		}
		if v.KEV || v.Exposed || v.CVSS >= 7.0 {
			out["actionable"]++
		}
		switch {
		case v.CVSS >= 9.0:
			out["critical"]++
		case v.CVSS >= 7.0:
			out["high"]++
		case v.CVSS >= 4.0:
			out["medium"]++
		default:
			out["low"]++
		}
	}
	return out, nil
}

func (m *MemoryStore) UpdateVulnStatus(_ context.Context, id, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vulns[id]
	if !ok {
		return core.ErrNotFound
	}
	v.Status = status
	v.UpdatedAt = time.Now().UTC()
	m.vulns[id] = v
	return nil
}

func (m *MemoryStore) DeleteVuln(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.vulns[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.vulns, id)
	return nil
}

// ReconcileNodeVulns marks previously-open vulnerability findings for nodeID that are
// absent from activeIDs as fixed, preserving accepted and quarantined rows.
func (m *MemoryStore) ReconcileNodeVulns(_ context.Context, nodeID string, activeIDs []string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return 0, nil
	}
	active := make(map[string]struct{}, len(activeIDs))
	for _, id := range activeIDs {
		active[id] = struct{}{}
	}
	now := time.Now().UTC()
	var count int64
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, v := range m.vulns {
		if v.NodeID != nodeID || v.Status != core.VulnStatusOpen {
			continue
		}
		if _, ok := active[id]; !ok {
			v.Status = core.VulnStatusFixed
			v.UpdatedAt = now
			m.vulns[id] = v
			count++
		}
	}
	return count, nil
}

// SyncNodeVulns atomically upserts findings for nodeID and, when complete is true,
// reconciles previously-open findings absent from findings to 'fixed' (including
// when len(findings) == 0).
func (m *MemoryStore) SyncNodeVulns(_ context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return 0, nil
	}
	now := time.Now().UTC()
	sorted := make([]core.VulnFinding, len(findings))
	copy(sorted, findings)
	for i := range sorted {
		if sorted[i].NodeID == "" {
			sorted[i].NodeID = nodeID
		} else if sorted[i].NodeID != nodeID {
			return 0, fmt.Errorf("%w: vuln %q node_id %q does not match sync node %q", ErrCrossNodeConflict, sorted[i].ID, sorted[i].NodeID, nodeID)
		}
		if sorted[i].DetectedAt.IsZero() {
			sorted[i].DetectedAt = now
		}
		if sorted[i].UpdatedAt.IsZero() {
			sorted[i].UpdatedAt = now
		}
		if sorted[i].Status == "" {
			sorted[i].Status = core.VulnStatusOpen
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range sorted {
		if existing, ok := m.vulns[sorted[i].ID]; ok && existing.NodeID != sorted[i].NodeID {
			return 0, fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, sorted[i].ID)
		}
	}

	active := make(map[string]struct{}, len(sorted))
	for i := range sorted {
		if err := m.upsertVulnLocked(sorted[i]); err != nil {
			return 0, err
		}
		active[sorted[i].ID] = struct{}{}
	}

	var reconciled int64
	if complete {
		for id, v := range m.vulns {
			if v.NodeID != nodeID || v.Status != core.VulnStatusOpen {
				continue
			}
			if _, ok := active[id]; !ok {
				v.Status = core.VulnStatusFixed
				v.UpdatedAt = now
				m.vulns[id] = v
				reconciled++
			}
		}
	}
	return reconciled, nil
}

// --- Nodes ---

func (m *MemoryStore) UpsertNode(_ context.Context, node *core.NodeInfo) error {
	now := time.Now().UTC()
	if node.UpdatedAt.IsZero() {
		node.UpdatedAt = now
	}
	if node.LastHeartbeat.IsZero() {
		node.LastHeartbeat = now
	}
	if node.Status == "" {
		node.Status = core.NodeStatusOnline
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneNode(*node)
	if existing, ok := m.nodes[node.ID]; ok {
		cp.CloudProvider = existing.CloudProvider
		cp.CloudInstanceID = existing.CloudInstanceID
	}
	m.nodes[node.ID] = cp
	return nil
}

func (m *MemoryStore) GetNode(_ context.Context, id string) (*core.NodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[id]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := cloneNode(n)
	return &cp, nil
}

func (m *MemoryStore) ListNodes(_ context.Context) ([]core.NodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]core.NodeInfo, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// SetNodeCloudBinding updates the Hub-operator-assigned cloud provider and instance ID
// for an enrolled node. Returns core.ErrNotFound if nodeID does not exist.
func (m *MemoryStore) SetNodeCloudBinding(_ context.Context, nodeID, provider, instanceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[nodeID]
	if !ok {
		return core.ErrNotFound
	}
	n.CloudProvider = strings.ToLower(strings.TrimSpace(provider))
	n.CloudInstanceID = strings.TrimSpace(instanceID)
	n.UpdatedAt = time.Now().UTC()
	m.nodes[nodeID] = n
	return nil
}

// DeleteNode deletes an enrolled node and cascades cleanup of its hub-scoped
// baselines (hub:*:<id>), vulns, agent_steps, evidence, incidents, and
// node_snapshots without touching event_chain.
func (m *MemoryStore) DeleteNode(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.nodes, id)
	delete(m.snapshots, id)
	for vid, v := range m.vulns {
		if v.NodeID == id {
			delete(m.vulns, vid)
		}
	}
	deletedIncidents := make(map[string]struct{})
	for iid, inc := range m.incidents {
		if inc.NodeID == id {
			deletedIncidents[iid] = struct{}{}
			delete(m.incidents, iid)
		}
	}
	for sid, step := range m.agentSteps {
		if _, ok := deletedIncidents[step.IncidentID]; ok {
			delete(m.agentSteps, sid)
		}
	}
	for eid, ev := range m.evidence {
		if ev.NodeID == id {
			delete(m.evidence, eid)
			continue
		}
		if _, ok := deletedIncidents[ev.IncidentID]; ok {
			delete(m.evidence, eid)
		}
	}
	for key := range m.baselines {
		if isHubNodeBaselineKey(key, id) {
			delete(m.baselines, key)
		}
	}
	return nil
}

// TouchNodeHeartbeat performs a lightweight heartbeat timestamp and uptime update
// for an existing node without rewriting static metadata fields.
func (m *MemoryStore) TouchNodeHeartbeat(_ context.Context, nodeID string, hb time.Time, uptimeSec int64) error {
	if hb.IsZero() {
		hb = time.Now().UTC()
	} else {
		hb = hb.UTC()
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[nodeID]
	if !ok {
		return core.ErrNotFound
	}
	n.LastHeartbeat = hb
	n.UptimeSec = uptimeSec
	n.UpdatedAt = now
	m.nodes[nodeID] = n
	return nil
}

// --- Event chain (append-only) ---

func (m *MemoryStore) AppendSignedEvent(_ context.Context, ev *core.SignedEvent) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	k := eventKey{nodeID: ev.NodeID, seq: ev.Seq}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.eventChain[k]; exists {
		return fmt.Errorf("duplicate event_chain entry for node %q seq %d", ev.NodeID, ev.Seq)
	}
	cp := *ev
	cp.TS = cp.TS.UTC()
	m.eventChain[k] = cp
	return nil
}

func (m *MemoryStore) ListSignedEvents(_ context.Context, nodeID string, afterSeq int64, limit int) ([]core.SignedEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.SignedEvent
	for k, ev := range m.eventChain {
		if k.nodeID != nodeID || k.seq <= afterSeq {
			continue
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq
	})
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryStore) GetLastSignedEvent(_ context.Context, nodeID string) (*core.SignedEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var best *core.SignedEvent
	for k, ev := range m.eventChain {
		if k.nodeID != nodeID {
			continue
		}
		if best == nil || ev.Seq > best.Seq {
			cp := ev
			best = &cp
		}
	}
	if best == nil {
		return nil, core.ErrNotFound
	}
	return best, nil
}

// ArchiveEventChain exports event_chain rows for nodeID (seq <= maxSeq, or all
// rows when maxSeq <= 0) as JSONL without mutating event_chain.
func (m *MemoryStore) ArchiveEventChain(_ context.Context, nodeID string, maxSeq int64, w io.Writer) (*EventChainArchiveResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, errors.New("node_id is required")
	}
	if w == nil {
		return nil, errors.New("archive writer is required")
	}

	m.mu.RLock()
	var matched []core.SignedEvent
	for k, ev := range m.eventChain {
		if k.nodeID != nodeID {
			continue
		}
		if maxSeq > 0 && k.seq > maxSeq {
			continue
		}
		matched = append(matched, ev)
	}
	m.mu.RUnlock()

	sort.Slice(matched, func(i, j int) bool {
		return matched[i].Seq < matched[j].Seq
	})

	hasher := sha256.New()
	mw := io.MultiWriter(w, hasher)
	res := &EventChainArchiveResult{NodeID: nodeID}
	for i := range matched {
		ev := matched[i]
		ev.TS = ev.TS.UTC()
		line, err := json.Marshal(&ev)
		if err != nil {
			return nil, fmt.Errorf("marshal event_chain seq %d: %w", ev.Seq, err)
		}
		if _, err := mw.Write(append(line, '\n')); err != nil {
			return nil, fmt.Errorf("write event_chain seq %d: %w", ev.Seq, err)
		}
		if res.Count == 0 {
			res.MinSeq = ev.Seq
		}
		res.MaxSeq = ev.Seq
		res.TipHash = ev.Hash
		res.Count++
	}
	res.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	return res, nil
}

// --- LLM usage ---

func (m *MemoryStore) RecordLLMUsage(_ context.Context, usage *core.LLMUsage) error {
	now := time.Now().UTC()
	if usage.CreatedAt.IsZero() {
		usage.CreatedAt = now
	}
	if usage.Date == "" {
		usage.Date = usage.CreatedAt.UTC().Format("2006-01-02")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.llmUsage[usage.ID]; exists {
		return fmt.Errorf("duplicate llm_usage id %q", usage.ID)
	}
	cp := *usage
	cp.CreatedAt = cp.CreatedAt.UTC()
	m.llmUsage[usage.ID] = cp
	return nil
}

func (m *MemoryStore) GetDailySpend(_ context.Context, date string) (*core.DailySpend, error) {
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	ds := &core.DailySpend{Date: date}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.llmUsage {
		if u.Date != date {
			continue
		}
		ds.TotalUSD += u.CostUSD
		ds.TokensIn += u.TokensIn
		ds.TokensOut += u.TokensOut
		ds.CachedTokens += u.CachedTokens
		ds.Calls++
	}
	return ds, nil
}

func (m *MemoryStore) ListLLMUsage(_ context.Context, date string, limit int) ([]core.LLMUsage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.LLMUsage
	for _, u := range m.llmUsage {
		if date != "" && u.Date != date {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

// --- Evidence ---

func (m *MemoryStore) SaveEvidence(_ context.Context, ev *core.EvidenceItem) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.evidence[ev.ID]; ok {
		if existing.NodeID != ev.NodeID {
			return fmt.Errorf("%w: evidence %q belongs to another node", ErrCrossNodeConflict, ev.ID)
		}
		existing.Kind = ev.Kind
		existing.Path = ev.Path
		existing.Summary = ev.Summary
		m.evidence[ev.ID] = existing
		return nil
	}
	cp := *ev
	cp.CreatedAt = cp.CreatedAt.UTC()
	m.evidence[ev.ID] = cp
	return nil
}

func (m *MemoryStore) ListEvidence(_ context.Context, incidentID string) ([]core.EvidenceItem, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []core.EvidenceItem
	for _, ev := range m.evidence {
		if ev.IncidentID == incidentID {
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) DeleteEvidence(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.evidence[id]; !ok {
		return core.ErrNotFound
	}
	delete(m.evidence, id)
	return nil
}

// --- Metrics history ---

func (m *MemoryStore) SaveMetrics(_ context.Context, metrics *core.SurvivalMetrics) error {
	if metrics.Timestamp.IsZero() {
		metrics.Timestamp = time.Now().UTC()
	}
	stored := *metrics
	if stored.Status == core.SurvivalOK {
		stored.TopCPU = nil
		stored.TopMem = nil
		stored.TopIO = nil
	}
	payload, err := json.Marshal(&stored)
	if err != nil {
		return fmt.Errorf("marshal metrics: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.metricsSeq++
	m.metrics = append(m.metrics, metricsEntry{
		id:      m.metricsSeq,
		nodeID:  metrics.NodeID,
		ts:      metrics.Timestamp.UTC(),
		payload: payload,
	})
	return nil
}

func (m *MemoryStore) ListMetrics(_ context.Context, nodeID string, since time.Time, limit int) ([]core.SurvivalMetrics, error) {
	sinceUTC := since.UTC()
	m.mu.RLock()
	var matched []metricsEntry
	for _, e := range m.metrics {
		if nodeID != "" && e.nodeID != nodeID {
			continue
		}
		if !since.IsZero() && e.ts.Before(sinceUTC) {
			continue
		}
		matched = append(matched, e)
	}
	m.mu.RUnlock()

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].ts.Equal(matched[j].ts) {
			return matched[i].id > matched[j].id
		}
		return matched[i].ts.After(matched[j].ts)
	})
	if limit > 0 && limit < len(matched) {
		matched = matched[:limit]
	}

	out := make([]core.SurvivalMetrics, 0, len(matched))
	for _, e := range matched {
		var sm core.SurvivalMetrics
		if err := json.Unmarshal(e.payload, &sm); err != nil {
			return nil, fmt.Errorf("unmarshal metrics: %w", err)
		}
		out = append(out, sm)
	}
	return out, nil
}

// LatestMetricsAllNodes returns the most recent SurvivalMetrics sample per node_id.
func (m *MemoryStore) LatestMetricsAllNodes(_ context.Context) (map[string]core.SurvivalMetrics, error) {
	m.mu.RLock()
	latest := make(map[string]metricsEntry)
	for _, e := range m.metrics {
		cur, ok := latest[e.nodeID]
		if !ok || e.ts.After(cur.ts) || (e.ts.Equal(cur.ts) && e.id > cur.id) {
			latest[e.nodeID] = e
		}
	}
	m.mu.RUnlock()

	out := make(map[string]core.SurvivalMetrics, len(latest))
	for nodeID, e := range latest {
		var sm core.SurvivalMetrics
		if err := json.Unmarshal(e.payload, &sm); err != nil {
			return nil, fmt.Errorf("unmarshal latest metrics for %s: %w", nodeID, err)
		}
		if sm.NodeID == "" {
			sm.NodeID = nodeID
		}
		out[nodeID] = sm
	}
	return out, nil
}

// --- Node snapshots ---

func cloneNodeSnapshot(snap core.NodeSnapshot) core.NodeSnapshot {
	cp := snap
	cp.CollectedAt = snap.CollectedAt.UTC()
	if snap.Services != nil {
		cp.Services = make([]core.ServiceStatus, len(snap.Services))
		copy(cp.Services, snap.Services)
	}
	if snap.Ports != nil {
		cp.Ports = make([]core.PortExposure, len(snap.Ports))
		for i, p := range snap.Ports {
			if p.Warnings != nil {
				w := make([]string, len(p.Warnings))
				copy(w, p.Warnings)
				p.Warnings = w
			}
			cp.Ports[i] = p
		}
	}
	if snap.CronJobs != nil {
		cp.CronJobs = make([]core.CronJob, len(snap.CronJobs))
		copy(cp.CronJobs, snap.CronJobs)
	}
	return cp
}

func (m *MemoryStore) SaveNodeSnapshot(_ context.Context, snap *core.NodeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil node snapshot")
	}
	if strings.TrimSpace(snap.NodeID) == "" {
		return fmt.Errorf("empty node_id in node snapshot")
	}
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = time.Now().UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.snapshots == nil {
		m.snapshots = make(map[string]core.NodeSnapshot)
	}
	m.snapshots[snap.NodeID] = cloneNodeSnapshot(*snap)
	return nil
}

func (m *MemoryStore) GetNodeSnapshot(_ context.Context, nodeID string) (*core.NodeSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	snap, ok := m.snapshots[nodeID]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := cloneNodeSnapshot(snap)
	return &cp, nil
}

// ListLatestNodeSnapshots returns cloned latest services/ports snapshots for all nodes.
func (m *MemoryStore) ListLatestNodeSnapshots(_ context.Context) (map[string]core.NodeSnapshot, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]core.NodeSnapshot, len(m.snapshots))
	for nodeID, snap := range m.snapshots {
		out[nodeID] = cloneNodeSnapshot(snap)
	}
	return out, nil
}

// --- Retention / pruning ---

func (m *MemoryStore) PruneOldData(_ context.Context, policy core.RetentionPolicy) (core.PruneStats, error) {
	now := time.Now().UTC()
	var stats core.PruneStats

	m.mu.Lock()
	defer m.mu.Unlock()

	if policy.MetricsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.MetricsDays)
		kept := m.metrics[:0]
		for _, e := range m.metrics {
			if e.ts.Before(cutoff) {
				stats.Metrics++
				continue
			}
			kept = append(kept, e)
		}
		m.metrics = kept
	}

	if policy.AgentStepsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.AgentStepsDays)
		for id, step := range m.agentSteps {
			if step.CreatedAt.Before(cutoff) {
				delete(m.agentSteps, id)
				stats.AgentSteps++
			}
		}
	}

	if policy.LLMUsageDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.LLMUsageDays)
		for id, u := range m.llmUsage {
			if u.CreatedAt.Before(cutoff) {
				delete(m.llmUsage, id)
				stats.LLMUsage++
			}
		}
	}

	if policy.ResolvedIncidentsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.ResolvedIncidentsDays)
		for id, inc := range m.incidents {
			if isPrunableIncidentStatus(inc.Status) && inc.UpdatedAt.Before(cutoff) {
				if isTamperIncidentFingerprint(inc.Fingerprint) {
					if n, ok := m.nodes[inc.NodeID]; ok && n.Status == core.NodeStatusTampered {
						continue
					}
				}
				delete(m.incidents, id)
				stats.ResolvedIncidents++
			}
		}
		for id, ev := range m.evidence {
			if !ev.CreatedAt.Before(cutoff) {
				continue
			}
			if ev.IncidentID == "" {
				delete(m.evidence, id)
				continue
			}
			if _, exists := m.incidents[ev.IncidentID]; !exists {
				delete(m.evidence, id)
			}
		}
		ddosCutoff := now.Add(-staleDDOSIncidentIdleHours * time.Hour)
		for id, inc := range m.incidents {
			if inc.Source == "ddos_logs" && inc.Status == core.IncidentStatusOpen && inc.UpdatedAt.Before(ddosCutoff) {
				inc.Status = core.IncidentStatusResolved
				inc.UpdatedAt = now
				m.incidents[id] = inc
			}
		}
	}

	if policy.MetricsDays > 0 || policy.AgentStepsDays > 0 || policy.LLMUsageDays > 0 || policy.ResolvedIncidentsDays > 0 {
		snapshotCutoff := now.AddDate(0, 0, -orphanSnapshotRetentionDays)
		activeMetricNodes := make(map[string]struct{})
		for _, e := range m.metrics {
			activeMetricNodes[e.nodeID] = struct{}{}
		}
		activeIncidentNodes := make(map[string]struct{})
		for _, inc := range m.incidents {
			if isActiveIncidentStatus(inc.Status) {
				activeIncidentNodes[inc.NodeID] = struct{}{}
			}
		}
		for nodeID, snap := range m.snapshots {
			if nodeID == "local" {
				continue
			}
			if _, exists := m.nodes[nodeID]; exists {
				continue
			}
			if _, hasMetrics := activeMetricNodes[nodeID]; hasMetrics {
				continue
			}
			if _, hasInc := activeIncidentNodes[nodeID]; hasInc {
				continue
			}
			if !snap.CollectedAt.Before(snapshotCutoff) {
				continue
			}
			delete(m.snapshots, nodeID)
		}
		trustCutoff := now.AddDate(0, 0, -expiredTrustRuleGraceDays)
		for id, rule := range m.trustRules {
			if rule.ExpiresAt != nil && rule.ExpiresAt.Before(trustCutoff) {
				delete(m.trustRules, id)
				stats.ExpiredTrustRules++
			}
		}
		hasActiveCVETrustRule := func(cve string) bool {
			for _, rule := range m.trustRules {
				if rule.Scope != "cve" && rule.Scope != "*" {
					continue
				}
				if rule.MatchExpr != cve {
					continue
				}
				if rule.ExpiresAt == nil || rule.ExpiresAt.After(now) {
					return true
				}
			}
			return false
		}
		fixedVulnCutoff := now.AddDate(0, 0, -fixedVulnsRetentionDays)
		staleAcceptedCutoff := now.AddDate(0, 0, -staleAcceptedVulnsRetentionDays)
		for id, v := range m.vulns {
			if v.Status == core.VulnStatusFixed && v.UpdatedAt.Before(fixedVulnCutoff) {
				delete(m.vulns, id)
				continue
			}
			if v.Status == core.VulnStatusAccepted && v.UpdatedAt.Before(staleAcceptedCutoff) && !hasActiveCVETrustRule(v.CVE) {
				delete(m.vulns, id)
			}
		}
		actionDays := policy.ResolvedIncidentsDays
		if actionDays <= 0 {
			actionDays = terminalActionsRetentionDays
		}
		actionCutoff := now.AddDate(0, 0, -actionDays)
		for id, act := range m.actions {
			if isTerminalActionStatus(act.Status) && act.CreatedAt.Before(actionCutoff) {
				delete(m.actions, id)
			}
		}
	}

	return stats, nil
}

func isTamperIncidentFingerprint(fp string) bool {
	return strings.HasPrefix(fp, "log_tampering:") ||
		strings.HasPrefix(fp, "binary_sha256") ||
		strings.HasPrefix(fp, "node_identity_tampered:")
}

func isPrunableIncidentStatus(status string) bool {
	switch status {
	case core.IncidentStatusResolved, core.IncidentStatusContained, core.IncidentStatusIgnored, core.IncidentStatusMuted:
		return true
	default:
		return false
	}
}

func isTerminalActionStatus(status string) bool {
	switch status {
	case core.ActionStatusConfirmed, core.ActionStatusUndone, core.ActionStatusAutoReverted, core.ActionStatusFailed:
		return true
	default:
		return false
	}
}
