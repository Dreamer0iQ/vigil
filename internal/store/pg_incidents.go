package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"vigil/internal/core"
)

// --- Incidents ---

func (s *PostgresStore) SaveIncident(ctx context.Context, inc *core.Incident) error {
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
	plannedJSON, err := marshalPlannedActions(inc.PlannedActions)
	if err != nil {
		return err
	}

	tag, err := s.pool.Exec(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT(id) DO UPDATE SET
			source = EXCLUDED.source,
			title = EXCLUDED.title,
			severity = EXCLUDED.severity,
			verdict = EXCLUDED.verdict,
			summary = EXCLUDED.summary,
			evidence = EXCLUDED.evidence,
			can_resolve = EXCLUDED.can_resolve,
			recommended_action = EXCLUDED.recommended_action,
			proposed_plan = EXCLUDED.proposed_plan,
			planned_actions_json = EXCLUDED.planned_actions_json,
			risk_level = EXCLUDED.risk_level,
			status = EXCLUDED.status,
			tg_message_id = EXCLUDED.tg_message_id,
			fingerprint = EXCLUDED.fingerprint,
			updated_at = EXCLUDED.updated_at
		WHERE incidents.node_id = EXCLUDED.node_id
	`,
		inc.ID, inc.NodeID, inc.Source, inc.Title, string(inc.Severity), string(inc.Verdict),
		inc.Summary, inc.Evidence, inc.CanResolve, string(inc.RecommendedAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		inc.CreatedAt.UTC(), inc.UpdatedAt.UTC(),
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: incident %q belongs to another node", ErrCrossNodeConflict, inc.ID)
	}
	return nil
}

// UpsertSignalIncident atomically inserts a new open incident or updates only
// (title, evidence, updated_at, monotonic severity) on an existing open incident
// with the same (node_id, fingerprint), preserving concurrent triage and Telegram fields.
// Actively resolving rows and newer/higher-severity evidence are never overwritten
// by delayed or lower-severity signals.
func (s *PostgresStore) UpsertSignalIncident(ctx context.Context, inc *core.Incident) (*core.Incident, bool, error) {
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
	if inc.Fingerprint == "" {
		if err := s.SaveIncident(ctx, inc); err != nil {
			return nil, false, err
		}
		cp := *inc
		cp.PlannedActions = clonePlannedActions(inc.PlannedActions)
		cp.CreatedAt = cp.CreatedAt.UTC()
		cp.UpdatedAt = cp.UpdatedAt.UTC()
		return &cp, true, nil
	}
	plannedJSON, err := marshalPlannedActions(inc.PlannedActions)
	if err != nil {
		return nil, false, err
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT (node_id, fingerprint)
		WHERE fingerprint <> '' AND status IN ('open', 'resolving')
		DO UPDATE SET
			source = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.source
				ELSE incidents.source
			END,
			title = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.title
				WHEN incidents.status = 'open'
				 AND EXCLUDED.updated_at >= incidents.updated_at
				 AND (CASE EXCLUDED.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END) >= (CASE incidents.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END)
				THEN EXCLUDED.title
				ELSE incidents.title
			END,
			verdict = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.verdict
				ELSE incidents.verdict
			END,
			summary = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.summary
				ELSE incidents.summary
			END,
			recommended_action = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.recommended_action
				ELSE incidents.recommended_action
			END,
			risk_level = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.risk_level
				ELSE incidents.risk_level
			END,
			status = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN 'open'
				ELSE incidents.status
			END,
			evidence = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.evidence
				WHEN incidents.status = 'open'
				 AND EXCLUDED.updated_at >= incidents.updated_at
				 AND (CASE EXCLUDED.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END) >= (CASE incidents.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END)
				THEN EXCLUDED.evidence
				ELSE incidents.evidence
			END,
			updated_at = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.updated_at
				WHEN incidents.status = 'open'
				 AND EXCLUDED.updated_at >= incidents.updated_at
				 AND (CASE EXCLUDED.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END) >= (CASE incidents.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				 END)
				THEN EXCLUDED.updated_at
				ELSE incidents.updated_at
			END,
			severity = CASE
				WHEN EXCLUDED.source = 'hub' AND incidents.source <> 'hub' THEN EXCLUDED.severity
				WHEN (CASE EXCLUDED.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				END) > (CASE incidents.severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				END) THEN EXCLUDED.severity
				ELSE incidents.severity
			END
		RETURNING `+incidentCols,
		inc.ID, inc.NodeID, inc.Source, inc.Title, string(inc.Severity), string(inc.Verdict),
		inc.Summary, inc.Evidence, inc.CanResolve, string(inc.RecommendedAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		inc.CreatedAt.UTC(), inc.UpdatedAt.UTC(),
	)
	saved, err := scanIncident(row)
	if err != nil {
		return nil, false, err
	}
	return saved, saved.ID == inc.ID, nil
}

func scanIncident(row pgx.Row) (*core.Incident, error) {
	var inc core.Incident
	var sev, verdict, recAction, plannedRaw string
	err := row.Scan(
		&inc.ID, &inc.NodeID, &inc.Source, &inc.Title, &sev, &verdict,
		&inc.Summary, &inc.Evidence, &inc.CanResolve, &recAction,
		&inc.ProposedPlan, &plannedRaw, &inc.RiskLevel, &inc.Status, &inc.TGMessageID,
		&inc.Fingerprint, &inc.CreatedAt, &inc.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	planned, err := unmarshalPlannedActions(plannedRaw)
	if err != nil {
		return nil, err
	}
	inc.PlannedActions = planned
	inc.Severity = core.Severity(sev)
	inc.Verdict = core.VerdictType(verdict)
	inc.RecommendedAction = core.RecommendedAction(recAction)
	inc.CreatedAt = utcTime(inc.CreatedAt)
	inc.UpdatedAt = utcTime(inc.UpdatedAt)
	return &inc, nil
}

const (
	incidentCols           = `id, node_id, source, title, severity, verdict, summary, evidence, can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status, tg_message_id, fingerprint, created_at, updated_at`
	incidentColsNoEvidence = `id, node_id, source, title, severity, verdict, summary, '' AS evidence, can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status, tg_message_id, fingerprint, created_at, updated_at`
)

func (s *PostgresStore) GetIncident(ctx context.Context, id string) (*core.Incident, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id)
	return scanIncident(row)
}

func (s *PostgresStore) GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*core.Incident, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE node_id = $1 AND fingerprint = $2 ORDER BY (status IN ('open', 'resolving')) DESC, updated_at DESC LIMIT 1`,
		nodeID, fingerprint,
	)
	return scanIncident(row)
}

func (s *PostgresStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	var conds []string
	var args []any
	addCond := func(col string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if filter.NodeID != "" {
		addCond("node_id", filter.NodeID)
	}
	if filter.Status != "" {
		addCond("status", filter.Status)
	}
	if filter.Severity != "" {
		addCond("severity", string(filter.Severity))
	}
	if filter.Source != "" {
		addCond("source", filter.Source)
	}

	q := `SELECT ` + incidentCols + ` FROM incidents`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC"
	if filter.Limit > 0 {
		args = append(args, filter.Limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
		if filter.Offset > 0 {
			args = append(args, filter.Offset)
			q += fmt.Sprintf(" OFFSET $%d", len(args))
		}
	}

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

// CountIncidentsByStatus returns incident counts grouped by status in a single SQL query.
func (s *PostgresStore) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT status, COUNT(*) FROM incidents GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		counts[status] = n
	}
	return counts, rows.Err()
}

// CountOpenCriticalIncidents returns the count of critical or compromise incidents
// in open or resolving status.
func (s *PostgresStore) CountOpenCriticalIncidents(ctx context.Context) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM incidents WHERE (severity = 'critical' OR verdict = 'compromise') AND status IN ('open', 'resolving')`,
	).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *PostgresStore) UpdateIncidentStatus(ctx context.Context, id, status string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE incidents SET status = $1, updated_at = $2 WHERE id = $3`,
		status, time.Now().UTC(), id,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// ResolveIncidentsByFingerprint marks active (open/resolving) incidents for nodeID whose
// fingerprint starts with fingerprintPrefix as resolved.
func (s *PostgresStore) ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	fingerprintPrefix = strings.TrimSpace(fingerprintPrefix)
	if nodeID == "" || fingerprintPrefix == "" {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET status = $1, updated_at = $2
		WHERE node_id = $3
		  AND status IN ('open', 'resolving')
		  AND fingerprint LIKE $4 ESCAPE '\'
	`, core.IncidentStatusResolved, time.Now().UTC(), nodeID, escapeLikePrefix(fingerprintPrefix))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// UpdateIncidentTGMessageID updates only tg_message_id for an incident without
// clobbering concurrent status, severity, triage, or evidence updates.
func (s *PostgresStore) UpdateIncidentTGMessageID(ctx context.Context, id string, msgID int) error {
	tag, err := s.pool.Exec(ctx, `UPDATE incidents SET tg_message_id = $1 WHERE id = $2`, int64(msgID), id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// UpdateActiveIncidentTitle updates only title for an active ('open' or 'resolving')
// incident without clobbering closed rows or concurrent status/triage updates.
func (s *PostgresStore) UpdateActiveIncidentTitle(ctx context.Context, id, title string) error {
	trimmed := strings.TrimSpace(title)
	if trimmed == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET title = $1
		WHERE id = $2 AND status IN ($3, $4)
	`, trimmed, id, core.IncidentStatusOpen, core.IncidentStatusResolving)
	return err
}

// ClaimIncidentForResolve atomically transitions an incident from 'open' to
// 'resolving' using compare-and-swap so concurrent Web/Telegram clicks cannot
// execute duplicate remediation.
func (s *PostgresStore) ClaimIncidentForResolve(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET status = $1, updated_at = $2
		WHERE id = $3 AND status = $4
	`, core.IncidentStatusResolving, time.Now().UTC(), id, core.IncidentStatusOpen)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ResetOrphanedResolvingIncidents resets any crash-wedged 'resolving' incidents
// back to 'open' on startup.
func (s *PostgresStore) ResetOrphanedResolvingIncidents(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET status = $1, updated_at = $2
		WHERE status = $3
	`, core.IncidentStatusOpen, time.Now().UTC(), core.IncidentStatusResolving)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// SaveTriageResult persists only triage/planning fields (with monotonic severity
// upgrade) for an 'open' incident, never overwriting 'resolving', closed, muted, or
// ignored rows and never clobbering status, evidence, or tg_message_id.
func (s *PostgresStore) SaveTriageResult(ctx context.Context, inc core.Incident) error {
	_, err := s.SaveTriageResultIfOpen(ctx, inc)
	return err
}

// SaveTriageResultIfOpen persists triage/planning fields with monotonic severity
// upgrade only when the incident row is still 'open'.
func (s *PostgresStore) SaveTriageResultIfOpen(ctx context.Context, inc core.Incident) (bool, error) {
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
	plannedJSON, err := marshalPlannedActions(inc.PlannedActions)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET summary = $2,
			verdict = $3,
			can_resolve = $4,
			recommended_action = $5,
			proposed_plan = $6,
			planned_actions_json = $7,
			risk_level = $8,
			updated_at = CASE WHEN $9 > updated_at THEN $9 ELSE updated_at END,
			severity = CASE
				WHEN (CASE $10
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				END) > (CASE severity
					WHEN 'critical' THEN 4
					WHEN 'high' THEN 3
					WHEN 'warn' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				END) THEN $10
				ELSE severity
			END
		WHERE id = $1
		  AND status = $11
	`,
		inc.ID, inc.Summary, string(inc.Verdict), inc.CanResolve, string(recAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel, updatedAt, string(inc.Severity),
		core.IncidentStatusOpen,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// SaveResolvingSummary annotates the summary of an incident currently in 'resolving'
// status without clobbering status or other resolving state.
func (s *PostgresStore) SaveResolvingSummary(ctx context.Context, id, summary string, updatedAt time.Time) (bool, error) {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	} else {
		updatedAt = updatedAt.UTC()
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET summary = $2,
			updated_at = CASE WHEN $3 > updated_at THEN $3 ELSE updated_at END
		WHERE id = $1
		  AND status = $4
	`, id, summary, updatedAt, core.IncidentStatusResolving)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ListActiveTamperIncidents loads active ('open'/'resolving') incidents matching
// nodeID and any fingerprint in fingerprints without fetching full evidence blobs.
func (s *PostgresStore) ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	nodeID = strings.TrimSpace(nodeID)
	fps := dedupeStrings(fingerprints)
	if nodeID == "" || len(fps) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+incidentColsNoEvidence+`
		FROM incidents
		WHERE node_id = $1
		  AND status IN ('open', 'resolving')
		  AND fingerprint = ANY($2)
		ORDER BY created_at DESC
	`, nodeID, fps)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteIncident(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM incidents WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Agent steps ---

func (s *PostgresStore) SaveAgentStep(ctx context.Context, step *core.AgentStep) error {
	if step.CreatedAt.IsZero() {
		step.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO agent_steps (
			id, incident_id, step_num, phase, tool_name, tool_args, tool_output,
			reasoning, tokens_in, tokens_out, cached_tokens, cost_usd, duration_ms, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT(id) DO UPDATE SET
			tool_output = EXCLUDED.tool_output,
			reasoning = EXCLUDED.reasoning,
			tokens_in = EXCLUDED.tokens_in,
			tokens_out = EXCLUDED.tokens_out,
			cached_tokens = EXCLUDED.cached_tokens,
			cost_usd = EXCLUDED.cost_usd,
			duration_ms = EXCLUDED.duration_ms
	`,
		step.ID, step.IncidentID, step.StepNum, step.Phase, step.ToolName,
		step.ToolArgs, step.ToolOutput, step.Reasoning,
		step.TokensIn, step.TokensOut, step.CachedTokens, step.CostUSD,
		step.DurationMS, step.CreatedAt.UTC(),
	)
	return err
}

func (s *PostgresStore) ListAgentSteps(ctx context.Context, incidentID string) ([]core.AgentStep, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, incident_id, step_num, phase, tool_name, tool_args, tool_output,
			reasoning, tokens_in, tokens_out, cached_tokens, cost_usd, duration_ms, created_at
		FROM agent_steps WHERE incident_id = $1 ORDER BY step_num ASC, created_at ASC
	`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.AgentStep
	for rows.Next() {
		var st core.AgentStep
		if err := rows.Scan(
			&st.ID, &st.IncidentID, &st.StepNum, &st.Phase, &st.ToolName,
			&st.ToolArgs, &st.ToolOutput, &st.Reasoning,
			&st.TokensIn, &st.TokensOut, &st.CachedTokens, &st.CostUSD,
			&st.DurationMS, &st.CreatedAt,
		); err != nil {
			return nil, err
		}
		st.CreatedAt = utcTime(st.CreatedAt)
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Evidence ---

func (s *PostgresStore) SaveEvidence(ctx context.Context, ev *core.EvidenceItem) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO evidence (id, incident_id, node_id, kind, path, summary, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT(id) DO UPDATE SET
			kind = EXCLUDED.kind,
			path = EXCLUDED.path,
			summary = EXCLUDED.summary
		WHERE evidence.node_id = EXCLUDED.node_id
	`, ev.ID, ev.IncidentID, ev.NodeID, ev.Kind, ev.Path, ev.Summary, ev.CreatedAt.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: evidence %q belongs to another node", ErrCrossNodeConflict, ev.ID)
	}
	return nil
}

func (s *PostgresStore) ListEvidence(ctx context.Context, incidentID string) ([]core.EvidenceItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, incident_id, node_id, kind, path, summary, created_at
		FROM evidence WHERE incident_id = $1 ORDER BY created_at ASC
	`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.EvidenceItem
	for rows.Next() {
		var ev core.EvidenceItem
		if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.NodeID, &ev.Kind, &ev.Path, &ev.Summary, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.CreatedAt = utcTime(ev.CreatedAt)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteEvidence(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM evidence WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}
