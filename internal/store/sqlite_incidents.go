package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"vigil/internal/core"
)

// --- Incidents ---

func (s *SQLiteStore) SaveIncident(ctx context.Context, inc *core.Incident) error {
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

	res, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		inc.Summary, inc.Evidence, boolToInt(inc.CanResolve), string(inc.RecommendedAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		formatSQLiteTime(inc.CreatedAt), formatSQLiteTime(inc.UpdatedAt),
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: incident %q belongs to another node", ErrCrossNodeConflict, inc.ID)
	}
	return nil
}

// UpsertSignalIncident atomically inserts a new open incident or updates only
// (title, evidence, updated_at, monotonic severity) on an existing open incident
// with the same (node_id, fingerprint), preserving concurrent triage and Telegram fields.
// Actively resolving rows and newer/higher-severity evidence are never overwritten
// by delayed or lower-severity signals.
func (s *SQLiteStore) UpsertSignalIncident(ctx context.Context, inc *core.Incident) (*core.Incident, bool, error) {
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

	row := s.writeDB.QueryRowContext(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, planned_actions_json, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		inc.Summary, inc.Evidence, boolToInt(inc.CanResolve), string(inc.RecommendedAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		formatSQLiteTime(inc.CreatedAt), formatSQLiteTime(inc.UpdatedAt),
	)
	saved, err := scanSQLiteIncident(row)
	if err != nil {
		return nil, false, err
	}
	return saved, saved.ID == inc.ID, nil
}

func scanSQLiteIncident(row sqlRowScanner) (*core.Incident, error) {
	var inc core.Incident
	var sev, verdict, recAction, plannedRaw, createdRaw, updatedRaw string
	var canResolve int
	err := row.Scan(
		&inc.ID, &inc.NodeID, &inc.Source, &inc.Title, &sev, &verdict,
		&inc.Summary, &inc.Evidence, &canResolve, &recAction,
		&inc.ProposedPlan, &plannedRaw, &inc.RiskLevel, &inc.Status, &inc.TGMessageID,
		&inc.Fingerprint, &createdRaw, &updatedRaw,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	planned, err := unmarshalPlannedActions(plannedRaw)
	if err != nil {
		return nil, err
	}
	createdAt, err := parseSQLiteTime(createdRaw)
	if err != nil {
		return nil, err
	}
	updatedAt, err := parseSQLiteTime(updatedRaw)
	if err != nil {
		return nil, err
	}
	inc.CanResolve = canResolve != 0
	inc.PlannedActions = planned
	inc.Severity = core.Severity(sev)
	inc.Verdict = core.VerdictType(verdict)
	inc.RecommendedAction = core.RecommendedAction(recAction)
	inc.CreatedAt = createdAt
	inc.UpdatedAt = updatedAt
	return &inc, nil
}

func (s *SQLiteStore) GetIncident(ctx context.Context, id string) (*core.Incident, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = ?`, id)
	return scanSQLiteIncident(row)
}

func (s *SQLiteStore) GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*core.Incident, error) {
	row := s.readDB.QueryRowContext(ctx,
		`SELECT `+incidentCols+` FROM incidents
		 WHERE node_id = ? AND fingerprint = ?
		 ORDER BY CASE WHEN status IN ('open', 'resolving') THEN 1 ELSE 0 END DESC, updated_at DESC
		 LIMIT 1`,
		nodeID, fingerprint,
	)
	return scanSQLiteIncident(row)
}

func (s *SQLiteStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	var conds []string
	var args []any
	if filter.NodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, filter.NodeID)
	}
	if filter.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, filter.Status)
	}
	if filter.Severity != "" {
		conds = append(conds, "severity = ?")
		args = append(args, string(filter.Severity))
	}
	if filter.Source != "" {
		conds = append(conds, "source = ?")
		args = append(args, filter.Source)
	}

	var b strings.Builder
	b.WriteString("SELECT ")
	b.WriteString(incidentCols)
	b.WriteString(" FROM incidents")
	if len(conds) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(conds, " AND "))
	}
	b.WriteString(" ORDER BY created_at DESC")
	if filter.Limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			b.WriteString(" OFFSET ?")
			args = append(args, filter.Offset)
		}
	}

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Incident
	for rows.Next() {
		inc, err := scanSQLiteIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CountIncidentsByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT status, COUNT(*) FROM incidents GROUP BY status`)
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

func (s *SQLiteStore) CountOpenCriticalIncidents(ctx context.Context) (int, error) {
	var n int
	if err := s.readDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM incidents WHERE (severity = 'critical' OR verdict = 'compromise') AND status IN ('open', 'resolving')`,
	).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *SQLiteStore) UpdateIncidentStatus(ctx context.Context, id, status string) error {
	res, err := s.writeDB.ExecContext(ctx,
		`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?`,
		status, formatSQLiteTime(time.Now().UTC()), id,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// ResolveIncidentsByFingerprint marks active (open/resolving) incidents for nodeID whose
// fingerprint starts with fingerprintPrefix (case-sensitive) as resolved.
func (s *SQLiteStore) ResolveIncidentsByFingerprint(ctx context.Context, nodeID, fingerprintPrefix string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	fingerprintPrefix = strings.TrimSpace(fingerprintPrefix)
	if nodeID == "" || fingerprintPrefix == "" {
		return 0, nil
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET status = ?, updated_at = ?
		WHERE node_id = ?
		  AND status IN ('open', 'resolving')
		  AND substr(fingerprint, 1, length(?)) = ?
	`, core.IncidentStatusResolved, formatSQLiteTime(time.Now().UTC()), nodeID, fingerprintPrefix, fingerprintPrefix)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// UpdateIncidentTGMessageID updates only tg_message_id without clobbering concurrent updates.
func (s *SQLiteStore) UpdateIncidentTGMessageID(ctx context.Context, id string, msgID int) error {
	res, err := s.writeDB.ExecContext(ctx, `UPDATE incidents SET tg_message_id = ? WHERE id = ?`, int64(msgID), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// UpdateActiveIncidentTitle updates only title for an active ('open' or 'resolving')
// incident without clobbering closed rows or concurrent status/triage updates.
func (s *SQLiteStore) UpdateActiveIncidentTitle(ctx context.Context, id, title string) error {
	trimmed := strings.TrimSpace(title)
	if trimmed == "" {
		return nil
	}
	_, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET title = ?
		WHERE id = ? AND status IN (?, ?)
	`, trimmed, id, core.IncidentStatusOpen, core.IncidentStatusResolving)
	return err
}

// ClaimIncidentForResolve atomically transitions an incident from 'open' to 'resolving'.
func (s *SQLiteStore) ClaimIncidentForResolve(ctx context.Context, id string) (bool, error) {
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET status = ?, updated_at = ?
		WHERE id = ? AND status = ?
	`, core.IncidentStatusResolving, formatSQLiteTime(time.Now().UTC()), id, core.IncidentStatusOpen)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ResetOrphanedResolvingIncidents resets stuck 'resolving' incidents back to 'open'.
func (s *SQLiteStore) ResetOrphanedResolvingIncidents(ctx context.Context) (int64, error) {
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET status = ?, updated_at = ?
		WHERE status = ?
	`, core.IncidentStatusOpen, formatSQLiteTime(time.Now().UTC()), core.IncidentStatusResolving)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SaveTriageResult persists only triage/plan fields with monotonic severity upgrade
// for an 'open' incident, never overwriting 'resolving' or closed rows.
func (s *SQLiteStore) SaveTriageResult(ctx context.Context, inc core.Incident) error {
	_, err := s.SaveTriageResultIfOpen(ctx, inc)
	return err
}

// SaveTriageResultIfOpen persists triage/plan fields with monotonic severity upgrade
// only when the incident row is still 'open'. Returns (false, nil) if the incident
// was claimed for resolve or closed in flight.
func (s *SQLiteStore) SaveTriageResultIfOpen(ctx context.Context, inc core.Incident) (bool, error) {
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
	updatedStr := formatSQLiteTime(updatedAt)
	sevStr := string(inc.Severity)

	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET summary = ?,
			verdict = ?,
			can_resolve = ?,
			recommended_action = ?,
			proposed_plan = ?,
			planned_actions_json = ?,
			risk_level = ?,
			updated_at = CASE WHEN ? > updated_at THEN ? ELSE updated_at END,
			severity = CASE
				WHEN (CASE ?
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
				END) THEN ?
				ELSE severity
			END
		WHERE id = ?
		  AND status = ?
	`,
		inc.Summary, string(inc.Verdict), boolToInt(inc.CanResolve), string(recAction),
		inc.ProposedPlan, plannedJSON, inc.RiskLevel,
		updatedStr, updatedStr,
		sevStr, sevStr,
		inc.ID, core.IncidentStatusOpen,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// SaveResolvingSummary annotates the summary of an incident currently in 'resolving'
// status without clobbering status or other resolving state.
func (s *SQLiteStore) SaveResolvingSummary(ctx context.Context, id, summary string, updatedAt time.Time) (bool, error) {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	} else {
		updatedAt = updatedAt.UTC()
	}
	updatedStr := formatSQLiteTime(updatedAt)
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE incidents
		SET summary = ?,
			updated_at = CASE WHEN ? > updated_at THEN ? ELSE updated_at END
		WHERE id = ? AND status = ?
	`, summary, updatedStr, updatedStr, id, core.IncidentStatusResolving)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ListActiveTamperIncidents returns active ('open'/'resolving') incidents for nodeID
// matching any fingerprint in fingerprints without fetching full evidence blobs.
func (s *SQLiteStore) ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	nodeID = strings.TrimSpace(nodeID)
	fps := dedupeStrings(fingerprints)
	if nodeID == "" || len(fps) == 0 {
		return nil, nil
	}
	fpsJSON, err := json.Marshal(fps)
	if err != nil {
		return nil, fmt.Errorf("marshal fingerprints: %w", err)
	}
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT `+incidentColsNoEvidence+`
		FROM incidents
		WHERE node_id = ?
		  AND status IN ('open', 'resolving')
		  AND fingerprint IN (SELECT value FROM json_each(?))
		ORDER BY created_at DESC
	`, nodeID, string(fpsJSON))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Incident
	for rows.Next() {
		inc, err := scanSQLiteIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inc)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteIncident(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM incidents WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Agent steps ---

func (s *SQLiteStore) SaveAgentStep(ctx context.Context, step *core.AgentStep) error {
	if step.CreatedAt.IsZero() {
		step.CreatedAt = time.Now().UTC()
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO agent_steps (
			id, incident_id, step_num, phase, tool_name, tool_args, tool_output,
			reasoning, tokens_in, tokens_out, cached_tokens, cost_usd, duration_ms, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		step.DurationMS, formatSQLiteTime(step.CreatedAt),
	)
	return err
}

func (s *SQLiteStore) ListAgentSteps(ctx context.Context, incidentID string) ([]core.AgentStep, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, incident_id, step_num, phase, tool_name, tool_args, tool_output,
			reasoning, tokens_in, tokens_out, cached_tokens, cost_usd, duration_ms, created_at
		FROM agent_steps WHERE incident_id = ? ORDER BY step_num ASC, created_at ASC
	`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.AgentStep
	for rows.Next() {
		var st core.AgentStep
		var createdRaw string
		if err := rows.Scan(
			&st.ID, &st.IncidentID, &st.StepNum, &st.Phase, &st.ToolName,
			&st.ToolArgs, &st.ToolOutput, &st.Reasoning,
			&st.TokensIn, &st.TokensOut, &st.CachedTokens, &st.CostUSD,
			&st.DurationMS, &createdRaw,
		); err != nil {
			return nil, err
		}
		createdAt, err := parseSQLiteTime(createdRaw)
		if err != nil {
			return nil, err
		}
		st.CreatedAt = createdAt
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Evidence ---

func (s *SQLiteStore) SaveEvidence(ctx context.Context, ev *core.EvidenceItem) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	res, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO evidence (id, incident_id, node_id, kind, path, summary, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kind = EXCLUDED.kind,
			path = EXCLUDED.path,
			summary = EXCLUDED.summary
		WHERE evidence.node_id = EXCLUDED.node_id
	`, ev.ID, ev.IncidentID, ev.NodeID, ev.Kind, ev.Path, ev.Summary, formatSQLiteTime(ev.CreatedAt))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: evidence %q belongs to another node", ErrCrossNodeConflict, ev.ID)
	}
	return nil
}

func (s *SQLiteStore) ListEvidence(ctx context.Context, incidentID string) ([]core.EvidenceItem, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT id, incident_id, node_id, kind, path, summary, created_at
		FROM evidence WHERE incident_id = ? ORDER BY created_at ASC
	`, incidentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.EvidenceItem
	for rows.Next() {
		var ev core.EvidenceItem
		var createdRaw string
		if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.NodeID, &ev.Kind, &ev.Path, &ev.Summary, &createdRaw); err != nil {
			return nil, err
		}
		createdAt, err := parseSQLiteTime(createdRaw)
		if err != nil {
			return nil, err
		}
		ev.CreatedAt = createdAt
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteEvidence(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}
