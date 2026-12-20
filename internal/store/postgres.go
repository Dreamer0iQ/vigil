// Package store implements persistent PostgreSQL storage (via pgx/v5)
// and an in-memory Store implementation for fast unit tests.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vigil/internal/core"
)

const defaultMaxConns int32 = 10

// PostgresStore implements core.Store backed by a pgxpool connection pool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

var _ core.Store = (*PostgresStore)(nil)

// Open connects to PostgreSQL using dsn, configures pool size, pings the database,
// and runs idempotent schema migrations (including the append-only event_chain trigger).
func Open(ctx context.Context, dsn string, maxConns int32) (*PostgresStore, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("postgres dsn is required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	cfg.MaxConns = maxConns

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	s := &PostgresStore{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// Ping verifies live connectivity to PostgreSQL.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Close closes the underlying PostgreSQL connection pool.
func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}

func (s *PostgresStore) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,

		`CREATE TABLE IF NOT EXISTS incidents (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			source TEXT NOT NULL,
			title TEXT NOT NULL,
			severity TEXT NOT NULL,
			verdict TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			can_resolve BOOLEAN NOT NULL DEFAULT FALSE,
			recommended_action TEXT NOT NULL DEFAULT 'none',
			proposed_plan TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			tg_message_id BIGINT NOT NULL DEFAULT 0,
			fingerprint TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_node_status ON incidents(node_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint ON incidents(node_id, fingerprint)`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS agent_steps (
			id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL,
			step_num INTEGER NOT NULL,
			phase TEXT NOT NULL,
			tool_name TEXT NOT NULL DEFAULT '',
			tool_args TEXT NOT NULL DEFAULT '',
			tool_output TEXT NOT NULL DEFAULT '',
			reasoning TEXT NOT NULL DEFAULT '',
			tokens_in INTEGER NOT NULL DEFAULT 0,
			tokens_out INTEGER NOT NULL DEFAULT 0,
			cached_tokens INTEGER NOT NULL DEFAULT 0,
			cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
			duration_ms BIGINT NOT NULL DEFAULT 0,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_agent_steps_incident ON agent_steps(incident_id, step_num)`,

		`CREATE TABLE IF NOT EXISTS audit_actions (
			id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL DEFAULT '',
			node_id TEXT NOT NULL,
			action_type TEXT NOT NULL,
			target TEXT NOT NULL,
			params_json TEXT NOT NULL DEFAULT '{}',
			snapshot_json TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL DEFAULT 'applied',
			deadman_expires_at TIMESTAMPTZ,
			undo_expires_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_incident ON audit_actions(incident_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_node ON audit_actions(node_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_deadman ON audit_actions(status, deadman_expires_at)`,

		`CREATE TABLE IF NOT EXISTS trust_rules (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL,
			match_expr TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			expires_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_trust_rules_scope ON trust_rules(scope)`,

		`CREATE TABLE IF NOT EXISTS baselines (
			key TEXT PRIMARY KEY,
			value_json TEXT NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS vulns (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			cve TEXT NOT NULL,
			kev BOOLEAN NOT NULL DEFAULT FALSE,
			cvss DOUBLE PRECISION NOT NULL DEFAULT 0,
			pkg TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			ecosystem TEXT NOT NULL DEFAULT '',
			service TEXT NOT NULL DEFAULT '',
			exposed BOOLEAN NOT NULL DEFAULT FALSE,
			patch_available BOOLEAN NOT NULL DEFAULT FALSE,
			patch_version TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			detected_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_node_status ON vulns(node_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_cve ON vulns(cve)`,

		`CREATE TABLE IF NOT EXISTS nodes (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			pubkey_fp TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'online',
			last_heartbeat TIMESTAMPTZ NOT NULL,
			last_seq BIGINT NOT NULL DEFAULT 0,
			last_hash TEXT NOT NULL DEFAULT '',
			binary_sha256 TEXT NOT NULL DEFAULT '',
			remote_addr TEXT NOT NULL DEFAULT '',
			cloud_provider TEXT NOT NULL DEFAULT '',
			cloud_instance_id TEXT NOT NULL DEFAULT '',
			boot_id TEXT NOT NULL DEFAULT '',
			uptime_sec BIGINT NOT NULL DEFAULT 0,
			updated_at TIMESTAMPTZ NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS event_chain (
			node_id TEXT NOT NULL,
			seq BIGINT NOT NULL,
			event_type TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			hash TEXT NOT NULL,
			signature TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			ts TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (node_id, seq)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_event_chain_ts ON event_chain(node_id, ts)`,

		`CREATE OR REPLACE FUNCTION vigil_prevent_event_chain_mutation()
		RETURNS TRIGGER AS $$
		BEGIN
			RAISE EXCEPTION 'event_chain is append-only: % is forbidden', TG_OP;
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS trg_event_chain_append_only ON event_chain`,
		`CREATE TRIGGER trg_event_chain_append_only
			BEFORE UPDATE OR DELETE ON event_chain
			FOR EACH ROW
			EXECUTE FUNCTION vigil_prevent_event_chain_mutation()`,

		`CREATE TABLE IF NOT EXISTS llm_usage (
			id TEXT PRIMARY KEY,
			date TEXT NOT NULL,
			provider TEXT NOT NULL,
			model TEXT NOT NULL,
			tier TEXT NOT NULL DEFAULT '',
			tokens_in INTEGER NOT NULL DEFAULT 0,
			tokens_out INTEGER NOT NULL DEFAULT 0,
			cached_tokens INTEGER NOT NULL DEFAULT 0,
			cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
			task TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_usage_date ON llm_usage(date)`,

		`CREATE TABLE IF NOT EXISTS evidence (
			id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL,
			node_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			path TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence(incident_id)`,

		`CREATE TABLE IF NOT EXISTS metrics_history (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			ts TIMESTAMPTZ NOT NULL,
			status TEXT NOT NULL,
			cpu_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
			mem_avail_bytes BIGINT NOT NULL DEFAULT 0,
			disk_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
			payload_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_metrics_node_ts ON metrics_history(node_id, ts DESC)`,

		`INSERT INTO schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING`,
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin postgres migration: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, stmt := range stmts {
		if _, err := tx.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("migrate postgres: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit postgres migration: %w", err)
	}
	return nil
}

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

func utcTime(t time.Time) time.Time {
	return t.UTC()
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func escapeLikePrefix(prefix string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(prefix) + "%"
}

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

	_, err := s.pool.Exec(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		ON CONFLICT(id) DO UPDATE SET
			node_id = EXCLUDED.node_id,
			source = EXCLUDED.source,
			title = EXCLUDED.title,
			severity = EXCLUDED.severity,
			verdict = EXCLUDED.verdict,
			summary = EXCLUDED.summary,
			evidence = EXCLUDED.evidence,
			can_resolve = EXCLUDED.can_resolve,
			recommended_action = EXCLUDED.recommended_action,
			proposed_plan = EXCLUDED.proposed_plan,
			risk_level = EXCLUDED.risk_level,
			status = EXCLUDED.status,
			tg_message_id = EXCLUDED.tg_message_id,
			fingerprint = EXCLUDED.fingerprint,
			updated_at = EXCLUDED.updated_at
	`,
		inc.ID, inc.NodeID, inc.Source, inc.Title, string(inc.Severity), string(inc.Verdict),
		inc.Summary, inc.Evidence, inc.CanResolve, string(inc.RecommendedAction),
		inc.ProposedPlan, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		inc.CreatedAt.UTC(), inc.UpdatedAt.UTC(),
	)
	return err
}

func scanIncident(row pgx.Row) (*core.Incident, error) {
	var inc core.Incident
	var sev, verdict, recAction string
	err := row.Scan(
		&inc.ID, &inc.NodeID, &inc.Source, &inc.Title, &sev, &verdict,
		&inc.Summary, &inc.Evidence, &inc.CanResolve, &recAction,
		&inc.ProposedPlan, &inc.RiskLevel, &inc.Status, &inc.TGMessageID,
		&inc.Fingerprint, &inc.CreatedAt, &inc.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	inc.Severity = core.Severity(sev)
	inc.Verdict = core.VerdictType(verdict)
	inc.RecommendedAction = core.RecommendedAction(recAction)
	inc.CreatedAt = utcTime(inc.CreatedAt)
	inc.UpdatedAt = utcTime(inc.UpdatedAt)
	return &inc, nil
}

const incidentCols = `id, node_id, source, title, severity, verdict, summary, evidence, can_resolve, recommended_action, proposed_plan, risk_level, status, tg_message_id, fingerprint, created_at, updated_at`

func (s *PostgresStore) GetIncident(ctx context.Context, id string) (*core.Incident, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = $1`, id)
	return scanIncident(row)
}

func (s *PostgresStore) GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*core.Incident, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE node_id = $1 AND fingerprint = $2 ORDER BY updated_at DESC LIMIT 1`,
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

// --- Audit actions ---

func (s *PostgresStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = core.ActionStatusApplied
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_actions (
			id, incident_id, node_id, action_type, target, params_json,
			snapshot_json, status, deadman_expires_at, undo_expires_at, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT(id) DO UPDATE SET
			status = EXCLUDED.status,
			snapshot_json = EXCLUDED.snapshot_json,
			deadman_expires_at = EXCLUDED.deadman_expires_at,
			undo_expires_at = EXCLUDED.undo_expires_at
	`,
		rec.ID, rec.IncidentID, rec.NodeID, rec.ActionType, rec.Target,
		rec.ParamsJSON, rec.SnapshotJSON, rec.Status,
		utcTimePtr(rec.DeadmanExpiresAt), utcTimePtr(rec.UndoExpiresAt),
		rec.CreatedAt.UTC(),
	)
	return err
}

func scanAction(row pgx.Row) (*core.ActionRecord, error) {
	var rec core.ActionRecord
	var deadman, undo *time.Time
	err := row.Scan(
		&rec.ID, &rec.IncidentID, &rec.NodeID, &rec.ActionType, &rec.Target,
		&rec.ParamsJSON, &rec.SnapshotJSON, &rec.Status, &deadman, &undo, &rec.CreatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	rec.DeadmanExpiresAt = utcTimePtr(deadman)
	rec.UndoExpiresAt = utcTimePtr(undo)
	rec.CreatedAt = utcTime(rec.CreatedAt)
	return &rec, nil
}

const actionCols = `id, incident_id, node_id, action_type, target, params_json, snapshot_json, status, deadman_expires_at, undo_expires_at, created_at`

func (s *PostgresStore) GetAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+actionCols+` FROM audit_actions WHERE id = $1`, id)
	return scanAction(row)
}

func (s *PostgresStore) ListActions(ctx context.Context, incidentID, nodeID string, limit int) ([]core.ActionRecord, error) {
	var conds []string
	var args []any
	if incidentID != "" {
		args = append(args, incidentID)
		conds = append(conds, fmt.Sprintf("incident_id = $%d", len(args)))
	}
	if nodeID != "" {
		args = append(args, nodeID)
		conds = append(conds, fmt.Sprintf("node_id = $%d", len(args)))
	}
	q := `SELECT ` + actionCols + ` FROM audit_actions`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC"
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ActionRecord
	for rows.Next() {
		rec, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListExpiredDeadmanActions(ctx context.Context, now time.Time) ([]core.ActionRecord, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+actionCols+` FROM audit_actions
		 WHERE status = $1 AND deadman_expires_at IS NOT NULL AND deadman_expires_at <= $2
		 ORDER BY deadman_expires_at ASC`,
		core.ActionStatusApplied, now.UTC(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ActionRecord
	for rows.Next() {
		rec, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateActionStatus(ctx context.Context, id, status string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE audit_actions SET status = $1 WHERE id = $2`, status, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Trust rules ---

func (s *PostgresStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT(id) DO UPDATE SET
			scope = EXCLUDED.scope,
			match_expr = EXCLUDED.match_expr,
			note = EXCLUDED.note,
			expires_at = EXCLUDED.expires_at
	`, rule.ID, rule.Scope, rule.MatchExpr, rule.Note, utcTimePtr(rule.ExpiresAt), rule.CreatedAt.UTC())
	return err
}

func scanTrustRule(row pgx.Row) (*core.TrustRule, error) {
	var r core.TrustRule
	var exp *time.Time
	if err := row.Scan(&r.ID, &r.Scope, &r.MatchExpr, &r.Note, &exp, &r.CreatedAt); err != nil {
		return nil, mapErr(err)
	}
	r.ExpiresAt = utcTimePtr(exp)
	r.CreatedAt = utcTime(r.CreatedAt)
	return &r, nil
}

func (s *PostgresStore) GetTrustRule(ctx context.Context, id string) (*core.TrustRule, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE id = $1`, id,
	)
	return scanTrustRule(row)
}

func (s *PostgresStore) ListTrustRules(ctx context.Context, scope string) ([]core.TrustRule, error) {
	var rows pgx.Rows
	var err error
	if scope != "" {
		rows, err = s.pool.Query(ctx,
			`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE scope = $1 ORDER BY created_at DESC`, scope,
		)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules ORDER BY created_at DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.TrustRule
	for rows.Next() {
		r, err := scanTrustRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteTrustRule(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM trust_rules WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// IsTrusted reports whether value matches any unexpired trust rule for scope (or "*").
// Supports exact match, CIDR containment, prefix wildcard (foo*), and path.Match globs.
func (s *PostgresStore) IsTrusted(ctx context.Context, scope, value string) (bool, error) {
	now := time.Now().UTC()
	rows, err := s.pool.Query(ctx,
		`SELECT match_expr, expires_at FROM trust_rules WHERE scope = $1 OR scope = '*'`,
		scope,
	)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	var valAddr netip.Addr
	valIsIP := false
	if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		valAddr = addr
		valIsIP = true
	}

	for rows.Next() {
		var expr string
		var exp *time.Time
		if err := rows.Scan(&expr, &exp); err != nil {
			return false, err
		}
		if t := utcTimePtr(exp); t != nil && !t.After(now) {
			continue
		}
		if matchTrustExpr(expr, value, valAddr, valIsIP) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func matchTrustExpr(expr, value string, valAddr netip.Addr, valIsIP bool) bool {
	if expr == "*" || expr == value {
		return true
	}
	if valIsIP && strings.Contains(expr, "/") {
		if pfx, err := netip.ParsePrefix(expr); err == nil && pfx.Contains(valAddr) {
			return true
		}
	}
	if ok, err := path.Match(expr, value); err == nil && ok {
		return true
	}
	if strings.HasSuffix(expr, "*") {
		prefix := strings.TrimSuffix(expr, "*")
		if !strings.ContainsAny(prefix, "*?[") && strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// --- Baselines ---

func (s *PostgresStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO baselines (key, value_json, updated_at)
		VALUES ($1, $2, $3)
		ON CONFLICT(key) DO UPDATE SET
			value_json = EXCLUDED.value_json,
			updated_at = EXCLUDED.updated_at
	`, key, valueJSON, time.Now().UTC())
	return err
}

func (s *PostgresStore) GetBaseline(ctx context.Context, key string) (*core.Baseline, error) {
	var b core.Baseline
	err := s.pool.QueryRow(ctx,
		`SELECT key, value_json, updated_at FROM baselines WHERE key = $1`, key,
	).Scan(&b.Key, &b.ValueJSON, &b.UpdatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	b.UpdatedAt = utcTime(b.UpdatedAt)
	return &b, nil
}

func (s *PostgresStore) ListBaselines(ctx context.Context, prefix string) ([]core.Baseline, error) {
	var rows pgx.Rows
	var err error
	if prefix != "" {
		rows, err = s.pool.Query(ctx,
			`SELECT key, value_json, updated_at FROM baselines WHERE key LIKE $1 ESCAPE '\' ORDER BY key ASC`,
			escapeLikePrefix(prefix),
		)
	} else {
		rows, err = s.pool.Query(ctx,
			`SELECT key, value_json, updated_at FROM baselines ORDER BY key ASC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.Baseline
	for rows.Next() {
		var b core.Baseline
		if err := rows.Scan(&b.Key, &b.ValueJSON, &b.UpdatedAt); err != nil {
			return nil, err
		}
		b.UpdatedAt = utcTime(b.UpdatedAt)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteBaseline(ctx context.Context, key string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM baselines WHERE key = $1`, key)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Vulnerabilities ---

func (s *PostgresStore) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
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

	_, err := s.pool.Exec(ctx, `
		INSERT INTO vulns (
			id, node_id, cve, kev, cvss, pkg, version, ecosystem, service,
			exposed, patch_available, patch_version, summary, status, detected_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT(id) DO UPDATE SET
			kev = EXCLUDED.kev,
			cvss = EXCLUDED.cvss,
			version = EXCLUDED.version,
			service = EXCLUDED.service,
			exposed = EXCLUDED.exposed,
			patch_available = EXCLUDED.patch_available,
			patch_version = EXCLUDED.patch_version,
			summary = EXCLUDED.summary,
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at
	`,
		v.ID, v.NodeID, v.CVE, v.KEV, v.CVSS, v.Pkg, v.Version,
		v.Ecosystem, v.Service, v.Exposed, v.PatchAvailable,
		v.PatchVersion, v.Summary, v.Status, v.DetectedAt.UTC(), v.UpdatedAt.UTC(),
	)
	return err
}

func scanVuln(row pgx.Row) (*core.VulnFinding, error) {
	var v core.VulnFinding
	err := row.Scan(
		&v.ID, &v.NodeID, &v.CVE, &v.KEV, &v.CVSS, &v.Pkg, &v.Version,
		&v.Ecosystem, &v.Service, &v.Exposed, &v.PatchAvailable,
		&v.PatchVersion, &v.Summary, &v.Status, &v.DetectedAt, &v.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	v.DetectedAt = utcTime(v.DetectedAt)
	v.UpdatedAt = utcTime(v.UpdatedAt)
	return &v, nil
}

const vulnCols = `id, node_id, cve, kev, cvss, pkg, version, ecosystem, service, exposed, patch_available, patch_version, summary, status, detected_at, updated_at`

func (s *PostgresStore) GetVuln(ctx context.Context, id string) (*core.VulnFinding, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+vulnCols+` FROM vulns WHERE id = $1`, id)
	return scanVuln(row)
}

func (s *PostgresStore) ListVulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	var conds []string
	var args []any
	if nodeID != "" {
		args = append(args, nodeID)
		conds = append(conds, fmt.Sprintf("node_id = $%d", len(args)))
	}
	if status != "" {
		args = append(args, status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	q := `SELECT ` + vulnCols + ` FROM vulns`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY kev DESC, cvss DESC, detected_at DESC"

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.VulnFinding
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpdateVulnStatus(ctx context.Context, id, status string) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE vulns SET status = $1, updated_at = $2 WHERE id = $3`,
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

func (s *PostgresStore) DeleteVuln(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM vulns WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Nodes ---

func (s *PostgresStore) UpsertNode(ctx context.Context, node *core.NodeInfo) error {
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

	_, err := s.pool.Exec(ctx, `
		INSERT INTO nodes (
			id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash,
			binary_sha256, remote_addr, cloud_provider, cloud_instance_id,
			boot_id, uptime_sec, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT(id) DO UPDATE SET
			name = EXCLUDED.name,
			pubkey_fp = EXCLUDED.pubkey_fp,
			status = EXCLUDED.status,
			last_heartbeat = EXCLUDED.last_heartbeat,
			last_seq = EXCLUDED.last_seq,
			last_hash = EXCLUDED.last_hash,
			binary_sha256 = EXCLUDED.binary_sha256,
			remote_addr = EXCLUDED.remote_addr,
			cloud_provider = EXCLUDED.cloud_provider,
			cloud_instance_id = EXCLUDED.cloud_instance_id,
			boot_id = EXCLUDED.boot_id,
			uptime_sec = EXCLUDED.uptime_sec,
			updated_at = EXCLUDED.updated_at
	`,
		node.ID, node.Name, node.PubKeyFP, node.Status, node.LastHeartbeat.UTC(),
		node.LastSeq, node.LastHash, node.BinarySHA256, node.RemoteAddr,
		node.CloudProvider, node.CloudInstanceID, node.BootID, node.UptimeSec,
		node.UpdatedAt.UTC(),
	)
	return err
}

func scanNode(row pgx.Row) (*core.NodeInfo, error) {
	var n core.NodeInfo
	err := row.Scan(
		&n.ID, &n.Name, &n.PubKeyFP, &n.Status, &n.LastHeartbeat,
		&n.LastSeq, &n.LastHash, &n.BinarySHA256, &n.RemoteAddr,
		&n.CloudProvider, &n.CloudInstanceID, &n.BootID, &n.UptimeSec, &n.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	n.LastHeartbeat = utcTime(n.LastHeartbeat)
	n.UpdatedAt = utcTime(n.UpdatedAt)
	return &n, nil
}

const nodeCols = `id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash, binary_sha256, remote_addr, cloud_provider, cloud_instance_id, boot_id, uptime_sec, updated_at`

func (s *PostgresStore) GetNode(ctx context.Context, id string) (*core.NodeInfo, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1`, id)
	return scanNode(row)
}

func (s *PostgresStore) ListNodes(ctx context.Context) ([]core.NodeInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+nodeCols+` FROM nodes ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.NodeInfo
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteNode(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM nodes WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Event chain (append-only, enforced by DB trigger) ---

func (s *PostgresStore) AppendSignedEvent(ctx context.Context, ev *core.SignedEvent) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO event_chain (node_id, seq, event_type, prev_hash, hash, signature, payload_json, ts)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, ev.NodeID, ev.Seq, ev.EventType, ev.PrevHash, ev.Hash, ev.Signature, ev.PayloadJSON, ev.TS.UTC())
	return err
}

func (s *PostgresStore) ListSignedEvents(ctx context.Context, nodeID string, afterSeq int64, limit int) ([]core.SignedEvent, error) {
	args := []any{nodeID, afterSeq}
	q := `SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		  FROM event_chain WHERE node_id = $1 AND seq > $2 ORDER BY seq ASC`
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.SignedEvent
	for rows.Next() {
		var ev core.SignedEvent
		if err := rows.Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &ev.TS); err != nil {
			return nil, err
		}
		ev.TS = utcTime(ev.TS)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetLastSignedEvent(ctx context.Context, nodeID string) (*core.SignedEvent, error) {
	var ev core.SignedEvent
	err := s.pool.QueryRow(ctx, `
		SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		FROM event_chain WHERE node_id = $1 ORDER BY seq DESC LIMIT 1
	`, nodeID).Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &ev.TS)
	if err != nil {
		return nil, mapErr(err)
	}
	ev.TS = utcTime(ev.TS)
	return &ev, nil
}

// --- LLM usage ---

func (s *PostgresStore) RecordLLMUsage(ctx context.Context, usage *core.LLMUsage) error {
	now := time.Now().UTC()
	if usage.CreatedAt.IsZero() {
		usage.CreatedAt = now
	}
	if usage.Date == "" {
		usage.Date = usage.CreatedAt.UTC().Format("2006-01-02")
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO llm_usage (id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, usage.ID, usage.Date, usage.Provider, usage.Model, usage.Tier,
		usage.TokensIn, usage.TokensOut, usage.CachedTokens, usage.CostUSD,
		usage.Task, usage.CreatedAt.UTC(),
	)
	return err
}

func (s *PostgresStore) GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error) {
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	var ds core.DailySpend
	var tokIn, tokOut, cached, calls int64
	ds.Date = date
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(cost_usd), 0), COALESCE(SUM(tokens_in), 0),
			COALESCE(SUM(tokens_out), 0), COALESCE(SUM(cached_tokens), 0), COUNT(*)
		FROM llm_usage WHERE date = $1
	`, date).Scan(&ds.TotalUSD, &tokIn, &tokOut, &cached, &calls)
	if err != nil {
		return nil, err
	}
	ds.TokensIn = int(tokIn)
	ds.TokensOut = int(tokOut)
	ds.CachedTokens = int(cached)
	ds.Calls = int(calls)
	return &ds, nil
}

func (s *PostgresStore) ListLLMUsage(ctx context.Context, date string, limit int) ([]core.LLMUsage, error) {
	var args []any
	q := `SELECT id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at FROM llm_usage`
	if date != "" {
		args = append(args, date)
		q += fmt.Sprintf(" WHERE date = $%d", len(args))
	}
	q += " ORDER BY created_at DESC"
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.LLMUsage
	for rows.Next() {
		var u core.LLMUsage
		if err := rows.Scan(&u.ID, &u.Date, &u.Provider, &u.Model, &u.Tier,
			&u.TokensIn, &u.TokensOut, &u.CachedTokens, &u.CostUSD, &u.Task, &u.CreatedAt,
		); err != nil {
			return nil, err
		}
		u.CreatedAt = utcTime(u.CreatedAt)
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- Evidence ---

func (s *PostgresStore) SaveEvidence(ctx context.Context, ev *core.EvidenceItem) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO evidence (id, incident_id, node_id, kind, path, summary, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT(id) DO UPDATE SET
			kind = EXCLUDED.kind,
			path = EXCLUDED.path,
			summary = EXCLUDED.summary
	`, ev.ID, ev.IncidentID, ev.NodeID, ev.Kind, ev.Path, ev.Summary, ev.CreatedAt.UTC())
	return err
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

// --- Metrics history ---

func (s *PostgresStore) SaveMetrics(ctx context.Context, m *core.SurvivalMetrics) error {
	if m.Timestamp.IsZero() {
		m.Timestamp = time.Now().UTC()
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal metrics: %w", err)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO metrics_history (node_id, ts, status, cpu_pct, mem_avail_bytes, disk_pct, payload_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, m.NodeID, m.Timestamp.UTC(), string(m.Status), m.CPUPct, int64(m.MemAvailBytes), m.DiskPct, string(payload))
	return err
}

func (s *PostgresStore) ListMetrics(ctx context.Context, nodeID string, since time.Time, limit int) ([]core.SurvivalMetrics, error) {
	var conds []string
	var args []any
	if nodeID != "" {
		args = append(args, nodeID)
		conds = append(conds, fmt.Sprintf("node_id = $%d", len(args)))
	}
	if !since.IsZero() {
		args = append(args, since.UTC())
		conds = append(conds, fmt.Sprintf("ts >= $%d", len(args)))
	}
	q := `SELECT payload_json FROM metrics_history`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY ts DESC"
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.SurvivalMetrics
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var m core.SurvivalMetrics
		if err := json.Unmarshal([]byte(payload), &m); err != nil {
			return nil, fmt.Errorf("unmarshal metrics: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
