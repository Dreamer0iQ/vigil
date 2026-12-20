// Package store implements persistent SQLite storage for vigil using pure-Go modernc.org/sqlite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"vigil/internal/core"
)

const tsLayout = time.RFC3339Nano

// SQLiteStore implements core.Store backed by a single-writer WAL SQLite database.
type SQLiteStore struct {
	db *sql.DB
}

var _ core.Store = (*SQLiteStore)(nil)

// Open opens (or creates) a SQLite database at dbPath, configures WAL mode,
// and runs idempotent schema migrations. Pass ":memory:" for an in-memory store.
func Open(dbPath string) (*SQLiteStore, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db dir %s: %w", dir, err)
		}
	}

	dsn := dbPath
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(OFF)&_pragma=synchronous(NORMAL)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	// Single connection guarantees race-free writes without SQLITE_BUSY contention.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite %s: %w", dbPath, err)
	}

	// Ensure pragmas are enforced even if DSN carried custom query params.
	pragmas := []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = OFF",
		"PRAGMA synchronous = NORMAL",
	}
	if dbPath != ":memory:" {
		pragmas = append([]string{"PRAGMA journal_mode = WAL"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &SQLiteStore{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite database connection.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS incidents (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			source TEXT NOT NULL,
			title TEXT NOT NULL,
			severity TEXT NOT NULL,
			verdict TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			can_resolve INTEGER NOT NULL DEFAULT 0,
			recommended_action TEXT NOT NULL DEFAULT 'none',
			proposed_plan TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			tg_message_id INTEGER NOT NULL DEFAULT 0,
			fingerprint TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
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
			cost_usd REAL NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL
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
			deadman_expires_at TEXT,
			undo_expires_at TEXT,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_incident ON audit_actions(incident_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_node ON audit_actions(node_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actions_deadman ON audit_actions(status, deadman_expires_at)`,

		`CREATE TABLE IF NOT EXISTS trust_rules (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL,
			match_expr TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			expires_at TEXT,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_trust_rules_scope ON trust_rules(scope)`,

		`CREATE TABLE IF NOT EXISTS baselines (
			key TEXT PRIMARY KEY,
			value_json TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS vulns (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			cve TEXT NOT NULL,
			kev INTEGER NOT NULL DEFAULT 0,
			cvss REAL NOT NULL DEFAULT 0,
			pkg TEXT NOT NULL,
			version TEXT NOT NULL DEFAULT '',
			ecosystem TEXT NOT NULL DEFAULT '',
			service TEXT NOT NULL DEFAULT '',
			exposed INTEGER NOT NULL DEFAULT 0,
			patch_available INTEGER NOT NULL DEFAULT 0,
			patch_version TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			detected_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_node_status ON vulns(node_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_vulns_cve ON vulns(cve)`,

		`CREATE TABLE IF NOT EXISTS nodes (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			pubkey_fp TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'online',
			last_heartbeat TEXT NOT NULL,
			last_seq INTEGER NOT NULL DEFAULT 0,
			last_hash TEXT NOT NULL DEFAULT '',
			binary_sha256 TEXT NOT NULL DEFAULT '',
			remote_addr TEXT NOT NULL DEFAULT '',
			cloud_provider TEXT NOT NULL DEFAULT '',
			cloud_instance_id TEXT NOT NULL DEFAULT '',
			boot_id TEXT NOT NULL DEFAULT '',
			uptime_sec INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS event_chain (
			node_id TEXT NOT NULL,
			seq INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			hash TEXT NOT NULL,
			signature TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			ts TEXT NOT NULL,
			PRIMARY KEY (node_id, seq)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_event_chain_ts ON event_chain(node_id, ts)`,

		`CREATE TABLE IF NOT EXISTS llm_usage (
			id TEXT PRIMARY KEY,
			date TEXT NOT NULL,
			provider TEXT NOT NULL,
			model TEXT NOT NULL,
			tier TEXT NOT NULL DEFAULT '',
			tokens_in INTEGER NOT NULL DEFAULT 0,
			tokens_out INTEGER NOT NULL DEFAULT 0,
			cached_tokens INTEGER NOT NULL DEFAULT 0,
			cost_usd REAL NOT NULL DEFAULT 0,
			task TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_usage_date ON llm_usage(date)`,

		`CREATE TABLE IF NOT EXISTS evidence (
			id TEXT PRIMARY KEY,
			incident_id TEXT NOT NULL,
			node_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			path TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_incident ON evidence(incident_id)`,

		`CREATE TABLE IF NOT EXISTS metrics_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL,
			ts TEXT NOT NULL,
			status TEXT NOT NULL,
			cpu_pct REAL NOT NULL DEFAULT 0,
			mem_avail_bytes INTEGER NOT NULL DEFAULT 0,
			disk_pct REAL NOT NULL DEFAULT 0,
			payload_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_metrics_node_ts ON metrics_history(node_id, ts DESC)`,
	}

	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate sqlite: %w", err)
		}
	}
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(tsLayout)
}

func formatNullTime(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(tsLayout, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func parseNullTime(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mapErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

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

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO incidents (
			id, node_id, source, title, severity, verdict, summary, evidence,
			can_resolve, recommended_action, proposed_plan, risk_level, status,
			tg_message_id, fingerprint, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			node_id = excluded.node_id,
			source = excluded.source,
			title = excluded.title,
			severity = excluded.severity,
			verdict = excluded.verdict,
			summary = excluded.summary,
			evidence = excluded.evidence,
			can_resolve = excluded.can_resolve,
			recommended_action = excluded.recommended_action,
			proposed_plan = excluded.proposed_plan,
			risk_level = excluded.risk_level,
			status = excluded.status,
			tg_message_id = excluded.tg_message_id,
			fingerprint = excluded.fingerprint,
			updated_at = excluded.updated_at
	`,
		inc.ID, inc.NodeID, inc.Source, inc.Title, string(inc.Severity), string(inc.Verdict),
		inc.Summary, inc.Evidence, boolToInt(inc.CanResolve), string(inc.RecommendedAction),
		inc.ProposedPlan, inc.RiskLevel, inc.Status, inc.TGMessageID, inc.Fingerprint,
		formatTime(inc.CreatedAt), formatTime(inc.UpdatedAt),
	)
	return err
}

func scanIncident(row interface{ Scan(dest ...any) error }) (*core.Incident, error) {
	var inc core.Incident
	var sev, verdict, recAction, createdAt, updatedAt string
	var canResolve int
	err := row.Scan(
		&inc.ID, &inc.NodeID, &inc.Source, &inc.Title, &sev, &verdict,
		&inc.Summary, &inc.Evidence, &canResolve, &recAction,
		&inc.ProposedPlan, &inc.RiskLevel, &inc.Status, &inc.TGMessageID,
		&inc.Fingerprint, &createdAt, &updatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	inc.Severity = core.Severity(sev)
	inc.Verdict = core.VerdictType(verdict)
	inc.RecommendedAction = core.RecommendedAction(recAction)
	inc.CanResolve = canResolve != 0
	inc.CreatedAt = parseTime(createdAt)
	inc.UpdatedAt = parseTime(updatedAt)
	return &inc, nil
}

const incidentCols = `id, node_id, source, title, severity, verdict, summary, evidence, can_resolve, recommended_action, proposed_plan, risk_level, status, tg_message_id, fingerprint, created_at, updated_at`

func (s *SQLiteStore) GetIncident(ctx context.Context, id string) (*core.Incident, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+incidentCols+` FROM incidents WHERE id = ?`, id)
	return scanIncident(row)
}

func (s *SQLiteStore) GetIncidentByFingerprint(ctx context.Context, nodeID, fingerprint string) (*core.Incident, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE node_id = ? AND fingerprint = ? ORDER BY updated_at DESC LIMIT 1`,
		nodeID, fingerprint,
	)
	return scanIncident(row)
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

	q := `SELECT ` + incidentCols + ` FROM incidents`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC"
	if filter.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", filter.Limit)
		if filter.Offset > 0 {
			q += fmt.Sprintf(" OFFSET %d", filter.Offset)
		}
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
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

func (s *SQLiteStore) UpdateIncidentStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?`,
		status, formatTime(time.Now().UTC()), id,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteIncident(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM incidents WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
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
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agent_steps (
			id, incident_id, step_num, phase, tool_name, tool_args, tool_output,
			reasoning, tokens_in, tokens_out, cached_tokens, cost_usd, duration_ms, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			tool_output = excluded.tool_output,
			reasoning = excluded.reasoning,
			tokens_in = excluded.tokens_in,
			tokens_out = excluded.tokens_out,
			cached_tokens = excluded.cached_tokens,
			cost_usd = excluded.cost_usd,
			duration_ms = excluded.duration_ms
	`,
		step.ID, step.IncidentID, step.StepNum, step.Phase, step.ToolName,
		step.ToolArgs, step.ToolOutput, step.Reasoning,
		step.TokensIn, step.TokensOut, step.CachedTokens, step.CostUSD,
		step.DurationMS, formatTime(step.CreatedAt),
	)
	return err
}

func (s *SQLiteStore) ListAgentSteps(ctx context.Context, incidentID string) ([]core.AgentStep, error) {
	rows, err := s.db.QueryContext(ctx, `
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
		var createdAt string
		if err := rows.Scan(
			&st.ID, &st.IncidentID, &st.StepNum, &st.Phase, &st.ToolName,
			&st.ToolArgs, &st.ToolOutput, &st.Reasoning,
			&st.TokensIn, &st.TokensOut, &st.CachedTokens, &st.CostUSD,
			&st.DurationMS, &createdAt,
		); err != nil {
			return nil, err
		}
		st.CreatedAt = parseTime(createdAt)
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Audit actions ---

func (s *SQLiteStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = core.ActionStatusApplied
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_actions (
			id, incident_id, node_id, action_type, target, params_json,
			snapshot_json, status, deadman_expires_at, undo_expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = excluded.status,
			snapshot_json = excluded.snapshot_json,
			deadman_expires_at = excluded.deadman_expires_at,
			undo_expires_at = excluded.undo_expires_at
	`,
		rec.ID, rec.IncidentID, rec.NodeID, rec.ActionType, rec.Target,
		rec.ParamsJSON, rec.SnapshotJSON, rec.Status,
		formatNullTime(rec.DeadmanExpiresAt), formatNullTime(rec.UndoExpiresAt),
		formatTime(rec.CreatedAt),
	)
	return err
}

func scanAction(row interface{ Scan(dest ...any) error }) (*core.ActionRecord, error) {
	var rec core.ActionRecord
	var deadman, undo sql.NullString
	var createdAt string
	err := row.Scan(
		&rec.ID, &rec.IncidentID, &rec.NodeID, &rec.ActionType, &rec.Target,
		&rec.ParamsJSON, &rec.SnapshotJSON, &rec.Status, &deadman, &undo, &createdAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	rec.DeadmanExpiresAt = parseNullTime(deadman)
	rec.UndoExpiresAt = parseNullTime(undo)
	rec.CreatedAt = parseTime(createdAt)
	return &rec, nil
}

const actionCols = `id, incident_id, node_id, action_type, target, params_json, snapshot_json, status, deadman_expires_at, undo_expires_at, created_at`

func (s *SQLiteStore) GetAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+actionCols+` FROM audit_actions WHERE id = ?`, id)
	return scanAction(row)
}

func (s *SQLiteStore) ListActions(ctx context.Context, incidentID, nodeID string, limit int) ([]core.ActionRecord, error) {
	var conds []string
	var args []any
	if incidentID != "" {
		conds = append(conds, "incident_id = ?")
		args = append(args, incidentID)
	}
	if nodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, nodeID)
	}
	q := `SELECT ` + actionCols + ` FROM audit_actions`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC"
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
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

func (s *SQLiteStore) ListExpiredDeadmanActions(ctx context.Context, now time.Time) ([]core.ActionRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+actionCols+` FROM audit_actions
		 WHERE status = ? AND deadman_expires_at IS NOT NULL AND deadman_expires_at <= ?
		 ORDER BY deadman_expires_at ASC`,
		core.ActionStatusApplied, formatTime(now),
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

func (s *SQLiteStore) UpdateActionStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE audit_actions SET status = ? WHERE id = ?`, status, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Trust rules ---

func (s *SQLiteStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			scope = excluded.scope,
			match_expr = excluded.match_expr,
			note = excluded.note,
			expires_at = excluded.expires_at
	`, rule.ID, rule.Scope, rule.MatchExpr, rule.Note, formatNullTime(rule.ExpiresAt), formatTime(rule.CreatedAt))
	return err
}

func scanTrustRule(row interface{ Scan(dest ...any) error }) (*core.TrustRule, error) {
	var r core.TrustRule
	var exp sql.NullString
	var createdAt string
	if err := row.Scan(&r.ID, &r.Scope, &r.MatchExpr, &r.Note, &exp, &createdAt); err != nil {
		return nil, mapErr(err)
	}
	r.ExpiresAt = parseNullTime(exp)
	r.CreatedAt = parseTime(createdAt)
	return &r, nil
}

func (s *SQLiteStore) GetTrustRule(ctx context.Context, id string) (*core.TrustRule, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE id = ?`, id,
	)
	return scanTrustRule(row)
}

func (s *SQLiteStore) ListTrustRules(ctx context.Context, scope string) ([]core.TrustRule, error) {
	var rows *sql.Rows
	var err error
	if scope != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE scope = ? ORDER BY created_at DESC`, scope,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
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

func (s *SQLiteStore) DeleteTrustRule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM trust_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// IsTrusted reports whether value matches any unexpired trust rule for scope (or "*").
// Supports exact match, CIDR containment, prefix wildcard (foo*), and path.Match globs.
func (s *SQLiteStore) IsTrusted(ctx context.Context, scope, value string) (bool, error) {
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(ctx,
		`SELECT match_expr, expires_at FROM trust_rules WHERE scope = ? OR scope = '*'`,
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
		var exp sql.NullString
		if err := rows.Scan(&expr, &exp); err != nil {
			return false, err
		}
		if t := parseNullTime(exp); t != nil && !t.After(now) {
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

func (s *SQLiteStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO baselines (key, value_json, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value_json = excluded.value_json,
			updated_at = excluded.updated_at
	`, key, valueJSON, formatTime(time.Now().UTC()))
	return err
}

func (s *SQLiteStore) GetBaseline(ctx context.Context, key string) (*core.Baseline, error) {
	var b core.Baseline
	var updatedAt string
	err := s.db.QueryRowContext(ctx,
		`SELECT key, value_json, updated_at FROM baselines WHERE key = ?`, key,
	).Scan(&b.Key, &b.ValueJSON, &updatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	b.UpdatedAt = parseTime(updatedAt)
	return &b, nil
}

func (s *SQLiteStore) ListBaselines(ctx context.Context, prefix string) ([]core.Baseline, error) {
	var rows *sql.Rows
	var err error
	if prefix != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT key, value_json, updated_at FROM baselines WHERE key LIKE ? ORDER BY key ASC`,
			prefix+"%",
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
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
		var updatedAt string
		if err := rows.Scan(&b.Key, &b.ValueJSON, &updatedAt); err != nil {
			return nil, err
		}
		b.UpdatedAt = parseTime(updatedAt)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteBaseline(ctx context.Context, key string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM baselines WHERE key = ?`, key)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Vulnerabilities ---

func (s *SQLiteStore) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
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

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO vulns (
			id, node_id, cve, kev, cvss, pkg, version, ecosystem, service,
			exposed, patch_available, patch_version, summary, status, detected_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kev = excluded.kev,
			cvss = excluded.cvss,
			version = excluded.version,
			service = excluded.service,
			exposed = excluded.exposed,
			patch_available = excluded.patch_available,
			patch_version = excluded.patch_version,
			summary = excluded.summary,
			status = excluded.status,
			updated_at = excluded.updated_at
	`,
		v.ID, v.NodeID, v.CVE, boolToInt(v.KEV), v.CVSS, v.Pkg, v.Version,
		v.Ecosystem, v.Service, boolToInt(v.Exposed), boolToInt(v.PatchAvailable),
		v.PatchVersion, v.Summary, v.Status, formatTime(v.DetectedAt), formatTime(v.UpdatedAt),
	)
	return err
}

func scanVuln(row interface{ Scan(dest ...any) error }) (*core.VulnFinding, error) {
	var v core.VulnFinding
	var kev, exposed, patchAvail int
	var detectedAt, updatedAt string
	err := row.Scan(
		&v.ID, &v.NodeID, &v.CVE, &kev, &v.CVSS, &v.Pkg, &v.Version,
		&v.Ecosystem, &v.Service, &exposed, &patchAvail,
		&v.PatchVersion, &v.Summary, &v.Status, &detectedAt, &updatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	v.KEV = kev != 0
	v.Exposed = exposed != 0
	v.PatchAvailable = patchAvail != 0
	v.DetectedAt = parseTime(detectedAt)
	v.UpdatedAt = parseTime(updatedAt)
	return &v, nil
}

const vulnCols = `id, node_id, cve, kev, cvss, pkg, version, ecosystem, service, exposed, patch_available, patch_version, summary, status, detected_at, updated_at`

func (s *SQLiteStore) GetVuln(ctx context.Context, id string) (*core.VulnFinding, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+vulnCols+` FROM vulns WHERE id = ?`, id)
	return scanVuln(row)
}

func (s *SQLiteStore) ListVulns(ctx context.Context, nodeID, status string) ([]core.VulnFinding, error) {
	var conds []string
	var args []any
	if nodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, nodeID)
	}
	if status != "" {
		conds = append(conds, "status = ?")
		args = append(args, status)
	}
	q := `SELECT ` + vulnCols + ` FROM vulns`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY kev DESC, cvss DESC, detected_at DESC"

	rows, err := s.db.QueryContext(ctx, q, args...)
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

func (s *SQLiteStore) UpdateVulnStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE vulns SET status = ?, updated_at = ? WHERE id = ?`,
		status, formatTime(time.Now().UTC()), id,
	)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DeleteVuln(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vulns WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Nodes ---

func (s *SQLiteStore) UpsertNode(ctx context.Context, node *core.NodeInfo) error {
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

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO nodes (
			id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash,
			binary_sha256, remote_addr, cloud_provider, cloud_instance_id,
			boot_id, uptime_sec, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			pubkey_fp = excluded.pubkey_fp,
			status = excluded.status,
			last_heartbeat = excluded.last_heartbeat,
			last_seq = excluded.last_seq,
			last_hash = excluded.last_hash,
			binary_sha256 = excluded.binary_sha256,
			remote_addr = excluded.remote_addr,
			cloud_provider = excluded.cloud_provider,
			cloud_instance_id = excluded.cloud_instance_id,
			boot_id = excluded.boot_id,
			uptime_sec = excluded.uptime_sec,
			updated_at = excluded.updated_at
	`,
		node.ID, node.Name, node.PubKeyFP, node.Status, formatTime(node.LastHeartbeat),
		node.LastSeq, node.LastHash, node.BinarySHA256, node.RemoteAddr,
		node.CloudProvider, node.CloudInstanceID, node.BootID, node.UptimeSec,
		formatTime(node.UpdatedAt),
	)
	return err
}

func scanNode(row interface{ Scan(dest ...any) error }) (*core.NodeInfo, error) {
	var n core.NodeInfo
	var hb, updatedAt string
	err := row.Scan(
		&n.ID, &n.Name, &n.PubKeyFP, &n.Status, &hb,
		&n.LastSeq, &n.LastHash, &n.BinarySHA256, &n.RemoteAddr,
		&n.CloudProvider, &n.CloudInstanceID, &n.BootID, &n.UptimeSec, &updatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	n.LastHeartbeat = parseTime(hb)
	n.UpdatedAt = parseTime(updatedAt)
	return &n, nil
}

const nodeCols = `id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash, binary_sha256, remote_addr, cloud_provider, cloud_instance_id, boot_id, uptime_sec, updated_at`

func (s *SQLiteStore) GetNode(ctx context.Context, id string) (*core.NodeInfo, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = ?`, id)
	return scanNode(row)
}

func (s *SQLiteStore) ListNodes(ctx context.Context) ([]core.NodeInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes ORDER BY name ASC`)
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

func (s *SQLiteStore) DeleteNode(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Event chain (append-only) ---

func (s *SQLiteStore) AppendSignedEvent(ctx context.Context, ev *core.SignedEvent) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO event_chain (node_id, seq, event_type, prev_hash, hash, signature, payload_json, ts)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.NodeID, ev.Seq, ev.EventType, ev.PrevHash, ev.Hash, ev.Signature, ev.PayloadJSON, formatTime(ev.TS))
	return err
}

func (s *SQLiteStore) ListSignedEvents(ctx context.Context, nodeID string, afterSeq int64, limit int) ([]core.SignedEvent, error) {
	q := `SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		  FROM event_chain WHERE node_id = ? AND seq > ? ORDER BY seq ASC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.QueryContext(ctx, q, nodeID, afterSeq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.SignedEvent
	for rows.Next() {
		var ev core.SignedEvent
		var ts string
		if err := rows.Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &ts); err != nil {
			return nil, err
		}
		ev.TS = parseTime(ts)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetLastSignedEvent(ctx context.Context, nodeID string) (*core.SignedEvent, error) {
	var ev core.SignedEvent
	var ts string
	err := s.db.QueryRowContext(ctx, `
		SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		FROM event_chain WHERE node_id = ? ORDER BY seq DESC LIMIT 1
	`, nodeID).Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &ts)
	if err != nil {
		return nil, mapErr(err)
	}
	ev.TS = parseTime(ts)
	return &ev, nil
}

// --- LLM usage ---

func (s *SQLiteStore) RecordLLMUsage(ctx context.Context, usage *core.LLMUsage) error {
	now := time.Now().UTC()
	if usage.CreatedAt.IsZero() {
		usage.CreatedAt = now
	}
	if usage.Date == "" {
		usage.Date = usage.CreatedAt.UTC().Format("2006-01-02")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO llm_usage (id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, usage.ID, usage.Date, usage.Provider, usage.Model, usage.Tier,
		usage.TokensIn, usage.TokensOut, usage.CachedTokens, usage.CostUSD,
		usage.Task, formatTime(usage.CreatedAt),
	)
	return err
}

func (s *SQLiteStore) GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error) {
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	var ds core.DailySpend
	ds.Date = date
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(cost_usd), 0), COALESCE(SUM(tokens_in), 0),
			COALESCE(SUM(tokens_out), 0), COALESCE(SUM(cached_tokens), 0), COUNT(*)
		FROM llm_usage WHERE date = ?
	`, date).Scan(&ds.TotalUSD, &ds.TokensIn, &ds.TokensOut, &ds.CachedTokens, &ds.Calls)
	if err != nil {
		return nil, err
	}
	return &ds, nil
}

func (s *SQLiteStore) ListLLMUsage(ctx context.Context, date string, limit int) ([]core.LLMUsage, error) {
	var args []any
	q := `SELECT id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at FROM llm_usage`
	if date != "" {
		q += " WHERE date = ?"
		args = append(args, date)
	}
	q += " ORDER BY created_at DESC"
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.LLMUsage
	for rows.Next() {
		var u core.LLMUsage
		var createdAt string
		if err := rows.Scan(&u.ID, &u.Date, &u.Provider, &u.Model, &u.Tier,
			&u.TokensIn, &u.TokensOut, &u.CachedTokens, &u.CostUSD, &u.Task, &createdAt,
		); err != nil {
			return nil, err
		}
		u.CreatedAt = parseTime(createdAt)
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- Evidence ---

func (s *SQLiteStore) SaveEvidence(ctx context.Context, ev *core.EvidenceItem) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO evidence (id, incident_id, node_id, kind, path, summary, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kind = excluded.kind,
			path = excluded.path,
			summary = excluded.summary
	`, ev.ID, ev.IncidentID, ev.NodeID, ev.Kind, ev.Path, ev.Summary, formatTime(ev.CreatedAt))
	return err
}

func (s *SQLiteStore) ListEvidence(ctx context.Context, incidentID string) ([]core.EvidenceItem, error) {
	rows, err := s.db.QueryContext(ctx, `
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
		var createdAt string
		if err := rows.Scan(&ev.ID, &ev.IncidentID, &ev.NodeID, &ev.Kind, &ev.Path, &ev.Summary, &createdAt); err != nil {
			return nil, err
		}
		ev.CreatedAt = parseTime(createdAt)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteEvidence(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// --- Metrics history ---

func (s *SQLiteStore) SaveMetrics(ctx context.Context, m *core.SurvivalMetrics) error {
	if m.Timestamp.IsZero() {
		m.Timestamp = time.Now().UTC()
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal metrics: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO metrics_history (node_id, ts, status, cpu_pct, mem_avail_bytes, disk_pct, payload_json)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, m.NodeID, formatTime(m.Timestamp), string(m.Status), m.CPUPct, int64(m.MemAvailBytes), m.DiskPct, string(payload))
	return err
}

func (s *SQLiteStore) ListMetrics(ctx context.Context, nodeID string, since time.Time, limit int) ([]core.SurvivalMetrics, error) {
	var conds []string
	var args []any
	if nodeID != "" {
		conds = append(conds, "node_id = ?")
		args = append(args, nodeID)
	}
	if !since.IsZero() {
		conds = append(conds, "ts >= ?")
		args = append(args, formatTime(since))
	}
	q := `SELECT payload_json FROM metrics_history`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY ts DESC"
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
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
