package store

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"vigil/internal/core"
)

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

// ListExpiredDeadmanActionsForNode returns expired applied Dead-Man's Switch actions
// owned by nodeID (or legacy rows with an empty node_id), ensuring the Hub never
// executes rollback reverters belonging to remote nodes.
func (s *PostgresStore) ListExpiredDeadmanActionsForNode(ctx context.Context, nodeID string, now time.Time) ([]core.ActionRecord, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+actionCols+` FROM audit_actions
		 WHERE status = $1 AND deadman_expires_at IS NOT NULL AND deadman_expires_at <= $2
		   AND (node_id = $3 OR node_id = '')
		 ORDER BY deadman_expires_at ASC`,
		core.ActionStatusApplied, now.UTC(), nodeID,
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

const upsertVulnSQL = `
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
		status = CASE
			WHEN vulns.status IN ('accepted', 'quarantined') AND EXCLUDED.status = 'open'
			THEN vulns.status
			ELSE EXCLUDED.status
		END,
		updated_at = EXCLUDED.updated_at
`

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

	_, err := s.pool.Exec(ctx, upsertVulnSQL,
		v.ID, v.NodeID, v.CVE, v.KEV, v.CVSS, v.Pkg, v.Version,
		v.Ecosystem, v.Service, v.Exposed, v.PatchAvailable,
		v.PatchVersion, v.Summary, v.Status, v.DetectedAt.UTC(), v.UpdatedAt.UTC(),
	)
	return err
}

// UpsertVulnsBatch upserts all vulnerability findings in a single pgx.Batch
// transaction round-trip, preserving accepted/quarantined statuses on re-detection.
func (s *PostgresStore) UpsertVulnsBatch(ctx context.Context, vulns []core.VulnFinding) error {
	if len(vulns) == 0 {
		return nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin vuln batch tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := time.Now().UTC()
	batch := &pgx.Batch{}
	for i := range vulns {
		v := vulns[i]
		if v.DetectedAt.IsZero() {
			v.DetectedAt = now
		}
		if v.UpdatedAt.IsZero() {
			v.UpdatedAt = now
		}
		if v.Status == "" {
			v.Status = core.VulnStatusOpen
		}
		batch.Queue(upsertVulnSQL,
			v.ID, v.NodeID, v.CVE, v.KEV, v.CVSS, v.Pkg, v.Version,
			v.Ecosystem, v.Service, v.Exposed, v.PatchAvailable,
			v.PatchVersion, v.Summary, v.Status, v.DetectedAt.UTC(), v.UpdatedAt.UTC(),
		)
	}

	br := tx.SendBatch(ctx, batch)
	for i := range vulns {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return fmt.Errorf("upsert vuln batch item %d (%s): %w", i, vulns[i].ID, err)
		}
	}
	if err := br.Close(); err != nil {
		return fmt.Errorf("close vuln batch: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit vuln batch tx: %w", err)
	}
	return nil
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

// CountOpenVulnsBySeverity aggregates open vulnerabilities in a single SQL query
// returning counts keyed by "open", "kev", "actionable", "critical", "high", "medium", and "low".
func (s *PostgresStore) CountOpenVulnsBySeverity(ctx context.Context) (map[string]int, error) {
	var openCount, kevCount, actionableCount, criticalCount, highCount, mediumCount, lowCount int
	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)::int,
			COUNT(*) FILTER (WHERE kev)::int,
			COUNT(*) FILTER (WHERE kev OR exposed OR cvss >= 7.0)::int,
			COUNT(*) FILTER (WHERE cvss >= 9.0)::int,
			COUNT(*) FILTER (WHERE cvss >= 7.0 AND cvss < 9.0)::int,
			COUNT(*) FILTER (WHERE cvss >= 4.0 AND cvss < 7.0)::int,
			COUNT(*) FILTER (WHERE cvss < 4.0)::int
		FROM vulns
		WHERE status = $1
	`, core.VulnStatusOpen).Scan(
		&openCount, &kevCount, &actionableCount,
		&criticalCount, &highCount, &mediumCount, &lowCount,
	)
	if err != nil {
		return nil, err
	}
	return map[string]int{
		"open":       openCount,
		"kev":        kevCount,
		"actionable": actionableCount,
		"critical":   criticalCount,
		"high":       highCount,
		"medium":     mediumCount,
		"low":        lowCount,
	}, nil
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

// ReconcileNodeVulns marks previously-open vulnerability findings for nodeID that are
// absent from activeIDs as fixed, preserving accepted and quarantined rows.
func (s *PostgresStore) ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return 0, nil
	}
	now := time.Now().UTC()
	if len(activeIDs) == 0 {
		tag, err := s.pool.Exec(ctx, `
			UPDATE vulns
			SET status = $1, updated_at = $2
			WHERE node_id = $3 AND status = $4
		`, core.VulnStatusFixed, now, nodeID, core.VulnStatusOpen)
		if err != nil {
			return 0, err
		}
		return tag.RowsAffected(), nil
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE vulns
		SET status = $1, updated_at = $2
		WHERE node_id = $3
		  AND status = $4
		  AND NOT (id = ANY($5))
	`, core.VulnStatusFixed, now, nodeID, core.VulnStatusOpen, activeIDs)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
