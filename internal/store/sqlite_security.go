package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"vigil/internal/core"
)

// --- Audit actions ---

func (s *SQLiteStore) SaveAction(ctx context.Context, rec *core.ActionRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Status == "" {
		rec.Status = core.ActionStatusApplied
	}
	res, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO audit_actions (
			id, incident_id, node_id, action_type, target, params_json,
			snapshot_json, status, deadman_expires_at, undo_expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = EXCLUDED.status,
			snapshot_json = EXCLUDED.snapshot_json,
			deadman_expires_at = EXCLUDED.deadman_expires_at,
			undo_expires_at = EXCLUDED.undo_expires_at
		WHERE audit_actions.node_id = EXCLUDED.node_id
	`,
		rec.ID, rec.IncidentID, rec.NodeID, rec.ActionType, rec.Target,
		rec.ParamsJSON, rec.SnapshotJSON, rec.Status,
		formatSQLiteTimePtr(rec.DeadmanExpiresAt), formatSQLiteTimePtr(rec.UndoExpiresAt),
		formatSQLiteTime(rec.CreatedAt),
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: action %q belongs to another node", ErrCrossNodeConflict, rec.ID)
	}
	return nil
}

func scanSQLiteAction(row sqlRowScanner) (*core.ActionRecord, error) {
	var rec core.ActionRecord
	var deadmanRaw, undoRaw sql.NullString
	var createdRaw string
	err := row.Scan(
		&rec.ID, &rec.IncidentID, &rec.NodeID, &rec.ActionType, &rec.Target,
		&rec.ParamsJSON, &rec.SnapshotJSON, &rec.Status, &deadmanRaw, &undoRaw, &createdRaw,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	deadman, err := parseSQLiteNullTime(deadmanRaw)
	if err != nil {
		return nil, err
	}
	undo, err := parseSQLiteNullTime(undoRaw)
	if err != nil {
		return nil, err
	}
	createdAt, err := parseSQLiteTime(createdRaw)
	if err != nil {
		return nil, err
	}
	rec.DeadmanExpiresAt = deadman
	rec.UndoExpiresAt = undo
	rec.CreatedAt = createdAt
	return &rec, nil
}

func (s *SQLiteStore) GetAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+actionCols+` FROM audit_actions WHERE id = ?`, id)
	return scanSQLiteAction(row)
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
	var b strings.Builder
	b.WriteString("SELECT ")
	b.WriteString(actionCols)
	b.WriteString(" FROM audit_actions")
	if len(conds) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(conds, " AND "))
	}
	b.WriteString(" ORDER BY created_at DESC")
	if limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, limit)
	}

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ActionRecord
	for rows.Next() {
		rec, err := scanSQLiteAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListExpiredDeadmanActions(ctx context.Context, now time.Time) ([]core.ActionRecord, error) {
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT `+actionCols+` FROM audit_actions
		 WHERE status = ? AND deadman_expires_at IS NOT NULL AND deadman_expires_at <= ?
		 ORDER BY deadman_expires_at ASC`,
		core.ActionStatusApplied, formatSQLiteTime(now),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ActionRecord
	for rows.Next() {
		rec, err := scanSQLiteAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListExpiredDeadmanActionsForNode(ctx context.Context, nodeID string, now time.Time) ([]core.ActionRecord, error) {
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT `+actionCols+` FROM audit_actions
		 WHERE status = ? AND deadman_expires_at IS NOT NULL AND deadman_expires_at <= ?
		   AND (node_id = ? OR node_id = '')
		 ORDER BY deadman_expires_at ASC`,
		core.ActionStatusApplied, formatSQLiteTime(now), nodeID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.ActionRecord
	for rows.Next() {
		rec, err := scanSQLiteAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateActionStatus(ctx context.Context, id, status string) error {
	res, err := s.writeDB.ExecContext(ctx, `UPDATE audit_actions SET status = ? WHERE id = ?`, status, id)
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

// --- Trust rules ---

func (s *SQLiteStore) SaveTrustRule(ctx context.Context, rule *core.TrustRule) error {
	if rule == nil {
		return fmt.Errorf("nil trust rule")
	}
	if err := core.ValidateTrustRuleMatchExpr(rule.MatchExpr); err != nil {
		return err
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			scope = EXCLUDED.scope,
			match_expr = EXCLUDED.match_expr,
			note = EXCLUDED.note,
			expires_at = EXCLUDED.expires_at
	`, rule.ID, rule.Scope, rule.MatchExpr, rule.Note, formatSQLiteTimePtr(rule.ExpiresAt), formatSQLiteTime(rule.CreatedAt))
	return err
}

// SaveTrustRuleAndUpdateIncident validates rule, verifies incidentID exists, upserts rule,
// and updates incident status atomically inside a single SQLite transaction.
func (s *SQLiteStore) SaveTrustRuleAndUpdateIncident(ctx context.Context, rule *core.TrustRule, incidentID, newStatus string) error {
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

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite trust rule incident tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx,
		`UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?`,
		newStatus, formatSQLiteTime(now), incidentID,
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

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			scope = EXCLUDED.scope,
			match_expr = EXCLUDED.match_expr,
			note = EXCLUDED.note,
			expires_at = EXCLUDED.expires_at
	`, rule.ID, rule.Scope, rule.MatchExpr, rule.Note, formatSQLiteTimePtr(rule.ExpiresAt), formatSQLiteTime(rule.CreatedAt)); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite trust rule incident tx: %w", err)
	}
	committed = true
	return nil
}

// SaveTrustRuleAndUpdateVuln validates rule, verifies vulnID exists, upserts rule,
// and updates vulnerability status atomically inside a single SQLite transaction.
func (s *SQLiteStore) SaveTrustRuleAndUpdateVuln(ctx context.Context, rule *core.TrustRule, vulnID, newStatus string) error {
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

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite trust rule vuln tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx,
		`UPDATE vulns SET status = ?, updated_at = ? WHERE id = ?`,
		newStatus, formatSQLiteTime(now), vulnID,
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

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO trust_rules (id, scope, match_expr, note, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			scope = EXCLUDED.scope,
			match_expr = EXCLUDED.match_expr,
			note = EXCLUDED.note,
			expires_at = EXCLUDED.expires_at
	`, rule.ID, rule.Scope, rule.MatchExpr, rule.Note, formatSQLiteTimePtr(rule.ExpiresAt), formatSQLiteTime(rule.CreatedAt)); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite trust rule vuln tx: %w", err)
	}
	committed = true
	return nil
}

func scanSQLiteTrustRule(row sqlRowScanner) (*core.TrustRule, error) {
	var r core.TrustRule
	var expRaw sql.NullString
	var createdRaw string
	if err := row.Scan(&r.ID, &r.Scope, &r.MatchExpr, &r.Note, &expRaw, &createdRaw); err != nil {
		return nil, mapSQLiteErr(err)
	}
	exp, err := parseSQLiteNullTime(expRaw)
	if err != nil {
		return nil, err
	}
	createdAt, err := parseSQLiteTime(createdRaw)
	if err != nil {
		return nil, err
	}
	r.ExpiresAt = exp
	r.CreatedAt = createdAt
	return &r, nil
}

func (s *SQLiteStore) GetTrustRule(ctx context.Context, id string) (*core.TrustRule, error) {
	row := s.readDB.QueryRowContext(ctx,
		`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE id = ?`, id,
	)
	return scanSQLiteTrustRule(row)
}

func (s *SQLiteStore) ListTrustRules(ctx context.Context, scope string) ([]core.TrustRule, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if scope != "" {
		rows, err = s.readDB.QueryContext(ctx,
			`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules WHERE scope = ? ORDER BY created_at DESC`, scope,
		)
	} else {
		rows, err = s.readDB.QueryContext(ctx,
			`SELECT id, scope, match_expr, note, expires_at, created_at FROM trust_rules ORDER BY created_at DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.TrustRule
	for rows.Next() {
		r, err := scanSQLiteTrustRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteTrustRule(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM trust_rules WHERE id = ?`, id)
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

// IsTrusted reports whether value matches any unexpired trust rule for scope (or "*").
func (s *SQLiteStore) IsTrusted(ctx context.Context, scope, value string) (bool, error) {
	nowStr := formatSQLiteTime(time.Now().UTC())
	rows, err := s.readDB.QueryContext(ctx,
		`SELECT match_expr FROM trust_rules
		 WHERE (scope = ? OR scope = '*')
		   AND (expires_at IS NULL OR expires_at > ?)`,
		scope, nowStr,
	)
	if err != nil {
		return false, err
	}
	defer rows.Close()

	var valAddr netip.Addr
	valIsIP := false
	if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		valAddr = addr.Unmap()
		valIsIP = true
	}

	for rows.Next() {
		var expr string
		if err := rows.Scan(&expr); err != nil {
			return false, err
		}
		if matchTrustExpr(expr, value, valAddr, valIsIP) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// --- Baselines ---

func (s *SQLiteStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO baselines (key, value_json, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value_json = EXCLUDED.value_json,
			updated_at = EXCLUDED.updated_at
	`, key, valueJSON, formatSQLiteTime(time.Now().UTC()))
	return err
}

func (s *SQLiteStore) GetBaseline(ctx context.Context, key string) (*core.Baseline, error) {
	var b core.Baseline
	var updatedRaw string
	err := s.readDB.QueryRowContext(ctx,
		`SELECT key, value_json, updated_at FROM baselines WHERE key = ?`, key,
	).Scan(&b.Key, &b.ValueJSON, &updatedRaw)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	updatedAt, err := parseSQLiteTime(updatedRaw)
	if err != nil {
		return nil, err
	}
	b.UpdatedAt = updatedAt
	return &b, nil
}

func (s *SQLiteStore) ListBaselines(ctx context.Context, prefix string) ([]core.Baseline, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if prefix != "" {
		// Use substr() instead of LIKE so prefix matching is strictly case-sensitive
		// and treats '_' / '%' literally.
		rows, err = s.readDB.QueryContext(ctx,
			`SELECT key, value_json, updated_at FROM baselines WHERE substr(key, 1, length(?)) = ? ORDER BY key ASC`,
			prefix, prefix,
		)
	} else {
		rows, err = s.readDB.QueryContext(ctx,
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
		var updatedRaw string
		if err := rows.Scan(&b.Key, &b.ValueJSON, &updatedRaw); err != nil {
			return nil, err
		}
		updatedAt, err := parseSQLiteTime(updatedRaw)
		if err != nil {
			return nil, err
		}
		b.UpdatedAt = updatedAt
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteBaseline(ctx context.Context, key string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM baselines WHERE key = ?`, key)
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

// --- Vulnerabilities ---

const sqliteUpsertVulnSQL = `
	INSERT INTO vulns (
		id, node_id, cve, kev, cvss, pkg, version, ecosystem, service,
		exposed, patch_available, patch_version, summary, status, detected_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
	WHERE vulns.node_id = EXCLUDED.node_id
`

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

	res, err := s.writeDB.ExecContext(ctx, sqliteUpsertVulnSQL,
		v.ID, v.NodeID, v.CVE, boolToInt(v.KEV), v.CVSS, v.Pkg, v.Version,
		v.Ecosystem, v.Service, boolToInt(v.Exposed), boolToInt(v.PatchAvailable),
		v.PatchVersion, v.Summary, v.Status, formatSQLiteTime(v.DetectedAt), formatSQLiteTime(v.UpdatedAt),
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, v.ID)
	}
	return nil
}

// UpsertVulnsBatch upserts all vulnerability findings in a single prepared transaction.
func (s *SQLiteStore) UpsertVulnsBatch(ctx context.Context, vulns []core.VulnFinding) error {
	if len(vulns) == 0 {
		return nil
	}
	sorted := make([]core.VulnFinding, len(vulns))
	copy(sorted, vulns)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID < sorted[j].ID
	})

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite vuln batch tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	stmt, err := tx.PrepareContext(ctx, sqliteUpsertVulnSQL)
	if err != nil {
		return fmt.Errorf("prepare sqlite vuln batch: %w", err)
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for i := range sorted {
		v := sorted[i]
		if v.DetectedAt.IsZero() {
			v.DetectedAt = now
		}
		if v.UpdatedAt.IsZero() {
			v.UpdatedAt = now
		}
		if v.Status == "" {
			v.Status = core.VulnStatusOpen
		}
		res, err := stmt.ExecContext(ctx,
			v.ID, v.NodeID, v.CVE, boolToInt(v.KEV), v.CVSS, v.Pkg, v.Version,
			v.Ecosystem, v.Service, boolToInt(v.Exposed), boolToInt(v.PatchAvailable),
			v.PatchVersion, v.Summary, v.Status, formatSQLiteTime(v.DetectedAt), formatSQLiteTime(v.UpdatedAt),
		)
		if err != nil {
			return fmt.Errorf("upsert sqlite vuln batch item %d (%s): %w", i, v.ID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, v.ID)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite vuln batch tx: %w", err)
	}
	committed = true
	return nil
}

func scanSQLiteVuln(row sqlRowScanner) (*core.VulnFinding, error) {
	var v core.VulnFinding
	var kev, exposed, patchAvail int
	var detectedRaw, updatedRaw string
	err := row.Scan(
		&v.ID, &v.NodeID, &v.CVE, &kev, &v.CVSS, &v.Pkg, &v.Version,
		&v.Ecosystem, &v.Service, &exposed, &patchAvail,
		&v.PatchVersion, &v.Summary, &v.Status, &detectedRaw, &updatedRaw,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	detectedAt, err := parseSQLiteTime(detectedRaw)
	if err != nil {
		return nil, err
	}
	updatedAt, err := parseSQLiteTime(updatedRaw)
	if err != nil {
		return nil, err
	}
	v.KEV = kev != 0
	v.Exposed = exposed != 0
	v.PatchAvailable = patchAvail != 0
	v.DetectedAt = detectedAt
	v.UpdatedAt = updatedAt
	return &v, nil
}

func (s *SQLiteStore) GetVuln(ctx context.Context, id string) (*core.VulnFinding, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+vulnCols+` FROM vulns WHERE id = ?`, id)
	return scanSQLiteVuln(row)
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
	var b strings.Builder
	b.WriteString("SELECT ")
	b.WriteString(vulnCols)
	b.WriteString(" FROM vulns")
	if len(conds) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(conds, " AND "))
	}
	b.WriteString(" ORDER BY kev DESC, cvss DESC, detected_at DESC LIMIT ?")
	args = append(args, defaultListVulnsLimit)

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.VulnFinding
	for rows.Next() {
		v, err := scanSQLiteVuln(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CountOpenVulnsBySeverity(ctx context.Context) (map[string]int, error) {
	var openCount, kevCount, actionableCount, criticalCount, highCount, mediumCount, lowCount int
	err := s.readDB.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE kev <> 0),
			COUNT(*) FILTER (WHERE kev <> 0 OR exposed <> 0 OR cvss >= 7.0),
			COUNT(*) FILTER (WHERE cvss >= 9.0),
			COUNT(*) FILTER (WHERE cvss >= 7.0 AND cvss < 9.0),
			COUNT(*) FILTER (WHERE cvss >= 4.0 AND cvss < 7.0),
			COUNT(*) FILTER (WHERE cvss < 4.0)
		FROM vulns
		WHERE status = ?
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

func (s *SQLiteStore) UpdateVulnStatus(ctx context.Context, id, status string) error {
	res, err := s.writeDB.ExecContext(ctx,
		`UPDATE vulns SET status = ?, updated_at = ? WHERE id = ?`,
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

func (s *SQLiteStore) DeleteVuln(ctx context.Context, id string) error {
	res, err := s.writeDB.ExecContext(ctx, `DELETE FROM vulns WHERE id = ?`, id)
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

// ReconcileNodeVulns marks previously-open vulnerability findings for nodeID that are
// absent from activeIDs as fixed, preserving accepted and quarantined rows.
func (s *SQLiteStore) ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return 0, nil
	}
	nowStr := formatSQLiteTime(time.Now().UTC())
	if len(activeIDs) == 0 {
		res, err := s.writeDB.ExecContext(ctx, `
			UPDATE vulns
			SET status = ?, updated_at = ?
			WHERE node_id = ? AND status = ?
		`, core.VulnStatusFixed, nowStr, nodeID, core.VulnStatusOpen)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	idsJSON, err := json.Marshal(activeIDs)
	if err != nil {
		return 0, fmt.Errorf("marshal active vuln ids: %w", err)
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE vulns
		SET status = ?, updated_at = ?
		WHERE node_id = ?
		  AND status = ?
		  AND id NOT IN (SELECT value FROM json_each(?))
	`, core.VulnStatusFixed, nowStr, nodeID, core.VulnStatusOpen, string(idsJSON))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SyncNodeVulns atomically upserts findings (sorted by ID) and, when complete is true,
// reconciles previously-open findings absent from findings to 'fixed' (including when
// len(findings) == 0).
func (s *SQLiteStore) SyncNodeVulns(ctx context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return 0, nil
	}
	now := time.Now().UTC()
	nowStr := formatSQLiteTime(now)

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

	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin sqlite sync node vulns tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	activeIDs := make([]string, 0, len(sorted))
	if len(sorted) > 0 {
		stmt, err := tx.PrepareContext(ctx, sqliteUpsertVulnSQL)
		if err != nil {
			return 0, fmt.Errorf("prepare sqlite sync vuln batch: %w", err)
		}
		for i := range sorted {
			v := sorted[i]
			activeIDs = append(activeIDs, v.ID)
			res, err := stmt.ExecContext(ctx,
				v.ID, v.NodeID, v.CVE, boolToInt(v.KEV), v.CVSS, v.Pkg, v.Version,
				v.Ecosystem, v.Service, boolToInt(v.Exposed), boolToInt(v.PatchAvailable),
				v.PatchVersion, v.Summary, v.Status, formatSQLiteTime(v.DetectedAt), formatSQLiteTime(v.UpdatedAt),
			)
			if err != nil {
				_ = stmt.Close()
				return 0, fmt.Errorf("sync sqlite vuln item %d (%s): %w", i, v.ID, err)
			}
			n, err := res.RowsAffected()
			if err != nil {
				_ = stmt.Close()
				return 0, err
			}
			if n == 0 {
				_ = stmt.Close()
				return 0, fmt.Errorf("%w: vuln %q belongs to another node", ErrCrossNodeConflict, v.ID)
			}
		}
		if err := stmt.Close(); err != nil {
			return 0, err
		}
	}

	var reconciled int64
	if complete {
		activeIDs = dedupeStrings(activeIDs)
		if len(activeIDs) == 0 {
			res, err := tx.ExecContext(ctx, `
				UPDATE vulns
				SET status = ?, updated_at = ?
				WHERE node_id = ? AND status = ?
			`, core.VulnStatusFixed, nowStr, nodeID, core.VulnStatusOpen)
			if err != nil {
				return 0, fmt.Errorf("reconcile empty sqlite node vulns: %w", err)
			}
			reconciled, err = res.RowsAffected()
			if err != nil {
				return 0, err
			}
		} else {
			idsJSON, err := json.Marshal(activeIDs)
			if err != nil {
				return 0, fmt.Errorf("marshal active vuln ids: %w", err)
			}
			res, err := tx.ExecContext(ctx, `
				UPDATE vulns
				SET status = ?, updated_at = ?
				WHERE node_id = ?
				  AND status = ?
				  AND id NOT IN (SELECT value FROM json_each(?))
			`, core.VulnStatusFixed, nowStr, nodeID, core.VulnStatusOpen, string(idsJSON))
			if err != nil {
				return 0, fmt.Errorf("reconcile sqlite node vulns: %w", err)
			}
			reconciled, err = res.RowsAffected()
			if err != nil {
				return 0, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit sqlite sync node vulns tx: %w", err)
	}
	committed = true
	return reconciled, nil
}
