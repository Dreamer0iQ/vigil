package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

var sqliteSchemaMigrations = []schemaMigration{
	{
		version: 1,
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS schema_migrations (
				version INTEGER PRIMARY KEY,
				applied_at TEXT NOT NULL DEFAULT (` + sqliteNowExpr + `)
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

			`CREATE TRIGGER IF NOT EXISTS trg_event_chain_no_update
			BEFORE UPDATE ON event_chain
			BEGIN
				SELECT RAISE(ABORT, 'event_chain is append-only: UPDATE is forbidden');
			END`,
			`CREATE TRIGGER IF NOT EXISTS trg_event_chain_no_delete
			BEFORE DELETE ON event_chain
			BEGIN
				SELECT RAISE(ABORT, 'event_chain is append-only: DELETE is forbidden');
			END`,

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
		},
	},
	{
		version: 2,
		stmts: []string{
			// Collapse any pre-existing duplicate active incidents per (node_id, fingerprint)
			// before installing the partial unique index.
			`UPDATE incidents SET status = 'ignored', updated_at = ` + sqliteNowExpr + `
			WHERE id IN (
				SELECT id FROM (
					SELECT id,
						ROW_NUMBER() OVER (
							PARTITION BY node_id, fingerprint
							ORDER BY updated_at DESC, created_at DESC, id DESC
						) AS rn
					FROM incidents
					WHERE fingerprint <> '' AND status IN ('open', 'resolving')
				) dup
				WHERE dup.rn > 1
			)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_open_fp
			ON incidents(node_id, fingerprint)
			WHERE fingerprint <> '' AND status IN ('open', 'resolving')`,
		},
	},
	{
		version: 3,
		stmts: []string{
			// Ensure append-only triggers exist for witness audit log parity with PG v3.
			`CREATE TRIGGER IF NOT EXISTS trg_event_chain_no_update
			BEFORE UPDATE ON event_chain
			BEGIN
				SELECT RAISE(ABORT, 'event_chain is append-only: UPDATE is forbidden');
			END`,
			`CREATE TRIGGER IF NOT EXISTS trg_event_chain_no_delete
			BEFORE DELETE ON event_chain
			BEGIN
				SELECT RAISE(ABORT, 'event_chain is append-only: DELETE is forbidden');
			END`,

			// Persist remote node services and listening ports snapshots for fleet visibility.
			`CREATE TABLE IF NOT EXISTS node_snapshots (
				node_id TEXT PRIMARY KEY,
				services_json TEXT NOT NULL DEFAULT '[]',
				ports_json TEXT NOT NULL DEFAULT '[]',
				collected_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,

			// Retention pruning indexes.
			`CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_history(ts)`,
			`CREATE INDEX IF NOT EXISTS idx_agent_steps_ts ON agent_steps(created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_llm_usage_day ON llm_usage(created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_incidents_status_updated ON incidents(status, updated_at)`,
		},
	},
	{
		version: 4,
		stmts: []string{
			`CREATE INDEX IF NOT EXISTS idx_evidence_created_at ON evidence (created_at)`,
		},
	},
	{
		version: 5,
		stmts: []string{
			`CREATE INDEX IF NOT EXISTS idx_trust_rules_expires_at ON trust_rules (expires_at) WHERE expires_at IS NOT NULL`,
		},
	},
	{
		version: 6,
		stmts: []string{
			`CREATE INDEX IF NOT EXISTS idx_metrics_node_ts_id ON metrics_history (node_id, ts DESC, id DESC)`,
		},
	},
	{
		version: 7,
		stmts: []string{
			`DROP INDEX IF EXISTS idx_metrics_node_ts`,
		},
	},
	{
		version: 8,
		stmts: []string{
			`CREATE INDEX IF NOT EXISTS idx_vulns_status_updated ON vulns (status, updated_at)`,

			`DELETE FROM vulns
			WHERE status = 'open' AND cvss = 0 AND kev = 0 AND summary = ''`,

			`UPDATE incidents
			SET status = 'resolved', updated_at = ` + sqliteNowExpr + `
			WHERE id IN (
				SELECT id FROM (
					SELECT id,
						ROW_NUMBER() OVER (
							PARTITION BY node_id
							ORDER BY
								(CASE WHEN fingerprint = 'vuln:' || node_id || ':assessment' THEN 0 ELSE 1 END) ASC,
								(CASE WHEN source = 'vuln_scan' THEN 0 ELSE 1 END) ASC,
								updated_at DESC,
								created_at DESC,
								id DESC
						) AS rn
					FROM incidents
					WHERE status IN ('open', 'resolving')
					  AND (fingerprint LIKE 'vuln:%:summary:%' OR fingerprint = 'vuln:' || node_id || ':assessment')
				) ranked
				WHERE ranked.rn > 1
			)`,

			`UPDATE incidents
			SET status = 'resolved', updated_at = ` + sqliteNowExpr + `
			WHERE status IN ('open', 'resolving')
			  AND EXISTS (
				SELECT 1 FROM nodes n
				WHERE n.id = incidents.node_id
				  AND n.status = 'online'
				  AND incidents.fingerprint = 'heartbeat_timeout:' || n.id
			  )`,
		},
	},
	{
		version: 9,
		stmts: []string{
			`ALTER TABLE incidents ADD COLUMN planned_actions_json TEXT NOT NULL DEFAULT '[]'`,
			`ALTER TABLE nodes ADD COLUMN pending_binary_sha256 TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE nodes ADD COLUMN pending_binary_until TEXT`,
			`CREATE INDEX IF NOT EXISTS idx_audit_actions_created_at ON audit_actions (created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_incidents_node_created ON incidents (node_id, created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_vulns_node_status_rank ON vulns (node_id, status, kev DESC, cvss DESC, detected_at DESC)`,
		},
	},
	{
		version: 10,
		stmts: []string{
			`ALTER TABLE node_snapshots ADD COLUMN cron_jobs_json TEXT NOT NULL DEFAULT '[]'`,
		},
	},
}

func readSQLiteSchemaVersion(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}) (int, error) {
	var exists int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&exists); err != nil {
		return 0, fmt.Errorf("check sqlite schema_migrations: %w", err)
	}
	if exists == 0 {
		return 0, nil
	}
	var currentVersion int
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&currentVersion); err != nil {
		return 0, fmt.Errorf("read sqlite schema_migrations version: %w", err)
	}
	return currentVersion, nil
}

func sqliteTableHasColumn(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// execSQLiteMigrationStmt executes a migration statement, making
// "ALTER TABLE <table> ADD COLUMN <col> ..." idempotent if the column already exists.
func execSQLiteMigrationStmt(ctx context.Context, tx *sql.Tx, stmt string) error {
	fields := strings.Fields(stmt)
	if len(fields) >= 6 &&
		strings.EqualFold(fields[0], "ALTER") &&
		strings.EqualFold(fields[1], "TABLE") &&
		strings.EqualFold(fields[3], "ADD") &&
		strings.EqualFold(fields[4], "COLUMN") {
		table := strings.Trim(fields[2], "`\"[]")
		col := strings.Trim(fields[5], "`\"[]")
		if has, err := sqliteTableHasColumn(ctx, tx, table, col); err != nil {
			return err
		} else if has {
			return nil
		}
	}
	_, err := tx.ExecContext(ctx, stmt)
	return err
}

func (s *SQLiteStore) migrate(ctx context.Context) error {
	currentVersion, err := readSQLiteSchemaVersion(ctx, s.writeDB)
	if err != nil {
		return err
	}
	if currentVersion > latestSchemaVersion {
		return fmt.Errorf("sqlite schema version %d is newer than supported version %d (binary downgrade detected)", currentVersion, latestSchemaVersion)
	}
	if currentVersion == latestSchemaVersion {
		return nil
	}

	// Enable incremental auto_vacuum before creating tables on a fresh database.
	// PRAGMA auto_vacuum cannot be changed inside a transaction.
	if currentVersion == 0 {
		if _, err := s.writeDB.ExecContext(ctx, `PRAGMA auto_vacuum = INCREMENTAL`); err != nil {
			return fmt.Errorf("set sqlite auto_vacuum incremental: %w", err)
		}
	}

	for _, mig := range sqliteSchemaMigrations {
		if mig.version <= currentVersion {
			continue
		}
		if err := s.applyMigration(ctx, mig, &currentVersion); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) applyMigration(ctx context.Context, mig schemaMigration, currentVersion *int) error {
	// _txlock=immediate on writeDB ensures BeginTx acquires a RESERVED write lock
	// immediately and honors busy_timeout(5000) across concurrent openers.
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite migration v%d: %w", mig.version, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	lockedVersion, err := readSQLiteSchemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if lockedVersion > latestSchemaVersion {
		return fmt.Errorf("sqlite schema version %d is newer than supported version %d (binary downgrade detected)", lockedVersion, latestSchemaVersion)
	}
	if mig.version <= lockedVersion {
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit sqlite migration check v%d: %w", mig.version, err)
		}
		committed = true
		*currentVersion = lockedVersion
		return nil
	}

	for _, stmt := range mig.stmts {
		if err := execSQLiteMigrationStmt(ctx, tx, stmt); err != nil {
			return fmt.Errorf("migrate sqlite v%d: %w", mig.version, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, `+sqliteNowExpr+`)`,
		mig.version,
	); err != nil {
		return fmt.Errorf("record sqlite schema_migrations v%d: %w", mig.version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite migration v%d: %w", mig.version, err)
	}
	committed = true
	*currentVersion = mig.version
	return nil
}
