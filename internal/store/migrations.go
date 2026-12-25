package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// migrationAdvisoryLockID is a fixed key for pg_advisory_xact_lock ("VIGILMIG").
	migrationAdvisoryLockID int64 = 0x564947494c4d4947
	latestSchemaVersion     int   = 10
	// migrationDisableTimeoutSQL disables the pool's 15s statement_timeout for the
	// current migration transaction so DDL and index creation never abort mid-flight.
	migrationDisableTimeoutSQL = `SET LOCAL statement_timeout = '0'`
	// migrationLockTimeoutSQL prevents DDL from queuing indefinitely behind active
	// queries and causing an ACCESS EXCLUSIVE lock pile-up on a live Hub.
	migrationLockTimeoutSQL = `SET LOCAL lock_timeout = '5s'`
)

// LatestSchemaVersion returns the latest built-in schema version shared across
// PostgreSQL and SQLite stores.
func LatestSchemaVersion() int {
	return latestSchemaVersion
}

type schemaMigration struct {
	version int
	stmts   []string
}

var schemaMigrations = []schemaMigration{
	{
		version: 1,
		stmts: []string{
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
		},
	},
	{
		version: 2,
		stmts: []string{
			// Collapse any pre-existing duplicate active incidents per (node_id, fingerprint)
			// before installing the partial unique index.
			`UPDATE incidents SET status = 'ignored', updated_at = NOW()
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
			// Block TRUNCATE on event_chain in addition to UPDATE/DELETE so witness
			// audit logs remain strictly append-only at the database layer.
			`DROP TRIGGER IF EXISTS trg_event_chain_no_truncate ON event_chain`,
			`CREATE TRIGGER trg_event_chain_no_truncate
				BEFORE TRUNCATE ON event_chain
				FOR EACH STATEMENT
				EXECUTE FUNCTION vigil_prevent_event_chain_mutation()`,

			// Persist remote node services and listening ports snapshots for fleet visibility.
			`CREATE TABLE IF NOT EXISTS node_snapshots (
				node_id TEXT PRIMARY KEY,
				services_json JSONB NOT NULL DEFAULT '[]'::jsonb,
				ports_json JSONB NOT NULL DEFAULT '[]'::jsonb,
				collected_at TIMESTAMPTZ NOT NULL,
				updated_at TIMESTAMPTZ NOT NULL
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
			// Back pruneOrphanEvidenceBatchSQL with an index on evidence(created_at).
			`CREATE INDEX IF NOT EXISTS idx_evidence_created_at ON evidence (created_at)`,
		},
	},
	{
		version: 5,
		stmts: []string{
			// Back pruneExpiredTrustRulesBatchSQL with a partial index on trust_rules(expires_at).
			`CREATE INDEX IF NOT EXISTS idx_trust_rules_expires_at ON trust_rules (expires_at) WHERE expires_at IS NOT NULL`,
		},
	},
	{
		version: 6,
		stmts: []string{
			// Back LatestMetricsAllNodes DISTINCT ON (node_id) ORDER BY node_id, ts DESC, id DESC.
			`CREATE INDEX IF NOT EXISTS idx_metrics_node_ts_id ON metrics_history (node_id, ts DESC, id DESC)`,
		},
	},
	{
		version: 7,
		stmts: []string{
			// Drop redundant v1 index superseded by v6 idx_metrics_node_ts_id (node_id, ts DESC, id DESC).
			`DROP INDEX IF EXISTS idx_metrics_node_ts`,
		},
	},
	{
		version: 8,
		stmts: []string{
			// Back fixed-vuln retention pruning with an index on vulns(status, updated_at).
			`CREATE INDEX IF NOT EXISTS idx_vulns_status_updated ON vulns (status, updated_at)`,

			// Clean legacy pre-v0.3.0 unenriched zombie stubs that lack CVSS, KEV, and summary.
			`DELETE FROM vulns
			WHERE status = 'open' AND cvss = 0 AND NOT kev AND summary = ''`,

			// Resolve superseded legacy vuln:%:summary:% open incidents when a newer assessment exists per node.
			`UPDATE incidents
			SET status = 'resolved', updated_at = NOW()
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

			// Resolve stale open NODE_HEARTBEAT_TIMEOUT incidents for nodes already back online.
			`UPDATE incidents i
			SET status = 'resolved', updated_at = NOW()
			FROM nodes n
			WHERE i.node_id = n.id
			  AND n.status = 'online'
			  AND i.status IN ('open', 'resolving')
			  AND i.fingerprint = 'heartbeat_timeout:' || n.id`,
		},
	},
	{
		version: 9,
		stmts: []string{
			// Persist structured operator-approved remediation plans on incidents.
			`ALTER TABLE incidents ADD COLUMN IF NOT EXISTS planned_actions_json TEXT NOT NULL DEFAULT '[]'`,
			// Persist staged binary re-pin window metadata on nodes.
			`ALTER TABLE nodes ADD COLUMN IF NOT EXISTS pending_binary_sha256 TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE nodes ADD COLUMN IF NOT EXISTS pending_binary_until TIMESTAMPTZ`,
			// Hot query & retention indexes identified in store ops audit.
			`CREATE INDEX IF NOT EXISTS idx_audit_actions_created_at ON audit_actions (created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_incidents_node_created ON incidents (node_id, created_at DESC)`,
			`CREATE INDEX IF NOT EXISTS idx_vulns_node_status_rank ON vulns (node_id, status, kev DESC, cvss DESC, detected_at DESC)`,
			// Prefix LIKE indexes usable under non-C UTF-8 database collations.
			`CREATE INDEX IF NOT EXISTS idx_incidents_node_fp_pattern ON incidents (node_id, fingerprint text_pattern_ops)`,
			`CREATE INDEX IF NOT EXISTS idx_baselines_key_pattern ON baselines (key text_pattern_ops)`,
		},
	},
	{
		version: 10,
		stmts: []string{
			// Persist discovered cron jobs and systemd timers on node_snapshots.
			`ALTER TABLE node_snapshots ADD COLUMN IF NOT EXISTS cron_jobs_json JSONB NOT NULL DEFAULT '[]'::jsonb`,
		},
	},
}

func isLockTimeoutErr(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

func (s *PostgresStore) migrate(ctx context.Context) error {
	// Fast-path schema version inspection before acquiring any DDL lock.
	var reg *string
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations')::text`).Scan(&reg); err != nil {
		return fmt.Errorf("check schema_migrations: %w", err)
	}
	var currentVersion int
	if reg != nil {
		if err := s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&currentVersion); err != nil {
			return fmt.Errorf("read schema_migrations version: %w", err)
		}
	}
	if currentVersion > latestSchemaVersion {
		return fmt.Errorf("postgres schema version %d is newer than supported version %d (binary downgrade detected)", currentVersion, latestSchemaVersion)
	}
	if currentVersion == latestSchemaVersion {
		return nil
	}

	const maxLockRetries = 3
	for _, mig := range schemaMigrations {
		if mig.version <= currentVersion {
			continue
		}
		var lastErr error
		for attempt := 0; attempt < maxLockRetries; attempt++ {
			applied, err := func() (bool, error) {
				tx, err := s.pool.Begin(ctx)
				if err != nil {
					return false, fmt.Errorf("begin postgres migration v%d: %w", mig.version, err)
				}
				committed := false
				defer func() {
					if !committed {
						rollbackPGXTx(tx)
					}
				}()

				// Disable the pool's 15s runtime statement_timeout BEFORE acquiring the
				// advisory lock so waiting on a concurrent migration never aborts mid-wait,
				// and DDL/index creation never aborts mid-flight.
				if _, err := tx.Exec(ctx, migrationDisableTimeoutSQL); err != nil {
					return false, fmt.Errorf("disable postgres migration statement_timeout: %w", err)
				}

				// Serialize concurrent Open() / migrate() callers across processes.
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationAdvisoryLockID); err != nil {
					return false, fmt.Errorf("acquire postgres migration lock: %w", err)
				}

				// Re-check schema version under the advisory lock in case another
				// process finished upgrading while we waited.
				var lockedReg *string
				if err := tx.QueryRow(ctx, `SELECT to_regclass('schema_migrations')::text`).Scan(&lockedReg); err != nil {
					return false, fmt.Errorf("check schema_migrations under lock: %w", err)
				}
				var lockedVersion int
				if lockedReg != nil {
					if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&lockedVersion); err != nil {
						return false, fmt.Errorf("read schema_migrations version under lock: %w", err)
					}
				}
				if lockedVersion > latestSchemaVersion {
					return false, fmt.Errorf("postgres schema version %d is newer than supported version %d (binary downgrade detected)", lockedVersion, latestSchemaVersion)
				}
				if mig.version <= lockedVersion {
					if err := tx.Commit(ctx); err != nil {
						return false, fmt.Errorf("commit postgres migration check v%d: %w", mig.version, err)
					}
					committed = true
					currentVersion = lockedVersion
					return true, nil
				}

				// Bound DDL lock wait so an ACCESS EXCLUSIVE lock never queues behind
				// long-running live queries and stalls all Hub reads/writes.
				if _, err := tx.Exec(ctx, migrationLockTimeoutSQL); err != nil {
					return false, fmt.Errorf("set postgres migration lock_timeout: %w", err)
				}

				for _, stmt := range mig.stmts {
					if _, err := tx.Exec(ctx, stmt); err != nil {
						return false, fmt.Errorf("migrate postgres v%d: %w", mig.version, err)
					}
				}
				if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING`, mig.version); err != nil {
					return false, fmt.Errorf("record schema_migrations v%d: %w", mig.version, err)
				}
				if err := tx.Commit(ctx); err != nil {
					return false, fmt.Errorf("commit postgres migration v%d: %w", mig.version, err)
				}
				committed = true
				currentVersion = mig.version
				return true, nil
			}()
			if err == nil && applied {
				lastErr = nil
				break
			}
			lastErr = err
			if !isLockTimeoutErr(err) || attempt+1 >= maxLockRetries {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 500 * time.Millisecond):
			}
		}
		if lastErr != nil {
			return lastErr
		}
	}
	return nil
}
