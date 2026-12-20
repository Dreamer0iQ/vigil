package store

import (
	"context"
	"fmt"
)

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
