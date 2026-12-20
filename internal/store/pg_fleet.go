package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"vigil/internal/core"
)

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
