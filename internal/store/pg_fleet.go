package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
			binary_sha256, pending_binary_sha256, pending_binary_until,
			remote_addr, cloud_provider, cloud_instance_id,
			boot_id, uptime_sec, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT(id) DO UPDATE SET
			name = EXCLUDED.name,
			pubkey_fp = EXCLUDED.pubkey_fp,
			status = EXCLUDED.status,
			last_heartbeat = EXCLUDED.last_heartbeat,
			last_seq = EXCLUDED.last_seq,
			last_hash = EXCLUDED.last_hash,
			binary_sha256 = EXCLUDED.binary_sha256,
			pending_binary_sha256 = EXCLUDED.pending_binary_sha256,
			pending_binary_until = EXCLUDED.pending_binary_until,
			remote_addr = EXCLUDED.remote_addr,
			boot_id = EXCLUDED.boot_id,
			uptime_sec = EXCLUDED.uptime_sec,
			updated_at = EXCLUDED.updated_at
	`,
		node.ID, node.Name, node.PubKeyFP, node.Status, node.LastHeartbeat.UTC(),
		node.LastSeq, node.LastHash, node.BinarySHA256,
		node.PendingBinarySHA256, utcTimePtr(node.PendingBinaryUntil),
		node.RemoteAddr, node.CloudProvider, node.CloudInstanceID, node.BootID, node.UptimeSec,
		node.UpdatedAt.UTC(),
	)
	return err
}

func scanNode(row pgx.Row) (*core.NodeInfo, error) {
	var n core.NodeInfo
	var pendingUntil *time.Time
	err := row.Scan(
		&n.ID, &n.Name, &n.PubKeyFP, &n.Status, &n.LastHeartbeat,
		&n.LastSeq, &n.LastHash, &n.BinarySHA256,
		&n.PendingBinarySHA256, &pendingUntil,
		&n.RemoteAddr, &n.CloudProvider, &n.CloudInstanceID, &n.BootID, &n.UptimeSec, &n.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	n.PendingBinaryUntil = utcTimePtr(pendingUntil)
	n.LastHeartbeat = utcTime(n.LastHeartbeat)
	n.UpdatedAt = utcTime(n.UpdatedAt)
	return &n, nil
}

const nodeCols = `id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash, binary_sha256, pending_binary_sha256, pending_binary_until, remote_addr, cloud_provider, cloud_instance_id, boot_id, uptime_sec, updated_at`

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

// SetNodeCloudBinding updates the Hub-operator-assigned cloud provider and instance ID
// for an enrolled node. Returns core.ErrNotFound if nodeID does not exist.
func (s *PostgresStore) SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET cloud_provider = $1, cloud_instance_id = $2, updated_at = $3
		WHERE id = $4
	`, strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(instanceID), time.Now().UTC(), nodeID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}
	return nil
}

// DeleteNode removes an enrolled node and cascades cleanup of its hub-scoped
// baselines (hub:*:<id>), vulns, agent_steps, evidence, incidents, and
// node_snapshots in one transaction. It never touches the append-only event_chain table.
func (s *PostgresStore) DeleteNode(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete node tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			rollbackPGXTx(tx)
		}
	}()

	tag, err := tx.Exec(ctx, `DELETE FROM nodes WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return core.ErrNotFound
	}

	if _, err := tx.Exec(ctx, `DELETE FROM node_snapshots WHERE node_id = $1`, id); err != nil {
		return fmt.Errorf("delete node snapshots for %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM vulns WHERE node_id = $1`, id); err != nil {
		return fmt.Errorf("delete vulns for %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM agent_steps WHERE incident_id IN (SELECT id FROM incidents WHERE node_id = $1)`, id); err != nil {
		return fmt.Errorf("delete agent steps for %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM evidence WHERE node_id = $1 OR incident_id IN (SELECT id FROM incidents WHERE node_id = $1)`, id); err != nil {
		return fmt.Errorf("delete evidence for %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM incidents WHERE node_id = $1`, id); err != nil {
		return fmt.Errorf("delete incidents for %s: %w", id, err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM baselines
		WHERE substr(key, 1, 4) = 'hub:'
		  AND length(key) > 5 + length($1)
		  AND substr(key, length(key) - length($1)) = ':' || $1
	`, id); err != nil {
		return fmt.Errorf("delete hub baselines for %s: %w", id, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit delete node tx: %w", err)
	}
	committed = true
	return nil
}

// TouchNodeHeartbeat performs a lightweight heartbeat timestamp and uptime update
// for an existing node without rewriting static metadata columns.
func (s *PostgresStore) TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error {
	if hb.IsZero() {
		hb = time.Now().UTC()
	} else {
		hb = hb.UTC()
	}
	now := time.Now().UTC()
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET last_heartbeat = $1, uptime_sec = $2, updated_at = $3
		WHERE id = $4
	`, hb, uptimeSec, now, nodeID)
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

// ArchiveEventChain exports event_chain rows for nodeID (seq <= maxSeq, or all rows
// when maxSeq <= 0) as JSONL to w without modifying event_chain at runtime.
func (s *PostgresStore) ArchiveEventChain(ctx context.Context, nodeID string, maxSeq int64, w io.Writer) (*EventChainArchiveResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, errors.New("node_id is required")
	}
	if w == nil {
		return nil, errors.New("archive writer is required")
	}

	var (
		rows pgx.Rows
		err  error
	)
	if maxSeq > 0 {
		rows, err = s.pool.Query(ctx, `
			SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
			FROM event_chain
			WHERE node_id = $1 AND seq <= $2
			ORDER BY seq ASC
		`, nodeID, maxSeq)
	} else {
		rows, err = s.pool.Query(ctx, `
			SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
			FROM event_chain
			WHERE node_id = $1
			ORDER BY seq ASC
		`, nodeID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hasher := sha256.New()
	mw := io.MultiWriter(w, hasher)
	res := &EventChainArchiveResult{NodeID: nodeID}
	for rows.Next() {
		var ev core.SignedEvent
		if err := rows.Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &ev.TS); err != nil {
			return nil, err
		}
		ev.TS = utcTime(ev.TS)
		line, err := json.Marshal(&ev)
		if err != nil {
			return nil, fmt.Errorf("marshal event_chain seq %d: %w", ev.Seq, err)
		}
		if _, err := mw.Write(append(line, '\n')); err != nil {
			return nil, fmt.Errorf("write event_chain seq %d: %w", ev.Seq, err)
		}
		if res.Count == 0 {
			res.MinSeq = ev.Seq
		}
		res.MaxSeq = ev.Seq
		res.TipHash = ev.Hash
		res.Count++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res.SHA256 = hex.EncodeToString(hasher.Sum(nil))
	return res, nil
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
	stored := *m
	if stored.Status == core.SurvivalOK {
		stored.TopCPU = nil
		stored.TopMem = nil
		stored.TopIO = nil
	}
	payload, err := json.Marshal(&stored)
	if err != nil {
		return fmt.Errorf("marshal metrics: %w", err)
	}
	var memAvail int64
	if m.MemAvailBytes > math.MaxInt64 {
		memAvail = math.MaxInt64
	} else {
		memAvail = int64(m.MemAvailBytes)
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO metrics_history (node_id, ts, status, cpu_pct, mem_avail_bytes, disk_pct, payload_json)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, m.NodeID, m.Timestamp.UTC(), string(m.Status), m.CPUPct, memAvail, m.DiskPct, string(payload))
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
	q += " ORDER BY ts DESC, id DESC"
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

const pgLatestMetricsAllNodesSQL = `
	WITH RECURSIVE distinct_nodes(node_id) AS (
		(SELECT node_id FROM metrics_history ORDER BY node_id ASC LIMIT 1)
		UNION ALL
		SELECT (
			SELECT m.node_id
			FROM metrics_history m
			WHERE m.node_id > dn.node_id
			ORDER BY m.node_id ASC
			LIMIT 1
		)
		FROM distinct_nodes dn
		WHERE dn.node_id IS NOT NULL
	)
	SELECT dn.node_id, latest.payload_json
	FROM (SELECT node_id FROM distinct_nodes WHERE node_id IS NOT NULL) dn
	CROSS JOIN LATERAL (
		SELECT m.payload_json
		FROM metrics_history m
		WHERE m.node_id = dn.node_id
		ORDER BY m.ts DESC, m.id DESC
		LIMIT 1
	) latest
`

// LatestMetricsAllNodes returns the most recent SurvivalMetrics sample per node_id
// using a recursive loose index scan + LATERAL probe on idx_metrics_node_ts_id
// so query cost scales with O(nodes) instead of scanning all metrics_history rows.
func (s *PostgresStore) LatestMetricsAllNodes(ctx context.Context) (map[string]core.SurvivalMetrics, error) {
	rows, err := s.pool.Query(ctx, pgLatestMetricsAllNodesSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]core.SurvivalMetrics)
	for rows.Next() {
		var nodeID, payload string
		if err := rows.Scan(&nodeID, &payload); err != nil {
			return nil, err
		}
		var m core.SurvivalMetrics
		if err := json.Unmarshal([]byte(payload), &m); err != nil {
			return nil, fmt.Errorf("unmarshal latest metrics for %s: %w", nodeID, err)
		}
		if m.NodeID == "" {
			m.NodeID = nodeID
		}
		out[nodeID] = m
	}
	return out, rows.Err()
}

// --- Node snapshots ---

// SaveNodeSnapshot persists the latest services/ports/cron snapshot for a node.
func (s *PostgresStore) SaveNodeSnapshot(ctx context.Context, snap *core.NodeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("nil node snapshot")
	}
	nodeID := strings.TrimSpace(snap.NodeID)
	if nodeID == "" {
		return fmt.Errorf("empty node_id in node snapshot")
	}
	now := time.Now().UTC()
	if snap.CollectedAt.IsZero() {
		snap.CollectedAt = now
	}

	services := snap.Services
	if services == nil {
		services = []core.ServiceStatus{}
	}
	ports := snap.Ports
	if ports == nil {
		ports = []core.PortExposure{}
	}
	cronJobs := snap.CronJobs
	if cronJobs == nil {
		cronJobs = []core.CronJob{}
	}

	servicesJSON, err := json.Marshal(services)
	if err != nil {
		return fmt.Errorf("marshal node snapshot services: %w", err)
	}
	portsJSON, err := json.Marshal(ports)
	if err != nil {
		return fmt.Errorf("marshal node snapshot ports: %w", err)
	}
	cronJobsJSON, err := json.Marshal(cronJobs)
	if err != nil {
		return fmt.Errorf("marshal node snapshot cron jobs: %w", err)
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO node_snapshots (node_id, services_json, ports_json, cron_jobs_json, collected_at, updated_at)
		VALUES ($1, $2::jsonb, $3::jsonb, $4::jsonb, $5, $6)
		ON CONFLICT (node_id) DO UPDATE SET
			services_json = EXCLUDED.services_json,
			ports_json = EXCLUDED.ports_json,
			cron_jobs_json = EXCLUDED.cron_jobs_json,
			collected_at = EXCLUDED.collected_at,
			updated_at = EXCLUDED.updated_at
	`, nodeID, string(servicesJSON), string(portsJSON), string(cronJobsJSON), snap.CollectedAt.UTC(), now)
	return err
}

// GetNodeSnapshot loads the latest services/ports/cron snapshot for a node.
func (s *PostgresStore) GetNodeSnapshot(ctx context.Context, nodeID string) (*core.NodeSnapshot, error) {
	var snap core.NodeSnapshot
	var servicesRaw, portsRaw, cronJobsRaw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT node_id, services_json, ports_json, cron_jobs_json, collected_at
		FROM node_snapshots
		WHERE node_id = $1
	`, nodeID).Scan(&snap.NodeID, &servicesRaw, &portsRaw, &cronJobsRaw, &snap.CollectedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	if len(servicesRaw) > 0 {
		if err := json.Unmarshal(servicesRaw, &snap.Services); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot services: %w", err)
		}
	}
	if len(portsRaw) > 0 {
		if err := json.Unmarshal(portsRaw, &snap.Ports); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot ports: %w", err)
		}
	}
	if len(cronJobsRaw) > 0 {
		if err := json.Unmarshal(cronJobsRaw, &snap.CronJobs); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot cron jobs: %w", err)
		}
	}
	snap.CollectedAt = utcTime(snap.CollectedAt)
	return &snap, nil
}

// ListLatestNodeSnapshots loads the latest services/ports/cron snapshot for every node
// in a single query, eliminating N+1 GetNodeSnapshot lookups.
func (s *PostgresStore) ListLatestNodeSnapshots(ctx context.Context) (map[string]core.NodeSnapshot, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT node_id, services_json, ports_json, cron_jobs_json, collected_at
		FROM node_snapshots
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]core.NodeSnapshot)
	for rows.Next() {
		var snap core.NodeSnapshot
		var servicesRaw, portsRaw, cronJobsRaw []byte
		if err := rows.Scan(&snap.NodeID, &servicesRaw, &portsRaw, &cronJobsRaw, &snap.CollectedAt); err != nil {
			return nil, err
		}
		if len(servicesRaw) > 0 {
			if err := json.Unmarshal(servicesRaw, &snap.Services); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot services for %s: %w", snap.NodeID, err)
			}
		}
		if len(portsRaw) > 0 {
			if err := json.Unmarshal(portsRaw, &snap.Ports); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot ports for %s: %w", snap.NodeID, err)
			}
		}
		if len(cronJobsRaw) > 0 {
			if err := json.Unmarshal(cronJobsRaw, &snap.CronJobs); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot cron jobs for %s: %w", snap.NodeID, err)
			}
		}
		snap.CollectedAt = utcTime(snap.CollectedAt)
		out[snap.NodeID] = snap
	}
	return out, rows.Err()
}

// --- Retention / pruning ---

const (
	pruneBatchSize                  = 1000
	expiredTrustRuleGraceDays       = 7
	orphanSnapshotRetentionDays     = 7
	fixedVulnsRetentionDays         = 14
	staleAcceptedVulnsRetentionDays = 365
	terminalActionsRetentionDays    = 90
	staleDDOSIncidentIdleHours      = 24
)

const (
	pruneMetricsBatchSQL = `
		DELETE FROM metrics_history
		WHERE ctid IN (
			SELECT ctid FROM metrics_history
			WHERE ts < $1
			LIMIT 1000
		)`
	pruneAgentStepsBatchSQL = `
		DELETE FROM agent_steps
		WHERE ctid IN (
			SELECT ctid FROM agent_steps
			WHERE created_at < $1
			LIMIT 1000
		)`
	pruneLLMUsageBatchSQL = `
		DELETE FROM llm_usage
		WHERE ctid IN (
			SELECT ctid FROM llm_usage
			WHERE created_at < $1
			LIMIT 1000
		)`
	pruneIncidentsBatchSQL = `
		DELETE FROM incidents
		WHERE ctid IN (
			SELECT ctid FROM incidents
			WHERE status IN ('resolved', 'contained', 'ignored', 'muted')
			  AND updated_at < $1
			  AND NOT (
				(
					fingerprint LIKE 'log_tampering:%'
					OR fingerprint LIKE 'binary_sha256%'
					OR fingerprint LIKE 'node_identity_tampered:%'
				)
				AND EXISTS (
					SELECT 1 FROM nodes n
					WHERE n.id = incidents.node_id AND n.status = 'tampered'
				)
			  )
			LIMIT 1000
		)`
	pruneOrphanEvidenceBatchSQL = `
		DELETE FROM evidence
		WHERE ctid IN (
			SELECT e.ctid FROM evidence e
			WHERE e.created_at < $1
			  AND (
				e.incident_id = ''
				OR NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = e.incident_id)
			  )
			LIMIT 1000
		)`
	pruneOrphanSnapshotsBatchSQL = `
		DELETE FROM node_snapshots
		WHERE ctid IN (
			SELECT ns.ctid FROM node_snapshots ns
			WHERE ns.node_id <> 'local'
			  AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = ns.node_id)
			  AND NOT EXISTS (SELECT 1 FROM metrics_history m WHERE m.node_id = ns.node_id)
			  AND NOT EXISTS (
				SELECT 1 FROM incidents i
				WHERE i.node_id = ns.node_id AND i.status IN ('open', 'resolving')
			  )
			  AND ns.collected_at < $1
			LIMIT 1000
		)`
	pruneExpiredTrustRulesBatchSQL = `
		DELETE FROM trust_rules
		WHERE ctid IN (
			SELECT ctid FROM trust_rules
			WHERE expires_at IS NOT NULL
			  AND expires_at < $1
			LIMIT 1000
		)`
	pruneFixedVulnsBatchSQL = `
		DELETE FROM vulns
		WHERE ctid IN (
			SELECT v.ctid FROM vulns v
			WHERE (v.status = 'fixed' AND v.updated_at < $1)
			   OR (
				v.status = 'accepted'
				AND v.updated_at < $2
				AND NOT EXISTS (
					SELECT 1 FROM trust_rules tr
					WHERE (tr.scope = 'cve' OR tr.scope = '*')
					  AND tr.match_expr = v.cve
					  AND (tr.expires_at IS NULL OR tr.expires_at > $3)
				)
			   )
			LIMIT 1000
		)`
	pruneTerminalActionsBatchSQL = `
		DELETE FROM audit_actions
		WHERE ctid IN (
			SELECT ctid FROM audit_actions
			WHERE status IN ('confirmed', 'undone', 'auto_reverted', 'failed')
			  AND created_at < $1
			LIMIT 1000
		)`
	resolveStaleDDOSIncidentsBatchSQL = `
		UPDATE incidents
		SET status = 'resolved', updated_at = $2
		WHERE ctid IN (
			SELECT ctid FROM incidents
			WHERE source = 'ddos_logs'
			  AND status = 'open'
			  AND updated_at < $1
			LIMIT 1000
		)`
)

func (s *PostgresStore) deleteInBatches(ctx context.Context, query string, args ...any) (int64, error) {
	var total int64
	for batch := 0; batch < maxPruneBatchesPerTable; batch++ {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		tag, err := s.pool.Exec(ctx, query, args...)
		if err != nil {
			return total, err
		}
		n := tag.RowsAffected()
		total += n
		if n < pruneBatchSize {
			return total, nil
		}
	}
	return total, nil
}

// PruneOldData removes expired rows from metrics_history, agent_steps, llm_usage,
// closed/ignored/muted incidents (preserving tamper incidents on quarantined nodes),
// terminal audit_actions, fixed/expired-accepted vulns (never quarantined vulns),
// stale idle ddos_logs open incidents (>24h, when ResolvedIncidentsDays > 0),
// expired trust_rules, and orphaned evidence/node_snapshots in bounded 1000-row
// batches with independent per-table error collection. It NEVER modifies event_chain.
func (s *PostgresStore) PruneOldData(ctx context.Context, policy core.RetentionPolicy) (core.PruneStats, error) {
	now := time.Now().UTC()
	var stats core.PruneStats
	var errs []error

	if policy.MetricsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.MetricsDays)
		n, err := s.deleteInBatches(ctx, pruneMetricsBatchSQL, cutoff)
		stats.Metrics = n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune metrics_history: %w", err))
		}
	}

	if policy.AgentStepsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.AgentStepsDays)
		n, err := s.deleteInBatches(ctx, pruneAgentStepsBatchSQL, cutoff)
		stats.AgentSteps = n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune agent_steps: %w", err))
		}
	}

	if policy.LLMUsageDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.LLMUsageDays)
		n, err := s.deleteInBatches(ctx, pruneLLMUsageBatchSQL, cutoff)
		stats.LLMUsage = n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune llm_usage: %w", err))
		}
	}

	if policy.ResolvedIncidentsDays > 0 {
		cutoff := now.AddDate(0, 0, -policy.ResolvedIncidentsDays)
		n, err := s.deleteInBatches(ctx, pruneIncidentsBatchSQL, cutoff)
		stats.ResolvedIncidents = n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune incidents: %w", err))
		}

		if _, err := s.deleteInBatches(ctx, pruneOrphanEvidenceBatchSQL, cutoff); err != nil {
			errs = append(errs, fmt.Errorf("prune orphan evidence: %w", err))
		}

		ddosCutoff := now.Add(-staleDDOSIncidentIdleHours * time.Hour)
		if _, err := s.deleteInBatches(ctx, resolveStaleDDOSIncidentsBatchSQL, ddosCutoff, now); err != nil {
			errs = append(errs, fmt.Errorf("resolve stale ddos_logs incidents: %w", err))
		}
	}

	if policy.MetricsDays > 0 || policy.AgentStepsDays > 0 || policy.LLMUsageDays > 0 || policy.ResolvedIncidentsDays > 0 {
		snapshotCutoff := now.AddDate(0, 0, -orphanSnapshotRetentionDays)
		if _, err := s.deleteInBatches(ctx, pruneOrphanSnapshotsBatchSQL, snapshotCutoff); err != nil {
			errs = append(errs, fmt.Errorf("prune orphan node_snapshots: %w", err))
		}

		trustCutoff := now.AddDate(0, 0, -expiredTrustRuleGraceDays)
		n, err := s.deleteInBatches(ctx, pruneExpiredTrustRulesBatchSQL, trustCutoff)
		stats.ExpiredTrustRules = n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune expired trust_rules: %w", err))
		}

		fixedVulnCutoff := now.AddDate(0, 0, -fixedVulnsRetentionDays)
		staleAcceptedCutoff := now.AddDate(0, 0, -staleAcceptedVulnsRetentionDays)
		if _, err := s.deleteInBatches(ctx, pruneFixedVulnsBatchSQL, fixedVulnCutoff, staleAcceptedCutoff, now); err != nil {
			errs = append(errs, fmt.Errorf("prune vulns: %w", err))
		}

		actionDays := policy.ResolvedIncidentsDays
		if actionDays <= 0 {
			actionDays = terminalActionsRetentionDays
		}
		actionCutoff := now.AddDate(0, 0, -actionDays)
		if _, err := s.deleteInBatches(ctx, pruneTerminalActionsBatchSQL, actionCutoff); err != nil {
			errs = append(errs, fmt.Errorf("prune terminal audit_actions: %w", err))
		}
	}

	return stats, errors.Join(errs...)
}
