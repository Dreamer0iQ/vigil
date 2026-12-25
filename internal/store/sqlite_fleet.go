package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"vigil/internal/core"
)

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

	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO nodes (
			id, name, pubkey_fp, status, last_heartbeat, last_seq, last_hash,
			binary_sha256, pending_binary_sha256, pending_binary_until,
			remote_addr, cloud_provider, cloud_instance_id,
			boot_id, uptime_sec, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
		node.ID, node.Name, node.PubKeyFP, node.Status, formatSQLiteTime(node.LastHeartbeat),
		node.LastSeq, node.LastHash, node.BinarySHA256,
		node.PendingBinarySHA256, formatSQLiteTimePtr(node.PendingBinaryUntil),
		node.RemoteAddr, node.CloudProvider, node.CloudInstanceID, node.BootID, node.UptimeSec,
		formatSQLiteTime(node.UpdatedAt),
	)
	return err
}

func scanSQLiteNode(row sqlRowScanner) (*core.NodeInfo, error) {
	var n core.NodeInfo
	var hbRaw, updatedRaw string
	var pendingUntilRaw sql.NullString
	err := row.Scan(
		&n.ID, &n.Name, &n.PubKeyFP, &n.Status, &hbRaw,
		&n.LastSeq, &n.LastHash, &n.BinarySHA256,
		&n.PendingBinarySHA256, &pendingUntilRaw,
		&n.RemoteAddr, &n.CloudProvider, &n.CloudInstanceID, &n.BootID, &n.UptimeSec, &updatedRaw,
	)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	hb, err := parseSQLiteTime(hbRaw)
	if err != nil {
		return nil, err
	}
	updatedAt, err := parseSQLiteTime(updatedRaw)
	if err != nil {
		return nil, err
	}
	pendingUntil, err := parseSQLiteNullTime(pendingUntilRaw)
	if err != nil {
		return nil, err
	}
	n.LastHeartbeat = hb
	n.UpdatedAt = updatedAt
	n.PendingBinaryUntil = pendingUntil
	return &n, nil
}

func (s *SQLiteStore) GetNode(ctx context.Context, id string) (*core.NodeInfo, error) {
	row := s.readDB.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = ?`, id)
	return scanSQLiteNode(row)
}

func (s *SQLiteStore) ListNodes(ctx context.Context) ([]core.NodeInfo, error) {
	rows, err := s.readDB.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.NodeInfo
	for rows.Next() {
		n, err := scanSQLiteNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SetNodeCloudBinding(ctx context.Context, nodeID, provider, instanceID string) error {
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE nodes
		SET cloud_provider = ?, cloud_instance_id = ?, updated_at = ?
		WHERE id = ?
	`, strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(instanceID), formatSQLiteTime(time.Now().UTC()), nodeID)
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

// DeleteNode deletes an enrolled node and cascades cleanup of its hub-scoped
// baselines (hub:*:<id>), vulns, agent_steps, evidence, incidents, and
// node_snapshots in one transaction. It never touches the append-only event_chain table.
func (s *SQLiteStore) DeleteNode(ctx context.Context, id string) error {
	tx, err := s.writeDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin sqlite delete node tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, id)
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

	if _, err := tx.ExecContext(ctx, `DELETE FROM node_snapshots WHERE node_id = ?`, id); err != nil {
		return fmt.Errorf("delete sqlite node snapshots for %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE node_id = ?`, id); err != nil {
		return fmt.Errorf("delete sqlite vulns for %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_steps WHERE incident_id IN (SELECT id FROM incidents WHERE node_id = ?)`, id); err != nil {
		return fmt.Errorf("delete sqlite agent steps for %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence WHERE node_id = ? OR incident_id IN (SELECT id FROM incidents WHERE node_id = ?)`, id, id); err != nil {
		return fmt.Errorf("delete sqlite evidence for %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM incidents WHERE node_id = ?`, id); err != nil {
		return fmt.Errorf("delete sqlite incidents for %s: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM baselines
		WHERE substr(key, 1, 4) = 'hub:'
		  AND length(key) > 5 + length(?)
		  AND substr(key, length(key) - length(?)) = ':' || ?
	`, id, id, id); err != nil {
		return fmt.Errorf("delete sqlite hub baselines for %s: %w", id, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit sqlite delete node tx: %w", err)
	}
	committed = true
	return nil
}

func (s *SQLiteStore) TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error {
	if hb.IsZero() {
		hb = time.Now().UTC()
	} else {
		hb = hb.UTC()
	}
	res, err := s.writeDB.ExecContext(ctx, `
		UPDATE nodes
		SET last_heartbeat = ?, uptime_sec = ?, updated_at = ?
		WHERE id = ?
	`, formatSQLiteTime(hb), uptimeSec, formatSQLiteTime(time.Now().UTC()), nodeID)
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

// --- Event chain (append-only, enforced by SQLite BEFORE UPDATE/DELETE triggers) ---

func (s *SQLiteStore) AppendSignedEvent(ctx context.Context, ev *core.SignedEvent) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO event_chain (node_id, seq, event_type, prev_hash, hash, signature, payload_json, ts)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.NodeID, ev.Seq, ev.EventType, ev.PrevHash, ev.Hash, ev.Signature, ev.PayloadJSON, formatSQLiteTime(ev.TS))
	return err
}

func (s *SQLiteStore) ListSignedEvents(ctx context.Context, nodeID string, afterSeq int64, limit int) ([]core.SignedEvent, error) {
	args := []any{nodeID, afterSeq}
	q := `SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		  FROM event_chain WHERE node_id = ? AND seq > ? ORDER BY seq ASC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []core.SignedEvent
	for rows.Next() {
		var ev core.SignedEvent
		var tsRaw string
		if err := rows.Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &tsRaw); err != nil {
			return nil, err
		}
		ts, err := parseSQLiteTime(tsRaw)
		if err != nil {
			return nil, err
		}
		ev.TS = ts
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetLastSignedEvent(ctx context.Context, nodeID string) (*core.SignedEvent, error) {
	var ev core.SignedEvent
	var tsRaw string
	err := s.readDB.QueryRowContext(ctx, `
		SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
		FROM event_chain WHERE node_id = ? ORDER BY seq DESC LIMIT 1
	`, nodeID).Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &tsRaw)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	ts, err := parseSQLiteTime(tsRaw)
	if err != nil {
		return nil, err
	}
	ev.TS = ts
	return &ev, nil
}

// ArchiveEventChain exports event_chain rows for nodeID (seq <= maxSeq, or all
// rows when maxSeq <= 0) as JSONL without mutating event_chain at runtime.
func (s *SQLiteStore) ArchiveEventChain(ctx context.Context, nodeID string, maxSeq int64, w io.Writer) (*EventChainArchiveResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, errors.New("node_id is required")
	}
	if w == nil {
		return nil, errors.New("archive writer is required")
	}

	var (
		rows *sql.Rows
		err  error
	)
	if maxSeq > 0 {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
			FROM event_chain
			WHERE node_id = ? AND seq <= ?
			ORDER BY seq ASC
		`, nodeID, maxSeq)
	} else {
		rows, err = s.readDB.QueryContext(ctx, `
			SELECT seq, node_id, event_type, prev_hash, hash, signature, payload_json, ts
			FROM event_chain
			WHERE node_id = ?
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
		var tsRaw string
		if err := rows.Scan(&ev.Seq, &ev.NodeID, &ev.EventType, &ev.PrevHash, &ev.Hash, &ev.Signature, &ev.PayloadJSON, &tsRaw); err != nil {
			return nil, err
		}
		ts, err := parseSQLiteTime(tsRaw)
		if err != nil {
			return nil, err
		}
		ev.TS = ts
		line, err := json.Marshal(&ev)
		if err != nil {
			return nil, fmt.Errorf("marshal sqlite event_chain seq %d: %w", ev.Seq, err)
		}
		if _, err := mw.Write(append(line, '\n')); err != nil {
			return nil, fmt.Errorf("write sqlite event_chain seq %d: %w", ev.Seq, err)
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

func (s *SQLiteStore) RecordLLMUsage(ctx context.Context, usage *core.LLMUsage) error {
	now := time.Now().UTC()
	if usage.CreatedAt.IsZero() {
		usage.CreatedAt = now
	}
	if usage.Date == "" {
		usage.Date = usage.CreatedAt.UTC().Format("2006-01-02")
	}
	_, err := s.writeDB.ExecContext(ctx, `
		INSERT INTO llm_usage (id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, usage.ID, usage.Date, usage.Provider, usage.Model, usage.Tier,
		usage.TokensIn, usage.TokensOut, usage.CachedTokens, usage.CostUSD,
		usage.Task, formatSQLiteTime(usage.CreatedAt),
	)
	return err
}

func (s *SQLiteStore) GetDailySpend(ctx context.Context, date string) (*core.DailySpend, error) {
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	var ds core.DailySpend
	var tokIn, tokOut, cached, calls int64
	ds.Date = date
	err := s.readDB.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(cost_usd), 0), COALESCE(SUM(tokens_in), 0),
			COALESCE(SUM(tokens_out), 0), COALESCE(SUM(cached_tokens), 0), COUNT(*)
		FROM llm_usage WHERE date = ?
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

func (s *SQLiteStore) ListLLMUsage(ctx context.Context, date string, limit int) ([]core.LLMUsage, error) {
	var args []any
	var b strings.Builder
	b.WriteString("SELECT id, date, provider, model, tier, tokens_in, tokens_out, cached_tokens, cost_usd, task, created_at FROM llm_usage")
	if date != "" {
		b.WriteString(" WHERE date = ?")
		args = append(args, date)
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

	var out []core.LLMUsage
	for rows.Next() {
		var u core.LLMUsage
		var createdRaw string
		if err := rows.Scan(&u.ID, &u.Date, &u.Provider, &u.Model, &u.Tier,
			&u.TokensIn, &u.TokensOut, &u.CachedTokens, &u.CostUSD, &u.Task, &createdRaw,
		); err != nil {
			return nil, err
		}
		createdAt, err := parseSQLiteTime(createdRaw)
		if err != nil {
			return nil, err
		}
		u.CreatedAt = createdAt
		out = append(out, u)
	}
	return out, rows.Err()
}

// --- Metrics history ---

func (s *SQLiteStore) SaveMetrics(ctx context.Context, m *core.SurvivalMetrics) error {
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
	_, err = s.writeDB.ExecContext(ctx, `
		INSERT INTO metrics_history (node_id, ts, status, cpu_pct, mem_avail_bytes, disk_pct, payload_json)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, m.NodeID, formatSQLiteTime(m.Timestamp), string(m.Status), m.CPUPct, memAvail, m.DiskPct, string(payload))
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
		args = append(args, formatSQLiteTime(since))
	}
	var b strings.Builder
	b.WriteString("SELECT payload_json FROM metrics_history")
	if len(conds) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(conds, " AND "))
	}
	b.WriteString(" ORDER BY ts DESC, id DESC")
	if limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, limit)
	}

	rows, err := s.readDB.QueryContext(ctx, b.String(), args...)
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

// LatestMetricsAllNodes returns the most recent SurvivalMetrics sample per node_id
// using ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY ts DESC, id DESC).
func (s *SQLiteStore) LatestMetricsAllNodes(ctx context.Context) (map[string]core.SurvivalMetrics, error) {
	rows, err := s.readDB.QueryContext(ctx, `
		SELECT node_id, payload_json
		FROM (
			SELECT node_id, payload_json,
				ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY ts DESC, id DESC) AS rn
			FROM metrics_history
		)
		WHERE rn = 1
	`)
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

func (s *SQLiteStore) SaveNodeSnapshot(ctx context.Context, snap *core.NodeSnapshot) error {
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

	_, err = s.writeDB.ExecContext(ctx, `
		INSERT INTO node_snapshots (node_id, services_json, ports_json, cron_jobs_json, collected_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (node_id) DO UPDATE SET
			services_json = EXCLUDED.services_json,
			ports_json = EXCLUDED.ports_json,
			cron_jobs_json = EXCLUDED.cron_jobs_json,
			collected_at = EXCLUDED.collected_at,
			updated_at = EXCLUDED.updated_at
	`, nodeID, string(servicesJSON), string(portsJSON), string(cronJobsJSON), formatSQLiteTime(snap.CollectedAt), formatSQLiteTime(now))
	return err
}

func (s *SQLiteStore) GetNodeSnapshot(ctx context.Context, nodeID string) (*core.NodeSnapshot, error) {
	var snap core.NodeSnapshot
	var servicesRaw, portsRaw, cronJobsRaw, collectedRaw string
	err := s.readDB.QueryRowContext(ctx, `
		SELECT node_id, services_json, ports_json, cron_jobs_json, collected_at
		FROM node_snapshots
		WHERE node_id = ?
	`, nodeID).Scan(&snap.NodeID, &servicesRaw, &portsRaw, &cronJobsRaw, &collectedRaw)
	if err != nil {
		return nil, mapSQLiteErr(err)
	}
	if len(servicesRaw) > 0 {
		if err := json.Unmarshal([]byte(servicesRaw), &snap.Services); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot services: %w", err)
		}
	}
	if len(portsRaw) > 0 {
		if err := json.Unmarshal([]byte(portsRaw), &snap.Ports); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot ports: %w", err)
		}
	}
	if len(cronJobsRaw) > 0 {
		if err := json.Unmarshal([]byte(cronJobsRaw), &snap.CronJobs); err != nil {
			return nil, fmt.Errorf("unmarshal node snapshot cron jobs: %w", err)
		}
	}
	collectedAt, err := parseSQLiteTime(collectedRaw)
	if err != nil {
		return nil, err
	}
	snap.CollectedAt = collectedAt
	return &snap, nil
}

func (s *SQLiteStore) ListLatestNodeSnapshots(ctx context.Context) (map[string]core.NodeSnapshot, error) {
	rows, err := s.readDB.QueryContext(ctx, `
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
		var servicesRaw, portsRaw, cronJobsRaw, collectedRaw string
		if err := rows.Scan(&snap.NodeID, &servicesRaw, &portsRaw, &cronJobsRaw, &collectedRaw); err != nil {
			return nil, err
		}
		if len(servicesRaw) > 0 {
			if err := json.Unmarshal([]byte(servicesRaw), &snap.Services); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot services for %s: %w", snap.NodeID, err)
			}
		}
		if len(portsRaw) > 0 {
			if err := json.Unmarshal([]byte(portsRaw), &snap.Ports); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot ports for %s: %w", snap.NodeID, err)
			}
		}
		if len(cronJobsRaw) > 0 {
			if err := json.Unmarshal([]byte(cronJobsRaw), &snap.CronJobs); err != nil {
				return nil, fmt.Errorf("unmarshal node snapshot cron jobs for %s: %w", snap.NodeID, err)
			}
		}
		collectedAt, err := parseSQLiteTime(collectedRaw)
		if err != nil {
			return nil, err
		}
		snap.CollectedAt = collectedAt
		out[snap.NodeID] = snap
	}
	return out, rows.Err()
}

// --- Retention / pruning ---

const (
	sqlitePruneMetricsBatchSQL = `
		DELETE FROM metrics_history
		WHERE rowid IN (
			SELECT rowid FROM metrics_history
			WHERE ts < ?
			LIMIT 1000
		)`
	sqlitePruneAgentStepsBatchSQL = `
		DELETE FROM agent_steps
		WHERE rowid IN (
			SELECT rowid FROM agent_steps
			WHERE created_at < ?
			LIMIT 1000
		)`
	sqlitePruneLLMUsageBatchSQL = `
		DELETE FROM llm_usage
		WHERE rowid IN (
			SELECT rowid FROM llm_usage
			WHERE created_at < ?
			LIMIT 1000
		)`
	sqlitePruneIncidentsBatchSQL = `
		DELETE FROM incidents
		WHERE rowid IN (
			SELECT rowid FROM incidents
			WHERE status IN ('resolved', 'contained', 'ignored', 'muted')
			  AND updated_at < ?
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
	sqlitePruneOrphanEvidenceBatchSQL = `
		DELETE FROM evidence
		WHERE rowid IN (
			SELECT e.rowid FROM evidence e
			WHERE e.created_at < ?
			  AND (
				e.incident_id = ''
				OR NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = e.incident_id)
			  )
			LIMIT 1000
		)`
	sqlitePruneOrphanSnapshotsBatchSQL = `
		DELETE FROM node_snapshots
		WHERE rowid IN (
			SELECT ns.rowid FROM node_snapshots ns
			WHERE ns.node_id <> 'local'
			  AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = ns.node_id)
			  AND NOT EXISTS (SELECT 1 FROM metrics_history m WHERE m.node_id = ns.node_id)
			  AND NOT EXISTS (
				SELECT 1 FROM incidents i
				WHERE i.node_id = ns.node_id AND i.status IN ('open', 'resolving')
			  )
			  AND ns.collected_at < ?
			LIMIT 1000
		)`
	sqlitePruneExpiredTrustRulesBatchSQL = `
		DELETE FROM trust_rules
		WHERE rowid IN (
			SELECT rowid FROM trust_rules
			WHERE expires_at IS NOT NULL
			  AND expires_at < ?
			LIMIT 1000
		)`
	sqlitePruneFixedVulnsBatchSQL = `
		DELETE FROM vulns
		WHERE rowid IN (
			SELECT v.rowid FROM vulns v
			WHERE (v.status = 'fixed' AND v.updated_at < ?)
			   OR (
				v.status = 'accepted'
				AND v.updated_at < ?
				AND NOT EXISTS (
					SELECT 1 FROM trust_rules tr
					WHERE (tr.scope = 'cve' OR tr.scope = '*')
					  AND tr.match_expr = v.cve
					  AND (tr.expires_at IS NULL OR tr.expires_at > ?)
				)
			   )
			LIMIT 1000
		)`
	sqlitePruneTerminalActionsBatchSQL = `
		DELETE FROM audit_actions
		WHERE rowid IN (
			SELECT rowid FROM audit_actions
			WHERE status IN ('confirmed', 'undone', 'auto_reverted', 'failed')
			  AND created_at < ?
			LIMIT 1000
		)`
	sqliteResolveStaleDDOSIncidentsBatchSQL = `
		UPDATE incidents
		SET status = 'resolved', updated_at = ?
		WHERE rowid IN (
			SELECT rowid FROM incidents
			WHERE source = 'ddos_logs'
			  AND status = 'open'
			  AND updated_at < ?
			LIMIT 1000
		)`
)

func (s *SQLiteStore) deleteInBatches(ctx context.Context, query string, args ...any) (int64, error) {
	var total int64
	for batch := 0; batch < maxPruneBatchesPerTable; batch++ {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.writeDB.ExecContext(ctx, query, args...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < pruneBatchSize {
			return total, nil
		}
	}
	return total, nil
}

// PruneOldData removes expired rows in bounded 1000-row rowid batches with
// independent per-table error collection, followed by bounded incremental vacuum,
// passive WAL checkpoint, and PRAGMA optimize. It NEVER modifies event_chain.
func (s *SQLiteStore) PruneOldData(ctx context.Context, policy core.RetentionPolicy) (core.PruneStats, error) {
	now := time.Now().UTC()
	nowStr := formatSQLiteTime(now)
	var stats core.PruneStats
	var errs []error
	var totalMutated int64

	if policy.MetricsDays > 0 {
		cutoff := formatSQLiteTime(now.AddDate(0, 0, -policy.MetricsDays))
		n, err := s.deleteInBatches(ctx, sqlitePruneMetricsBatchSQL, cutoff)
		stats.Metrics = n
		totalMutated += n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite metrics_history: %w", err))
		}
	}

	if policy.AgentStepsDays > 0 {
		cutoff := formatSQLiteTime(now.AddDate(0, 0, -policy.AgentStepsDays))
		n, err := s.deleteInBatches(ctx, sqlitePruneAgentStepsBatchSQL, cutoff)
		stats.AgentSteps = n
		totalMutated += n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite agent_steps: %w", err))
		}
	}

	if policy.LLMUsageDays > 0 {
		cutoff := formatSQLiteTime(now.AddDate(0, 0, -policy.LLMUsageDays))
		n, err := s.deleteInBatches(ctx, sqlitePruneLLMUsageBatchSQL, cutoff)
		stats.LLMUsage = n
		totalMutated += n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite llm_usage: %w", err))
		}
	}

	if policy.ResolvedIncidentsDays > 0 {
		cutoff := formatSQLiteTime(now.AddDate(0, 0, -policy.ResolvedIncidentsDays))
		n, err := s.deleteInBatches(ctx, sqlitePruneIncidentsBatchSQL, cutoff)
		stats.ResolvedIncidents = n
		totalMutated += n
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite incidents: %w", err))
		}

		en, err := s.deleteInBatches(ctx, sqlitePruneOrphanEvidenceBatchSQL, cutoff)
		totalMutated += en
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite orphan evidence: %w", err))
		}

		// Note positional arg order: SET updated_at = ? WHERE ... updated_at < ?
		ddosCutoff := formatSQLiteTime(now.Add(-staleDDOSIncidentIdleHours * time.Hour))
		dn, err := s.deleteInBatches(ctx, sqliteResolveStaleDDOSIncidentsBatchSQL, nowStr, ddosCutoff)
		totalMutated += dn
		if err != nil {
			errs = append(errs, fmt.Errorf("resolve stale sqlite ddos_logs incidents: %w", err))
		}
	}

	if policy.MetricsDays > 0 || policy.AgentStepsDays > 0 || policy.LLMUsageDays > 0 || policy.ResolvedIncidentsDays > 0 {
		snapshotCutoff := formatSQLiteTime(now.AddDate(0, 0, -orphanSnapshotRetentionDays))
		sn, err := s.deleteInBatches(ctx, sqlitePruneOrphanSnapshotsBatchSQL, snapshotCutoff)
		totalMutated += sn
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite orphan node_snapshots: %w", err))
		}

		trustCutoff := formatSQLiteTime(now.AddDate(0, 0, -expiredTrustRuleGraceDays))
		tn, err := s.deleteInBatches(ctx, sqlitePruneExpiredTrustRulesBatchSQL, trustCutoff)
		stats.ExpiredTrustRules = tn
		totalMutated += tn
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite expired trust_rules: %w", err))
		}

		fixedVulnCutoff := formatSQLiteTime(now.AddDate(0, 0, -fixedVulnsRetentionDays))
		staleAcceptedCutoff := formatSQLiteTime(now.AddDate(0, 0, -staleAcceptedVulnsRetentionDays))
		vn, err := s.deleteInBatches(ctx, sqlitePruneFixedVulnsBatchSQL, fixedVulnCutoff, staleAcceptedCutoff, nowStr)
		totalMutated += vn
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite vulns: %w", err))
		}

		actionDays := policy.ResolvedIncidentsDays
		if actionDays <= 0 {
			actionDays = terminalActionsRetentionDays
		}
		actionCutoff := formatSQLiteTime(now.AddDate(0, 0, -actionDays))
		an, err := s.deleteInBatches(ctx, sqlitePruneTerminalActionsBatchSQL, actionCutoff)
		totalMutated += an
		if err != nil {
			errs = append(errs, fmt.Errorf("prune sqlite terminal audit_actions: %w", err))
		}
	}

	if totalMutated > 0 && ctx.Err() == nil {
		if _, err := s.writeDB.ExecContext(ctx, `PRAGMA incremental_vacuum(200)`); err != nil {
			errs = append(errs, fmt.Errorf("sqlite incremental_vacuum: %w", err))
		}
		if !s.inMemory {
			if _, err := s.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`); err != nil {
				errs = append(errs, fmt.Errorf("sqlite wal_checkpoint: %w", err))
			}
		}
		if _, err := s.writeDB.ExecContext(ctx, `PRAGMA optimize`); err != nil {
			errs = append(errs, fmt.Errorf("sqlite optimize: %w", err))
		}
	}

	return stats, errors.Join(errs...)
}
