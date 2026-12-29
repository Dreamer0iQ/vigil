package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
)

func TestSQLiteStoreContract(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested", "vigil.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	runStoreContractTests(t, st)
}

func TestSQLiteMemoryStoreContract(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite(ctx, ":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite(:memory:): %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	runStoreContractTests(t, st)
}

func TestSQLiteStoreSnapshotsAndRetention(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "retention.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	runSnapshotAndRetentionTests(t, st)
}

func TestSQLiteStoreConcurrentUpsertSignalIncidentRace(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "race.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	runConcurrentUpsertSignalIncidentStress(t, st)
}

func TestSQLiteEventChainAppendOnlyTriggers(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "chain.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UTC()
	for seq := int64(1); seq <= 2; seq++ {
		if err := st.AppendSignedEvent(ctx, &core.SignedEvent{
			Seq: seq, NodeID: "edge-trig", EventType: "heartbeat",
			PrevHash: "p", Hash: fmt.Sprintf("h%d", seq), Signature: "s",
			PayloadJSON: `{}`, TS: now.Add(time.Duration(seq) * time.Second),
		}); err != nil {
			t.Fatalf("AppendSignedEvent %d: %v", seq, err)
		}
	}

	// UPDATE must abort via trg_event_chain_no_update.
	if _, err := st.writeDB.ExecContext(ctx,
		`UPDATE event_chain SET event_type = 'tampered' WHERE node_id = 'edge-trig' AND seq = 1`,
	); err == nil {
		t.Fatal("expected UPDATE on event_chain to fail due to append-only trigger")
	}
	// Targeted DELETE must abort via trg_event_chain_no_delete.
	if _, err := st.writeDB.ExecContext(ctx,
		`DELETE FROM event_chain WHERE node_id = 'edge-trig' AND seq = 1`,
	); err == nil {
		t.Fatal("expected targeted DELETE on event_chain to fail due to append-only trigger")
	}
	// Bulk DELETE FROM event_chain must also abort (trigger disables truncate optimization).
	if _, err := st.writeDB.ExecContext(ctx, `DELETE FROM event_chain`); err == nil {
		t.Fatal("expected bulk DELETE FROM event_chain to fail due to append-only trigger")
	}

	evs, err := st.ListSignedEvents(ctx, "edge-trig", 0, 10)
	if err != nil || len(evs) != 2 || evs[0].EventType != "heartbeat" {
		t.Fatalf("event_chain modified despite triggers: evs=%+v err=%v", evs, err)
	}
}

func TestSQLiteSubSecondTimestampOrdering(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ts_order.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Whole-second timestamp (.000000000Z) vs sub-second timestamps in the same second.
	// With naive RFC3339Nano, "2026-12-24T12:00:00Z" > "2026-12-24T12:00:00.5Z" because 'Z' (90) > '.' (46)!
	// Fixed-width 30-char UTC ("2006-01-02T15:04:05.000000000Z") MUST sort chronologically.
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	samples := []struct {
		ts  time.Time
		cpu float64
	}{
		{base.Add(500 * time.Millisecond), 50.0},
		{base, 10.0}, // exact whole second (0 ns)
		{base.Add(999999999 * time.Nanosecond), 99.0},
		{base.Add(1 * time.Nanosecond), 11.0},
	}
	for _, s := range samples {
		if err := st.SaveMetrics(ctx, &core.SurvivalMetrics{
			NodeID:    "ts-node",
			Timestamp: s.ts,
			CPUPct:    s.cpu,
			Status:    core.SurvivalOK,
		}); err != nil {
			t.Fatalf("SaveMetrics(%v): %v", s.ts, err)
		}
	}

	// Verify descending chronological order in ListMetrics.
	got, err := st.ListMetrics(ctx, "ts-node", base, 10)
	if err != nil || len(got) != 4 {
		t.Fatalf("ListMetrics = (%d, %v), want 4", len(got), err)
	}
	wantCPUs := []float64{99.0, 50.0, 11.0, 10.0}
	for i, want := range wantCPUs {
		if got[i].CPUPct != want {
			t.Fatalf("index %d CPU = %v, want %v (full=%+v)", i, got[i].CPUPct, want, got)
		}
	}

	// Range filter since = base+1ns must exclude whole-second base (.000000000Z) and include .000000001Z+.
	filtered, err := st.ListMetrics(ctx, "ts-node", base.Add(1*time.Nanosecond), 10)
	if err != nil || len(filtered) != 3 {
		t.Fatalf("ListMetrics(since=+1ns) = %d rows (%v), want 3", len(filtered), err)
	}

	// LatestMetricsAllNodes must pick .999999999Z (99.0), NOT whole-second .000000000Z (10.0).
	latest, err := st.LatestMetricsAllNodes(ctx)
	if err != nil || latest["ts-node"].CPUPct != 99.0 {
		t.Fatalf("LatestMetricsAllNodes sub-second tie = %+v err=%v, want CPU=99.0", latest["ts-node"], err)
	}

	// Verify RFC3339Nano fallback parser handles legacy formats cleanly.
	for _, raw := range []string{
		"2026-12-24T12:00:00.000000000Z",
		"2026-12-24T12:00:00Z",
		"2026-12-24T12:00:00.12345Z",
		"2026-12-24T14:00:00+02:00",
	} {
		parsed, err := parseSQLiteTime(raw)
		if err != nil {
			t.Fatalf("parseSQLiteTime(%q): %v", raw, err)
		}
		if parsed.Location() != time.UTC {
			t.Fatalf("expected UTC location for %q, got %v", raw, parsed.Location())
		}
	}
}

func TestSQLiteStoreMultiBatchPrune(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "multibatch.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const expiredMetrics = 2500
	const recentMetrics = 5
	const orphanEvidence = 1200

	oldTS := time.Now().UTC().AddDate(0, 0, -45)
	recentTS := time.Now().UTC().Add(-time.Hour)

	tx, err := st.writeDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	mStmt, err := tx.PrepareContext(ctx, `INSERT INTO metrics_history (node_id, ts, status, cpu_pct, mem_avail_bytes, disk_pct, payload_json) VALUES (?, ?, 'ok', 10.0, 1024, 20.0, '{}')`)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("prepare metrics: %v", err)
	}
	for i := 0; i < expiredMetrics; i++ {
		if _, err := mStmt.ExecContext(ctx, "sq-batch", formatSQLiteTime(oldTS.Add(time.Duration(i)*time.Millisecond))); err != nil {
			_ = mStmt.Close()
			_ = tx.Rollback()
			t.Fatalf("insert expired metric %d: %v", i, err)
		}
	}
	for i := 0; i < recentMetrics; i++ {
		if _, err := mStmt.ExecContext(ctx, "sq-batch", formatSQLiteTime(recentTS.Add(time.Duration(i)*time.Second))); err != nil {
			_ = mStmt.Close()
			_ = tx.Rollback()
			t.Fatalf("insert recent metric %d: %v", i, err)
		}
	}
	_ = mStmt.Close()

	eStmt, err := tx.PrepareContext(ctx, `INSERT INTO evidence (id, incident_id, node_id, kind, path, summary, created_at) VALUES (?, ?, ?, 'log', '', 'orphan', ?)`)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("prepare evidence: %v", err)
	}
	for i := 0; i < orphanEvidence; i++ {
		if _, err := eStmt.ExecContext(ctx, fmt.Sprintf("sq-ev-%d", i), fmt.Sprintf("ghost-%d", i), "sq-batch", formatSQLiteTime(oldTS)); err != nil {
			_ = eStmt.Close()
			_ = tx.Rollback()
			t.Fatalf("insert orphan evidence %d: %v", i, err)
		}
	}
	_ = eStmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}

	stats, err := st.PruneOldData(ctx, core.RetentionPolicy{
		MetricsDays:           14,
		ResolvedIncidentsDays: 30,
	})
	if err != nil {
		t.Fatalf("PruneOldData: %v", err)
	}
	if stats.Metrics != expiredMetrics {
		t.Fatalf("pruned metrics = %d, want %d", stats.Metrics, expiredMetrics)
	}

	var leftMetrics, leftEvidence int
	if err := st.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_history WHERE node_id = 'sq-batch'`).Scan(&leftMetrics); err != nil || leftMetrics != recentMetrics {
		t.Fatalf("remaining metrics = %d (err=%v), want %d", leftMetrics, err, recentMetrics)
	}
	if err := st.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE node_id = 'sq-batch'`).Scan(&leftEvidence); err != nil || leftEvidence != 0 {
		t.Fatalf("remaining orphan evidence = %d (err=%v), want 0", leftEvidence, err)
	}
}

func TestSQLiteConcurrentOpenMigrationSerialization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "concurrent_open.db")
	const openers = 6
	errCh := make(chan error, openers)
	storesCh := make(chan *SQLiteStore, openers)
	start := make(chan struct{})

	for i := 0; i < openers; i++ {
		go func() {
			<-start
			st, err := OpenSQLite(ctx, dbPath)
			if err != nil {
				errCh <- err
				return
			}
			storesCh <- st
			errCh <- nil
		}()
	}
	close(start)

	for i := 0; i < openers; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent OpenSQLite failed: %v", err)
		}
	}
	close(storesCh)
	var opened []*SQLiteStore
	for st := range storesCh {
		opened = append(opened, st)
	}
	defer func() {
		for _, st := range opened {
			_ = st.Close()
		}
	}()

	ver, err := readSQLiteSchemaVersion(ctx, opened[0].readDB)
	if err != nil || ver != LatestSchemaVersion() {
		t.Fatalf("schema version = %d (err=%v), want %d", ver, err, LatestSchemaVersion())
	}
}

func TestSQLitePragmasPermissionsReadOnlyAndDowngradeFailFast(t *testing.T) {
	ctx := context.Background()
	parentDir := filepath.Join(t.TempDir(), "secure_dir")
	dbPath := filepath.Join(parentDir, "vigil.db")

	// ReadOnly open on non-existent file MUST fail without creating the file.
	if _, err := OpenSQLiteReadOnly(ctx, dbPath); err == nil {
		t.Fatal("expected OpenSQLiteReadOnly to fail on missing db file")
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenSQLiteReadOnly must not create missing db file, stat err=%v", err)
	}

	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	// Verify file and directory permissions on Unix.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(parentDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("parentDir perm = %o (err=%v), want 0700", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(dbPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("dbPath perm = %o (err=%v), want 0600", info.Mode().Perm(), err)
		}
	}

	// Verify PRAGMAs on writeDB and readDB.
	var journalMode string
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("PRAGMA journal_mode = %q (err=%v), want wal", journalMode, err)
	}
	var fk, busy, trusted, autoVac, readOnlyFlag int
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d (err=%v), want 1", fk, err)
	}
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil || busy != 5000 {
		t.Fatalf("PRAGMA busy_timeout = %d (err=%v), want 5000", busy, err)
	}
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA trusted_schema`).Scan(&trusted); err != nil || trusted != 0 {
		t.Fatalf("PRAGMA trusted_schema = %d (err=%v), want 0", trusted, err)
	}
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&autoVac); err != nil || autoVac != 2 {
		t.Fatalf("PRAGMA auto_vacuum = %d (err=%v), want 2 (INCREMENTAL)", autoVac, err)
	}
	if err := st.readDB.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnlyFlag); err != nil || readOnlyFlag != 1 {
		t.Fatalf("readDB PRAGMA query_only = %d (err=%v), want 1", readOnlyFlag, err)
	}

	// Seed a row, then verify OpenSQLiteReadOnly can read it and rejects writes.
	if err := st.SetBaseline(ctx, "ro-key", `{"ok":true}`); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	ro, err := OpenSQLiteReadOnly(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLiteReadOnly existing: %v", err)
	}
	if b, err := ro.GetBaseline(ctx, "ro-key"); err != nil || b.ValueJSON != `{"ok":true}` {
		t.Fatalf("readOnly GetBaseline = (%+v, %v)", b, err)
	}
	if err := ro.SetBaseline(ctx, "ro-write", `{}`); err == nil {
		t.Fatal("expected write on OpenSQLiteReadOnly to fail")
	}
	_ = ro.Close()

	// Schema downgrade fail-fast: simulate a newer schema version in schema_migrations.
	if _, err := st.writeDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (999, ?)`, formatSQLiteTime(time.Now().UTC())); err != nil {
		t.Fatalf("insert future schema version: %v", err)
	}
	_ = st.Close()

	if _, err := OpenSQLite(ctx, dbPath); err == nil || !strings.Contains(err.Error(), "newer than supported version") {
		t.Fatalf("expected downgrade fail-fast error, got %v", err)
	}
	// SkipMigrate should bypass migration version check when explicitly requested.
	skipped, err := OpenStore(ctx, OpenOptions{Driver: "sqlite", Path: dbPath, SkipMigrate: true})
	if err != nil {
		t.Fatalf("OpenStore SkipMigrate: %v", err)
	}
	_ = skipped.Close()
}

func TestOpenStoreAndOpenTargetDispatch(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "dispatch.db")

	// OpenTarget with "sqlite:<path>".
	st, err := OpenTarget(ctx, "sqlite:"+dbPath, 2)
	if err != nil {
		t.Fatalf("OpenTarget sqlite: %v", err)
	}
	if err := st.SetBaseline(ctx, "k1", `"v1"`); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	_ = st.Close()

	// OpenTargetReadOnly with "sqlite:<path>".
	ro, err := OpenTargetReadOnly(ctx, "sqlite:"+dbPath, 2)
	if err != nil {
		t.Fatalf("OpenTargetReadOnly sqlite: %v", err)
	}
	if b, err := ro.GetBaseline(ctx, "k1"); err != nil || b.ValueJSON != `"v1"` {
		t.Fatalf("OpenTargetReadOnly GetBaseline = (%+v, %v)", b, err)
	}
	_ = ro.Close()

	// OpenTarget with "sqlite::memory:".
	memSQLite, err := OpenTarget(ctx, "sqlite::memory:", 1)
	if err != nil {
		t.Fatalf("OpenTarget sqlite::memory:: %v", err)
	}
	if err := memSQLite.Ping(ctx); err != nil {
		t.Fatalf("Ping sqlite memory: %v", err)
	}
	_ = memSQLite.Close()

	// OpenStore driver alias "sqlite3" & inferred driver from Path.
	st2, err := OpenStore(ctx, OpenOptions{Driver: "sqlite3", Path: dbPath})
	if err != nil {
		t.Fatalf("OpenStore sqlite3: %v", err)
	}
	_ = st2.Close()

	st3, err := OpenStore(ctx, OpenOptions{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenStore inferred path: %v", err)
	}
	_ = st3.Close()

	// OpenStore with sqlite: prefix inside DSN fallback.
	st4, err := OpenStore(ctx, OpenOptions{DSN: "sqlite:" + dbPath})
	if err != nil {
		t.Fatalf("OpenStore sqlite DSN fallback: %v", err)
	}
	_ = st4.Close()

	// Invalid driver, readonly :memory:, empty target & helper edge cases.
	if _, err := OpenStore(ctx, OpenOptions{Driver: "mysql", DSN: "foo"}); err == nil {
		t.Fatal("expected error for unsupported driver")
	}
	if _, err := OpenStore(ctx, OpenOptions{}); err == nil {
		t.Fatal("expected error for empty OpenOptions")
	}
	if _, err := OpenTarget(ctx, "   ", 2); err == nil {
		t.Fatal("expected error for empty OpenTarget")
	}
	if _, err := OpenTargetReadOnly(ctx, "   ", 2); err == nil {
		t.Fatal("expected error for empty OpenTargetReadOnly")
	}
	if _, err := OpenSQLiteReadOnly(ctx, ":memory:"); err == nil {
		t.Fatal("expected error for OpenSQLiteReadOnly(:memory:)")
	}
	if _, err := OpenSQLite(ctx, "   "); err == nil {
		t.Fatal("expected error for empty sqlite path")
	}
	if got := sqliteURIPath("/tmp/a%b?c#d.db"); got != "/tmp/a%25b%3Fc%23d.db" {
		t.Fatalf("sqliteURIPath escaped = %q", got)
	}
	if maxOpen, maxIdle := clampSQLiteReadConns(1); maxOpen != 1 || maxIdle != 1 {
		t.Fatalf("clampSQLiteReadConns(1) = (%d, %d), want (1, 1)", maxOpen, maxIdle)
	}
	if !isSQLiteBusyErr(errors.New("database is locked (5) (SQLITE_BUSY)")) || isSQLiteBusyErr(nil) || isSQLiteBusyErr(errors.New("other")) {
		t.Fatal("isSQLiteBusyErr classification failed")
	}
}

func TestSQLiteStoreAuditV042Fixes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit_v042.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	runAuditV042StoreTests(t, st)
}

func TestSQLiteWALAndSHMPermissions0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod permissions not applicable on Windows")
	}
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "perms.db")

	// First open creates db + -wal + -shm.
	st1, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite initial: %v", err)
	}
	if err := st1.SaveIncident(ctx, &core.Incident{
		ID: "perm-inc", NodeID: "local", Source: "s", Title: "t", Severity: core.SeverityInfo,
	}); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}

	// Simulate an upgraded DB where db, -wal, and -shm had loose 0644 permissions.
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			if err := os.Chmod(p, 0o644); err != nil {
				t.Fatalf("chmod 0644 %s: %v", p, err)
			}
		}
	}

	// Re-open while -wal/-shm exist -> OpenSQLite MUST lock down db, -wal, and -shm to 0600!
	st2, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		_ = st1.Close()
		t.Fatalf("OpenSQLite reopen: %v", err)
	}
	defer func() {
		_ = st2.Close()
		_ = st1.Close()
	}()

	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected %s to exist: %v", p, err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perm = %04o, want 0600", p, perm)
		}
	}
}

func TestSQLiteStoreR12AndHardeningContract(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hardening.db")
	st, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	runR12AndHardeningContractTests(t, st)
}
