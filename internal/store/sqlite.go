package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"vigil/internal/core"
)

const (
	// sqliteTimeFormat is fixed-width 30-char UTC ISO-8601 with nanosecond precision
	// so lexicographical ordering in SQLite TEXT columns matches chronological order.
	sqliteTimeFormat = "2006-01-02T15:04:05.000000000Z"
	// sqliteNowExpr emits a 30-char fixed-width UTC timestamp compatible with sqliteTimeFormat.
	sqliteNowExpr = "strftime('%Y-%m-%dT%H:%M:%f000000Z', 'now')"

	defaultSQLiteReadConns = 4
	defaultSQLiteReadIdle  = 2
)

// SQLiteStore implements core.Store backed by pure-Go modernc.org/sqlite (CGO_ENABLED=0).
// File-backed databases use a split pool: a single-connection WAL write pool (with
// _txlock=immediate + busy_timeout=5000) and a concurrent query_only read pool.
type SQLiteStore struct {
	writeDB  *sql.DB
	readDB   *sql.DB
	path     string
	inMemory bool
	readOnly bool
}

type sqlRowScanner interface {
	Scan(dest ...any) error
}

// OpenSQLite opens (or creates) a SQLite database at path (or ":memory:"),
// configures WAL mode, security/memory PRAGMAs, 0600 file permissions, and runs
// idempotent schema migrations v1..v10.
func OpenSQLite(ctx context.Context, path string) (*SQLiteStore, error) {
	return openSQLiteWithOptions(ctx, path, 0, false, false)
}

// OpenSQLiteReadOnly opens an existing SQLite database in read-only mode
// (mode=ro, PRAGMA query_only=ON) without creating a file or running migrations.
func OpenSQLiteReadOnly(ctx context.Context, path string) (*SQLiteStore, error) {
	return openSQLiteWithOptions(ctx, path, 0, true, true)
}

func isSQLiteMemoryPath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == ":memory:" {
		return true
	}
	lower := strings.ToLower(trimmed)
	return strings.HasPrefix(lower, "file::memory:")
}

func sqliteURIPath(p string) string {
	p = filepath.ToSlash(p)
	r := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")
	return r.Replace(p)
}

func clampSQLiteReadConns(maxConns int32) (maxOpen, maxIdle int) {
	maxOpen = defaultSQLiteReadConns
	if maxConns > 0 && int(maxConns) < maxOpen {
		maxOpen = int(maxConns)
	}
	if maxOpen < 1 {
		maxOpen = 1
	}
	maxIdle = defaultSQLiteReadIdle
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	return maxOpen, maxIdle
}

func openSQLiteWithOptions(ctx context.Context, rawPath string, maxConns int32, skipMigrate, readOnly bool) (*SQLiteStore, error) {
	dbPath := strings.TrimSpace(rawPath)
	if dbPath == "" {
		return nil, errors.New("sqlite database path is required")
	}

	if isSQLiteMemoryPath(dbPath) {
		if readOnly {
			return nil, errors.New("cannot open :memory: sqlite database in read-only mode")
		}
		dsn := "file::memory:?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)&_pragma=trusted_schema(OFF)&_txlock=immediate"
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, fmt.Errorf("open sqlite memory db: %w", err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ping sqlite memory db: %w", err)
		}
		s := &SQLiteStore{
			writeDB:  db,
			readDB:   db,
			path:     ":memory:",
			inMemory: true,
		}
		if !skipMigrate {
			if err := s.migrate(ctx); err != nil {
				_ = db.Close()
				return nil, err
			}
		}
		return s, nil
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite path %q: %w", dbPath, err)
	}
	escaped := sqliteURIPath(absPath)

	if readOnly {
		if _, err := os.Stat(absPath); err != nil {
			return nil, fmt.Errorf("stat sqlite db %q: %w", absPath, err)
		}
		readDSN := "file:" + escaped + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)&_pragma=trusted_schema(OFF)&_pragma=query_only(ON)"
		readDB, err := sql.Open("sqlite", readDSN)
		if err != nil {
			return nil, fmt.Errorf("open sqlite readonly db: %w", err)
		}
		readMax, readIdle := clampSQLiteReadConns(maxConns)
		readDB.SetMaxOpenConns(readMax)
		readDB.SetMaxIdleConns(readIdle)
		readDB.SetConnMaxLifetime(0)
		if err := readDB.PingContext(ctx); err != nil {
			_ = readDB.Close()
			return nil, fmt.Errorf("ping sqlite readonly db: %w", err)
		}
		return &SQLiteStore{
			writeDB:  readDB,
			readDB:   readDB,
			path:     absPath,
			readOnly: true,
		}, nil
	}

	parentDir := filepath.Dir(absPath)
	if parentDir != "" && parentDir != "." {
		if err := os.MkdirAll(parentDir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory %q: %w", parentDir, err)
		}
	}
	// Pre-create with 0600 if missing so SQLite's unix VFS inherits 0600 on -wal/-shm.
	if _, statErr := os.Stat(absPath); errors.Is(statErr, os.ErrNotExist) {
		f, createErr := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
		if createErr != nil {
			return nil, fmt.Errorf("create sqlite file %q: %w", absPath, createErr)
		}
		_ = f.Close()
	}

	// Keep per-connection PRAGMAs in the DSN (busy_timeout first) and apply
	// persistent header PRAGMAs (auto_vacuum=INCREMENTAL, journal_mode=WAL)
	// via configureSQLiteDBHeader so auto_vacuum is set before page 1 is written
	// and concurrent openers retry cleanly across WAL transition lock upgrades.
	writeDSN := "file:" + escaped + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)&_pragma=journal_size_limit(67108864)&_pragma=trusted_schema(OFF)&_txlock=immediate"
	writeDB, err := sql.Open("sqlite", writeDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)
	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("ping sqlite write pool: %w", err)
	}

	if err := configureSQLiteDBHeader(ctx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	if err := chmodSQLiteFiles(absPath); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	s := &SQLiteStore{
		writeDB: writeDB,
		readDB:  writeDB,
		path:    absPath,
	}
	if !skipMigrate {
		if err := s.migrate(ctx); err != nil {
			_ = writeDB.Close()
			return nil, err
		}
	}

	// Open the concurrent query_only read pool AFTER WAL mode and migrations succeed.
	readDSN := "file:" + escaped + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-16000)&_pragma=trusted_schema(OFF)&_pragma=query_only(ON)"
	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("open sqlite read pool: %w", err)
	}
	readMax, readIdle := clampSQLiteReadConns(maxConns)
	readDB.SetMaxOpenConns(readMax)
	readDB.SetMaxIdleConns(readIdle)
	readDB.SetConnMaxLifetime(0)
	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("ping sqlite read pool: %w", err)
	}
	s.readDB = readDB
	if err := chmodSQLiteFiles(absPath); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func chmodSQLiteFiles(absPath string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(absPath, 0o600); err != nil {
		return fmt.Errorf("chmod sqlite db 0600: %w", err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Chmod(absPath+suffix, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("chmod sqlite %s 0600: %w", suffix, err)
		}
	}
	return nil
}

// Ping verifies live connectivity to the SQLite database.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	if err := s.writeDB.PingContext(ctx); err != nil {
		return err
	}
	if s.readDB != nil && s.readDB != s.writeDB {
		return s.readDB.PingContext(ctx)
	}
	return nil
}

// Close closes both the read and write SQLite pools.
func (s *SQLiteStore) Close() error {
	var errs []error
	if s.readDB != nil && s.readDB != s.writeDB {
		if err := s.readDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.writeDB != nil {
		if err := s.writeDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func mapSQLiteErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

func formatSQLiteTime(t time.Time) string {
	return t.UTC().Format(sqliteTimeFormat)
}

func formatSQLiteTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC().Format(sqliteTimeFormat)
}

func parseSQLiteTime(raw string) (time.Time, error) {
	if t, err := time.Parse(sqliteTimeFormat, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse sqlite timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}

func parseSQLiteNullTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || strings.TrimSpace(ns.String) == "" {
		return nil, nil
	}
	t, err := parseSQLiteTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked")
}

// configureSQLiteDBHeader initializes persistent database header settings
// (auto_vacuum = INCREMENTAL on fresh databases and journal_mode = WAL) with
// bounded retry so concurrent openers never fail on WAL-transition lock upgrades.
func configureSQLiteDBHeader(ctx context.Context, db *sql.DB) error {
	const maxAttempts = 25
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		err := func() error {
			var mode string
			if err := db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
				return fmt.Errorf("read sqlite journal_mode: %w", err)
			}
			if strings.EqualFold(mode, "wal") {
				return nil
			}
			var pages int
			if err := db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
				return fmt.Errorf("read sqlite page_count: %w", err)
			}
			if pages == 0 {
				if _, err := db.ExecContext(ctx, `PRAGMA auto_vacuum = INCREMENTAL`); err != nil {
					return fmt.Errorf("set sqlite auto_vacuum incremental: %w", err)
				}
			}
			if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&mode); err != nil {
				return fmt.Errorf("enable sqlite WAL mode: %w", err)
			}
			return nil
		}()
		if err == nil {
			return nil
		}
		lastErr = err
		if !isSQLiteBusyErr(err) || attempt+1 >= maxAttempts {
			return err
		}
		delay := time.Duration(20*(attempt+1)) * time.Millisecond
		if delay > 100*time.Millisecond {
			delay = 100 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return lastErr
}
