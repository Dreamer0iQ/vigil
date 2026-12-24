// Package store implements persistent PostgreSQL (via pgx/v5) and pure-Go
// SQLite (via modernc.org/sqlite) storage backends, plus an in-memory Store
// implementation for fast unit tests.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vigil/internal/core"
)

const (
	defaultMaxConns int32 = 10
	rollbackTimeout       = 5 * time.Second
)

// PostgresStore implements core.Store backed by a pgxpool connection pool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

func parsePoolConfig(dsn string, maxConns int32) (*pgxpool.Config, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("postgres dsn is required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres dsn: %w", err)
	}
	if maxConns <= 0 {
		maxConns = defaultMaxConns
	}
	cfg.MaxConns = maxConns
	if cfg.MinConns > cfg.MaxConns {
		cfg.MinConns = cfg.MaxConns
	}
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnLifetimeJitter = 5 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = time.Minute
	if !strings.Contains(strings.ToLower(dsn), "connect_timeout") {
		cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	}
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	hasStmtTimeout := false
	for k := range cfg.ConnConfig.RuntimeParams {
		if strings.EqualFold(k, "statement_timeout") {
			hasStmtTimeout = true
			break
		}
	}
	if !hasStmtTimeout {
		cfg.ConnConfig.RuntimeParams["statement_timeout"] = "15000"
	}
	return cfg, nil
}

// Open connects to PostgreSQL using dsn, configures pool size, pings the database,
// and runs idempotent schema migrations (including the append-only event_chain trigger).
func Open(ctx context.Context, dsn string, maxConns int32) (*PostgresStore, error) {
	return openPostgresWithOptions(ctx, dsn, maxConns, false, false)
}

// OpenPostgresReadOnly connects to PostgreSQL in read-only session mode
// (default_transaction_read_only=on) without running DDL schema migrations.
// Suitable for vigil_runtime roles and read-only CLI inspection commands.
func OpenPostgresReadOnly(ctx context.Context, dsn string, maxConns int32) (*PostgresStore, error) {
	return openPostgresWithOptions(ctx, dsn, maxConns, true, true)
}

func openPostgresWithOptions(ctx context.Context, dsn string, maxConns int32, skipMigrate, readOnly bool) (*PostgresStore, error) {
	cfg, err := parsePoolConfig(dsn, maxConns)
	if err != nil {
		return nil, err
	}
	if readOnly {
		cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	s := &PostgresStore{pool: pool}
	if !skipMigrate && !readOnly {
		if err := s.migrate(ctx); err != nil {
			pool.Close()
			return nil, err
		}
	}
	return s, nil
}

// Ping verifies live connectivity to PostgreSQL.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// Close closes the underlying PostgreSQL connection pool.
func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}

func rollbackPGXTx(tx pgx.Tx) {
	rbCtx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	_ = tx.Rollback(rbCtx)
}

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

func utcTime(t time.Time) time.Time {
	return t.UTC()
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func escapeLikePrefix(prefix string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(prefix) + "%"
}
