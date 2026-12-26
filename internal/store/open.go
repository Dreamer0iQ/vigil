package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"vigil/internal/core"
)

// ErrCrossNodeConflict is returned when an upsert attempts to overwrite a row
// owned by a different node_id.
var ErrCrossNodeConflict = errors.New("cross-node ownership conflict")

const (
	// defaultListVulnsLimit bounds unbounded ListVulns queries to protect
	// memory-constrained Hub deployments (MemoryMax=512M / GOMEMLIMIT=384MiB).
	defaultListVulnsLimit = 5000

	// maxPruneBatchesPerTable caps per-table deletion iterations per PruneOldData
	// call so a single large backlog cannot starve downstream retention tables.
	maxPruneBatchesPerTable = 50
)

// OpenOptions configures opening either a SQLite or PostgreSQL store backend.
type OpenOptions struct {
	Driver      string // "sqlite" or "postgres" (aliases sqlite3, postgresql, pg accepted)
	DSN         string // PostgreSQL connection string when Driver == "postgres"
	Path        string // SQLite database path (or ":memory:") when Driver == "sqlite"
	MaxConns    int32  // Connection pool cap (PG max conns; SQLite read pool max conns)
	SkipMigrate bool   // Skip schema migrations on open (e.g. vigil_runtime or read-only CLI)
	ReadOnly    bool   // Open in read-only mode (implies SkipMigrate)
}

// EventChainArchiveResult summarizes an exported JSONL snapshot of event_chain rows.
type EventChainArchiveResult struct {
	NodeID  string `json:"node_id"`
	Count   int64  `json:"count"`
	MinSeq  int64  `json:"min_seq"`
	MaxSeq  int64  `json:"max_seq"`
	TipHash string `json:"tip_hash"`
	SHA256  string `json:"sha256"`
}

// EventChainArchiver exports append-only event_chain rows as JSONL without
// mutating event_chain at runtime.
type EventChainArchiver interface {
	ArchiveEventChain(ctx context.Context, nodeID string, maxSeq int64, w io.Writer) (*EventChainArchiveResult, error)
}

// Compile-time interface assertions ensuring PostgresStore, SQLiteStore, and
// MemoryStore stay in strict lockstep across core.Store and all optional extensions.
var (
	_ core.Store                    = (*PostgresStore)(nil)
	_ core.IncidentAtomicStore      = (*PostgresStore)(nil)
	_ core.IncidentTriageCASStore   = (*PostgresStore)(nil)
	_ core.TrustRuleAtomicStore     = (*PostgresStore)(nil)
	_ core.VulnSyncStore            = (*PostgresStore)(nil)
	_ core.FingerprintResolverStore = (*PostgresStore)(nil)
	_ core.HeartbeatTouchStore      = (*PostgresStore)(nil)
	_ EventChainArchiver            = (*PostgresStore)(nil)

	_ core.Store                    = (*SQLiteStore)(nil)
	_ core.IncidentAtomicStore      = (*SQLiteStore)(nil)
	_ core.IncidentTriageCASStore   = (*SQLiteStore)(nil)
	_ core.TrustRuleAtomicStore     = (*SQLiteStore)(nil)
	_ core.VulnSyncStore            = (*SQLiteStore)(nil)
	_ core.FingerprintResolverStore = (*SQLiteStore)(nil)
	_ core.HeartbeatTouchStore      = (*SQLiteStore)(nil)
	_ EventChainArchiver            = (*SQLiteStore)(nil)

	_ core.Store                    = (*MemoryStore)(nil)
	_ core.IncidentAtomicStore      = (*MemoryStore)(nil)
	_ core.IncidentTriageCASStore   = (*MemoryStore)(nil)
	_ core.TrustRuleAtomicStore     = (*MemoryStore)(nil)
	_ core.VulnSyncStore            = (*MemoryStore)(nil)
	_ core.FingerprintResolverStore = (*MemoryStore)(nil)
	_ core.HeartbeatTouchStore      = (*MemoryStore)(nil)
	_ EventChainArchiver            = (*MemoryStore)(nil)
)

// OpenStore opens either a SQLite or PostgreSQL core.Store according to opts.
func OpenStore(ctx context.Context, opts OpenOptions) (core.Store, error) {
	driver := strings.ToLower(strings.TrimSpace(opts.Driver))
	switch driver {
	case "":
		switch {
		case strings.TrimSpace(opts.Path) != "":
			driver = "sqlite"
		case hasSQLitePrefix(opts.DSN):
			driver = "sqlite"
		case strings.TrimSpace(opts.DSN) != "":
			driver = "postgres"
		default:
			return nil, errors.New("database driver is required (expected sqlite or postgres)")
		}
	case "sqlite", "sqlite3":
		driver = "sqlite"
	case "postgres", "postgresql", "pg":
		driver = "postgres"
	default:
		return nil, fmt.Errorf("unsupported database driver %q (expected sqlite or postgres)", opts.Driver)
	}

	if driver == "sqlite" {
		path := strings.TrimSpace(opts.Path)
		if path == "" && hasSQLitePrefix(opts.DSN) {
			path = stripSQLitePrefix(opts.DSN)
		}
		return openSQLiteWithOptions(ctx, path, opts.MaxConns, opts.SkipMigrate || opts.ReadOnly, opts.ReadOnly)
	}

	return openPostgresWithOptions(ctx, opts.DSN, opts.MaxConns, opts.SkipMigrate || opts.ReadOnly, opts.ReadOnly)
}

// OpenTarget opens a store from a unified target string: "sqlite:<path>" opens
// SQLite, and any other non-empty string is treated as a PostgreSQL DSN.
func OpenTarget(ctx context.Context, target string, maxConns int32) (core.Store, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil, errors.New("database target is required")
	}
	if hasSQLitePrefix(trimmed) {
		return OpenStore(ctx, OpenOptions{
			Driver:   "sqlite",
			Path:     stripSQLitePrefix(trimmed),
			MaxConns: maxConns,
		})
	}
	return OpenStore(ctx, OpenOptions{
		Driver:   "postgres",
		DSN:      trimmed,
		MaxConns: maxConns,
	})
}

// OpenTargetReadOnly opens a store from a unified target string in read-only mode
// without executing schema migrations.
func OpenTargetReadOnly(ctx context.Context, target string, maxConns int32) (core.Store, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return nil, errors.New("database target is required")
	}
	if hasSQLitePrefix(trimmed) {
		return OpenStore(ctx, OpenOptions{
			Driver:      "sqlite",
			Path:        stripSQLitePrefix(trimmed),
			MaxConns:    maxConns,
			SkipMigrate: true,
			ReadOnly:    true,
		})
	}
	return OpenStore(ctx, OpenOptions{
		Driver:      "postgres",
		DSN:         trimmed,
		MaxConns:    maxConns,
		SkipMigrate: true,
		ReadOnly:    true,
	})
}

func hasSQLitePrefix(s string) bool {
	trimmed := strings.TrimSpace(s)
	return len(trimmed) >= len("sqlite:") && strings.EqualFold(trimmed[:len("sqlite:")], "sqlite:")
}

func stripSQLitePrefix(s string) string {
	trimmed := strings.TrimSpace(s)
	if hasSQLitePrefix(trimmed) {
		return strings.TrimSpace(trimmed[len("sqlite:"):])
	}
	return trimmed
}

func marshalPlannedActions(actions []core.PlannedAction) (string, error) {
	if len(actions) == 0 {
		return "[]", nil
	}
	raw, err := json.Marshal(actions)
	if err != nil {
		return "", fmt.Errorf("marshal planned_actions: %w", err)
	}
	return string(raw), nil
}

func unmarshalPlannedActions(raw string) ([]core.PlannedAction, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" || trimmed == "null" {
		return nil, nil
	}
	var out []core.PlannedAction
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil, fmt.Errorf("unmarshal planned_actions: %w", err)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func clonePlannedActions(actions []core.PlannedAction) []core.PlannedAction {
	if len(actions) == 0 {
		return nil
	}
	raw, err := json.Marshal(actions)
	if err != nil {
		cp := make([]core.PlannedAction, len(actions))
		copy(cp, actions)
		return cp
	}
	var out []core.PlannedAction
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := make([]core.PlannedAction, len(actions))
		copy(cp, actions)
		return cp
	}
	return out
}

// isHubNodeBaselineKey matches hub-scoped per-node baseline keys ("hub:<kind>:<nodeID>")
// such as "hub:pubkey:<id>", "hub:probe_url:<id>", and "hub:probe_result:<id>".
func isHubNodeBaselineKey(key, nodeID string) bool {
	if nodeID == "" || !strings.HasPrefix(key, "hub:") {
		return false
	}
	suffix := ":" + nodeID
	return len(key) > len("hub:")+len(suffix) && strings.HasSuffix(key, suffix)
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
