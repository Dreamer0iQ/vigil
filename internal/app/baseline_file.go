package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

// fileBaselineStore is a lightweight JSON file-backed core.BaselineStore (mode 0600)
// for stateless RoleNode agents so IntrusionCollector persistence hash baselines
// survive node restarts and reboots without requiring PostgreSQL.
type fileBaselineStore struct {
	mu   sync.RWMutex
	path string
	data map[string]core.Baseline
}

var _ core.BaselineStore = (*fileBaselineStore)(nil)

func newFileBaselineStore(path string) *fileBaselineStore {
	s := &fileBaselineStore{
		path: path,
		data: make(map[string]core.Baseline),
	}
	s.loadFromDisk()
	return s
}

// legacyBaselineStore adapts a narrow core.BaselineStore to core.Store solely for
// callers whose setter signature still accepts core.Store (without allocating a
// 36-method MemoryStore).
type legacyBaselineStore struct {
	core.Store
	bs core.BaselineStore
}

func asLegacyBaselineStore(bs core.BaselineStore) core.Store {
	return &legacyBaselineStore{bs: bs}
}

func (l *legacyBaselineStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	return l.bs.SetBaseline(ctx, key, valueJSON)
}

func (l *legacyBaselineStore) GetBaseline(ctx context.Context, key string) (*core.Baseline, error) {
	return l.bs.GetBaseline(ctx, key)
}

func (l *legacyBaselineStore) ListBaselines(ctx context.Context, prefix string) ([]core.Baseline, error) {
	return l.bs.ListBaselines(ctx, prefix)
}

func (l *legacyBaselineStore) DeleteBaseline(ctx context.Context, key string) error {
	return l.bs.DeleteBaseline(ctx, key)
}

func (s *fileBaselineStore) loadFromDisk() {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("failed to load node baseline store", "path", s.path, "err", err)
		}
		return
	}
	if len(raw) == 0 {
		return
	}
	loaded := make(map[string]core.Baseline)
	if err := json.Unmarshal(raw, &loaded); err != nil {
		slog.Warn("corrupt node baseline store; starting fresh", "path", s.path, "err", err)
		return
	}
	s.mu.Lock()
	s.data = loaded
	s.mu.Unlock()
}

func (s *fileBaselineStore) SetBaseline(_ context.Context, key, valueJSON string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = make(map[string]core.Baseline)
	}
	s.data[key] = core.Baseline{
		Key:       key,
		ValueJSON: valueJSON,
		UpdatedAt: time.Now().UTC(),
	}
	return s.persistLocked()
}

func (s *fileBaselineStore) GetBaseline(_ context.Context, key string) (*core.Baseline, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.data[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := b
	return &cp, nil
}

func (s *fileBaselineStore) ListBaselines(_ context.Context, prefix string) ([]core.Baseline, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []core.Baseline
	for _, b := range s.data {
		if prefix != "" && !strings.HasPrefix(b.Key, prefix) {
			continue
		}
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Key < out[j].Key
	})
	return out, nil
}

func (s *fileBaselineStore) DeleteBaseline(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[key]; !ok {
		return core.ErrNotFound
	}
	delete(s.data, key)
	return s.persistLocked()
}

func (s *fileBaselineStore) persistLocked() error {
	encoded, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baselines: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create baseline dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".vigil-baselines-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp baseline file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp baseline file: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp baseline file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp baseline file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp baseline file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		return fmt.Errorf("rename baseline file: %w", err)
	}
	cleanup = false
	if err := os.Chmod(s.path, 0o600); err != nil {
		return fmt.Errorf("chmod baseline file: %w", err)
	}
	return nil
}
