package collector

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

// FileBaselineStore is a lightweight JSON file-backed core.BaselineStore (mode 0600)
// for stateless nodes/agents so IntrusionCollector persistence hash baselines
// survive restarts and reboots without requiring PostgreSQL.
type FileBaselineStore struct {
	mu          sync.RWMutex
	path        string
	data        map[string]core.Baseline
	onSelfWrite func(path string)
}

var _ core.BaselineStore = (*FileBaselineStore)(nil)

// NewFileBaselineStore initializes a FileBaselineStore persisted at path and
// loads any existing baselines from disk.
func NewFileBaselineStore(path string) *FileBaselineStore {
	s := &FileBaselineStore{
		path: path,
		data: make(map[string]core.Baseline),
	}
	s.loadFromDisk()
	return s
}

// SetOnSelfWrite registers an optional hook invoked with target and temporary
// file paths prior to writing so inotify watchers ignore self-writes.
func (s *FileBaselineStore) SetOnSelfWrite(fn func(path string)) {
	s.mu.Lock()
	s.onSelfWrite = fn
	s.mu.Unlock()
}

func (s *FileBaselineStore) loadFromDisk() {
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
	if loaded == nil {
		loaded = make(map[string]core.Baseline)
	}
	s.mu.Lock()
	s.data = loaded
	s.mu.Unlock()
}

// SetBaseline inserts or updates a baseline entry and atomically persists the store (mode 0600).
func (s *FileBaselineStore) SetBaseline(_ context.Context, key, valueJSON string) error {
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

// GetBaseline retrieves a copy of the baseline for key or returns core.ErrNotFound.
func (s *FileBaselineStore) GetBaseline(_ context.Context, key string) (*core.Baseline, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.data[key]
	if !ok {
		return nil, core.ErrNotFound
	}
	cp := b
	return &cp, nil
}

// ListBaselines returns all baselines matching prefix, sorted by key.
func (s *FileBaselineStore) ListBaselines(_ context.Context, prefix string) ([]core.Baseline, error) {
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

// DeleteBaseline removes key and persists the updated store, or returns core.ErrNotFound.
func (s *FileBaselineStore) DeleteBaseline(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data[key]; !ok {
		return core.ErrNotFound
	}
	delete(s.data, key)
	return s.persistLocked()
}

func (s *FileBaselineStore) persistLocked() error {
	encoded, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baselines: %w", err)
	}
	if s.onSelfWrite != nil {
		s.onSelfWrite(s.path)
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
	if s.onSelfWrite != nil {
		s.onSelfWrite(tmpPath)
	}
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
