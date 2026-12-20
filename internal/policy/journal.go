package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

// ErrActionNotUndoable indicates an action cannot be undone (expired or already reverted).
var ErrActionNotUndoable = errors.New("policy: action cannot be undone")

// RevertFunc reverts a previously executed action using its persisted snapshot JSON.
type RevertFunc func(ctx context.Context, rec core.ActionRecord) error

// Journal manages reversible action snapshots, 24h Undo expiry, and Dead-Man's Switch timers.
type Journal struct {
	mu             sync.Mutex
	dataDir        string
	snapshotsDir   string
	store          core.Store
	deadmanMinutes int
	configPath     string
	useSystemdRun  bool
	reverters      map[string]RevertFunc
	timers         map[string]*time.Timer
	nowFn          func() time.Time
}

// NewJournal creates a Journal saving snapshots under <dataDir>/snapshots/.
func NewJournal(dataDir string, store core.Store, deadmanMinutes int) *Journal {
	if deadmanMinutes <= 0 {
		deadmanMinutes = 5
	}
	snapDir := filepath.Join(dataDir, "snapshots")
	_ = os.MkdirAll(snapDir, 0o700)
	return &Journal{
		dataDir:        dataDir,
		snapshotsDir:   snapDir,
		store:          store,
		deadmanMinutes: deadmanMinutes,
		useSystemdRun:  true,
		reverters:      make(map[string]RevertFunc),
		timers:         make(map[string]*time.Timer),
		nowFn:          time.Now,
	}
}

// SetConfigPath sets the vigil config file path passed via --config to systemd-run dead-man undo timers.
func (j *Journal) SetConfigPath(path string) {
	j.mu.Lock()
	j.configPath = strings.TrimSpace(path)
	j.mu.Unlock()
}

// SetUseSystemdRun toggles attempting systemd-run for dead-man's switch timers (useful for tests).
func (j *Journal) SetUseSystemdRun(enabled bool) {
	j.mu.Lock()
	j.useSystemdRun = enabled
	j.mu.Unlock()
}

// SetNowFunc overrides the journal clock (for unit tests).
func (j *Journal) SetNowFunc(fn func() time.Time) {
	j.mu.Lock()
	j.nowFn = fn
	j.mu.Unlock()
}

// RegisterReverter registers a rollback handler for a given actionType.
func (j *Journal) RegisterReverter(actionType string, fn RevertFunc) {
	j.mu.Lock()
	j.reverters[strings.ToLower(strings.TrimSpace(actionType))] = fn
	j.mu.Unlock()
}

// SnapshotsDir returns the directory where rollback snapshot files are persisted.
func (j *Journal) SnapshotsDir() string {
	return j.snapshotsDir
}

// RecordAndArm saves a snapshot file under <dataDir>/snapshots/<id>.json, persists core.ActionRecord
// with a 24h Undo window, and arms a Dead-Man's Switch timer if isNetworkAction is true.
func (j *Journal) RecordAndArm(
	ctx context.Context,
	incidentID, nodeID, actionType, target string,
	params map[string]any,
	snapshot map[string]any,
	isNetworkAction bool,
) (*core.ActionRecord, error) {
	id := newActionID()
	now := j.nowFn().UTC()
	undoExp := now.Add(24 * time.Hour)

	paramsBytes, _ := json.Marshal(params)
	snapBytes, _ := json.Marshal(snapshot)
	if len(paramsBytes) == 0 {
		paramsBytes = []byte("{}")
	}
	if len(snapBytes) == 0 {
		snapBytes = []byte("{}")
	}

	snapPath := filepath.Join(j.snapshotsDir, id+".json")
	if err := os.MkdirAll(j.snapshotsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshots dir: %w", err)
	}
	if err := os.WriteFile(snapPath, snapBytes, 0o600); err != nil {
		return nil, fmt.Errorf("write snapshot %s: %w", snapPath, err)
	}

	rec := &core.ActionRecord{
		ID:            id,
		IncidentID:    incidentID,
		NodeID:        nodeID,
		ActionType:    actionType,
		Target:        target,
		ParamsJSON:    string(paramsBytes),
		SnapshotJSON:  string(snapBytes),
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: &undoExp,
		CreatedAt:     now,
	}

	if isNetworkAction {
		deadExp := now.Add(time.Duration(j.deadmanMinutes) * time.Minute)
		rec.DeadmanExpiresAt = &deadExp
	}

	if j.store != nil {
		if err := j.store.SaveAction(ctx, rec); err != nil {
			return nil, fmt.Errorf("persist action record: %w", err)
		}
	}

	if isNetworkAction {
		j.armDeadman(rec.ID, time.Duration(j.deadmanMinutes)*time.Minute)
	}

	return rec, nil
}

// armDeadman attempts systemd-run --on-active=<N>m when available and falls back to an in-process timer.
func (j *Journal) armDeadman(actionID string, wait time.Duration) {
	j.mu.Lock()
	useSysd := j.useSystemdRun
	mins := j.deadmanMinutes
	cfgPath := j.configPath
	j.mu.Unlock()

	if useSysd {
		if _, err := exec.LookPath("systemd-run"); err == nil {
			if exe, err := os.Executable(); err == nil {
				unitName := "vigil-deadman-" + actionID
				args := []string{
					"--unit=" + unitName,
					fmt.Sprintf("--on-active=%dm", mins),
					exe,
				}
				if cfgPath != "" {
					args = append(args, "--config", cfgPath)
				}
				args = append(args, "undo", actionID)
				cmd := exec.Command("systemd-run", args...)
				_ = cmd.Run() // best-effort; still keep in-process timer as reliable fallback
			}
		}
	}

	j.mu.Lock()
	if old, ok := j.timers[actionID]; ok {
		old.Stop()
	}
	j.timers[actionID] = time.AfterFunc(wait, func() {
		j.autoRevertIfUnconfirmed(actionID)
	})
	j.mu.Unlock()
}

func (j *Journal) autoRevertIfUnconfirmed(actionID string) {
	j.mu.Lock()
	delete(j.timers, actionID)
	j.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if j.store == nil {
		return
	}
	rec, err := j.store.GetAction(ctx, actionID)
	if err != nil || rec.Status != core.ActionStatusApplied {
		return
	}
	if err := j.runReverter(ctx, *rec); err != nil {
		_ = j.store.UpdateActionStatus(ctx, actionID, core.ActionStatusFailed)
		return
	}
	_ = j.store.UpdateActionStatus(ctx, actionID, core.ActionStatusAutoReverted)
}

// ConfirmAction disarms the Dead-Man's Switch timer and marks the action confirmed.
func (j *Journal) ConfirmAction(ctx context.Context, id string) error {
	if !isSafeActionID(id) {
		return fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}
	j.cancelTimer(id)
	j.cancelSystemdUnit(id)
	if j.store == nil {
		return nil
	}
	rec, err := j.store.GetAction(ctx, id)
	if err != nil {
		return err
	}
	if rec.Status == core.ActionStatusUndone || rec.Status == core.ActionStatusAutoReverted {
		return fmt.Errorf("%w: status is %s", ErrActionNotUndoable, rec.Status)
	}
	return j.store.UpdateActionStatus(ctx, id, core.ActionStatusConfirmed)
}

// UndoAction executes the registered rollback handler for action id (within UndoExpiresAt)
// and updates its status to core.ActionStatusUndone.
func (j *Journal) UndoAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	if !isSafeActionID(id) {
		return nil, fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}
	j.cancelTimer(id)
	j.cancelSystemdUnit(id)

	var rec *core.ActionRecord
	if j.store != nil {
		var err error
		rec, err = j.store.GetAction(ctx, id)
		if err != nil {
			return nil, err
		}
	} else {
		// Fallback to snapshot file if store is nil.
		snapPath := filepath.Join(j.snapshotsDir, id+".json")
		data, err := os.ReadFile(snapPath)
		if err != nil {
			return nil, core.ErrNotFound
		}
		rec = &core.ActionRecord{
			ID:           id,
			SnapshotJSON: string(data),
			Status:       core.ActionStatusApplied,
		}
	}

	if rec.Status == core.ActionStatusUndone || rec.Status == core.ActionStatusAutoReverted {
		return rec, fmt.Errorf("%w: already %s", ErrActionNotUndoable, rec.Status)
	}
	if rec.UndoExpiresAt != nil && j.nowFn().UTC().After(*rec.UndoExpiresAt) {
		return rec, fmt.Errorf("%w: undo window expired at %s", ErrActionNotUndoable, rec.UndoExpiresAt.Format(time.RFC3339))
	}

	if err := j.runReverter(ctx, *rec); err != nil {
		if j.store != nil {
			_ = j.store.UpdateActionStatus(ctx, id, core.ActionStatusFailed)
		}
		return rec, fmt.Errorf("undo %s failed: %w", id, err)
	}

	rec.Status = core.ActionStatusUndone
	if j.store != nil {
		if err := j.store.UpdateActionStatus(ctx, id, core.ActionStatusUndone); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

// RevertExpiredDeadman sweeps persisted expired dead-man actions (useful on startup recovery).
func (j *Journal) RevertExpiredDeadman(ctx context.Context) (int, error) {
	if j.store == nil {
		return 0, nil
	}
	expired, err := j.store.ListExpiredDeadmanActions(ctx, j.nowFn().UTC())
	if err != nil {
		return 0, err
	}
	reverted := 0
	for _, rec := range expired {
		if rec.Status != core.ActionStatusApplied {
			continue
		}
		if err := j.runReverter(ctx, rec); err != nil {
			_ = j.store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
			continue
		}
		_ = j.store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusAutoReverted)
		reverted++
	}
	return reverted, nil
}

// Close cancels all pending in-process Dead-Man's Switch timers.
func (j *Journal) Close() {
	j.mu.Lock()
	for id, t := range j.timers {
		t.Stop()
		delete(j.timers, id)
	}
	j.mu.Unlock()
}

func (j *Journal) runReverter(ctx context.Context, rec core.ActionRecord) error {
	j.mu.Lock()
	fn, ok := j.reverters[strings.ToLower(strings.TrimSpace(rec.ActionType))]
	j.mu.Unlock()
	if !ok {
		return fmt.Errorf("no reverter registered for action type %q", rec.ActionType)
	}
	return fn(ctx, rec)
}

func (j *Journal) cancelTimer(id string) {
	j.mu.Lock()
	if t, ok := j.timers[id]; ok {
		t.Stop()
		delete(j.timers, id)
	}
	j.mu.Unlock()
}

func (j *Journal) cancelSystemdUnit(id string) {
	j.mu.Lock()
	useSysd := j.useSystemdRun
	j.mu.Unlock()
	if !useSysd {
		return
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		unitName := "vigil-deadman-" + id + ".timer"
		_ = exec.Command("systemctl", "stop", unitName).Run()
	}
}

func isSafeActionID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return false
	}
	return filepath.Base(id) == id
}

func newActionID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "act-" + hex.EncodeToString(b[:])
}
