package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
)

// ErrActionNotUndoable indicates an action cannot be undone (expired or already reverted).
var ErrActionNotUndoable = errors.New("policy: action cannot be undone")

// RevertFunc reverts a previously executed action using its persisted snapshot JSON.
type RevertFunc func(ctx context.Context, rec core.ActionRecord) error

// Journal manages reversible action snapshots, 24h Undo expiry, and Dead-Man's Switch timers.
type Journal struct {
	mu                  sync.Mutex
	diskMu              sync.Mutex
	actionLocks         [64]sync.Mutex
	dataDir             string
	snapshotsDir        string
	store               core.Store
	deadmanMinutes      int
	deadmanDuration     time.Duration
	reverterTimeout     time.Duration
	reverterMaxAttempts int
	reverterBaseBackoff time.Duration
	configPath          string
	deadmanDataDir      string
	useSystemdRun       bool
	localNodeID         string
	onReverted          func(core.ActionRecord)
	reverters           map[string]RevertFunc
	timers              map[string]*time.Timer
	nowFn               func() time.Time
}

const (
	systemdRunTimeout          = 10 * time.Second
	systemdCancelTimeout       = 5 * time.Second
	defaultReverterTimeout     = 30 * time.Second
	defaultReverterMaxAttempts = 3
	defaultReverterBaseBackoff = 300 * time.Millisecond
)

// NewJournal creates a Journal saving full action journal records under <dataDir>/snapshots/.
func NewJournal(dataDir string, store core.Store, deadmanMinutes int) *Journal {
	if deadmanMinutes <= 0 {
		deadmanMinutes = 5
	}
	snapDir := filepath.Join(dataDir, "snapshots")
	_ = os.MkdirAll(snapDir, 0o700)
	return &Journal{
		dataDir:             dataDir,
		snapshotsDir:        snapDir,
		store:               store,
		deadmanMinutes:      deadmanMinutes,
		deadmanDuration:     time.Duration(deadmanMinutes) * time.Minute,
		reverterTimeout:     defaultReverterTimeout,
		reverterMaxAttempts: defaultReverterMaxAttempts,
		reverterBaseBackoff: defaultReverterBaseBackoff,
		useSystemdRun:       true,
		reverters:           make(map[string]RevertFunc),
		timers:              make(map[string]*time.Timer),
		nowFn:               time.Now,
	}
}

// SetReverterRetryConfig overrides the maximum retry attempts and base backoff duration
// used when retrying transient reverter errors (primarily for unit tests).
func (j *Journal) SetReverterRetryConfig(maxAttempts int, baseBackoff time.Duration) {
	j.mu.Lock()
	if maxAttempts > 0 {
		j.reverterMaxAttempts = maxAttempts
	}
	if baseBackoff >= 0 {
		j.reverterBaseBackoff = baseBackoff
	}
	j.mu.Unlock()
}

// SetLocalNodeID scopes Dead-Man's Switch sweeps and auto-reverts to actions owned by nodeID
// (or actions with an empty NodeID). On a Hub this prevents executing remote nodes' reverters locally.
func (j *Journal) SetLocalNodeID(nodeID string) {
	j.mu.Lock()
	j.localNodeID = strings.TrimSpace(nodeID)
	j.mu.Unlock()
}

// SetOnReverted registers a callback invoked (outside internal locks) after a local action is
// auto-reverted by the Dead-Man's Switch.
func (j *Journal) SetOnReverted(fn func(core.ActionRecord)) {
	j.mu.Lock()
	j.onReverted = fn
	j.mu.Unlock()
}

// SetConfigPath sets the vigil config file path passed via --config to systemd-run dead-man undo timers.
func (j *Journal) SetConfigPath(path string) {
	j.mu.Lock()
	j.configPath = strings.TrimSpace(path)
	j.mu.Unlock()
}

// SetDeadmanDataDir sets an explicit --data-dir flag passed to systemd-run deadman-revert
// invocations (used by vigil-execd whose state lives under /var/lib/vigil-execd).
func (j *Journal) SetDeadmanDataDir(dir string) {
	j.mu.Lock()
	j.deadmanDataDir = strings.TrimSpace(dir)
	j.mu.Unlock()
}

// SetUseSystemdRun toggles attempting systemd-run for dead-man's switch timers (useful for tests).
func (j *Journal) SetUseSystemdRun(enabled bool) {
	j.mu.Lock()
	j.useSystemdRun = enabled
	j.mu.Unlock()
}

// SetDeadmanDuration overrides the in-process dead-man timer wait duration (primarily for unit tests).
func (j *Journal) SetDeadmanDuration(d time.Duration) {
	j.mu.Lock()
	if d > 0 {
		j.deadmanDuration = d
	}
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

// SnapshotsDir returns the directory where rollback journal JSON files are persisted.
func (j *Journal) SnapshotsDir() string {
	return j.snapshotsDir
}

// getActionLock returns a deterministic striped mutex for serializing state transitions
// and reverter execution on a single action ID.
// Lock ordering: actionLocks -> mu, actionLocks -> diskMu.
func (j *Journal) getActionLock(actionID string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(actionID))
	return &j.actionLocks[h.Sum32()%uint32(len(j.actionLocks))]
}

func (j *Journal) now() time.Time {
	j.mu.Lock()
	fn := j.nowFn
	j.mu.Unlock()
	return fn().UTC()
}

// RecordAndArm saves the full core.ActionRecord JSON (0600) under <dataDir>/snapshots/<id>.json,
// persists it to store if available with a 24h Undo window (omitted when the action type or
// snapshot marks it non-reversible), and arms a Dead-Man's Switch timer if isNetworkAction is true.
func (j *Journal) RecordAndArm(
	ctx context.Context,
	incidentID, nodeID, actionType, target string,
	params map[string]any,
	snapshot map[string]any,
	isNetworkAction bool,
) (*core.ActionRecord, error) {
	id := newActionID()
	now := j.now()

	paramsBytes, _ := json.Marshal(params)
	snapBytes, _ := json.Marshal(snapshot)
	if len(paramsBytes) == 0 {
		paramsBytes = []byte("{}")
	}
	if len(snapBytes) == 0 {
		snapBytes = []byte("{}")
	}
	snapJSON := string(snapBytes)

	var undoExp *time.Time
	if !IsNonReversibleActionType(actionType) && !isSnapshotMapNonReversible(snapshot) && !isSnapshotMarkedNonReversible(snapJSON) {
		exp := now.Add(core.DefaultActionUndoTTL)
		undoExp = &exp
	}

	j.mu.Lock()
	deadWait := j.deadmanDuration
	if deadWait <= 0 {
		deadWait = time.Duration(j.deadmanMinutes) * time.Minute
	}
	j.mu.Unlock()

	rec := &core.ActionRecord{
		ID:            id,
		IncidentID:    incidentID,
		NodeID:        nodeID,
		ActionType:    actionType,
		Target:        target,
		ParamsJSON:    string(paramsBytes),
		SnapshotJSON:  snapJSON,
		Status:        core.ActionStatusApplied,
		UndoExpiresAt: undoExp,
		CreatedAt:     now,
	}

	if isNetworkAction {
		deadExp := now.Add(deadWait)
		rec.DeadmanExpiresAt = &deadExp
	}

	if err := j.writeActionFile(rec); err != nil {
		return nil, fmt.Errorf("write action journal %s: %w", id, err)
	}

	if j.store != nil {
		if saveErr := j.store.SaveAction(ctx, rec); saveErr != nil {
			_ = os.Remove(j.actionFilePath(rec.ID))
			return nil, fmt.Errorf("persist action record: %w", saveErr)
		}
	}

	if isNetworkAction {
		j.armDeadman(rec.ID, deadWait)
	}

	return rec, nil
}

// buildSystemdDeadmanCmdArgs constructs the command and flags passed to systemd-run
// for deadman-revert timers. Monolithic vigil leaves dataDir empty, whereas
// vigil-execd passes its isolated state directory via --data-dir.
func buildSystemdDeadmanCmdArgs(exe, cfgPath, dataDir, actionID string) []string {
	cmdArgs := []string{exe}
	if strings.TrimSpace(cfgPath) != "" {
		cmdArgs = append(cmdArgs, "--config", strings.TrimSpace(cfgPath))
	}
	if strings.TrimSpace(dataDir) != "" {
		cmdArgs = append(cmdArgs, "--data-dir", strings.TrimSpace(dataDir))
	}
	return append(cmdArgs, "deadman-revert", actionID)
}

// armDeadman attempts systemd-run --on-active=<N>m when available and falls back to an in-process timer.
func (j *Journal) armDeadman(actionID string, wait time.Duration) {
	j.mu.Lock()
	useSysd := j.useSystemdRun
	mins := j.deadmanMinutes
	cfgPath := j.configPath
	dataDir := j.deadmanDataDir
	j.mu.Unlock()

	if useSysd {
		if _, err := execsafe.LookPath("systemd-run"); err == nil {
			if exe, err := os.Executable(); err == nil {
				unitName := "vigil-deadman-" + actionID
				prefixArgs := []string{
					"--unit=" + unitName,
					fmt.Sprintf("--on-active=%dm", mins),
				}
				cmdArgs := buildSystemdDeadmanCmdArgs(exe, cfgPath, dataDir, actionID)
				args := execsafe.WithEndOfOptions(prefixArgs, cmdArgs...)
				cmdCtx, cancel := context.WithTimeout(context.Background(), systemdRunTimeout)
				if cmd, err := execsafe.CommandContext(cmdCtx, []string{"systemd-run"}, "systemd-run", args...); err == nil {
					_ = cmd.Run() // best-effort; still keep in-process timer as reliable fallback
				}
				cancel()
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

func (j *Journal) isOwnedByLocalNode(actionNodeID, localNodeID string) bool {
	if localNodeID == "" || actionNodeID == "" {
		return true
	}
	return actionNodeID == localNodeID
}

func (j *Journal) lockActionFile(actionID string) (func(), error) {
	if !isSafeActionID(actionID) {
		return nil, fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}
	if strings.TrimSpace(j.snapshotsDir) == "" {
		return nil, fmt.Errorf("policy: snapshots directory not configured for action lock")
	}
	if err := os.MkdirAll(j.snapshotsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create snapshots dir for action lock: %w", err)
	}
	lockPath := filepath.Join(j.snapshotsDir, "."+actionID+".lock")
	unlock, err := lockFileExclusive(lockPath)
	if err != nil {
		return nil, fmt.Errorf("acquire action lock %s: %w", actionID, err)
	}
	return unlock, nil
}

// IsNonReversibleActionType reports whether actionType is permanently
// non-reversible (never eligible for 24h Undo), delegating to the canonical
// action descriptor catalog in internal/core.
func IsNonReversibleActionType(actionType string) bool {
	return core.IsNonReversibleActionType(actionType)
}

func isNonReversibleActionType(actionType string) bool {
	return IsNonReversibleActionType(actionType)
}

// CanUndoAction reports whether rec is eligible for manual 24h Undo at now:
// status must be "applied" (or "failed" with undo_attempted=true), undo window
// must not have expired, and action type/snapshot must be reversible.
func CanUndoAction(rec core.ActionRecord, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	status := strings.ToLower(strings.TrimSpace(rec.Status))
	switch status {
	case core.ActionStatusApplied:
	case core.ActionStatusFailed:
		if !isSnapshotUndoAttempted(rec.SnapshotJSON) {
			return false
		}
	default:
		return false
	}
	if rec.UndoExpiresAt == nil || !now.Before(*rec.UndoExpiresAt) {
		return false
	}
	if IsNonReversibleActionType(rec.ActionType) || isSnapshotMarkedNonReversible(rec.SnapshotJSON) {
		return false
	}
	return true
}

// CanConfirmAction reports whether rec has an active, un-expired Dead-Man's Switch
// window eligible for "Keep change" confirmation at now.
func CanConfirmAction(rec core.ActionRecord, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.ToLower(strings.TrimSpace(rec.Status)) != core.ActionStatusApplied {
		return false
	}
	return rec.DeadmanExpiresAt != nil && now.Before(*rec.DeadmanExpiresAt)
}

func isSnapshotMapNonReversible(snap map[string]any) bool {
	if snap == nil {
		return false
	}
	if rev, ok := snap["reversible"].(bool); ok && !rev {
		return true
	}
	if nr, ok := snap["non_reversible"].(bool); ok && nr {
		return true
	}
	return false
}

func isSnapshotMarkedNonReversible(snapshotJSON string) bool {
	return core.IsSnapshotMarkedNonReversible(snapshotJSON)
}

func isSnapshotUndoAttempted(snapshotJSON string) bool {
	if strings.TrimSpace(snapshotJSON) == "" {
		return false
	}
	var obj struct {
		UndoAttempted bool `json:"undo_attempted"`
	}
	if err := json.Unmarshal([]byte(snapshotJSON), &obj); err != nil {
		return false
	}
	return obj.UndoAttempted
}

func markSnapshotUndoAttempted(snapshotJSON string) string {
	var m map[string]any
	if strings.TrimSpace(snapshotJSON) != "" {
		_ = json.Unmarshal([]byte(snapshotJSON), &m)
	}
	if m == nil {
		m = make(map[string]any)
	}
	m["undo_attempted"] = true
	b, err := json.Marshal(m)
	if err != nil {
		return snapshotJSON
	}
	return string(b)
}

func (j *Journal) isActionUndoAttempted(rec *core.ActionRecord) bool {
	if rec == nil {
		return false
	}
	if isSnapshotUndoAttempted(rec.SnapshotJSON) {
		return true
	}
	if diskRec, err := j.readActionFile(rec.ID); err == nil && isSnapshotUndoAttempted(diskRec.SnapshotJSON) {
		return true
	}
	return false
}

func (j *Journal) hasReverter(actionType string) bool {
	j.mu.Lock()
	_, ok := j.reverters[strings.ToLower(strings.TrimSpace(actionType))]
	j.mu.Unlock()
	return ok
}

func (j *Journal) autoRevertIfUnconfirmed(actionID string) {
	var revertedRec core.ActionRecord
	var cb func(core.ActionRecord)
	didRevert := false

	actMu := j.getActionLock(actionID)
	actMu.Lock()
	unlockFile, lockErr := j.lockActionFile(actionID)
	if lockErr != nil {
		actMu.Unlock()
		return
	}

	j.mu.Lock()
	delete(j.timers, actionID)
	localNodeID := j.localNodeID
	cb = j.onReverted
	attempts := j.reverterMaxAttempts
	timeout := j.reverterTimeout
	j.mu.Unlock()

	if attempts <= 0 {
		attempts = defaultReverterMaxAttempts
	}
	if timeout <= 0 {
		timeout = defaultReverterTimeout
	}
	totalBudget := time.Duration(attempts)*timeout + 5*time.Second
	if totalBudget < 30*time.Second {
		totalBudget = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalBudget)
	defer cancel()

	rec, err := j.loadAction(ctx, actionID)
	if err == nil && rec.Status == core.ActionStatusApplied && j.isOwnedByLocalNode(rec.NodeID, localNodeID) &&
		!isNonReversibleActionType(rec.ActionType) && !isSnapshotMarkedNonReversible(rec.SnapshotJSON) {
		if rErr := j.runReverter(ctx, *rec); rErr != nil {
			if !errors.Is(rErr, ErrActionNotUndoable) {
				// Mark undo_attempted in disk snapshot so operator can still manually retry UndoAction
				// even after background Dead-Man sweep gives up on transient failures.
				rec.SnapshotJSON = markSnapshotUndoAttempted(rec.SnapshotJSON)
				_ = j.persistStatus(ctx, rec, core.ActionStatusFailed)
			}
		} else {
			_ = j.persistStatus(ctx, rec, core.ActionStatusAutoReverted)
			revertedRec = *rec
			didRevert = true
		}
	}
	unlockFile()
	actMu.Unlock()

	if didRevert && cb != nil {
		cb(revertedRec)
	}
}

// ConfirmAction disarms the Dead-Man's Switch timer and marks the action confirmed
// in both store (if configured) and the local disk journal.
func (j *Journal) ConfirmAction(ctx context.Context, id string) error {
	if !isSafeActionID(id) {
		return fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}
	// Cancel any external systemd timer outside striped actionLocks so slow systemctl never stalls locks.
	j.cancelSystemdUnit(id)

	actMu := j.getActionLock(id)
	actMu.Lock()
	defer actMu.Unlock()
	unlockFile, lockErr := j.lockActionFile(id)
	if lockErr != nil {
		return lockErr
	}
	defer unlockFile()

	j.cancelTimer(id)

	rec, err := j.loadAction(ctx, id)
	if err != nil {
		return err
	}
	if rec.Status == core.ActionStatusUndone || rec.Status == core.ActionStatusAutoReverted || rec.Status == core.ActionStatusFailed {
		return fmt.Errorf("%w: status is %s", ErrActionNotUndoable, rec.Status)
	}
	return j.persistStatus(ctx, rec, core.ActionStatusConfirmed)
}

// MarkFailed disarms any Dead-Man's Switch timer and records the action as failed
// in both store (if configured) and the local disk journal. It NEVER overwrites a
// terminal status (confirmed, undone, auto_reverted).
func (j *Journal) MarkFailed(ctx context.Context, id string) error {
	if !isSafeActionID(id) {
		return fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}

	actMu := j.getActionLock(id)
	actMu.Lock()
	unlockFile, lockErr := j.lockActionFile(id)
	if lockErr != nil {
		actMu.Unlock()
		return lockErr
	}

	rec, err := j.loadAction(ctx, id)
	if err != nil {
		unlockFile()
		actMu.Unlock()
		return err
	}
	switch rec.Status {
	case core.ActionStatusConfirmed, core.ActionStatusUndone, core.ActionStatusAutoReverted:
		unlockFile()
		actMu.Unlock()
		return fmt.Errorf("%w: cannot mark terminal status %s as failed", ErrActionNotUndoable, rec.Status)
	}

	j.cancelTimer(id)
	pErr := j.persistStatus(ctx, rec, core.ActionStatusFailed)
	unlockFile()
	actMu.Unlock()

	if pErr == nil {
		j.cancelSystemdUnit(id)
	}
	return pErr
}

// UndoAction executes the registered rollback handler for action id (within UndoExpiresAt)
// and updates its status to core.ActionStatusUndone in store (if configured) and on disk.
// It retries transient reverter errors and leaves the action retryable (status applied, or
// failed with undo_attempted) if rollback still fails so operators are never locked out of
// manual retries. It enforces localNodeID ownership and rejects confirmed, execution-failed,
// already-reverted, or non-reversible actions WITHOUT mutating their recorded status.
func (j *Journal) UndoAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	if !isSafeActionID(id) {
		return nil, fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}
	j.cancelSystemdUnit(id)

	actMu := j.getActionLock(id)
	actMu.Lock()
	defer actMu.Unlock()
	unlockFile, lockErr := j.lockActionFile(id)
	if lockErr != nil {
		return nil, lockErr
	}
	defer unlockFile()

	j.cancelTimer(id)

	j.mu.Lock()
	localNodeID := j.localNodeID
	j.mu.Unlock()

	rec, err := j.loadAction(ctx, id)
	if err != nil {
		return nil, err
	}

	if !j.isOwnedByLocalNode(rec.NodeID, localNodeID) {
		return rec, fmt.Errorf("%w: action %s belongs to remote node %q (local node is %q)", ErrActionNotUndoable, id, rec.NodeID, localNodeID)
	}
	switch rec.Status {
	case core.ActionStatusUndone, core.ActionStatusAutoReverted:
		return rec, fmt.Errorf("%w: already %s", ErrActionNotUndoable, rec.Status)
	case core.ActionStatusConfirmed:
		return rec, fmt.Errorf("%w: action already confirmed", ErrActionNotUndoable)
	case core.ActionStatusFailed:
		if !j.isActionUndoAttempted(rec) {
			return rec, fmt.Errorf("%w: cannot undo failed action", ErrActionNotUndoable)
		}
		// Prior automatic dead-man/revert attempt failed; allow explicit manual retry.
	case core.ActionStatusApplied:
		// proceed
	default:
		return rec, fmt.Errorf("%w: status is %s", ErrActionNotUndoable, rec.Status)
	}
	if rec.UndoExpiresAt != nil && j.now().After(*rec.UndoExpiresAt) {
		return rec, fmt.Errorf("%w: undo window expired at %s", ErrActionNotUndoable, rec.UndoExpiresAt.Format(time.RFC3339))
	}
	if isNonReversibleActionType(rec.ActionType) || isSnapshotMarkedNonReversible(rec.SnapshotJSON) {
		return rec, fmt.Errorf("%w: action type %q is not reversible", ErrActionNotUndoable, rec.ActionType)
	}
	if !j.hasReverter(rec.ActionType) {
		return rec, fmt.Errorf("%w: no reverter registered for action type %q", ErrActionNotUndoable, rec.ActionType)
	}

	if err := j.runReverter(ctx, *rec); err != nil {
		if errors.Is(err, ErrActionNotUndoable) {
			return rec, err
		}
		// Keep status retryable (remain ActionStatusApplied, or keep failed+undo_attempted)
		// so the operator can retry `vigil undo` after transient issues (e.g. xtables lock) clear.
		// If Dead-Man window has not expired yet on an applied action, re-arm the in-process timer.
		if rec.Status == core.ActionStatusApplied && rec.DeadmanExpiresAt != nil {
			if rem := rec.DeadmanExpiresAt.Sub(j.now()); rem > 0 {
				j.mu.Lock()
				if old, ok := j.timers[id]; ok {
					old.Stop()
				}
				j.timers[id] = time.AfterFunc(rem, func() {
					j.autoRevertIfUnconfirmed(id)
				})
				j.mu.Unlock()
			}
		}
		return rec, fmt.Errorf("undo %s failed: %w", id, err)
	}

	if err := j.persistStatus(ctx, rec, core.ActionStatusUndone); err != nil {
		return rec, err
	}
	return rec, nil
}

// DeadmanRevertAction performs a cross-process locked Dead-Man's Switch auto-revert for
// action id (invoked by systemd-run `vigil deadman-revert <id>`). It strictly requires
// status == core.ActionStatusApplied and localNodeID ownership so confirmed, undone, or
// failed actions are never reverted and concurrent timer/systemd-run invocations cannot race.
// Transient reverter errors are retried; if revert still fails, status remains ActionStatusApplied
// so a subsequent `vigil undo` or daemon recovery sweep can still revert the host.
func (j *Journal) DeadmanRevertAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	if !isSafeActionID(id) {
		return nil, fmt.Errorf("%w: invalid action id", ErrActionNotUndoable)
	}

	var revertedRec core.ActionRecord
	var cb func(core.ActionRecord)
	didRevert := false

	actMu := j.getActionLock(id)
	actMu.Lock()
	unlockFile, lockErr := j.lockActionFile(id)
	if lockErr != nil {
		actMu.Unlock()
		return nil, lockErr
	}

	j.cancelTimer(id)

	j.mu.Lock()
	localNodeID := j.localNodeID
	cb = j.onReverted
	j.mu.Unlock()

	rec, err := j.loadAction(ctx, id)
	if err != nil {
		unlockFile()
		actMu.Unlock()
		return nil, err
	}
	if !j.isOwnedByLocalNode(rec.NodeID, localNodeID) {
		unlockFile()
		actMu.Unlock()
		return rec, fmt.Errorf("%w: action %s belongs to remote node %q (local node is %q)", ErrActionNotUndoable, id, rec.NodeID, localNodeID)
	}
	if rec.Status != core.ActionStatusApplied {
		unlockFile()
		actMu.Unlock()
		return rec, fmt.Errorf("%w: deadman revert skipped because status is %s", ErrActionNotUndoable, rec.Status)
	}
	if isNonReversibleActionType(rec.ActionType) || isSnapshotMarkedNonReversible(rec.SnapshotJSON) || !j.hasReverter(rec.ActionType) {
		unlockFile()
		actMu.Unlock()
		return rec, fmt.Errorf("%w: action type %q is not reversible", ErrActionNotUndoable, rec.ActionType)
	}

	if rErr := j.runReverter(ctx, *rec); rErr != nil {
		// Leave status as ActionStatusApplied (do not permanently mark failed) so manual
		// `vigil undo` or daemon recovery sweep can still retry after transient failures.
		unlockFile()
		actMu.Unlock()
		return rec, fmt.Errorf("deadman revert %s failed: %w", id, rErr)
	}

	if pErr := j.persistStatus(ctx, rec, core.ActionStatusAutoReverted); pErr != nil {
		unlockFile()
		actMu.Unlock()
		return rec, pErr
	}
	revertedRec = *rec
	didRevert = true

	unlockFile()
	actMu.Unlock()

	if didRevert && cb != nil {
		cb(revertedRec)
	}
	return rec, nil
}

// RevertExpiredDeadman sweeps persisted expired dead-man actions owned by this node
// (useful on startup recovery and periodic sweeps).
// Works with both PostgreSQL/MemoryStore and disk-only remote nodes (store == nil).
func (j *Journal) RevertExpiredDeadman(ctx context.Context) (int, error) {
	now := j.now()
	j.mu.Lock()
	localNodeID := j.localNodeID
	onReverted := j.onReverted
	j.mu.Unlock()

	var expired []core.ActionRecord
	if j.store != nil {
		var err error
		if localNodeID != "" {
			expired, err = j.store.ListExpiredDeadmanActionsForNode(ctx, localNodeID, now)
		} else {
			expired, err = j.store.ListExpiredDeadmanActions(ctx, now)
		}
		if err != nil {
			// Fall back to local 0600 action snapshots on live DB outage so in-process
			// Dead-Man's Switch auto-revert still recovers the host.
			diskExpired, dErr := j.scanExpiredDiskActions(now)
			if dErr != nil {
				return 0, err
			}
			expired = diskExpired
		}
	} else {
		var err error
		expired, err = j.scanExpiredDiskActions(now)
		if err != nil {
			return 0, err
		}
	}

	reverted := 0
	for i := range expired {
		cand := expired[i]
		if !isSafeActionID(cand.ID) {
			continue
		}
		// Strictly skip remote nodes' mirrored actions on the Hub.
		if !j.isOwnedByLocalNode(cand.NodeID, localNodeID) {
			continue
		}

		// Cancel any external systemd timer outside actionLocks.
		j.cancelSystemdUnit(cand.ID)

		actMu := j.getActionLock(cand.ID)
		actMu.Lock()
		unlockFile, lockErr := j.lockActionFile(cand.ID)
		if lockErr != nil {
			actMu.Unlock()
			continue
		}
		j.cancelTimer(cand.ID)

		fresh, err := j.loadAction(ctx, cand.ID)
		if err != nil || fresh.Status != core.ActionStatusApplied {
			unlockFile()
			actMu.Unlock()
			continue
		}
		if !j.isOwnedByLocalNode(fresh.NodeID, localNodeID) {
			unlockFile()
			actMu.Unlock()
			continue
		}
		if fresh.DeadmanExpiresAt == nil || now.Before(*fresh.DeadmanExpiresAt) {
			unlockFile()
			actMu.Unlock()
			continue
		}
		if isNonReversibleActionType(fresh.ActionType) || isSnapshotMarkedNonReversible(fresh.SnapshotJSON) {
			unlockFile()
			actMu.Unlock()
			continue
		}
		if err := j.runReverter(ctx, *fresh); err != nil {
			if !errors.Is(err, ErrActionNotUndoable) {
				// Record undo_attempted so periodic sweeps stop spinning on broken reverters
				// while still allowing operators to manually retry UndoAction.
				fresh.SnapshotJSON = markSnapshotUndoAttempted(fresh.SnapshotJSON)
				_ = j.persistStatus(ctx, fresh, core.ActionStatusFailed)
			}
			unlockFile()
			actMu.Unlock()
			continue
		}
		_ = j.persistStatus(ctx, fresh, core.ActionStatusAutoReverted)
		revertedRec := *fresh
		unlockFile()
		actMu.Unlock()

		reverted++
		if onReverted != nil {
			onReverted(revertedRec)
		}
	}
	return reverted, nil
}

func (j *Journal) scanExpiredDiskActions(now time.Time) ([]core.ActionRecord, error) {
	entries, err := os.ReadDir(j.snapshotsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var expired []core.ActionRecord
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if !isSafeActionID(id) {
			continue
		}
		rec, err := j.readActionFile(id)
		if err != nil {
			continue
		}
		if rec.Status == core.ActionStatusApplied && rec.DeadmanExpiresAt != nil && !now.Before(*rec.DeadmanExpiresAt) {
			expired = append(expired, *rec)
		}
	}
	return expired, nil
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

func isTerminalActionStatus(status string) bool {
	switch status {
	case core.ActionStatusUndone, core.ActionStatusAutoReverted, core.ActionStatusConfirmed, core.ActionStatusFailed:
		return true
	default:
		return false
	}
}

func (j *Journal) loadAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	if j.store != nil {
		rec, err := j.store.GetAction(ctx, id)
		if err == nil {
			if rec.Status == core.ActionStatusApplied {
				if diskRec, dErr := j.readActionFile(id); dErr == nil && isTerminalActionStatus(diskRec.Status) {
					// Disk snapshot already reached a terminal state during a prior DB outage.
					// Reconcile DB status to match disk and return the terminal record so
					// RevertExpiredDeadman / UndoAction never double-revert.
					_ = j.store.UpdateActionStatus(ctx, id, diskRec.Status)
					rec.Status = diskRec.Status
				}
			}
			return rec, nil
		}
		// Fallback to local 0600 disk snapshot on ANY store error (including live Postgres
		// outages, not only core.ErrNotFound) so UndoAction and in-process Dead-Man timers
		// keep working even when the database drops mid-flight.
		if diskRec, dErr := j.readActionFile(id); dErr == nil {
			return diskRec, nil
		}
		return nil, err
	}
	return j.readActionFile(id)
}

func (j *Journal) persistStatus(ctx context.Context, rec *core.ActionRecord, status string) error {
	rec.Status = status
	diskErr := j.writeActionFile(rec)
	if j.store != nil {
		if err := j.store.UpdateActionStatus(ctx, rec.ID, status); err != nil {
			if diskErr == nil {
				// Disk snapshot was durably updated; tolerate transient DB outage so
				// UndoAction/ConfirmAction still succeed cleanly during a Postgres outage.
				return nil
			}
			return err
		}
		return nil
	}
	return diskErr
}

func (j *Journal) actionFilePath(id string) string {
	return filepath.Join(j.snapshotsDir, id+".json")
}

func (j *Journal) writeActionFile(rec *core.ActionRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	j.diskMu.Lock()
	defer j.diskMu.Unlock()

	if err := os.MkdirAll(j.snapshotsDir, 0o700); err != nil {
		return fmt.Errorf("create snapshots dir: %w", err)
	}
	tmp, err := os.CreateTemp(j.snapshotsDir, ".act-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, j.actionFilePath(rec.ID)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (j *Journal) readActionFile(id string) (*core.ActionRecord, error) {
	j.diskMu.Lock()
	data, err := os.ReadFile(j.actionFilePath(id))
	j.diskMu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, core.ErrNotFound
		}
		return nil, err
	}

	var rec core.ActionRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("decode action journal %s: %w", id, err)
	}
	// Backwards-compatibility fallback for legacy snapshot-only files lacking core.ActionRecord fields.
	if rec.ID == "" && rec.ActionType == "" && rec.SnapshotJSON == "" {
		rec.ID = id
		rec.SnapshotJSON = string(data)
		rec.Status = core.ActionStatusApplied
	}
	if rec.ID == "" {
		rec.ID = id
	}
	if rec.Status == "" {
		rec.Status = core.ActionStatusApplied
	}
	return &rec, nil
}

// SetReverterTimeout overrides the maximum execution duration of a reverter callback
// (defaults to 30s). Primarily used in tests.
func (j *Journal) SetReverterTimeout(d time.Duration) {
	j.mu.Lock()
	if d > 0 {
		j.reverterTimeout = d
	}
	j.mu.Unlock()
}

func (j *Journal) runReverter(ctx context.Context, rec core.ActionRecord) error {
	j.mu.Lock()
	fn, ok := j.reverters[strings.ToLower(strings.TrimSpace(rec.ActionType))]
	timeout := j.reverterTimeout
	maxAttempts := j.reverterMaxAttempts
	baseBackoff := j.reverterBaseBackoff
	j.mu.Unlock()
	if !ok {
		return fmt.Errorf("no reverter registered for action type %q", rec.ActionType)
	}
	if timeout <= 0 {
		timeout = defaultReverterTimeout
	}
	if maxAttempts <= 0 {
		maxAttempts = defaultReverterMaxAttempts
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			if ctx.Err() != nil {
				return lastErr
			}
			delay := baseBackoff * time.Duration(attempt)
			if delay > 0 {
				t := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					t.Stop()
					return lastErr
				case <-t.C:
				}
			}
		}
		rctx, cancel := context.WithTimeout(ctx, timeout)
		err := fn(rctx, rec)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if errors.Is(err, ErrActionNotUndoable) || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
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
	if _, err := execsafe.LookPath("systemctl"); err == nil {
		timerUnit := "vigil-deadman-" + id + ".timer"
		serviceUnit := "vigil-deadman-" + id + ".service"
		cmdCtx, cancel := context.WithTimeout(context.Background(), systemdCancelTimeout)
		args := execsafe.WithEndOfOptions([]string{"stop"}, timerUnit, serviceUnit)
		if cmd, err := execsafe.CommandContext(cmdCtx, []string{"systemctl"}, "systemctl", args...); err == nil {
			_ = cmd.Run()
		}
		cancel()
	}
}

var reSafeActionID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func isSafeActionID(id string) bool {
	return reSafeActionID.MatchString(id)
}

func newActionID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "act-" + hex.EncodeToString(b[:])
}
