package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

type nodeScopedTrackingStore struct {
	*store.MemoryStore
	mu          sync.Mutex
	scopedCalls int
	lastNodeID  string
}

func (s *nodeScopedTrackingStore) ListExpiredDeadmanActionsForNode(ctx context.Context, nodeID string, now time.Time) ([]core.ActionRecord, error) {
	s.mu.Lock()
	s.scopedCalls++
	s.lastNodeID = nodeID
	s.mu.Unlock()

	all, err := s.MemoryStore.ListExpiredDeadmanActions(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []core.ActionRecord
	for _, rec := range all {
		if rec.NodeID == nodeID || rec.NodeID == "" {
			out = append(out, rec)
		}
	}
	return out, nil
}

func TestJournalHubScopedDeadmanAndOnReverted(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	expiredAt := now.Add(-1 * time.Minute)

	// Part 1: Plain MemoryStore (without ListExpiredDeadmanActionsForNode) MUST still skip remote nodes!
	st := store.NewMemoryStore()
	defer st.Close()

	for _, rec := range []*core.ActionRecord{
		{ID: "act-remote-1", NodeID: "node-remote-1", ActionType: "firewall_action", Target: "203.0.113.50", Status: core.ActionStatusApplied, DeadmanExpiresAt: &expiredAt, CreatedAt: now.Add(-10 * time.Minute)},
		{ID: "act-hub-1", NodeID: "hub-1", ActionType: "firewall_action", Target: "203.0.113.51", Status: core.ActionStatusApplied, DeadmanExpiresAt: &expiredAt, CreatedAt: now.Add(-10 * time.Minute)},
		{ID: "act-empty-1", NodeID: "", ActionType: "firewall_action", Target: "203.0.113.52", Status: core.ActionStatusApplied, DeadmanExpiresAt: &expiredAt, CreatedAt: now.Add(-10 * time.Minute)},
	} {
		if err := st.SaveAction(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	defer j.Close()

	var revertedIDs []string
	var callbackIDs []string
	var mu sync.Mutex
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		mu.Lock()
		revertedIDs = append(revertedIDs, rec.ID)
		mu.Unlock()
		return nil
	})
	j.SetOnReverted(func(rec core.ActionRecord) {
		// Verify callback runs OUTSIDE actionLocks by acquiring the action lock non-blockingly.
		actMu := j.getActionLock(rec.ID)
		if !actMu.TryLock() {
			t.Errorf("onReverted invoked while actionLock held for %s", rec.ID)
		} else {
			actMu.Unlock()
		}

		mu.Lock()
		callbackIDs = append(callbackIDs, rec.ID)
		mu.Unlock()
	})

	count, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman: %v", err)
	}
	if count != 2 {
		t.Fatalf("reverted count = %d, want 2 (hub-1 + empty NodeID)", count)
	}

	// Remote node's action MUST NOT have been reverted and MUST remain "applied".
	remoteRec, err := st.GetAction(ctx, "act-remote-1")
	if err != nil {
		t.Fatal(err)
	}
	if remoteRec.Status != core.ActionStatusApplied {
		t.Fatalf("remote action status = %q, want %q (Hub must NEVER revert remote nodes' actions)", remoteRec.Status, core.ActionStatusApplied)
	}
	for _, id := range revertedIDs {
		if id == "act-remote-1" {
			t.Fatal("Hub executed reverter for remote node action act-remote-1!")
		}
	}
	if len(callbackIDs) != 2 {
		t.Fatalf("expected onReverted called twice, got %v", callbackIDs)
	}

	// Part 2: Store implementing ListExpiredDeadmanActionsForNode uses scoped query fast-path.
	scopedSt := &nodeScopedTrackingStore{MemoryStore: store.NewMemoryStore()}
	defer scopedSt.Close()
	_ = scopedSt.SaveAction(ctx, &core.ActionRecord{
		ID: "act-scoped-remote", NodeID: "node-other", ActionType: "firewall_action", Target: "203.0.113.60",
		Status: core.ActionStatusApplied, DeadmanExpiresAt: &expiredAt, CreatedAt: now.Add(-10 * time.Minute),
	})
	_ = scopedSt.SaveAction(ctx, &core.ActionRecord{
		ID: "act-scoped-local", NodeID: "hub-2", ActionType: "firewall_action", Target: "203.0.113.61",
		Status: core.ActionStatusApplied, DeadmanExpiresAt: &expiredAt, CreatedAt: now.Add(-10 * time.Minute),
	})
	j2 := NewJournal(t.TempDir(), scopedSt, 5)
	j2.SetUseSystemdRun(false)
	j2.SetLocalNodeID("hub-2")
	defer j2.Close()
	j2.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error { return nil })

	n2, err := j2.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman(scoped): %v", err)
	}
	if n2 != 1 {
		t.Fatalf("scoped reverted count = %d, want 1", n2)
	}
	scopedSt.mu.Lock()
	calls, lastNode := scopedSt.scopedCalls, scopedSt.lastNodeID
	scopedSt.mu.Unlock()
	if calls != 1 || lastNode != "hub-2" {
		t.Fatalf("expected ListExpiredDeadmanActionsForNode called once for hub-2, got calls=%d node=%q", calls, lastNode)
	}

	// Part 3: In-process Dead-Man timer also invokes onReverted outside locks.
	j3 := NewJournal(t.TempDir(), nil, 1)
	j3.SetUseSystemdRun(false)
	j3.SetLocalNodeID("node-timer")
	j3.SetDeadmanDuration(30 * time.Millisecond)
	defer j3.Close()
	j3.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error { return nil })

	revertedCh := make(chan core.ActionRecord, 1)
	j3.SetOnReverted(func(rec core.ActionRecord) {
		actMu := j3.getActionLock(rec.ID)
		if !actMu.TryLock() {
			t.Errorf("timer onReverted invoked while actionLock held for %s", rec.ID)
		} else {
			actMu.Unlock()
		}
		revertedCh <- rec
	})
	rec3, err := j3.RecordAndArm(ctx, "inc-3", "node-timer", "firewall_action", "203.0.113.70", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-revertedCh:
		if got.ID != rec3.ID || got.Status != core.ActionStatusAutoReverted {
			t.Fatalf("unexpected timer onReverted rec: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-process dead-man timer onReverted callback")
	}
}

func TestJournalSnapshotUndoAndConfirm(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reverted := ""
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		reverted = rec.Target
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.42",
		map[string]any{"op": "block_ip", "ip": "203.0.113.42"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.42"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	if rec.DeadmanExpiresAt == nil || rec.UndoExpiresAt == nil {
		t.Fatalf("expected DeadmanExpiresAt and UndoExpiresAt to be set")
	}
	snapPath := filepath.Join(j.SnapshotsDir(), rec.ID+".json")
	if _, err := os.Stat(snapPath); err != nil {
		t.Fatalf("expected snapshot file at %s: %v", snapPath, err)
	}

	undone, err := j.UndoAction(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if undone.Status != core.ActionStatusUndone || reverted != "203.0.113.42" {
		t.Fatalf("unexpected undo result: status=%s reverted=%q", undone.Status, reverted)
	}

	// Double-undo fails cleanly.
	if _, err := j.UndoAction(ctx, rec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable on double undo, got %v", err)
	}

	// Confirm disarms dead-man timer.
	rec2, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.43",
		map[string]any{"op": "block_ip"}, map[string]any{"op": "block_ip"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.ConfirmAction(ctx, rec2.ID); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetAction(ctx, rec2.ID)
	if got.Status != core.ActionStatusConfirmed {
		t.Fatalf("expected confirmed status, got %s", got.Status)
	}

	// Path traversal ID must be rejected in UndoAction and ConfirmAction.
	if _, err := j.UndoAction(ctx, "../../etc/passwd"); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected traversal undo rejected, got %v", err)
	}
	if err := j.ConfirmAction(ctx, "../bad"); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected traversal confirm rejected, got %v", err)
	}
}

func TestJournalRemoteNodeStoreNilDeadmanAndUndo(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	// Simulate role: node where store == nil.
	j := NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	j.SetDeadmanDuration(35 * time.Millisecond)
	defer j.Close()

	revertedCh := make(chan core.ActionRecord, 4)
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revertedCh <- rec
		return nil
	})

	// 1. Unconfirmed network action MUST auto-revert via in-process dead-man timer even with store == nil!
	rec1, err := j.RecordAndArm(ctx, "inc-node-1", "edge-1", "firewall_action", "203.0.113.10",
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(1): %v", err)
	}
	// Verify disk file permissions are 0600 and full ActionRecord is persisted.
	filePath := filepath.Join(j.SnapshotsDir(), rec1.ID+".json")
	fi, err := os.Stat(filePath)
	if err != nil {
		t.Fatalf("stat action file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("journal file perm = %o, want 0600", perm)
	}

	select {
	case rev := <-revertedCh:
		if rev.ID != rec1.ID || rev.ActionType != "firewall_action" || rev.Target != "203.0.113.10" {
			t.Fatalf("unexpected auto-reverted record: %+v", rev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for store==nil Dead-Man auto-revert")
	}

	// Status on disk must now be auto_reverted, so UndoAction rejects double-revert.
	if _, err := j.UndoAction(ctx, rec1.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after auto-revert, got %v", err)
	}

	// 2. Confirmed action MUST update disk status and MUST NOT auto-revert!
	rec2, err := j.RecordAndArm(ctx, "inc-node-2", "edge-1", "firewall_action", "203.0.113.20",
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(2): %v", err)
	}
	if err := j.ConfirmAction(ctx, rec2.ID); err != nil {
		t.Fatalf("ConfirmAction(2): %v", err)
	}
	select {
	case rev := <-revertedCh:
		t.Fatalf("confirmed action %s was unexpectedly auto-reverted: %+v", rec2.ID, rev)
	case <-time.After(100 * time.Millisecond):
	}

	// 3. UndoAction round-trip from a brand-new Journal process (simulating `vigil undo <id>` on remote node).
	rec3, err := j.RecordAndArm(ctx, "inc-node-3", "edge-1", "firewall_action", "203.0.113.30",
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm(3): %v", err)
	}

	cliJournal := NewJournal(tmp, nil, 5)
	cliJournal.SetUseSystemdRun(false)
	defer cliJournal.Close()
	var cliReverted core.ActionRecord
	cliJournal.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		cliReverted = rec
		return nil
	})
	undone, err := cliJournal.UndoAction(ctx, rec3.ID)
	if err != nil {
		t.Fatalf("CLI UndoAction(store==nil): %v", err)
	}
	if undone.Status != core.ActionStatusUndone || cliReverted.ActionType != "firewall_action" || cliReverted.Target != "203.0.113.30" {
		t.Fatalf("unexpected CLI undo result: status=%s reverted=%+v", undone.Status, cliReverted)
	}
	if _, err := cliJournal.UndoAction(ctx, rec3.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected double undo rejected on disk journal, got %v", err)
	}

	// 4. Startup RevertExpiredDeadman sweeps expired disk-only actions when store == nil.
	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	j4 := NewJournal(t.TempDir(), nil, 5)
	j4.SetUseSystemdRun(false)
	j4.SetDeadmanDuration(5 * time.Minute)
	j4.SetNowFunc(func() time.Time { return baseNow })
	defer j4.Close()

	recExp, err := j4.RecordAndArm(ctx, "inc-exp", "edge-1", "firewall_action", "203.0.113.40",
		map[string]any{"op": "block_ip", "ip": "203.0.113.40"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.40"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}
	j4.Close() // simulate process crash before timer fired

	j4Restart := NewJournal(j4.dataDir, nil, 5)
	j4Restart.SetUseSystemdRun(false)
	j4Restart.SetNowFunc(func() time.Time { return baseNow.Add(10 * time.Minute) })
	defer j4Restart.Close()
	var sweepTarget string
	j4Restart.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		sweepTarget = rec.Target
		return nil
	})
	count, err := j4Restart.RevertExpiredDeadman(ctx)
	if err != nil || count != 1 || sweepTarget != "203.0.113.40" {
		t.Fatalf("RevertExpiredDeadman(store==nil) = (%d, %v, target=%q), want (1, nil, 203.0.113.40)", count, err, sweepTarget)
	}
	if _, err := j4Restart.UndoAction(ctx, recExp.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after startup sweep, got %v", err)
	}
}

func TestJournalConcurrentRevertSerialization(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	j := NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	j.SetDeadmanDuration(15 * time.Millisecond)
	defer j.Close()

	var revertCalls int64
	reverterEntered := make(chan struct{}, 4)
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		revertCalls++
		select {
		case reverterEntered <- struct{}{}:
		default:
		}
		time.Sleep(25 * time.Millisecond)
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-race", "edge-1", "firewall_action", "203.0.113.99",
		map[string]any{"op": "block_ip", "ip": "203.0.113.99"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.99"},
		true,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Wait until autoRevertIfUnconfirmed enters the slow reverter, then race UndoAction, ConfirmAction,
	// and RevertExpiredDeadman concurrently against it.
	select {
	case <-reverterEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auto-revert to start")
	}

	errCh := make(chan error, 4)
	go func() {
		_, uErr := j.UndoAction(ctx, rec.ID)
		errCh <- uErr
	}()
	go func() {
		errCh <- j.ConfirmAction(ctx, rec.ID)
	}()
	go func() {
		_, sErr := j.RevertExpiredDeadman(ctx)
		errCh <- sErr
	}()

	uErr := <-errCh
	cErr := <-errCh
	sErr := <-errCh
	_ = uErr
	_ = cErr
	_ = sErr

	// After all concurrent callers finish, reverter MUST have executed strictly once.
	if revertCalls != 1 {
		t.Fatalf("expected reverter to execute exactly once under concurrent race, got %d", revertCalls)
	}
	if _, err := j.UndoAction(ctx, rec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable after serialized revert, got %v", err)
	}
}

func TestJournalUndoOwnershipNonReversibleAndDeadmanRevertAction(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	defer j.Close()

	var revertCalls atomic.Int32
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		revertCalls.Add(1)
		time.Sleep(15 * time.Millisecond)
		return nil
	})

	// 1. Remote-node action MUST NOT be undone locally and status stays applied.
	remoteRec, err := j.RecordAndArm(ctx, "inc-rem", "edge-remote-2", "firewall_action", "203.0.113.10", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, remoteRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable for remote node action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, remoteRec.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("remote action status mutated to %q, want applied", got.Status)
	}

	// 2. Confirmed, failed, and non-reversible (patch_package/clean_cache/kill_process) actions
	//    MUST be rejected by UndoAction WITHOUT mutating their status to ActionStatusFailed.
	confRec, _ := j.RecordAndArm(ctx, "inc-c", "hub-1", "firewall_action", "203.0.113.11", nil, nil, true)
	if err := j.ConfirmAction(ctx, confRec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, confRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable undoing confirmed action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, confRec.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed action status = %q, want confirmed", got.Status)
	}
	// DeadmanRevertAction MUST NEVER revert a confirmed action!
	if _, err := j.DeadmanRevertAction(ctx, confRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected DeadmanRevertAction rejected for confirmed action, got %v", err)
	}
	if got, _ := st.GetAction(ctx, confRec.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed action status after DeadmanRevertAction = %q, want confirmed", got.Status)
	}

	failRec, _ := j.RecordAndArm(ctx, "inc-f", "hub-1", "firewall_action", "203.0.113.12", nil, nil, false)
	if err := j.MarkFailed(ctx, failRec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, failRec.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable undoing failed action, got %v", err)
	}

	for _, nrType := range []string{"patch_package", "clean_cache", "kill_process"} {
		nrRec, err := j.RecordAndArm(ctx, "inc-nr", "hub-1", nrType, "tgt", nil, map[string]any{"reversible": false}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := j.UndoAction(ctx, nrRec.ID); !errors.Is(err, ErrActionNotUndoable) {
			t.Fatalf("expected ErrActionNotUndoable for %s, got %v", nrType, err)
		}
		if got, _ := st.GetAction(ctx, nrRec.ID); got.Status != core.ActionStatusApplied {
			t.Fatalf("%s status corrupted to %q after UndoAction, want applied", nrType, got.Status)
		}
	}

	// 3. DeadmanRevertAction concurrent serialization: racing multiple callers executes reverter strictly once.
	dmRec, err := j.RecordAndArm(ctx, "inc-dm", "hub-1", "firewall_action", "203.0.113.13", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	revertCalls.Store(0)
	var cbCalls atomic.Int32
	j.SetOnReverted(func(_ core.ActionRecord) {
		cbCalls.Add(1)
	})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = j.DeadmanRevertAction(ctx, dmRec.ID)
		}()
	}
	wg.Wait()

	if revertCalls.Load() != 1 || cbCalls.Load() != 1 {
		t.Fatalf("expected DeadmanRevertAction reverter=1 cb=1, got reverter=%d cb=%d", revertCalls.Load(), cbCalls.Load())
	}
	if got, _ := st.GetAction(ctx, dmRec.ID); got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("deadman reverted status = %q, want %q", got.Status, core.ActionStatusAutoReverted)
	}
}

func TestJournalMarkFailedNeverOverwritesTerminalStatus(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		return nil
	})

	// 1. Confirmed action cannot be overwritten by MarkFailed.
	recConf, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.10", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.ConfirmAction(ctx, recConf.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recConf.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking confirmed action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recConf.ID); got.Status != core.ActionStatusConfirmed {
		t.Fatalf("confirmed status overwritten to %q", got.Status)
	}

	// 2. Undone action cannot be overwritten by MarkFailed.
	recUndo, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.11", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, recUndo.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recUndo.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking undone action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recUndo.ID); got.Status != core.ActionStatusUndone {
		t.Fatalf("undone status overwritten to %q", got.Status)
	}

	// 3. Auto-reverted action cannot be overwritten by MarkFailed.
	recAuto, err := j.RecordAndArm(ctx, "inc-3", "node-1", "firewall_action", "203.0.113.12", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.DeadmanRevertAction(ctx, recAuto.ID); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recAuto.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable marking auto_reverted action failed, got %v", err)
	}
	if got, _ := st.GetAction(ctx, recAuto.ID); got.Status != core.ActionStatusAutoReverted {
		t.Fatalf("auto_reverted status overwritten to %q", got.Status)
	}

	// 4. Applied action CAN still be marked failed cleanly.
	recApp, err := j.RecordAndArm(ctx, "inc-4", "node-1", "firewall_action", "203.0.113.13", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.MarkFailed(ctx, recApp.ID); err != nil {
		t.Fatalf("MarkFailed on applied action failed: %v", err)
	}
	if got, _ := st.GetAction(ctx, recApp.ID); got.Status != core.ActionStatusFailed {
		t.Fatalf("applied status after MarkFailed = %q, want failed", got.Status)
	}
}

func TestJournalReverterRetryAndRetryableFailedUndo(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetReverterRetryConfig(3, 5*time.Millisecond)
	defer j.Close()

	var attempts atomic.Int32
	var failUntil atomic.Int32
	var returnNonUndoable atomic.Bool

	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		n := attempts.Add(1)
		if returnNonUndoable.Load() {
			return fmt.Errorf("%w: permanent", ErrActionNotUndoable)
		}
		if n <= failUntil.Load() {
			return errors.New("Another app is currently holding the xtables lock")
		}
		return nil
	})

	// 1. UndoAction retries transient lock errors and succeeds on attempt 3.
	attempts.Store(0)
	failUntil.Store(2)
	rec1, err := j.RecordAndArm(ctx, "inc-1", "node-1", "firewall_action", "203.0.113.20", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	undone, err := j.UndoAction(ctx, rec1.ID)
	if err != nil {
		t.Fatalf("UndoAction should succeed on 3rd attempt, got err=%v", err)
	}
	if undone.Status != core.ActionStatusUndone || attempts.Load() != 3 {
		t.Fatalf("status=%q attempts=%d, want undone / 3", undone.Status, attempts.Load())
	}

	// 2. DeadmanRevertAction retries transient errors and succeeds on attempt 3.
	attempts.Store(0)
	failUntil.Store(2)
	rec2, err := j.RecordAndArm(ctx, "inc-2", "node-1", "firewall_action", "203.0.113.21", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	dmRev, err := j.DeadmanRevertAction(ctx, rec2.ID)
	if err != nil {
		t.Fatalf("DeadmanRevertAction should succeed on 3rd attempt, got err=%v", err)
	}
	if dmRev.Status != core.ActionStatusAutoReverted || attempts.Load() != 3 {
		t.Fatalf("status=%q attempts=%d, want auto_reverted / 3", dmRev.Status, attempts.Load())
	}

	// 3. When all 3 UndoAction attempts fail, action stays retryable (ActionStatusApplied)
	//    and a subsequent manual UndoAction retry succeeds once lock clears!
	attempts.Store(0)
	failUntil.Store(10)
	rec3, err := j.RecordAndArm(ctx, "inc-3", "node-1", "firewall_action", "203.0.113.22", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, rec3.ID); err == nil {
		t.Fatal("expected UndoAction failure after 3 transient lock errors")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
	if got, _ := st.GetAction(ctx, rec3.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("failed UndoAction locked out status as %q, want applied", got.Status)
	}
	// Now lock clears: manual retry must succeed!
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec3.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction retry failed: rec=%+v err=%v", retried, err)
	}

	// 4. When DeadmanRevertAction fails all 3 attempts, status stays applied and manual UndoAction succeeds!
	attempts.Store(0)
	failUntil.Store(10)
	rec4, err := j.RecordAndArm(ctx, "inc-4", "node-1", "firewall_action", "203.0.113.23", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.DeadmanRevertAction(ctx, rec4.ID); err == nil {
		t.Fatal("expected DeadmanRevertAction error when all 3 retries fail")
	}
	if got, _ := st.GetAction(ctx, rec4.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("failed DeadmanRevertAction status = %q, want applied", got.Status)
	}
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec4.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction after failed DeadmanRevertAction failed: rec=%+v err=%v", retried, err)
	}

	// 5. RevertExpiredDeadman failing all 3 retries marks failed+undo_attempted so sweep stops spinning,
	//    while manual UndoAction retry STILL succeeds (unlike execution MarkFailed which remains rejected).
	attempts.Store(0)
	failUntil.Store(10)
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	j.SetNowFunc(func() time.Time { return curNow })
	rec5, err := j.RecordAndArm(ctx, "inc-5", "node-1", "firewall_action", "203.0.113.24", nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	curNow = baseNow.Add(10 * time.Minute)
	if n, err := j.RevertExpiredDeadman(ctx); err != nil || n != 0 {
		t.Fatalf("RevertExpiredDeadman = (%d, %v), want (0, nil)", n, err)
	}
	if got, _ := st.GetAction(ctx, rec5.ID); got.Status != core.ActionStatusFailed {
		t.Fatalf("expected failed status after RevertExpiredDeadman exhausted retries, got %q", got.Status)
	}
	attempts.Store(0)
	failUntil.Store(0)
	if retried, err := j.UndoAction(ctx, rec5.ID); err != nil || retried.Status != core.ActionStatusUndone {
		t.Fatalf("manual UndoAction after RevertExpiredDeadman failure should succeed via undo_attempted, got rec=%+v err=%v", retried, err)
	}

	// 6. ErrActionNotUndoable from reverter is NEVER retried (strictly 1 attempt).
	attempts.Store(0)
	returnNonUndoable.Store(true)
	rec6, err := j.RecordAndArm(ctx, "inc-6", "node-1", "firewall_action", "203.0.113.25", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.UndoAction(ctx, rec6.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("ErrActionNotUndoable was retried (%d attempts, want 1)", attempts.Load())
	}
}

func TestJournalActionLockSymlinkNoFollowFailClosed(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	var reverted atomic.Int32
	j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		reverted.Add(1)
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-lock", "node-1", "firewall_action", "203.0.113.30", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	victim := filepath.Join(t.TempDir(), "victim-file")
	if err := os.WriteFile(victim, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(j.SnapshotsDir(), "."+rec.ID+".lock")
	if err := os.Symlink(victim, lockPath); err != nil {
		t.Fatal(err)
	}

	if _, err := j.UndoAction(ctx, rec.ID); err == nil {
		t.Fatal("expected UndoAction to fail closed on symlink lock file")
	}
	if err := j.ConfirmAction(ctx, rec.ID); err == nil {
		t.Fatal("expected ConfirmAction to fail closed on symlink lock file")
	}
	if err := j.MarkFailed(ctx, rec.ID); err == nil {
		t.Fatal("expected MarkFailed to fail closed on symlink lock file")
	}
	if _, err := j.DeadmanRevertAction(ctx, rec.ID); err == nil {
		t.Fatal("expected DeadmanRevertAction to fail closed on symlink lock file")
	}
	if reverted.Load() != 0 {
		t.Fatalf("reverter executed %d times despite symlink lock failure", reverted.Load())
	}
	if got, _ := st.GetAction(ctx, rec.ID); got.Status != core.ActionStatusApplied {
		t.Fatalf("action status mutated to %q despite lock failure", got.Status)
	}
}

func TestJournalRunReverterBoundedTimeout(t *testing.T) {
	ctx := context.Background() // Intentionally no deadline (matches daemon sweep ctx).
	st := store.NewMemoryStore()
	defer st.Close()

	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetReverterTimeout(80 * time.Millisecond)
	defer j.Close()

	j.RegisterReverter("hung_action", func(rctx context.Context, _ core.ActionRecord) error {
		if _, hasDeadline := rctx.Deadline(); !hasDeadline {
			return errors.New("expected bounded deadline on reverter ctx")
		}
		<-rctx.Done()
		return rctx.Err()
	})

	// 1. UndoAction must cancel a hung reverter within reverterTimeout and release actionLock.
	rec1, err := j.RecordAndArm(ctx, "inc-1", "node-1", "hung_action", "t1", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, undoErr := j.UndoAction(ctx, rec1.ID)
	if !errors.Is(undoErr, context.DeadlineExceeded) {
		t.Fatalf("UndoAction err = %v, want context.DeadlineExceeded", undoErr)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("UndoAction did not respect bounded reverter timeout")
	}
	if mu := j.getActionLock(rec1.ID); !mu.TryLock() {
		t.Fatal("actionLock still held after UndoAction reverter timeout")
	} else {
		mu.Unlock()
	}

	// 2. RevertExpiredDeadman must also bound hung reverters and continue cleanly.
	expiredAt := time.Now().UTC().Add(-1 * time.Minute)
	rec2 := &core.ActionRecord{
		ID:               "act-hung-dm",
		NodeID:           "node-1",
		ActionType:       "hung_action",
		Target:           "t2",
		Status:           core.ActionStatusApplied,
		DeadmanExpiresAt: &expiredAt,
		CreatedAt:        time.Now().UTC().Add(-10 * time.Minute),
	}
	if err := st.SaveAction(ctx, rec2); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	reverted, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman: %v", err)
	}
	if reverted != 0 {
		t.Fatalf("reverted = %d, want 0 for timed-out reverter", reverted)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("RevertExpiredDeadman did not bound hung reverter")
	}
	updated, err := st.GetAction(ctx, rec2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != core.ActionStatusFailed {
		t.Fatalf("timed-out deadman action status = %q, want %q", updated.Status, core.ActionStatusFailed)
	}
}

type outageInjectingStore struct {
	*store.MemoryStore
	mu      sync.RWMutex
	failErr error
}

func (s *outageInjectingStore) setFail(err error) {
	s.mu.Lock()
	s.failErr = err
	s.mu.Unlock()
}

func (s *outageInjectingStore) err() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.failErr
}

func (s *outageInjectingStore) GetAction(ctx context.Context, id string) (*core.ActionRecord, error) {
	if err := s.err(); err != nil {
		return nil, err
	}
	return s.MemoryStore.GetAction(ctx, id)
}

func (s *outageInjectingStore) ListExpiredDeadmanActions(ctx context.Context, now time.Time) ([]core.ActionRecord, error) {
	if err := s.err(); err != nil {
		return nil, err
	}
	return s.MemoryStore.ListExpiredDeadmanActions(ctx, now)
}

func (s *outageInjectingStore) ListExpiredDeadmanActionsForNode(ctx context.Context, nodeID string, now time.Time) ([]core.ActionRecord, error) {
	if err := s.err(); err != nil {
		return nil, err
	}
	return s.MemoryStore.ListExpiredDeadmanActionsForNode(ctx, nodeID, now)
}

func (s *outageInjectingStore) UpdateActionStatus(ctx context.Context, id, status string) error {
	if err := s.err(); err != nil {
		return err
	}
	return s.MemoryStore.UpdateActionStatus(ctx, id, status)
}

func TestJournalDeadmanAndUndoFallbackToDiskOnStoreError(t *testing.T) {
	ctx := context.Background()
	st := &outageInjectingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	var clockMu sync.Mutex

	j := NewJournal(t.TempDir(), st, 1)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	j.SetDeadmanDuration(1 * time.Hour) // prevent timer race; we trigger RevertExpiredDeadman explicitly
	j.SetNowFunc(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	defer j.Close()

	var revertedTargets []string
	var revMu sync.Mutex
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revMu.Lock()
		revertedTargets = append(revertedTargets, rec.Target)
		revMu.Unlock()
		return nil
	})

	var callbackIDs []string
	j.SetOnReverted(func(rec core.ActionRecord) {
		revMu.Lock()
		callbackIDs = append(callbackIDs, rec.ID)
		revMu.Unlock()
	})

	// Record actions while Postgres is healthy (persisted to both Store and 0600 disk snapshots).
	recLocalDeadman, err := j.RecordAndArm(ctx, "inc-1", "hub-1", "firewall_action", "203.0.113.10",
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.10"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm local deadman: %v", err)
	}
	recRemoteDeadman, err := j.RecordAndArm(ctx, "inc-2", "node-remote-2", "firewall_action", "203.0.113.20",
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.20"},
		true,
	)
	if err != nil {
		t.Fatalf("RecordAndArm remote deadman: %v", err)
	}
	recUndo, err := j.RecordAndArm(ctx, "inc-3", "hub-1", "firewall_action", "203.0.113.30",
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.30"},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm undo action: %v", err)
	}

	// Advance clock past dead-man expiry and simulate a live Postgres outage.
	clockMu.Lock()
	curNow = baseNow.Add(2 * time.Hour)
	clockMu.Unlock()
	st.setFail(errors.New("dial tcp 127.0.0.1:5432: connect: connection refused"))

	// 1. RevertExpiredDeadman MUST fall back to disk snapshots and revert only hub-1's expired action.
	reverted, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman during DB outage returned error: %v", err)
	}
	if reverted != 1 {
		t.Fatalf("RevertExpiredDeadman reverted = %d, want 1", reverted)
	}

	revMu.Lock()
	gotTargets := append([]string(nil), revertedTargets...)
	gotCallbacks := append([]string(nil), callbackIDs...)
	revMu.Unlock()
	if len(gotTargets) != 1 || gotTargets[0] != "203.0.113.10" {
		t.Fatalf("expected only local target 203.0.113.10 reverted, got %v", gotTargets)
	}
	if len(gotCallbacks) != 1 || gotCallbacks[0] != recLocalDeadman.ID {
		t.Fatalf("expected onReverted for %s, got %v", recLocalDeadman.ID, gotCallbacks)
	}

	// Verify disk snapshot statuses: local is auto_reverted, remote remains applied.
	localDisk, err := j.readActionFile(recLocalDeadman.ID)
	if err != nil || localDisk.Status != core.ActionStatusAutoReverted {
		t.Fatalf("local disk snapshot status = %v (err=%v), want %q", localDisk, err, core.ActionStatusAutoReverted)
	}
	remoteDisk, err := j.readActionFile(recRemoteDeadman.ID)
	if err != nil || remoteDisk.Status != core.ActionStatusApplied {
		t.Fatalf("remote disk snapshot status = %v (err=%v), want %q", remoteDisk, err, core.ActionStatusApplied)
	}

	// 2. UndoAction MUST also fall back to disk on DB outage and succeed cleanly.
	undone, err := j.UndoAction(ctx, recUndo.ID)
	if err != nil {
		t.Fatalf("UndoAction during DB outage failed: %v", err)
	}
	if undone.Status != core.ActionStatusUndone {
		t.Fatalf("undone status = %q, want %q", undone.Status, core.ActionStatusUndone)
	}
	undoDisk, err := j.readActionFile(recUndo.ID)
	if err != nil || undoDisk.Status != core.ActionStatusUndone {
		t.Fatalf("undo disk snapshot status = %v (err=%v), want %q", undoDisk, err, core.ActionStatusUndone)
	}

	// Second UndoAction during outage must reject double-revert using updated disk state.
	if _, err := j.UndoAction(ctx, recUndo.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("second UndoAction err = %v, want ErrActionNotUndoable", err)
	}
}

func TestJournalReconcilesDiskTerminalStateAfterDBRecoveryWithoutDoubleRevert(t *testing.T) {
	ctx := context.Background()
	st := &outageInjectingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	baseNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	var clockMu sync.Mutex

	j := NewJournal(t.TempDir(), st, 1)
	j.SetUseSystemdRun(false)
	j.SetLocalNodeID("hub-1")
	j.SetDeadmanDuration(1 * time.Hour)
	j.SetNowFunc(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	defer j.Close()

	var revMu sync.Mutex
	revertCounts := make(map[string]int)
	j.RegisterReverter("firewall_action", func(_ context.Context, rec core.ActionRecord) error {
		revMu.Lock()
		revertCounts[rec.ID]++
		n := revertCounts[rec.ID]
		revMu.Unlock()
		if n > 1 {
			// Simulate non-idempotent nft delete element / iptables -D failing on double-revert.
			return errors.New("nft delete element: No such file or directory")
		}
		return nil
	})

	// 1. Arm 3 Dead-Man actions while Postgres is UP (persisted to both DB and 0600 disk).
	recAuto, err := j.RecordAndArm(ctx, "inc-1", "hub-1", "firewall_action", "203.0.113.11",
		map[string]any{"op": "block_ip", "ip": "203.0.113.11"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.11"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recAuto: %v", err)
	}
	recUndo, err := j.RecordAndArm(ctx, "inc-2", "hub-1", "firewall_action", "203.0.113.12",
		map[string]any{"op": "block_ip", "ip": "203.0.113.12"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.12"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recUndo: %v", err)
	}
	recConfirm, err := j.RecordAndArm(ctx, "inc-3", "hub-1", "firewall_action", "203.0.113.13",
		map[string]any{"op": "block_ip", "ip": "203.0.113.13"},
		map[string]any{"op": "block_ip", "ip": "203.0.113.13"}, true)
	if err != nil {
		t.Fatalf("RecordAndArm recConfirm: %v", err)
	}

	// 2. Simulate live Postgres outage.
	st.setFail(errors.New("postgres connection refused"))

	// Operator confirms recConfirm and undoes recUndo during the outage (persisted to disk only).
	if err := j.ConfirmAction(ctx, recConfirm.ID); err != nil {
		t.Fatalf("ConfirmAction during outage: %v", err)
	}
	if _, err := j.UndoAction(ctx, recUndo.ID); err != nil {
		t.Fatalf("UndoAction during outage: %v", err)
	}

	// Clock advances past Dead-Man expiry while Postgres is STILL down -> recAuto auto-reverts via disk.
	clockMu.Lock()
	curNow = baseNow.Add(2 * time.Hour)
	clockMu.Unlock()
	revertedOutage, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman during outage: %v", err)
	}
	if revertedOutage != 1 {
		t.Fatalf("reverted during outage = %d, want 1 (only recAuto)", revertedOutage)
	}

	// 3. Postgres recovers — still holding stale status='applied' for all 3 actions!
	st.setFail(nil)
	for _, id := range []string{recAuto.ID, recUndo.ID, recConfirm.ID} {
		dbRec, err := st.GetAction(ctx, id)
		if err != nil || dbRec.Status != core.ActionStatusApplied {
			t.Fatalf("pre-reconcile DB status for %s = %v (err=%v), want stale applied", id, dbRec, err)
		}
	}

	// 4. Dead-Man sweep runs after DB recovery: MUST reconcile DB to disk terminal states
	//    and NEVER double-revert or overwrite statuses to failed!
	var onRevertedCalls atomic.Int64
	j.SetOnReverted(func(_ core.ActionRecord) {
		onRevertedCalls.Add(1)
	})
	revertedAfterRecovery, err := j.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("RevertExpiredDeadman after recovery: %v", err)
	}
	if revertedAfterRecovery != 0 {
		t.Fatalf("revertedAfterRecovery = %d, want 0 (no double-revert)", revertedAfterRecovery)
	}
	if onRevertedCalls.Load() != 0 {
		t.Fatalf("onReverted called %d times after recovery, want 0", onRevertedCalls.Load())
	}

	revMu.Lock()
	autoCount := revertCounts[recAuto.ID]
	undoCount := revertCounts[recUndo.ID]
	confirmCount := revertCounts[recConfirm.ID]
	revMu.Unlock()
	if autoCount != 1 || undoCount != 1 || confirmCount != 0 {
		t.Fatalf("reverter invocation counts = (auto=%d, undo=%d, confirm=%d), want (1, 1, 0)", autoCount, undoCount, confirmCount)
	}

	// Verify BOTH DB and disk now match the exact terminal statuses (none flipped to failed!).
	want := map[string]string{
		recAuto.ID:    core.ActionStatusAutoReverted,
		recUndo.ID:    core.ActionStatusUndone,
		recConfirm.ID: core.ActionStatusConfirmed,
	}
	for id, wantStatus := range want {
		dbRec, err := st.GetAction(ctx, id)
		if err != nil || dbRec.Status != wantStatus {
			t.Fatalf("post-reconcile DB status for %s = %+v (err=%v), want %q", id, dbRec, err, wantStatus)
		}
		diskRec, err := j.readActionFile(id)
		if err != nil || diskRec.Status != wantStatus {
			t.Fatalf("post-reconcile disk status for %s = %+v (err=%v), want %q", id, diskRec, err, wantStatus)
		}
	}
}

type saveFailingOutageStore struct {
	*outageInjectingStore
}

func (s *saveFailingOutageStore) SaveAction(ctx context.Context, act *core.ActionRecord) error {
	if err := s.err(); err != nil {
		return err
	}
	return s.MemoryStore.SaveAction(ctx, act)
}

func TestJournalRecordAndArmArmsDeadmanTimerDuringDBOutage(t *testing.T) {
	ctx := context.Background()

	// (a) When SaveAction fails during a DB outage, RecordAndArm MUST clean up the disk
	//     snapshot, return (nil, err), and NOT arm a phantom Dead-Man timer (because
	//     tools abort before executing OS actions when RecordAndArm returns an error).
	t.Run("save_failure_cleans_snapshot_and_does_not_arm_phantom_timer", func(t *testing.T) {
		st := &saveFailingOutageStore{
			outageInjectingStore: &outageInjectingStore{MemoryStore: store.NewMemoryStore()},
		}
		defer st.Close()
		st.setFail(errors.New("postgres connection refused"))

		dataDir := t.TempDir()
		j := NewJournal(dataDir, st, 1)
		j.SetUseSystemdRun(false)
		j.SetLocalNodeID("hub-1")
		j.SetDeadmanDuration(35 * time.Millisecond)
		defer j.Close()

		var revertedCount atomic.Int32
		j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
			revertedCount.Add(1)
			return nil
		})

		rec, err := j.RecordAndArm(
			ctx,
			"inc-outage-abort",
			"hub-1",
			"firewall_action",
			"203.0.113.55",
			map[string]any{"op": "block_ip", "ip": "203.0.113.55"},
			map[string]any{"op": "block_ip", "ip": "203.0.113.55"},
			true,
		)
		if err == nil {
			t.Fatal("expected SaveAction error during DB outage, got nil")
		}
		if rec != nil {
			t.Fatalf("expected nil ActionRecord when SaveAction fails, got %+v", rec)
		}

		// Snapshot file must have been removed so neither timers nor RevertExpiredDeadman see it.
		entries, readErr := os.ReadDir(filepath.Join(dataDir, "snapshots"))
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatalf("ReadDir snapshots: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected 0 orphan snapshot files after SaveAction failure, got %d", len(entries))
		}

		// Wait well past Dead-Man duration and also invoke RevertExpiredDeadman: zero phantom reverts.
		time.Sleep(100 * time.Millisecond)
		if n, rErr := j.RevertExpiredDeadman(ctx); rErr != nil || n != 0 {
			t.Fatalf("RevertExpiredDeadman = (%d, %v), want (0, nil)", n, rErr)
		}
		if n := revertedCount.Load(); n != 0 {
			t.Fatalf("phantom reverter invoked %d times after failed RecordAndArm, want 0", n)
		}
	})

	// (b) An action that SUCCEEDED in RecordAndArm before a DB outage MUST still revert
	//     cleanly from its 0600 disk snapshot when DB fails later.
	t.Run("armed_action_reverts_from_disk_snapshot_on_subsequent_db_outage", func(t *testing.T) {
		st := &saveFailingOutageStore{
			outageInjectingStore: &outageInjectingStore{MemoryStore: store.NewMemoryStore()},
		}
		defer st.Close()

		j := NewJournal(t.TempDir(), st, 1)
		j.SetUseSystemdRun(false)
		j.SetLocalNodeID("hub-1")
		j.SetDeadmanDuration(40 * time.Millisecond)
		defer j.Close()

		var revertedCount atomic.Int32
		revertedCh := make(chan core.ActionRecord, 1)
		j.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
			revertedCount.Add(1)
			return nil
		})
		j.SetOnReverted(func(rec core.ActionRecord) {
			select {
			case revertedCh <- rec:
			default:
			}
		})

		rec, err := j.RecordAndArm(
			ctx,
			"inc-outage-later",
			"hub-1",
			"firewall_action",
			"203.0.113.56",
			map[string]any{"op": "block_ip", "ip": "203.0.113.56"},
			map[string]any{"op": "block_ip", "ip": "203.0.113.56"},
			true,
		)
		if err != nil {
			t.Fatalf("RecordAndArm before outage: %v", err)
		}
		if rec == nil || rec.ID == "" {
			t.Fatalf("expected non-nil ActionRecord, got %+v", rec)
		}

		// Now simulate a Postgres outage AFTER the action was armed and applied.
		st.setFail(errors.New("postgres connection refused"))

		select {
		case got := <-revertedCh:
			if got.ID != rec.ID || got.Status != core.ActionStatusAutoReverted {
				t.Fatalf("unexpected auto-reverted record: %+v (want id=%s status=%s)", got, rec.ID, core.ActionStatusAutoReverted)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("in-process Dead-Man timer did not revert armed action from 0600 disk snapshot during DB outage")
		}

		if n := revertedCount.Load(); n != 1 {
			t.Fatalf("reverter invocation count = %d, want 1", n)
		}

		diskRec, err := j.readActionFile(rec.ID)
		if err != nil {
			t.Fatalf("readActionFile: %v", err)
		}
		if diskRec.Status != core.ActionStatusAutoReverted {
			t.Fatalf("disk snapshot status = %q, want %q", diskRec.Status, core.ActionStatusAutoReverted)
		}
	})
}

func TestJournalReversibilityAndConfirmHelpers(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	futureUndo := now.Add(23 * time.Hour)
	pastUndo := now.Add(-1 * time.Minute)
	futureDM := now.Add(4 * time.Minute)
	pastDM := now.Add(-5 * time.Second)

	for _, nr := range []string{"patch_package", "clean_cache", "kill_process", "vuln_quarantine", "node_repin", "cloud_snap_off"} {
		if !IsNonReversibleActionType(nr) {
			t.Fatalf("expected IsNonReversibleActionType(%q) = true", nr)
		}
		if CanUndoAction(core.ActionRecord{ActionType: nr, Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
			t.Fatalf("expected CanUndoAction=false for %q", nr)
		}
	}

	// Reversible, applied, unexpired -> CanUndoAction=true.
	if !CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=true for applied firewall_action with future UndoExpiresAt")
	}
	// Confirmed or expired -> CanUndoAction=false.
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusConfirmed, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=false for confirmed action")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &pastUndo}, now) {
		t.Fatal("expected CanUndoAction=false for expired undo window")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"reversible":false}`}, now) {
		t.Fatal("expected CanUndoAction=false when snapshot marks reversible=false")
	}
	// Failed with undo_attempted -> retryable.
	if !CanUndoAction(core.ActionRecord{ActionType: "firewall_action", Status: core.ActionStatusFailed, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"undo_attempted":true}`}, now) {
		t.Fatal("expected CanUndoAction=true for failed action with undo_attempted=true")
	}

	// CanConfirmAction checks applied + unexpired deadman_expires_at.
	if !CanConfirmAction(core.ActionRecord{Status: core.ActionStatusApplied, DeadmanExpiresAt: &futureDM}, now) {
		t.Fatal("expected CanConfirmAction=true for applied action with active deadman")
	}
	if CanConfirmAction(core.ActionRecord{Status: core.ActionStatusApplied, DeadmanExpiresAt: &pastDM}, now) {
		t.Fatal("expected CanConfirmAction=false for expired deadman")
	}
	if CanConfirmAction(core.ActionRecord{Status: core.ActionStatusConfirmed, DeadmanExpiresAt: &futureDM}, now) {
		t.Fatal("expected CanConfirmAction=false for confirmed action")
	}

	// v0.5.3: cloud_firewall_lock is 24h undoable when applied + UndoExpiresAt set, and
	// rejected when non_reversible/reversible=false is flagged in SnapshotJSON.
	if IsNonReversibleActionType("cloud_firewall_lock") {
		t.Fatal("cloud_firewall_lock must NOT be permanently non-reversible")
	}
	if !CanUndoAction(core.ActionRecord{ActionType: "cloud_firewall_lock", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo}, now) {
		t.Fatal("expected CanUndoAction=true for applied cloud_firewall_lock with valid UndoExpiresAt")
	}
	if CanUndoAction(core.ActionRecord{ActionType: "cloud_firewall_lock", Status: core.ActionStatusApplied, UndoExpiresAt: &futureUndo, SnapshotJSON: `{"non_reversible":true}`}, now) {
		t.Fatal("expected CanUndoAction=false when snapshot sets non_reversible=true")
	}

	// v0.5.3: IsKernelPackageName & Guard.CheckAction("patch_package", kernel...) fail closed.
	g := NewGuard(config.DefaultConfig())
	for _, kp := range []string{"linux", "kernel", "linux-image-6.8.0-generic", "linux-headers-generic", "kernel-core"} {
		if !IsKernelPackageName(kp) {
			t.Fatalf("expected IsKernelPackageName(%q) = true", kp)
		}
		err := g.CheckAction("patch_package", kp, map[string]any{"package": kp})
		if !errors.Is(err, ErrDangerousAction) {
			t.Fatalf("expected CheckAction(patch_package, %q) ErrDangerousAction, got %v", kp, err)
		}
	}
	if IsKernelPackageName("openssl") {
		t.Fatal("openssl must not be classified as kernel package")
	}
}

func TestJournalNonReversibleParityWithCoreDescriptors(t *testing.T) {
	descs := core.CanonicalActionDescriptors()
	if len(descs) == 0 {
		t.Fatal("expected non-empty core.CanonicalActionDescriptors()")
	}

	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	futureUndo := now.Add(23 * time.Hour)

	nrFromDescs := make(map[string]bool)
	for _, d := range descs {
		wantNR := !d.Reversible
		if got := IsNonReversibleActionType(d.Name); got != wantNR {
			t.Errorf("policy.IsNonReversibleActionType(%q) = %v, want %v (descriptor Reversible=%v)", d.Name, got, wantNR, d.Reversible)
		}
		if got := core.IsNonReversibleActionType(d.Name); got != wantNR {
			t.Errorf("core.IsNonReversibleActionType(%q) = %v, want %v", d.Name, got, wantNR)
		}
		rev, known := core.IsReversibleActionType(d.Name)
		if !known || rev != d.Reversible {
			t.Errorf("core.IsReversibleActionType(%q) = (%v, %v), want (%v, true)", d.Name, rev, known, d.Reversible)
		}
		rec := core.ActionRecord{
			ActionType:    d.Name,
			Status:        core.ActionStatusApplied,
			UndoExpiresAt: &futureUndo,
		}
		if gotUndo := CanUndoAction(rec, now); gotUndo != d.Reversible {
			t.Errorf("CanUndoAction(%q) = %v, want %v", d.Name, gotUndo, d.Reversible)
		}
		if wantNR {
			nrFromDescs[d.Name] = true
		}
	}

	nrList := core.NonReversibleActionTypes()
	if len(nrList) != len(nrFromDescs) {
		t.Fatalf("NonReversibleActionTypes() len = %d, want %d", len(nrList), len(nrFromDescs))
	}
	for _, name := range nrList {
		if !nrFromDescs[name] {
			t.Errorf("NonReversibleActionTypes() returned unexpected %q", name)
		}
		if !IsNonReversibleActionType(name) {
			t.Errorf("IsNonReversibleActionType(%q) = false, want true", name)
		}
	}

	// Custom / unknown action types retain existing journal compatibility (not marked non-reversible).
	for _, custom := range []string{"custom_undo", "hung_action", "custom_op"} {
		if IsNonReversibleActionType(custom) {
			t.Errorf("IsNonReversibleActionType(%q) = true, want false for unknown/custom type", custom)
		}
		if rev, known := core.IsReversibleActionType(custom); rev || known {
			t.Errorf("core.IsReversibleActionType(%q) = (%v, %v), want (false, false)", custom, rev, known)
		}
	}
}

func TestJournalRecordAndArmOmitsUndoExpiryWhenNonReversible(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	j := NewJournal(t.TempDir(), st, 5)
	j.SetUseSystemdRun(false)
	j.SetNowFunc(func() time.Time { return fixedNow })
	defer j.Close()

	// 1. systemd_action with op=restart & reversible=false MUST have UndoExpiresAt == nil.
	recSysdRestart, err := j.RecordAndArm(
		ctx, "inc-sysd-1", "node-1", "systemd_action", "nginx.service",
		map[string]any{"op": "restart", "unit": "nginx.service"},
		map[string]any{"op": "restart", "unit": "nginx.service", "reversible": false},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm systemd restart: %v", err)
	}
	if recSysdRestart.UndoExpiresAt != nil {
		t.Fatalf("expected UndoExpiresAt == nil for systemd_action restart, got %v", recSysdRestart.UndoExpiresAt)
	}
	if CanUndoAction(*recSysdRestart, fixedNow) {
		t.Fatal("expected CanUndoAction == false for systemd_action restart")
	}
	persisted, err := st.GetAction(ctx, recSysdRestart.ID)
	if err != nil {
		t.Fatalf("GetAction: %v", err)
	}
	if persisted.UndoExpiresAt != nil {
		t.Fatalf("persisted UndoExpiresAt = %v, want nil", persisted.UndoExpiresAt)
	}
	diskRec, err := j.readActionFile(recSysdRestart.ID)
	if err != nil {
		t.Fatalf("readActionFile: %v", err)
	}
	if diskRec.UndoExpiresAt != nil {
		t.Fatalf("disk UndoExpiresAt = %v, want nil", diskRec.UndoExpiresAt)
	}
	if _, err := j.UndoAction(ctx, recSysdRestart.ID); !errors.Is(err, ErrActionNotUndoable) {
		t.Fatalf("UndoAction(systemd restart) = %v, want ErrActionNotUndoable", err)
	}

	// 2. docker_action with non_reversible=true MUST have UndoExpiresAt == nil.
	recDockerRestart, err := j.RecordAndArm(
		ctx, "inc-doc-1", "node-1", "docker_action", "web",
		map[string]any{"op": "restart", "container": "web"},
		map[string]any{"op": "restart", "container": "web", "non_reversible": true},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm docker restart: %v", err)
	}
	if recDockerRestart.UndoExpiresAt != nil {
		t.Fatalf("expected UndoExpiresAt == nil for docker_action non_reversible=true, got %v", recDockerRestart.UndoExpiresAt)
	}

	// 3. Permanently non-reversible action types MUST also omit UndoExpiresAt even with empty snapshot.
	for _, nrType := range []string{"patch_package", "clean_cache", "kill_process", "systemd_restart", "docker_restart"} {
		recNR, err := j.RecordAndArm(ctx, "inc-nr", "node-1", nrType, "tgt", nil, nil, false)
		if err != nil {
			t.Fatalf("RecordAndArm(%s): %v", nrType, err)
		}
		if recNR.UndoExpiresAt != nil {
			t.Fatalf("expected UndoExpiresAt == nil for %s, got %v", nrType, recNR.UndoExpiresAt)
		}
	}

	// 4. Reversible systemd_action stop MUST retain the 24h UndoExpiresAt window.
	recSysdStop, err := j.RecordAndArm(
		ctx, "inc-sysd-2", "node-1", "systemd_action", "nginx.service",
		map[string]any{"op": "stop", "unit": "nginx.service"},
		map[string]any{"op": "stop", "unit": "nginx.service", "reversible": true},
		false,
	)
	if err != nil {
		t.Fatalf("RecordAndArm systemd stop: %v", err)
	}
	wantExp := fixedNow.Add(core.DefaultActionUndoTTL)
	if recSysdStop.UndoExpiresAt == nil || !recSysdStop.UndoExpiresAt.Equal(wantExp) {
		t.Fatalf("expected UndoExpiresAt = %v for reversible systemd stop, got %v", wantExp, recSysdStop.UndoExpiresAt)
	}
	if !CanUndoAction(*recSysdStop, fixedNow) {
		t.Fatal("expected CanUndoAction == true for reversible systemd stop")
	}
}

func TestBuildSystemdDeadmanCmdArgs(t *testing.T) {
	// Monolithic vigil omits --data-dir when dataDir is empty.
	mono := buildSystemdDeadmanCmdArgs("/usr/bin/vigil", "/etc/vigil/config.yaml", "", "act-123")
	wantMono := []string{"/usr/bin/vigil", "--config", "/etc/vigil/config.yaml", "deadman-revert", "act-123"}
	if len(mono) != len(wantMono) {
		t.Fatalf("monolithic args = %v, want %v", mono, wantMono)
	}
	for i := range wantMono {
		if mono[i] != wantMono[i] {
			t.Fatalf("monolithic args[%d] = %q, want %q (%v)", i, mono[i], wantMono[i], mono)
		}
	}

	// vigil-execd passes both --config and --data-dir so systemd-run reads execd's isolated journal.
	ex := buildSystemdDeadmanCmdArgs("/usr/bin/vigil-execd", "/etc/vigil/config.yaml", "/var/lib/vigil-execd", "act-456")
	wantEx := []string{"/usr/bin/vigil-execd", "--config", "/etc/vigil/config.yaml", "--data-dir", "/var/lib/vigil-execd", "deadman-revert", "act-456"}
	if len(ex) != len(wantEx) {
		t.Fatalf("execd args = %v, want %v", ex, wantEx)
	}
	for i := range wantEx {
		if ex[i] != wantEx[i] {
			t.Fatalf("execd args[%d] = %q, want %q (%v)", i, ex[i], wantEx[i], ex)
		}
	}

	// Trimmed empty optional flags are omitted cleanly.
	bare := buildSystemdDeadmanCmdArgs("/usr/bin/vigil-execd", "  ", " ", "act-789")
	wantBare := []string{"/usr/bin/vigil-execd", "deadman-revert", "act-789"}
	if len(bare) != len(wantBare) {
		t.Fatalf("bare args = %v, want %v", bare, wantBare)
	}
}
