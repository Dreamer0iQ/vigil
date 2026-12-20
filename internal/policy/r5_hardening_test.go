package policy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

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

func TestGuardDoesNotProtectAttackerSSHSessionOrUnverifiedWhoIP(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid, ppid int, comm, exeTarget string, realUID, effUID int, ptsLink, env string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(d, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", comm, ppid, realUID, effUID, effUID, effUID)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if ptsLink != "" {
			if err := os.Symlink(ptsLink, filepath.Join(d, "fd", "0")); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "tty"), []byte(strings.TrimPrefix(ptsLink, "/dev/")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if env != "" {
			if err := os.WriteFile(filepath.Join(d, "environ"), []byte(env), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Real OpenSSH tree 1: ATTACKER session.
	// Root `sshd: attacker [priv]` holds the real TCP socket to 198.51.100.99; even if
	// the attacker runs `exec env SSH_CONNECTION="127.0.0.1 1 1 1" /bin/bash` to spoof
	// their shell's environ, PolicyGuard MUST read the real peer IP from root sshd's socket fd.
	mkProc(5000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[50001]", filepath.Join(procDir, "5000", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(5001, 5000, "sshd", "/usr/sbin/sshd", 1000, 1000, "", "")
	mkProc(5002, 5001, "bash", "/bin/bash", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")
	mkProc(5003, 5002, "miner", "/tmp/miner", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=198.51.100.99 54321 10.0.0.1 22\x00")
	// Child that tries to spoof SSH_CONNECTION=127.0.0.1 in its own environ.
	mkProc(5004, 5002, "evil", "/tmp/evil", 1000, 1000, "/dev/pts/2", "SSH_CONNECTION=127.0.0.1 1111 10.0.0.1 22\x00")

	// Real OpenSSH tree 2: OWNER session (root sshd [priv] holds real TCP socket to 203.0.113.55).
	mkProc(6000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	if err := os.Symlink("socket:[60001]", filepath.Join(procDir, "6000", "fd", "3")); err != nil {
		t.Fatal(err)
	}
	mkProc(6001, 6000, "bash", "/bin/bash", 1000, 1000, "/dev/pts/0", "")
	mkProc(6002, 6001, "vim", "/usr/bin/vim", 1000, 1000, "/dev/pts/0", "")

	// Real OpenSSH tree 3: No TCP socket fd on root sshd (must fail closed when ownerFPs is set).
	mkProc(7000, 1, "sshd", "/usr/sbin/sshd", 0, 0, "", "")
	mkProc(7001, 7000, "bash", "/bin/bash", 1000, 1000, "/dev/pts/3", "SSH_CONNECTION=127.0.0.1 1 1 1\x00")

	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcpTable := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("198.51.100.99", 54321) + " 01 00000000:00000000 00:00000000 00000000     0        0 50001 1 0000000000000000\n" +
		"   1: " + encodeProcIPv4Port("10.0.0.1", 22) + " " + encodeProcIPv4Port("203.0.113.55", 51234) + " 01 00000000:00000000 00:00000000 00000000     0        0 60001 1 0000000000000000\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "tcp"), []byte(tcpTable), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Security.OwnerSSHFingerprints = []string{"SHA256:OwnerKeyFingerprintABC123"}
	g := NewGuard(cfg)
	g.SetProcRoot(procDir)
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })

	baseNow := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	curNow := baseNow
	g.SetNowFunc(func() time.Time { return curNow })

	// Simulated `who` output showing BOTH owner IP and attacker IP logged in concurrently.
	g.mu.Lock()
	g.whoOutputFn = func() (string, error) {
		return "owner    pts/0        2026-12-20 10:00 (203.0.113.55)\n" +
			"attacker pts/2        2026-12-20 10:05 (198.51.100.99)\n", nil
	}
	g.mu.Unlock()

	// Owner logs in with configured owner SSH key fingerprint.
	ownerLine := "Dec 20 10:00:01 vps sshd[6000]: Accepted publickey for owner from 203.0.113.55 port 51234 ssh2: ED25519 SHA256:OwnerKeyFingerprintABC123"
	if ip, matched, _ := g.ProcessSSHLogLine(ownerLine); !matched || ip != "203.0.113.55" {
		t.Fatalf("expected owner SSH key log line to match, got ip=%q matched=%v", ip, matched)
	}

	// 1. Unverified `who` attacker IP MUST NOT be auto-whitelisted when ownerFPs is configured.
	if g.IsOwnerIP("198.51.100.99") {
		t.Fatal("attacker IP from `who` was blindly whitelisted despite configured ownerFPs")
	}
	if err := g.CheckAction("block_ip", "198.51.100.99", nil); err != nil {
		t.Fatalf("expected banning active attacker SSH IP to be allowed, got: %v", err)
	}

	// 2. Owner IP confirmed via ownerKeyLoginIPs stays protected via defaultActiveSSHIPs even after 2h TTL expires.
	if !g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected owner IP to be protected")
	}
	curNow = baseNow.Add(3 * time.Hour)
	if !g.IsOwnerIP("203.0.113.55") {
		t.Fatal("expected active owner SSH IP (confirmed via ownerKeyLoginIPs) to remain protected while still in `who`")
	}
	if g.IsOwnerIP("198.51.100.99") {
		t.Fatal("expected unverified attacker IP in `who` to remain unwhitelisted")
	}

	// 3. Attacker SSH shell, miner child, and spoofed-SSH_CONNECTION child MUST NOT be protected.
	for _, tc := range []struct {
		pid  int
		desc string
	}{
		{5002, "attacker interactive bash shell"},
		{5003, "attacker miner child"},
		{5004, "attacker child with spoofed SSH_CONNECTION=127.0.0.1"},
		{7001, "sshd child lacking SSH_CONNECTION when ownerFPs is configured"},
	} {
		if g.IsInteractiveOwnerProcess(tc.pid) {
			t.Fatalf("IsInteractiveOwnerProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if g.IsProtectedProcess(tc.pid, "bash", false) {
			t.Fatalf("IsProtectedProcess(%d) = true for %s, want false", tc.pid, tc.desc)
		}
		if !g.CanAutoFreeze(tc.pid, "bash", false) {
			t.Fatalf("CanAutoFreeze(%d) = false for %s, want true", tc.pid, tc.desc)
		}
		if err := g.CheckAction("kill_process", strconv.Itoa(tc.pid), map[string]any{"pid": tc.pid}); err != nil {
			t.Fatalf("CheckAction(kill_process, %d) denied for %s: %v", tc.pid, tc.desc, err)
		}
	}

	// 4. Legitimate owner SSH shell & child MUST remain protected.
	for _, pid := range []int{6001, 6002} {
		if !g.IsInteractiveOwnerProcess(pid) {
			t.Fatalf("expected owner SSH process pid=%d to be protected", pid)
		}
		if g.CanAutoFreeze(pid, "", false) {
			t.Fatalf("expected CanAutoFreeze denied for owner SSH process pid=%d", pid)
		}
		if err := g.CheckAction("kill_process", strconv.Itoa(pid), map[string]any{"pid": pid}); !errors.Is(err, ErrAntiLockout) {
			t.Fatalf("expected kill_process denied with ErrAntiLockout for owner pid=%d, got %v", pid, err)
		}
	}

	// 5. Even with empty ownerFPs, a non-whitelisted attacker IP in SSH_CONNECTION MUST NOT be protected!
	gNoFP := NewGuard(config.DefaultConfig())
	gNoFP.SetProcRoot(procDir)
	gNoFP.SetActiveSSHIPsFunc(func() []string { return nil })
	gNoFP.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
	if gNoFP.IsInteractiveOwnerProcess(5002) {
		t.Fatal("expected attacker shell with non-whitelisted SSH_CONNECTION NOT to be protected even when ownerFPs is empty")
	}
	if !gNoFP.IsInteractiveOwnerProcess(7001) {
		t.Fatal("expected sshd child with no SSH_CONNECTION anywhere to remain protected when ownerFPs is empty")
	}
}
