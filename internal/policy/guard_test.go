package policy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestGuardIsProtectedProcessAntiSpoofing(t *testing.T) {
	procDir := t.TempDir()
	mkProc := func(pid int, comm, exeTarget string, realUID, effUID int) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\t%s\nPPid:\t1\nUid:\t%d\t%d\t%d\t%d\n", comm, realUID, effUID, effUID, effUID)
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if exeTarget != "" {
			if err := os.Symlink(exeTarget, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Legitimate protected system daemons:
	mkProc(1001, "sshd", "/usr/sbin/sshd", 0, 0)
	mkProc(1002, "systemd-resolve", "/usr/lib/systemd/systemd-resolved", 102, 102)
	mkProc(1003, "vigil-daemon", "/opt/vigil/bin/vigil", os.Getuid(), os.Getuid())

	// Spoofed / malicious processes that MUST NOT be protected:
	// 1. /tmp/sshd running as root
	mkProc(2001, "sshd", "/tmp/sshd", 0, 0)
	// 2. prctl(PR_SET_NAME, "systemd-worker") on /usr/bin/python3 running as root
	mkProc(2002, "systemd-worker", "/usr/bin/python3", 0, 0)
	// 3. prctl(PR_SET_NAME, "systemd-worker") on /tmp/malware running as root
	mkProc(2003, "systemd-worker", "/tmp/malware", 0, 0)
	// 4. Unlinked / deleted binary claiming /usr/sbin/sshd (deleted)
	mkProc(2004, "sshd", "/usr/sbin/sshd (deleted)", 0, 0)
	// 5. Regular non-system UID (1000) executing /usr/sbin/sshd
	mkProc(2005, "sshd", "/usr/sbin/sshd", 1000, 1000)
	// 6. Path traversal escaping trusted prefix
	mkProc(2006, "sshd", "/usr/sbin/../../tmp/sshd", 0, 0)
	// 7. Process with only spoofed status Name: sshd and no exe symlink
	mkProc(2007, "sshd", "", 0, 0)

	g := NewGuard(config.DefaultConfig())
	g.SetProcRoot(procDir)
	g.SetSelfExe("/opt/vigil/bin/vigil")

	// Legitimate processes MUST be protected (even if caller passes a different/empty name).
	if !g.IsProtectedProcess(1001, "", false) {
		t.Fatal("expected /usr/sbin/sshd (UID 0) to be protected")
	}
	if !g.IsProtectedProcess(1001, "miner", false) {
		t.Fatal("expected /usr/sbin/sshd (UID 0) to remain protected regardless of caller name")
	}
	if !g.IsProtectedProcess(1002, "", false) {
		t.Fatal("expected /usr/lib/systemd/systemd-resolved (system UID 102) to be protected")
	}
	if !g.IsProtectedProcess(1003, "", false) {
		t.Fatal("expected vigil own resolved exe path (os.Getuid) to be protected")
	}

	// Spoofed processes MUST NOT be protected (even if caller passes spoofed name).
	cases := []struct {
		pid  int
		name string
		desc string
	}{
		{2001, "sshd", "/tmp/sshd"},
		{2002, "systemd-worker", "prctl-spoofed comm=systemd-worker on /usr/bin/python3"},
		{2003, "systemd-worker", "prctl-spoofed comm=systemd-worker on /tmp/malware"},
		{2004, "sshd", "/usr/sbin/sshd (deleted)"},
		{2005, "sshd", "non-system UID 1000 running /usr/sbin/sshd"},
		{2006, "sshd", "path traversal /usr/sbin/../../tmp/sshd"},
		{2007, "sshd", "spoofed status Name: sshd without /proc/<pid>/exe"},
	}
	for _, tc := range cases {
		if g.IsProtectedProcess(tc.pid, tc.name, false) {
			t.Fatalf("expected %s (pid=%d) NOT to be protected", tc.desc, tc.pid)
		}
		if !g.CanAutoFreeze(tc.pid, tc.name, false) {
			t.Fatalf("expected CanAutoFreeze ALLOWED for %s (pid=%d)", tc.desc, tc.pid)
		}
	}
}

func TestGuardWireGuardExactSubnets(t *testing.T) {
	// Parse real *net.IPNet addresses as returned by net.Interface.Addrs().
	mustIPNet := func(cidr string) *net.IPNet {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: ipNet.Mask}
	}

	// wg0 has 10.99.0.1/24, fd99::1/64, plus overly broad /0, /4 IPv4, and /8 IPv6 routes that MUST be skipped.
	filtered := filterWireGuardAddrs([]net.Addr{
		mustIPNet("10.99.0.1/24"),
		mustIPNet("fd99::1/64"),
		mustIPNet("0.0.0.0/0"),
		mustIPNet("10.0.0.1/4"),
		mustIPNet("::/0"),
		mustIPNet("fd00::1/8"),
	})
	if len(filtered) != 2 {
		t.Fatalf("expected exactly 2 valid narrow WireGuard subnets, got %v", filtered)
	}

	g := NewGuard(config.DefaultConfig())
	g.SetActiveSSHIPsFunc(func() []string { return nil })
	g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return filtered })

	// Exact assigned WireGuard subnets MUST be whitelisted.
	for _, allowed := range []string{"10.99.0.1", "10.99.0.5", "10.99.0.254", "fd99::42"} {
		if !g.IsOwnerIP(allowed) {
			t.Fatalf("expected %s inside wg0 subnet to be whitelisted", allowed)
		}
	}

	// Other RFC1918 and ULA IPv6 ranges MUST NOT be whitelisted!
	for _, disallowed := range []string{"192.168.1.50", "172.17.0.5", "10.0.0.5", "10.99.1.5", "fd00::42", "fc00::1"} {
		if g.IsOwnerIP(disallowed) {
			t.Fatalf("expected %s outside wg0 subnet NOT to be whitelisted", disallowed)
		}
	}
}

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
