package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vigil/internal/core"
	"vigil/internal/store"
)

func TestNodeClientRechainsPreHandshakeEventsAndPersistsChainState(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	// Seed a Hub-mirrored applied action so we verify pre-handshake action_reverted actually lands on Hub.
	if err := st.SaveAction(ctx, &core.ActionRecord{
		ID:         "act-pre-hs-1",
		NodeID:     "persist-node",
		ActionType: "firewall_action",
		Target:     "203.0.113.88",
		Status:     core.ActionStatusApplied,
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveAction: %v", err)
	}

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("persist-node")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}

	dataDir := t.TempDir()
	keyDir := filepath.Join(dataDir, "keys")
	keyPath := filepath.Join(keyDir, "node.key")
	chainPath := filepath.Join(dataDir, "chain_state.json")
	_, nodePriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// Phase 1: Enroll, send 3 events, verify chain_state.json is persisted atomically with mode 0600.
	c1, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "persist-node",
		NodeName:          "persist-node",
		JoinToken:         tok,
		PrivateKey:        nodePriv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient c1: %v", err)
	}
	runCtx1, cancel1 := context.WithCancel(ctx)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = c1.Run(runCtx1)
	}()

	waitForCondition(t, 3*time.Second, func() bool { return c1.Connected() }, "c1 connected")

	var ev3 *core.SignedEvent
	for i := 1; i <= 3; i++ {
		ev, err := c1.EnqueueEvent(ctx, "signal", map[string]any{"n": i})
		if err != nil {
			t.Fatalf("EnqueueEvent %d: %v", i, err)
		}
		ev3 = ev
	}
	waitForCondition(t, 3*time.Second, func() bool { return c1.AckedSeq() == 3 }, "c1 acked seq 3")
	cancel1()
	<-done1

	fi, err := os.Stat(chainPath)
	if err != nil {
		t.Fatalf("expected persisted chain_state.json at %s: %v", chainPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("chain_state.json mode = %o, want 0600", fi.Mode().Perm())
	}
	rawState, err := os.ReadFile(chainPath)
	if err != nil {
		t.Fatalf("read chain_state.json: %v", err)
	}
	var savedState persistedChainState
	if err := json.Unmarshal(rawState, &savedState); err != nil {
		t.Fatalf("unmarshal chain_state.json: %v", err)
	}
	if savedState.LastSeq != 3 || savedState.LastHash != ev3.Hash {
		t.Fatalf("persisted chain_state = %+v, want seq=3 hash=%s", savedState, ev3.Hash)
	}

	// Phase 2: Restart WITH chain_state.json intact; emit pre-handshake event before Run() connects.
	c2, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "persist-node",
		NodeName:          "persist-node",
		PrivateKey:        nodePriv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient c2: %v", err)
	}
	if c2.AckedSeq() != 3 {
		t.Fatalf("restarted NodeClient AckedSeq() = %d, want 3 from chain_state.json", c2.AckedSeq())
	}
	ev4, err := c2.EnqueueEvent(ctx, "pre_connect_with_state", map[string]any{"phase": 2})
	if !errors.Is(err, ErrNotConnected) {
		t.Fatalf("expected ErrNotConnected before Run, got %v", err)
	}
	if ev4.Seq != 4 || ev4.PrevHash != ev3.Hash {
		t.Fatalf("pre-connect event with persisted state got seq=%d prev=%s, want seq=4 prev=%s", ev4.Seq, ev4.PrevHash, ev3.Hash)
	}

	runCtx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_ = c2.Run(runCtx2)
	}()
	waitForCondition(t, 3*time.Second, func() bool { return c2.AckedSeq() == 4 }, "c2 acked seq 4")
	cancel2()
	<-done2

	// Phase 3: Delete chain_state.json (simulating absent state on restart where c.lastSeq == 0).
	// Buffer startup action_reverted + early collector signal BEFORE Run() connects (Hub has LastSeq = 4).
	if err := os.Remove(chainPath); err != nil {
		t.Fatalf("remove chain_state.json: %v", err)
	}
	c3, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "persist-node",
		NodeName:          "persist-node",
		PrivateKey:        nodePriv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient c3: %v", err)
	}
	if err := c3.EmitActionReverted(ctx, "act-pre-hs-1", core.ActionStatusAutoReverted, "startup deadman"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("expected ErrNotConnected on pre-handshake EmitActionReverted, got %v", err)
	}
	if _, err := c3.EnqueueEvent(ctx, "early_signal", map[string]any{"msg": "boot"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("expected ErrNotConnected on pre-handshake EnqueueEvent, got %v", err)
	}

	runCtx3, cancel3 := context.WithCancel(ctx)
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		_ = c3.Run(runCtx3)
	}()
	waitForCondition(t, 3*time.Second, func() bool { return c3.AckedSeq() == 6 }, "c3 acked seq 6")
	cancel3()
	<-done3

	// Verify Hub received seq 5 (action_reverted) and seq 6 (early_signal) AND updated mirrored action!
	actAfter, err := st.GetAction(ctx, "act-pre-hs-1")
	if err != nil {
		t.Fatalf("GetAction: %v", err)
	}
	if actAfter.Status != core.ActionStatusAutoReverted {
		t.Fatalf("mirrored action status = %q, want %q (pre-handshake action_reverted was dropped!)", actAfter.Status, core.ActionStatusAutoReverted)
	}

	// Phase 4: Stale chain_state.json (last_seq=2) with MORE pre-handshake events (8) than Hub's LastSeq (6):
	// previously this triggered false LOG_TAMPERING; now all 8 must re-chain cleanly to seq 7..14.
	staleBytes, _ := json.Marshal(persistedChainState{NodeID: "persist-node", LastSeq: 2, LastHash: "stale-hash"})
	if err := os.WriteFile(chainPath, staleBytes, 0o600); err != nil {
		t.Fatalf("write stale chain_state.json: %v", err)
	}
	c4, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "persist-node",
		NodeName:          "persist-node",
		PrivateKey:        nodePriv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient c4: %v", err)
	}
	for i := 1; i <= 8; i++ {
		_, _ = c4.EnqueueEvent(ctx, "burst_pre_hs", map[string]any{"idx": i})
	}
	runCtx4, cancel4 := context.WithCancel(ctx)
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		_ = c4.Run(runCtx4)
	}()
	waitForCondition(t, 3*time.Second, func() bool { return c4.AckedSeq() == 14 }, "c4 acked seq 14")
	cancel4()
	<-done4

	// Verify continuous 1..14 hash chain on Hub with ZERO LOG_TAMPERING incidents.
	allEvs, err := st.ListSignedEvents(ctx, "persist-node", 0, 50)
	if err != nil {
		t.Fatalf("ListSignedEvents: %v", err)
	}
	if len(allEvs) != 14 {
		t.Fatalf("hub stored %d signed events, want 14", len(allEvs))
	}
	for i, ev := range allEvs {
		wantSeq := int64(i + 1)
		if ev.Seq != wantSeq {
			t.Fatalf("event[%d].Seq = %d, want %d", i, ev.Seq, wantSeq)
		}
		if i > 0 && ev.PrevHash != allEvs[i-1].Hash {
			t.Fatalf("broken hash chain at seq %d", ev.Seq)
		}
	}
	incs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "persist-node"})
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	for _, inc := range incs {
		if strings.Contains(inc.Title, "LOG_TAMPERING") {
			t.Fatalf("unexpected LOG_TAMPERING incident during re-chained restart: %+v", inc)
		}
	}
	nodeInfo, err := st.GetNode(ctx, "persist-node")
	if err != nil || nodeInfo.Status == core.NodeStatusTampered {
		t.Fatalf("expected healthy node status, got node=%+v err=%v", nodeInfo, err)
	}
}

type r5FailingIncidentStore struct {
	*store.MemoryStore
	failListIncidents error
}

func (s *r5FailingIncidentStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	if s.failListIncidents != nil {
		return nil, s.failListIncidents
	}
	return s.MemoryStore.ListIncidents(ctx, filter)
}

func (s *r5FailingIncidentStore) ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	if s.failListIncidents != nil {
		return nil, s.failListIncidents
	}
	return s.MemoryStore.ListActiveTamperIncidents(ctx, nodeID, fingerprints)
}

func TestStickyTamperLatchOfflineSpoofAndTLSFingerprint(t *testing.T) {
	ctx := context.Background()
	st := &r5FailingIncidentStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 80 * time.Millisecond,
		TLSFingerprint:   "SHA256:initialcafp",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// 1. Verify TLSFingerprint / SetTLSFingerprint API.
	if got := srv.TLSFingerprint(); got != "SHA256:initialcafp" {
		t.Fatalf("TLSFingerprint() = %q, want SHA256:initialcafp", got)
	}
	srv.SetTLSFingerprint("  SHA256:updatedcafp  ")
	if got := srv.TLSFingerprint(); got != "SHA256:updatedcafp" {
		t.Fatalf("TLSFingerprint() after SetTLSFingerprint = %q, want SHA256:updatedcafp", got)
	}

	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + "/ws"

	// 2. Enroll legitimate node, disconnect it (offline), then attack with mismatched key.
	//    Unauthenticated spoof MUST be rejected WITHOUT tainting the offline node!
	tok, err := srv.CreateJoinToken("edge-offline")
	if err != nil {
		t.Fatal(err)
	}
	_, legitPriv, _ := GenerateKeyPair()
	binSHA := strings.Repeat("a", 64)
	if err := doSingleHello(ctx, wsURL, "edge-offline", tok, legitPriv, binSHA); err != nil {
		t.Fatalf("enroll edge-offline: %v", err)
	}
	// Mark offline via heartbeat timeout.
	time.Sleep(110 * time.Millisecond)
	srv.CheckHeartbeats(ctx, time.Now().UTC())
	offlineNode, _ := st.GetNode(ctx, "edge-offline")
	if offlineNode.Status != core.NodeStatusOffline {
		t.Fatalf("expected edge-offline to be offline, got %q", offlineNode.Status)
	}

	// Unauthenticated internet caller connects with wrong key while node is offline.
	_, roguePriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "edge-offline", "", roguePriv, binSHA); err == nil || !strings.Contains(err.Error(), "node_identity_tampered") {
		t.Fatalf("expected spoof rejected with node_identity_tampered, got %v", err)
	}
	afterSpoof, _ := st.GetNode(ctx, "edge-offline")
	if afterSpoof.Status != core.NodeStatusOffline {
		t.Fatalf("unauthenticated spoof tainted offline node status to %q, want %q", afterSpoof.Status, core.NodeStatusOffline)
	}
	// Legitimate node must still reconnect cleanly to Online.
	if err := doSingleHello(ctx, wsURL, "edge-offline", "", legitPriv, binSHA); err != nil {
		t.Fatalf("legitimate reconnect after offline spoof failed: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		reconnected, err := st.GetNode(ctx, "edge-offline")
		return err == nil && reconnected.Status == core.NodeStatusOnline
	}, "legitimate node status promoted to online after HelloAck")

	// 3. Sticky tamper latch: CheckHeartbeats MUST NOT downgrade NodeStatusTampered -> NodeStatusOffline,
	//    and checkBinarySHA256 MUST fail closed even if node.Status is Offline when log_tampering is open or DB errors!
	tamperNode := core.NodeInfo{
		ID:            "tampered-sticky",
		Name:          "tampered-sticky",
		Status:        core.NodeStatusTampered,
		BinarySHA256:  binSHA,
		LastHeartbeat: time.Now().UTC().Add(-5 * time.Minute),
		UpdatedAt:     time.Now().UTC().Add(-5 * time.Minute),
	}
	_ = st.UpsertNode(ctx, &tamperNode)
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-sticky-1",
		NodeID:      tamperNode.ID,
		Source:      "hub",
		Title:       "CRITICAL: LOG_TAMPERING",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "log_tampering:" + tamperNode.ID,
	})
	srv.mu.Lock()
	srv.nodes[tamperNode.ID] = tamperNode
	srv.conns[tamperNode.ID] = &nodeSession{id: "fake-sess", nodeID: tamperNode.ID}
	srv.mu.Unlock()

	srv.CheckHeartbeats(ctx, time.Now().UTC())
	afterHB, _ := st.GetNode(ctx, tamperNode.ID)
	if afterHB.Status != core.NodeStatusTampered {
		t.Fatalf("CheckHeartbeats downgraded tampered node to %q, want sticky %q", afterHB.Status, core.NodeStatusTampered)
	}

	// Even if a node's status is somehow Offline while log_tampering is open, checkBinarySHA256 MUST
	// refuse Online and latch NodeStatusTampered.
	offlineWithTamper := tamperNode
	offlineWithTamper.Status = core.NodeStatusOffline
	srv.checkBinarySHA256(ctx, &offlineWithTamper, binSHA)
	if offlineWithTamper.Status != core.NodeStatusTampered {
		t.Fatalf("checkBinarySHA256 allowed Offline->%q despite open log_tampering incident, want %q", offlineWithTamper.Status, core.NodeStatusTampered)
	}

	// On DB error during ListIncidents, checkBinarySHA256 MUST fail closed for Offline nodes too!
	st.failListIncidents = errors.New("postgres unreachable")
	offlineOnDBErr := core.NodeInfo{
		ID:           "offline-db-err",
		Name:         "offline-db-err",
		Status:       core.NodeStatusOffline,
		BinarySHA256: binSHA,
	}
	srv.checkBinarySHA256(ctx, &offlineOnDBErr, binSHA)
	if offlineOnDBErr.Status == core.NodeStatusOnline {
		t.Fatalf("checkBinarySHA256 failed open on DB error: transitioned Offline -> Online")
	}
}
