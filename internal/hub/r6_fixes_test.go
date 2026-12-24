package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

type countingIncidentStore struct {
	*store.MemoryStore
	listIncidentsCalls atomic.Int64
	tamperQueryCalls   atomic.Int64
	mu                 sync.Mutex
	seenStatuses       []string
}

func (s *countingIncidentStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	s.listIncidentsCalls.Add(1)
	s.mu.Lock()
	s.seenStatuses = append(s.seenStatuses, filter.Status)
	s.mu.Unlock()
	return s.MemoryStore.ListIncidents(ctx, filter)
}

func (s *countingIncidentStore) ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	s.tamperQueryCalls.Add(1)
	return s.MemoryStore.ListActiveTamperIncidents(ctx, nodeID, fingerprints)
}

type stubToolRegistry struct{}

func (stubToolRegistry) Register(core.Tool)                 {}
func (stubToolRegistry) Get(string) (core.Tool, bool)       { return nil, false }
func (stubToolRegistry) List(core.ToolMode) []core.ToolSpec { return nil }
func (stubToolRegistry) ListAll() []core.ToolSpec           { return nil }
func (stubToolRegistry) Execute(_ context.Context, call core.ToolCall, _ bool) core.ToolResult {
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
}

func TestHandshakeMsgHelloAckPrecedesDispatchedCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:          st,
		Bus:            bus.New(),
		CommandTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// Stress 12 rapid enrollments while a concurrent dispatcher spams DispatchCommand
	// immediately upon seeing either NodeStatusOnline or blindly racing handshake.
	for i := 0; i < 12; i++ {
		nodeID := fmt.Sprintf("race-node-%d", i)
		tok, err := srv.CreateJoinToken(nodeID)
		if err != nil {
			t.Fatalf("CreateJoinToken(%s): %v", nodeID, err)
		}
		_, priv, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}

		c, err := NewNodeClient(ClientConfig{
			HubURL:            wsURL,
			NodeID:            nodeID,
			NodeName:          nodeID,
			JoinToken:         tok,
			PrivateKey:        priv,
			AllowInsecureWS:   true,
			BinarySHA256:      strings.Repeat("a", 64),
			Tools:             stubToolRegistry{},
			HeartbeatInterval: 2 * time.Second,
			InitialBackoff:    10 * time.Millisecond,
			MaxBackoff:        50 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewNodeClient(%s): %v", nodeID, err)
		}

		cCtx, cCancel := context.WithCancel(ctx)
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- c.runOnce(cCtx)
		}()

		// Concurrently hammer DispatchCommand until one succeeds: it MUST either return
		// ErrNodeNotConnected (before HelloAck is on wire) or succeed cleanly (never
		// causing "expected hello_ack, got \"command\"" on the client!).
		var resp *core.CommandResponse
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			r, dErr := srv.DispatchCommand(ctx, nodeID, core.CommandRequest{
				Action:     "ping",
				TimeoutSec: 5,
			})
			if dErr == nil {
				resp = r
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if resp == nil || !resp.OK {
			cCancel()
			t.Fatalf("node %s: DispatchCommand never succeeded cleanly (resp=%+v)", nodeID, resp)
		}

		cCancel()
		runErr := <-runErrCh
		if runErr != nil && strings.Contains(runErr.Error(), "expected hello_ack") {
			t.Fatalf("handshake race reproduced on %s: %v", nodeID, runErr)
		}
	}
}

func TestBinaryTamperedNodeQuarantinedAndUnauthSpoofWarnOnly(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	notif := &mockNotifier{}

	srv, err := NewServer(ServerConfig{
		Store:    st,
		Bus:      bus.New(),
		Notifier: notif,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	shaGood := strings.Repeat("1", 64)
	shaBad := strings.Repeat("9", 64)
	tok, err := srv.CreateJoinToken("q-node")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "q-node", tok, priv, shaGood); err != nil {
		t.Fatalf("initial enroll failed: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["q-node"]
		srv.mu.RUnlock()
		return !ok
	}, "initial session closed")

	// 1. Unauthenticated spoof attempt must emit SeverityWarn + ActionNone (NOT Critical/ActionCloudKill).
	_, roguePriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "q-node", "", roguePriv, shaGood); err == nil || !strings.Contains(err.Error(), "node_identity_tampered") {
		t.Fatalf("expected node_identity_tampered error on spoof, got %v", err)
	}
	spoofInc, err := st.GetIncidentByFingerprint(ctx, "q-node", "node_identity_spoof:q-node")
	if err != nil || spoofInc == nil {
		t.Fatalf("expected NODE_IDENTITY_SPOOF_ATTEMPT incident, got inc=%v err=%v", spoofInc, err)
	}
	if spoofInc.Severity != core.SeverityWarn {
		t.Fatalf("spoof incident Severity = %q, want %q", spoofInc.Severity, core.SeverityWarn)
	}
	if spoofInc.RecommendedAction != core.ActionNone {
		t.Fatalf("spoof incident RecommendedAction = %q, want %q", spoofInc.RecommendedAction, core.ActionNone)
	}

	// 2. Binary-tampered reconnect must send MsgError{Code: "binary_tampered"}, refuse/close session,
	//    keep node out of s.conns, and latch NodeStatusTampered.
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	var chEnv Envelope
	if err := wsjson.Read(ctx, conn, &chEnv); err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	var ch ChallengePayload
	_ = json.Unmarshal(chEnv.Payload, &ch)

	hello := HelloPayload{
		NodeID:       "q-node",
		NodeName:     "q-node",
		PubKey:       EncodePublicKey(pub),
		Nonce:        ch.Nonce,
		BinarySHA256: shaBad,
	}
	helloEnv, _ := marshalEnvelope(MsgHello, "", "q-node", hello, SignBytes(priv, canonicalHelloBytes(hello)))
	if err := wsjson.Write(ctx, conn, helloEnv); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	var respEnv Envelope
	if err := wsjson.Read(ctx, conn, &respEnv); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if respEnv.Type != MsgError {
		t.Fatalf("expected MsgError for tampered binary, got %q", respEnv.Type)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(respEnv.Payload, &ep)
	if ep.Code != "binary_tampered" {
		t.Fatalf("error code = %q, want binary_tampered", ep.Code)
	}

	// Subsequent read MUST fail because the hub closed the quarantined session.
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	var extra Envelope
	closeErr := wsjson.Read(readCtx, conn, &extra)
	readCancel()
	if closeErr == nil {
		t.Fatalf("expected quarantined session to be closed, but received extra frame: %+v", extra)
	}

	srv.mu.RLock()
	_, admitted := srv.conns["q-node"]
	srv.mu.RUnlock()
	if admitted {
		t.Fatal("binary-tampered node must NOT be admitted into s.conns")
	}
	n, err := st.GetNode(ctx, "q-node")
	if err != nil || n.Status != core.NodeStatusTampered {
		t.Fatalf("expected NodeStatusTampered, got node=%+v err=%v", n, err)
	}
}

func TestCheckBinarySHA256SingleQueryAndNonBlockingServerClose(t *testing.T) {
	ctx := context.Background()
	st := &countingIncidentStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. checkBinarySHA256 must use targeted ListActiveTamperIncidents (never unbounded ListIncidents scans).
	sha := strings.Repeat("e", 64)
	node := core.NodeInfo{
		ID:           "single-query-node",
		Name:         "single-query-node",
		Status:       core.NodeStatusOffline,
		BinarySHA256: sha,
	}
	st.listIncidentsCalls.Store(0)
	st.tamperQueryCalls.Store(0)
	st.mu.Lock()
	st.seenStatuses = nil
	st.mu.Unlock()
	mismatch, _, _ := srv.checkBinarySHA256(ctx, &node, sha)
	if mismatch || node.Status != core.NodeStatusOnline {
		t.Fatalf("unexpected checkBinarySHA256 result: mismatch=%v status=%q", mismatch, node.Status)
	}
	if calls := st.tamperQueryCalls.Load(); calls != 1 {
		t.Fatalf("checkBinarySHA256 ran %d ListActiveTamperIncidents queries, want 1", calls)
	}
	if calls := st.listIncidentsCalls.Load(); calls != 0 {
		t.Fatalf("checkBinarySHA256 ran %d unbounded ListIncidents queries, want 0", calls)
	}

	// 2. Server.Close must be non-blocking via CloseNow even when a pre-auth WS client stalls mid-handshake.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	stalledConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial stalled pre-auth client: %v", err)
	}
	defer stalledConn.CloseNow()

	// Wait until handleWS has accepted and registered stalledConn in activeConns.
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		n := len(srv.activeConns)
		srv.mu.RUnlock()
		return n > 0
	}, "pre-auth conn registered in activeConns")

	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("srv.Close blocked for %v on stalled pre-auth WS handshake", elapsed)
	}
}

func TestNodeClientCoalescedChainStatePersistence(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("burst-node")
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	keyDir := filepath.Join(dataDir, "keys")
	keyPath := filepath.Join(keyDir, "node.key")
	chainPath := filepath.Join(dataDir, "chain_state.json")
	_, priv, _ := GenerateKeyPair()

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "burst-node",
		NodeName:          "burst-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}

	var writeCount atomic.Int64
	var writeMu sync.Mutex
	var lastWrittenSeq int64
	client.chainFlushInterval = 150 * time.Millisecond
	client.chainWriteFn = func(path string, data []byte, perm os.FileMode) error {
		writeCount.Add(1)
		var st persistedChainState
		if err := json.Unmarshal(data, &st); err == nil {
			writeMu.Lock()
			lastWrittenSeq = st.LastSeq
			writeMu.Unlock()
		}
		return writeFileAtomic(path, data, perm)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(runCtx)
	}()

	waitForCondition(t, 3*time.Second, func() bool { return client.Connected() }, "burst-node connected")

	const burstN = 30
	var lastEv *core.SignedEvent
	for i := 1; i <= burstN; i++ {
		ev, err := client.EnqueueEvent(ctx, "signal", map[string]any{"n": i})
		if err != nil {
			t.Fatalf("EnqueueEvent %d: %v", i, err)
		}
		lastEv = ev
	}
	waitForCondition(t, 5*time.Second, func() bool { return client.AckedSeq() == burstN }, "all 30 events acked")

	// Stop client (disconnect / shutdown) -> must flush final coalesced chain state synchronously.
	runCancel()
	<-done
	_ = client.Close()

	// Coalescing MUST write far fewer times than the 30 individual EventAcks.
	if writes := writeCount.Load(); writes == 0 || writes >= burstN/2 {
		t.Fatalf("expected coalesced chain_state writes (1..%d), got %d writes for %d acks", burstN/2-1, writes, burstN)
	}

	raw, err := os.ReadFile(chainPath)
	if err != nil {
		t.Fatalf("read chain_state.json: %v", err)
	}
	var saved persistedChainState
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("unmarshal chain_state.json: %v", err)
	}
	if saved.LastSeq != burstN || saved.LastHash != lastEv.Hash {
		t.Fatalf("chain_state.json = %+v, want seq=%d hash=%s", saved, burstN, lastEv.Hash)
	}
	writeMu.Lock()
	gotLast := lastWrittenSeq
	writeMu.Unlock()
	if gotLast != burstN {
		t.Fatalf("lastWrittenSeq = %d, want %d", gotLast, burstN)
	}
}
