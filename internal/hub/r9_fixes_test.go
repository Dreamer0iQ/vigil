package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestCheckHeartbeatsConcurrentCloseNowWithStalledPeersAndPendingCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 10 * time.Second,
		CommandTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// Connect 6 peers that complete HelloAck and then NEVER read again (blackholed).
	const peerCount = 6
	conns := make([]*websocket.Conn, 0, peerCount)
	for i := 0; i < peerCount; i++ {
		nodeID := fmt.Sprintf("watchdog-stalled-%d", i)
		tok, err := srv.CreateJoinToken(nodeID)
		if err != nil {
			t.Fatalf("CreateJoinToken(%s): %v", nodeID, err)
		}
		_, priv, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		c, _ := dialAndHello(t, ctx, wsURL, nodeID, tok, priv, strings.Repeat("c", 64))
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()

	waitForCondition(t, 3*time.Second, func() bool {
		srv.mu.RLock()
		n := len(srv.conns)
		srv.mu.RUnlock()
		return n == peerCount
	}, "all watchdog stalled peers registered")

	// Start an in-flight command on stalled-0 so we verify evictSession unblocks pending commands.
	dispErrCh := make(chan error, 1)
	go func() {
		_, dErr := srv.DispatchCommand(ctx, "watchdog-stalled-0", core.CommandRequest{
			ID:         "cmd-watchdog-pending",
			Action:     "get_survival",
			TimeoutSec: 5,
		})
		dispErrCh <- dErr
	}()

	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.pending["cmd-watchdog-pending"]
		srv.mu.RUnlock()
		return ok
	}, "pending command registered")

	// Trigger CheckHeartbeats with a future timestamp exceeding HeartbeatTimeout.
	// Sequential conn.Close would take 6 * 5s = 30s; evictSession + concurrent closeNow must finish < 1s.
	start := time.Now()
	srv.CheckHeartbeats(ctx, time.Now().UTC().Add(time.Minute))
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("CheckHeartbeats with %d stalled peers took %v (want < 1.5s)", peerCount, elapsed)
	}

	select {
	case dErr := <-dispErrCh:
		if !errors.Is(dErr, ErrNodeNotConnected) {
			t.Fatalf("expected ErrNodeNotConnected for pending command evicted by CheckHeartbeats, got %v", dErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending command was not unblocked by CheckHeartbeats eviction")
	}

	srv.mu.RLock()
	remaining := len(srv.conns)
	srv.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("expected 0 active sessions after CheckHeartbeats eviction, got %d", remaining)
	}
}

func TestSupersededSessionCloseNowWithStalledPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("supersede-node")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	// First connection completes handshake and then stalls (never reads again).
	c1, _ := dialAndHello(t, ctx, wsURL, "supersede-node", tok, priv, strings.Repeat("a", 64))
	defer c1.CloseNow()

	// Reconnect on a second socket: superseding the stalled peer must NOT wait 5s.
	start := time.Now()
	c2, nonce2 := dialAndHello(t, ctx, wsURL, "supersede-node", "", priv, strings.Repeat("a", 64))
	defer c2.CloseNow()
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("superseded session handshake took %v (want < 1.5s; 5s indicates close handshake stall)", elapsed)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		cur := srv.conns["supersede-node"]
		srv.mu.RUnlock()
		return cur != nil && cur.nonce == nonce2
	}, "new session registered after supersede")
}

type getNodeCountingStore struct {
	*store.MemoryStore
	getNodeCalls atomic.Int64
}

func (s *getNodeCountingStore) GetNode(ctx context.Context, id string) (*core.NodeInfo, error) {
	s.getNodeCalls.Add(1)
	return s.MemoryStore.GetNode(ctx, id)
}

func TestHeartbeatAndEventDoNotIssueExtraGetNodeWhenCached(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := &getNodeCountingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	var maydayMu sync.Mutex
	var maydayNode core.NodeInfo
	maydayFired := make(chan struct{}, 1)

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnMayday: func(_ context.Context, node core.NodeInfo, _ core.SignedEvent) {
			maydayMu.Lock()
			maydayNode = node
			maydayMu.Unlock()
			select {
			case maydayFired <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	const nodeID = "cached-node"
	tok, err := srv.CreateJoinToken(nodeID)
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            nodeID,
		NodeName:          nodeID,
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		BinarySHA256:      strings.Repeat("f", 64),
		HeartbeatInterval: 30 * time.Millisecond,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-done
		_ = client.Close()
	}()

	waitForCondition(t, 4*time.Second, client.Connected, "cached-node connected")

	// Set cloud binding out-of-band without calling SyncNodeCloudBinding.
	if err := st.SetNodeCloudBinding(ctx, nodeID, "hetzner", "777777"); err != nil {
		t.Fatalf("SetNodeCloudBinding: %v", err)
	}

	// Reset counter after handshake is complete and cached in srv.nodes.
	st.getNodeCalls.Store(0)

	// Wait for heartbeats and send 3 normal signed events.
	for i := 0; i < 3; i++ {
		ev, err := client.EnqueueEvent(ctx, "signal", map[string]any{"i": i})
		if err != nil {
			t.Fatalf("EnqueueEvent(%d): %v", i, err)
		}
		waitForCondition(t, 3*time.Second, func() bool { return client.AckedSeq() >= ev.Seq }, "normal event acked")
	}
	time.Sleep(80 * time.Millisecond) // allow multiple heartbeats

	if calls := st.getNodeCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 GetNode calls during cached heartbeats and normal events, got %d", calls)
	}

	// Verify SetNodeCloudBinding survived all heartbeats/events without being clobbered.
	n, err := st.MemoryStore.GetNode(ctx, nodeID)
	if err != nil || n.CloudProvider != "hetzner" || n.CloudInstanceID != "777777" {
		t.Fatalf("cloud binding clobbered by heartbeats/events: node=%+v err=%v", n, err)
	}

	// On MAYDAY (Cloud Kill-Switch trigger), Hub MUST refresh fresh binding from Store.
	if err := client.SendMayday(ctx, "MAYDAY_TEST", map[string]any{"reason": "test"}); err != nil {
		t.Fatalf("SendMayday: %v", err)
	}
	select {
	case <-maydayFired:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnMayday")
	}
	maydayMu.Lock()
	mn := maydayNode
	maydayMu.Unlock()
	if mn.CloudProvider != "hetzner" || mn.CloudInstanceID != "777777" {
		t.Fatalf("OnMayday did not refresh cloud binding from store: got (%q, %q), want (hetzner, 777777)",
			mn.CloudProvider, mn.CloudInstanceID)
	}
	if calls := st.getNodeCalls.Load(); calls < 1 {
		t.Fatalf("expected fresh GetNode lookup on MAYDAY, got %d calls", calls)
	}
}
