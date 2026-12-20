package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestDispatchCommandWaitsOnSessionReadinessBarrier(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Store:          store.NewMemoryStore(),
		Bus:            bus.New(),
		CommandTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	// 1. If a registered session fails MsgHelloAck (readyErr != nil), waiting DispatchCommand
	//    returns ErrNodeNotConnected as soon as readyCh closes.
	sessFail := newNodeSession("s-fail", "nonce-fail", nil, nil)
	srv.mu.Lock()
	srv.conns["node-fail"] = sessFail
	srv.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		_, dErr := srv.DispatchCommand(context.Background(), "node-fail", core.CommandRequest{
			Action:     "ping",
			TimeoutSec: 5,
		})
		errCh <- dErr
	}()

	time.Sleep(25 * time.Millisecond)
	sessFail.markReady(errors.New("hello_ack write failed"))

	select {
	case dErr := <-errCh:
		if !errors.Is(dErr, ErrNodeNotConnected) {
			t.Fatalf("expected ErrNodeNotConnected when readyErr != nil, got %v", dErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DispatchCommand blocked past readyCh close")
	}

	// 2. If caller ctx is canceled while waiting on readyCh, DispatchCommand returns ctx.Err().
	sessSlow := newNodeSession("s-slow", "nonce-slow", nil, nil)
	srv.mu.Lock()
	srv.conns["node-slow"] = sessSlow
	srv.mu.Unlock()

	cctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	_, dErr := srv.DispatchCommand(cctx, "node-slow", core.CommandRequest{
		Action:     "ping",
		TimeoutSec: 5,
	})
	if !errors.Is(dErr, context.Canceled) {
		t.Fatalf("expected context.Canceled while waiting on readyCh, got %v", dErr)
	}
	sessSlow.markReady(ErrNodeNotConnected)
}

func TestServerCloseConcurrentWithStalledPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// Connect 6 peers that complete Hello handshake and then NEVER read again (stalled peers).
	// Sequential conn.Close would wait 5s per peer (30s total); concurrent close with short
	// per-session deadline must finish well within ~2s.
	const peerCount = 6
	conns := make([]*websocket.Conn, 0, peerCount)
	for i := 0; i < peerCount; i++ {
		nodeID := fmt.Sprintf("stalled-%d", i)
		tok, err := srv.CreateJoinToken(nodeID)
		if err != nil {
			t.Fatalf("CreateJoinToken(%s): %v", nodeID, err)
		}
		_, priv, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair: %v", err)
		}
		c, _ := dialAndHello(t, ctx, wsURL, nodeID, tok, priv, strings.Repeat("e", 64))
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
	}, "all stalled peers registered")

	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("Server.Close: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("Server.Close with %d stalled peers took %v (want < 2.5s; sequential close would take %ds)",
			peerCount, elapsed, peerCount*5)
	}
}

func TestLiveNodeSetNodeCloudBindingSurvivesHeartbeatsAndEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var maydayMu sync.Mutex
	var maydayNodes []core.NodeInfo

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnMayday: func(_ context.Context, node core.NodeInfo, _ core.SignedEvent) {
			maydayMu.Lock()
			maydayNodes = append(maydayNodes, node)
			maydayMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	const nodeID = "live-cloud-node"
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
		BinarySHA256:      strings.Repeat("b", 64),
		HeartbeatInterval: 40 * time.Millisecond,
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

	waitForCondition(t, 4*time.Second, client.Connected, "live-cloud-node connected")

	// 1. Out-of-process CLI style SetNodeCloudBinding (WITHOUT calling SyncNodeCloudBinding):
	//    must survive subsequent live MsgHeartbeat and MsgEvent writes AND propagate to OnMayday.
	if err := st.SetNodeCloudBinding(ctx, nodeID, "hetzner", "424242"); err != nil {
		t.Fatalf("SetNodeCloudBinding: %v", err)
	}

	// Wait for at least one heartbeat to be processed after SetNodeCloudBinding.
	beforeHB, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNode before heartbeat: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, nodeID)
		return err == nil && n.LastHeartbeat.After(beforeHB.LastHeartbeat)
	}, "subsequent heartbeat persisted")

	// Emit a normal signed event AND a MAYDAY event while connected.
	ev1, err := client.EnqueueEvent(ctx, "signal", map[string]any{"msg": "post-bind"})
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return client.AckedSeq() >= ev1.Seq }, "MsgEvent acked")

	if err := client.SendMayday(ctx, "MAYDAY_CANARY", map[string]any{"path": "/root/canary"}); err != nil {
		t.Fatalf("SendMayday: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		maydayMu.Lock()
		defer maydayMu.Unlock()
		return len(maydayNodes) > 0
	}, "MAYDAY delivered and OnMayday invoked")

	got, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNode after heartbeat+event: %v", err)
	}
	if got.CloudProvider != "hetzner" || got.CloudInstanceID != "424242" {
		t.Fatalf("SetNodeCloudBinding clobbered by live heartbeat/event: got (%q, %q), want (hetzner, 424242)",
			got.CloudProvider, got.CloudInstanceID)
	}

	// Verify OnMayday received the fresh operator-assigned cloud binding from Store.
	waitForCondition(t, 2*time.Second, func() bool {
		maydayMu.Lock()
		defer maydayMu.Unlock()
		return len(maydayNodes) > 0
	}, "OnMayday invoked")
	maydayMu.Lock()
	mn := maydayNodes[0]
	maydayMu.Unlock()
	if mn.CloudProvider != "hetzner" || mn.CloudInstanceID != "424242" {
		t.Fatalf("OnMayday node cloud binding = (%q, %q), want (hetzner, 424242)", mn.CloudProvider, mn.CloudInstanceID)
	}

	// 2. SyncNodeCloudBinding updates in-memory cache immediately (set + clear).
	if err := st.SetNodeCloudBinding(ctx, nodeID, "proxmox", "pve1/qemu/201"); err != nil {
		t.Fatalf("SetNodeCloudBinding proxmox: %v", err)
	}
	srv.SyncNodeCloudBinding(nodeID, "Proxmox", " pve1/qemu/201 ")
	srv.mu.RLock()
	cached := srv.nodes[nodeID]
	srv.mu.RUnlock()
	if cached.CloudProvider != "proxmox" || cached.CloudInstanceID != "pve1/qemu/201" {
		t.Fatalf("SyncNodeCloudBinding cache = (%q, %q), want (proxmox, pve1/qemu/201)",
			cached.CloudProvider, cached.CloudInstanceID)
	}

	// 3. Explicit clear via SetNodeCloudBinding("", "") + SyncNodeCloudBinding("", "") clears both Store and cache.
	if err := st.SetNodeCloudBinding(ctx, nodeID, "", ""); err != nil {
		t.Fatalf("SetNodeCloudBinding clear: %v", err)
	}
	srv.SyncNodeCloudBinding(nodeID, "", "")
	ev2, err := client.EnqueueEvent(ctx, "signal", map[string]any{"msg": "post-clear"})
	if err != nil {
		t.Fatalf("EnqueueEvent 2: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return client.AckedSeq() >= ev2.Seq }, "MsgEvent 2 acked")

	cleared, err := st.GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("GetNode after clear: %v", err)
	}
	if cleared.CloudProvider != "" || cleared.CloudInstanceID != "" {
		t.Fatalf("expected cleared cloud binding, got (%q, %q)", cleared.CloudProvider, cleared.CloudInstanceID)
	}
}
