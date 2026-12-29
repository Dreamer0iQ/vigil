package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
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

type blockingToolRegistry struct {
	releaseCh chan struct{}
	started   atomic.Int32
}

func (b *blockingToolRegistry) Register(core.Tool) {}

func (b *blockingToolRegistry) Get(string) (core.Tool, bool) { return nil, false }

func (b *blockingToolRegistry) List(core.ToolMode) []core.ToolSpec { return nil }

func (b *blockingToolRegistry) ListAll() []core.ToolSpec { return nil }

func (b *blockingToolRegistry) Execute(ctx context.Context, call core.ToolCall, _ bool) core.ToolResult {
	b.started.Add(1)
	select {
	case <-b.releaseCh:
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
	case <-ctx.Done():
		return core.ToolResult{CallID: call.ID, Name: call.Name, IsError: true, Content: ctx.Err().Error()}
	}
}

func TestNodeClientCommandBusyAckDuplicateIDPayloadCapAndFutureEventReject(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		CommandTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("f", 64)
	tok, _ := srv.CreateJoinToken("cmd-node")
	_, priv, _ := GenerateKeyPair()
	toolsReg := &blockingToolRegistry{releaseCh: make(chan struct{})}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "cmd-node",
		NodeName:          "cmd-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		Tools:             toolsReg,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cDone := make(chan struct{})
	go func() {
		defer close(cDone)
		_ = client.Run(cCtx)
	}()
	waitForCondition(t, 3*time.Second, client.Connected, "cmd-node connected")

	// 1. Saturate all 8 cmdSem slots with blocking commands.
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentCommands; i++ {
		wg.Add(1)
		id := fmt.Sprintf("cmd-block-%d", i)
		go func(cmdID string) {
			defer wg.Done()
			_, _ = srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: cmdID, Action: "slow_op", TimeoutSec: 5})
		}(id)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return toolsReg.started.Load() == maxConcurrentCommands
	}, "all 8 command slots saturated")

	// 2. Duplicate in-flight command ID MUST return ErrDuplicateCommandID!
	if _, err := srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: "cmd-block-0", Action: "slow_op", TimeoutSec: 2}); !errors.Is(err, ErrDuplicateCommandID) {
		t.Fatalf("duplicate in-flight req.ID err = %v, want ErrDuplicateCommandID", err)
	}

	// 3. 9th command MUST NOT block WS reader — returns signed "node busy" ack immediately!
	busyResp, err := srv.DispatchCommand(ctx, "cmd-node", core.CommandRequest{ID: "cmd-9-busy", Action: "slow_op", TimeoutSec: 3})
	if err != nil {
		t.Fatalf("9th command while saturated failed: %v", err)
	}
	if busyResp.OK || !strings.Contains(busyResp.Error, "node busy") {
		t.Fatalf("9th command resp = %+v, want OK=false with 'node busy'", busyResp)
	}

	// 4. Oversized 2.5 MiB event payload is capped/truncated < 1.5 MiB before signing and delivered cleanly!
	bigEv, err := client.EnqueueEvent(ctx, "huge_signal", map[string]any{"blob": strings.Repeat("X", 2500*1024)})
	if err != nil {
		t.Fatalf("EnqueueEvent(2.5 MiB): %v", err)
	}
	if len(bigEv.PayloadJSON) > maxEventPayloadBytes {
		t.Fatalf("capped PayloadJSON size = %d, want <= %d", len(bigEv.PayloadJSON), maxEventPayloadBytes)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return client.AckedSeq() >= bigEv.Seq
	}, "capped oversized event acked without StatusMessageTooBig")

	// 5. Canceling client while all 8 commands are blocked exits cleanly without deadlock!
	cCancel()
	select {
	case <-cDone:
	case <-time.After(3 * time.Second):
		t.Fatal("NodeClient.Run deadlocked on disconnect with saturated command slots!")
	}
	close(toolsReg.releaseCh)
	wg.Wait()

	// 6. Future-dated signed event (> now + 5m) MUST be rejected with future_event_ts and NOT persisted!
	rawConn, _ := dialAndHello(t, ctx, wsURL, "cmd-node", "", priv, sha)
	defer rawConn.CloseNow()
	futureEv := core.SignedEvent{
		Seq:         bigEv.Seq + 1,
		NodeID:      "cmd-node",
		EventType:   "signal",
		PrevHash:    bigEv.Hash,
		PayloadJSON: `{"year":2099}`,
		TS:          time.Now().UTC().Add(20 * time.Minute),
	}
	if err := SignEvent(priv, &futureEv); err != nil {
		t.Fatal(err)
	}
	fEnv, _ := marshalEnvelope(MsgEvent, "future-1", "cmd-node", futureEv, futureEv.Signature)
	if err := wsjson.Write(ctx, rawConn, fEnv); err != nil {
		t.Fatal(err)
	}
	var errEnv Envelope
	if err := wsjson.Read(ctx, rawConn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected future_event_ts MsgError, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "future_event_ts" {
		t.Fatalf("error code = %q, want future_event_ts", ep.Code)
	}
	last, _ := st.GetLastSignedEvent(ctx, "cmd-node")
	if last == nil || last.Seq != bigEv.Seq {
		t.Fatalf("future event polluted event_chain: last=%+v, want seq=%d", last, bigEv.Seq)
	}
}
