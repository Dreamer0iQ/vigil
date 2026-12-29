package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

func TestActionRevertedSyncAndCrossNodeRejection(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
		WatchdogInterval: time.Hour,
		CommandTimeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Seed mirrored ActionRecords for node-a and node-b in Hub store.
	now := time.Now().UTC()
	for _, rec := range []*core.ActionRecord{
		{ID: "act-a-1", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.10", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-a-2", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.11", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-a-bad", NodeID: "node-a", ActionType: "firewall_action", Target: "203.0.113.12", Status: core.ActionStatusApplied, CreatedAt: now},
		{ID: "act-b-1", NodeID: "node-b", ActionType: "firewall_action", Target: "203.0.113.20", Status: core.ActionStatusApplied, CreatedAt: now},
	} {
		if err := st.SaveAction(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	tokA, err := srv.CreateJoinToken("node-a")
	if err != nil {
		t.Fatal(err)
	}
	_, privA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientA, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "node-a",
		NodeName:          "node-a",
		JoinToken:         tokA,
		PrivateKey:        privA,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cDone := make(chan struct{})
	go func() {
		defer close(cDone)
		_ = clientA.Run(cCtx)
	}()
	defer func() {
		cCancel()
		<-cDone
	}()
	waitForCondition(t, 5*time.Second, clientA.Connected, "node-a connected")

	// 1. Valid auto_reverted sync for node-a's own action.
	if err := clientA.EmitActionReverted(ctx, "act-a-1", core.ActionStatusAutoReverted, "deadman_timeout"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-1): %v", err)
	}
	// 2. Valid "reverted" status sync for node-a's own action.
	if err := clientA.EmitActionReverted(ctx, "act-a-2", "reverted", "manual_revert"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-2): %v", err)
	}
	// 3. Disallowed status ("confirmed") MUST be ignored.
	if err := clientA.EmitActionReverted(ctx, "act-a-bad", core.ActionStatusConfirmed, "spoof"); err != nil {
		t.Fatalf("EmitActionReverted(act-a-bad): %v", err)
	}
	// 4. Cross-node spoof targeting node-b's action MUST be rejected.
	if err := clientA.EmitActionReverted(ctx, "act-b-1", core.ActionStatusAutoReverted, "cross_node_spoof"); err != nil {
		t.Fatalf("EmitActionReverted(act-b-1): %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool { return clientA.AckedSeq() >= 4 }, "all 4 action_reverted events acked")

	a1, _ := st.GetAction(ctx, "act-a-1")
	if a1.Status != core.ActionStatusAutoReverted {
		t.Fatalf("act-a-1 status = %q, want %q", a1.Status, core.ActionStatusAutoReverted)
	}
	a2, _ := st.GetAction(ctx, "act-a-2")
	if a2.Status != "reverted" {
		t.Fatalf("act-a-2 status = %q, want reverted", a2.Status)
	}
	aBad, _ := st.GetAction(ctx, "act-a-bad")
	if aBad.Status != core.ActionStatusApplied {
		t.Fatalf("act-a-bad status = %q, want applied (disallowed status must be ignored)", aBad.Status)
	}
	b1, _ := st.GetAction(ctx, "act-b-1")
	if b1.Status != core.ActionStatusApplied {
		t.Fatalf("act-b-1 status = %q, want applied (cross-node action_reverted MUST be rejected)", b1.Status)
	}
}

type batchVulnTrackingStore struct {
	*store.MemoryStore
	mu             sync.Mutex
	batchCalls     int
	batchVulnCount int
	singleCalls    int
	sawDeadline    bool
}

func (b *batchVulnTrackingStore) UpsertVulnsBatch(ctx context.Context, vulns []core.VulnFinding) error {
	b.mu.Lock()
	b.batchCalls++
	b.batchVulnCount += len(vulns)
	_, hasDeadline := ctx.Deadline()
	if hasDeadline {
		b.sawDeadline = true
	}
	b.mu.Unlock()
	for i := range vulns {
		if err := b.MemoryStore.UpsertVuln(ctx, &vulns[i]); err != nil {
			return err
		}
	}
	return nil
}

func (b *batchVulnTrackingStore) SyncNodeVulns(ctx context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	b.mu.Lock()
	b.batchCalls++
	b.batchVulnCount += len(findings)
	_, hasDeadline := ctx.Deadline()
	if hasDeadline {
		b.sawDeadline = true
	}
	b.mu.Unlock()
	return b.MemoryStore.SyncNodeVulns(ctx, nodeID, findings, complete)
}

func (b *batchVulnTrackingStore) UpsertVuln(ctx context.Context, v *core.VulnFinding) error {
	b.mu.Lock()
	b.singleCalls++
	b.mu.Unlock()
	return b.MemoryStore.UpsertVuln(ctx, v)
}

func TestNodeTelemetryUsesUpsertVulnsBatchAndBoundedContext(t *testing.T) {
	ctx := context.Background()
	st := &batchVulnTrackingStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 5 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("batch-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "batch-node",
		NodeName:          "batch-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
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
	defer func() {
		cCancel()
		<-cDone
	}()
	waitForCondition(t, 5*time.Second, client.Connected, "batch-node connected")

	vulns := []core.VulnFinding{
		{ID: "v1", Pkg: "openssl", Version: "3.0", CVE: "CVE-2026-0001", CVSS: 8.8},
		{ID: "v2", Pkg: "curl", Version: "8.0", CVE: "CVE-2026-0002", CVSS: 6.5},
		{ID: "v3", Pkg: "glibc", Version: "2.39", CVE: "CVE-2026-0003", CVSS: 9.8},
	}
	if err := client.SendTelemetry(ctx, nil, nil, vulns); err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool {
		st.mu.Lock()
		defer st.mu.Unlock()
		return st.batchCalls == 1 && st.batchVulnCount == 3
	}, "SyncNodeVulns/UpsertVulnsBatch called once with 3 vulns")

	st.mu.Lock()
	single := st.singleCalls
	deadline := st.sawDeadline
	st.mu.Unlock()
	if single != 0 {
		t.Fatalf("expected 0 individual UpsertVuln calls when batch/sync store is implemented, got %d", single)
	}
	if !deadline {
		t.Fatal("expected bounded dbCtx deadline on SyncNodeVulns/UpsertVulnsBatch")
	}
}

type transientFailStore struct {
	*store.MemoryStore
	mu             sync.Mutex
	failAppendOnce bool
	failAppendSeq  int64
	failAppendErr  error
	failAppendHits int
	failListIncErr error
	pingErr        error
	pingCalls      int
}

func (s *transientFailStore) AppendSignedEvent(ctx context.Context, ev *core.SignedEvent) error {
	s.mu.Lock()
	if s.failAppendOnce && (s.failAppendSeq == 0 || ev.Seq == s.failAppendSeq) {
		s.failAppendOnce = false
		s.failAppendHits++
		err := s.failAppendErr
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	return s.MemoryStore.AppendSignedEvent(ctx, ev)
}

func (s *transientFailStore) ListIncidents(ctx context.Context, filter core.IncidentFilter) ([]core.Incident, error) {
	s.mu.Lock()
	err := s.failListIncErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.ListIncidents(ctx, filter)
}

func (s *transientFailStore) ListActiveTamperIncidents(ctx context.Context, nodeID string, fingerprints []string) ([]core.Incident, error) {
	s.mu.Lock()
	err := s.failListIncErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.ListActiveTamperIncidents(ctx, nodeID, fingerprints)
}

func (s *transientFailStore) Ping(_ context.Context) error {
	s.mu.Lock()
	s.pingCalls++
	err := s.pingErr
	s.mu.Unlock()
	return err
}

func TestTransientStoreErrorResyncsWithoutFalseLogTamper(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := &transientFailStore{
		MemoryStore:    store.NewMemoryStore(),
		failAppendOnce: true,
		failAppendSeq:  2,
		failAppendErr:  errors.New("transient postgres error: connection reset by peer"),
	}
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnTamper: func(_ context.Context, _ core.NodeInfo, reason string) {
			tamperCount.Add(1)
			t.Errorf("unexpected OnTamper called on transient store error: %s", reason)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("resync-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws",
		NodeID:            "resync-node",
		NodeName:          "resync-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
		BinarySHA256:      strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	waitForCondition(t, 5*time.Second, client.Connected, "client connected initially")

	// Seq 1 succeeds normally.
	if _, err := client.EnqueueEvent(ctx, "audit", map[string]any{"n": 1}); err != nil {
		t.Fatalf("EnqueueEvent 1: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return client.AckedSeq() >= 1 }, "seq 1 acked")

	// Seq 2 triggers transient AppendSignedEvent failure -> Hub sends store_error + closes WS (1013).
	if _, err := client.EnqueueEvent(ctx, "audit", map[string]any{"n": 2}); err != nil && !errors.Is(err, ErrNotConnected) {
		t.Fatalf("EnqueueEvent 2 unexpected error: %v", err)
	}

	// Emit seq 3 immediately (may observe transient write error if the WS is mid-close from
	// store_error, while still buffering seq 3 in the ring for replay after reconnect).
	if ev3, err := client.EnqueueEvent(ctx, "audit", map[string]any{"n": 3}); ev3.Seq != 3 {
		t.Fatalf("EnqueueEvent 3 failed to queue seq 3 (got seq=%d, err=%v)", ev3.Seq, err)
	}

	// Wait for clean reconnect + replay of seq 2 and seq 3 with ZERO LOG_TAMPERING!
	waitForCondition(t, 5*time.Second, func() bool {
		last, err := st.GetLastSignedEvent(ctx, "resync-node")
		return err == nil && last != nil && last.Seq == 3
	}, "all 3 events persisted cleanly after store_error resync")

	st.mu.Lock()
	hits := st.failAppendHits
	st.mu.Unlock()
	if hits != 1 {
		t.Fatalf("expected transient AppendSignedEvent failure hit once, got %d", hits)
	}
	if tamperCount.Load() != 0 {
		t.Fatalf("expected 0 OnTamper alerts, got %d", tamperCount.Load())
	}

	incs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "resync-node"})
	if err != nil {
		t.Fatal(err)
	}
	for _, inc := range incs {
		if strings.Contains(inc.Title, "LOG_TAMPERING") {
			t.Fatalf("false LOG_TAMPERING incident created after transient store error: %+v", inc)
		}
	}

	node, err := st.GetNode(ctx, "resync-node")
	if err != nil {
		t.Fatal(err)
	}
	if node.Status != core.NodeStatusOnline {
		t.Fatalf("node status = %q, want %q", node.Status, core.NodeStatusOnline)
	}

	evs, err := st.ListSignedEvents(ctx, "resync-node", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 || evs[0].Seq != 1 || evs[1].Seq != 2 || evs[2].Seq != 3 {
		t.Fatalf("unexpected persisted event chain: %+v", evs)
	}
}

func TestSendMaydayNeverDroppedByOfflineSignalFlood(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var maydayMu sync.Mutex
	var maydays []core.SignedEvent
	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnMayday: func(_ context.Context, _ core.NodeInfo, ev core.SignedEvent) {
			maydayMu.Lock()
			maydays = append(maydays, ev)
			maydayMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("mayday-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws",
		NodeID:            "mayday-node",
		NodeName:          "mayday-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		BufferSize:        5,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
		BinarySHA256:      strings.Repeat("c", 64),
	})
	if err != nil {
		t.Fatal(err)
	}

	// While offline, flood 20 low-severity signals into the 5-slot ring buffer.
	for i := 1; i <= 5; i++ {
		if _, err := client.EnqueueEvent(ctx, "low_signal", map[string]any{"i": i}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("initial offline emit %d err = %v, want ErrNotConnected", i, err)
		}
	}
	for i := 6; i <= 20; i++ {
		if _, err := client.EnqueueEvent(ctx, "low_signal", map[string]any{"i": i}); !errors.Is(err, ErrOfflineBufferFull) {
			t.Fatalf("flood emit %d err = %v, want ErrOfflineBufferFull", i, err)
		}
	}

	// SendMayday MUST NOT drop with ErrOfflineBufferFull despite the full offline ring!
	maydayErr := client.SendMayday(ctx, "MAYDAY_FANOTIFY_ETC_VIGIL", map[string]any{"path": "/etc/vigil/config.yaml"})
	if errors.Is(maydayErr, ErrOfflineBufferFull) {
		t.Fatalf("SendMayday was dropped with ErrOfflineBufferFull during offline signal flood!")
	}
	if !errors.Is(maydayErr, ErrNotConnected) {
		t.Fatalf("SendMayday while offline err = %v, want ErrNotConnected", maydayErr)
	}

	// Connect to Hub: priority MAYDAY MUST drain FIRST (seq=1) with an intact hash chain!
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	waitForCondition(t, 5*time.Second, func() bool {
		maydayMu.Lock()
		defer maydayMu.Unlock()
		return len(maydays) >= 1
	}, "priority MAYDAY delivered on reconnect")

	waitForCondition(t, 5*time.Second, func() bool {
		return client.Connected() && client.AckedSeq() >= 5
	}, "all replayed events acked")

	evs, err := st.ListSignedEvents(ctx, "mayday-node", 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 5 {
		t.Fatalf("persisted event count = %d, want 5", len(evs))
	}
	if evs[0].Seq != 1 || evs[0].EventType != "MAYDAY_FANOTIFY_ETC_VIGIL" {
		t.Fatalf("expected priority MAYDAY delivered first at seq=1, got seq=%d type=%q", evs[0].Seq, evs[0].EventType)
	}
	// Verify zero LOG_TAMPERING incidents were created.
	incs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "mayday-node"})
	if err != nil {
		t.Fatal(err)
	}
	for _, inc := range incs {
		if strings.Contains(inc.Title, "LOG_TAMPERING") {
			t.Fatalf("unexpected LOG_TAMPERING incident during priority MAYDAY replay: %+v", inc)
		}
	}
}

func TestSendMaydayNonBlockingDuringSlowReplay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubPub, hubPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	hubPubStr := EncodePublicKey(hubPub)
	hubFP := PubKeyFingerprint(hubPub)

	firstFrameSeen := make(chan struct{})
	releaseSlowHub := make(chan struct{})
	var recvMu sync.Mutex
	var recvTypes []string

	// Custom slow Hub that stalls on reading frame 2 so replay is actively in-flight when SendMayday is called.
	slowHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		nonce := "slow-nonce-1"
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       nonce,
			HubPubKey:   hubPubStr,
			HubPubKeyFP: hubFP,
		}, "")
		_ = wsjson.Write(r.Context(), conn, chEnv)

		var helloEnv Envelope
		if err := wsjson.Read(r.Context(), conn, &helloEnv); err != nil {
			return
		}
		var hello HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hello)

		ackPayload := HelloAckPayload{
			Accepted:    true,
			NodeID:      hello.NodeID,
			ClientNonce: hello.ClientNonce,
			HubPubKey:   hubPubStr,
			HubPubKeyFP: hubFP,
			LastSeq:     0,
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hello.NodeID, ackPayload, SignBytes(hubPriv, canonicalHelloAckBytes(ackPayload)))
		_ = wsjson.Write(r.Context(), conn, ackEnv)

		frameIdx := 0
		for {
			var env Envelope
			if err := wsjson.Read(r.Context(), conn, &env); err != nil {
				return
			}
			var ev core.SignedEvent
			_ = json.Unmarshal(env.Payload, &ev)
			recvMu.Lock()
			recvTypes = append(recvTypes, ev.EventType)
			recvMu.Unlock()

			frameIdx++
			if frameIdx == 1 {
				close(firstFrameSeen)
				<-releaseSlowHub
			}
			ack := EventAckPayload{
				NodeID:       hello.NodeID,
				SessionNonce: nonce,
				AckSeq:       uint64(ev.Seq),
				AckHash:      ev.Hash,
				TS:           time.Now().UTC(),
			}
			ackE, _ := marshalEnvelope(MsgEventAck, "", hello.NodeID, ack, SignBytes(hubPriv, canonicalEventAckBytes(ack)))
			_ = wsjson.Write(r.Context(), conn, ackE)
		}
	}))
	defer slowHub.Close()

	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewNodeClient(ClientConfig{
		HubURL:            "ws" + strings.TrimPrefix(slowHub.URL, "http") + "/ws",
		NodeID:            "slow-replay-node",
		NodeName:          "slow-replay-node",
		JoinToken:         "tok",
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		BufferSize:        50,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pre-buffer 15 normal events before connecting.
	for i := 1; i <= 15; i++ {
		if _, err := client.EnqueueEvent(ctx, "normal_backlog", map[string]any{"i": i}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("pre-buffer %d err = %v", i, err)
		}
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	// Wait until replay is actively mid-flight.
	select {
	case <-firstFrameSeen:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first replay frame")
	}

	// SendMayday MUST return promptly (not blocked behind the stalled replay!).
	start := time.Now()
	if err := client.SendMayday(ctx, "MAYDAY_MID_REPLAY", map[string]any{"urgent": true}); err != nil && !errors.Is(err, ErrNotConnected) {
		t.Fatalf("SendMayday during replay returned unexpected err: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("SendMayday blocked for %v behind slow replay", elapsed)
	}

	close(releaseSlowHub)

	waitForCondition(t, 5*time.Second, func() bool {
		recvMu.Lock()
		defer recvMu.Unlock()
		for _, typ := range recvTypes {
			if typ == "MAYDAY_MID_REPLAY" {
				return true
			}
		}
		return false
	}, "mid-replay MAYDAY delivered to hub")
}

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

func TestNodeClientOnSelfWriteAndChainStateOutsideKeys(t *testing.T) {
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

	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/ws"

	tok, err := srv.CreateJoinToken("selfwrite-node")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}

	dataDir := t.TempDir()
	keysDir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keysDir, "node.key")
	joinTokenPath := filepath.Join(keysDir, "join.token")
	if err := os.WriteFile(joinTokenPath, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantTLSFPPath := filepath.Join(keysDir, "hub_tls_fp")
	wantChainPath := filepath.Join(dataDir, "chain_state.json")
	legacyChainPath := filepath.Join(keysDir, "chain_state.json")

	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var selfWrites []string
	var sawTLSFPBeforeWrite bool
	var sawJoinTokenBeforeRemove bool
	var sawChainBeforeWrite bool

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "selfwrite-node",
		NodeName:          "selfwrite-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		AllowTOFU:         true,
		HeartbeatInterval: 2 * time.Second,
		InitialBackoff:    15 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
		OnSelfWrite: func(path string) {
			mu.Lock()
			selfWrites = append(selfWrites, path)
			if path == wantTLSFPPath {
				if _, statErr := os.Stat(wantTLSFPPath); errors.Is(statErr, os.ErrNotExist) {
					sawTLSFPBeforeWrite = true
				}
			}
			if path == joinTokenPath {
				if _, statErr := os.Stat(joinTokenPath); statErr == nil {
					sawJoinTokenBeforeRemove = true
				}
			}
			if path == wantChainPath {
				if _, statErr := os.Stat(wantChainPath); errors.Is(statErr, os.ErrNotExist) {
					sawChainBeforeWrite = true
				}
			}
			mu.Unlock()
		},
		OnEnrolled: func() {
			_ = os.Remove(joinTokenPath)
		},
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	client.chainFlushInterval = 20 * time.Millisecond

	runCtx, runCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(runCtx)
	}()

	waitForCondition(t, 4*time.Second, client.Connected, "selfwrite-node connected")

	ev, err := client.EnqueueEvent(ctx, "signal", map[string]any{"k": "v"})
	if err != nil {
		t.Fatalf("EnqueueEvent: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool { return client.AckedSeq() >= ev.Seq }, "event acked")

	runCancel()
	<-done
	_ = client.Close()

	// 1. chain_state.json MUST live outside keys/ (<dataDir>/chain_state.json), never inside keys/.
	if _, err := os.Stat(wantChainPath); err != nil {
		t.Fatalf("expected chain_state.json outside keys/ at %s: %v", wantChainPath, err)
	}
	if _, err := os.Stat(legacyChainPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("chain_state.json must NOT be written inside keys/ (%s), statErr=%v", legacyChainPath, err)
	}
	if _, err := os.Stat(wantTLSFPPath); err != nil {
		t.Fatalf("expected hub_tls_fp at %s: %v", wantTLSFPPath, err)
	}

	// 2. OnSelfWrite MUST have fired BEFORE hub_tls_fp write, join.token remove, and chain_state.json write.
	mu.Lock()
	gotWrites := append([]string(nil), selfWrites...)
	tlsBefore := sawTLSFPBeforeWrite
	tokBefore := sawJoinTokenBeforeRemove
	chainBefore := sawChainBeforeWrite
	mu.Unlock()

	if !tlsBefore {
		t.Fatalf("OnSelfWrite did not fire before writing hub_tls_fp; recorded=%v", gotWrites)
	}
	if !tokBefore {
		t.Fatalf("OnSelfWrite did not fire before OnEnrolled removed join.token; recorded=%v", gotWrites)
	}
	if !chainBefore {
		t.Fatalf("OnSelfWrite did not fire before writing chain_state.json; recorded=%v", gotWrites)
	}

	// 3. Startup legacy fallback: when <dataDir>/chain_state.json does not exist yet,
	//    NewNodeClient reads legacy <keysDir>/chain_state.json once on startup.
	legacyDataDir := t.TempDir()
	legacyKeysDir := filepath.Join(legacyDataDir, "keys")
	if err := os.MkdirAll(legacyKeysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyHash := strings.Repeat("b", 64)
	legacyPayload, _ := json.Marshal(persistedChainState{
		NodeID:   "legacy-node",
		LastSeq:  7,
		LastHash: legacyHash,
	})
	if err := os.WriteFile(filepath.Join(legacyKeysDir, "chain_state.json"), legacyPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyClient, err := NewNodeClient(ClientConfig{
		HubURL:          wsURL,
		NodeID:          "legacy-node",
		NodeName:        "legacy-node",
		PrivateKey:      priv,
		KeyPath:         filepath.Join(legacyKeysDir, "node.key"),
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(legacy): %v", err)
	}
	if got := legacyClient.AckedSeq(); got != 7 {
		t.Fatalf("legacy fallback AckedSeq = %d, want 7", got)
	}
	if legacyClient.chainStatePath != filepath.Join(legacyDataDir, "chain_state.json") {
		t.Fatalf("legacyClient.chainStatePath = %q, want %q", legacyClient.chainStatePath, filepath.Join(legacyDataDir, "chain_state.json"))
	}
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

func TestSendTelemetryChunksLargeVulnsBelow2MiB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var mu sync.Mutex
	frames := 0
	receivedVulns := 0
	syncedCalls := 0
	syncedVulns := 0
	gotSnap := false
	gotMetrics := false

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnNodeTelemetry: func(_ context.Context, nodeID string, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) {
			if nodeID != "chunk-node" {
				return
			}
			mu.Lock()
			frames++
			if snap != nil {
				gotSnap = true
			}
			if metrics != nil {
				gotMetrics = true
			}
			receivedVulns += len(vulns)
			mu.Unlock()
		},
		OnNodeVulnsSynced: func(_ context.Context, nodeID string, vulns []core.VulnFinding) {
			if nodeID != "chunk-node" {
				return
			}
			mu.Lock()
			syncedCalls++
			syncedVulns = len(vulns)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, _ := srv.CreateJoinToken("chunk-node")
	_, priv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "chunk-node",
		NodeName:          "chunk-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		BinarySHA256:      strings.Repeat("8", 64),
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	waitForCondition(t, 3*time.Second, client.Connected, "chunk-node connected")

	// ~3.6 MiB of vulnerability JSON (240 findings x ~15 KiB summary each), well over maxWSMessageBytes (2 MiB).
	const totalVulns = 240
	longSummary := strings.Repeat("A", 15*1024)
	vulns := make([]core.VulnFinding, totalVulns)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for i := range vulns {
		vulns[i] = core.VulnFinding{
			ID:         fmt.Sprintf("vuln-chunk-%04d", i),
			CVE:        fmt.Sprintf("CVE-2026-%04d", i),
			CVSS:       7.5,
			Pkg:        "openssl",
			Version:    "3.0.1",
			Ecosystem:  "Debian",
			Summary:    longSummary,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		}
	}
	snap := &core.NodeSnapshot{
		Services:    []core.ServiceStatus{{Name: "nginx", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true}},
		CollectedAt: now,
	}
	metrics := &core.SurvivalMetrics{Timestamp: now, CPUPct: 12.5, DiskPct: 50.0, Status: core.SurvivalOK}

	if err := client.SendTelemetry(ctx, snap, metrics, vulns); err != nil {
		t.Fatalf("SendTelemetry(3.6 MiB vulns): %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return receivedVulns == totalVulns && gotSnap && gotMetrics && syncedCalls >= 1
	}, "all chunked vulns + snapshot + metrics + unified sync callback received")

	if !client.Connected() {
		t.Fatal("expected NodeClient to stay connected without StatusMessageTooBig")
	}

	mu.Lock()
	gotFrames := frames
	gotSyncedCalls := syncedCalls
	gotSyncedVulns := syncedVulns
	mu.Unlock()
	if gotFrames < 4 {
		t.Fatalf("expected >= 4 chunked frames for ~3.6 MiB payload (1 MiB budget), got %d", gotFrames)
	}
	if gotSyncedCalls != 1 {
		t.Fatalf("expected OnNodeVulnsSynced called exactly once for multi-chunk batch, got %d", gotSyncedCalls)
	}
	if gotSyncedVulns != totalVulns {
		t.Fatalf("expected OnNodeVulnsSynced to deliver all %d findings unified, got %d", totalVulns, gotSyncedVulns)
	}

	stored, err := st.ListVulns(ctx, "chunk-node", "")
	if err != nil {
		t.Fatalf("ListVulns: %v", err)
	}
	if len(stored) != totalVulns {
		t.Fatalf("stored vulns = %d, want %d", len(stored), totalVulns)
	}

	runCancel()
	<-runDone
}

type countingTouchStore struct {
	*store.MemoryStore
	upsertNodeCalls atomic.Int32
	touchHBCalls    atomic.Int32
}

func (c *countingTouchStore) UpsertNode(ctx context.Context, node *core.NodeInfo) error {
	c.upsertNodeCalls.Add(1)
	return c.MemoryStore.UpsertNode(ctx, node)
}

func (c *countingTouchStore) TouchNodeHeartbeat(ctx context.Context, nodeID string, hb time.Time, uptimeSec int64) error {
	c.touchHBCalls.Add(1)
	return c.MemoryStore.TouchNodeHeartbeat(ctx, nodeID, hb, uptimeSec)
}

func TestHandleHeartbeatThrottlesDBWritesWithTouchNodeHeartbeat(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := &countingTouchStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("hb-node")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	const binSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	conn, nonce := dialAndHello(t, ctx, wsURL, "hb-node", tok, priv, binSHA)
	defer conn.Close(websocket.StatusNormalClosure, "")

	baseTS := time.Now().UTC().Add(-5 * time.Second)

	// First heartbeat sets BootID ("boot-1"), so metadataChanged triggers one UpsertNode.
	sendSignedHeartbeat(t, ctx, conn, "hb-node", nonce, priv, binSHA, 100, baseTS.Add(1*time.Second))
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "hb-node" && n.UptimeSec == 100 {
				return true
			}
		}
		return false
	}, "first heartbeat processed")

	// Backdate lastHeartbeatDBWrite past 60s so next unchanged heartbeat uses lightweight TouchNodeHeartbeat.
	srv.mu.Lock()
	srv.lastHeartbeatDBWrite["hb-node"] = time.Now().UTC().Add(-2 * time.Minute)
	srv.mu.Unlock()
	upsertsBeforeTouch := st.upsertNodeCalls.Load()

	// Send 3 unchanged heartbeats back-to-back within the 60s throttle window:
	// #1 hits TouchNodeHeartbeat, #2 and #3 are throttled in DB while in-memory ListNodes updates to 160.
	sendSignedHeartbeat(t, ctx, conn, "hb-node", nonce, priv, binSHA, 120, baseTS.Add(2*time.Second))
	sendSignedHeartbeat(t, ctx, conn, "hb-node", nonce, priv, binSHA, 140, baseTS.Add(3*time.Second))
	sendSignedHeartbeat(t, ctx, conn, "hb-node", nonce, priv, binSHA, 160, baseTS.Add(4*time.Second))

	waitForCondition(t, 3*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "hb-node" && n.UptimeSec == 160 {
				return true
			}
		}
		return false
	}, "in-memory uptime reached 160")

	if got := st.touchHBCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 TouchNodeHeartbeat DB write (2nd/3rd throttled), got %d", got)
	}
	if got := st.upsertNodeCalls.Load(); got != upsertsBeforeTouch {
		t.Fatalf("expected 0 full UpsertNode writes for unchanged heartbeats, got +%d", got-upsertsBeforeTouch)
	}
}

func TestHandleNodeTelemetryReconcilesVulnsAcrossChunksAsync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	now := time.Now().UTC()
	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "chunk-node:CVE-1:openssl@3.0", NodeID: "chunk-node", CVE: "CVE-1", Pkg: "openssl", CVSS: 9.8, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "chunk-node:CVE-2:nginx@1.18", NodeID: "chunk-node", CVE: "CVE-2", Pkg: "nginx", CVSS: 7.5, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "chunk-node:CVE-STALE:linux@5.15", NodeID: "chunk-node", CVE: "CVE-STALE", Pkg: "linux", CVSS: 0, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "chunk-node:CVE-ACC:curl@7.81", NodeID: "chunk-node", CVE: "CVE-ACC", Pkg: "curl", CVSS: 7.1, Status: core.VulnStatusAccepted, DetectedAt: now, UpdatedAt: now},
	}); err != nil {
		t.Fatalf("seed vulns: %v", err)
	}

	syncStarted := make(chan struct{}, 1)
	releaseSync := make(chan struct{})
	var syncMu sync.Mutex
	var syncedIDs []string

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnNodeVulnsSynced: func(_ context.Context, nodeID string, vulns []core.VulnFinding) {
			select {
			case syncStarted <- struct{}{}:
			default:
			}
			<-releaseSync
			syncMu.Lock()
			for _, v := range vulns {
				syncedIDs = append(syncedIDs, v.ID)
			}
			syncMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("chunk-node")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	const binSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	conn, nonce := dialAndHello(t, ctx, wsURL, "chunk-node", tok, priv, binSHA)
	defer conn.Close(websocket.StatusNormalClosure, "")

	sendChunk := func(idx, count int, v core.VulnFinding) {
		t.Helper()
		tp := TelemetryPayload{
			NodeID:         "chunk-node",
			SessionNonce:   nonce,
			TS:             time.Now().UTC(),
			Vulns:          []core.VulnFinding{v},
			VulnChunkIndex: idx,
			VulnChunkCount: count,
			VulnsComplete:  idx == count-1,
		}
		sig := SignBytes(priv, canonicalTelemetryBytes(tp))
		env, err := marshalEnvelope(MsgNodeTelemetry, "", "chunk-node", tp, sig)
		if err != nil {
			t.Fatalf("marshalEnvelope: %v", err)
		}
		env.Nonce = nonce
		env.TS = tp.TS
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write chunk %d: %v", idx, err)
		}
	}

	sendChunk(0, 2, core.VulnFinding{ID: "chunk-node:CVE-1:openssl@3.0", NodeID: "chunk-node", CVE: "CVE-1", Pkg: "openssl", Version: "3.0", CVSS: 9.8, Status: core.VulnStatusOpen})
	sendChunk(1, 2, core.VulnFinding{ID: "chunk-node:CVE-2:nginx@1.18", NodeID: "chunk-node", CVE: "CVE-2", Pkg: "nginx", Version: "1.18", CVSS: 7.5, Status: core.VulnStatusOpen})

	select {
	case <-syncStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async OnNodeVulnsSynced")
	}

	// Prove handleWS is NOT blocked while OnNodeVulnsSynced is blocked: a heartbeat must process immediately.
	sendSignedHeartbeat(t, ctx, conn, "chunk-node", nonce, priv, binSHA, 777, time.Now().UTC())
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "chunk-node" && n.UptimeSec == 777 {
				return true
			}
		}
		return false
	}, "heartbeat processed while OnNodeVulnsSynced blocked")

	close(releaseSync)
	waitForCondition(t, 2*time.Second, func() bool {
		syncMu.Lock()
		defer syncMu.Unlock()
		return len(syncedIDs) == 2
	}, "OnNodeVulnsSynced received reconciled open vulns")

	if v, _ := st.GetVuln(ctx, "chunk-node:CVE-STALE:linux@5.15"); v.Status != core.VulnStatusFixed {
		t.Fatalf("expected stale vuln reconciled to fixed, got %q", v.Status)
	}
	if v, _ := st.GetVuln(ctx, "chunk-node:CVE-ACC:curl@7.81"); v.Status != core.VulnStatusAccepted {
		t.Fatalf("expected accepted vuln preserved, got %q", v.Status)
	}
}

func TestEventRingClearPayloadsUpToAndTelemetryFrameLimit(t *testing.T) {
	if maxTelemetryFrameBytes != 256*1024 {
		t.Fatalf("maxTelemetryFrameBytes = %d, want %d", maxTelemetryFrameBytes, 256*1024)
	}

	r := newEventRing(4)
	r.push(core.SignedEvent{Seq: 1, Hash: "h1", PayloadJSON: `{"a":1}`})
	r.push(core.SignedEvent{Seq: 2, Hash: "h2", PayloadJSON: `{"a":2}`})
	r.push(core.SignedEvent{Seq: 3, Hash: "h3", PayloadJSON: `{"a":3}`})

	evicted := r.evictUpTo(2)
	if evicted != 2 || r.len() != 1 {
		t.Fatalf("evictUpTo(2) = %d, len=%d; want 2 evicted and 1 remaining", evicted, r.len())
	}

	if _, ok1 := r.find(1); ok1 {
		t.Fatalf("expected acked seq 1 evicted from ring")
	}
	if _, ok2 := r.find(2); ok2 {
		t.Fatalf("expected acked seq 2 evicted from ring")
	}
	ev3, ok3 := r.find(3)
	if !ok3 || ev3.PayloadJSON != `{"a":3}` || ev3.Hash != "h3" {
		t.Fatalf("unacked seq 3 = (%+v, %v), want intact", ev3, ok3)
	}
}

type failFirstBatchStore struct {
	*store.MemoryStore
	failCalls      atomic.Int32
	reconcileCalls atomic.Int32
}

func (f *failFirstBatchStore) UpsertVulnsBatch(ctx context.Context, vulns []core.VulnFinding) error {
	if f.failCalls.Add(-1) >= 0 {
		return context.DeadlineExceeded
	}
	return f.MemoryStore.UpsertVulnsBatch(ctx, vulns)
}

func (f *failFirstBatchStore) SyncNodeVulns(ctx context.Context, nodeID string, findings []core.VulnFinding, complete bool) (int64, error) {
	if f.failCalls.Add(-1) >= 0 {
		return 0, context.DeadlineExceeded
	}
	if complete {
		f.reconcileCalls.Add(1)
	}
	return f.MemoryStore.SyncNodeVulns(ctx, nodeID, findings, complete)
}

func (f *failFirstBatchStore) ReconcileNodeVulns(ctx context.Context, nodeID string, activeIDs []string) (int64, error) {
	f.reconcileCalls.Add(1)
	return f.MemoryStore.ReconcileNodeVulns(ctx, nodeID, activeIDs)
}

func TestHandleNodeTelemetrySkipsReconcileOnPartialChunkFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := &failFirstBatchStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()
	now := time.Now().UTC()
	if err := st.MemoryStore.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "pnode:CVE-0:openssl@3.0", NodeID: "pnode", CVE: "CVE-0", Pkg: "openssl", Version: "3.0", CVSS: 9.8, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
		{ID: "pnode:CVE-1:nginx@1.18", NodeID: "pnode", CVE: "CVE-1", Pkg: "nginx", Version: "1.18", CVSS: 7.5, Status: core.VulnStatusOpen, DetectedAt: now, UpdatedAt: now},
	}); err != nil {
		t.Fatalf("seed vulns: %v", err)
	}
	// Fail chunk 0's persistence; chunk 1 will succeed.
	st.failCalls.Store(1)

	syncedCh := make(chan struct{}, 2)
	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnNodeVulnsSynced: func(_ context.Context, _ string, _ []core.VulnFinding) {
			syncedCh <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("pnode")
	_, priv, _ := GenerateKeyPair()
	conn, nonce := dialAndHello(t, ctx, wsURL, "pnode", tok, priv, strings.Repeat("c", 64))
	defer conn.Close(websocket.StatusNormalClosure, "")

	sendChunk := func(idx, count int, v core.VulnFinding) {
		t.Helper()
		tp := TelemetryPayload{
			NodeID:         "pnode",
			SessionNonce:   nonce,
			TS:             time.Now().UTC(),
			Vulns:          []core.VulnFinding{v},
			VulnChunkIndex: idx,
			VulnChunkCount: count,
			VulnsComplete:  idx == count-1,
		}
		sig := SignBytes(priv, canonicalTelemetryBytes(tp))
		env, err := marshalEnvelope(MsgNodeTelemetry, "", "pnode", tp, sig)
		if err != nil {
			t.Fatalf("marshalEnvelope: %v", err)
		}
		env.Nonce = nonce
		env.TS = tp.TS
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write chunk %d: %v", idx, err)
		}
	}

	// Case 1: Chunk 0 fails DB upsert, chunk 1 succeeds -> must NOT reconcile (CVE-0 must stay open).
	sendChunk(0, 2, core.VulnFinding{ID: "pnode:CVE-0:openssl@3.0", NodeID: "pnode", CVE: "CVE-0", Pkg: "openssl", Version: "3.0", CVSS: 9.8, Status: core.VulnStatusOpen})
	sendChunk(1, 2, core.VulnFinding{ID: "pnode:CVE-1:nginx@1.18", NodeID: "pnode", CVE: "CVE-1", Pkg: "nginx", Version: "1.18", CVSS: 7.5, Status: core.VulnStatusOpen})
	select {
	case <-syncedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for chunk 1 completion")
	}

	// Case 2: Missing chunk 0 (only final chunk 1/2 arrives) -> must NOT reconcile.
	sendChunk(1, 2, core.VulnFinding{ID: "pnode:CVE-1:nginx@1.18", NodeID: "pnode", CVE: "CVE-1", Pkg: "nginx", Version: "1.18", CVSS: 7.5, Status: core.VulnStatusOpen})
	select {
	case <-syncedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for orphan final chunk completion")
	}

	if got := st.reconcileCalls.Load(); got != 0 {
		t.Fatalf("expected 0 reconcile calls on failed/incomplete multi-chunk batches, got %d", got)
	}
	if v, _ := st.GetVuln(ctx, "pnode:CVE-0:openssl@3.0"); v.Status != core.VulnStatusOpen {
		t.Fatalf("CVE-0 from failed chunk was wiped to %q, want open", v.Status)
	}
}

func TestVulnChunkCountOOMRejectedAndCrossNodeVulnIsolation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("a", 64)
	tokA, _ := srv.CreateJoinToken("node-a")
	tokB, _ := srv.CreateJoinToken("node-b")
	_, privA, _ := GenerateKeyPair()
	_, privB, _ := GenerateKeyPair()

	// Seed a real open vulnerability on node-a.
	now := time.Now().UTC()
	if err := st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{
			ID:         "node-a:CVE-2026-1111:openssl@3.0",
			NodeID:     "node-a",
			CVE:        "CVE-2026-1111",
			Pkg:        "openssl",
			Version:    "3.0",
			CVSS:       9.8,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		},
		{
			ID:         "node-a:CVE-2026-2222:curl@8.0",
			NodeID:     "node-a",
			CVE:        "CVE-2026-2222",
			Pkg:        "curl",
			Version:    "8.0",
			CVSS:       7.5,
			Status:     core.VulnStatusOpen,
			DetectedAt: now,
			UpdatedAt:  now,
		},
	}); err != nil {
		t.Fatalf("seed node-a vulns: %v", err)
	}

	// 1. Single-packet OOM attempt: VulnChunkCount = 2_000_000_000 must be rejected cleanly with bad_vuln_chunks.
	connB, nonceB := dialAndHello(t, ctx, wsURL, "node-b", tokB, privB, sha)
	defer connB.CloseNow()

	sendRawTelem := func(conn *websocket.Conn, nodeID, nonce string, priv []byte, tp TelemetryPayload) {
		t.Helper()
		raw, mErr := json.Marshal(tp)
		if mErr != nil {
			t.Fatalf("marshal tp: %v", mErr)
		}
		sig := SignBytes(priv, canonicalRawEnvelopeBytes(MsgNodeTelemetry, "", tp.NodeID, tp.SessionNonce, tp.TS, raw))
		env := marshalRawEnvelope(MsgNodeTelemetry, "", nodeID, nonce, tp.TS, raw, sig)
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write telemetry: %v", err)
		}
	}

	sendRawTelem(connB, "node-b", nonceB, privB, TelemetryPayload{
		NodeID:         "node-b",
		SessionNonce:   nonceB,
		TS:             time.Now().UTC(),
		Vulns:          []core.VulnFinding{{CVE: "CVE-1", Pkg: "x", Version: "1"}},
		VulnChunkIndex: 0,
		VulnChunkCount: 2_000_000_000,
	})
	var errEnv Envelope
	if err := wsjson.Read(ctx, connB, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected bad_vuln_chunks MsgError, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "bad_vuln_chunks" {
		t.Fatalf("error code = %q, want bad_vuln_chunks", ep.Code)
	}

	// 2. Cross-node vulnerability overwrite attempt: node-b tries to overwrite node-a's finding with Status="fixed".
	sendRawTelem(connB, "node-b", nonceB, privB, TelemetryPayload{
		NodeID:       "node-b",
		SessionNonce: nonceB,
		TS:           time.Now().UTC(),
		Vulns: []core.VulnFinding{
			{
				ID:      "node-a:CVE-2026-1111:openssl@3.0",
				NodeID:  "node-a",
				CVE:     "CVE-2026-1111",
				Pkg:     "openssl",
				Version: "3.0",
				Status:  core.VulnStatusFixed,
			},
		},
		VulnsComplete: true,
	})

	waitForCondition(t, 3*time.Second, func() bool {
		v, err := st.GetVuln(ctx, "node-b:CVE-2026-1111:openssl@3.0")
		return err == nil && v.NodeID == "node-b" && v.Status == core.VulnStatusOpen
	}, "node-b finding rebuilt under node-b deterministic ID with open status")

	// node-a's finding MUST remain untouched and open!
	vA, err := st.GetVuln(ctx, "node-a:CVE-2026-1111:openssl@3.0")
	if err != nil || vA.NodeID != "node-a" || vA.Status != core.VulnStatusOpen {
		t.Fatalf("cross-node overwrite damaged node-a vuln: v=%+v err=%v", vA, err)
	}

	// 3. Partial scan (VulnsComplete=false) on node-a must NOT wipe existing open vulns;
	//    0-finding complete scan (VulnsComplete=true, empty slice) MUST reconcile all open vulns to fixed.
	clientA, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "node-a",
		NodeName:          "node-a",
		JoinToken:         tokA,
		PrivateKey:        privA,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(node-a): %v", err)
	}
	cCtx, cCancel := context.WithCancel(ctx)
	cDone := make(chan struct{})
	go func() {
		defer close(cDone)
		_ = clientA.Run(cCtx)
	}()
	defer func() {
		cCancel()
		<-cDone
	}()
	waitForCondition(t, 3*time.Second, clientA.Connected, "node-a connected")

	// Partial scan reporting only CVE-2026-1111 with VulnsComplete=false must NOT mark CVE-2026-2222 fixed!
	if err := clientA.SendTelemetryWithVulnComplete(ctx, nil, nil, []core.VulnFinding{
		{CVE: "CVE-2026-1111", Pkg: "openssl", Version: "3.0", CVSS: 9.8},
	}, false); err != nil {
		t.Fatalf("SendTelemetryWithVulnComplete(partial): %v", err)
	}
	// Send a follow-up telemetry frame to confirm processing order.
	if err := clientA.SendTelemetry(ctx, &core.NodeSnapshot{NodeID: "node-a"}, nil, nil); err != nil {
		t.Fatalf("SendTelemetry(snapshot): %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		_, err := st.GetNodeSnapshot(ctx, "node-a")
		return err == nil
	}, "snapshot processed after partial scan")
	if v2, err := st.GetVuln(ctx, "node-a:CVE-2026-2222:curl@8.0"); err != nil || v2.Status != core.VulnStatusOpen {
		t.Fatalf("partial scan wiped CVE-2026-2222 to %+v (err=%v), want open", v2, err)
	}

	// Complete 0-finding scan (non-nil empty slice -> VulnsComplete=true) MUST reconcile all open vulns to fixed!
	if err := clientA.SendTelemetry(ctx, nil, nil, []core.VulnFinding{}); err != nil {
		t.Fatalf("SendTelemetry(0-finding complete): %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		v1, e1 := st.GetVuln(ctx, "node-a:CVE-2026-1111:openssl@3.0")
		v2, e2 := st.GetVuln(ctx, "node-a:CVE-2026-2222:curl@8.0")
		return e1 == nil && e2 == nil && v1.Status == core.VulnStatusFixed && v2.Status == core.VulnStatusFixed
	}, "0-finding complete scan reconciled all open vulns to fixed")
}

func TestDurableOfflineWALCrashRecoveryAndCompaction(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var maydayMu sync.Mutex
	var receivedMaydays []core.SignedEvent
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnMayday: func(_ context.Context, _ core.NodeInfo, ev core.SignedEvent) {
			maydayMu.Lock()
			receivedMaydays = append(receivedMaydays, ev)
			maydayMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("wal-node")
	pub, priv, _ := GenerateKeyPair()
	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "keys", "node.key")
	walPath := filepath.Join(dataDir, "pending_events.jsonl")
	sha := strings.Repeat("e", 64)

	// 1. Offline client emits 3 normal events + 1 urgent MAYDAY and "crashes" without Close() or connecting.
	c1, err := NewNodeClient(ClientConfig{
		HubURL:          wsURL,
		NodeID:          "wal-node",
		NodeName:        "wal-node",
		JoinToken:       tok,
		PrivateKey:      priv,
		KeyPath:         keyPath,
		AllowInsecureWS: true,
		BinarySHA256:    sha,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := c1.EnqueueEvent(ctx, "offline_ev", map[string]any{"n": i}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("offline EnqueueEvent %d err = %v, want ErrNotConnected", i, err)
		}
	}
	if err := c1.SendMayday(ctx, "MAYDAY_CRASH_TEST", map[string]any{"file": "/etc/vigil/config.yaml"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("offline SendMayday err = %v, want ErrNotConnected", err)
	}

	fi, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("expected pending_events.jsonl at %s: %v", walPath, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("pending_events.jsonl perm = %o, want 0600", perm)
	}
	// Simulate a truncated torn write at EOF before restart.
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"kind":"event","truncated_torn_line`)
	_ = f.Close()

	// 2. Restarted NodeClient recovers all 3 events + 1 priority MAYDAY from WAL and replays cleanly!
	c2, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-node",
		NodeName:          "wal-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(restarted): %v", err)
	}
	c2.chainFlushInterval = 20 * time.Millisecond

	rCtx, rCancel := context.WithCancel(ctx)
	rDone := make(chan struct{})
	go func() {
		defer close(rDone)
		_ = c2.Run(rCtx)
	}()

	waitForCondition(t, 4*time.Second, func() bool {
		return c2.Connected() && c2.AckedSeq() == 4
	}, "restarted client replayed and acked all 4 WAL events")

	evs, err := st.ListSignedEvents(ctx, "wal-node", 0, 10)
	if err != nil || len(evs) != 4 {
		t.Fatalf("expected 4 signed events on Hub, got %d (err=%v)", len(evs), err)
	}
	if err := VerifySignedChain(pub, evs, true); err != nil {
		t.Fatalf("VerifySignedChain failed on WAL-recovered chain: %v", err)
	}
	// Priority MAYDAY must be promoted ahead of normal offline events (seq 1).
	if evs[0].EventType != "MAYDAY_CRASH_TEST" {
		t.Fatalf("expected MAYDAY promoted to seq 1, got %q", evs[0].EventType)
	}

	rCancel()
	<-rDone
	_ = c2.Close()

	// After ack + compaction, pending_events.jsonl MUST be empty (0 bytes).
	compacted, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read compacted WAL: %v", err)
	}
	if len(compacted) != 0 {
		t.Fatalf("expected compacted WAL to be empty after all events acked, got %d bytes: %s", len(compacted), string(compacted))
	}
}

func TestWALReplayUnderTightRateLimiterZeroFalseTampering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Replay 260 offline WAL events into a Hub with a tight eventLimiter (burst=8, 120/s):
	//    ALL 260 events MUST arrive in strict hash-chain order with ZERO LOG_TAMPERING and ZERO quarantine.
	st := store.NewMemoryStore()
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	srv.mu.Lock()
	srv.eventRateBurst = 8
	srv.eventRatePerSec = 120
	srv.mu.Unlock()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("c", 64)
	tok, err := srv.CreateJoinToken("wal-burst-node")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "keys", "node.key")
	walPath := filepath.Join(dataDir, "pending_events.jsonl")

	const totalWALEvents = 260
	offlineClient, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-burst-node",
		NodeName:          "wal-burst-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		BufferSize:        512,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(offline): %v", err)
	}
	for i := 1; i <= totalWALEvents; i++ {
		ev, eErr := offlineClient.EnqueueEvent(ctx, "signal:survival", map[string]any{"idx": i})
		if !errors.Is(eErr, ErrNotConnected) || ev == nil {
			t.Fatalf("offline EnqueueEvent %d = (%+v, %v), want (&ev, ErrNotConnected)", i, ev, eErr)
		}
	}
	if err := offlineClient.Close(); err != nil {
		t.Fatalf("offlineClient.Close: %v", err)
	}

	// Simulate node restart recovering all 260 events from pending_events.jsonl and connecting to Hub.
	replayClient, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "wal-burst-node",
		NodeName:          "wal-burst-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		KeyPath:           keyPath,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		BinarySHA256:      sha,
		BufferSize:        512,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    25 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(replay): %v", err)
	}
	if got := replayClient.BufferedCount(); got != totalWALEvents {
		t.Fatalf("recovered WAL BufferedCount = %d, want %d", got, totalWALEvents)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = replayClient.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
		_ = replayClient.Close()
	}()

	waitForCondition(t, 15*time.Second, func() bool {
		return replayClient.Connected() && replayClient.AckedSeq() == totalWALEvents
	}, "all 260 WAL events replayed and durably acknowledged under tight burst=8 limiter")

	// Live event immediately after paced replay MUST also succeed cleanly.
	liveEv, err := replayClient.EnqueueEvent(ctx, "signal:post_replay", map[string]any{"live": true})
	if err != nil || liveEv == nil || liveEv.Seq != totalWALEvents+1 {
		t.Fatalf("post-replay EnqueueEvent = (%+v, %v), want seq=%d", liveEv, err, totalWALEvents+1)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		return replayClient.AckedSeq() == totalWALEvents+1
	}, "post-replay live event acknowledged")

	evs, err := st.ListSignedEvents(ctx, "wal-burst-node", 0, totalWALEvents+10)
	if err != nil {
		t.Fatalf("ListSignedEvents: %v", err)
	}
	if len(evs) != totalWALEvents+1 {
		t.Fatalf("stored event count = %d, want %d", len(evs), totalWALEvents+1)
	}
	if err := VerifySignedChain(pub, evs, true); err != nil {
		t.Fatalf("VerifySignedChain failed on 261 replayed+live events: %v", err)
	}
	if tamperCount.Load() != 0 {
		t.Fatalf("false LOG_TAMPERING callbacks fired during rate-limited WAL replay: %d", tamperCount.Load())
	}
	nodeRec, err := st.GetNode(ctx, "wal-burst-node")
	if err != nil || nodeRec.Status != core.NodeStatusOnline {
		t.Fatalf("node status after replay = %+v (err=%v), want online (no false quarantine)", nodeRec, err)
	}
	if _, err := st.GetIncidentByFingerprint(ctx, "wal-burst-node", "log_tampering:wal-burst-node"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("expected zero log_tampering incidents, got err=%v", err)
	}

	// 2. Direct Hub-side raw-frame verification of rateLimitedExpectedSeq separation:
	//    - Pipelined ev.Seq > rateLimitedExpectedSeq after token refill -> rate_limited (NOT LOG_TAMPERING).
	//    - Expected ev.Seq == rateLimitedExpectedSeq -> clears rateLimitedExpectedSeq and appends cleanly.
	//    - Forged signature OR lower seq rewrite while rateLimitedExpectedSeq > 0 -> STILL triggers real LOG_TAMPERING!
	srv.mu.Lock()
	srv.eventRateBurst = 2
	srv.eventRatePerSec = 5 // 1 token every 200ms (wide margin against -race scheduler jitter)
	srv.mu.Unlock()

	makeChain := func(nodeID string, pkey []byte, count int) []core.SignedEvent {
		out := make([]core.SignedEvent, 0, count)
		prevHash := GenesisHash
		for seq := 1; seq <= count; seq++ {
			ev := core.SignedEvent{
				Seq:         int64(seq),
				NodeID:      nodeID,
				EventType:   "signal:test",
				PrevHash:    prevHash,
				PayloadJSON: fmt.Sprintf(`{"n":%d}`, seq),
				TS:          time.Now().UTC().Truncate(time.Microsecond),
			}
			if err := SignEvent(pkey, &ev); err != nil {
				t.Fatalf("SignEvent %d: %v", seq, err)
			}
			prevHash = ev.Hash
			out = append(out, ev)
		}
		return out
	}

	tokRaw, _ := srv.CreateJoinToken("pipe-node")
	_, privRaw, _ := GenerateKeyPair()
	chainRaw := makeChain("pipe-node", privRaw, 6)
	rawConn, _ := dialAndHello(t, ctx, wsURL, "pipe-node", tokRaw, privRaw, sha)
	defer rawConn.CloseNow()

	sendAndRead := func(c *websocket.Conn, ev core.SignedEvent) Envelope {
		t.Helper()
		env, mErr := marshalEnvelope(MsgEvent, fmt.Sprintf("%s-%d", ev.NodeID, ev.Seq), ev.NodeID, ev, ev.Signature)
		if mErr != nil {
			t.Fatal(mErr)
		}
		if wErr := wsjson.Write(ctx, c, env); wErr != nil {
			t.Fatalf("wsjson.Write seq=%d: %v", ev.Seq, wErr)
		}
		var resp Envelope
		rCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
		defer rCancel()
		if rErr := wsjson.Read(rCtx, c, &resp); rErr != nil {
			t.Fatalf("wsjson.Read seq=%d: %v", ev.Seq, rErr)
		}
		return resp
	}

	// Drain burst=2 with seq 1 & seq 2.
	for _, ev := range chainRaw[:2] {
		if resp := sendAndRead(rawConn, ev); resp.Type != MsgEventAck {
			t.Fatalf("seq %d resp = %+v, want MsgEventAck", ev.Seq, resp)
		}
	}
	// Seq 3 hits empty bucket -> sets rateLimitedExpectedSeq=3, returns rate_limited.
	resp3RL := sendAndRead(rawConn, chainRaw[2])
	if resp3RL.Type != MsgError || !strings.Contains(string(resp3RL.Payload), `"rate_limited"`) {
		t.Fatalf("seq 3 under empty bucket = %+v, want MsgError(rate_limited)", resp3RL)
	}
	// Wait 230ms so 1 token refills (<400ms so burst=2 does not refill 2 tokens), then send pipelined seq 5 (5 > 3):
	// MUST return rate_limited and MUST NOT trigger LOG_TAMPERING!
	time.Sleep(230 * time.Millisecond)
	resp5Pipe := sendAndRead(rawConn, chainRaw[4])
	if resp5Pipe.Type != MsgError || !strings.Contains(string(resp5Pipe.Payload), `"rate_limited"`) {
		t.Fatalf("pipelined seq 5 while rateLimitedExpectedSeq=3 got %+v, want MsgError(rate_limited)", resp5Pipe)
	}
	if nPipe, _ := st.GetNode(ctx, "pipe-node"); nPipe == nil || nPipe.Status == core.NodeStatusTampered {
		t.Fatalf("pipelined seq 5 falsely quarantined pipe-node: %+v", nPipe)
	}
	// Wait 230ms, then send expected seq 3 -> clears rateLimitedExpectedSeq and acks cleanly!
	time.Sleep(230 * time.Millisecond)
	if resp3OK := sendAndRead(rawConn, chainRaw[2]); resp3OK.Type != MsgEventAck {
		t.Fatalf("resumed seq 3 resp = %+v, want MsgEventAck", resp3OK)
	}
	// Trigger rateLimitedExpectedSeq=4 immediately (bucket empty again).
	resp4RL := sendAndRead(rawConn, chainRaw[3])
	if resp4RL.Type != MsgError || !strings.Contains(string(resp4RL.Payload), `"rate_limited"`) {
		t.Fatalf("seq 4 under empty bucket = %+v, want MsgError(rate_limited)", resp4RL)
	}
	// Wait 230ms for token refill, then send forged signature on seq 5 -> MUST STILL trigger real LOG_TAMPERING!
	time.Sleep(230 * time.Millisecond)
	forged := chainRaw[4]
	forged.PayloadJSON = `{"tampered":true}`
	respForged := sendAndRead(rawConn, forged)
	if respForged.Type != MsgError || !strings.Contains(string(respForged.Payload), `"log_tampering"`) {
		t.Fatalf("forged signature while rateLimitedExpectedSeq=4 got %+v, want MsgError(log_tampering)", respForged)
	}
	if nPipe, _ := st.GetNode(ctx, "pipe-node"); nPipe == nil || nPipe.Status != core.NodeStatusTampered {
		t.Fatalf("expected pipe-node quarantined on forged signature, got %+v", nPipe)
	}

	// Lower-seq rewrite (< rateLimitedExpectedSeq) while rate-limited MUST ALSO trigger real LOG_TAMPERING!
	tokLow, _ := srv.CreateJoinToken("lowseq-node")
	_, privLow, _ := GenerateKeyPair()
	chainLow := makeChain("lowseq-node", privLow, 4)
	lowConn, _ := dialAndHello(t, ctx, wsURL, "lowseq-node", tokLow, privLow, sha)
	defer lowConn.CloseNow()
	for _, ev := range chainLow[:2] {
		if resp := sendAndRead(lowConn, ev); resp.Type != MsgEventAck {
			t.Fatalf("lowseq %d resp = %+v, want MsgEventAck", ev.Seq, resp)
		}
	}
	if resp := sendAndRead(lowConn, chainLow[2]); resp.Type != MsgError || !strings.Contains(string(resp.Payload), `"rate_limited"`) {
		t.Fatalf("lowseq seq 3 expected rate_limited, got %+v", resp)
	}
	time.Sleep(230 * time.Millisecond)
	// Rewrite seq 1 with a different payload/hash (valid signature, seq 1 < rateLimitedExpectedSeq 3).
	rewriteEv := core.SignedEvent{
		Seq:         1,
		NodeID:      "lowseq-node",
		EventType:   "signal:rewritten",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"rewritten":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(privLow, &rewriteEv); err != nil {
		t.Fatal(err)
	}
	respRewrite := sendAndRead(lowConn, rewriteEv)
	if respRewrite.Type != MsgError || !strings.Contains(string(respRewrite.Payload), `"log_tampering"`) {
		t.Fatalf("lower-seq rewrite while rateLimitedExpectedSeq=3 got %+v, want MsgError(log_tampering)", respRewrite)
	}
	if nLow, _ := st.GetNode(ctx, "lowseq-node"); nLow == nil || nLow.Status != core.NodeStatusTampered {
		t.Fatalf("expected lowseq-node quarantined on lower-seq rewrite, got %+v", nLow)
	}

	// 3. Sliding-window per-window timeout on dead socket triggers clean reconnect and succeeds on session 2!
	hubPub, hubPriv, _ := GenerateKeyPair()
	var attempts atomic.Int32
	var session2Acked atomic.Int32
	flakyHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, aErr := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if aErr != nil {
			return
		}
		defer conn.CloseNow()
		attempt := attempts.Add(1)
		nonce := fmt.Sprintf("nonce-%d", attempt)
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       nonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}, "")
		_ = wsjson.Write(r.Context(), conn, chEnv)
		var helloEnv Envelope
		if wsjson.Read(r.Context(), conn, &helloEnv) != nil {
			return
		}
		var hp HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hp)
		ackPayload := HelloAckPayload{
			Accepted:    true,
			NodeID:      hp.NodeID,
			ClientNonce: hp.ClientNonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hp.NodeID, ackPayload, SignBytes(hubPriv, canonicalHelloAckBytes(ackPayload)))
		_ = wsjson.Write(r.Context(), conn, ackEnv)

		if attempt == 1 {
			// Blackhole all replay frames without sending MsgEventAck -> must hit replayWindowTimeout!
			for {
				var env Envelope
				if wsjson.Read(r.Context(), conn, &env) != nil {
					return
				}
			}
		}
		// Session 2: ACK every replayed event cleanly.
		for {
			var env Envelope
			if wsjson.Read(r.Context(), conn, &env) != nil {
				return
			}
			if env.Type == MsgEvent {
				var ev core.SignedEvent
				_ = json.Unmarshal(env.Payload, &ev)
				ack := EventAckPayload{
					NodeID:       hp.NodeID,
					AckSeq:       uint64(ev.Seq),
					AckHash:      ev.Hash,
					SessionNonce: nonce,
					TS:           time.Now().UTC(),
				}
				eAck, _ := marshalEnvelope(MsgEventAck, "", hp.NodeID, ack, SignBytes(hubPriv, canonicalEventAckBytes(ack)))
				_ = wsjson.Write(r.Context(), conn, eAck)
				session2Acked.Add(1)
			}
		}
	}))
	defer flakyHub.Close()

	_, winPriv, _ := GenerateKeyPair()
	winClient, err := NewNodeClient(ClientConfig{
		HubURL:            "ws" + strings.TrimPrefix(flakyHub.URL, "http") + "/ws",
		NodeID:            "window-timeout-node",
		NodeName:          "window-timeout-node",
		PrivateKey:        winPriv,
		PinnedHubFP:       PubKeyFingerprint(hubPub),
		AllowInsecureWS:   true,
		BufferSize:        64,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	winClient.mu.Lock()
	winClient.replayWindowTimeout = 120 * time.Millisecond
	winClient.mu.Unlock()
	for i := 1; i <= 20; i++ {
		_, _ = winClient.EnqueueEvent(ctx, "signal:win", map[string]any{"i": i})
	}
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan struct{})
	go func() {
		defer close(wDone)
		_ = winClient.Run(wCtx)
	}()
	defer func() {
		wCancel()
		<-wDone
	}()
	waitForCondition(t, 5*time.Second, func() bool {
		return attempts.Load() >= 2 && winClient.Connected() && winClient.AckedSeq() == 20 && session2Acked.Load() == 20
	}, "dead-socket replay window timed out and reconnected cleanly to deliver all 20 events")
}

func TestHigh6_DoubleEscapedPayloadCapAndBoundedWALReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Adversarial payloads that are < 1.5 MiB raw OR > 2 MiB raw, filled with double-escaped
	//    characters ('"', '\\', '<', '\x00'): marshaled Envelope MUST stay <= maxWSMessageBytes - 64 KiB
	//    and marshaled walEntry MUST stay <= 1.5 MiB!
	cases := []struct {
		name string
		raw  []byte
	}{
		{
			name: "1.4MiB_quotes_and_backslashes",
			raw:  []byte(`{"evil":"` + strings.Repeat(`\"`, 700*1024) + `"}`),
		},
		{
			name: "1.4MiB_control_chars_and_html",
			raw:  []byte(`{"evil":"` + strings.Repeat(`\u0000<>`, 180*1024) + `"}`),
		},
		{
			name: "3MiB_raw_quotes",
			raw:  []byte(`{"huge":"` + strings.Repeat(`\"`, 1536*1024) + `"}`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capped := capEventPayloadJSON("poison-node-01", "MAYDAY_ALERT", tc.raw)
			if !eventPayloadFitsBounds("poison-node-01", "MAYDAY_ALERT", capped) {
				t.Fatalf("capped payload (%d bytes) failed eventPayloadFitsBounds", len(capped))
			}
			_, priv, _ := GenerateKeyPair()
			ev := core.SignedEvent{
				Seq:         999999,
				NodeID:      "poison-node-01",
				EventType:   "MAYDAY_ALERT",
				PrevHash:    GenesisHash,
				PayloadJSON: capped,
				TS:          time.Now().UTC(),
			}
			if err := SignEvent(priv, &ev); err != nil {
				t.Fatal(err)
			}
			env, err := marshalEnvelope(MsgMayday, "poison-node-01-999999", "poison-node-01", ev, ev.Signature)
			if err != nil {
				t.Fatal(err)
			}
			envJSON, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			if len(envJSON) > maxWSMessageBytes-64*1024 {
				t.Fatalf("marshaled Envelope size = %d, exceeds limit %d", len(envJSON), maxWSMessageBytes-64*1024)
			}
			walEvJSON, err := json.Marshal(walEntry{Kind: "event", NodeID: "poison-node-01", Event: &ev, IsMayday: true})
			if err != nil {
				t.Fatal(err)
			}
			if len(walEvJSON) > maxWALEntryBytes {
				t.Fatalf("marshaled walEntry(event) size = %d, exceeds 1.5 MiB limit %d", len(walEvJSON), maxWALEntryBytes)
			}
			walMDJSON, err := json.Marshal(walEntry{
				Kind:        "mayday_pending",
				NodeID:      "poison-node-01",
				MaydayID:    newMaydayID(),
				EventType:   "MAYDAY_ALERT",
				PayloadJSON: capped,
				TS:          ev.TS,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(walMDJSON) > maxWALEntryBytes {
				t.Fatalf("marshaled walEntry(mayday_pending) size = %d, exceeds 1.5 MiB limit %d", len(walMDJSON), maxWALEntryBytes)
			}
		})
	}

	// 2. End-to-end delivery of a double-escaped >1.4 MiB payload over real WebSocket to Hub Server.
	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New(), WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("big-ev-node")
	_, priv, _ := GenerateKeyPair()
	walPath := filepath.Join(t.TempDir(), "pending_events.jsonl")
	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "big-ev-node",
		NodeName:          "big-ev-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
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
	waitForCondition(t, 4*time.Second, client.Connected, "big-ev-node connected")

	evilPayload := map[string]string{
		"quotes": strings.Repeat(`"\"<>`, 300*1024),
	}
	ev, err := client.EnqueueEvent(ctx, "signal", evilPayload)
	if err != nil {
		t.Fatalf("EnqueueEvent(double-escaped poison pill): %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return client.AckedSeq() >= ev.Seq
	}, "double-escaped huge event ingested and acked by Hub")

	// 3. loadPendingWAL MUST survive a 5 MiB oversized corrupt line without aborting recovery!
	wal2 := filepath.Join(t.TempDir(), "oversized_wal.jsonl")
	ev1 := core.SignedEvent{Seq: 1, NodeID: "wal-node", EventType: "signal", PrevHash: GenesisHash, PayloadJSON: `{"i":1}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev1)
	ev3 := core.SignedEvent{Seq: 3, NodeID: "wal-node", EventType: "signal", PrevHash: "gap-prev", PayloadJSON: `{"i":3}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev3)

	line1, _ := json.Marshal(walEntry{Kind: "event", NodeID: "wal-node", Event: &ev1})
	oversizedLine := bytes.Repeat([]byte("X"), 5*1024*1024) // 5 MiB > maxWALLineBytes (4 MiB)
	line3, _ := json.Marshal(walEntry{Kind: "event", NodeID: "wal-node", Event: &ev3})
	mdLine, _ := json.Marshal(walEntry{Kind: "mayday_pending", NodeID: "wal-node", MaydayID: "md-dup-1", EventType: "MAYDAY_X", PayloadJSON: `{}`, TS: time.Now().UTC()})

	var walBuf bytes.Buffer
	walBuf.Write(line1)
	walBuf.WriteByte('\n')
	walBuf.Write(oversizedLine)
	walBuf.WriteByte('\n')
	walBuf.Write(line3)
	walBuf.WriteByte('\n')
	walBuf.Write(mdLine)
	walBuf.WriteByte('\n')
	walBuf.Write(mdLine) // duplicate MaydayID must be deduplicated
	walBuf.WriteByte('\n')
	if err := os.WriteFile(wal2, walBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	evs, maydays, _ := loadPendingWAL(wal2, "wal-node", 0, 100, slog.Default())
	if len(evs) != 2 || evs[0].Seq != 1 || evs[1].Seq != 3 {
		t.Fatalf("loadPendingWAL failed to survive 5 MiB oversized line: got %d events (%+v), want seq 1 and seq 3", len(evs), evs)
	}
	if len(maydays) != 1 || maydays[0].id != "md-dup-1" {
		t.Fatalf("loadPendingWAL failed to deduplicate MaydayID after oversized line: got %+v", maydays)
	}
}

func TestMedium_RechainPreHandshakeFixesInternalWALGap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		OnTamper: func(context.Context, core.NodeInfo, string) {
			tamperCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("gap-wal-node")
	_, priv, _ := GenerateKeyPair()

	// Seed WAL with seq 1, corrupt line (simulating lost seq 2), seq 3, seq 4!
	// Note all[0] IS seq 1 with GenesisHash, so old code skipped re-chaining and triggered LOG_TAMPERING!
	dir := t.TempDir()
	walPath := filepath.Join(dir, "pending_events.jsonl")
	ev1 := core.SignedEvent{Seq: 1, NodeID: "gap-wal-node", EventType: "signal", PrevHash: GenesisHash, PayloadJSON: `{"n":1}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev1)
	ev2 := core.SignedEvent{Seq: 2, NodeID: "gap-wal-node", EventType: "signal", PrevHash: ev1.Hash, PayloadJSON: `{"n":2}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev2)
	ev3 := core.SignedEvent{Seq: 3, NodeID: "gap-wal-node", EventType: "signal", PrevHash: ev2.Hash, PayloadJSON: `{"n":3}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev3)
	ev4 := core.SignedEvent{Seq: 4, NodeID: "gap-wal-node", EventType: "signal", PrevHash: ev3.Hash, PayloadJSON: `{"n":4}`, TS: time.Now().UTC()}
	_ = SignEvent(priv, &ev4)

	b1, _ := json.Marshal(walEntry{Kind: "event", NodeID: "gap-wal-node", Event: &ev1})
	b3, _ := json.Marshal(walEntry{Kind: "event", NodeID: "gap-wal-node", Event: &ev3})
	b4, _ := json.Marshal(walEntry{Kind: "event", NodeID: "gap-wal-node", Event: &ev4})
	content := string(b1) + "\n{corrupt-seq2-line\n" + string(b3) + "\n" + string(b4) + "\n"
	if err := os.WriteFile(walPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "gap-wal-node",
		NodeName:          "gap-wal-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		WALPath:           walPath,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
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

	waitForCondition(t, 4*time.Second, func() bool {
		return client.Connected() && client.AckedSeq() == 3
	}, "internal WAL gap re-chained into contiguous seq 1..3 and acked")

	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected LOG_TAMPERING alerts: %d", tamperCount.Load())
	}
	n, err := st.GetNode(ctx, "gap-wal-node")
	if err != nil || n.Status != core.NodeStatusOnline {
		t.Fatalf("node status = %+v (err=%v), want online", n, err)
	}
}

func TestMedium_FutureEventTSClosesSessionAndClientResyncsWithoutFalseTampering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		OnTamper: func(context.Context, core.NodeInfo, string) {
			tamperCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("5", 64)
	tok, _ := srv.CreateJoinToken("future-node")
	_, priv, _ := GenerateKeyPair()

	// 1. Hub side: reject future_event_ts AND close WS cleanly so subsequent pipelined events
	//    cannot hit false LOG_TAMPERING!
	conn, _ := dialAndHello(t, ctx, wsURL, "future-node", tok, priv, sha)
	defer conn.CloseNow()

	futureEv := core.SignedEvent{
		Seq:         1,
		NodeID:      "future-node",
		EventType:   "signal",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"clock":"skewed"}`,
		TS:          time.Now().UTC().Add(20 * time.Minute),
	}
	_ = SignEvent(priv, &futureEv)
	fEnv, _ := marshalEnvelope(MsgEvent, "f1", "future-node", futureEv, futureEv.Signature)
	if err := wsjson.Write(ctx, conn, fEnv); err != nil {
		t.Fatal(err)
	}
	var errEnv Envelope
	if err := wsjson.Read(ctx, conn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected future_event_ts MsgError, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "future_event_ts" {
		t.Fatalf("error code = %q, want future_event_ts", ep.Code)
	}
	// Verify Hub closed the WS session after sending future_event_ts!
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	var extra Envelope
	if closeErr := wsjson.Read(readCtx, conn, &extra); closeErr == nil {
		t.Fatalf("expected WS closed after future_event_ts, got frame %+v", extra)
	}
	readCancel()

	// 2. Client side: NodeClient with a future-stamped buffered event receives future_event_ts,
	//    reconnects, clamps future timestamp, re-chains, and delivers cleanly with ZERO LOG_TAMPERING!
	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "future-node",
		NodeName:          "future-node",
		PrivateKey:        priv,
		BinarySHA256:      sha,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pre-load a future-dated event at seq 1 in client's ring (simulating a brief RTC jump before NTP).
	client.mu.Lock()
	client.ring.push(futureEv)
	client.lastSeq = futureEv.Seq
	client.lastHash = futureEv.Hash
	client.mu.Unlock()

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

	waitForCondition(t, 4*time.Second, func() bool {
		return client.Connected() && client.AckedSeq() >= 1
	}, "client recovered from future_event_ts via reconnect + timestamp clamp")

	ev2, err := client.EnqueueEvent(ctx, "signal", map[string]any{"after": "ntp_sync"})
	if err != nil {
		t.Fatalf("EnqueueEvent after future_event_ts recovery: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return client.AckedSeq() >= ev2.Seq
	}, "subsequent event after future_event_ts acked cleanly")

	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected false LOG_TAMPERING alerts: %d", tamperCount.Load())
	}
	n, _ := st.GetNode(ctx, "future-node")
	if n == nil || n.Status != core.NodeStatusOnline {
		t.Fatalf("node status = %+v, want online", n)
	}
}

func TestMedium_MaydayWALRaceDedupAndSizeCap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Concurrent SendMayday + compactWAL stress under -race: zero races, unique MaydayIDs, bounded WAL!
	dir := t.TempDir()
	walPath := filepath.Join(dir, "pending_events.jsonl")
	_, priv, _ := GenerateKeyPair()
	c, err := NewNodeClient(ClientConfig{
		HubURL:          "ws://127.0.0.1:1/ws",
		NodeID:          "md-race-node",
		NodeName:        "md-race-node",
		PrivateKey:      priv,
		WALPath:         walPath,
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.walMaxBytes = 12 * 1024 // 12 KiB test cap

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				_ = c.SendMayday(ctx, "MAYDAY_FLOOD", map[string]any{
					"worker": worker,
					"i":      i,
					"pad":    strings.Repeat("z", 128),
				})
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			c.compactWAL()
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	_ = c.Close()

	fi, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat WAL: %v", err)
	}
	if fi.Size() > c.walMaxBytes {
		t.Fatalf("offline WAL exceeded cap: size=%d, max=%d", fi.Size(), c.walMaxBytes)
	}

	_, loadedMDs, _ := loadPendingWAL(walPath, "md-race-node", 0, 100, slog.Default())
	if len(loadedMDs) == 0 {
		t.Fatal("expected surviving priority MAYDAYs in capped WAL")
	}
	seenIDs := make(map[string]struct{}, len(loadedMDs))
	for _, pm := range loadedMDs {
		if pm.id == "" {
			t.Fatal("expected non-empty unique MaydayID on persisted pending MAYDAY")
		}
		if _, dup := seenIDs[pm.id]; dup {
			t.Fatalf("duplicate MaydayID %q found in compacted WAL", pm.id)
		}
		seenIDs[pm.id] = struct{}{}
	}

	// 2. End-to-end: promoted & acked MAYDAY must NEVER resurrect on restart!
	st := store.NewMemoryStore()
	defer st.Close()
	var maydayDeliveries atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		OnMayday: func(context.Context, core.NodeInfo, core.SignedEvent) {
			maydayDeliveries.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, _ := srv.CreateJoinToken("md-no-resurrect")
	_, priv2, _ := GenerateKeyPair()
	dir2 := t.TempDir()
	keyPath2 := filepath.Join(dir2, "keys", "node.key")
	walPath2 := filepath.Join(dir2, "pending_events.jsonl")

	c2, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "md-no-resurrect",
		NodeName:          "md-no-resurrect",
		JoinToken:         tok,
		PrivateKey:        priv2,
		KeyPath:           keyPath2,
		WALPath:           walPath2,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Enqueue one MAYDAY while offline.
	if err := c2.SendMayday(ctx, "MAYDAY_ONCE", map[string]any{"k": "v"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("expected ErrNotConnected while offline, got %v", err)
	}
	c2Ctx, c2Cancel := context.WithCancel(ctx)
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		_ = c2.Run(c2Ctx)
	}()
	waitForCondition(t, 4*time.Second, func() bool {
		return c2.Connected() && c2.AckedSeq() == 1 && maydayDeliveries.Load() == 1
	}, "offline MAYDAY promoted, delivered once, and acked")
	c2Cancel()
	<-c2Done
	_ = c2.Close()

	// Restart client from same KeyPath + WALPath: MAYDAY MUST NOT resurrect!
	c2Restart, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "md-no-resurrect",
		NodeName:          "md-no-resurrect",
		PrivateKey:        priv2,
		KeyPath:           keyPath2,
		WALPath:           walPath2,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c2Restart.BufferedCount(); got != 0 {
		t.Fatalf("acked MAYDAY resurrected in WAL after restart: buffered=%d", got)
	}
}

func TestV050_Medium28_FastClockAndPendingMaydayClampNoReconnectLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Direct unit check: promoteMaydaysLocked clamps future pendingMayday TS.
	_, directPriv, _ := GenerateKeyPair()
	directClient, err := NewNodeClient(ClientConfig{
		HubURL:          "ws://127.0.0.1:1/ws",
		NodeID:          "direct-clamp-node",
		NodeName:        "direct-clamp-node",
		PrivateKey:      directPriv,
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	directClient.eventMu.Lock()
	directClient.mu.Lock()
	directClient.maydayQueue = append(directClient.maydayQueue, pendingMayday{
		id:          "md-future-direct",
		eventType:   "MAYDAY_TAMPER",
		payloadJSON: `{"reason":"rtc_jump"}`,
		ts:          now.Add(30 * time.Minute),
	})
	promoted, needAck := directClient.promoteMaydaysLocked(0, GenesisHash)
	evs := directClient.ring.all()
	directClient.mu.Unlock()
	directClient.eventMu.Unlock()
	if promoted != 1 || needAck || len(evs) != 1 {
		t.Fatalf("promoteMaydaysLocked = (%d, %v, len=%d), want (1, false, 1)", promoted, needAck, len(evs))
	}
	if evs[0].TS.After(time.Now().UTC().Add(5 * time.Second)) {
		t.Fatalf("promoted MAYDAY TS was not clamped: %v", evs[0].TS)
	}

	// 2. End-to-end: persistently fast local clock (+20m) with BOTH queued offline pendingMayday
	//    AND normal offline event connects, syncs Hub clock, clamps timestamps, delivers cleanly
	//    with ZERO reconnect loop and ZERO LOG_TAMPERING, and continues delivering live events.
	st := store.NewMemoryStore()
	defer st.Close()
	var tamperCount atomic.Int32
	var maydayCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		OnTamper: func(context.Context, core.NodeInfo, string) {
			tamperCount.Add(1)
		},
		OnMayday: func(context.Context, core.NodeInfo, core.SignedEvent) {
			maydayCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("7", 64)
	tok, err := srv.CreateJoinToken("fast-clock-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := GenerateKeyPair()

	var clockSkewMu sync.Mutex
	clockSkew := 20 * time.Minute // Node local RTC is 20 minutes AHEAD of Hub!

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "fast-clock-node",
		NodeName:          "fast-clock-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		BinarySHA256:      sha,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	client.nowFn = func() time.Time {
		clockSkewMu.Lock()
		d := clockSkew
		clockSkewMu.Unlock()
		return time.Now().Add(d)
	}
	client.mu.Unlock()

	// Enqueue both a normal offline event AND a priority offline MAYDAY while clock is +20m fast.
	if _, err := client.EnqueueEvent(ctx, "signal", map[string]any{"phase": "offline_fast_clock"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("offline EnqueueEvent err = %v, want ErrNotConnected", err)
	}
	if err := client.SendMayday(ctx, "MAYDAY_FAST_CLOCK", map[string]any{"phase": "offline_mayday"}); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("offline SendMayday err = %v, want ErrNotConnected", err)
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

	waitForCondition(t, 4*time.Second, func() bool {
		return client.Connected() && client.AckedSeq() >= 2 && maydayCount.Load() >= 1
	}, "fast-clock client synced clock, clamped pendingMayday + ring event, and delivered cleanly")

	// Live events while clock is STILL +20m fast must succeed cleanly without future_event_ts loop.
	evLive, err := client.EnqueueEvent(ctx, "signal", map[string]any{"phase": "live_still_fast"})
	if err != nil {
		t.Fatalf("live EnqueueEvent on fast clock: %v", err)
	}
	if err := client.SendMayday(ctx, "MAYDAY_LIVE_FAST", map[string]any{"phase": "live_mayday"}); err != nil {
		t.Fatalf("live SendMayday on fast clock: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return client.AckedSeq() >= evLive.Seq+1 && maydayCount.Load() >= 2
	}, "live events + MAYDAY delivered cleanly on persistently fast clock")

	// 3. Sudden mid-session RTC jump (+45m additional skew while already connected!):
	//    Hub rejects with future_event_ts -> client updates Hub clock offset, reconnects,
	//    clamps both ring + pendingMayday, and recovers cleanly without looping!
	clockSkewMu.Lock()
	clockSkew = 65 * time.Minute
	clockSkewMu.Unlock()

	evJump, _ := client.EnqueueEvent(ctx, "signal", map[string]any{"phase": "sudden_rtc_jump"})
	if evJump == nil {
		t.Fatal("expected signed event from EnqueueEvent during sudden RTC jump")
	}
	waitForCondition(t, 5*time.Second, func() bool {
		return client.Connected() && client.AckedSeq() >= evJump.Seq
	}, "client recovered cleanly from sudden mid-session +45m RTC jump")

	evAfterJump, err := client.EnqueueEvent(ctx, "signal", map[string]any{"phase": "post_jump"})
	if err != nil {
		t.Fatalf("EnqueueEvent after sudden jump recovery: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return client.AckedSeq() >= evAfterJump.Seq
	}, "post-jump event acked cleanly")

	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected LOG_TAMPERING alerts during fast-clock recovery: %d", tamperCount.Load())
	}
	persistedEvs, err := st.ListSignedEvents(ctx, "fast-clock-node", 0, 100)
	if err != nil {
		t.Fatalf("ListSignedEvents: %v", err)
	}
	maxAllowed := time.Now().UTC().Add(maxFutureEventSkew)
	for _, pev := range persistedEvs {
		if pev.TS.After(maxAllowed) {
			t.Fatalf("persisted event seq=%d has unclamped future TS %v (max=%v)", pev.Seq, pev.TS, maxAllowed)
		}
	}
}

func TestV050_Medium31_MaydayPendingSurvivesWALSaturation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	walPath := filepath.Join(dir, "pending_events.jsonl")

	_, priv, _ := GenerateKeyPair()
	c, err := NewNodeClient(ClientConfig{
		HubURL:          "ws://127.0.0.1:1/ws",
		NodeID:          "wal-sat-node",
		NodeName:        "wal-sat-node",
		PrivateKey:      priv,
		WALPath:         walPath,
		BufferSize:      200,
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Small test WAL cap (6 KiB) so normal traffic easily saturates it multiple times.
	c.walMaxBytes = 6 * 1024

	// Queue 5 critical priority MAYDAY alerts while offline (~1.5 KiB total).
	const numMaydays = 5
	for i := 0; i < numMaydays; i++ {
		if err := c.SendMayday(ctx, "MAYDAY_TAMPER", map[string]any{
			"alert_index": i,
			"file":        fmt.Sprintf("/etc/vigil/secret-%d", i),
		}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("SendMayday %d err = %v, want ErrNotConnected", i, err)
		}
	}

	// Flood the offline WAL with 60 large normal events (~40 KiB total, >6x the 6 KiB cap!).
	const numNormal = 60
	for i := 1; i <= numNormal; i++ {
		if _, err := c.EnqueueEvent(ctx, "normal_signal", map[string]any{
			"idx": i,
			"pad": strings.Repeat("x", 320),
		}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("EnqueueEvent %d err = %v, want ErrNotConnected", i, err)
		}
	}

	// Force explicit compaction via Close().
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	fi, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat WAL: %v", err)
	}
	if fi.Size() > c.walMaxBytes {
		t.Fatalf("compacted WAL exceeded cap: size=%d max=%d", fi.Size(), c.walMaxBytes)
	}

	loadedEvs, loadedMaydays, _ := loadPendingWAL(walPath, "wal-sat-node", 0, 200, slog.Default())
	if len(loadedMaydays) != numMaydays {
		t.Fatalf("surviving mayday_pending count = %d, want ALL %d (normal traffic must NEVER evict mayday_pending!)", len(loadedMaydays), numMaydays)
	}
	for i, pm := range loadedMaydays {
		wantSub := fmt.Sprintf(`"alert_index":%d`, i)
		if !strings.Contains(pm.payloadJSON, wantSub) {
			t.Fatalf("mayday[%d] payload = %q, expected %q", i, pm.payloadJSON, wantSub)
		}
	}

	// Surviving ring events must be non-empty, strictly contiguous newest suffix ending at numNormal!
	if len(loadedEvs) == 0 {
		t.Fatal("expected newest normal ring events to fill remaining WAL budget")
	}
	if loadedEvs[len(loadedEvs)-1].Seq != numNormal {
		t.Fatalf("newest surviving WAL event seq = %d, want %d (must keep newest ringEvs, not oldest)", loadedEvs[len(loadedEvs)-1].Seq, numNormal)
	}
	for i := 1; i < len(loadedEvs); i++ {
		if loadedEvs[i].Seq != loadedEvs[i-1].Seq+1 {
			t.Fatalf("surviving WAL events are not contiguous: seq[%d]=%d seq[%d]=%d", i-1, loadedEvs[i-1].Seq, i, loadedEvs[i].Seq)
		}
	}
	if len(loadedEvs) >= numNormal {
		t.Fatalf("expected WAL saturation to evict oldest normal events, kept %d/%d", len(loadedEvs), numNormal)
	}
}

func TestV050_CronJobsSnapshotTelemetryDeepCopyAndSanitization(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("c", 64)
	tok, err := srv.CreateJoinToken("cron-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, _ := GenerateKeyPair()

	client, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "cron-node",
		NodeName:          "cron-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		BinarySHA256:      sha,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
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

	waitForCondition(t, 4*time.Second, client.Connected, "cron-node connected")

	// 1. SendTelemetry deep-copies snap.CronJobs (caller can mutate original slice safely)
	//    AND Hub clamps >500 entries, overwrites spoofed NodeID, and clamps long UTF-8 strings.
	longEmojiCmd := strings.Repeat("🔥", 700) // 2800 bytes (> maxCronCommandBytes=2048), multi-byte UTF-8!
	cronJobs := make([]core.CronJob, 620)
	for i := range cronJobs {
		if i == 0 {
			cronJobs[i] = core.CronJob{
				NodeID:     "spoofed-other-node",
				Kind:       strings.Repeat("k", 100),
				Source:     strings.Repeat("s", 400),
				Schedule:   strings.Repeat("*", 200),
				User:       strings.Repeat("u", 120),
				Command:    longEmojiCmd,
				FilePath:   "/" + strings.Repeat("p", 700),
				NextRun:    strings.Repeat("n", 120),
				Suspicious: true,
				RiskReason: strings.Repeat("r", 800),
			}
		} else {
			cronJobs[i] = core.CronJob{
				NodeID:     "spoofed-other-node",
				Kind:       "cron",
				Source:     "/etc/crontab",
				Schedule:   "*/5 * * * *",
				User:       "root",
				Command:    fmt.Sprintf("/usr/local/bin/job-%d.sh", i),
				Suspicious: i%2 == 0,
			}
		}
	}
	snap := &core.NodeSnapshot{
		NodeID:      "spoofed-snap-node",
		CronJobs:    cronJobs,
		CollectedAt: time.Now().UTC(),
	}
	if err := client.SendTelemetry(ctx, snap, nil, nil); err != nil {
		t.Fatalf("SendTelemetry with CronJobs: %v", err)
	}
	// Mutate caller's original slice immediately to prove deep-copy isolation.
	snap.CronJobs[0].Command = "mutated-by-caller"
	// Also verify original snap.CronJobs[0].NodeID was NOT mutated in place by SendTelemetry.
	if snap.CronJobs[1].NodeID != "spoofed-other-node" {
		t.Fatalf("SendTelemetry mutated caller's CronJobs slice in place: %q", snap.CronJobs[1].NodeID)
	}

	waitForCondition(t, 4*time.Second, func() bool {
		got, err := st.GetNodeSnapshot(ctx, "cron-node")
		return err == nil && got != nil && len(got.CronJobs) > 0
	}, "hub persisted sanitized CronJobs snapshot")

	got, err := st.GetNodeSnapshot(ctx, "cron-node")
	if err != nil {
		t.Fatalf("GetNodeSnapshot: %v", err)
	}
	if got.NodeID != "cron-node" {
		t.Fatalf("snapshot NodeID = %q, want cron-node", got.NodeID)
	}
	if len(got.CronJobs) != maxSnapshotCronJobs {
		t.Fatalf("sanitized CronJobs count = %d, want clamped %d", len(got.CronJobs), maxSnapshotCronJobs)
	}
	for i, entry := range got.CronJobs {
		if entry.NodeID != "cron-node" {
			t.Fatalf("CronJob[%d].NodeID = %q, want overwritten cron-node", i, entry.NodeID)
		}
	}
	cj := got.CronJobs[0]
	if len(cj.Kind) > maxCronKindBytes ||
		len(cj.Source) > maxCronSourceBytes ||
		len(cj.Schedule) > maxCronScheduleBytes ||
		len(cj.User) > maxCronUserBytes ||
		len(cj.Command) > maxCronCommandBytes ||
		len(cj.FilePath) > maxCronFilePathBytes ||
		len(cj.NextRun) > maxCronNextRunBytes ||
		len(cj.RiskReason) > maxCronRiskReasonBytes {
		t.Fatalf("CronJob string fields exceeded safety bounds: %+v", cj)
	}
	if !utf8.ValidString(cj.Command) {
		t.Fatalf("clamped CronJob.Command split multi-byte UTF-8 rune: %q", cj.Command)
	}
	if !strings.HasPrefix(cj.Command, "🔥") {
		t.Fatalf("expected CronJob.Command to preserve UTF-8 prefix, got %q", cj.Command)
	}

	// Verify wire serialization preserved exact non-mutated payload.
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "mutated-by-caller") {
		t.Fatal("caller mutation leaked into transmitted CronJobs snapshot")
	}
}
