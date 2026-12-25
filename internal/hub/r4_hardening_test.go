package hub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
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

func TestFailClosedTamperClearingOnDBError(t *testing.T) {
	ctx := context.Background()
	st := &transientFailStore{
		MemoryStore: store.NewMemoryStore(),
	}
	defer st.Close()

	sha := strings.Repeat("b", 64)
	node := &core.NodeInfo{
		ID:           "tampered-node",
		Name:         "tampered-node",
		Status:       core.NodeStatusTampered,
		BinarySHA256: sha,
		UpdatedAt:    time.Now().UTC(),
	}
	if err := st.UpsertNode(ctx, node); err != nil {
		t.Fatal(err)
	}
	// Persist an open non-binary tamper incident (log_tampering).
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-log-tamper",
		NodeID:      "tampered-node",
		Title:       "LOG_TAMPERING",
		Status:      core.IncidentStatusOpen,
		Fingerprint: "log_tampering:tampered-node",
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Inject DB failure on ListIncidents: checkBinarySHA256 MUST fail closed and keep NodeStatusTampered!
	st.mu.Lock()
	st.failListIncErr = errors.New("postgres timeout")
	st.mu.Unlock()

	checkNode := *node
	mismatch, _, _ := srv.checkBinarySHA256(ctx, &checkNode, sha)
	if mismatch {
		t.Fatal("expected matching binary SHA256 not to flag binary mismatch")
	}
	if checkNode.Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: checkBinarySHA256 cleared NodeStatusTampered to %q despite ListIncidents DB error", checkNode.Status)
	}

	// RePinNode MUST also fail closed and keep NodeStatusTampered when ListIncidents errors.
	repinned, err := srv.RePinNode(ctx, "tampered-node", sha)
	if err != nil {
		t.Fatalf("RePinNode: %v", err)
	}
	if repinned.Status != core.NodeStatusTampered {
		t.Fatalf("fail-open bug: RePinNode cleared NodeStatusTampered to %q despite ListIncidents DB error", repinned.Status)
	}

	// Once DB recovers and incident is resolved, checkBinarySHA256 MUST STILL NEVER auto-lift
	// NodeStatusTampered (High #4); ONLY explicit operator RePinNode or UnquarantineNode clears quarantine.
	st.mu.Lock()
	st.failListIncErr = nil
	st.mu.Unlock()
	if err := st.UpdateIncidentStatus(ctx, "inc-log-tamper", core.IncidentStatusResolved); err != nil {
		t.Fatal(err)
	}
	srv.checkBinarySHA256(ctx, &checkNode, sha)
	if checkNode.Status != core.NodeStatusTampered {
		t.Fatalf("High #4 fail-open bug: checkBinarySHA256 auto-lifted NodeStatusTampered to %q", checkNode.Status)
	}
	cleared, err := srv.RePinNode(ctx, "tampered-node", sha)
	if err != nil {
		t.Fatalf("RePinNode after DB recovery: %v", err)
	}
	if cleared.Status == core.NodeStatusTampered {
		t.Fatalf("expected explicit RePinNode to clear NodeStatusTampered once DB healthy and no tamper incidents remain, got %q", cleared.Status)
	}
}

func TestHealthEndpointPingsStore(t *testing.T) {
	st := &transientFailStore{
		MemoryStore: store.NewMemoryStore(),
	}
	defer st.Close()

	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Healthy DB -> HTTP 200 {"ok": true, "hub_pubkey": ...}
	req1 := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("healthy /health status = %d, want 200 (body=%s)", rec1.Code, rec1.Body.String())
	}
	var okBody map[string]any
	if err := json.Unmarshal(rec1.Body.Bytes(), &okBody); err != nil || okBody["ok"] != true {
		t.Fatalf("unexpected healthy /health JSON: %s", rec1.Body.String())
	}

	// 2. Unreachable DB -> HTTP 503 {"ok": false, "db": "unreachable"}
	st.mu.Lock()
	st.pingErr = errors.New("dial tcp 127.0.0.1:5432: connection refused")
	st.mu.Unlock()

	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy /health status = %d, want 503 (body=%s)", rec2.Code, rec2.Body.String())
	}
	var errBody map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("invalid 503 JSON: %v (%s)", err, rec2.Body.String())
	}
	if errBody["ok"] != false || errBody["db"] != "unreachable" {
		t.Fatalf("unexpected 503 /health body: %+v", errBody)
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

func TestHubIgnoresNodeSelfReportedCloudInstanceID(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("deputy-node")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bin := strings.Repeat("d", 64)

	dialHello := func(joinTok, provider, instID string) {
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
			JoinToken:       joinTok,
			NodeID:          "deputy-node",
			NodeName:        "deputy-node",
			PubKey:          EncodePublicKey(pub),
			Nonce:           ch.Nonce,
			ClientNonce:     "cn-deputy",
			BinarySHA256:    bin,
			CloudProvider:   provider,
			CloudInstanceID: instID,
		}
		helloEnv, _ := marshalEnvelope(MsgHello, "", "deputy-node", hello, SignBytes(priv, canonicalHelloBytes(hello)))
		if err := wsjson.Write(ctx, conn, helloEnv); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		var ackEnv Envelope
		if err := wsjson.Read(ctx, conn, &ackEnv); err != nil || ackEnv.Type != MsgHelloAck {
			t.Fatalf("read hello_ack: %+v %v", ackEnv, err)
		}
	}

	// 1. Fresh enrollment: node self-reports Hub's own Hetzner instance ID -> MUST be ignored (stored blank).
	dialHello(tok, "hetzner", "999999")
	n1, err := st.GetNode(ctx, "deputy-node")
	if err != nil {
		t.Fatal(err)
	}
	if n1.CloudProvider != "" || n1.CloudInstanceID != "" {
		t.Fatalf("enroll accepted self-reported cloud binding: provider=%q instance_id=%q, want both empty",
			n1.CloudProvider, n1.CloudInstanceID)
	}

	// 2. Reconnect while Hub binding is still blank: node self-reports peer DB ID -> MUST remain blank.
	dialHello("", "proxmox", "pve1/qemu/200")
	n2, err := st.GetNode(ctx, "deputy-node")
	if err != nil {
		t.Fatal(err)
	}
	if n2.CloudProvider != "" || n2.CloudInstanceID != "" {
		t.Fatalf("reconnect populated blank cloud binding from node: provider=%q instance_id=%q, want both empty",
			n2.CloudProvider, n2.CloudInstanceID)
	}

	// 3. Hub operator explicitly binds authoritative cloud identity in Store; reconnect MUST preserve it.
	if err := st.SetNodeCloudBinding(ctx, "deputy-node", "proxmox", "pve1/qemu/101"); err != nil {
		t.Fatal(err)
	}
	dialHello("", "hetzner", "999999")
	n3, err := st.GetNode(ctx, "deputy-node")
	if err != nil {
		t.Fatal(err)
	}
	if n3.CloudProvider != "proxmox" || n3.CloudInstanceID != "pve1/qemu/101" {
		t.Fatalf("reconnect overwrote Hub-operator-assigned cloud binding: provider=%q instance_id=%q, want proxmox / pve1/qemu/101",
			n3.CloudProvider, n3.CloudInstanceID)
	}
}

func TestNodeClientPrePinnedTLSBlocksMITMBeforeSendingJoinToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Legitimate Auto-TLS Hub with 10-year Root CA + leaf chain.
	realTLSDir := t.TempDir()
	realTLS, realCAFP, _, err := NewAutoTLSServerConfig(realTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig(real): %v", err)
	}
	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{Store: st, Bus: bus.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	startTLSServer := func(handler http.Handler, cfg *tls.Config) (string, func()) {
		ln, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatalf("listen: %v", lErr)
		}
		httpSrv := &http.Server{
			Handler:   handler,
			TLSConfig: cfg,
		}
		go func() {
			_ = httpSrv.ServeTLS(ln, "", "")
		}()
		return "https://" + ln.Addr().String(), func() {
			_ = httpSrv.Close()
			_ = ln.Close()
		}
	}

	realURL, closeReal := startTLSServer(srv.Handler(), realTLS)
	defer closeReal()

	// 2. Rogue MITM server with its own Auto-TLS CA + leaf chain.
	mitmTLSDir := t.TempDir()
	mitmTLS, _, _, err := NewAutoTLSServerConfig(mitmTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("NewAutoTLSServerConfig(mitm): %v", err)
	}
	var httpReached atomic.Bool
	var joinTokenSeen atomic.Bool
	mitmURL, closeMITM := startTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpReached.Store(true)
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		var env Envelope
		if err := wsjson.Read(r.Context(), conn, &env); err == nil {
			if strings.Contains(string(env.Payload), "secret-join-tok") {
				joinTokenSeen.Store(true)
			}
		}
	}), mitmTLS)
	defer closeMITM()

	// Also build a forged-chain MITM presenting [rogueLeaf, realHubCA] (invalid signature from realCA).
	realCA, err := realTLS.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || len(realCA.Certificate) < 2 {
		t.Fatalf("load real Hub CA chain: %v", err)
	}
	mitmLeaf, err := mitmTLS.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || len(mitmLeaf.Certificate) < 1 {
		t.Fatalf("load mitm leaf cert: %v", err)
	}
	forgedCert := tls.Certificate{
		Certificate: [][]byte{mitmLeaf.Certificate[0], realCA.Certificate[1]},
		PrivateKey:  mitmLeaf.PrivateKey,
	}
	forgedURL, closeForged := startTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpReached.Store(true)
		http.Error(w, "mitm reached", http.StatusOK)
	}), &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{forgedCert},
	})
	defer closeForged()

	tok, err := srv.CreateJoinToken("pinned-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 3. Pre-pinned client dialing rogue MITM MUST fail during TLS handshake BEFORE HTTP/WS or JoinToken!
	for _, target := range []struct {
		name string
		url  string
	}{
		{"rogue-CA MITM", "wss" + strings.TrimPrefix(mitmURL, "https") + "/ws"},
		{"forged-chain MITM", "wss" + strings.TrimPrefix(forgedURL, "https") + "/ws"},
	} {
		mitmClient, err := NewNodeClient(ClientConfig{
			HubURL:          target.url,
			NodeID:          "pinned-node",
			NodeName:        "pinned-node",
			JoinToken:       "secret-join-tok-" + tok,
			PrivateKey:      priv,
			PinnedHubFP:     srv.Fingerprint(),
			TLSCertFP:       realCAFP,
			AllowInsecureWS: false,
		})
		if err != nil {
			t.Fatalf("NewNodeClient(%s): %v", target.name, err)
		}
		if err := mitmClient.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
			t.Fatalf("%s: expected TLS fingerprint mismatch error, got: %v", target.name, err)
		}
		if httpReached.Load() {
			t.Fatalf("%s: HTTP handler was reached — TLS pin did not abort handshake before HTTP upgrade!", target.name)
		}
		if joinTokenSeen.Load() {
			t.Fatalf("%s: JoinToken was leaked to MITM!", target.name)
		}
	}

	// 4. Same pre-pinned TLSCertFP + JoinToken against the legitimate Hub MUST enroll cleanly.
	realClient, err := NewNodeClient(ClientConfig{
		HubURL:            "wss" + strings.TrimPrefix(realURL, "https") + "/ws",
		NodeID:            "pinned-node",
		NodeName:          "pinned-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		PinnedHubFP:       srv.Fingerprint(),
		TLSCertFP:         realCAFP,
		AllowInsecureWS:   false,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(real): %v", err)
	}
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = realClient.Run(runCtx)
	}()
	defer func() {
		runCancel()
		<-runDone
	}()

	waitForCondition(t, 5*time.Second, realClient.Connected, "pre-pinned client connected to real Hub")
}
