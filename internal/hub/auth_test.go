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

func (stubToolRegistry) Register(core.Tool) {}

func (stubToolRegistry) Get(string) (core.Tool, bool) { return nil, false }

func (stubToolRegistry) List(core.ToolMode) []core.ToolSpec { return nil }

func (stubToolRegistry) ListAll() []core.ToolSpec { return nil }

func (stubToolRegistry) Execute(_ context.Context, call core.ToolCall, _ bool) core.ToolResult {
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: `{"ok":true}`}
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

func TestMidSessionTamperQuarantineAndDispatchCommandGate(t *testing.T) {
	ctx := context.Background()
	st := &countingIncidentStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	srv, err := NewServer(ServerConfig{
		Store:          st,
		Bus:            bus.New(),
		CommandTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	shaGood := strings.Repeat("a", 64)
	shaBad := strings.Repeat("f", 64)

	// 1. Mid-session binary mismatch quarantines live WS, blocks DispatchCommand, and rejects reconnect.
	tok1, _ := srv.CreateJoinToken("mid-bin")
	_, priv1, _ := GenerateKeyPair()
	conn1, nonce1 := dialAndHello(t, ctx, wsURL, "mid-bin", tok1, priv1, shaGood)
	defer conn1.CloseNow()

	sendSignedHeartbeat(t, ctx, conn1, "mid-bin", nonce1, priv1, shaBad, 10, time.Now().UTC())
	var errEnv1 Envelope
	if err := wsjson.Read(ctx, conn1, &errEnv1); err != nil || errEnv1.Type != MsgError {
		t.Fatalf("expected binary_tampered MsgError, got (%+v, %v)", errEnv1, err)
	}
	var ep1 ErrorPayload
	_ = json.Unmarshal(errEnv1.Payload, &ep1)
	if ep1.Code != "binary_tampered" {
		t.Fatalf("code = %q, want binary_tampered", ep1.Code)
	}
	readCtx1, cancel1 := context.WithTimeout(ctx, 2*time.Second)
	var extra1 Envelope
	if closeErr := wsjson.Read(readCtx1, conn1, &extra1); closeErr == nil {
		t.Fatalf("expected quarantined WS to close after binary mismatch, got %+v", extra1)
	}
	cancel1()

	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["mid-bin"]
		srv.mu.RUnlock()
		return !ok
	}, "mid-bin evicted from s.conns")

	if _, err := srv.DispatchCommand(ctx, "mid-bin", core.CommandRequest{Action: "ping"}); !errors.Is(err, ErrNodeTampered) {
		t.Fatalf("DispatchCommand(mid-bin) = %v, want ErrNodeTampered", err)
	}
	// Even with matching binary hash, reconnect MUST be rejected with node_tampered while binary incident is open.
	if err := doSingleHello(ctx, wsURL, "mid-bin", "", priv1, shaGood); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected node_tampered rejection on reconnect with unresolved tamper, got %v", err)
	}

	// 2. Mid-session LOG_TAMPERING quarantines live WS, blocks DispatchCommand, and rejects reconnect with node_tampered.
	tok2, _ := srv.CreateJoinToken("mid-log")
	_, priv2, _ := GenerateKeyPair()
	conn2, _ := dialAndHello(t, ctx, wsURL, "mid-log", tok2, priv2, shaGood)
	defer conn2.CloseNow()

	badEv := core.SignedEvent{
		Seq:         5, // gap from 0 -> LOG_TAMPERING
		NodeID:      "mid-log",
		EventType:   "signal",
		PrevHash:    GenesisHash,
		PayloadJSON: "{}",
		TS:          time.Now().UTC(),
	}
	_ = SignEvent(priv2, &badEv)
	evEnv, _ := marshalEnvelope(MsgEvent, "5", "mid-log", badEv, badEv.Signature)
	if err := wsjson.Write(ctx, conn2, evEnv); err != nil {
		t.Fatalf("write tampered event: %v", err)
	}
	var errEnv2 Envelope
	if err := wsjson.Read(ctx, conn2, &errEnv2); err != nil || errEnv2.Type != MsgError {
		t.Fatalf("expected log_tampering MsgError, got (%+v, %v)", errEnv2, err)
	}
	var ep2 ErrorPayload
	_ = json.Unmarshal(errEnv2.Payload, &ep2)
	if ep2.Code != "log_tampering" {
		t.Fatalf("code = %q, want log_tampering", ep2.Code)
	}
	readCtx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	var extra2 Envelope
	if closeErr := wsjson.Read(readCtx2, conn2, &extra2); closeErr == nil {
		t.Fatalf("expected quarantined WS to close after LOG_TAMPERING, got %+v", extra2)
	}
	cancel2()

	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["mid-log"]
		srv.mu.RUnlock()
		return !ok
	}, "mid-log evicted from s.conns")

	if _, err := srv.DispatchCommand(ctx, "mid-log", core.CommandRequest{Action: "ping"}); !errors.Is(err, ErrNodeTampered) {
		t.Fatalf("DispatchCommand(mid-log) = %v, want ErrNodeTampered", err)
	}
	if err := doSingleHello(ctx, wsURL, "mid-log", "", priv2, shaGood); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected node_tampered rejection for log-tampered reconnect, got %v", err)
	}

	// 3. Mid-session invalid heartbeat signature (flagIdentityTampered) quarantines live WS and rejects reconnect.
	tok3, _ := srv.CreateJoinToken("mid-id")
	_, priv3, _ := GenerateKeyPair()
	_, roguePriv, _ := GenerateKeyPair()
	conn3, nonce3 := dialAndHello(t, ctx, wsURL, "mid-id", tok3, priv3, shaGood)
	defer conn3.CloseNow()

	// Sign heartbeat with wrong key -> triggers flagIdentityTamperedSession.
	sendSignedHeartbeat(t, ctx, conn3, "mid-id", nonce3, roguePriv, shaGood, 15, time.Now().UTC())
	var errEnv3 Envelope
	if err := wsjson.Read(ctx, conn3, &errEnv3); err != nil || errEnv3.Type != MsgError {
		t.Fatalf("expected node_identity_tampered MsgError, got (%+v, %v)", errEnv3, err)
	}
	var ep3 ErrorPayload
	_ = json.Unmarshal(errEnv3.Payload, &ep3)
	if ep3.Code != "node_identity_tampered" {
		t.Fatalf("code = %q, want node_identity_tampered", ep3.Code)
	}
	readCtx3, cancel3 := context.WithTimeout(ctx, 2*time.Second)
	var extra3 Envelope
	if closeErr := wsjson.Read(readCtx3, conn3, &extra3); closeErr == nil {
		t.Fatalf("expected quarantined WS to close after identity tamper, got %+v", extra3)
	}
	cancel3()

	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["mid-id"]
		srv.mu.RUnlock()
		return !ok
	}, "mid-id evicted from s.conns")

	if err := doSingleHello(ctx, wsURL, "mid-id", "", priv3, shaGood); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected node_tampered rejection for identity-tampered reconnect, got %v", err)
	}

	// 4. Even if a session exists in s.conns while node is NodeStatusTampered, DispatchCommand refuses it.
	srv.mu.Lock()
	srv.conns["mid-id"] = &nodeSession{id: "synthetic", nodeID: "mid-id"}
	srv.mu.Unlock()
	if _, err := srv.DispatchCommand(ctx, "mid-id", core.CommandRequest{Action: "ping"}); !errors.Is(err, ErrNodeTampered) {
		t.Fatalf("DispatchCommand with synthetic session on tampered node = %v, want ErrNodeTampered", err)
	}
	srv.mu.Lock()
	delete(srv.conns, "mid-id")
	srv.mu.Unlock()

	// 5. RePinNode uses targeted ListActiveTamperIncidents (0 unbounded ListIncidents scans).
	st.listIncidentsCalls.Store(0)
	st.tamperQueryCalls.Store(0)
	st.mu.Lock()
	st.seenStatuses = nil
	st.mu.Unlock()
	if _, err := srv.RePinNode(ctx, "mid-bin", shaGood); err != nil {
		t.Fatalf("RePinNode(mid-bin): %v", err)
	}
	if calls := st.tamperQueryCalls.Load(); calls != 1 {
		t.Fatalf("RePinNode ran %d ListActiveTamperIncidents queries, want 1", calls)
	}
	if calls := st.listIncidentsCalls.Load(); calls != 0 {
		t.Fatalf("RePinNode ran %d unbounded ListIncidents queries, want 0", calls)
	}
	// After RePinNode resolved binary_sha256 on mid-bin, reconnect with shaGood succeeds!
	if err := doSingleHello(ctx, wsURL, "mid-bin", "", priv1, shaGood); err != nil {
		t.Fatalf("expected clean reconnect after RePinNode, got %v", err)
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

func TestHandshakePerIPLimitAndSpoofFloodNoNodeLockNoOnTamper(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()
	var tamperCalls atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	sha := strings.Repeat("d", 64)

	tok, _ := srv.CreateJoinToken("victim-node")
	_, legitPriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "victim-node", tok, legitPriv, sha); err != nil {
		t.Fatalf("enroll victim-node: %v", err)
	}

	// 1. Per-IP concurrency limit (4): 4 stalled pre-auth WS sockets from 127.0.0.1 succeed,
	//    5th pre-auth socket from SAME IP fails fast with HTTP 429 before global handshakeSem!
	var heldConns []*websocket.Conn
	for i := 0; i < maxPerIPHandshakes; i++ {
		c, _, dErr := websocket.Dial(ctx, wsURL, nil)
		if dErr != nil {
			t.Fatalf("pre-auth dial #%d failed: %v", i, dErr)
		}
		heldConns = append(heldConns, c)
	}
	defer func() {
		for _, c := range heldConns {
			_ = c.CloseNow()
		}
	}()

	_, resp5, err5 := websocket.Dial(ctx, wsURL, nil)
	if err5 == nil || resp5 == nil || resp5.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 5th concurrent pre-auth handshake from same IP to get HTTP 429, got resp=%v err=%v", resp5, err5)
	}
	for _, c := range heldConns {
		_ = c.CloseNow()
	}
	heldConns = nil
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		defer srv.mu.RUnlock()
		return srv.ipHandshakes["127.0.0.1"] == 0
	}, "per-IP handshake slots released")

	// 2. Spoof flood MUST NOT block on victim-node's nodeLock, MUST rate-limit DB writes,
	//    and MUST NEVER invoke OnTamper!
	nodeLock := srv.getNodeLock("victim-node")
	nodeLock.Lock()
	doneSpoof := make(chan error, 1)
	go func() {
		_, roguePriv, _ := GenerateKeyPair()
		doneSpoof <- doSingleHello(ctx, wsURL, "victim-node", "", roguePriv, sha)
	}()
	select {
	case sErr := <-doneSpoof:
		if sErr == nil || !strings.Contains(sErr.Error(), "node_identity_tampered") {
			nodeLock.Unlock()
			t.Fatalf("expected node_identity_tampered while nodeLock held, got: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		nodeLock.Unlock()
		t.Fatal("unauthenticated spoof blocked waiting on victim-node nodeLock!")
	}
	nodeLock.Unlock()

	if got := tamperCalls.Load(); got != 0 {
		t.Fatalf("OnTamper called %d times on unauthenticated spoof, want 0", got)
	}
}

type enrollFailStore struct {
	*store.MemoryStore
	mu              sync.Mutex
	failSetBaseline error
	failUpsertNode  error
}

func (s *enrollFailStore) SetBaseline(ctx context.Context, key, valueJSON string) error {
	s.mu.Lock()
	err := s.failSetBaseline
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.MemoryStore.SetBaseline(ctx, key, valueJSON)
}

func (s *enrollFailStore) UpsertNode(ctx context.Context, node *core.NodeInfo) error {
	s.mu.Lock()
	err := s.failUpsertNode
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.MemoryStore.UpsertNode(ctx, node)
}

func TestEnrollmentAtomicityNodeIDBindingPendingBinaryRollingUpgradeAndMutedTamper(t *testing.T) {
	ctx := context.Background()
	st := &enrollFailStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		LocalNodeName:    "hub-self",
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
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

	// 1. Reserved node names ("local", LocalNodeName) and invalid node IDs rejected.
	if _, err := srv.CreateJoinToken("local"); err == nil {
		t.Fatal("expected CreateJoinToken(\"local\") rejected")
	}
	if _, err := srv.CreateJoinToken("hub-self"); err == nil {
		t.Fatal("expected CreateJoinToken(\"hub-self\") rejected")
	}
	if _, err := srv.CreateJoinToken("../evil"); err == nil {
		t.Fatal("expected CreateJoinToken(\"../evil\") rejected")
	}

	// 2. Strict token nodeID binding: token for "edge-1" rejects NodeID="edge-2" even when NodeName="edge-1".
	tok1, err := srv.CreateJoinToken("edge-1")
	if err != nil {
		t.Fatal(err)
	}
	pub1, priv1, _ := GenerateKeyPair()
	binV1 := strings.Repeat("1", 64)
	binV2 := strings.Repeat("2", 64)

	{
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		var chEnv Envelope
		_ = wsjson.Read(ctx, c, &chEnv)
		var ch ChallengePayload
		_ = json.Unmarshal(chEnv.Payload, &ch)
		hp := HelloPayload{
			JoinToken:    tok1,
			NodeID:       "edge-2",
			NodeName:     "edge-1", // Spoofed NodeName matching token must NOT bypass strict nodeID == jt.name!
			PubKey:       EncodePublicKey(pub1),
			Nonce:        ch.Nonce,
			BinarySHA256: binV1,
		}
		he, _ := marshalEnvelope(MsgHello, "", "edge-2", hp, SignBytes(priv1, canonicalHelloBytes(hp)))
		_ = wsjson.Write(ctx, c, he)
		var resp Envelope
		_ = wsjson.Read(ctx, c, &resp)
		_ = c.CloseNow()
		if resp.Type != MsgError || !strings.Contains(string(resp.Payload), "invalid_token") {
			t.Fatalf("expected strict token binding rejection, got %+v", resp)
		}
	}

	// 3. Atomic fail-closed enrollment: DB failure on UpsertNode must NOT consume token or pollute pinnedKeys.
	st.mu.Lock()
	st.failUpsertNode = errors.New("db write error")
	st.mu.Unlock()
	if err := doSingleHello(ctx, wsURL, "edge-1", tok1, priv1, binV1); err == nil || !strings.Contains(err.Error(), "store_error") {
		t.Fatalf("expected store_error on DB failure during enrollment, got: %v", err)
	}
	srv.mu.RLock()
	_, inPinned := srv.pinnedKeys["edge-1"]
	srv.mu.RUnlock()
	if inPinned {
		t.Fatal("failed enrollment leaked pubkey into srv.pinnedKeys")
	}

	// Once DB recovers, the SAME unconsumed token succeeds cleanly!
	st.mu.Lock()
	st.failUpsertNode = nil
	st.mu.Unlock()
	conn1, _ := dialAndHello(t, ctx, wsURL, "edge-1", tok1, priv1, binV1)

	// 4. Reconnect with different hello.NodeName must NOT overwrite Hub-owned node.Name.
	conn1.CloseNow()
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, ok := srv.conns["edge-1"]
		srv.mu.RUnlock()
		return !ok
	}, "edge-1 closed")
	var nonce1 string
	{
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		var chEnv Envelope
		_ = wsjson.Read(ctx, c, &chEnv)
		var ch ChallengePayload
		_ = json.Unmarshal(chEnv.Payload, &ch)
		hp := HelloPayload{
			NodeID:       "edge-1",
			NodeName:     "hijacked-display-name",
			PubKey:       EncodePublicKey(pub1),
			Nonce:        ch.Nonce,
			BinarySHA256: binV1,
		}
		he, _ := marshalEnvelope(MsgHello, "", "edge-1", hp, SignBytes(priv1, canonicalHelloBytes(hp)))
		_ = wsjson.Write(ctx, c, he)
		var resp Envelope
		_ = wsjson.Read(ctx, c, &resp)
		if resp.Type != MsgHelloAck {
			t.Fatalf("expected HelloAck on reconnect, got %+v", resp)
		}
		nonce1 = ch.Nonce
		conn1 = c
	}
	defer conn1.CloseNow()
	n1, _ := st.GetNode(ctx, "edge-1")
	if n1.Name != "edge-1" {
		t.Fatalf("reconnecting node overwrote Hub-owned node.Name to %q, want edge-1", n1.Name)
	}

	// 5. Rolling upgrade with PendingBinarySHA256 via RePinAll:
	//    - Running binary binV1 continues heartbeating with ZERO tamper alerts.
	//    - Upgraded binary connects via MsgHello(binV2) -> promotes binV2 and clears PendingBinarySHA256 with ZERO alerts.
	//    - Subsequent downgrade back to binV1 is rejected as binary_tampered!
	updated, err := srv.RePinAll(ctx, binV2)
	if err != nil || len(updated) != 1 || updated[0].PendingBinarySHA256 != binV2 || updated[0].BinarySHA256 != binV1 {
		t.Fatalf("RePinAll rolling upgrade staging failed: updated=%+v err=%v", updated, err)
	}
	sendSignedHeartbeat(t, ctx, conn1, "edge-1", nonce1, priv1, binV1, 50, time.Now().UTC())
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "edge-1" && n.UptimeSec == 50 {
				return true
			}
		}
		return false
	}, "old binary binV1 heartbeat accepted during rolling upgrade window")
	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected tamper alerts during rolling upgrade: %d", tamperCount.Load())
	}

	conn1.CloseNow()
	conn2, _ := dialAndHello(t, ctx, wsURL, "edge-1", "", priv1, binV2)
	defer conn2.CloseNow()
	waitForCondition(t, 2*time.Second, func() bool {
		n, err := st.GetNode(ctx, "edge-1")
		return err == nil && n.BinarySHA256 == binV2 && n.PendingBinarySHA256 == ""
	}, "PendingBinarySHA256 promoted to BinarySHA256 on first MsgHello(binV2)")
	if tamperCount.Load() != 0 {
		t.Fatalf("unexpected tamper alerts after promotion: %d", tamperCount.Load())
	}
	conn2.CloseNow()
	if err := doSingleHello(ctx, wsURL, "edge-1", "", priv1, binV1); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
		t.Fatalf("expected downgrade back to binV1 rejected with binary_tampered, got: %v", err)
	}

	// 6. Muted or ignored tamper incident MUST NEVER lift NodeStatusTampered!
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-muted-log",
		NodeID:      "edge-1",
		Source:      "hub",
		Title:       "LOG_TAMPERING",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusMuted,
		Fingerprint: "log_tampering:edge-1",
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	repinned, err := srv.RePinNode(ctx, "edge-1", binV2)
	if err != nil {
		t.Fatalf("RePinNode with muted log_tampering: %v", err)
	}
	if repinned.Status != core.NodeStatusTampered {
		t.Fatalf("muted log_tampering lifted NodeStatusTampered to %q!", repinned.Status)
	}
	// Clear binary pin -> MsgHeartbeat MUST NOT auto-pin!
	_ = st.UpdateIncidentStatus(ctx, "inc-muted-log", core.IncidentStatusResolved)
	if _, err := srv.RePinNode(ctx, "edge-1", ""); err != nil {
		t.Fatal(err)
	}
	conn3, nonce3 := dialAndHello(t, ctx, wsURL, "edge-1", "", priv1, "")
	defer conn3.CloseNow()
	sendSignedHeartbeat(t, ctx, conn3, "edge-1", nonce3, priv1, binV2, 99, time.Now().UTC())
	waitForCondition(t, 2*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "edge-1" && n.UptimeSec == 99 {
				return true
			}
		}
		return false
	}, "heartbeat processed with empty pinned hash")
	nAfterHB, _ := st.GetNode(ctx, "edge-1")
	if nAfterHB.BinarySHA256 != "" {
		t.Fatalf("MsgHeartbeat auto-pinned BinarySHA256=%q, want empty (auto-pin must occur only on MsgHello)", nAfterHB.BinarySHA256)
	}
}

func TestUnquarantineNodeClearsTamperAndAllowsReconnect(t *testing.T) {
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

	sha := strings.Repeat("b", 64)
	tok, err := srv.CreateJoinToken("quar-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	conn1, _ := dialAndHello(t, ctx, wsURL, "quar-node", tok, priv, sha)
	ev1 := core.SignedEvent{
		Seq:         1,
		NodeID:      "quar-node",
		EventType:   "signal:ok",
		PrevHash:    GenesisHash,
		PayloadJSON: `{"ok":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &ev1); err != nil {
		t.Fatal(err)
	}
	env1, _ := marshalEnvelope(MsgEvent, "quar-1", "quar-node", ev1, ev1.Signature)
	if err := wsjson.Write(ctx, conn1, env1); err != nil {
		t.Fatal(err)
	}
	var ack1 Envelope
	if err := wsjson.Read(ctx, conn1, &ack1); err != nil || ack1.Type != MsgEventAck {
		t.Fatalf("expected MsgEventAck for seq 1, got (%+v, %v)", ack1, err)
	}

	// Trigger real LOG_TAMPERING via seq gap (seq 5 when expecting seq 2).
	gapEv := core.SignedEvent{
		Seq:         5,
		NodeID:      "quar-node",
		EventType:   "signal:gap",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"gap":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &gapEv); err != nil {
		t.Fatal(err)
	}
	gapEnv, _ := marshalEnvelope(MsgEvent, "quar-5", "quar-node", gapEv, gapEv.Signature)
	if err := wsjson.Write(ctx, conn1, gapEnv); err != nil {
		t.Fatal(err)
	}
	var errEnv Envelope
	if err := wsjson.Read(ctx, conn1, &errEnv); err != nil || errEnv.Type != MsgError || !strings.Contains(string(errEnv.Payload), `"log_tampering"`) {
		t.Fatalf("expected log_tampering MsgError, got (%+v, %v)", errEnv, err)
	}
	_ = conn1.CloseNow()

	// Seed additional tamper incident classes (including a muted one) to verify UnquarantineNode resolves all of them.
	now := time.Now().UTC()
	extraTamperIncs := []*core.Incident{
		{
			ID:          "inc-bin-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "BINARY_SHA256_CHANGED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "binary_sha256:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-bin-changed-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "BINARY_SHA256_CHANGED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusOpen,
			Fingerprint: "binary_sha256_changed:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "inc-id-muted-1",
			NodeID:      "quar-node",
			Source:      "hub",
			Title:       "NODE_IDENTITY_TAMPERED",
			Severity:    core.SeverityCritical,
			Status:      core.IncidentStatusMuted,
			Fingerprint: "node_identity_tampered:quar-node",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
	for _, inc := range extraTamperIncs {
		if err := st.SaveIncident(ctx, inc); err != nil {
			t.Fatalf("SaveIncident(%s): %v", inc.ID, err)
		}
	}

	// Verify node is quarantined: reconnect rejected and DispatchCommand refused.
	if err := doSingleHello(ctx, wsURL, "quar-node", "", priv, sha); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected quarantined node reconnect rejected with node_tampered, got: %v", err)
	}
	if _, err := srv.DispatchCommand(ctx, "quar-node", core.CommandRequest{Action: "ping"}); !errors.Is(err, ErrNodeTampered) {
		t.Fatalf("expected ErrNodeTampered on quarantined node, got: %v", err)
	}

	// Validate HubDispatcher runtime assertion & input checks.
	var disp core.HubDispatcher = srv
	unq, ok := disp.(interface {
		UnquarantineNode(ctx context.Context, nodeID string) error
	})
	if !ok {
		t.Fatal("HubDispatcher (*hub.Server) does not implement UnquarantineNode(context.Context, string) error")
	}
	if err := unq.UnquarantineNode(ctx, "   "); err == nil {
		t.Fatal("expected error for empty node_id")
	}
	if err := unq.UnquarantineNode(ctx, "does-not-exist"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("UnquarantineNode(unknown) err = %v, want core.ErrNotFound", err)
	}

	// Unquarantine the node!
	if err := unq.UnquarantineNode(ctx, "quar-node"); err != nil {
		t.Fatalf("UnquarantineNode(quar-node): %v", err)
	}

	nodeAfter, err := st.GetNode(ctx, "quar-node")
	if err != nil || nodeAfter.Status != core.NodeStatusOffline {
		t.Fatalf("node status after UnquarantineNode = %+v (err=%v), want offline", nodeAfter, err)
	}
	for _, fp := range []string{
		"log_tampering:quar-node",
		"binary_sha256:quar-node",
		"binary_sha256_changed:quar-node",
		"node_identity_tampered:quar-node",
	} {
		inc, gErr := st.GetIncidentByFingerprint(ctx, "quar-node", fp)
		if gErr != nil || inc.Status != core.IncidentStatusResolved {
			t.Fatalf("tamper incident %s status = %+v (err=%v), want resolved", fp, inc, gErr)
		}
	}

	// Reconnect MUST now succeed cleanly without re-quarantining, and seq 2 appends cleanly!
	conn2, _ := dialAndHello(t, ctx, wsURL, "quar-node", "", priv, sha)
	defer conn2.CloseNow()

	waitForCondition(t, 3*time.Second, func() bool {
		n, gErr := st.GetNode(ctx, "quar-node")
		return gErr == nil && n.Status == core.NodeStatusOnline
	}, "unquarantined node transitioned to online on reconnect")

	ev2 := core.SignedEvent{
		Seq:         2,
		NodeID:      "quar-node",
		EventType:   "signal:recovered",
		PrevHash:    ev1.Hash,
		PayloadJSON: `{"recovered":true}`,
		TS:          time.Now().UTC().Truncate(time.Microsecond),
	}
	if err := SignEvent(priv, &ev2); err != nil {
		t.Fatal(err)
	}
	env2, _ := marshalEnvelope(MsgEvent, "quar-2", "quar-node", ev2, ev2.Signature)
	if err := wsjson.Write(ctx, conn2, env2); err != nil {
		t.Fatal(err)
	}
	var ack2 Envelope
	if err := wsjson.Read(ctx, conn2, &ack2); err != nil || ack2.Type != MsgEventAck {
		t.Fatalf("expected MsgEventAck for seq 2 after unquarantine, got (%+v, %v)", ack2, err)
	}
}

// v042FaultStore wraps MemoryStore with targeted fault injection for Hub audit tests.
type v042FaultStore struct {
	*store.MemoryStore
	mu                    sync.Mutex
	listNodesErr          error
	listBaselinesErr      error
	getNodeErr            error
	getLastSignedEventErr error
	updateIncidentErr     error
	listSignedEventsErr   error
}

func (s *v042FaultStore) ListNodes(ctx context.Context) ([]core.NodeInfo, error) {
	s.mu.Lock()
	err := s.listNodesErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.ListNodes(ctx)
}

func (s *v042FaultStore) ListBaselines(ctx context.Context, prefix string) ([]core.Baseline, error) {
	s.mu.Lock()
	err := s.listBaselinesErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.ListBaselines(ctx, prefix)
}

func (s *v042FaultStore) GetNode(ctx context.Context, id string) (*core.NodeInfo, error) {
	s.mu.Lock()
	err := s.getNodeErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.GetNode(ctx, id)
}

func (s *v042FaultStore) GetLastSignedEvent(ctx context.Context, nodeID string) (*core.SignedEvent, error) {
	s.mu.Lock()
	err := s.getLastSignedEventErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.GetLastSignedEvent(ctx, nodeID)
}

func (s *v042FaultStore) UpdateIncidentStatus(ctx context.Context, id string, status string) error {
	s.mu.Lock()
	err := s.updateIncidentErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.MemoryStore.UpdateIncidentStatus(ctx, id, status)
}

func (s *v042FaultStore) ListSignedEvents(ctx context.Context, nodeID string, afterSeq int64, limit int) ([]core.SignedEvent, error) {
	s.mu.Lock()
	err := s.listSignedEventsErr
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.MemoryStore.ListSignedEvents(ctx, nodeID, afterSeq, limit)
}

type v042BlockingNotifier struct {
	called   atomic.Int32
	canceled atomic.Int32
}

func (b *v042BlockingNotifier) NotifyIncident(ctx context.Context, _ *core.Incident) error {
	b.called.Add(1)
	<-ctx.Done()
	b.canceled.Add(1)
	return ctx.Err()
}

func (b *v042BlockingNotifier) NotifyAction(context.Context, *core.ActionRecord) error { return nil }

func (b *v042BlockingNotifier) NotifyText(context.Context, string) error { return nil }

func TestHigh3_GetOrLoadNodeAndCheckBinaryFailClosedOnStoreError(t *testing.T) {
	ctx := context.Background()
	st := &v042FaultStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pinnedSHA := strings.Repeat("a", 64)
	rogueSHA := strings.Repeat("f", 64)

	// Seed a quarantined node with a pinned SHA-256 and pinned Ed25519 key in DB.
	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"db-err-node", EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:           "db-err-node",
		Name:         "db-err-node",
		PubKeyFP:     PubKeyFingerprint(pub),
		Status:       core.NodeStatusTampered,
		BinarySHA256: pinnedSHA,
		RemoteAddr:   "198.51.100.10:1234",
		UpdatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. NewServer MUST fail closed (returning an error AND logging it) on startup ListNodes/ListBaselines errors.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	st.mu.Lock()
	st.listNodesErr = errors.New("startup list_nodes timeout")
	st.listBaselinesErr = nil
	st.mu.Unlock()

	if _, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	}); err == nil || !strings.Contains(err.Error(), "startup list_nodes timeout") {
		t.Fatalf("expected NewServer to fail closed on ListNodes error, got: %v", err)
	}

	st.mu.Lock()
	st.listNodesErr = nil
	st.listBaselinesErr = errors.New("startup list_baselines timeout")
	st.mu.Unlock()

	if _, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	}); err == nil || !strings.Contains(err.Error(), "startup list_baselines timeout") {
		t.Fatalf("expected NewServer to fail closed on ListBaselines error, got: %v", err)
	}

	logOut := logBuf.String()
	if !strings.Contains(logOut, "startup list_nodes timeout") || !strings.Contains(logOut, "startup list_baselines timeout") {
		t.Fatalf("expected NewServer to log startup ListNodes/ListBaselines errors, got logs:\n%s", logOut)
	}

	// Clear list errors so Hub starts cleanly, then remove db-err-node from in-memory cache
	// and inject GetNode error to exercise getOrLoadNode + handshake fail-closed path.
	st.mu.Lock()
	st.listNodesErr = nil
	st.listBaselinesErr = nil
	st.mu.Unlock()

	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	srv.mu.Lock()
	delete(srv.nodes, "db-err-node")
	srv.mu.Unlock()

	st.mu.Lock()
	st.getNodeErr = errors.New("postgres read timeout")
	st.mu.Unlock()

	if _, found, gErr := srv.getOrLoadNode(ctx, "db-err-node"); gErr == nil || found {
		t.Fatalf("getOrLoadNode must return store error on DB failure, got found=%v err=%v", found, gErr)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// 2. Reconnect with rogue binary hash while GetNode fails: MUST fail closed with store_error,
	//    NEVER synthesize NodeStatusOnline / empty BinarySHA256 and overwrite the pinned SHA-256!
	if err := doSingleHello(ctx, wsURL, "db-err-node", "", priv, rogueSHA); err == nil || !strings.Contains(err.Error(), "store_error") {
		t.Fatalf("expected handshake rejected with store_error on GetNode failure, got: %v", err)
	}

	st.mu.Lock()
	st.getNodeErr = nil
	st.mu.Unlock()

	persisted, err := st.MemoryStore.GetNode(ctx, "db-err-node")
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if persisted.Status != core.NodeStatusTampered || persisted.BinarySHA256 != pinnedSHA {
		t.Fatalf("DB error fail-open corrupted node: status=%q sha=%q, want tampered/%s",
			persisted.Status, persisted.BinarySHA256, pinnedSHA)
	}

	// 3. Live heartbeat: when checkBinarySHA256Mode attempts DB refresh on mismatch and GetNode errors,
	//    Hub MUST fail closed with store_error and close the WS session without clobbering DB!
	tok, err := srv.CreateJoinToken("hb-err-node")
	if err != nil {
		t.Fatal(err)
	}
	_, privHB, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	conn, nonce := dialAndHello(t, ctx, wsURL, "hb-err-node", tok, privHB, pinnedSHA)
	defer conn.CloseNow()

	st.mu.Lock()
	st.getNodeErr = errors.New("postgres unreachable during heartbeat")
	st.mu.Unlock()

	sendSignedHeartbeat(t, ctx, conn, "hb-err-node", nonce, privHB, rogueSHA, 42, time.Now().UTC())
	var errEnv Envelope
	if err := wsjson.Read(ctx, conn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected store_error MsgError on heartbeat DB failure, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "store_error" {
		t.Fatalf("heartbeat error code = %q, want store_error", ep.Code)
	}
	st.mu.Lock()
	st.getNodeErr = nil
	st.mu.Unlock()
	hbNode, err := st.MemoryStore.GetNode(ctx, "hb-err-node")
	if err != nil || hbNode.Status == core.NodeStatusTampered || hbNode.BinarySHA256 != pinnedSHA {
		t.Fatalf("heartbeat store_error unexpectedly mutated node: %+v (err=%v)", hbNode, err)
	}
}

func TestHigh4_TamperedNeverAutoLiftedAndMetadataPreservedOnRejectedReconnect(t *testing.T) {
	ctx := context.Background()
	st := &v042FaultStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	shaGood := strings.Repeat("1", 64)
	shaNew := strings.Repeat("2", 64)
	origHB := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)

	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"sticky-node", EncodePublicKey(pub)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "sticky-node",
		Name:          "sticky-node",
		PubKeyFP:      PubKeyFingerprint(pub),
		Status:        core.NodeStatusTampered,
		BinarySHA256:  shaGood,
		RemoteAddr:    "203.0.113.55:9000",
		BootID:        "orig-boot-id",
		UptimeSec:     777,
		LastHeartbeat: origHB,
		UpdatedAt:     origHB,
	}); err != nil {
		t.Fatal(err)
	}

	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. ZERO incidents exist in Store (simulating retention pruning muted/ignored tamper incidents):
	//    checkBinarySHA256Mode MUST NEVER auto-lift NodeStatusTampered -> NodeStatusOnline!
	nodeCopy := core.NodeInfo{ID: "sticky-node", Status: core.NodeStatusTampered, BinarySHA256: shaGood}
	mismatch, _, _, cErr := srv.checkBinarySHA256Mode(ctx, &nodeCopy, shaGood, true)
	if mismatch || cErr != nil {
		t.Fatalf("unexpected checkBinarySHA256Mode result: mismatch=%v err=%v", mismatch, cErr)
	}
	if nodeCopy.Status != core.NodeStatusTampered {
		t.Fatalf("checkBinarySHA256Mode auto-lifted NodeStatusTampered to %q with 0 incidents!", nodeCopy.Status)
	}

	// 2. Store == nil MUST ALSO never auto-lift NodeStatusTampered!
	memOnlySrv, err := NewServer(ServerConfig{WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer memOnlySrv.Close()
	memNode := core.NodeInfo{ID: "mem-tampered", Status: core.NodeStatusTampered, BinarySHA256: shaGood}
	_, _, _, _ = memOnlySrv.checkBinarySHA256Mode(ctx, &memNode, shaGood, true)
	if memNode.Status != core.NodeStatusTampered {
		t.Fatalf("Store==nil auto-lifted NodeStatusTampered to %q!", memNode.Status)
	}

	// 3. Rejected tampered reconnect MUST fail with node_tampered AND MUST NOT overwrite
	//    persisted RemoteAddr, LastHeartbeat, BootID, or UptimeSec!
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	if err := doSingleHello(ctx, wsURL, "sticky-node", "", priv, shaGood); err == nil || !strings.Contains(err.Error(), "node_tampered") {
		t.Fatalf("expected node_tampered rejection when 0 incidents remain, got: %v", err)
	}
	afterReject, err := st.MemoryStore.GetNode(ctx, "sticky-node")
	if err != nil {
		t.Fatal(err)
	}
	if afterReject.Status != core.NodeStatusTampered {
		t.Fatalf("status = %q, want tampered", afterReject.Status)
	}
	if afterReject.RemoteAddr != "203.0.113.55:9000" || afterReject.BootID != "orig-boot-id" ||
		afterReject.UptimeSec != 777 || !afterReject.LastHeartbeat.Equal(origHB) {
		t.Fatalf("rejected tampered reconnect overwrote persisted metadata: got %+v", afterReject)
	}

	// 4. RePinNode MUST fail closed if UpdateIncidentStatus fails AND MUST refresh node from DB
	//    so out-of-band CLI changes (e.g. cloud binding or binary hash) are not clobbered!
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-bin-sticky",
		NodeID:      "sticky-node",
		Title:       "BINARY_SHA256_CHANGED",
		Status:      core.IncidentStatusOpen,
		Fingerprint: "binary_sha256:sticky-node",
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate out-of-band CLI setting cloud binding in DB (without updating srv.nodes cache).
	if err := st.SetNodeCloudBinding(ctx, "sticky-node", "hetzner", "998877"); err != nil {
		t.Fatal(err)
	}

	st.mu.Lock()
	st.updateIncidentErr = errors.New("incident update deadlock")
	st.mu.Unlock()

	if _, err := srv.RePinNode(ctx, "sticky-node", shaNew); err == nil {
		t.Fatal("expected RePinNode to fail closed when UpdateIncidentStatus errors")
	}
	stillTampered, _ := st.MemoryStore.GetNode(ctx, "sticky-node")
	if stillTampered.Status != core.NodeStatusTampered {
		t.Fatalf("RePinNode cleared NodeStatusTampered despite UpdateIncidentStatus error: %+v", stillTampered)
	}

	// Recover UpdateIncidentStatus -> RePinNode succeeds, preserves out-of-band cloud binding, and clears quarantine.
	st.mu.Lock()
	st.updateIncidentErr = nil
	st.mu.Unlock()

	repinned, err := srv.RePinNode(ctx, "sticky-node", shaNew)
	if err != nil {
		t.Fatalf("RePinNode after recovery: %v", err)
	}
	if repinned.Status != core.NodeStatusOffline || repinned.BinarySHA256 != shaNew {
		t.Fatalf("unexpected repinned node: status=%q sha=%q", repinned.Status, repinned.BinarySHA256)
	}
	if repinned.CloudProvider != "hetzner" || repinned.CloudInstanceID != "998877" {
		t.Fatalf("RePinNode clobbered out-of-band DB cloud binding: got (%q, %q)", repinned.CloudProvider, repinned.CloudInstanceID)
	}
	// Reconnect now succeeds with shaNew!
	if err := doSingleHello(ctx, wsURL, "sticky-node", "", priv, shaNew); err != nil {
		t.Fatalf("expected reconnect to succeed after explicit RePinNode, got: %v", err)
	}
}

func TestHigh5_AuthenticateOrEnrollFailsClosedOnGetLastSignedEventError(t *testing.T) {
	ctx := context.Background()
	st := &v042FaultStore{MemoryStore: store.NewMemoryStore()}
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

	sha := strings.Repeat("3", 64)
	tok, _ := srv.CreateJoinToken("chain-node")
	_, priv, _ := GenerateKeyPair()

	// Enroll and append 2 signed events.
	conn, _ := dialAndHello(t, ctx, wsURL, "chain-node", tok, priv, sha)
	prevHash := GenesisHash
	for seq := int64(1); seq <= 2; seq++ {
		ev := core.SignedEvent{
			Seq:         seq,
			NodeID:      "chain-node",
			EventType:   "signal",
			PrevHash:    prevHash,
			PayloadJSON: fmt.Sprintf(`{"seq":%d}`, seq),
			TS:          time.Now().UTC(),
		}
		if err := SignEvent(priv, &ev); err != nil {
			t.Fatal(err)
		}
		env, _ := marshalEnvelope(MsgEvent, fmt.Sprintf("ev-%d", seq), "chain-node", ev, ev.Signature)
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatal(err)
		}
		var ackEnv Envelope
		if err := wsjson.Read(ctx, conn, &ackEnv); err != nil || ackEnv.Type != MsgEventAck {
			t.Fatalf("expected event_ack for seq %d, got (%+v, %v)", seq, ackEnv, err)
		}
		prevHash = ev.Hash
	}
	_ = conn.Close(websocket.StatusNormalClosure, "")

	// Inject DB failure on GetLastSignedEvent during reconnect: MUST fail closed with store_error
	// and NEVER return HelloAck with stale/zero LastSeq!
	st.mu.Lock()
	st.getLastSignedEventErr = errors.New("event_chain read timeout")
	st.mu.Unlock()

	if err := doSingleHello(ctx, wsURL, "chain-node", "", priv, sha); err == nil || !strings.Contains(err.Error(), "store_error") {
		t.Fatalf("expected store_error on GetLastSignedEvent DB failure, got: %v", err)
	}

	// Recover DB -> reconnect succeeds cleanly with authoritative LastSeq == 2.
	st.mu.Lock()
	st.getLastSignedEventErr = nil
	st.mu.Unlock()

	if err := doSingleHello(ctx, wsURL, "chain-node", "", priv, sha); err != nil {
		t.Fatalf("expected clean reconnect after GetLastSignedEvent recovers, got: %v", err)
	}
}

func TestMedium_SpoofAlertDoesNotSilenceRealOnTamper(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	var tamperCount atomic.Int32
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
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

	sha := strings.Repeat("4", 64)
	tok, _ := srv.CreateJoinToken("spoof-target")
	_, legitPriv, _ := GenerateKeyPair()
	_, roguePriv, _ := GenerateKeyPair()

	conn, nonce := dialAndHello(t, ctx, wsURL, "spoof-target", tok, legitPriv, sha)
	defer conn.CloseNow()

	// 1. Unauthenticated spoof MsgHello from attacker MUST record spoof alert in spoofAlertAt
	//    WITHOUT touching identityAlertAt!
	if err := doSingleHello(ctx, wsURL, "spoof-target", "", roguePriv, sha); err == nil || !strings.Contains(err.Error(), "node_identity_tampered") {
		t.Fatalf("expected spoof hello rejection, got: %v", err)
	}

	srv.mu.RLock()
	_, taintedIdentityMap := srv.identityAlertAt["spoof-target"]
	spoofMapLen := len(srv.spoofAlertAt)
	srv.mu.RUnlock()
	if taintedIdentityMap {
		t.Fatal("shouldRecordSpoofAlert polluted s.identityAlertAt — attacker could silence real OnTamper!")
	}
	if spoofMapLen == 0 {
		t.Fatal("expected s.spoofAlertAt to record spoof cooldown")
	}

	// 2. Immediately trigger a REAL authenticated identity tamper (forged heartbeat signature on live WS):
	//    OnTamper MUST fire immediately (not silenced by the preceding spoof attempt!).
	sendSignedHeartbeat(t, ctx, conn, "spoof-target", nonce, roguePriv, sha, 10, time.Now().UTC())
	waitForCondition(t, 3*time.Second, func() bool {
		return tamperCount.Load() == 1
	}, "real OnTamper fired despite preceding spoof MsgHello")
}

func TestV050_High3_NewServerFailsClosedOnHydrationError(t *testing.T) {
	ctx := context.Background()
	st := &v042FaultStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()

	healthyPub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"healthy-node", EncodePublicKey(healthyPub)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:        "healthy-node",
		Name:      "healthy-node",
		PubKeyFP:  PubKeyFingerprint(healthyPub),
		Status:    core.NodeStatusOffline,
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	// 1. ListNodes failure MUST fail closed (NewServer returns non-nil error).
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError}))

	st.mu.Lock()
	st.listNodesErr = errors.New("db connection refused on ListNodes")
	st.mu.Unlock()

	if _, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	}); err == nil || !strings.Contains(err.Error(), "db connection refused on ListNodes") {
		t.Fatalf("NewServer with ListNodes error = %v, want wrapped error", err)
	}

	// 2. ListBaselines failure MUST fail closed (NewServer returns non-nil error).
	st.mu.Lock()
	st.listNodesErr = nil
	st.listBaselinesErr = errors.New("db connection refused on ListBaselines")
	st.mu.Unlock()

	if _, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	}); err == nil || !strings.Contains(err.Error(), "db connection refused on ListBaselines") {
		t.Fatalf("NewServer with ListBaselines error = %v, want wrapped error", err)
	}

	// 3. Corrupt pubkey baseline logs Error, still hydrates healthy nodes, AND corrupt node
	//    fails closed on handshake even if presenting a valid join token.
	st.mu.Lock()
	st.listBaselinesErr = nil
	st.mu.Unlock()
	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"corrupt-node", "!!!not-valid-base64!!!"); err != nil {
		t.Fatal(err)
	}

	logBuf.Reset()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		Logger:           logger,
	})
	if err != nil {
		t.Fatalf("NewServer with single corrupt baseline failed unexpectedly: %v", err)
	}
	defer srv.Close()

	if !strings.Contains(logBuf.String(), "corrupt pinned node pubkey baseline") {
		t.Fatalf("expected Error log for corrupt pinned pubkey baseline, got:\n%s", logBuf.String())
	}
	srv.mu.RLock()
	_, hasHealthy := srv.pinnedKeys["healthy-node"]
	_, hasCorrupt := srv.pinnedKeys["corrupt-node"]
	srv.mu.RUnlock()
	if !hasHealthy || hasCorrupt {
		t.Fatalf("pinnedKeys hydration mismatch: hasHealthy=%v hasCorrupt=%v", hasHealthy, hasCorrupt)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	tok, err := srv.CreateJoinToken("corrupt-node")
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "corrupt-node", tok, attackerPriv, strings.Repeat("b", 64)); err == nil || !strings.Contains(err.Error(), "store_error") {
		t.Fatalf("corrupt-node must fail closed with store_error even with join token, got: %v", err)
	}
}

func TestHubWitnessAntiSquattingForHeartbeatAndTamper(t *testing.T) {
	ctx := context.Background()

	runCase := func(t *testing.T, st core.Store) {
		srv, err := NewServer(ServerConfig{
			Store:            st,
			Bus:              bus.New(),
			WatchdogInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		defer srv.Close()

		now := time.Now().UTC()
		node := core.NodeInfo{
			ID:     "edge-squat-1",
			Name:   "edge-squat-1",
			Status: core.NodeStatusOnline,
		}
		if err := st.UpsertNode(ctx, &node); err != nil {
			t.Fatalf("UpsertNode: %v", err)
		}

		// Simulate a squatter row inserted in open state with non-"hub" source matching
		// Hub's Dead-Man's Witness fingerprint "heartbeat_timeout:edge-squat-1".
		squatter := &core.Incident{
			ID:          "inc-squat-hb",
			NodeID:      node.ID,
			Source:      "custom_spoof",
			Title:       "benign low priority",
			Severity:    core.SeverityWarn,
			Verdict:     core.VerdictBenignNoise,
			Summary:     "fake benign squatter",
			Status:      core.IncidentStatusOpen,
			Fingerprint: "heartbeat_timeout:" + node.ID,
			CreatedAt:   now.Add(-2 * time.Minute),
			UpdatedAt:   now.Add(-2 * time.Minute),
		}
		if err := st.SaveIncident(ctx, squatter); err != nil {
			t.Fatalf("SaveIncident squatter: %v", err)
		}

		created := srv.saveHubIncidentLocked(
			ctx,
			node,
			"NODE_HEARTBEAT_TIMEOUT",
			"heartbeat_timeout:"+node.ID,
			"Dead-Man's heartbeat timeout triggered",
			core.SeverityCritical,
			core.VerdictCompromise,
			core.ActionCloudKill,
			"high",
			map[string]any{"node_id": node.ID},
		)
		if created == nil {
			t.Fatal("saveHubIncidentLocked returned nil despite non-hub squatter row; witness alert was silently suppressed")
		}
		if created.Source != "hub" || created.Severity != core.SeverityCritical || created.RecommendedAction != core.ActionCloudKill {
			t.Fatalf("created hub witness incident corrupted: %+v", created)
		}

		// Subsequent duplicate call by Hub itself while the real "hub" incident is still open MUST deduplicate.
		dup := srv.saveHubIncidentLocked(
			ctx,
			node,
			"NODE_HEARTBEAT_TIMEOUT",
			"heartbeat_timeout:"+node.ID,
			"second check",
			core.SeverityCritical,
			core.VerdictCompromise,
			core.ActionCloudKill,
			"high",
			map[string]any{"node_id": node.ID},
		)
		if dup != nil {
			t.Fatalf("expected second genuine hub saveHubIncidentLocked to deduplicate, got %+v", dup)
		}

		// Direct SQLite UpsertSignalIncident check for binary_sha256: squatter row without pre-retire.
		tamperFP := "binary_sha256:" + node.ID
		if err := st.SaveIncident(ctx, &core.Incident{
			ID:                "inc-squat-tamper",
			NodeID:            node.ID,
			Source:            "intrusion",
			Title:             "benign noise",
			Severity:          core.SeverityWarn,
			Verdict:           core.VerdictBenignNoise,
			RecommendedAction: core.ActionNone,
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tamperFP,
			CreatedAt:         now.Add(-time.Minute),
			UpdatedAt:         now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		hubInc := &core.Incident{
			ID:                "inc-real-tamper",
			NodeID:            node.ID,
			Source:            "hub",
			Title:             "BINARY_SHA256_CHANGED",
			Severity:          core.SeverityCritical,
			Verdict:           core.VerdictCompromise,
			RecommendedAction: core.ActionCloudKill,
			RiskLevel:         "critical",
			Summary:           "agent binary hash drifted",
			Status:            core.IncidentStatusOpen,
			Fingerprint:       tamperFP,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		saved, _, err := st.UpsertSignalIncident(ctx, hubInc)
		if err != nil {
			t.Fatalf("UpsertSignalIncident: %v", err)
		}
		if saved.Source != "hub" || saved.Title != "BINARY_SHA256_CHANGED" || saved.RecommendedAction != core.ActionCloudKill {
			t.Fatalf("UpsertSignalIncident did not overwrite non-hub squatter fields: %+v", saved)
		}
	}

	t.Run("memory", func(t *testing.T) {
		st := store.NewMemoryStore()
		defer func() { _ = st.Close() }()
		runCase(t, st)
	})

	t.Run("sqlite", func(t *testing.T) {
		st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "squat.db"))
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = st.Close() }()
		runCase(t, st)
	})
}
