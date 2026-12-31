package hub

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

type mockNotifier struct {
	mu        sync.Mutex
	incidents []*core.Incident
	texts     []string
}

func (m *mockNotifier) NotifyIncident(_ context.Context, inc *core.Incident) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *inc
	m.incidents = append(m.incidents, &cp)
	return nil
}

func (m *mockNotifier) NotifyText(_ context.Context, text string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.texts = append(m.texts, text)
	return nil
}

func (m *mockNotifier) getIncidents() []*core.Incident {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*core.Incident, len(m.incidents))
	copy(out, m.incidents)
	return out
}

type fakeTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (t *fakeTool) Spec() core.ToolSpec { return t.spec }
func (t *fakeTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return t.fn(ctx, args)
}

type fakeToolRegistry struct {
	mu            sync.RWMutex
	tools         map[string]core.Tool
	lastAllowFlag bool
}

func newFakeToolRegistry() *fakeToolRegistry {
	return &fakeToolRegistry{tools: make(map[string]core.Tool)}
}

func (r *fakeToolRegistry) Register(t core.Tool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools[t.Spec().Name] = t
}

func (r *fakeToolRegistry) Get(name string) (core.Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[name]
	return t, ok
}

func (r *fakeToolRegistry) List(mode core.ToolMode) []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []core.ToolSpec
	for _, t := range r.tools {
		if t.Spec().Mode == mode {
			out = append(out, t.Spec())
		}
	}
	return out
}

func (r *fakeToolRegistry) ListAll() []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]core.ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Spec())
	}
	return out
}

func (r *fakeToolRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	r.mu.Lock()
	r.lastAllowFlag = allowAction
	t, ok := r.tools[call.Name]
	r.mu.Unlock()
	if !ok {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: "unknown tool", IsError: true}
	}
	if t.Spec().Mode == core.ToolModeAction && !allowAction {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: "action tool denied in readonly mode", IsError: true}
	}
	out, err := t.Execute(ctx, json.RawMessage(call.Arguments))
	if err != nil {
		return core.ToolResult{CallID: call.ID, Name: call.Name, Content: err.Error(), IsError: true}
	}
	return core.ToolResult{CallID: call.ID, Name: call.Name, Content: out}
}

func (r *fakeToolRegistry) lastAllow() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastAllowFlag
}

func TestCryptoKeyPairAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "node.key")

	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := SaveKeyPair(privPath, pub, priv); err != nil {
		t.Fatalf("SaveKeyPair: %v", err)
	}

	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("stat priv: %v", err)
	}
	if got := privInfo.Mode().Perm(); got != 0o400 {
		t.Fatalf("priv key mode = %o, want 0400", got)
	}
	pubInfo, err := os.Stat(privPath + ".pub")
	if err != nil {
		t.Fatalf("stat pub: %v", err)
	}
	if got := pubInfo.Mode().Perm(); got != 0o644 {
		t.Fatalf("pub key mode = %o, want 0644", got)
	}

	loadedPub, loadedPriv, err := LoadKeyPair(privPath)
	if err != nil {
		t.Fatalf("LoadKeyPair: %v", err)
	}
	fp1 := PubKeyFingerprint(pub)
	fp2 := PubKeyFingerprint(loadedPub)
	if !strings.HasPrefix(fp1, "SHA256:") || fp1 != fp2 {
		t.Fatalf("fingerprint mismatch: %s vs %s", fp1, fp2)
	}
	if len(loadedPriv) != len(priv) {
		t.Fatalf("private key length mismatch")
	}

	if runtime.GOOS == "linux" {
		if h := SelfBinarySHA256(); len(h) != 64 {
			t.Fatalf("expected 64-char hex SelfBinarySHA256, got %q", h)
		}
	}
}

func TestVerifyChainAndTamperDetection(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	makeChain := func(n int) []core.SignedEvent {
		chain := make([]core.SignedEvent, 0, n)
		prev := GenesisHash
		base := time.Now().UTC().Truncate(time.Millisecond)
		for i := 1; i <= n; i++ {
			ev := core.SignedEvent{
				Seq:         int64(i),
				NodeID:      "node-1",
				EventType:   "test_event",
				PrevHash:    prev,
				PayloadJSON: `{"i":` + string(rune('0'+i)) + `}`,
				TS:          base.Add(time.Duration(i) * time.Second),
			}
			if err := SignEvent(priv, &ev); err != nil {
				t.Fatalf("SignEvent %d: %v", i, err)
			}
			if err := VerifyEventSignature(pub, ev); err != nil {
				t.Fatalf("VerifyEventSignature %d: %v", i, err)
			}
			chain = append(chain, ev)
			prev = ev.Hash
		}
		return chain
	}

	valid := makeChain(4)
	if n, err := VerifyChain(valid); err != nil || n != 4 {
		t.Fatalf("VerifyChain(valid) = (%d, %v), want (4, nil)", n, err)
	}

	// Gap in seq
	withGap := append([]core.SignedEvent(nil), valid...)
	withGap = append(withGap[:1], withGap[2:]...)
	if idx, err := VerifyChain(withGap); err == nil || idx != 1 {
		t.Fatalf("VerifyChain(gap) = (%d, %v), want (1, non-nil)", idx, err)
	}

	// Altered payload
	altered := append([]core.SignedEvent(nil), valid...)
	altered[2].PayloadJSON = `{"tampered":true}`
	if idx, err := VerifyChain(altered); err == nil || idx != 2 {
		t.Fatalf("VerifyChain(altered) = (%d, %v), want (2, non-nil)", idx, err)
	}
	if err := VerifyEventSignature(pub, altered[2]); err == nil {
		t.Fatalf("VerifyEventSignature should fail on altered payload")
	}

	// Bad prev_hash
	badPrev := append([]core.SignedEvent(nil), valid...)
	badPrev[1].PrevHash = strings.Repeat("a", 64)
	if idx, err := VerifyChain(badPrev); err == nil || idx != 1 {
		t.Fatalf("VerifyChain(badPrev) = (%d, %v), want (1, non-nil)", idx, err)
	}
}

func TestHubJoinTokenPinningAndIdentityTampered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	eb := bus.New()
	notif := &mockNotifier{}
	var tamperMu sync.Mutex
	tamperCalls := 0

	srv, err := NewServer(ServerConfig{
		Store:        st,
		Bus:          eb,
		Notifier:     notif,
		JoinTokenTTL: 200 * time.Millisecond,
		OnTamper: func(_ context.Context, _ core.NodeInfo, _ string) {
			tamperMu.Lock()
			tamperCalls++
			tamperMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// 1. Expired join token rejected.
	expTok, err := srv.CreateJoinToken("expired-node")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	binV1 := strings.Repeat("a", 64)
	_, privExp, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "expired-node", expTok, privExp, binV1); err == nil {
		t.Fatal("expected expired join token to be rejected")
	}

	// 2. Valid single-use join token enrolls and pins node-a.
	tok, err := srv.CreateJoinToken("node-a")
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "node-a", tok, privA, binV1); err != nil {
		t.Fatalf("first enroll failed: %v", err)
	}

	node, err := st.GetNode(ctx, "node-a")
	if err != nil {
		t.Fatalf("GetNode(node-a): %v", err)
	}
	if node.PubKeyFP != PubKeyFingerprint(pubA) {
		t.Fatalf("pinned fp = %s, want %s", node.PubKeyFP, PubKeyFingerprint(pubA))
	}

	// 3. Reusing the same token for another node fails.
	_, privB, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "node-b", tok, privB, binV1); err == nil {
		t.Fatal("expected reused join token to be rejected")
	}

	// 4. Unauthenticated reconnect with DIFFERENT key for node-a is rejected and raises
	// NODE_IDENTITY_SPOOF_ATTEMPT audit alert WITHOUT DoS-tainting node status or invoking OnTamper.
	_, attackerPriv, _ := GenerateKeyPair()
	err = doSingleHello(ctx, wsURL, "node-a", "", attackerPriv, binV1)
	if err == nil || !strings.Contains(err.Error(), "node_identity_tampered") {
		t.Fatalf("expected node_identity_tampered error, got: %v", err)
	}

	nodeAfter, err := st.GetNode(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if nodeAfter.Status == core.NodeStatusTampered {
		t.Fatalf("unauthenticated spoof attempt must not taint node status to tampered: got %s", nodeAfter.Status)
	}

	waitForCondition(t, 3*time.Second, func() bool {
		for _, inc := range notif.getIncidents() {
			if inc.Title == "NODE_IDENTITY_SPOOF_ATTEMPT" && inc.Severity == core.SeverityWarn && inc.RecommendedAction == core.ActionNone {
				return true
			}
		}
		return false
	}, "async warn/none NODE_IDENTITY_SPOOF_ATTEMPT incident delivered")

	tamperMu.Lock()
	gotTamper := tamperCalls
	tamperMu.Unlock()
	if gotTamper != 0 {
		t.Fatalf("OnTamper calls on unauthenticated spoof = %d, want 0", gotTamper)
	}
}

func doSingleHello(ctx context.Context, wsURL, nodeID, token string, priv []byte, binSHA string) error {
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		return err
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	var chEnv Envelope
	if err := wsjson.Read(ctx, conn, &chEnv); err != nil {
		return err
	}
	var ch ChallengePayload
	if err := json.Unmarshal(chEnv.Payload, &ch); err != nil {
		return err
	}

	pub := make([]byte, 32)
	copy(pub, priv[32:])
	hello := HelloPayload{
		JoinToken:    token,
		NodeID:       nodeID,
		NodeName:     nodeID,
		PubKey:       EncodePublicKey(pub),
		Nonce:        ch.Nonce,
		BinarySHA256: binSHA,
	}
	sig := SignBytes(priv, canonicalHelloBytes(hello))
	helloEnv, err := marshalEnvelope(MsgHello, "", nodeID, hello, sig)
	if err != nil {
		return err
	}
	if err := wsjson.Write(ctx, conn, helloEnv); err != nil {
		return err
	}

	var resp Envelope
	if err := wsjson.Read(ctx, conn, &resp); err != nil {
		return err
	}
	if resp.Type == MsgError {
		var ep ErrorPayload
		_ = json.Unmarshal(resp.Payload, &ep)
		return fmt.Errorf("%s: %s", ep.Code, ep.Message)
	}
	if resp.Type != MsgHelloAck {
		return fmt.Errorf("unexpected response type: %s", resp.Type)
	}
	return nil
}

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestHubNodeRoundTripMaydayLogTamperAndDeadman(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	eb := bus.New()
	notif := &mockNotifier{}
	var maydayCh = make(chan core.SignedEvent, 2)

	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              eb,
		Notifier:         notif,
		HeartbeatTimeout: 200 * time.Millisecond,
		WatchdogInterval: 50 * time.Millisecond,
		OnMayday: func(_ context.Context, _ core.NodeInfo, ev core.SignedEvent) {
			maydayCh <- ev
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("prod-1")
	if err != nil {
		t.Fatal(err)
	}

	tools := newFakeToolRegistry()
	tools.Register(&fakeTool{
		spec: core.ToolSpec{Name: "get_status", Mode: core.ToolModeReadOnly},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			return "ok:" + string(args), nil
		},
	})
	tools.Register(&fakeTool{
		spec: core.ToolSpec{Name: "kill_proc", Mode: core.ToolModeAction},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			return "killed:" + string(args), nil
		},
	})

	_, nodePriv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "prod-1",
		NodeName:          "prod-1",
		JoinToken:         tok,
		PrivateKey:        nodePriv,
		PinnedHubFP:       srv.Fingerprint(),
		AllowInsecureWS:   true,
		Tools:             tools,
		HeartbeatInterval: 10 * time.Second,
		BufferSize:        50,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Buffer an event BEFORE connecting to test ring-buffer replay on connect.
	if _, err := client.EnqueueEvent(ctx, "pre_connect", map[string]any{"n": 1}); err != ErrNotConnected {
		t.Fatalf("expected ErrNotConnected while offline, got %v", err)
	}
	if client.BufferedCount() != 1 {
		t.Fatalf("BufferedCount = %d, want 1", client.BufferedCount())
	}

	clientCtx, clientCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(clientCtx)
	}()

	waitForCondition(t, 3*time.Second, client.Connected, "client connected")

	// Live Hub -> Node command round-trip (readonly tool).
	resp, err := srv.DispatchCommand(ctx, "prod-1", core.CommandRequest{
		Action: "get_status",
		Params: map[string]any{"unit": "nginx"},
	})
	if err != nil {
		t.Fatalf("DispatchCommand(readonly): %v", err)
	}
	if !resp.OK || !strings.Contains(resp.Output, "nginx") {
		t.Fatalf("unexpected readonly response: %+v", resp)
	}
	if tools.lastAllow() {
		t.Fatal("expected allowAction=false for readonly tool")
	}

	// Live Hub -> Node command round-trip (action tool).
	resp2, err := srv.DispatchCommand(ctx, "prod-1", core.CommandRequest{
		Action: "kill_proc",
		Params: map[string]any{"pid": 1234},
	})
	if err != nil {
		t.Fatalf("DispatchCommand(action): %v", err)
	}
	if !resp2.OK || !strings.Contains(resp2.Output, "1234") {
		t.Fatalf("unexpected action response: %+v", resp2)
	}
	if !tools.lastAllow() {
		t.Fatal("expected allowAction=true for approved hub action command")
	}

	// Send additional events + MAYDAY.
	for i := 0; i < 12; i++ {
		if _, err := client.EnqueueEvent(ctx, "audit", map[string]any{"i": i}); err != nil {
			t.Fatalf("EnqueueEvent %d: %v", i, err)
		}
	}
	if err := client.SendMayday(ctx, "MAYDAY_FANOTIFY_ETC_VIGIL", map[string]any{"path": "/etc/vigil/config.yaml"}); err != nil {
		t.Fatalf("SendMayday: %v", err)
	}

	select {
	case ev := <-maydayCh:
		if ev.EventType != "MAYDAY_FANOTIFY_ETC_VIGIL" {
			t.Fatalf("unexpected mayday event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for MAYDAY callback")
	}

	waitForCondition(t, 3*time.Second, func() bool {
		evs, err := st.ListSignedEvents(ctx, "prod-1", 0, 100)
		return err == nil && len(evs) == 14
	}, "14 signed events persisted")

	// Verify Dead-Man's heartbeat timeout emits critical alert with last 10 events.
	srv.mu.Lock()
	srv.watchdogCoalesceWindow = 20 * time.Millisecond
	srv.mu.Unlock()
	clientCancel()
	<-done
	time.Sleep(250 * time.Millisecond)
	srv.CheckHeartbeats(ctx, time.Now().UTC())

	node, err := st.GetNode(ctx, "prod-1")
	if err != nil {
		t.Fatal(err)
	}
	if node.Status != core.NodeStatusOffline {
		t.Fatalf("expected node offline after deadman timeout, got %s", node.Status)
	}

	var deadmanInc *core.Incident
	waitForCondition(t, 3*time.Second, func() bool {
		for _, inc := range notif.getIncidents() {
			if inc.Title == "NODE_HEARTBEAT_TIMEOUT" {
				deadmanInc = inc
				return true
			}
		}
		return false
	}, "async NODE_HEARTBEAT_TIMEOUT incident delivered")
	var evData struct {
		LastEvents []core.SignedEvent `json:"last_events"`
	}
	if err := json.Unmarshal([]byte(deadmanInc.Evidence), &evData); err != nil {
		t.Fatalf("decode deadman evidence: %v", err)
	}
	if len(evData.LastEvents) != 10 {
		t.Fatalf("expected 10 preserved events in deadman alert, got %d", len(evData.LastEvents))
	}

	// Out-of-Band probe against loopback is blocked by default; opt-in test flag verifies HTTP 200 handling.
	srv.mu.Lock()
	srv.allowLoopbackProbe = true
	srv.mu.Unlock()
	pr, err := srv.ProbeNodeExternal(ctx, ts.URL+"/health")
	srv.mu.Lock()
	srv.allowLoopbackProbe = false
	srv.mu.Unlock()
	if err != nil || !pr.Reachable || pr.StatusCode != http.StatusOK {
		t.Fatalf("ProbeNodeExternal(http) = (%+v, %v)", pr, err)
	}

	// Test LOG_TAMPERING detection on broken chain.
	tok2, _ := srv.CreateJoinToken("tamper-chain")
	pub2, priv2, _ := GenerateKeyPair()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	var chEnv Envelope
	_ = wsjson.Read(ctx, conn, &chEnv)
	var ch ChallengePayload
	_ = json.Unmarshal(chEnv.Payload, &ch)
	hello := HelloPayload{
		JoinToken: tok2,
		NodeID:    "tamper-chain",
		NodeName:  "tamper-chain",
		PubKey:    EncodePublicKey(pub2),
		Nonce:     ch.Nonce,
	}
	he, _ := marshalEnvelope(MsgHello, "", "tamper-chain", hello, SignBytes(priv2, canonicalHelloBytes(hello)))
	_ = wsjson.Write(ctx, conn, he)
	var ackEnv Envelope
	_ = wsjson.Read(ctx, conn, &ackEnv)

	// Send valid seq=1, verify signed event_ack, then skip directly to seq=3.
	ev1 := core.SignedEvent{Seq: 1, NodeID: "tamper-chain", EventType: "ok", PrevHash: GenesisHash, PayloadJSON: "{}", TS: time.Now().UTC()}
	_ = SignEvent(priv2, &ev1)
	e1, _ := marshalEnvelope(MsgEvent, "1", "tamper-chain", ev1, ev1.Signature)
	_ = wsjson.Write(ctx, conn, e1)

	var evAckEnv Envelope
	if err := wsjson.Read(ctx, conn, &evAckEnv); err != nil {
		t.Fatalf("read event_ack for seq=1: %v", err)
	}
	if evAckEnv.Type != MsgEventAck {
		t.Fatalf("expected event_ack for seq=1, got %+v", evAckEnv)
	}
	var evAck EventAckPayload
	if err := json.Unmarshal(evAckEnv.Payload, &evAck); err != nil || evAck.AckSeq != 1 || evAck.AckHash != ev1.Hash {
		t.Fatalf("unexpected event_ack payload: %+v err=%v", evAck, err)
	}
	if err := VerifyBytes(srv.PublicKey(), canonicalEventAckBytes(evAck), evAckEnv.Signature); err != nil {
		t.Fatalf("invalid hub event_ack signature: %v", err)
	}

	ev3 := core.SignedEvent{Seq: 3, NodeID: "tamper-chain", EventType: "skip", PrevHash: ev1.Hash, PayloadJSON: "{}", TS: time.Now().UTC()}
	_ = SignEvent(priv2, &ev3)
	e3, _ := marshalEnvelope(MsgEvent, "3", "tamper-chain", ev3, ev3.Signature)
	_ = wsjson.Write(ctx, conn, e3)

	var errEnv Envelope
	if err := wsjson.Read(ctx, conn, &errEnv); err != nil {
		t.Fatalf("read log_tampering error: %v", err)
	}
	if errEnv.Type != MsgError {
		t.Fatalf("expected error envelope, got %+v", errEnv)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "log_tampering" {
		t.Fatalf("expected code log_tampering, got %q", ep.Code)
	}

	foundLogTamper := false
	for _, inc := range notif.getIncidents() {
		if inc.Title == "CRITICAL: LOG_TAMPERING" && inc.NodeID == "tamper-chain" {
			foundLogTamper = true
			break
		}
	}
	if !foundLogTamper {
		t.Fatal("expected CRITICAL: LOG_TAMPERING incident")
	}
}

func TestCanonicalHelloBytesAndTOFUPinning(t *testing.T) {
	base := HelloPayload{
		NodeID:          "n|1",
		NodeName:        "name",
		PubKey:          "pk",
		Nonce:           "nonce",
		CloudProvider:   "hetzner",
		CloudInstanceID: "123",
		LastSeq:         10,
	}
	altDelim := base
	altDelim.NodeID = "n"
	altDelim.NodeName = "1|name"
	if string(canonicalHelloBytes(base)) == string(canonicalHelloBytes(altDelim)) {
		t.Fatal("canonicalHelloBytes collided on delimiter injection")
	}
	altProvider := base
	altProvider.CloudProvider = "proxmox"
	if string(canonicalHelloBytes(base)) == string(canonicalHelloBytes(altProvider)) {
		t.Fatal("canonicalHelloBytes did not cover CloudProvider")
	}
	altInst := base
	altInst.CloudInstanceID = "456"
	if string(canonicalHelloBytes(base)) == string(canonicalHelloBytes(altInst)) {
		t.Fatal("canonicalHelloBytes did not cover CloudInstanceID")
	}
	altSeq := base
	altSeq.LastSeq = 11
	if string(canonicalHelloBytes(base)) == string(canonicalHelloBytes(altSeq)) {
		t.Fatal("canonicalHelloBytes did not cover LastSeq")
	}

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

	tok, err := srv.CreateJoinToken("tofu-node")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var pinnedFP string
	var enrolledCount int

	_, nodePriv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:          ts.URL,
		NodeID:          "tofu-node",
		NodeName:        "tofu-node",
		JoinToken:       tok,
		PrivateKey:      nodePriv,
		PinnedHubFP:     "", // TOFU: empty on first connect
		AllowInsecureWS: true,
		OnHubPinned: func(fp string) {
			mu.Lock()
			pinnedFP = fp
			mu.Unlock()
		},
		OnEnrolled: func() {
			mu.Lock()
			enrolledCount++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cctx, ccancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(cctx)
	}()

	waitForCondition(t, 3*time.Second, client.Connected, "tofu client connected")
	ccancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if pinnedFP != srv.Fingerprint() {
		t.Fatalf("OnHubPinned got %q, want %q", pinnedFP, srv.Fingerprint())
	}
	if enrolledCount != 1 {
		t.Fatalf("OnEnrolled count = %d, want 1", enrolledCount)
	}
}

func dialAndHello(t *testing.T, ctx context.Context, wsURL, nodeID, token string, priv []byte, binSHA string) (*websocket.Conn, string) {
	t.Helper()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}

	var chEnv Envelope
	if err := wsjson.Read(ctx, conn, &chEnv); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("read challenge: %v", err)
	}
	var ch ChallengePayload
	if err := json.Unmarshal(chEnv.Payload, &ch); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("unmarshal challenge: %v", err)
	}

	clientNonce, _ := GenerateToken(16)
	pub := make([]byte, 32)
	copy(pub, priv[32:])
	hello := HelloPayload{
		JoinToken:    token,
		NodeID:       nodeID,
		NodeName:     nodeID,
		PubKey:       EncodePublicKey(pub),
		Nonce:        ch.Nonce,
		ClientNonce:  clientNonce,
		BinarySHA256: binSHA,
	}
	sig := SignBytes(priv, canonicalHelloBytes(hello))
	helloEnv, err := marshalEnvelope(MsgHello, "", nodeID, hello, sig)
	if err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("marshal hello: %v", err)
	}
	if err := wsjson.Write(ctx, conn, helloEnv); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("write hello: %v", err)
	}

	var ackEnv Envelope
	if err := wsjson.Read(ctx, conn, &ackEnv); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("read hello_ack: %v", err)
	}
	if ackEnv.Type != MsgHelloAck {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("expected hello_ack, got %+v", ackEnv)
	}
	var ack HelloAckPayload
	if err := json.Unmarshal(ackEnv.Payload, &ack); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("unmarshal hello_ack: %v", err)
	}
	hubPub, err := DecodePublicKey(ch.HubPubKey)
	if err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("decode hub pubkey: %v", err)
	}
	if ack.ClientNonce != clientNonce {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("hello_ack client_nonce mismatch: got %q, want %q", ack.ClientNonce, clientNonce)
	}
	if err := VerifyBytes(hubPub, canonicalHelloAckBytes(ack), ackEnv.Signature); err != nil {
		_ = conn.Close(websocket.StatusNormalClosure, "")
		t.Fatalf("invalid hello_ack signature: %v", err)
	}
	return conn, ch.Nonce
}

func sendSignedHeartbeat(t *testing.T, ctx context.Context, conn *websocket.Conn, nodeID, sessionNonce string, priv []byte, binSHA string, uptime int64, ts time.Time) {
	t.Helper()
	hb := HeartbeatPayload{
		NodeID:       nodeID,
		SessionNonce: sessionNonce,
		BinarySHA256: binSHA,
		BootID:       "boot-1",
		UptimeSec:    uptime,
		TS:           ts,
	}
	sig := SignBytes(priv, canonicalHeartbeatBytes(hb))
	env, err := marshalEnvelope(MsgHeartbeat, "", nodeID, hb, sig)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	if err := wsjson.Write(ctx, conn, env); err != nil {
		t.Fatalf("write heartbeat: %v", err)
	}
}

func TestBinarySHA256DeduplicationAndRePin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	eb := bus.New()
	subCh, unsub := eb.Subscribe(64)
	defer unsub()

	var busMu sync.Mutex
	incidentCreatedBusEvents := 0
	go func() {
		for ev := range subCh {
			if ev.Type == "incident_created" {
				busMu.Lock()
				incidentCreatedBusEvents++
				busMu.Unlock()
			}
		}
	}()

	notif := &mockNotifier{}
	var tamperMu sync.Mutex
	tamperReasons := []string{}

	srv, err := NewServer(ServerConfig{
		Store:    st,
		Bus:      eb,
		Notifier: notif,
		OnTamper: func(_ context.Context, _ core.NodeInfo, reason string) {
			tamperMu.Lock()
			tamperReasons = append(tamperReasons, reason)
			tamperMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	binV1 := strings.Repeat("1", 64)
	binV2 := strings.Repeat("2", 64)
	binV3 := strings.Repeat("3", 64)
	binV4 := strings.Repeat("4", 64)

	// Enroll msk-node-1 with binV1.
	tok, err := srv.CreateJoinToken("msk-node-1")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wantFP := PubKeyFingerprint(pub)

	conn, nonce1 := dialAndHello(t, ctx, wsURL, "msk-node-1", tok, priv, binV1)
	defer conn.Close(websocket.StatusNormalClosure, "")

	hbTS := time.Now().UTC().Add(-10 * time.Second)
	nextTS := func() time.Time {
		hbTS = hbTS.Add(10 * time.Millisecond)
		return hbTS
	}

	// First mid-session heartbeat with changed binary_sha256 (binV2) must immediately
	// flag NodeStatusTampered, send binary_tampered, evict from s.conns, and close WS.
	sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV2, 20, nextTS())

	var errEnv Envelope
	if err := wsjson.Read(ctx, conn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected binary_tampered error on mid-session mismatch, got (%+v, %v)", errEnv, err)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(errEnv.Payload, &ep)
	if ep.Code != "binary_tampered" {
		t.Fatalf("error code = %q, want binary_tampered", ep.Code)
	}

	waitForCondition(t, 3*time.Second, func() bool {
		srv.mu.RLock()
		_, connected := srv.conns["msk-node-1"]
		srv.mu.RUnlock()
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.Status == core.NodeStatusTampered && !connected
	}, "mid-session binary mismatch quarantined")

	// Repeated reconnect attempts with the same changed hash (binV2) must be deduplicated:
	// still ONLY 1 BINARY_SHA256_CHANGED incident row, 1 notifier call, 1 bus event, and 1 OnTamper call.
	for i := 0; i < 4; i++ {
		if err := doSingleHello(ctx, wsURL, "msk-node-1", "", priv, binV2); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
			t.Fatalf("expected binary_tampered rejection on repeated binV2 reconnect #%d, got %v", i+1, err)
		}
	}

	// Must have ONLY 1 BINARY_SHA256_CHANGED incident row, 1 notifier call, 1 bus event, and 1 OnTamper call.
	incs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "msk-node-1"})
	if err != nil {
		t.Fatalf("ListIncidents: %v", err)
	}
	if len(incs) != 1 {
		t.Fatalf("expected 1 deduplicated incident, got %d: %+v", len(incs), incs)
	}
	origIncID := incs[0].ID
	origCreatedAt := incs[0].CreatedAt
	if incs[0].Title != "BINARY_SHA256_CHANGED" || incs[0].Fingerprint != "binary_sha256:msk-node-1" || incs[0].Status != core.IncidentStatusOpen {
		t.Fatalf("unexpected incident: %+v", incs[0])
	}
	if got := len(notif.getIncidents()); got != 1 {
		t.Fatalf("notifier incident count = %d, want 1", got)
	}
	busMu.Lock()
	gotBus := incidentCreatedBusEvents
	busMu.Unlock()
	if gotBus != 1 {
		t.Fatalf("incident_created bus events = %d, want 1", gotBus)
	}
	tamperMu.Lock()
	gotTamper := len(tamperReasons)
	tamperMu.Unlock()
	if gotTamper != 1 {
		t.Fatalf("OnTamper calls for repeated same hash = %d, want 1", gotTamper)
	}

	// Sending a DIFFERENT changed hash (binV3) updates the same open incident in place
	// (preserving ID & CreatedAt) and invokes OnTamper once more for the new distinct hash.
	time.Sleep(10 * time.Millisecond)
	for i := 0; i < 2; i++ {
		if err := doSingleHello(ctx, wsURL, "msk-node-1", "", priv, binV3); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
			t.Fatalf("expected binary_tampered rejection on binV3 reconnect #%d, got %v", i+1, err)
		}
	}

	incs, err = st.ListIncidents(ctx, core.IncidentFilter{NodeID: "msk-node-1"})
	if err != nil {
		t.Fatalf("ListIncidents after binV3: %v", err)
	}
	if len(incs) != 1 {
		t.Fatalf("expected still 1 incident after binV3, got %d", len(incs))
	}
	if incs[0].ID != origIncID || !incs[0].CreatedAt.Equal(origCreatedAt) {
		t.Fatalf("incident ID/CreatedAt changed: got (%s, %v), want (%s, %v)", incs[0].ID, incs[0].CreatedAt, origIncID, origCreatedAt)
	}
	if !strings.Contains(incs[0].Evidence, binV3) {
		t.Fatalf("expected updated evidence to mention binV3, got %s", incs[0].Evidence)
	}
	tamperMu.Lock()
	gotTamper = len(tamperReasons)
	tamperMu.Unlock()
	if gotTamper != 2 {
		t.Fatalf("OnTamper calls after second distinct hash = %d, want 2", gotTamper)
	}

	// Non-64-hex binary_sha256 rejected by RePinNode.
	if _, err := srv.RePinNode(ctx, "msk-node-1", "not-valid-hex"); err == nil {
		t.Fatal("expected RePinNode to reject non-64-char hex hash")
	}

	// Re-pin with explicit hash binV3 after quarantine:
	// keeps Ed25519 pubkey, updates BinarySHA256, clears tampered to offline (no live session), resolves open incident.
	repinned, err := srv.RePinNode(ctx, "msk-node-1", binV3)
	if err != nil {
		t.Fatalf("RePinNode(explicit): %v", err)
	}
	if repinned.PubKeyFP != wantFP {
		t.Fatalf("pubkey fingerprint changed on re-pin: got %s, want %s", repinned.PubKeyFP, wantFP)
	}
	if repinned.BinarySHA256 != binV3 {
		t.Fatalf("BinarySHA256 = %q, want %q", repinned.BinarySHA256, binV3)
	}
	if repinned.Status != core.NodeStatusOffline {
		t.Fatalf("status after quarantined-node re-pin = %q, want %q", repinned.Status, core.NodeStatusOffline)
	}
	incAfter, err := st.GetIncident(ctx, origIncID)
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if incAfter.Status != core.IncidentStatusResolved {
		t.Fatalf("incident status after re-pin = %q, want %q", incAfter.Status, core.IncidentStatusResolved)
	}

	// Reconnect with binV3 after RePinNode succeeds and subsequent heartbeats proceed cleanly.
	conn2, nonce2 := dialAndHello(t, ctx, wsURL, "msk-node-1", "", priv, binV3)
	defer conn2.Close(websocket.StatusNormalClosure, "")
	sendSignedHeartbeat(t, ctx, conn2, "msk-node-1", nonce2, priv, binV3, 160, nextTS())
	sendSignedHeartbeat(t, ctx, conn2, "msk-node-1", nonce2, priv, binV3, 180, nextTS())
	waitForCondition(t, 3*time.Second, func() bool {
		for _, n := range srv.ListNodes() {
			if n.ID == "msk-node-1" && n.UptimeSec == 180 {
				return true
			}
		}
		return false
	}, "clean binV3 heartbeats processed")

	nodeClean, err := st.GetNode(ctx, "msk-node-1")
	if err != nil {
		t.Fatal(err)
	}
	if nodeClean.Status != core.NodeStatusOnline {
		t.Fatalf("expected online after clean heartbeats, got %q", nodeClean.Status)
	}
	tamperMu.Lock()
	gotTamper = len(tamperReasons)
	tamperMu.Unlock()
	if gotTamper != 2 {
		t.Fatalf("OnTamper unexpectedly called on clean heartbeats: got %d, want 2", gotTamper)
	}

	// Disconnect and reconnect with a new unplanned hash binV4 (handshake + heartbeats dedup).
	_ = conn2.Close(websocket.StatusNormalClosure, "")
	waitForCondition(t, 3*time.Second, func() bool {
		srv.mu.RLock()
		_, connected := srv.conns["msk-node-1"]
		srv.mu.RUnlock()
		return !connected
	}, "session unregistered after close")

	// Reconnect with unplanned binary hash binV4: Hub MUST quarantine the session with
	// MsgError{Code: "binary_tampered"} and NOT admit it into s.conns, while latching
	// NodeStatusTampered, recording 1 deduplicated BINARY_SHA256_CHANGED incident, and
	// firing OnTamper once across repeated handshake retries with the same tampered hash.
	if err := doSingleHello(ctx, wsURL, "msk-node-1", "", priv, binV4); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
		t.Fatalf("expected binary_tampered rejection on tampered handshake, got: %v", err)
	}
	if err := doSingleHello(ctx, wsURL, "msk-node-1", "", priv, binV4); err == nil || !strings.Contains(err.Error(), "binary_tampered") {
		t.Fatalf("expected second tampered handshake rejected with binary_tampered, got: %v", err)
	}
	srv.mu.RLock()
	_, tamperedConnected := srv.conns["msk-node-1"]
	srv.mu.RUnlock()
	if tamperedConnected {
		t.Fatal("binary-tampered node must be quarantined and NOT admitted into srv.conns")
	}
	tamperedNode, err := st.GetNode(ctx, "msk-node-1")
	if err != nil || tamperedNode.Status != core.NodeStatusTampered {
		t.Fatalf("expected NodeStatusTampered after quarantined binV4 handshake, got node=%+v err=%v", tamperedNode, err)
	}

	openIncs, err := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "msk-node-1", Status: core.IncidentStatusOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(openIncs) != 1 {
		t.Fatalf("expected 1 open incident for binV4, got %d", len(openIncs))
	}
	tamperMu.Lock()
	gotTamper = len(tamperReasons)
	tamperMu.Unlock()
	if gotTamper != 3 {
		t.Fatalf("expected OnTamper once across repeated tampered handshakes for binV4: got %d, want 3", gotTamper)
	}

	// Re-pin with empty SHA256 (auto-pin on next authenticated handshake/heartbeat).

	cleared, err := srv.RePinNode(ctx, "msk-node-1", "")
	if err != nil {
		t.Fatalf("RePinNode(clear): %v", err)
	}
	if cleared.BinarySHA256 != "" {
		t.Fatalf("expected cleared BinarySHA256, got %q", cleared.BinarySHA256)
	}
	if cleared.Status != core.NodeStatusOffline {
		t.Fatalf("status after offline re-pin = %q, want %q", cleared.Status, core.NodeStatusOffline)
	}
	openIncs, err = st.ListIncidents(ctx, core.IncidentFilter{NodeID: "msk-node-1", Status: core.IncidentStatusOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(openIncs) != 0 {
		t.Fatalf("expected 0 open incidents after offline re-pin, got %d", len(openIncs))
	}

	// Next authenticated handshake + heartbeat with binV4 pins binV4 cleanly.
	conn3, nonce3 := dialAndHello(t, ctx, wsURL, "msk-node-1", "", priv, binV4)
	defer conn3.Close(websocket.StatusNormalClosure, "")
	sendSignedHeartbeat(t, ctx, conn3, "msk-node-1", nonce3, priv, binV4, 240, nextTS())
	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.BinarySHA256 == binV4 && n.Status == core.NodeStatusOnline && n.UptimeSec == 240
	}, "auto-pinned binV4 on reconnect")

	openIncs, err = st.ListIncidents(ctx, core.IncidentFilter{NodeID: "msk-node-1", Status: core.IncidentStatusOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(openIncs) != 0 {
		t.Fatalf("expected 0 open incidents after auto-pin, got %d", len(openIncs))
	}
	tamperMu.Lock()
	gotTamper = len(tamperReasons)
	tamperMu.Unlock()
	if gotTamper != 3 {
		t.Fatalf("OnTamper count should remain 3 after auto-pin, got %d", gotTamper)
	}

	// Unknown node returns core.ErrNotFound.
	if _, err := srv.RePinNode(ctx, "does-not-exist", binV1); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("RePinNode(unknown) err = %v, want core.ErrNotFound", err)
	}
}

func TestHubSecurityHardening(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. MITM unsigned HelloAck must be rejected and must NOT wipe joinToken or poison chain head.
	hubPub, hubPriv, _ := GenerateKeyPair()
	mitmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       "mitm-nonce",
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}, "")
		_ = wsjson.Write(r.Context(), conn, chEnv)
		var helloEnv Envelope
		if err := wsjson.Read(r.Context(), conn, &helloEnv); err != nil {
			return
		}
		var hello HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hello)
		// Send UNSIGNED HelloAck with poisoned LastSeq=9999.
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hello.NodeID, HelloAckPayload{
			Accepted:    true,
			NodeID:      hello.NodeID,
			ClientNonce: hello.ClientNonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
			LastSeq:     9999,
			LastHash:    strings.Repeat("f", 64),
		}, "")
		_ = wsjson.Write(r.Context(), conn, ackEnv)
	}))
	defer mitmSrv.Close()

	_, clientPriv, _ := GenerateKeyPair()
	mitmClient, err := NewNodeClient(ClientConfig{
		HubURL:          mitmSrv.URL,
		NodeID:          "victim-mitm",
		NodeName:        "victim-mitm",
		JoinToken:       "secret-join-tok",
		PrivateKey:      clientPriv,
		PinnedHubFP:     PubKeyFingerprint(hubPub),
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mitmClient.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "hello_ack signature") {
		t.Fatalf("expected invalid hello_ack signature rejection, got: %v", err)
	}
	mitmClient.mu.Lock()
	if mitmClient.joinToken != "secret-join-tok" || mitmClient.lastSeq != 0 {
		mitmClient.mu.Unlock()
		t.Fatalf("forged hello_ack mutated client state: token=%q lastSeq=%d", mitmClient.joinToken, mitmClient.lastSeq)
	}
	mitmClient.mu.Unlock()

	// 2. Command anti-replay: cross-node, wrong session nonce, expired timestamp, and duplicate ID.
	var execCalls int
	var execMu sync.Mutex
	tools := newFakeToolRegistry()
	tools.Register(&fakeTool{
		spec: core.ToolSpec{Name: "ping", Mode: core.ToolModeReadOnly},
		fn: func(_ context.Context, _ json.RawMessage) (string, error) {
			execMu.Lock()
			execCalls++
			execMu.Unlock()
			return "pong", nil
		},
	})

	ackCh := make(chan core.CommandResponse, 8)
	cmdHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		sessNonce := "real-session-nonce"
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       sessNonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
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
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hello.NodeID, ackPayload, SignBytes(hubPriv, canonicalHelloAckBytes(ackPayload)))
		_ = wsjson.Write(r.Context(), conn, ackEnv)

		sendCmd := func(req core.CommandRequest, nonce string, ts time.Time) {
			sig := SignBytes(hubPriv, canonicalCommandBytes(req, nonce, ts))
			env, _ := marshalEnvelope(MsgCommand, req.ID, req.NodeID, req, sig)
			env.Nonce = nonce
			env.TS = ts
			_ = wsjson.Write(r.Context(), conn, env)
		}

		now := time.Now().UTC()
		// a) Cross-node command (signed for other-node)
		sendCmd(core.CommandRequest{ID: "cmd-cross", NodeID: "other-node", Action: "ping"}, sessNonce, now)
		// b) Wrong session nonce
		sendCmd(core.CommandRequest{ID: "cmd-nonce", NodeID: "cmd-node", Action: "ping"}, "old-session-nonce", now)
		// c) Expired timestamp
		sendCmd(core.CommandRequest{ID: "cmd-old", NodeID: "cmd-node", Action: "ping"}, sessNonce, now.Add(-5*time.Minute))
		// d) Valid command, then replayed with identical ID
		sendCmd(core.CommandRequest{ID: "cmd-ok", NodeID: "cmd-node", Action: "ping"}, sessNonce, now)
		sendCmd(core.CommandRequest{ID: "cmd-ok", NodeID: "cmd-node", Action: "ping"}, sessNonce, now)

		for i := 0; i < 5; i++ {
			var respEnv Envelope
			if err := wsjson.Read(r.Context(), conn, &respEnv); err != nil {
				return
			}
			var resp core.CommandResponse
			_ = json.Unmarshal(respEnv.Payload, &resp)
			ackCh <- resp
		}
	}))
	defer cmdHub.Close()

	cmdClient, err := NewNodeClient(ClientConfig{
		HubURL:            cmdHub.URL,
		NodeID:            "cmd-node",
		NodeName:          "cmd-node",
		PrivateKey:        clientPriv,
		PinnedHubFP:       PubKeyFingerprint(hubPub),
		AllowInsecureWS:   true,
		Tools:             tools,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = cmdClient.runOnce(cctx)
	}()

	results := map[string]core.CommandResponse{}
	okCount := 0
	for i := 0; i < 5; i++ {
		select {
		case resp := <-ackCh:
			if resp.OK {
				okCount++
			} else {
				results[resp.ID] = resp
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for command ack %d", i)
		}
	}
	ccancel()
	<-doneCh

	if okCount != 1 {
		t.Fatalf("expected exactly 1 command to succeed, got %d", okCount)
	}
	execMu.Lock()
	if execCalls != 1 {
		execMu.Unlock()
		t.Fatalf("expected tool executed once, got %d", execCalls)
	}
	execMu.Unlock()
	for _, id := range []string{"cmd-cross", "cmd-nonce", "cmd-old", "cmd-ok"} {
		if _, ok := results[id]; !ok {
			t.Fatalf("expected rejection ack for %s, got %+v", id, results)
		}
	}

	// 3. Hub server protections: spoof isolation, empty binary_sha256 tamper, heartbeat replay,
	// RePinNode preserving tampered on non-binary tamper, DB refresh, token name binding, and no-redirect probe.
	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		HeartbeatTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	// Token bound to "alpha" must reject "beta".
	tokAlpha, _ := srv.CreateJoinToken("alpha")
	_, betaPriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "beta", tokAlpha, betaPriv, strings.Repeat("a", 64)); err == nil {
		t.Fatal("expected join token bound to alpha to reject beta")
	}

	// Enroll "alpha" cleanly.
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	_, alphaPriv, _ := GenerateKeyPair()
	connA, nonceA := dialAndHello(t, ctx, wsURL, "alpha", tokAlpha, alphaPriv, hashA)
	defer connA.CloseNow()

	// Unauthenticated spoof while "alpha" is active must NOT flip alpha to tampered.
	_, attackerPriv, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "alpha", "", attackerPriv, hashA); err == nil {
		t.Fatal("expected spoof attempt rejected")
	}
	alphaNode, err := st.GetNode(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if alphaNode.Status != core.NodeStatusOnline {
		t.Fatalf("spoof attempt flipped active node status to %q, want online", alphaNode.Status)
	}

	// Replayed heartbeat (identical TS) must be rejected.
	ts1 := time.Now().UTC()
	sendSignedHeartbeat(t, ctx, connA, "alpha", nonceA, alphaPriv, hashA, 10, ts1)
	waitForCondition(t, 2*time.Second, func() bool {
		n, err := st.GetNode(ctx, "alpha")
		return err == nil && n.UptimeSec == 10
	}, "first valid heartbeat")

	sendSignedHeartbeat(t, ctx, connA, "alpha", nonceA, alphaPriv, hashA, 999, ts1)
	var errEnv Envelope
	if err := wsjson.Read(ctx, connA, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected replayed heartbeat error envelope, got (%+v, %v)", errEnv, err)
	}
	alphaNode, _ = st.GetNode(ctx, "alpha")
	if alphaNode.UptimeSec != 10 {
		t.Fatalf("replayed heartbeat mutated uptime to %d", alphaNode.UptimeSec)
	}

	// Out-of-band DB re-pin (simulating CLI Postgres fallback) picked up before mismatch alert.
	alphaNode.BinarySHA256 = hashB
	_ = st.UpsertNode(ctx, alphaNode)
	sendSignedHeartbeat(t, ctx, connA, "alpha", nonceA, alphaPriv, hashB, 20, ts1.Add(time.Second))
	waitForCondition(t, 2*time.Second, func() bool {
		n, err := st.GetNode(ctx, "alpha")
		return err == nil && n.UptimeSec == 20
	}, "DB-refreshed hash heartbeat")
	alphaNode, _ = st.GetNode(ctx, "alpha")
	if alphaNode.Status != core.NodeStatusOnline {
		t.Fatalf("expected online after DB-refreshed binary_sha256, got %q", alphaNode.Status)
	}

	// Omitting binary_sha256 (empty string) when pinned must trigger BINARY_SHA256_CHANGED
	// and immediately quarantine/evict the active session from s.conns.
	sendSignedHeartbeat(t, ctx, connA, "alpha", nonceA, alphaPriv, "", 30, ts1.Add(2*time.Second))
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		_, connected := srv.conns["alpha"]
		srv.mu.RUnlock()
		n, err := st.GetNode(ctx, "alpha")
		return err == nil && n.Status == core.NodeStatusTampered && n.UptimeSec == 30 && !connected
	}, "empty binary_sha256 flagged as tampered and session quarantined")

	// Add an open log_tampering incident AND mark binary_sha256 incident resolving:
	// RePinNode must resolve binary_sha256 but keep status tampered because log_tampering is still open.
	binInc, err := st.GetIncidentByFingerprint(ctx, "alpha", "binary_sha256:alpha")
	if err != nil {
		t.Fatalf("expected binary_sha256 incident: %v", err)
	}
	_ = st.UpdateIncidentStatus(ctx, binInc.ID, core.IncidentStatusResolving)
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:          "inc-log-tamper-1",
		NodeID:      "alpha",
		Source:      "hub",
		Title:       "CRITICAL: LOG_TAMPERING",
		Severity:    core.SeverityCritical,
		Status:      core.IncidentStatusOpen,
		Fingerprint: "log_tampering:alpha",
	})

	repinned, err := srv.RePinNode(ctx, "alpha", hashB)
	if err != nil {
		t.Fatalf("RePinNode: %v", err)
	}
	if repinned.Status != core.NodeStatusTampered {
		t.Fatalf("RePinNode cleared tampered despite open log_tampering incident: status=%q", repinned.Status)
	}
	binIncAfter, _ := st.GetIncident(ctx, binInc.ID)
	if binIncAfter.Status != core.IncidentStatusResolved {
		t.Fatalf("RePinNode did not resolve resolving binary_sha256 incident: status=%q", binIncAfter.Status)
	}

	// Dead-Man's CheckHeartbeats must still monitor a tampered node if an active session is present:
	// it must fire NODE_HEARTBEAT_TIMEOUT and close the session while keeping NodeStatusTampered sticky.
	srv.mu.Lock()
	srv.conns["alpha"] = &nodeSession{id: "stale-tampered", nodeID: "alpha"}
	srv.mu.Unlock()
	srv.CheckHeartbeats(ctx, time.Now().UTC().Add(10*time.Second))
	alphaAfterTimeout, _ := st.GetNode(ctx, "alpha")
	if alphaAfterTimeout.Status != core.NodeStatusTampered {
		t.Fatalf("CheckHeartbeats overwrote sticky tampered status: status=%q, want %q", alphaAfterTimeout.Status, core.NodeStatusTampered)
	}
	srv.mu.RLock()
	_, stillConnected := srv.conns["alpha"]
	srv.mu.RUnlock()
	if stillConnected {
		t.Fatal("CheckHeartbeats did not disconnect timed-out active tampered node session")
	}
	hbInc, hbErr := st.GetIncidentByFingerprint(ctx, "alpha", "heartbeat_timeout:alpha")
	if hbErr != nil || hbInc == nil {
		t.Fatalf("CheckHeartbeats did not emit NODE_HEARTBEAT_TIMEOUT incident for active tampered node: inc=%v err=%v", hbInc, hbErr)
	}

	// ProbeNodeExternal must NOT follow HTTP redirects.
	secretHit := false
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secret" {
			secretHit = true
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/secret", http.StatusFound)
	}))
	defer redirSrv.Close()
	srv.mu.Lock()
	srv.allowLoopbackProbe = true
	srv.mu.Unlock()
	pr, err := srv.ProbeNodeExternal(ctx, redirSrv.URL+"/start")
	srv.mu.Lock()
	srv.allowLoopbackProbe = false
	srv.mu.Unlock()
	if err != nil || pr.StatusCode != http.StatusFound || secretHit {
		t.Fatalf("ProbeNodeExternal followed redirect: pr=%+v err=%v secretHit=%v", pr, err, secretHit)
	}
}

func TestConcurrentEmitAndReconnectReplayOrder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var tamperCount int
	var tamperMu sync.Mutex
	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnTamper: func(_ context.Context, _ core.NodeInfo, reason string) {
			tamperMu.Lock()
			tamperCount++
			tamperMu.Unlock()
			t.Errorf("unexpected OnTamper during concurrent emit/replay: %s", reason)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, err := srv.CreateJoinToken("race-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "race-node",
		NodeName:          "race-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		BufferSize:        40,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
		BinarySHA256:      strings.Repeat("9", 64),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Pre-buffer 40 offline events (fills capacity) and verify 41st returns ErrOfflineBufferFull
	// without breaking hash chain continuity!
	for i := 1; i <= 40; i++ {
		if _, err := client.EnqueueEvent(ctx, "offline_pre", map[string]any{"i": i}); !errors.Is(err, ErrNotConnected) {
			t.Fatalf("pre-buffer %d err = %v, want ErrNotConnected", i, err)
		}
	}
	if _, err := client.EnqueueEvent(ctx, "offline_overflow", map[string]any{"i": 41}); !errors.Is(err, ErrOfflineBufferFull) {
		t.Fatalf("overflow emit err = %v, want ErrOfflineBufferFull", err)
	}
	if client.OfflineDroppedCount() != 1 {
		t.Fatalf("OfflineDroppedCount = %d, want 1", client.OfflineDroppedCount())
	}

	// Start client connection AND simultaneously fire 16 goroutines x 5 events = 80 concurrent emits
	// right across handshake + replay window!
	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()

	var wg sync.WaitGroup
	var acceptedConcurrent int64
	var accMu sync.Mutex
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				ev, err := client.EnqueueEvent(ctx, "concurrent_emit", map[string]any{"g": gid, "j": j})
				if ev != nil && (err == nil || errors.Is(err, ErrNotConnected)) {
					accMu.Lock()
					acceptedConcurrent++
					accMu.Unlock()
				}
				time.Sleep(time.Millisecond)
			}
		}(g)
	}
	wg.Wait()

	// Wait until connected and emit 20 more live events concurrently.
	waitForCondition(t, 5*time.Second, client.Connected, "client connected")
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				ev, err := client.EnqueueEvent(ctx, "live_emit", map[string]any{"g": gid, "j": j})
				if err != nil || ev == nil {
					t.Errorf("live emit (%d,%d) failed: %v", gid, j, err)
					return
				}
				accMu.Lock()
				acceptedConcurrent++
				accMu.Unlock()
			}
		}(g)
	}
	wg.Wait()

	wantTotal := int64(40) + acceptedConcurrent
	waitForCondition(t, 5*time.Second, func() bool {
		last, err := st.GetLastSignedEvent(ctx, "race-node")
		return err == nil && last != nil && last.Seq == wantTotal
	}, "all replayed and concurrent events persisted in order")

	runCancel()
	<-runDone

	evs, err := st.ListSignedEvents(ctx, "race-node", 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(evs)) != wantTotal {
		t.Fatalf("persisted events = %d, want %d", len(evs), wantTotal)
	}
	if n, err := VerifyChain(evs); err != nil || int64(n) != wantTotal {
		t.Fatalf("VerifyChain failed at %d: %v", n, err)
	}
	node, err := st.GetNode(ctx, "race-node")
	if err != nil {
		t.Fatal(err)
	}
	if node.Status != core.NodeStatusOnline {
		t.Fatalf("node status = %q, want online (no LOG_TAMPERING)", node.Status)
	}
	tamperMu.Lock()
	tc := tamperCount
	tamperMu.Unlock()
	if tc != 0 {
		t.Fatalf("tamperCount = %d, want 0", tc)
	}
}

func TestNodeClientBackoffResetsAfterHealthySession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubPub, hubPriv, _ := GenerateKeyPair()
	var mu sync.Mutex
	attempts := 0
	var healthyCloseAt time.Time
	var postHealthyDialAt time.Time
	doneCh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		attempt := attempts
		if attempt == 5 {
			postHealthyDialAt = time.Now()
		}
		mu.Unlock()

		if attempt <= 3 {
			// Immediately reject to drive exponential backoff up.
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")

		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ChallengePayload{
			Nonce:       fmt.Sprintf("nonce-%d", attempt),
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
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
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hello.NodeID, ackPayload, SignBytes(hubPriv, canonicalHelloAckBytes(ackPayload)))
		_ = wsjson.Write(r.Context(), conn, ackEnv)

		if attempt == 4 {
			// Keep session healthy for > healthySessionDuration (40ms), then close.
			time.Sleep(80 * time.Millisecond)
			mu.Lock()
			healthyCloseAt = time.Now()
			mu.Unlock()
			return
		}
		if attempt == 5 {
			close(doneCh)
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	_, priv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            srv.URL,
		NodeID:            "backoff-node",
		NodeName:          "backoff-node",
		PrivateKey:        priv,
		PinnedHubFP:       PubKeyFingerprint(hubPub),
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        800 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.healthySessionDuration = 40 * time.Millisecond

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()

	select {
	case <-doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for post-healthy reconnect")
	}
	runCancel()
	<-runDone

	mu.Lock()
	reconnectDelay := postHealthyDialAt.Sub(healthyCloseAt)
	mu.Unlock()
	// After 3 failures backoff was >= 160ms; after healthy attempt #4 it must reset to ~20ms (well under 120ms).
	if reconnectDelay > 120*time.Millisecond {
		t.Fatalf("expected backoff reset after healthy session (<=120ms), got reconnect delay %v", reconnectDelay)
	}
}

func TestSupersedeSessionPreservesNewPendingCommands(t *testing.T) {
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

	tok, _ := srv.CreateJoinToken("sup-node")
	_, priv, _ := GenerateKeyPair()
	bin := strings.Repeat("c", 64)

	// Connect session A.
	connA, _ := dialAndHello(t, ctx, wsURL, "sup-node", tok, priv, bin)
	defer connA.CloseNow()

	// Connect session B (supersedes session A for the same nodeID).
	connB, nonceB := dialAndHello(t, ctx, wsURL, "sup-node", "", priv, bin)
	defer connB.CloseNow()
	waitForCondition(t, 2*time.Second, func() bool {
		srv.mu.RLock()
		cur := srv.conns["sup-node"]
		srv.mu.RUnlock()
		return cur != nil && cur.nonce == nonceB
	}, "session B registered after HelloAck")

	// Register a pending command on session B and simultaneously force session A's close/unregister.
	dispDone := make(chan struct {
		resp *core.CommandResponse
		err  error
	}, 1)
	go func() {
		resp, err := srv.DispatchCommand(ctx, "sup-node", core.CommandRequest{
			ID:         "cmd-sess-b",
			Action:     "ping",
			TimeoutSec: 5,
		})
		dispDone <- struct {
			resp *core.CommandResponse
			err  error
		}{resp, err}
	}()

	// Read the command on session B.
	var cmdEnv Envelope
	if err := wsjson.Read(ctx, connB, &cmdEnv); err != nil {
		t.Fatalf("read cmd on session B: %v", err)
	}
	// Ensure session A is completely closed and its unregisterSession runs while cmd-sess-b is in-flight.
	_ = connA.Close(websocket.StatusNormalClosure, "bye")
	time.Sleep(50 * time.Millisecond)

	// Now reply with a properly signed command_ack on session B.
	ackResp := core.CommandResponse{ID: "cmd-sess-b", OK: true, Output: "alive-on-b"}
	ackTS := time.Now().UTC()
	sig := SignBytes(priv, canonicalCommandAckBytes(ackResp, nonceB, ackTS))
	ackEnv, _ := marshalEnvelope(MsgCommandAck, ackResp.ID, "sup-node", ackResp, sig)
	ackEnv.Nonce = nonceB
	ackEnv.TS = ackTS
	if err := wsjson.Write(ctx, connB, ackEnv); err != nil {
		t.Fatalf("write signed ack on session B: %v", err)
	}

	select {
	case res := <-dispDone:
		if res.err != nil {
			t.Fatalf("session B command aborted by session A unregister: %v", res.err)
		}
		if res.resp == nil || !res.resp.OK || res.resp.Output != "alive-on-b" {
			t.Fatalf("unexpected command response: %+v", res.resp)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for session B DispatchCommand")
	}
}

func TestSignedCommandAckVerification(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var tamperMu sync.Mutex
	tamperReasons := make(map[string]string)

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnTamper: func(_ context.Context, node core.NodeInfo, reason string) {
			tamperMu.Lock()
			tamperReasons[node.ID] = reason
			tamperMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	_, wrongPriv, _ := GenerateKeyPair()

	type dispRes struct {
		resp *core.CommandResponse
		err  error
	}

	startSession := func(nodeID string, priv ed25519.PrivateKey, joinTok string) (*websocket.Conn, string, chan dispRes, string) {
		conn, nonce := dialAndHello(t, ctx, wsURL, nodeID, joinTok, priv, strings.Repeat("d", 64))
		waitForCondition(t, 2*time.Second, func() bool {
			srv.mu.RLock()
			cur := srv.conns[nodeID]
			srv.mu.RUnlock()
			return cur != nil && cur.nonce == nonce
		}, nodeID+" session registered after HelloAck")

		cmdID := "cmd-sig-" + nodeID + "-" + nonce[:8]
		dispDone := make(chan dispRes, 1)
		go func() {
			resp, err := srv.DispatchCommand(ctx, nodeID, core.CommandRequest{
				ID:         cmdID,
				Action:     "get_survival",
				TimeoutSec: 5,
			})
			dispDone <- dispRes{resp, err}
		}()

		var cmdEnv Envelope
		if err := wsjson.Read(ctx, conn, &cmdEnv); err != nil {
			t.Fatalf("read command: %v", err)
		}
		return conn, nonce, dispDone, cmdID
	}

	assertTamperedAndClosed := func(label, nodeID string, conn *websocket.Conn, dispDone chan dispRes) {
		var errEnv Envelope
		if err := wsjson.Read(ctx, conn, &errEnv); err != nil || errEnv.Type != MsgError {
			t.Fatalf("%s: expected error envelope, got (%+v, %v)", label, errEnv, err)
		}
		// Hub must close the session with StatusPolicyViolation immediately after the error frame.
		var extra Envelope
		closeErr := wsjson.Read(ctx, conn, &extra)
		if closeErr == nil {
			t.Fatalf("%s: expected WebSocket close after tampered command_ack, got %+v", label, extra)
		}
		if status := websocket.CloseStatus(closeErr); status != websocket.StatusPolicyViolation {
			t.Fatalf("%s: close status = %v, want %v (err=%v)", label, status, websocket.StatusPolicyViolation, closeErr)
		}
		// Pending DispatchCommand must be rejected immediately (not hang until timeout).
		select {
		case res := <-dispDone:
			if !errors.Is(res.err, ErrNodeNotConnected) {
				t.Fatalf("%s: expected ErrNodeNotConnected for rejected pending command, got resp=%+v err=%v", label, res.resp, res.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: pending DispatchCommand was not rejected promptly", label)
		}
		waitForCondition(t, 2*time.Second, func() bool {
			srv.mu.RLock()
			_, connected := srv.conns[nodeID]
			srv.mu.RUnlock()
			return !connected
		}, label+" session evicted")

		// Tamper parity: NodeStatusTampered latched, critical NODE_IDENTITY_TAMPERED persisted,
		// OnTamper fired, and subsequent DispatchCommand quarantined with ErrNodeTampered.
		node, err := st.GetNode(ctx, nodeID)
		if err != nil {
			t.Fatalf("%s: GetNode(%s): %v", label, nodeID, err)
		}
		if node.Status != core.NodeStatusTampered {
			t.Fatalf("%s: node status = %q, want %q", label, node.Status, core.NodeStatusTampered)
		}
		inc, err := st.GetIncidentByFingerprint(ctx, nodeID, "node_identity_tampered:"+nodeID)
		if err != nil || inc == nil {
			t.Fatalf("%s: expected NODE_IDENTITY_TAMPERED incident, got inc=%+v err=%v", label, inc, err)
		}
		if inc.Title != "NODE_IDENTITY_TAMPERED" || inc.Severity != core.SeverityCritical {
			t.Fatalf("%s: unexpected incident title=%q severity=%q", label, inc.Title, inc.Severity)
		}
		tamperMu.Lock()
		reason := tamperReasons[nodeID]
		tamperMu.Unlock()
		if !strings.Contains(reason, "command_ack_bad_signature") {
			t.Fatalf("%s: OnTamper reason = %q, want substring command_ack_bad_signature", label, reason)
		}
		if _, err := srv.DispatchCommand(ctx, nodeID, core.CommandRequest{Action: "get_survival", TimeoutSec: 1}); !errors.Is(err, ErrNodeTampered) {
			t.Fatalf("%s: expected ErrNodeTampered after quarantine, got %v", label, err)
		}
	}

	// 1. Unsigned command_ack must quarantine node, persist NODE_IDENTITY_TAMPERED, fire OnTamper,
	//    reject pending command, evict session, and close with StatusPolicyViolation.
	tok1, _ := srv.CreateJoinToken("ack-node-unsigned")
	_, priv1, _ := GenerateKeyPair()
	conn1, nonce1, disp1, cmdID1 := startSession("ack-node-unsigned", priv1, tok1)
	defer conn1.CloseNow()
	fakeResp1 := core.CommandResponse{ID: cmdID1, OK: true, Output: "forged"}
	unsignedEnv, _ := marshalEnvelope(MsgCommandAck, fakeResp1.ID, "ack-node-unsigned", fakeResp1, "")
	unsignedEnv.Nonce = nonce1
	unsignedEnv.TS = time.Now().UTC()
	_ = wsjson.Write(ctx, conn1, unsignedEnv)
	assertTamperedAndClosed("unsigned command_ack", "ack-node-unsigned", conn1, disp1)

	// 2. Wrong-key signed command_ack must also quarantine + alert + evict + close.
	tok2, _ := srv.CreateJoinToken("ack-node-wrongkey")
	_, priv2, _ := GenerateKeyPair()
	conn2, nonce2, disp2, cmdID2 := startSession("ack-node-wrongkey", priv2, tok2)
	defer conn2.CloseNow()
	fakeResp2 := core.CommandResponse{ID: cmdID2, OK: true, Output: "forged"}
	now := time.Now().UTC()
	badSig := SignBytes(wrongPriv, canonicalCommandAckBytes(fakeResp2, nonce2, now))
	badKeyEnv, _ := marshalEnvelope(MsgCommandAck, fakeResp2.ID, "ack-node-wrongkey", fakeResp2, badSig)
	badKeyEnv.Nonce = nonce2
	badKeyEnv.TS = now
	_ = wsjson.Write(ctx, conn2, badKeyEnv)
	assertTamperedAndClosed("wrong-key command_ack", "ack-node-wrongkey", conn2, disp2)

	// 3. On a fresh valid session, wrong-nonce command_ack is rejected with error while valid signed ack succeeds.
	tok3, _ := srv.CreateJoinToken("ack-node-valid")
	_, priv3, _ := GenerateKeyPair()
	conn3, nonce3, disp3, cmdID3 := startSession("ack-node-valid", priv3, tok3)
	defer conn3.CloseNow()
	fakeResp3 := core.CommandResponse{ID: cmdID3, OK: true, Output: "forged"}
	now3 := time.Now().UTC()
	badNonceSig := SignBytes(priv3, canonicalCommandAckBytes(fakeResp3, "wrong-nonce", now3))
	badNonceEnv, _ := marshalEnvelope(MsgCommandAck, fakeResp3.ID, "ack-node-valid", fakeResp3, badNonceSig)
	badNonceEnv.Nonce = "wrong-nonce"
	badNonceEnv.TS = now3
	_ = wsjson.Write(ctx, conn3, badNonceEnv)
	var errEnv Envelope
	if err := wsjson.Read(ctx, conn3, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected error for wrong-nonce command_ack, got (%+v, %v)", errEnv, err)
	}

	// Pending command must still be waiting; now send valid signed ack.
	goodResp := core.CommandResponse{ID: cmdID3, OK: true, Output: "verified-ok"}
	goodTS := time.Now().UTC()
	goodSig := SignBytes(priv3, canonicalCommandAckBytes(goodResp, nonce3, goodTS))
	goodEnv, _ := marshalEnvelope(MsgCommandAck, goodResp.ID, "ack-node-valid", goodResp, goodSig)
	goodEnv.Nonce = nonce3
	goodEnv.TS = goodTS
	if err := wsjson.Write(ctx, conn3, goodEnv); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-disp3:
		if res.err != nil || res.resp == nil || res.resp.Output != "verified-ok" {
			t.Fatalf("expected verified-ok response, got resp=%+v err=%v", res.resp, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for valid signed command_ack")
	}
}

func TestCloudInstanceIDHijackRejectedOnReconnect(t *testing.T) {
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

	tok, _ := srv.CreateJoinToken("cloud-node")
	pub, priv, _ := GenerateKeyPair()
	bin := strings.Repeat("e", 64)

	dialWithCloud := func(token, provider, instID string) *websocket.Conn {
		conn, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		var chEnv Envelope
		if err := wsjson.Read(ctx, conn, &chEnv); err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		var ch ChallengePayload
		_ = json.Unmarshal(chEnv.Payload, &ch)
		hello := HelloPayload{
			JoinToken:       token,
			NodeID:          "cloud-node",
			NodeName:        "cloud-node",
			PubKey:          EncodePublicKey(pub),
			Nonce:           ch.Nonce,
			ClientNonce:     "cn-1",
			BinarySHA256:    bin,
			CloudProvider:   provider,
			CloudInstanceID: instID,
		}
		helloEnv, _ := marshalEnvelope(MsgHello, "", "cloud-node", hello, SignBytes(priv, canonicalHelloBytes(hello)))
		if err := wsjson.Write(ctx, conn, helloEnv); err != nil {
			t.Fatalf("write hello: %v", err)
		}
		var ackEnv Envelope
		if err := wsjson.Read(ctx, conn, &ackEnv); err != nil || ackEnv.Type != MsgHelloAck {
			t.Fatalf("read hello_ack: %+v %v", ackEnv, err)
		}
		return conn
	}

	// Enroll attempting to self-report cloud identity: Hub MUST ignore node self-reported values.
	c1 := dialWithCloud(tok, "hetzner", "11111")
	_ = c1.Close(websocket.StatusNormalClosure, "")

	enrolled, err := st.GetNode(ctx, "cloud-node")
	if err != nil {
		t.Fatal(err)
	}
	if enrolled.CloudProvider != "" || enrolled.CloudInstanceID != "" {
		t.Fatalf("hub must ignore self-reported cloud identity on enroll: got provider=%q instance_id=%q",
			enrolled.CloudProvider, enrolled.CloudInstanceID)
	}

	// Hub operator assigns the authoritative cloud binding out-of-band.
	if err := st.SetNodeCloudBinding(ctx, "cloud-node", "hetzner", "11111"); err != nil {
		t.Fatal(err)
	}

	// Reconnect attempting to hijack CloudProvider & CloudInstanceID to another server (e.g. the Hub).
	c2 := dialWithCloud("", "proxmox", "pve1/qemu/999")
	defer c2.CloseNow()

	got, err := st.GetNode(ctx, "cloud-node")
	if err != nil {
		t.Fatal(err)
	}
	if got.CloudProvider != "hetzner" || got.CloudInstanceID != "11111" {
		t.Fatalf("hub-assigned cloud identity was overwritten on reconnect: provider=%q instance_id=%q, want hetzner/11111",
			got.CloudProvider, got.CloudInstanceID)
	}
}

type lockCheckingNotifier struct {
	srv      *Server
	mu       sync.Mutex
	lockFree bool
	calls    int
}

func (n *lockCheckingNotifier) NotifyIncident(_ context.Context, inc *core.Incident) error {
	lk := n.srv.getNodeLock(inc.NodeID)
	acquired := lk.TryLock()
	if acquired {
		lk.Unlock()
	}
	n.mu.Lock()
	n.calls++
	if acquired {
		n.lockFree = true
	}
	n.mu.Unlock()
	return nil
}

func (n *lockCheckingNotifier) NotifyText(_ context.Context, _ string) error { return nil }

func TestNoExternalIOUnderNodeLocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	notif := &lockCheckingNotifier{}
	var srv *Server
	var cbMu sync.Mutex
	onTamperLockFree := false
	onMaydayLockFree := false
	onTelemLockFree := false

	var err error
	srv, err = NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		Notifier:         notif,
		HeartbeatTimeout: 50 * time.Millisecond,
		OnTamper: func(_ context.Context, node core.NodeInfo, _ string) {
			lk := srv.getNodeLock(node.ID)
			if lk.TryLock() {
				lk.Unlock()
				cbMu.Lock()
				onTamperLockFree = true
				cbMu.Unlock()
			}
		},
		OnMayday: func(_ context.Context, node core.NodeInfo, _ core.SignedEvent) {
			lk := srv.getNodeLock(node.ID)
			if lk.TryLock() {
				lk.Unlock()
				cbMu.Lock()
				onMaydayLockFree = true
				cbMu.Unlock()
			}
		},
		OnNodeTelemetry: func(_ context.Context, nodeID string, _ *core.NodeSnapshot, _ *core.SurvivalMetrics, _ []core.VulnFinding) {
			lk := srv.getNodeLock(nodeID)
			if lk.TryLock() {
				lk.Unlock()
				cbMu.Lock()
				onTelemLockFree = true
				cbMu.Unlock()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	notif.srv = srv
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, _ := srv.CreateJoinToken("lock-node")
	_, priv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "lock-node",
		NodeName:          "lock-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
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
	waitForCondition(t, 3*time.Second, client.Connected, "lock-node connected")

	// 1. Trigger MAYDAY -> tests NotifyIncident + OnMayday run outside nodeLocks.
	if err := client.SendMayday(ctx, "MAYDAY_TEST", map[string]any{"k": "v"}); err != nil {
		t.Fatalf("SendMayday: %v", err)
	}
	// 2. Trigger Telemetry -> tests OnNodeTelemetry runs outside nodeLocks.
	if err := client.SendTelemetry(ctx, &core.NodeSnapshot{NodeID: "lock-node"}, nil, nil); err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}
	// 3. Trigger Heartbeat timeout -> tests CheckHeartbeats NotifyIncident runs outside nodeLocks.
	waitForCondition(t, 3*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		return onMaydayLockFree && onTelemLockFree
	}, "mayday and telemetry callbacks invoked with nodeLock unlocked")

	time.Sleep(80 * time.Millisecond)
	srv.CheckHeartbeats(ctx, time.Now().UTC())

	// 4. Trigger identity tamper -> tests OnTamper + NotifyIncident run outside nodeLocks.
	srv.flagIdentityTampered(ctx, "lock-node", "synthetic tamper check")

	runCancel()
	<-runDone

	notif.mu.Lock()
	if notif.calls < 2 || !notif.lockFree {
		notif.mu.Unlock()
		t.Fatalf("NotifyIncident lock-free check failed: calls=%d lockFree=%v", notif.calls, notif.lockFree)
	}
	notif.mu.Unlock()
	cbMu.Lock()
	if !onTamperLockFree {
		cbMu.Unlock()
		t.Fatal("OnTamper was invoked while nodeLock was held")
	}
	cbMu.Unlock()
}

func TestSignedNodeTelemetryEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	var cbMu sync.Mutex
	var gotNodeID string
	var gotSnap *core.NodeSnapshot
	var gotMetrics *core.SurvivalMetrics
	var gotVulns []core.VulnFinding

	srv, err := NewServer(ServerConfig{
		Store: st,
		Bus:   bus.New(),
		OnNodeTelemetry: func(_ context.Context, nodeID string, snap *core.NodeSnapshot, metrics *core.SurvivalMetrics, vulns []core.VulnFinding) {
			cbMu.Lock()
			gotNodeID = nodeID
			gotSnap = snap
			gotMetrics = metrics
			gotVulns = vulns
			cbMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	tok, _ := srv.CreateJoinToken("telem-node")
	_, priv, _ := GenerateKeyPair()
	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "telem-node",
		NodeName:          "telem-node",
		JoinToken:         tok,
		PrivateKey:        priv,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		BinarySHA256:      strings.Repeat("7", 64),
	})
	if err != nil {
		t.Fatal(err)
	}

	// SendTelemetry while disconnected returns ErrNotConnected.
	if err := client.SendTelemetry(ctx, &core.NodeSnapshot{}, nil, nil); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("disconnected SendTelemetry err = %v, want ErrNotConnected", err)
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	waitForCondition(t, 3*time.Second, client.Connected, "telem-node connected")

	now := time.Now().UTC().Truncate(time.Millisecond)
	snap := &core.NodeSnapshot{
		Services: []core.ServiceStatus{
			{Name: "nginx", Kind: core.ServiceKindSystemd, State: "active", Active: true, Healthy: true},
		},
		Ports: []core.PortExposure{
			{Proto: "tcp", LocalAddr: "0.0.0.0", Port: 443, Public: true, ProcessName: "nginx"},
		},
		CollectedAt: now,
	}
	metrics := &core.SurvivalMetrics{
		Timestamp: now,
		CPUPct:    37.5,
		Load1:     1.25,
		DiskPct:   44.0,
		Status:    core.SurvivalOK,
	}
	vulns := []core.VulnFinding{
		{
			ID:        "vuln-remote-1",
			CVE:       "CVE-2026-0001",
			CVSS:      8.8,
			Pkg:       "openssl",
			Version:   "3.0.1",
			Ecosystem: "Debian",
			Exposed:   true,
			Status:    core.VulnStatusOpen,
		},
	}

	if err := client.SendTelemetry(ctx, snap, metrics, vulns); err != nil {
		t.Fatalf("SendTelemetry: %v", err)
	}

	waitForCondition(t, 3*time.Second, func() bool {
		cbMu.Lock()
		defer cbMu.Unlock()
		return gotNodeID == "telem-node"
	}, "OnNodeTelemetry callback fired")

	runCancel()
	<-runDone

	// Verify Store persistence across all three tables.
	persistedSnap, err := st.GetNodeSnapshot(ctx, "telem-node")
	if err != nil {
		t.Fatalf("GetNodeSnapshot: %v", err)
	}
	if len(persistedSnap.Services) != 1 || persistedSnap.Services[0].Name != "nginx" || len(persistedSnap.Ports) != 1 || persistedSnap.Ports[0].Port != 443 {
		t.Fatalf("unexpected persisted snapshot: %+v", persistedSnap)
	}

	persistedMetrics, err := st.ListMetrics(ctx, "telem-node", now.Add(-time.Minute), 10)
	if err != nil || len(persistedMetrics) != 1 || persistedMetrics[0].CPUPct != 37.5 {
		t.Fatalf("unexpected persisted metrics: %+v err=%v", persistedMetrics, err)
	}

	persistedVulns, err := st.ListVulns(ctx, "telem-node", "")
	if err != nil || len(persistedVulns) != 1 || persistedVulns[0].CVE != "CVE-2026-0001" {
		t.Fatalf("unexpected persisted vulns: %+v err=%v", persistedVulns, err)
	}

	cbMu.Lock()
	if gotSnap == nil || gotMetrics == nil || len(gotVulns) != 1 {
		cbMu.Unlock()
		t.Fatalf("callback missing fields: snap=%v metrics=%v vulns=%d", gotSnap, gotMetrics, len(gotVulns))
	}
	cbMu.Unlock()

	// Unsigned / tampered telemetry frame must be rejected and NOT persisted.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	rawConn, rawNonce := dialAndHello(t, ctx, wsURL, "telem-node", "", priv, strings.Repeat("7", 64))
	defer rawConn.CloseNow()

	badTP := TelemetryPayload{
		NodeID:       "telem-node",
		SessionNonce: rawNonce,
		TS:           time.Now().UTC(),
		Vulns:        []core.VulnFinding{{ID: "vuln-forged", CVE: "CVE-9999-9999", Status: core.VulnStatusOpen}},
	}
	badEnv, _ := marshalEnvelope(MsgNodeTelemetry, "", "telem-node", badTP, "bad-signature")
	_ = wsjson.Write(ctx, rawConn, badEnv)
	var errEnv Envelope
	if err := wsjson.Read(ctx, rawConn, &errEnv); err != nil || errEnv.Type != MsgError {
		t.Fatalf("expected error for forged telemetry, got (%+v, %v)", errEnv, err)
	}
	if _, err := st.GetVuln(ctx, "vuln-forged"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("forged telemetry vuln should not be persisted, got err=%v", err)
	}
}

func TestEnsureSelfSignedTLS(t *testing.T) {
	dir := t.TempDir()

	certPath, keyPath, fp1, err := EnsureSelfSignedTLS(dir, []string{"hub.example.com:8443", "10.20.30.40"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedTLS: %v", err)
	}
	if !strings.HasPrefix(fp1, "SHA256:") || len(fp1) != len("SHA256:")+64 {
		t.Fatalf("unexpected fingerprint format: %q", fp1)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := keyInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("tls key perm = %o, want 0600", perm)
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok {
		t.Fatalf("expected ECDSA public key, got %T", leaf.PublicKey)
	}
	hasDNS := false
	for _, d := range leaf.DNSNames {
		if d == "hub.example.com" {
			hasDNS = true
		}
	}
	if !hasDNS {
		t.Fatalf("expected hub.example.com in DNSNames, got %v", leaf.DNSNames)
	}
	hasIP := false
	for _, ip := range leaf.IPAddresses {
		if ip.String() == "10.20.30.40" {
			hasIP = true
		}
	}
	if !hasIP {
		t.Fatalf("expected 10.20.30.40 in IPAddresses, got %v", leaf.IPAddresses)
	}

	// Second call must reuse the existing valid certificate (>30d left).
	_, _, fp2, err := EnsureSelfSignedTLS(dir, []string{"hub.example.com"})
	if err != nil {
		t.Fatalf("second EnsureSelfSignedTLS: %v", err)
	}
	if fp2 != fp1 {
		t.Fatalf("expected existing valid cert reused: fp1=%s fp2=%s", fp1, fp2)
	}

	// Replace leaf with a cert expiring in 10 days (<30d threshold) -> leaf MUST rotate while 10-year CA stays identical.
	expPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	expTmpl := x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "expiring"},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     time.Now().UTC().Add(10 * 24 * time.Hour),
	}
	expDER, err := x509.CreateCertificate(rand.Reader, &expTmpl, &expTmpl, &expPriv.PublicKey, expPriv)
	if err != nil {
		t.Fatal(err)
	}
	expKeyDER, _ := x509.MarshalPKCS8PrivateKey(expPriv)
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: expDER}), 0o644)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: expKeyDER}), 0o600)

	_, _, fp3, err := EnsureSelfSignedTLS(dir, []string{"hub.example.com"})
	if err != nil {
		t.Fatalf("third EnsureSelfSignedTLS: %v", err)
	}
	if fp3 != fp1 {
		t.Fatalf("expected 10-year Hub CA fingerprint to remain stable across leaf rotation: fp1=%s fp3=%s", fp1, fp3)
	}
	expSum := sha256.Sum256(expDER)
	expFP := "SHA256:" + hex.EncodeToString(expSum[:])
	leafFP3, err := CertSHA256Fingerprint(certPath)
	if err != nil {
		t.Fatalf("CertSHA256Fingerprint(leaf): %v", err)
	}
	if leafFP3 == expFP {
		t.Fatalf("expected expiring (<30d) leaf cert to be rotated, got same leaf fp %s", leafFP3)
	}
	caFPFromFile, err := CertSHA256Fingerprint(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatalf("CertSHA256Fingerprint(ca.crt): %v", err)
	}
	if caFPFromFile != fp3 {
		t.Fatalf("CertSHA256Fingerprint(ca.crt) = %q, want %q", caFPFromFile, fp3)
	}
}

func TestAutoTLSNodeClientPinningAndMITMRejection(t *testing.T) {
	ctx := context.Background()

	// Spin up legitimate Hub with EnsureSelfSignedTLS (CA-backed Auto-TLS).
	hubTLSDir := t.TempDir()
	certPath, keyPath, hubTLSFP, err := EnsureSelfSignedTLS(hubTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedTLS (hub): %v", err)
	}
	fpFromFile, err := CertSHA256Fingerprint(filepath.Join(hubTLSDir, "ca.crt"))
	if err != nil || fpFromFile != hubTLSFP {
		t.Fatalf("CertSHA256Fingerprint(ca.crt) = (%q, %v), want %q", fpFromFile, err, hubTLSFP)
	}
	hubPair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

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

	hubTS := httptest.NewUnstartedServer(srv.Handler())
	hubTS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{hubPair},
	}
	hubTS.StartTLS()
	defer hubTS.Close()

	// Spin up spoofed MITM server with a DIFFERENT self-signed TLS certificate.
	mitmTLSDir := t.TempDir()
	mitmCertPath, mitmKeyPath, mitmTLSFP, err := EnsureSelfSignedTLS(mitmTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedTLS (mitm): %v", err)
	}
	if mitmTLSFP == hubTLSFP {
		t.Fatal("MITM cert unexpectedly matched hub cert")
	}
	mitmPair, err := tls.LoadX509KeyPair(mitmCertPath, mitmKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	mitmSrv, err := NewServer(ServerConfig{WatchdogInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer mitmSrv.Close()
	mitmTS := httptest.NewUnstartedServer(mitmSrv.Handler())
	mitmTS.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{mitmPair},
	}
	mitmTS.StartTLS()
	defer mitmTS.Close()

	// 1. Explicit TLSCertFP pinning succeeds over wss:// against EnsureSelfSignedTLS hub.
	tok1, err := srv.CreateJoinToken("tls-pinned-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv1, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pinnedClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubTS.URL, // https:// -> normalized to wss://.../ws
		NodeID:            "tls-pinned-node",
		NodeName:          "tls-pinned-node",
		JoinToken:         tok1,
		PrivateKey:        priv1,
		TLSCertFP:         hubTLSFP,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(pinned): %v", err)
	}
	c1Ctx, c1Cancel := context.WithCancel(ctx)
	c1Done := make(chan struct{})
	go func() {
		defer close(c1Done)
		_ = pinnedClient.Run(c1Ctx)
	}()
	waitForCondition(t, 5*time.Second, pinnedClient.Connected, "pinned AutoTLS wss client connected")
	if _, err := pinnedClient.EnqueueEvent(ctx, "tls_ok", map[string]any{"secure": true}); err != nil {
		t.Fatalf("EnqueueEvent over AutoTLS wss: %v", err)
	}
	waitForCondition(t, 5*time.Second, func() bool { return pinnedClient.AckedSeq() >= 1 }, "event_ack received over AutoTLS wss")
	c1Cancel()
	<-c1Done

	// 2. Spoofed self-signed TLS cert (MITM) MUST be rejected fail-closed at TLS handshake time!
	mitmRejectClient, err := NewNodeClient(ClientConfig{
		HubURL:            mitmTS.URL,
		NodeID:            "tls-pinned-node",
		NodeName:          "tls-pinned-node",
		PrivateKey:        priv1,
		TLSCertFP:         hubTLSFP, // expects legitimate hub cert, NOT mitm cert
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	err = mitmRejectClient.runOnce(dialCtx)
	dialCancel()
	if err == nil || !strings.Contains(err.Error(), "hub TLS certificate fingerprint mismatch") {
		t.Fatalf("expected TLS cert fingerprint mismatch against MITM, got %v", err)
	}

	// 3. Initial JoinToken enrollment TOFU-pins TLS cert fingerprint to <dir(KeyPath)>/hub_tls_fp (0600)
	// ONLY after Hub's Ed25519 MsgHelloAck signature is verified.
	nodeKeyDir := t.TempDir()
	nodeKeyPath := filepath.Join(nodeKeyDir, "node.key")
	tok2, err := srv.CreateJoinToken("tls-tofu-node")
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	var callbackTLSFP string
	var cbMu sync.Mutex
	tofuClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubTS.URL,
		NodeID:            "tls-tofu-node",
		NodeName:          "tls-tofu-node",
		JoinToken:         tok2,
		PrivateKey:        priv2,
		KeyPath:           nodeKeyPath,
		AllowTOFU:         true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
		OnTLSCertPinned: func(fp string) {
			cbMu.Lock()
			callbackTLSFP = fp
			cbMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewNodeClient(tofu): %v", err)
	}
	c2Ctx, c2Cancel := context.WithCancel(ctx)
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		_ = tofuClient.Run(c2Ctx)
	}()
	waitForCondition(t, 5*time.Second, tofuClient.Connected, "TOFU AutoTLS client connected")
	c2Cancel()
	<-c2Done

	fpFile := filepath.Join(nodeKeyDir, "hub_tls_fp")
	fi, err := os.Stat(fpFile)
	if err != nil {
		t.Fatalf("expected persisted TOFU TLS fingerprint at %s: %v", fpFile, err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("hub_tls_fp perm = %o, want 0600", perm)
	}
	savedFPBytes, err := os.ReadFile(fpFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(savedFPBytes)); got != hubTLSFP {
		t.Fatalf("persisted hub_tls_fp = %q, want %q", got, hubTLSFP)
	}
	cbMu.Lock()
	gotCBFP := callbackTLSFP
	cbMu.Unlock()
	if gotCBFP != hubTLSFP || tofuClient.PinnedTLSCertFP() != hubTLSFP {
		t.Fatalf("TOFU TLS pin mismatch: cb=%q getter=%q want=%q", gotCBFP, tofuClient.PinnedTLSCertFP(), hubTLSFP)
	}

	// Re-instantiating client WITHOUT JoinToken loads persisted hub_tls_fp: connects to real Hub, rejects MITM!
	restartedOK, err := NewNodeClient(ClientConfig{
		HubURL:            hubTS.URL,
		NodeID:            "tls-tofu-node",
		NodeName:          "tls-tofu-node",
		PrivateKey:        priv2,
		KeyPath:           nodeKeyPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(restartedOK): %v", err)
	}
	c3Ctx, c3Cancel := context.WithCancel(ctx)
	c3Done := make(chan struct{})
	go func() {
		defer close(c3Done)
		_ = restartedOK.Run(c3Ctx)
	}()
	waitForCondition(t, 5*time.Second, restartedOK.Connected, "restarted client using persisted hub_tls_fp connected")
	c3Cancel()
	<-c3Done

	restartedMITM, err := NewNodeClient(ClientConfig{
		HubURL:            mitmTS.URL,
		NodeID:            "tls-tofu-node",
		NodeName:          "tls-tofu-node",
		PrivateKey:        priv2,
		KeyPath:           nodeKeyPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	mCtx, mCancel := context.WithTimeout(ctx, 3*time.Second)
	err = restartedMITM.runOnce(mCtx)
	mCancel()
	if err == nil || !strings.Contains(err.Error(), "hub TLS certificate fingerprint mismatch") {
		t.Fatalf("expected restarted client with persisted hub_tls_fp to reject MITM, got %v", err)
	}

	// 4. Spoofed hub that fails Ed25519 MsgHelloAck signature during JoinToken enrollment MUST NOT persist hub_tls_fp!
	badAckTS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, aErr := websocket.Accept(w, r, nil)
		if aErr != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")
		hubPub, _, _ := GenerateKeyPair()
		ch := ChallengePayload{Nonce: "n1", HubPubKey: EncodePublicKey(hubPub), HubPubKeyFP: PubKeyFingerprint(hubPub)}
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ch, "")
		_ = wsjson.Write(r.Context(), conn, chEnv)
		var helloEnv Envelope
		if err := wsjson.Read(r.Context(), conn, &helloEnv); err != nil {
			return
		}
		var hp HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hp)
		ack := HelloAckPayload{Accepted: true, NodeID: hp.NodeID, ClientNonce: hp.ClientNonce, HubPubKey: ch.HubPubKey, HubPubKeyFP: ch.HubPubKeyFP}
		// Forge invalid Ed25519 signature!
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hp.NodeID, ack, "forged-sig")
		_ = wsjson.Write(r.Context(), conn, ackEnv)
	}))
	badAckTS.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{mitmPair}}
	badAckTS.StartTLS()
	defer badAckTS.Close()

	badFPPath := filepath.Join(t.TempDir(), "hub_tls_fp")
	badAckClient, err := NewNodeClient(ClientConfig{
		HubURL:        badAckTS.URL,
		NodeID:        "bad-ack-node",
		JoinToken:     "join-tok",
		TLSCertFPPath: badFPPath,
		AllowTOFU:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	bCtx, bCancel := context.WithTimeout(ctx, 3*time.Second)
	err = badAckClient.runOnce(bCtx)
	bCancel()
	if err == nil || !strings.Contains(err.Error(), "invalid hello_ack signature") {
		t.Fatalf("expected invalid hello_ack signature error, got %v", err)
	}
	if _, statErr := os.Stat(badFPPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("hub_tls_fp MUST NOT be persisted when MsgHelloAck signature fails, statErr=%v", statErr)
	}

	// 5. Custom TLSCAFile succeeds when the self-signed cert is trusted as CA, while unpinned wss:// without JoinToken fails closed.
	caClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubTS.URL,
		NodeID:            "tls-tofu-node",
		NodeName:          "tls-tofu-node",
		PrivateKey:        priv2,
		TLSCAFile:         certPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient(TLSCAFile): %v", err)
	}
	c4Ctx, c4Cancel := context.WithCancel(ctx)
	c4Done := make(chan struct{})
	go func() {
		defer close(c4Done)
		_ = caClient.Run(c4Ctx)
	}()
	waitForCondition(t, 5*time.Second, caClient.Connected, "custom TLSCAFile client connected")
	c4Cancel()
	<-c4Done

	unpinnedClient, err := NewNodeClient(ClientConfig{
		HubURL:            hubTS.URL,
		NodeID:            "tls-tofu-node",
		NodeName:          "tls-tofu-node",
		PrivateKey:        priv2,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	uCtx, uCancel := context.WithTimeout(ctx, 3*time.Second)
	err = unpinnedClient.runOnce(uCtx)
	uCancel()
	if err == nil {
		t.Fatal("expected unpinned wss:// client without JoinToken/TLSCAFile/TLSCertFP to reject self-signed cert")
	}
}

func TestSignedEventAckAndBlackholeRingProtection(t *testing.T) {
	ctx := context.Background()

	// Spin up a mock "blackhole" hub: completes signed Challenge/Hello/HelloAck,
	// accepts MsgEvent on TCP/WS, sends one FORGED event_ack (must be ignored!) and drops all real acks.
	hubPub, hubPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	blackholeTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, aErr := websocket.Accept(w, r, nil)
		if aErr != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "")

		nonce := "bh-nonce-1"
		ch := ChallengePayload{
			Nonce:       nonce,
			HubPubKey:   EncodePublicKey(hubPub),
			HubPubKeyFP: PubKeyFingerprint(hubPub),
		}
		chEnv, _ := marshalEnvelope(MsgChallenge, "", "", ch, "")
		if err := wsjson.Write(r.Context(), conn, chEnv); err != nil {
			return
		}
		var helloEnv Envelope
		if err := wsjson.Read(r.Context(), conn, &helloEnv); err != nil {
			return
		}
		var hp HelloPayload
		_ = json.Unmarshal(helloEnv.Payload, &hp)
		ack := HelloAckPayload{
			Accepted:    true,
			NodeID:      hp.NodeID,
			ClientNonce: hp.ClientNonce,
			HubPubKey:   ch.HubPubKey,
			HubPubKeyFP: ch.HubPubKeyFP,
			LastSeq:     0,
			LastHash:    GenesisHash,
		}
		ackEnv, _ := marshalEnvelope(MsgHelloAck, "", hp.NodeID, ack, SignBytes(hubPriv, canonicalHelloAckBytes(ack)))
		if err := wsjson.Write(r.Context(), conn, ackEnv); err != nil {
			return
		}

		// Read events silently without sending valid acks; on seq 1 send a forged event_ack signed by wrongPriv.
		for {
			var evEnv Envelope
			if err := wsjson.Read(r.Context(), conn, &evEnv); err != nil {
				return
			}
			if evEnv.Type == MsgEvent {
				var ev core.SignedEvent
				_ = json.Unmarshal(evEnv.Payload, &ev)
				if ev.Seq == 1 {
					forgedAck := EventAckPayload{
						NodeID:       hp.NodeID,
						AckSeq:       1,
						AckHash:      ev.Hash,
						SessionNonce: nonce,
						TS:           time.Now().UTC(),
					}
					forgedEnv, _ := marshalEnvelope(MsgEventAck, "forged-1", hp.NodeID, forgedAck, SignBytes(wrongPriv, canonicalEventAckBytes(forgedAck)))
					_ = wsjson.Write(r.Context(), conn, forgedEnv)
				}
			}
		}
	}))
	defer blackholeTS.Close()

	client, err := NewNodeClient(ClientConfig{
		HubURL:            blackholeTS.URL,
		NodeID:            "bh-node",
		NodeName:          "bh-node",
		JoinToken:         "tok",
		AllowInsecureWS:   true,
		BufferSize:        4,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	client.ackWaitTimeout = 40 * time.Millisecond
	client.mu.Unlock()

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = client.Run(runCtx)
	}()
	waitForCondition(t, 5*time.Second, client.Connected, "client connected to blackhole hub")

	// Fill ring capacity (4 events). Even though TCP socket writes succeed, NO valid event_ack arrives!
	for i := 1; i <= 4; i++ {
		if _, err := client.EnqueueEvent(ctx, "bh_ev", map[string]any{"i": i}); err != nil {
			t.Fatalf("EnqueueEvent %d failed: %v", i, err)
		}
	}
	// Give forged ack time to be processed and rejected.
	time.Sleep(50 * time.Millisecond)
	if got := client.AckedSeq(); got != 0 {
		t.Fatalf("AckedSeq = %d, want 0 (forged ack must be rejected and socket write must not advance ackedSeq)", got)
	}

	// 5th event MUST return ErrOfflineBufferFull instead of overwriting un-acked seq 1!
	if _, err := client.EnqueueEvent(ctx, "bh_ev", map[string]any{"i": 5}); !errors.Is(err, ErrOfflineBufferFull) {
		t.Fatalf("5th event against silent blackhole hub returned %v, want ErrOfflineBufferFull", err)
	}
	if client.OfflineDroppedCount() != 1 {
		t.Fatalf("OfflineDroppedCount = %d, want 1", client.OfflineDroppedCount())
	}

	runCancel()
	<-runDone
}

func TestRemoteDeadmanConfirmAndUndoCommands(t *testing.T) {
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

	tok, err := srv.CreateJoinToken("deadman-node")
	if err != nil {
		t.Fatal(err)
	}
	reg := newFakeToolRegistry()
	reg.Register(&fakeTool{
		spec: core.ToolSpec{Name: CommandActionConfirm, Mode: core.ToolModeAction},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			var p struct {
				ActionID string `json:"action_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			b, _ := json.Marshal(map[string]any{"action_id": p.ActionID, "status": core.ActionStatusConfirmed})
			return string(b), nil
		},
	})
	reg.Register(&fakeTool{
		spec: core.ToolSpec{Name: CommandActionUndo, Mode: core.ToolModeAction},
		fn: func(_ context.Context, args json.RawMessage) (string, error) {
			var p struct {
				ActionID string `json:"action_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			b, _ := json.Marshal(core.ActionRecord{ID: p.ActionID, NodeID: "deadman-node", Status: core.ActionStatusUndone})
			return string(b), nil
		},
	})

	client, err := NewNodeClient(ClientConfig{
		HubURL:            ts.URL,
		NodeID:            "deadman-node",
		NodeName:          "deadman-node",
		JoinToken:         tok,
		AllowInsecureWS:   true,
		Tools:             reg,
		HeartbeatInterval: time.Hour,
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
	waitForCondition(t, 5*time.Second, client.Connected, "deadman node connected")

	confirmResp, err := srv.DispatchCommand(ctx, "deadman-node", core.CommandRequest{
		Action: CommandActionConfirm,
		Params: map[string]any{"action_id": "act-deadman-1"},
	})
	if err != nil || !confirmResp.OK {
		t.Fatalf("DispatchCommand(confirm_action) = (%+v, %v)", confirmResp, err)
	}
	var confirmOut map[string]string
	if err := json.Unmarshal([]byte(confirmResp.Output), &confirmOut); err != nil {
		t.Fatalf("confirm_action output not valid JSON: %v (%q)", err, confirmResp.Output)
	}
	if confirmOut["action_id"] != "act-deadman-1" || confirmOut["status"] != core.ActionStatusConfirmed {
		t.Fatalf("unexpected confirm_action JSON output: %+v", confirmOut)
	}

	undoResp, err := srv.DispatchCommand(ctx, "deadman-node", core.CommandRequest{
		Action: CommandActionUndo,
		Params: map[string]any{"action_id": "act-deadman-2"},
	})
	if err != nil || !undoResp.OK {
		t.Fatalf("DispatchCommand(undo_action) = (%+v, %v)", undoResp, err)
	}
	var undoRec core.ActionRecord
	if err := json.Unmarshal([]byte(undoResp.Output), &undoRec); err != nil {
		t.Fatalf("undo_action output not valid JSON: %v (%q)", err, undoResp.Output)
	}
	if undoRec.ID != "act-deadman-2" || undoRec.Status != core.ActionStatusUndone {
		t.Fatalf("unexpected undo_action JSON output: %+v", undoRec)
	}

	runCancel()
	<-runDone
}
