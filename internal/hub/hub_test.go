package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

	if h := SelfBinarySHA256(); len(h) != 64 {
		t.Fatalf("expected 64-char hex SelfBinarySHA256, got %q", h)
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
	_, privExp, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "expired-node", expTok, privExp, "bin1"); err == nil {
		t.Fatal("expected expired join token to be rejected")
	}

	// 2. Valid single-use join token enrolls and pins node-a.
	tok, err := srv.CreateJoinToken("node-a")
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, _ := GenerateKeyPair()
	if err := doSingleHello(ctx, wsURL, "node-a", tok, privA, "bin-v1"); err != nil {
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
	if err := doSingleHello(ctx, wsURL, "node-b", tok, privB, "bin-v1"); err == nil {
		t.Fatal("expected reused join token to be rejected")
	}

	// 4. Reconnect with DIFFERENT key for node-a triggers NODE_IDENTITY_TAMPERED.
	_, attackerPriv, _ := GenerateKeyPair()
	err = doSingleHello(ctx, wsURL, "node-a", "", attackerPriv, "bin-v1")
	if err == nil || !strings.Contains(err.Error(), "node_identity_tampered") {
		t.Fatalf("expected node_identity_tampered error, got: %v", err)
	}

	nodeAfter, err := st.GetNode(ctx, "node-a")
	if err != nil {
		t.Fatal(err)
	}
	if nodeAfter.Status != core.NodeStatusTampered {
		t.Fatalf("node status = %s, want %s", nodeAfter.Status, core.NodeStatusTampered)
	}

	incs := notif.getIncidents()
	found := false
	for _, inc := range incs {
		if inc.Title == "NODE_IDENTITY_TAMPERED" && inc.Severity == core.SeverityCritical {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected critical NODE_IDENTITY_TAMPERED incident, got %+v", incs)
	}

	tamperMu.Lock()
	gotTamper := tamperCalls
	tamperMu.Unlock()
	if gotTamper != 1 {
		t.Fatalf("OnTamper calls = %d, want 1", gotTamper)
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
	for _, inc := range notif.getIncidents() {
		if inc.Title == "NODE_HEARTBEAT_TIMEOUT" {
			deadmanInc = inc
		}
	}
	if deadmanInc == nil {
		t.Fatal("expected NODE_HEARTBEAT_TIMEOUT incident")
	}
	var evData struct {
		LastEvents []core.SignedEvent `json:"last_events"`
	}
	if err := json.Unmarshal([]byte(deadmanInc.Evidence), &evData); err != nil {
		t.Fatalf("decode deadman evidence: %v", err)
	}
	if len(evData.LastEvents) != 10 {
		t.Fatalf("expected 10 preserved events in deadman alert, got %d", len(evData.LastEvents))
	}

	// Out-of-Band probe against httptest server (HTTP) and closed port (TCP).
	pr, err := srv.ProbeNodeExternal(ctx, ts.URL+"/health")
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

	// Send valid seq=1, then skip directly to seq=3.
	ev1 := core.SignedEvent{Seq: 1, NodeID: "tamper-chain", EventType: "ok", PrevHash: GenesisHash, PayloadJSON: "{}", TS: time.Now().UTC()}
	_ = SignEvent(priv2, &ev1)
	e1, _ := marshalEnvelope(MsgEvent, "1", "tamper-chain", ev1, ev1.Signature)
	_ = wsjson.Write(ctx, conn, e1)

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
		HubURL:      ts.URL,
		NodeID:      "tofu-node",
		NodeName:    "tofu-node",
		JoinToken:   tok,
		PrivateKey:  nodePriv,
		PinnedHubFP: "", // TOFU: empty on first connect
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

	// Send 5 repeated heartbeats with changed binary_sha256 (binV2).
	for i := 1; i <= 5; i++ {
		sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV2, int64(i*20), nextTS())
	}

	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.Status == core.NodeStatusTampered && n.UptimeSec == 100
	}, "5 mismatched heartbeats processed")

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
	sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV3, 120, nextTS())
	sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV3, 140, nextTS())

	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.UptimeSec == 140
	}, "binV3 heartbeats processed")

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

	// Re-pin with explicit hash binV3 while session is active:
	// keeps Ed25519 pubkey, updates BinarySHA256, restores status to online, resolves open incident.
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
	if repinned.Status != core.NodeStatusOnline {
		t.Fatalf("status after active-session re-pin = %q, want %q", repinned.Status, core.NodeStatusOnline)
	}
	incAfter, err := st.GetIncident(ctx, origIncID)
	if err != nil {
		t.Fatalf("GetIncident: %v", err)
	}
	if incAfter.Status != core.IncidentStatusResolved {
		t.Fatalf("incident status after re-pin = %q, want %q", incAfter.Status, core.IncidentStatusResolved)
	}

	// Subsequent heartbeats with binV3 proceed cleanly with no new tamper/incident.
	sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV3, 160, nextTS())
	sendSignedHeartbeat(t, ctx, conn, "msk-node-1", nonce1, priv, binV3, 180, nextTS())
	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.UptimeSec == 180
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
	_ = conn.Close(websocket.StatusNormalClosure, "")
	waitForCondition(t, 3*time.Second, func() bool {
		srv.mu.RLock()
		_, connected := srv.conns["msk-node-1"]
		srv.mu.RUnlock()
		return !connected
	}, "session unregistered after close")

	conn2, nonce2 := dialAndHello(t, ctx, wsURL, "msk-node-1", "", priv, binV4)
	sendSignedHeartbeat(t, ctx, conn2, "msk-node-1", nonce2, priv, binV4, 200, nextTS())
	sendSignedHeartbeat(t, ctx, conn2, "msk-node-1", nonce2, priv, binV4, 220, nextTS())
	waitForCondition(t, 3*time.Second, func() bool {
		n, err := st.GetNode(ctx, "msk-node-1")
		return err == nil && n.Status == core.NodeStatusTampered && n.UptimeSec == 220
	}, "handshake + heartbeat binV4 mismatch processed")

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
		t.Fatalf("expected OnTamper once across handshake+heartbeats for binV4: got %d, want 3", gotTamper)
	}

	// Disconnect and re-pin with empty SHA256 (auto-pin on next authenticated handshake/heartbeat).
	_ = conn2.Close(websocket.StatusNormalClosure, "")
	waitForCondition(t, 3*time.Second, func() bool {
		srv.mu.RLock()
		_, connected := srv.conns["msk-node-1"]
		srv.mu.RUnlock()
		return !connected
	}, "second session unregistered")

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
		HubURL:      mitmSrv.URL,
		NodeID:      "victim-mitm",
		NodeName:    "victim-mitm",
		JoinToken:   "secret-join-tok",
		PrivateKey:  clientPriv,
		PinnedHubFP: PubKeyFingerprint(hubPub),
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
		HeartbeatTimeout: 100 * time.Millisecond,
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

	// Omitting binary_sha256 (empty string) when pinned must trigger BINARY_SHA256_CHANGED.
	sendSignedHeartbeat(t, ctx, connA, "alpha", nonceA, alphaPriv, "", 30, ts1.Add(2*time.Second))
	waitForCondition(t, 2*time.Second, func() bool {
		n, err := st.GetNode(ctx, "alpha")
		return err == nil && n.Status == core.NodeStatusTampered && n.UptimeSec == 30
	}, "empty binary_sha256 flagged as tampered")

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

	// Dead-Man's CheckHeartbeats must still monitor a tampered node with an active session.
	time.Sleep(150 * time.Millisecond)
	srv.CheckHeartbeats(ctx, time.Now().UTC())
	alphaAfterTimeout, _ := st.GetNode(ctx, "alpha")
	if alphaAfterTimeout.Status != core.NodeStatusOffline {
		t.Fatalf("CheckHeartbeats skipped active tampered node: status=%q", alphaAfterTimeout.Status)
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
	pr, err := srv.ProbeNodeExternal(ctx, redirSrv.URL+"/start")
	if err != nil || pr.StatusCode != http.StatusFound || secretHit {
		t.Fatalf("ProbeNodeExternal followed redirect: pr=%+v err=%v secretHit=%v", pr, err, secretHit)
	}
}
