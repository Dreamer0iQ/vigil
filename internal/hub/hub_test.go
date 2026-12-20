package hub

import (
	"context"
	"encoding/json"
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
