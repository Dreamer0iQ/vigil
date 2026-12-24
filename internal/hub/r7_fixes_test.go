package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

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

func TestProbeNodeExternalIgnoresHTTPProxy(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Bus:          bus.New(),
		ProbeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied-imds"))
	}))
	defer proxySrv.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)

	res, err := srv.ProbeNodeExternal(context.Background(), "http://169.254.169.254/latest/meta-data/")
	if err == nil || res.Reachable {
		t.Fatalf("expected IMDS probe blocked even with HTTP_PROXY set, got res=%+v err=%v", res, err)
	}
	if !strings.Contains(err.Error(), "egress IP blocked by netguard") {
		t.Fatalf("expected netguard blocked error, got: %v", err)
	}
	if hits := proxyHits.Load(); hits != 0 {
		t.Fatalf("HTTP_PROXY bypassed safeEgressDialContext in ProbeNodeExternal: proxy hits=%d", hits)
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
