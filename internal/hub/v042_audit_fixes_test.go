package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
func (b *v042BlockingNotifier) NotifyText(context.Context, string) error               { return nil }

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

func TestMedium_ReverseProxyTLSBindingCompatibility(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	// Plaintext Hub Server sitting behind a TLS-terminating reverse proxy (r.TLS == nil).
	hubSrv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		WatchdogInterval: time.Hour,
		AllowInsecureWS:  true,
		TrustedProxies:   []string{"127.0.0.1", "::1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSrv.Close()

	plainHub := httptest.NewServer(hubSrv.Handler())
	defer plainHub.Close()
	plainHubWS := "ws" + strings.TrimPrefix(plainHub.URL, "http") + "/ws"

	// TLS-terminating reverse proxy (nginx/Caddy equivalent) forwarding wss:// -> ws:// plainHub.
	proxyTLSDir := t.TempDir()
	proxyTLSCfg, proxyCAFP, proxyCertPath, err := NewAutoTLSServerConfig(proxyTLSDir, []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down, aErr := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if aErr != nil {
			return
		}
		defer down.CloseNow()

		upHeaders := http.Header{}
		upHeaders.Set("X-Forwarded-For", "198.51.100.77")
		up, _, dErr := websocket.Dial(r.Context(), plainHubWS, &websocket.DialOptions{HTTPHeader: upHeaders})
		if dErr != nil {
			return
		}
		defer up.CloseNow()

		errCh := make(chan error, 2)
		relay := func(dst, src *websocket.Conn) {
			for {
				typ, data, rErr := src.Read(r.Context())
				if rErr != nil {
					errCh <- rErr
					return
				}
				if wErr := dst.Write(r.Context(), typ, data); wErr != nil {
					errCh <- wErr
					return
				}
			}
		}
		go relay(down, up)
		go relay(up, down)
		<-errCh
	})
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := &http.Server{Handler: proxyHandler, TLSConfig: proxyTLSCfg}
	go func() { _ = proxySrv.ServeTLS(proxyLn, "", "") }()
	defer func() {
		_ = proxySrv.Close()
		_ = proxyLn.Close()
	}()
	proxyWSS := "wss://" + proxyLn.Addr().String() + "/ws"

	// 1. Client with explicit TLSCertFP connects through TLS-terminating reverse proxy cleanly!
	tok1, _ := hubSrv.CreateJoinToken("proxy-node-pin")
	_, priv1, _ := GenerateKeyPair()
	c1, err := NewNodeClient(ClientConfig{
		HubURL:            proxyWSS,
		NodeID:            "proxy-node-pin",
		NodeName:          "proxy-node-pin",
		JoinToken:         tok1,
		PrivateKey:        priv1,
		TLSCertFP:         proxyCAFP,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c1Ctx, c1Cancel := context.WithCancel(ctx)
	c1Done := make(chan struct{})
	go func() {
		defer close(c1Done)
		_ = c1.Run(c1Ctx)
	}()
	waitForCondition(t, 4*time.Second, c1.Connected, "pinned client connected through TLS-terminating reverse proxy")
	ev1, err := c1.EnqueueEvent(ctx, "signal", map[string]any{"via": "reverse_proxy"})
	if err != nil {
		t.Fatalf("EnqueueEvent via reverse proxy: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return c1.AckedSeq() >= ev1.Seq }, "event acked via reverse proxy")
	c1Cancel()
	<-c1Done

	// 2. Client with custom TLSCAFile also connects through TLS-terminating reverse proxy cleanly!
	tok2, _ := hubSrv.CreateJoinToken("proxy-node-ca")
	_, priv2, _ := GenerateKeyPair()
	c2, err := NewNodeClient(ClientConfig{
		HubURL:            proxyWSS,
		NodeID:            "proxy-node-ca",
		NodeName:          "proxy-node-ca",
		JoinToken:         tok2,
		PrivateKey:        priv2,
		TLSCAFile:         proxyCertPath,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c2Ctx, c2Cancel := context.WithCancel(ctx)
	c2Done := make(chan struct{})
	go func() {
		defer close(c2Done)
		_ = c2.Run(c2Ctx)
	}()
	waitForCondition(t, 4*time.Second, c2.Connected, "TLSCAFile client connected through TLS-terminating reverse proxy")
	c2Cancel()
	<-c2Done

	// 3. Unpinned self-signed AllowTOFU client MUST refuse tls_binding_required=false downgrade!
	tok3, _ := hubSrv.CreateJoinToken("proxy-node-tofu")
	_, priv3, _ := GenerateKeyPair()
	c3, err := NewNodeClient(ClientConfig{
		HubURL:        proxyWSS,
		NodeID:        "proxy-node-tofu",
		NodeName:      "proxy-node-tofu",
		JoinToken:     tok3,
		PrivateKey:    priv3,
		AllowTOFU:     true,
		TLSCertFPPath: filepath.Join(t.TempDir(), "hub_tls_fp"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c3.runOnce(ctx); err == nil || !strings.Contains(err.Error(), "refusing unpinned self-signed TLS TOFU") {
		t.Fatalf("expected unpinned self-signed TOFU rejected when hub disables TLS channel binding, got: %v", err)
	}

	// 4. Verify selectHelloTLSBinding unit behavior for direct TLS, TLS-stripping downgrade, and legacy Hub.
	if b, err := selectHelloTLSBinding("ekm:abc", json.RawMessage(`{"tls_binding_required":true}`), ChallengePayload{TLSBindingRequired: true}, false); err != nil || b != "ekm:abc" {
		t.Fatalf("direct TLS binding = (%q, %v), want (ekm:abc, nil)", b, err)
	}
	if _, err := selectHelloTLSBinding("", json.RawMessage(`{"tls_binding_required":true}`), ChallengePayload{TLSBindingRequired: true}, false); err == nil {
		t.Fatal("expected TLS-stripping downgrade (empty observedBinding when TLSBindingRequired=true) to fail closed")
	}
	if b, err := selectHelloTLSBinding("ekm:legacy", json.RawMessage(`{"nonce":"n"}`), ChallengePayload{}, false); err != nil || b != "ekm:legacy" {
		t.Fatalf("legacy Hub without tls_binding_required field = (%q, %v), want (ekm:legacy, nil)", b, err)
	}

	// 5. Verify resolveClientIP honors X-Forwarded-For ONLY from TrustedProxies.
	reqTrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:45678"
	reqTrusted.Header.Set("X-Forwarded-For", "198.51.100.20, 127.0.0.1")
	if got := hubSrv.resolveClientIP(reqTrusted); got != "198.51.100.20" {
		t.Fatalf("resolveClientIP(trusted) = %q, want 198.51.100.20", got)
	}
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/ws", nil)
	reqUntrusted.RemoteAddr = "203.0.113.99:45678"
	reqUntrusted.Header.Set("X-Forwarded-For", "198.51.100.20")
	if got := hubSrv.resolveClientIP(reqUntrusted); got != "203.0.113.99" {
		t.Fatalf("resolveClientIP(untrusted) = %q, want 203.0.113.99", got)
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

func TestBonusLow_RateLimit_LastHashMismatch_VulnChunkCap_WatchdogTailErr_NotifyTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. MsgCommandAck rate limit in dispatch.go.
	st := &v042FaultStore{MemoryStore: store.NewMemoryStore()}
	defer st.Close()
	notif := &v042BlockingNotifier{}
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		Notifier:         notif,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.notifyTimeout = 80 * time.Millisecond
	srv.watchdogCoalesceWindow = 10 * time.Millisecond
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	sha := strings.Repeat("6", 64)
	tok, _ := srv.CreateJoinToken("ack-rl-node")
	_, priv, _ := GenerateKeyPair()
	conn, nonce := dialAndHello(t, ctx, wsURL, "ack-rl-node", tok, priv, sha)
	defer conn.CloseNow()

	// Flood >64 MsgCommandAck frames rapidly -> must hit rate_limited ("command_ack rate limit exceeded").
	now := time.Now().UTC()
	ackPayload, _ := json.Marshal(core.CommandResponse{ID: "nonexistent", OK: true})
	sig := SignBytes(priv, canonicalRawEnvelopeBytes(MsgCommandAck, "nonexistent", "ack-rl-node", nonce, now, ackPayload))
	ackEnv := marshalRawEnvelope(MsgCommandAck, "nonexistent", "ack-rl-node", nonce, now, ackPayload, sig)
	for i := 0; i < 80; i++ {
		if err := wsjson.Write(ctx, conn, ackEnv); err != nil {
			t.Fatalf("write command_ack %d: %v", i, err)
		}
	}
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	var rlEnv Envelope
	rErr := wsjson.Read(readCtx, conn, &rlEnv)
	readCancel()
	if rErr != nil || rlEnv.Type != MsgError {
		t.Fatalf("expected rate_limited MsgError on command_ack flood, got (%+v, %v)", rlEnv, rErr)
	}
	var ep ErrorPayload
	_ = json.Unmarshal(rlEnv.Payload, &ep)
	if ep.Code != "rate_limited" || !strings.Contains(ep.Message, "command_ack") {
		t.Fatalf("unexpected error payload: %+v", ep)
	}
	_ = conn.CloseNow()

	// 2. Bounded Notifier.NotifyIncident timeout in dispatchCriticalIncident (must not hang WS goroutine).
	start := time.Now()
	srv.dispatchCriticalIncident(ctx, &core.Incident{
		ID:        "inc-hang-test",
		NodeID:    "ack-rl-node",
		Title:     "TEST_TIMEOUT",
		CreatedAt: time.Now().UTC(),
	})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second || notif.canceled.Load() != 1 {
		t.Fatalf("dispatchCriticalIncident did not enforce bounded timeout: elapsed=%s canceled=%d", elapsed, notif.canceled.Load())
	}

	// 3. Watchdog ListSignedEvents error MUST NOT falsely downgrade verdict to VerdictOutage.
	staleHB := time.Now().UTC().Add(-5 * time.Minute)
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "wd-err-node",
		Name:          "wd-err-node",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: staleHB,
		LastSeq:       5,
		UpdatedAt:     staleHB,
	}); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.listSignedEventsErr = errors.New("event_chain query timeout")
	st.mu.Unlock()
	srv.CheckHeartbeats(ctx, time.Now().UTC())
	st.mu.Lock()
	st.listSignedEventsErr = nil
	st.mu.Unlock()

	wdInc, err := st.GetIncidentByFingerprint(ctx, "wd-err-node", "heartbeat_timeout:wd-err-node")
	if err != nil {
		t.Fatalf("expected heartbeat_timeout incident for wd-err-node: %v", err)
	}
	if wdInc.Verdict == core.VerdictOutage {
		t.Fatalf("watchdog falsely downgraded verdict to VerdictOutage despite ListSignedEvents error: %+v", wdInc)
	}
	if !strings.Contains(wdInc.Evidence, "event_chain query timeout") {
		t.Fatalf("expected event_tail_error recorded in watchdog evidence, got: %s", wdInc.Evidence)
	}

	// 4. Client LastHash mismatch when ack.LastSeq == c.lastSeq: client resyncs cleanly without LOG_TAMPERING!
	tokLH, _ := srv.CreateJoinToken("lasthash-node")
	_, privLH, _ := GenerateKeyPair()
	cLH, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "lasthash-node",
		NodeName:          "lasthash-node",
		JoinToken:         tokLH,
		PrivateKey:        privLH,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
		InitialBackoff:    20 * time.Millisecond,
		MaxBackoff:        50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	lhCtx, lhCancel := context.WithCancel(ctx)
	lhDone := make(chan struct{})
	go func() {
		defer close(lhDone)
		_ = cLH.Run(lhCtx)
	}()
	waitForCondition(t, 4*time.Second, cLH.Connected, "lasthash-node connected")
	evLH1, err := cLH.EnqueueEvent(ctx, "signal", map[string]any{"n": 1})
	if err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return cLH.AckedSeq() >= evLH1.Seq }, "evLH1 acked")
	lhCancel()
	<-lhDone

	// Corrupt client's local lastHash/ackedHash while keeping lastSeq == ackedSeq == 1 (matching Hub's LastSeq == 1!).
	cLH.mu.Lock()
	cLH.lastHash = strings.Repeat("d", 64)
	cLH.ackedHash = strings.Repeat("d", 64)
	cLH.hasSyncedHub = true
	cLH.mu.Unlock()

	lhCtx2, lhCancel2 := context.WithCancel(ctx)
	lhDone2 := make(chan struct{})
	go func() {
		defer close(lhDone2)
		_ = cLH.Run(lhCtx2)
	}()
	defer func() {
		lhCancel2()
		<-lhDone2
		_ = cLH.Close()
	}()
	waitForCondition(t, 4*time.Second, cLH.Connected, "lasthash-node reconnected after hash divergence")
	evLH2, err := cLH.EnqueueEvent(ctx, "signal", map[string]any{"n": 2})
	if err != nil {
		t.Fatalf("EnqueueEvent after LastHash resync: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool { return cLH.AckedSeq() >= evLH2.Seq }, "evLH2 acked without LOG_TAMPERING")
	if evLH2.PrevHash != evLH1.Hash {
		t.Fatalf("expected evLH2.PrevHash == %s after LastHash resync, got %s", evLH1.Hash, evLH2.PrevHash)
	}

	// 5. SendTelemetry vuln chunk cap: >64 chunks at 256 KiB are repacked/capped <= 64 chunks so Hub accepts cleanly!
	tokV, _ := srv.CreateJoinToken("vuln-cap-node")
	_, privV, _ := GenerateKeyPair()
	cV, err := NewNodeClient(ClientConfig{
		HubURL:            wsURL,
		NodeID:            "vuln-cap-node",
		NodeName:          "vuln-cap-node",
		JoinToken:         tokV,
		PrivateKey:        privV,
		AllowInsecureWS:   true,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	vCtx, vCancel := context.WithCancel(ctx)
	vDone := make(chan struct{})
	go func() {
		defer close(vDone)
		_ = cV.Run(vCtx)
	}()
	defer func() {
		vCancel()
		<-vDone
		_ = cV.Close()
	}()
	waitForCondition(t, 4*time.Second, cV.Connected, "vuln-cap-node connected")

	// Build 70 findings of ~140 KiB each (~9.8 MiB total -> 70 chunks > 64 at 256 KiB, repacked to ~6 chunks <= 64!).
	bigVulns := make([]core.VulnFinding, 70)
	summaryPad := strings.Repeat("v", 140*1024)
	for i := range bigVulns {
		bigVulns[i] = core.VulnFinding{
			CVE:     fmt.Sprintf("CVE-2026-%05d", i),
			Pkg:     "openssl",
			Version: "3.0.1",
			CVSS:    7.5,
			Summary: summaryPad,
		}
	}
	if err := cV.SendTelemetry(ctx, nil, nil, bigVulns); err != nil {
		t.Fatalf("SendTelemetry(70 large vulns): %v", err)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		vs, err := st.ListVulns(ctx, "vuln-cap-node", core.VulnStatusOpen)
		return err == nil && len(vs) == 70
	}, "all 70 large vulns delivered within Hub's 64-chunk limit")
}
