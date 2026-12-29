package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/netguard"
	"vigil/internal/store"
)

func TestProbeNodeExternalBlocksCloudMetadataSSRF(t *testing.T) {
	ctx := context.Background()
	srv, err := NewServer(ServerConfig{
		ProbeTimeout:     2 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	blockedTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"tcp://169.254.169.254:80",
		"169.254.169.254:80",
		"http://[fe80::1]/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
		"http://0.0.0.0:80/",
		"http://127.0.0.1:80/",
		"http://[::1]:80/",
		"tcp://127.0.0.2:8080",
	}
	for _, target := range blockedTargets {
		res, err := srv.ProbeNodeExternal(ctx, target)
		if err == nil || res.Reachable {
			t.Fatalf("expected ProbeNodeExternal(%q) to be blocked by netguard SSRF guard, got res=%+v err=%v", target, res, err)
		}
		if !strings.Contains(err.Error(), "egress IP blocked by netguard") {
			t.Fatalf("expected netguard blocked error for %q, got: %v", target, err)
		}
	}

	// Loopback 127.0.0.1 is blocked by default to prevent probing local hub services (e.g. Postgres/dashboard).
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	res, err := srv.ProbeNodeExternal(ctx, okSrv.URL)
	if err == nil || res.Reachable || !strings.Contains(err.Error(), "egress IP blocked by netguard") {
		t.Fatalf("expected loopback probe %s to be blocked by netguard, got res=%+v err=%v", okSrv.URL, res, err)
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

func TestR10WatchdogZonedIPv6AndUnifiedSSRFBlocklist(t *testing.T) {
	blockedAddrs := []string{
		"fe80::1%eth0",
		"fe80::1",
		"192.0.0.192",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1",
	}
	for _, raw := range blockedAddrs {
		addr := netip.MustParseAddr(raw)
		if reason, blocked := isBlockedEgressIP(addr); !blocked {
			t.Errorf("isBlockedEgressIP(%q) = false, want blocked", raw)
		} else if reason == "" {
			t.Errorf("isBlockedEgressIP(%q) returned empty reason", raw)
		}
	}

	ctx := context.Background()
	dialFn := safeEgressDialContext(nil)
	for _, hostPort := range []string{
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
	} {
		conn, err := dialFn(ctx, "tcp", hostPort)
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "egress IP blocked by netguard") {
			t.Errorf("safeEgressDialContext(%q) = %v, want netguard blocked", hostPort, err)
		}
	}

	st := store.NewMemoryStore()
	defer st.Close()
	srv, err := NewServer(ServerConfig{
		Store:        st,
		Bus:          bus.New(),
		ProbeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	for _, target := range []string{
		"http://[fe80::1%25eth0]/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://[64:ff9b::a9fe:a9fe]/",
		"http://[64:ff9b:1::1]/",
		"[fe80::1%eth0]:80",
		"192.0.0.192:80",
		"[64:ff9b::a9fe:a9fe]:80",
		"[64:ff9b:1::1]:80",
		"http://127.0.0.1:9090/",
		"http://[::1]:9090/",
	} {
		res, probeErr := srv.ProbeNodeExternal(ctx, target)
		if probeErr == nil || !strings.Contains(probeErr.Error(), "egress IP blocked by netguard") {
			t.Errorf("ProbeNodeExternal(%q) err = %v (res=%+v), want netguard blocked", target, probeErr, res)
		}
	}
}

func TestCheckHeartbeatsStartupGraceOutageVsCompromiseAndReconnectAutoResolve(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	staleHB := time.Now().UTC().Add(-5 * time.Minute)
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID: "clean-node", Name: "clean-node", Status: core.NodeStatusOnline, LastHeartbeat: staleHB,
	}); err != nil {
		t.Fatalf("UpsertNode clean-node: %v", err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID: "mayday-node", Name: "mayday-node", Status: core.NodeStatusOnline, LastHeartbeat: staleHB, LastSeq: 1,
	}); err != nil {
		t.Fatalf("UpsertNode mayday-node: %v", err)
	}
	if err := st.AppendSignedEvent(ctx, &core.SignedEvent{
		NodeID: "mayday-node", Seq: 1, EventType: "mayday:intrusion", PrevHash: GenesisHash, Hash: "h1", Signature: "s1", PayloadJSON: "{}", TS: staleHB,
	}); err != nil {
		t.Fatalf("AppendSignedEvent: %v", err)
	}

	srv, err := NewServer(ServerConfig{
		Store:            st,
		HeartbeatTimeout: 60 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.Start(ctx)
	defer srv.Close()

	// 1. Inside startup grace window (< HeartbeatTimeout after Start): MUST NOT fire false timeout.
	srv.CheckHeartbeats(ctx, time.Now().UTC().Add(10*time.Second))
	if n, _ := st.GetNode(ctx, "clean-node"); n.Status != core.NodeStatusOnline {
		t.Fatalf("startup grace failed: clean-node transitioned to %q", n.Status)
	}

	// 2. After startup grace window: clean node gets outage/manual/high, MAYDAY node escalates to compromise/cloud_kill/high.
	srv.CheckHeartbeats(ctx, time.Now().UTC().Add(2*time.Minute))

	cleanInc, err := st.GetIncidentByFingerprint(ctx, "clean-node", "heartbeat_timeout:clean-node")
	if err != nil {
		t.Fatalf("expected heartbeat_timeout incident for clean-node: %v", err)
	}
	if cleanInc.Verdict != core.VerdictOutage || cleanInc.RecommendedAction != core.ActionManual || cleanInc.RiskLevel != "high" {
		t.Fatalf("clean-node timeout incident = (verdict=%q action=%q risk=%q), want (outage, manual, high)",
			cleanInc.Verdict, cleanInc.RecommendedAction, cleanInc.RiskLevel)
	}

	maydayInc, err := st.GetIncidentByFingerprint(ctx, "mayday-node", "heartbeat_timeout:mayday-node")
	if err != nil {
		t.Fatalf("expected heartbeat_timeout incident for mayday-node: %v", err)
	}
	if maydayInc.Verdict != core.VerdictCompromise || maydayInc.RecommendedAction != core.ActionCloudKill || maydayInc.RiskLevel != "high" {
		t.Fatalf("mayday-node timeout incident = (verdict=%q action=%q risk=%q), want (compromise, cloud_kill, high)",
			maydayInc.Verdict, maydayInc.RecommendedAction, maydayInc.RiskLevel)
	}

	// 3. Authenticated reconnect auto-resolves the open heartbeat_timeout incident.
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"clean-node", EncodePublicKey(pub)); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	conn, _ := dialAndHello(t, ctx, wsURL, "clean-node", "", priv, "")
	defer conn.Close(websocket.StatusNormalClosure, "")

	waitForCondition(t, 3*time.Second, func() bool {
		inc, err := st.GetIncident(ctx, cleanInc.ID)
		return err == nil && inc.Status == core.IncidentStatusResolved
	}, "heartbeat_timeout incident auto-resolved on reconnect")
}

func TestAlreadyOnlineNodeReconnectAutoResolvesHeartbeatTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := store.NewMemoryStore()
	defer st.Close()

	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SetBaseline(ctx, pubkeyBaselinePrefix+"online-node", EncodePublicKey(pub)); err != nil {
		t.Fatalf("SetBaseline: %v", err)
	}
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID: "online-node", Name: "online-node", PubKeyFP: PubKeyFingerprint(pub),
		Status: core.NodeStatusOnline, LastHeartbeat: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	if err := st.SaveIncident(ctx, &core.Incident{
		ID: "inc-stuck-hb", NodeID: "online-node", Source: "hub",
		Title: "NODE_HEARTBEAT_TIMEOUT", Severity: core.SeverityCritical,
		Verdict: core.VerdictOutage, Status: core.IncidentStatusOpen,
		Fingerprint: "heartbeat_timeout:online-node", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}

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

	conn, _ := dialAndHello(t, ctx, wsURL, "online-node", "", priv, "")
	defer conn.Close(websocket.StatusNormalClosure, "")

	waitForCondition(t, 3*time.Second, func() bool {
		inc, err := st.GetIncident(ctx, "inc-stuck-hb")
		return err == nil && inc.Status == core.IncidentStatusResolved
	}, "pre-existing open heartbeat_timeout auto-resolved on already-online reconnect")
}

type blockingNotifier struct {
	mu        sync.Mutex
	blockCh   chan struct{}
	incidents []*core.Incident
}

func (b *blockingNotifier) NotifyIncident(ctx context.Context, inc *core.Incident) error {
	if b.blockCh != nil {
		select {
		case <-b.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	b.mu.Lock()
	cp := *inc
	b.incidents = append(b.incidents, &cp)
	b.mu.Unlock()
	return nil
}

func (b *blockingNotifier) NotifyText(_ context.Context, _ string) error { return nil }

func TestWatchdogAsyncCoalescingMassOutageAndNonBlockingClose(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()

	blockCh := make(chan struct{})
	notif := &blockingNotifier{blockCh: blockCh}
	srv, err := NewServer(ServerConfig{
		Store:            st,
		Bus:              bus.New(),
		Notifier:         notif,
		HeartbeatTimeout: 30 * time.Second,
		WatchdogInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.watchdogCoalesceWindow = 80 * time.Millisecond
	srv.mu.Unlock()
	defer srv.Close()

	staleHB := time.Now().UTC().Add(-5 * time.Minute)
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("mass-node-%d", i)
		_ = st.UpsertNode(ctx, &core.NodeInfo{
			ID:            id,
			Name:          id,
			Status:        core.NodeStatusOnline,
			LastHeartbeat: staleHB,
			UpdatedAt:     staleHB,
		})
	}

	// CheckHeartbeats MUST return immediately even while Notifier is completely blocked!
	start := time.Now()
	srv.CheckHeartbeats(ctx, time.Now().UTC())
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("CheckHeartbeats stalled on slow notifier: elapsed=%v", elapsed)
	}

	// Unblock notifier and verify 4 simultaneous disconnects coalesced into ONE summary alert!
	close(blockCh)
	waitForCondition(t, 3*time.Second, func() bool {
		notif.mu.Lock()
		defer notif.mu.Unlock()
		return len(notif.incidents) == 1
	}, "coalesced mass-outage summary delivered")

	notif.mu.Lock()
	got := notif.incidents[0]
	notif.mu.Unlock()
	if !strings.Contains(got.Title, "4 nodes offline") {
		t.Fatalf("expected mass-outage summary title mentioning 4 nodes offline, got %q", got.Title)
	}
	if _, err := srv.ProbeNodeExternal(ctx, "http://127.0.0.1:80/"); !errors.Is(err, netguard.ErrBlockedIP) {
		t.Fatalf("expected ProbeNodeExternal(127.0.0.1) wrapped netguard.ErrBlockedIP, got %v", err)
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
