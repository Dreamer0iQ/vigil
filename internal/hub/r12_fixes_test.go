package hub

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"vigil/internal/core"
	"vigil/internal/store"
)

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
