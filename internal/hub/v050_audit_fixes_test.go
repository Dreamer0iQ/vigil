package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"vigil/internal/bus"
	"vigil/internal/core"
	"vigil/internal/store"
)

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
