package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/policy"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestAlertWebhookRetriesSignedTimestampAndSSRFGuard(t *testing.T) {
	ctx := context.Background()
	const secret = "whsec-r3-signing-key"
	fixedNow := time.Date(2026, 12, 20, 18, 30, 0, 0, time.UTC)

	// 1. Bounded exponential retry on 5xx: 2x 503 then 200 succeeds on attempt 3 with signed X-Vigil-Timestamp.
	var attempts atomic.Int32
	var gotTS, gotSig string
	var gotBody []byte
	var mu sync.Mutex
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		mu.Lock()
		gotTS = r.Header.Get("X-Vigil-Timestamp")
		gotSig = r.Header.Get("X-Vigil-Signature-256")
		gotBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer flakySrv.Close()

	n := newLoopbackTestWebhookNotifier(flakySrv.URL, secret)
	n.retryBase = time.Millisecond
	n.nowFn = func() time.Time { return fixedNow }

	if err := n.NotifyTamper(ctx, "edge-1", "CRITICAL: NODE_TAMPERED", "hash changed"); err != nil {
		t.Fatalf("expected retry recovery on 3rd attempt, got %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts = %d, want 3", attempts.Load())
	}
	wantTS := fmt.Sprintf("%d", fixedNow.Unix())
	mu.Lock()
	if gotTS != wantTS {
		t.Fatalf("X-Vigil-Timestamp = %q, want %q", gotTS, wantTS)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(wantTS))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("X-Vigil-Signature-256 = %q, want %q", gotSig, wantSig)
	}
	mu.Unlock()

	// 2. Persistent 502 stops after exactly 3 attempts; 400 stops after 1 attempt (no retry on 4xx).
	var fail502Attempts atomic.Int32
	srv502 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fail502Attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv502.Close()
	n502 := newLoopbackTestWebhookNotifier(srv502.URL, secret)
	n502.retryBase = time.Millisecond
	if err := n502.NotifyText(ctx, "node offline"); err == nil {
		t.Fatal("expected error on persistent HTTP 502")
	}
	if fail502Attempts.Load() != 3 {
		t.Fatalf("502 attempts = %d, want 3", fail502Attempts.Load())
	}

	var fail400Attempts atomic.Int32
	srv400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fail400Attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv400.Close()
	n400 := newLoopbackTestWebhookNotifier(srv400.URL, secret)
	n400.retryBase = time.Millisecond
	if err := n400.NotifyText(ctx, "bad payload"); err == nil {
		t.Fatal("expected error on HTTP 400")
	}
	if fail400Attempts.Load() != 1 {
		t.Fatalf("400 attempts = %d, want 1 (no retry on 4xx)", fail400Attempts.Load())
	}

	// 3. Context cancellation aborts retry wait cleanly.
	var cancelAttempts atomic.Int32
	srvSlowRetry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cancelAttempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srvSlowRetry.Close()
	nCancel := newLoopbackTestWebhookNotifier(srvSlowRetry.URL, secret)
	nCancel.retryBase = 2 * time.Second
	cCtx, cCancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cCancel()
	if err := nCancel.NotifyMayday(cCtx, "edge-1", "MAYDAY", "canary"); err == nil {
		t.Fatal("expected context cancellation error")
	}
	if cancelAttempts.Load() != 1 {
		t.Fatalf("expected 1 attempt before ctx cancel during backoff, got %d", cancelAttempts.Load())
	}

	// 4. SSRF DialContext IP guard blocks cloud metadata, link-local, loopback & private IPs by default.
	for _, rawIP := range []string{
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fd00:ec2::254",
		"100.100.100.200",
		"0.0.0.0",
		"::ffff:169.254.169.254",
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"192.168.1.1",
	} {
		addr, err := netip.ParseAddr(rawIP)
		if err != nil {
			t.Fatalf("ParseAddr(%s): %v", rawIP, err)
		}
		if !isBlockedWebhookIP(addr) {
			t.Errorf("expected isBlockedWebhookIP(%s) == true", rawIP)
		}
	}
	for _, allowed := range []string{"8.8.8.8", "1.1.1.1", "93.184.216.34"} {
		addr := netip.MustParseAddr(allowed)
		if isBlockedWebhookIP(addr) {
			t.Errorf("expected isBlockedWebhookIP(%s) == false", allowed)
		}
	}

	// Non-loopback http:// is rejected at construction; https:// to IMDS is blocked at dial time.
	if n := NewAlertWebhookNotifier("http://169.254.169.254/latest/meta-data/", secret); n != nil {
		t.Fatal("expected nil notifier for non-loopback http:// IMDS URL")
	}
	imdsNotifier := NewAlertWebhookNotifier("https://169.254.169.254/latest/meta-data/", secret)
	if imdsNotifier == nil {
		t.Fatal("expected non-nil notifier for https:// IMDS URL prior to dial-time SSRF check")
	}
	imdsNotifier.retryBase = time.Millisecond
	err := imdsNotifier.NotifyTamper(ctx, "edge-1", "t", "s")
	if err == nil || !errors.Is(err, errWebhookBlockedIP) {
		t.Fatalf("expected errWebhookBlockedIP for AWS IMDS 169.254.169.254, got %v", err)
	}
}

type stubNotifier struct {
	mu        sync.Mutex
	incidents []*core.Incident
	texts     []string
	err       error
}

func (s *stubNotifier) NotifyIncident(_ context.Context, inc *core.Incident) error {
	s.mu.Lock()
	s.incidents = append(s.incidents, inc)
	s.mu.Unlock()
	return s.err
}

func (s *stubNotifier) NotifyText(_ context.Context, text string) error {
	s.mu.Lock()
	s.texts = append(s.texts, text)
	s.mu.Unlock()
	return s.err
}

func TestMultiNotifierDispatchesHeartbeatTimeoutToHeadlessWebhook(t *testing.T) {
	// 1. Unit test multiNotifier fan-out without short-circuiting on error.
	n1 := &stubNotifier{err: errors.New("telegram offline")}
	n2 := &stubNotifier{}
	mn := newMultiNotifier(n1, n2)
	inc := &core.Incident{ID: "i-1", Title: "NODE_HEARTBEAT_TIMEOUT", Severity: core.SeverityCritical}
	if err := mn.NotifyIncident(context.Background(), inc); err == nil {
		t.Fatal("expected joined error from failing first notifier")
	}
	if len(n1.incidents) != 1 || len(n2.incidents) != 1 {
		t.Fatalf("multiNotifier must fan out to all backends even on error: n1=%d n2=%d", len(n1.incidents), len(n2.incidents))
	}
	if err := mn.NotifyText(context.Background(), "hello"); err == nil {
		t.Fatal("expected joined error on NotifyText")
	}
	if len(n1.texts) != 1 || len(n2.texts) != 1 {
		t.Fatalf("multiNotifier NotifyText fan-out failed: n1=%d n2=%d", len(n1.texts), len(n2.texts))
	}

	// 2. End-to-end headless webhook-only hub (no Telegram bot configured) receives NODE_HEARTBEAT_TIMEOUT!
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	webhookGot := make(chan AlertWebhookPayload, 4)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p AlertWebhookPayload
		_ = json.Unmarshal(body, &p)
		webhookGot <- p
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	dir := t.TempDir()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-headless"
	cfg.DataDir = dir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = false
	cfg.Hub.AllowInsecureWS = true
	cfg.Hub.HeartbeatTimeoutSec = 1

	wh := newLoopbackTestWebhookNotifier(whSrv.URL, "wh-secret")
	wh.retryBase = time.Millisecond
	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Store: st, Bus: bus.New()},
		lazyNotif:    &lazyNotifier{}, // Telegram intentionally unset (headless)
		alertWebhook: wh,
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	// Seed an online node whose LastHeartbeat is already past the 1s timeout and trigger watchdog check.
	if err := st.UpsertNode(ctx, &core.NodeInfo{
		ID:            "edge-silent",
		Name:          "edge-silent",
		Status:        core.NodeStatusOnline,
		LastHeartbeat: time.Now().UTC().Add(-10 * time.Second),
	}); err != nil {
		t.Fatalf("UpsertNode: %v", err)
	}
	// Reload into a fresh hubSrv or connect a node briefly so watchdog sees it online.
	wsSrv := httptest.NewServer(a.hubSrv.Handler())
	defer wsSrv.Close()

	tok, err := a.hubSrv.CreateJoinToken("edge-dead")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, nodePriv, err := hub.LoadOrCreateKeyPair(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:            wsSrv.URL,
		NodeID:            "edge-dead",
		NodeName:          "edge-dead",
		JoinToken:         tok,
		PrivateKey:        nodePriv,
		PinnedHubFP:       a.hubFP,
		AllowInsecureWS:   true,
		HeartbeatInterval: 10 * time.Second, // slower than 1s timeout so watchdog fires!
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	go func() { _ = client.Run(nodeCtx) }()

	// Wait until edge-dead connects, then stop it so watchdog fires NODE_HEARTBEAT_TIMEOUT.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		online := false
		for _, n := range a.hubSrv.ListNodes() {
			if n.ID == "edge-dead" && n.Status == core.NodeStatusOnline {
				online = true
				break
			}
		}
		if online {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	nodeCancel()

	// Trigger heartbeat check directly with a future clock so test is instantaneous and deterministic.
	a.hubSrv.CheckHeartbeats(ctx, time.Now().UTC().Add(2*time.Minute))

	var received bool
	timeout := time.After(3 * time.Second)
	for !received {
		select {
		case p := <-webhookGot:
			if p.Event == "incident" && p.NodeID == "edge-dead" && strings.Contains(p.Title, "NODE_HEARTBEAT_TIMEOUT") {
				received = true
			}
		case <-timeout:
			t.Fatal("timed out waiting for NODE_HEARTBEAT_TIMEOUT alert on headless AlertWebhookNotifier")
		}
	}
}

func TestNodeCommandRegistryRunToolUndoAction(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	j := policy.NewJournal(dir, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	var reverted []string
	j.RegisterReverter("custom_op", func(_ context.Context, rec core.ActionRecord) error {
		reverted = append(reverted, rec.Target)
		return nil
	})

	// Case A: fallback to r.journal when inner registry has no undo_action tool.
	rec1, err := j.RecordAndArm(ctx, "inc-1", "edge-1", "custom_op", "203.0.113.10", nil, nil, false)
	if err != nil {
		t.Fatalf("RecordAndArm 1: %v", err)
	}
	regFallback := newNodeCommandRegistry(tools.NewEmptyRegistry(nil, nil), nil, j)

	// Denied when outer allowAction=false or req.allow_action=false.
	if res := regFallback.Execute(ctx, core.ToolCall{
		ID:        "c1",
		Name:      "run_tool",
		Arguments: fmt.Sprintf(`{"tool":"undo_action","args":{"action_id":%q},"allow_action":true}`, rec1.ID),
	}, false); !res.IsError {
		t.Fatalf("expected error when outer allowAction=false, got %+v", res)
	}
	if res := regFallback.Execute(ctx, core.ToolCall{
		ID:        "c2",
		Name:      "run_tool",
		Arguments: fmt.Sprintf(`{"tool":"undo_action","args":{"action_id":%q},"allow_action":false}`, rec1.ID),
	}, true); !res.IsError {
		t.Fatalf("expected error when inner allow_action=false, got %+v", res)
	}

	// Succeeds when BOTH allowAction=true and req.allow_action=true.
	res := regFallback.Execute(ctx, core.ToolCall{
		ID:        "c3",
		Name:      "run_tool",
		Arguments: fmt.Sprintf(`{"tool":"undo_action","args":{"action_id":%q},"allow_action":true}`, rec1.ID),
	}, true)
	if res.IsError || !strings.Contains(res.Content, `"reverted":true`) {
		t.Fatalf("expected run_tool undo_action (journal fallback) to succeed, got %+v", res)
	}

	// Case B: routes through inner registry's registered undo_action tool when present.
	rec2, err := j.RecordAndArm(ctx, "inc-2", "edge-1", "custom_op", "203.0.113.11", nil, nil, false)
	if err != nil {
		t.Fatalf("RecordAndArm 2: %v", err)
	}
	innerWithUndo := tools.NewRegistry(tools.Deps{
		NodeID:   "edge-1",
		DataDir:  dir,
		Guard:    policy.NewGuard(config.DefaultConfig()),
		Journal:  j,
		Redactor: policy.NewRedactor(),
	})
	regWithInner := newNodeCommandRegistry(innerWithUndo, nil, j)
	res2 := regWithInner.Execute(ctx, core.ToolCall{
		ID:        "c4",
		Name:      "run_tool",
		Arguments: fmt.Sprintf(`{"tool":"undo_action","args":{"action_id":%q},"allow_action":true}`, rec2.ID),
	}, true)
	if res2.IsError {
		t.Fatalf("expected run_tool undo_action (inner registry) to succeed, got %+v", res2)
	}
	if len(reverted) != 2 || reverted[0] != "203.0.113.10" || reverted[1] != "203.0.113.11" {
		t.Fatalf("expected both targets reverted via run_tool undo_action, got %v", reverted)
	}
}

func TestHubRoutingEngineRejectsUnenrolledAndCapsCache(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()
	reg := tools.NewEmptyRegistry(policy.NewGuard(config.DefaultConfig()), policy.NewRedactor())
	router := llm.NewRouter(config.ProviderConfig{Preset: "custom", APIKey: "sk-test"}, st)
	disp := &mockRemoteDispatcher{}

	routed := &hubRoutingEngine{
		inner:     agent.New(router, reg, st, evBus),
		router:    router,
		baseTools: reg,
		localNode: "hub-1",
		hub:       disp,
		store:     st,
		bus:       evBus,
	}

	// 1. Unenrolled arbitrary node names from /hunt or /ask MUST fail and NOT allocate/cache engines.
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("arbitrary-ghost-%d", i)
		if _, err := routed.RunThreatHunt(ctx, name); err == nil {
			t.Fatalf("expected error for unenrolled RunThreatHunt(%s)", name)
		}
		if _, err := routed.AskChat(ctx, name, "hello"); err == nil {
			t.Fatalf("expected error for unenrolled AskChat(%s)", name)
		}
	}
	routed.mu.Lock()
	if len(routed.remoteEngines) != 0 {
		t.Fatalf("expected 0 cached remoteEngines for unenrolled nodes, got %d", len(routed.remoteEngines))
	}
	routed.mu.Unlock()

	// 2. Enrolled node caches cleanly, and deleting it from store evicts it on next lookup.
	if err := st.UpsertNode(ctx, &core.NodeInfo{ID: "edge-ok", Name: "edge-ok", Status: core.NodeStatusOnline}); err != nil {
		t.Fatalf("UpsertNode edge-ok: %v", err)
	}
	if eng, err := routed.engineForNode(ctx, "edge-ok"); err != nil || eng == nil {
		t.Fatalf("expected cached engine for enrolled node, got eng=%v err=%v", eng, err)
	}
	if err := st.DeleteNode(ctx, "edge-ok"); err != nil {
		t.Fatalf("DeleteNode edge-ok: %v", err)
	}
	if _, err := routed.engineForNode(ctx, "edge-ok"); err == nil {
		t.Fatal("expected error after node unenrolled/deleted")
	}
	routed.mu.Lock()
	if _, stillCached := routed.remoteEngines["edge-ok"]; stillCached {
		t.Fatal("expected unenrolled node to be evicted from remoteEngines")
	}
	routed.mu.Unlock()

	// 3. Cache is strictly bounded to maxRemoteEngines (128) even with >128 enrolled nodes.
	for i := 0; i < maxRemoteEngines+15; i++ {
		id := fmt.Sprintf("enrolled-node-%03d", i)
		if err := st.UpsertNode(ctx, &core.NodeInfo{ID: id, Name: id, Status: core.NodeStatusOnline}); err != nil {
			t.Fatalf("UpsertNode %s: %v", id, err)
		}
		if _, err := routed.engineForNode(ctx, id); err != nil {
			t.Fatalf("engineForNode(%s): %v", id, err)
		}
	}
	routed.mu.Lock()
	cacheLen := len(routed.remoteEngines)
	routed.mu.Unlock()
	if cacheLen > maxRemoteEngines {
		t.Fatalf("remoteEngines grew past cap: got %d, max %d", cacheLen, maxRemoteEngines)
	}
}

func TestHubAutoTLSAndStaticTLSHotReloadConfig(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. AutoTLS=true wires hot-reload TLSConfig with GetCertificate + CA fingerprint.
	autoDir := t.TempDir()
	cfgAuto := config.DefaultConfig()
	cfgAuto.NodeName = "hub-auto-tls"
	cfgAuto.DataDir = autoDir
	cfgAuto.Hub.Listen = "127.0.0.1:0"
	cfgAuto.Hub.AutoTLS = true
	aAuto := &App{
		cfg:       cfgAuto,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := aAuto.initHub(ctx); err != nil {
		t.Fatalf("initHub AutoTLS: %v", err)
	}
	defer func() { _ = aAuto.hubSrv.Close() }()
	if aAuto.hubHTTP.TLSConfig == nil || aAuto.hubHTTP.TLSConfig.GetCertificate == nil {
		t.Fatal("expected AutoTLS to wire hot-reload hubHTTP.TLSConfig.GetCertificate")
	}
	if aAuto.hubTLSCAFP == "" {
		t.Fatal("expected AutoTLS to populate hubTLSCAFP")
	}

	// 2. Explicit TLSCertPath/TLSKeyPath wires NewStaticTLSServerConfig hot-reload.
	certPath, keyPath, _, err := hub.EnsureSelfSignedTLS(filepath.Join(t.TempDir(), "static"), []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedTLS for static fixture: %v", err)
	}
	cfgStatic := config.DefaultConfig()
	cfgStatic.NodeName = "hub-static-tls"
	cfgStatic.DataDir = t.TempDir()
	cfgStatic.Hub.Listen = "127.0.0.1:0"
	cfgStatic.Hub.AutoTLS = false
	cfgStatic.Hub.TLSCertPath = certPath
	cfgStatic.Hub.TLSKeyPath = keyPath
	aStatic := &App{
		cfg:       cfgStatic,
		sub:       &Subsystems{Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := aStatic.initHub(ctx); err != nil {
		t.Fatalf("initHub static TLS: %v", err)
	}
	defer func() { _ = aStatic.hubSrv.Close() }()
	if aStatic.hubHTTP.TLSConfig == nil || aStatic.hubHTTP.TLSConfig.GetCertificate == nil {
		t.Fatal("expected static TLS to wire hot-reload hubHTTP.TLSConfig.GetCertificate")
	}
}

func TestHubDeadmanIsolationAndNodeActionRevertedSync(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubDir := t.TempDir()
	nodeDir := t.TempDir()
	hubMem := store.NewMemoryStore()
	dmStore := &deadmanNotifyStore{Store: hubMem}

	hubCfg := config.DefaultConfig()
	hubCfg.NodeName = "hub-main"
	hubCfg.DataDir = hubDir
	hubCfg.Hub.Listen = "127.0.0.1:0"
	hubCfg.Hub.AutoTLS = false
	hubCfg.Hub.AllowInsecureWS = true

	hubJournal := policy.NewJournal(hubDir, dmStore, 5)
	hubJournal.SetLocalNodeID("hub-main")
	hubJournal.SetUseSystemdRun(false)
	defer hubJournal.Close()

	var hubRevertHits atomic.Int32
	hubJournal.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		hubRevertHits.Add(1)
		return nil
	})

	a := &App{
		cfg:       hubCfg,
		sub:       &Subsystems{Config: hubCfg, Store: hubMem, deadmanWrapper: dmStore, Bus: bus.New(), Journal: hubJournal},
		lazyNotif: &lazyNotifier{},
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	wsSrv := httptest.NewServer(a.hubSrv.Handler())
	defer wsSrv.Close()

	tok, err := a.hubSrv.CreateJoinToken("edge-dm-sync")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, nodePriv, err := hub.LoadOrCreateKeyPair(filepath.Join(nodeDir, "node.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}

	nodeJournal := policy.NewJournal(nodeDir, nil, 5)
	nodeJournal.SetLocalNodeID("edge-dm-sync")
	nodeJournal.SetUseSystemdRun(false)
	defer nodeJournal.Close()

	var nodeRevertHits atomic.Int32
	nodeJournal.RegisterReverter("firewall_action", func(_ context.Context, _ core.ActionRecord) error {
		nodeRevertHits.Add(1)
		return nil
	})

	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:            wsSrv.URL,
		NodeID:            "edge-dm-sync",
		NodeName:          "edge-dm-sync",
		JoinToken:         tok,
		PrivateKey:        nodePriv,
		PinnedHubFP:       a.hubFP,
		AllowInsecureWS:   true,
		HeartbeatInterval: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	nodeJournal.SetOnReverted(func(rec core.ActionRecord) {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		defer rCancel()
		if err := client.EmitActionReverted(rCtx, rec.ID, string(rec.Status), "deadman_timeout"); err != nil {
			t.Errorf("EmitActionReverted: %v", err)
		}
	})
	go func() { _ = client.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		online := false
		for _, n := range a.hubSrv.ListNodes() {
			if n.ID == "edge-dm-sync" && n.Status == core.NodeStatusOnline {
				online = true
				break
			}
		}
		if online {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Node arms an action locally, then mirror it into Hub store with an already-expired deadman timestamp.
	rec, err := nodeJournal.RecordAndArm(ctx, "inc-dm-sync", "edge-dm-sync", "firewall_action", "198.51.100.77", nil, nil, true)
	if err != nil {
		t.Fatalf("node RecordAndArm: %v", err)
	}
	expired := time.Now().UTC().Add(-2 * time.Minute)
	recHub := *rec
	recHub.DeadmanExpiresAt = &expired
	if err := dmStore.SaveAction(ctx, &recHub); err != nil {
		t.Fatalf("Hub SaveAction mirror: %v", err)
	}

	// 1. Hub deadman sweep MUST NOT execute reverter for remote node edge-dm-sync!
	revertedByHub, err := hubJournal.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("hubJournal.RevertExpiredDeadman: %v", err)
	}
	if revertedByHub != 0 || hubRevertHits.Load() != 0 {
		t.Fatalf("Hub MUST NEVER revert remote node actions: reverted=%d hits=%d", revertedByHub, hubRevertHits.Load())
	}

	// 2. Simulate node's local deadman expiration by expiring its disk snapshot and running node sweep.
	// Node auto-reverts locally and emits signed action_reverted -> Hub updates mirrored status!
	snapPath := filepath.Join(nodeDir, "snapshots", rec.ID+".json")
	rawSnap, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read node snapshot: %v", err)
	}
	var diskRec core.ActionRecord
	if err := json.Unmarshal(rawSnap, &diskRec); err != nil {
		t.Fatalf("unmarshal node snapshot: %v", err)
	}
	diskRec.DeadmanExpiresAt = &expired
	updatedSnap, _ := json.Marshal(diskRec)
	if err := os.WriteFile(snapPath, updatedSnap, 0o600); err != nil {
		t.Fatalf("write expired node snapshot: %v", err)
	}

	revertedByNode, err := nodeJournal.RevertExpiredDeadman(ctx)
	if err != nil {
		t.Fatalf("nodeJournal.RevertExpiredDeadman: %v", err)
	}
	if revertedByNode != 1 || nodeRevertHits.Load() != 1 {
		t.Fatalf("expected node to auto-revert 1 local action, got reverted=%d hits=%d", revertedByNode, nodeRevertHits.Load())
	}

	// Poll Hub store until signed action_reverted event updates mirrored action status to auto_reverted.
	deadline = time.Now().Add(5 * time.Second)
	var finalStatus string
	for time.Now().Before(deadline) {
		got, err := hubMem.GetAction(ctx, rec.ID)
		if err == nil && got != nil {
			finalStatus = got.Status
			if finalStatus == core.ActionStatusAutoReverted {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalStatus != core.ActionStatusAutoReverted {
		t.Fatalf("expected Hub mirrored action status to sync to %q via EmitActionReverted, got %q", core.ActionStatusAutoReverted, finalStatus)
	}
}
