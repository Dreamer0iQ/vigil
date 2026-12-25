package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/store"
	"vigil/internal/telegram"
	"vigil/internal/tools"
)

func TestInitTelegramProductionWiringEmitsTLSFPInAddNode(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var sentMu sync.Mutex
	var sentTexts []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(body, &req)
		if req.Text != "" {
			sentMu.Lock()
			sentTexts = append(sentTexts, req.Text)
			sentMu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42,"chat":{"id":1001},"text":"ok"}}`))
	}))
	defer tgSrv.Close()

	dir := t.TempDir()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-prod"
	cfg.DataDir = dir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.URL = "wss://hub.example.test:8443/ws"
	cfg.Hub.AutoTLS = true
	cfg.Telegram.BotToken = "12345:test-token"
	cfg.Telegram.AllowedChatIDs = []int64{1001}

	a := &App{
		cfg:       cfg,
		sub:       &Subsystems{Config: cfg, Store: st, Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	if a.hubTLSCAFP == "" || !strings.HasPrefix(a.hubTLSCAFP, "SHA256:") {
		t.Fatalf("expected non-empty Auto-TLS CA fingerprint, got %q", a.hubTLSCAFP)
	}
	if got := a.hubSrv.TLSFingerprint(); got != a.hubTLSCAFP {
		t.Fatalf("hubSrv.TLSFingerprint() = %q, want %q", got, a.hubTLSCAFP)
	}

	tgClient := telegram.NewClient(cfg.Telegram.BotToken, telegram.WithBaseURL(tgSrv.URL))
	bot := a.initTelegramWithClient(ctx, tgClient)
	if bot == nil {
		t.Fatal("initTelegramWithClient returned nil bot")
	}

	bot.HandleUpdate(ctx, telegram.Update{
		UpdateID: 1,
		Message: &telegram.Message{
			MessageID: 10,
			Chat:      telegram.Chat{ID: 1001, Type: "private"},
			Text:      "/addnode edge-r5",
		},
	})

	sentMu.Lock()
	joined := strings.Join(sentTexts, "\n")
	sentMu.Unlock()

	wantFlag := "--tls-fp " + a.hubTLSCAFP
	if !strings.Contains(joined, wantFlag) {
		t.Fatalf("Telegram /addnode output missing %q:\n%s", wantFlag, joined)
	}

	// Verify ca.crt HubTLSCertPath fallback also works even if a.hubTLSCAFP is empty.
	a.hubTLSCAFP = ""
	a.hubSrv.SetTLSFingerprint("")
	botFallback := a.initTelegramWithClient(ctx, tgClient)
	sentMu.Lock()
	sentTexts = nil
	sentMu.Unlock()

	botFallback.HandleUpdate(ctx, telegram.Update{
		UpdateID: 2,
		Message: &telegram.Message{
			MessageID: 11,
			Chat:      telegram.Chat{ID: 1001, Type: "private"},
			Text:      "/addnode edge-r5-fallback",
		},
	})

	sentMu.Lock()
	joinedFallback := strings.Join(sentTexts, "\n")
	sentMu.Unlock()
	if !strings.Contains(joinedFallback, wantFlag) {
		t.Fatalf("Telegram /addnode ca.crt fallback missing %q:\n%s", wantFlag, joinedFallback)
	}
}

func TestHeadlessWebhookReceivesDeadmanArmedAlert(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan AlertWebhookPayload, 4)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p AlertWebhookPayload
		_ = json.Unmarshal(body, &p)
		gotCh <- p
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	dir := t.TempDir()
	st := store.NewMemoryStore()
	dm := &deadmanNotifyStore{Store: st}
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-headless-dm"
	cfg.DataDir = dir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = false
	cfg.Hub.AllowInsecureWS = true
	// Telegram intentionally unconfigured (headless webhook-only deployment).
	cfg.Telegram.BotToken = ""

	wh := newLoopbackTestWebhookNotifier(whSrv.URL, "dm-secret")
	wh.retryBase = time.Millisecond
	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Config: cfg, Store: st, deadmanWrapper: dm, Bus: bus.New()},
		lazyNotif:    &lazyNotifier{},
		alertWebhook: wh,
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	// Confirm initTelegram returns nil and does not break deadman wiring.
	if bot := a.initTelegram(ctx); bot != nil {
		t.Fatalf("expected nil bot in headless mode, got %v", bot)
	}

	exp := time.Now().UTC().Add(5 * time.Minute)
	if err := dm.SaveAction(ctx, &core.ActionRecord{
		ID:               "act-dm-headless",
		IncidentID:       "inc-dm-1",
		NodeID:           "edge-1",
		ActionType:       "firewall_action",
		Target:           "203.0.113.9",
		Status:           core.ActionStatusApplied,
		DeadmanExpiresAt: &exp,
	}); err != nil {
		t.Fatalf("SaveAction: %v", err)
	}

	select {
	case p := <-gotCh:
		if p.Event != "deadman" {
			t.Fatalf("webhook event = %q, want deadman", p.Event)
		}
		if p.NodeID != "edge-1" || p.IncidentID != "inc-dm-1" {
			t.Fatalf("unexpected deadman webhook payload: %+v", p)
		}
		if !strings.Contains(p.Summary, "act-dm-headless") {
			t.Fatalf("deadman webhook summary missing action ID: %q", p.Summary)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for headless Dead-Man webhook alert")
	}
}

func TestHubWebhookDeduplicatesTamperAndMaydayEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var events []AlertWebhookPayload
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p AlertWebhookPayload
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		events = append(events, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	wh := newLoopbackTestWebhookNotifier(whSrv.URL, "dedup-secret")
	wh.retryBase = time.Millisecond

	// Unit check: dedupHubWebhookNotifier suppresses tamper/MAYDAY incidents but passes heartbeat timeout.
	dedup := &dedupHubWebhookNotifier{inner: wh}
	for _, suppressed := range []*core.Incident{
		{ID: "i1", NodeID: "n1", Title: "CRITICAL: LOG_TAMPERING", Fingerprint: "log_tampering:n1", Severity: core.SeverityCritical},
		{ID: "i2", NodeID: "n1", Title: "BINARY_SHA256_CHANGED", Fingerprint: "binary_sha256:n1", Severity: core.SeverityCritical},
		{ID: "i3", NodeID: "n1", Title: "NODE_IDENTITY_TAMPERED", Fingerprint: "node_identity_tampered:n1", Severity: core.SeverityCritical},
		{ID: "i4", NodeID: "n1", Title: "MAYDAY: canary_touched", Fingerprint: "mayday:n1:7", Severity: core.SeverityCritical},
	} {
		if err := dedup.NotifyIncident(ctx, suppressed); err != nil {
			t.Fatalf("dedup NotifyIncident(%s): %v", suppressed.Title, err)
		}
	}
	if err := dedup.NotifyIncident(ctx, &core.Incident{
		ID: "i5", NodeID: "n1", Title: "NODE_HEARTBEAT_TIMEOUT", Fingerprint: "heartbeat_timeout:n1", Severity: core.SeverityCritical,
	}); err != nil {
		t.Fatalf("dedup NotifyIncident(heartbeat): %v", err)
	}

	mu.Lock()
	if len(events) != 1 || events[0].Event != "incident" || events[0].Title != "NODE_HEARTBEAT_TIMEOUT" {
		t.Fatalf("expected only NODE_HEARTBEAT_TIMEOUT incident webhook, got %+v", events)
	}
	events = nil
	mu.Unlock()

	// Integration check via real initHub: a real MAYDAY event from a connected node
	// must fire ONLY ONE webhook (event="mayday"), never both "incident" and "mayday".
	dir := t.TempDir()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-dedup"
	cfg.DataDir = dir
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = false
	cfg.Hub.AllowInsecureWS = true

	a := &App{
		cfg:          cfg,
		sub:          &Subsystems{Config: cfg, Store: st, Bus: bus.New()},
		lazyNotif:    &lazyNotifier{},
		alertWebhook: wh,
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub: %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	wsSrv := httptest.NewServer(a.hubSrv.Handler())
	defer wsSrv.Close()

	tok, err := a.hubSrv.CreateJoinToken("edge-mayday")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	_, nodePriv, err := hub.LoadOrCreateKeyPair(filepath.Join(dir, "edge.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateKeyPair: %v", err)
	}
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	defer nodeCancel()

	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:          wsSrv.URL,
		NodeID:          "edge-mayday",
		NodeName:        "edge-mayday",
		JoinToken:       tok,
		PrivateKey:      nodePriv,
		KeyPath:         filepath.Join(dir, "edge.key"),
		PinnedHubFP:     a.hubFP,
		AllowInsecureWS: true,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_ = client.Run(nodeCtx)
	}()
	defer func() {
		nodeCancel()
		<-clientDone
		_ = client.Close()
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		nodes := a.hubSrv.ListNodes()
		if len(nodes) == 1 && nodes[0].Status == core.NodeStatusOnline {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if err := client.SendMayday(ctx, "mayday:canary", map[string]any{"path": "/etc/vigil-canary"}); err != nil {
		t.Fatalf("SendMayday: %v", err)
	}

	waitUntil := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitUntil) {
		mu.Lock()
		n := len(events)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Brief settle to catch any stray duplicate webhook firing right behind the first.
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 webhook for MAYDAY (no duplicate incident+mayday), got %d: %+v", len(events), events)
	}
	if events[0].Event != "mayday" {
		t.Fatalf("expected webhook event=mayday, got %q", events[0].Event)
	}
}

func TestAlertWebhookDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	wh := newLoopbackTestWebhookNotifier(redirSrv.URL, "top-secret-hmac-key")
	wh.retryBase = time.Millisecond

	err := wh.NotifyText(context.Background(), "critical alert")
	if err == nil {
		t.Fatal("expected error when webhook endpoint responds with 302 redirect")
	}
	if !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 error, got %v", err)
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("signed webhook followed redirect to target server %d time(s); must be 0", hits)
	}
}

func TestDeadmanNotifyStoreForwardsCountOpenVulnsBySeverity(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMemoryStore()
	dm := &deadmanNotifyStore{Store: mem}

	if err := mem.UpsertVuln(ctx, &core.VulnFinding{
		ID: "v-dm-1", NodeID: "n1", CVE: "CVE-2026-1000", KEV: true, CVSS: 9.5, Pkg: "openssl", Status: core.VulnStatusOpen,
	}); err != nil {
		t.Fatalf("UpsertVuln: %v", err)
	}
	counts, err := dm.CountOpenVulnsBySeverity(ctx)
	if err != nil {
		t.Fatalf("CountOpenVulnsBySeverity: %v", err)
	}
	if counts["open"] != 1 || counts["kev"] != 1 || counts["critical"] != 1 || counts["actionable"] != 1 {
		t.Fatalf("unexpected counts from deadmanNotifyStore: %v", counts)
	}
}

func TestRemoteSaveEvidenceMirrorsToHubStore(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	if err := st.SaveIncident(ctx, &core.Incident{
		ID:        "inc-forensic-1",
		NodeID:    "edge-42",
		Title:     "Suspicious process",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusOpen,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIncident: %v", err)
	}
	baseReg := tools.NewRegistry(tools.Deps{NodeID: "hub-node", DataDir: t.TempDir()})

	disp := &stubRemoteDispatcher{
		resp: &core.CommandResponse{
			ID:     "cmd-ev-1",
			OK:     true,
			Output: `{"evidence_id":"ev-remote-999","path":"/var/lib/vigil/evidence/ev-remote-999.json","sockets":4}`,
		},
	}

	remoteReg := newRemoteNodeRegistry(baseReg, "edge-42", disp, st)
	res := remoteReg.Execute(ctx, core.ToolCall{
		ID:        "tc-ev-1",
		Name:      "save_evidence",
		Arguments: `{"incident_id":"inc-forensic-1","pid":4242,"path":"/var/log/auth.log"}`,
	}, true)
	if res.IsError {
		t.Fatalf("remote save_evidence failed: %s", res.Content)
	}

	items, err := st.ListEvidence(ctx, "inc-forensic-1")
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 mirrored EvidenceItem in Hub store, got %d: %+v", len(items), items)
	}
	ev := items[0]
	if ev.ID != "ev-remote-999" || ev.IncidentID != "inc-forensic-1" || ev.NodeID != "edge-42" {
		t.Fatalf("mirrored EvidenceItem metadata mismatch: %+v", ev)
	}
	if ev.Kind != "forensic_bundle" || ev.Path != "/var/lib/vigil/evidence/ev-remote-999.json" {
		t.Fatalf("mirrored EvidenceItem kind/path mismatch: %+v", ev)
	}
	if !strings.Contains(ev.Summary, "pid=4242") || !strings.Contains(ev.Summary, "sockets=4") {
		t.Fatalf("mirrored EvidenceItem summary mismatch: %q", ev.Summary)
	}
}

type stubRemoteDispatcher struct {
	resp *core.CommandResponse
	err  error
}

func (s *stubRemoteDispatcher) DispatchCommand(_ context.Context, _ string, _ core.CommandRequest) (*core.CommandResponse, error) {
	return s.resp, s.err
}
