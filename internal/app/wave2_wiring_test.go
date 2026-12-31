package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vigil/internal/agent"
	"vigil/internal/bus"
	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/hub"
	"vigil/internal/llm"
	"vigil/internal/netguard"
	"vigil/internal/store"
	"vigil/internal/tools"
)

func TestSQLiteSoloAndHubStartupOrphanRecoveryAndProtectedPorts(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	// Intentionally leave loose 0755 perms to verify BuildSubsystems tightens to 0700.
	if err := os.Chmod(dataDir, 0o755); err != nil {
		t.Fatalf("chmod loose: %v", err)
	}

	cfgPath := filepath.Join(root, "etc", "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleSolo
	cfg.NodeName = "solo-sqlite"
	cfg.DataDir = dataDir
	cfg.Web.Listen = "127.0.0.1:9191"
	cfg.Hub.Listen = "0.0.0.0:8543"
	cfg.Database.Driver = "sqlite"

	// 1. Solo SQLite startup succeeds without PostgreSQL and tightens DataDir to 0700.
	sub1, err := BuildSubsystems(ctx, cfg, cfgPath, true)
	if err != nil {
		t.Fatalf("BuildSubsystems(solo sqlite): %v", err)
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		sub1.Close()
		t.Fatalf("stat dataDir: %v", err)
	}
	if fi.Mode().Perm() != 0o700 {
		sub1.Close()
		t.Fatalf("expected DataDir tightened to 0700, got %04o", fi.Mode().Perm())
	}

	// Verify Web UI and Hub WS ports are registered as protected on PolicyGuard.
	if err := sub1.Guard.CheckAction("firewall_action", "9191", map[string]any{"op": "close_port", "port": 9191}); err == nil {
		sub1.Close()
		t.Fatal("expected PolicyGuard to protect Web UI port 9191 from close_port")
	}
	if err := sub1.Guard.CheckAction("firewall_action", "8543", map[string]any{"op": "close_port", "port": 8543}); err == nil {
		sub1.Close()
		t.Fatal("expected PolicyGuard to protect Hub WS port 8543 from close_port")
	}

	// Seed an orphaned 'resolving' incident, close store, and reopen via BuildSubsystems.
	now := time.Now().UTC()
	if err := sub1.Store.SaveIncident(ctx, &core.Incident{
		ID:        "inc-orphan-1",
		NodeID:    "solo-sqlite",
		Source:    "services",
		Title:     "nginx crashed",
		Severity:  core.SeverityHigh,
		Status:    core.IncidentStatusResolving,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		sub1.Close()
		t.Fatalf("SaveIncident orphan: %v", err)
	}
	sub1.Close()

	// 2. Reopen in Hub+SQLite mode: resets orphaned 'resolving' -> 'open' and logs SQLite hub warning.
	var logBuf bytes.Buffer
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })

	hubCfg := *cfg
	hubCfg.Role = core.RoleHub
	hubCfg.Database.Driver = "sqlite"
	sub2, err := BuildSubsystems(ctx, &hubCfg, cfgPath, true)
	if err != nil {
		t.Fatalf("BuildSubsystems(hub sqlite): %v", err)
	}
	defer sub2.Close()

	got, err := sub2.Store.GetIncident(ctx, "inc-orphan-1")
	if err != nil {
		t.Fatalf("GetIncident orphan after restart: %v", err)
	}
	if got.Status != core.IncidentStatusOpen {
		t.Fatalf("expected orphaned resolving incident reset to open, got %q", got.Status)
	}
	if !strings.Contains(logBuf.String(), "SQLite in hub role") {
		t.Fatalf("expected hub SQLite scale warning in logs, got %q", logBuf.String())
	}

	// 3. Postgres port protection check (without opening PG).
	pgCfg := config.DefaultConfig()
	pgCfg.Role = core.RoleHub
	pgCfg.DataDir = t.TempDir()
	pgCfg.Database.Driver = "postgres"
	pgCfg.Database.DSN = "postgres://vigil:pw@127.0.0.1:5439/vigil?sslmode=disable"
	subPG, err := BuildSubsystems(ctx, pgCfg, cfgPath, false)
	if err != nil {
		t.Fatalf("BuildSubsystems(pg dry): %v", err)
	}
	defer subPG.Close()
	if err := subPG.Guard.CheckAction("firewall_action", "5439", map[string]any{"op": "close_port", "port": 5439}); err == nil {
		t.Fatal("expected PolicyGuard to protect PostgreSQL port 5439 from close_port")
	}
}

func TestResolveConfigPathNeverMutatesAndHonorsEnv(t *testing.T) {
	t.Setenv("VIGIL_CONFIG", "/custom/env/vigil.yaml")
	if got := ResolveConfigPath(""); got != "/custom/env/vigil.yaml" {
		t.Fatalf("ResolveConfigPath('') with VIGIL_CONFIG = %q, want /custom/env/vigil.yaml", got)
	}
	if got := ResolveConfigPath("/explicit/path.yaml"); got != "/explicit/path.yaml" {
		t.Fatalf("ResolveConfigPath explicit = %q, want /explicit/path.yaml", got)
	}
	t.Setenv("VIGIL_CONFIG", "")
	got := ResolveConfigPath("")
	if got == "" {
		t.Fatal("ResolveConfigPath('') returned empty path")
	}
}

func TestBuildWebHTTPServerHardeningLimits(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Web.Listen = "127.0.0.1:0"
	srv, scheme, err := buildWebHTTPServer(cfg, http.NotFoundHandler())
	if err != nil {
		t.Fatalf("buildWebHTTPServer: %v", err)
	}
	if scheme != "http" {
		t.Fatalf("scheme = %q, want http", scheme)
	}
	if srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 120*time.Second || srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("unexpected HTTP server hardening limits: readHeader=%v idle=%v maxHdr=%d",
			srv.ReadHeaderTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
	}
}

func TestConfigWithPlaintextSecretsReadTriggersCriticalMaydayAndEphemeralTokenProtected(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux fanotify/inotify kernel watcher")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Write config.yaml WITH a plaintext secret.
	secretCfgPath := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(secretCfgPath, []byte("role: solo\nprovider:\n  api_key: sk-plaintext-secret-xyz123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write ephemeral_web_token atomically and verify 0600 permissions.
	ephPath := filepath.Join(dataDir, "ephemeral_web_token")
	if err := writeFileAtomic0600(ephPath, []byte("eph-secret-token-value\n")); err != nil {
		t.Fatalf("writeFileAtomic0600: %v", err)
	}
	efi, err := os.Stat(ephPath)
	if err != nil || efi.Mode().Perm() != 0o600 {
		t.Fatalf("ephemeral_web_token mode = %v (err=%v), want 0600", efi.Mode().Perm(), err)
	}

	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	intr := collector.NewIntrusionCollector("solo-1", time.Hour, nil, nil, nil)
	intr.SetConfigDir(cfgDir)
	intr.SetDataDir(dataDir)
	mgr := collector.NewManager(st, evBus, 10*time.Minute)
	pool := newTriagePool(1, 8)

	var notifiedMu sync.Mutex
	var notified []*core.Incident
	a := &App{
		cfg: &config.Config{NodeName: "solo-1", DataDir: dataDir},
		sub: &Subsystems{
			Store:     st,
			Bus:       evBus,
			Intrusion: intr,
			Manager:   mgr,
		},
		triage: pool,
		notifierFn: func(_ context.Context, inc *core.Incident) {
			if inc != nil {
				cp := *inc
				notifiedMu.Lock()
				notified = append(notified, &cp)
				notifiedMu.Unlock()
			}
		},
	}
	pool.start(ctx, a.triageIncident)
	mgr.SetSignalHandlerWithResult(func(sCtx context.Context, sig core.Signal) bool {
		return a.ingestSignal(sCtx, sig, true)
	})
	intr.SetMaydayCallback(func(sig core.Signal, pid int, froze bool) {
		sig.ForceImmediate = true
		sig.Severity = core.SeverityCritical
		mgr.Accept(ctx, sig)
	})

	// 1. Reading config.yaml with plaintext secrets MUST emit CRITICAL MAYDAY, persist, and notify!
	sigSecret := intr.CheckCanaryEventWithAccess(secretCfgPath, 4242, "cat", false)
	if sigSecret.Severity != core.SeverityCritical {
		t.Fatalf("expected SeverityCritical for plaintext-secret config.yaml read, got %q", sigSecret.Severity)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		notifiedMu.Lock()
		n := len(notified)
		notifiedMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	incs, _ := st.ListIncidents(ctx, core.IncidentFilter{NodeID: "solo-1"})
	if len(incs) == 0 || incs[0].Severity != core.SeverityCritical {
		t.Fatalf("expected persisted CRITICAL MAYDAY incident for secret config.yaml read, got %+v", incs)
	}
	notifiedMu.Lock()
	gotNotified := len(notified)
	notifiedMu.Unlock()
	if gotNotified == 0 {
		t.Fatal("expected notifierFn to fire for plaintext-secret config.yaml read")
	}

	// 2. Reading ephemeral_web_token via inotify MUST trigger CRITICAL MAYDAY while writing
	//    vigil.db in DataDir MUST NOT trigger any MAYDAY.
	var watcherMaydays atomic.Int32
	intr2 := collector.NewIntrusionCollector("solo-1", time.Hour, nil, nil, nil)
	intr2.SetConfigDir(cfgDir)
	intr2.SetDataDir(dataDir)
	intr2.SetMaydayCallback(func(sig core.Signal, _ int, _ bool) {
		watcherMaydays.Add(1)
	})
	wCtx, wCancel := context.WithCancel(ctx)
	wDone := make(chan struct{})
	go func() {
		defer close(wDone)
		_ = intr2.StartCanaryWatcher(wCtx)
	}()
	time.Sleep(120 * time.Millisecond)

	// Writing a sibling DB file inside DataDir must produce 0 MAYDAYs.
	if err := os.WriteFile(filepath.Join(dataDir, "vigil.db-wal"), []byte("wal-frame"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if got := watcherMaydays.Load(); got != 0 {
		wCancel()
		<-wDone
		t.Fatalf("expected 0 MAYDAYs for DataDir SQLite WAL write, got %d", got)
	}

	// Reading ephemeral_web_token MUST trigger a MAYDAY!
	if _, err := os.ReadFile(ephPath); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && watcherMaydays.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	wCancel()
	<-wDone
	if watcherMaydays.Load() == 0 {
		t.Fatal("expected inotify watcher to emit MAYDAY when ephemeral_web_token is read")
	}

	cancel()
	pool.wait()
}

func TestCloudForNodeSecurityInvariantsAndTelegramAuditPersistence(t *testing.T) {
	ctx := context.Background()

	var hetznerHits atomic.Int32
	var seenAuthHeader atomic.Value
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hetznerHits.Add(1)
		seenAuthHeader.Store(r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/servers/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server": map[string]any{
					"id":          55555,
					"public_net":  map[string]any{"firewalls": []any{}},
					"private_net": []any{},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls":
			_ = json.NewEncoder(w).Encode(map[string]any{"firewalls": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"firewall": map[string]any{"id": 909},
				"actions":  []map[string]any{{"id": 1, "status": "success"}},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/create_image"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"image":  map[string]any{"id": 777},
				"action": map[string]any{"id": 2, "status": "success"},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/actions/poweroff"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": map[string]any{"id": 3, "status": "success"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hetznerSrv.Close()

	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	busCh, unsub := evBus.Subscribe(8)
	defer unsub()

	// Seed:
	// 1. Enrolled remote node colliding with Hub's localName ("hub-1") carrying PubKeyFP!
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:       "hub-1",
		Name:     "hub-1",
		PubKeyFP: "SHA256:spoofed-remote-key",
		Status:   core.NodeStatusOnline,
	})
	// 2. Remote node whose Name collides with victim's NodeCloudBindings ID ("victim-id")!
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:       "attacker-id",
		Name:     "victim-id",
		PubKeyFP: "SHA256:attacker-key",
		Status:   core.NodeStatusOnline,
	})
	// 3. Remote node bound to different provider ("proxmox") when Hub is Hetzner!
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:              "pve-node",
		Name:            "pve-node",
		PubKeyFP:        "SHA256:pve-key",
		CloudProvider:   "proxmox",
		CloudInstanceID: "qemu/100",
		Status:          core.NodeStatusOnline,
	})
	// 4. Legitimately bound remote Hetzner node.
	_ = st.UpsertNode(ctx, &core.NodeInfo{
		ID:       "victim-id",
		Name:     "victim-node",
		PubKeyFP: "SHA256:victim-key",
		Status:   core.NodeStatusOnline,
	})

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Cloud = config.CloudConfig{
		Provider:               "hetzner",
		APIToken:               "super-secret-hetzner-token",
		Endpoint:               hetznerSrv.URL,
		InstanceID:             "11111",
		FirewallID:             "77",
		FirewallScopedOverride: true,
	}
	cfg.Hub.NodeCloudBindings = map[string]config.CloudBindingConfig{
		"victim-id": {Provider: "hetzner", InstanceID: "55555"},
	}

	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: st, Bus: evBus},
	}
	cbs := a.buildTelegramCallbacks()

	// A. Remote node colliding with Hub localName must NOT inherit Hub InstanceID or HasCloudControl!
	if cbs.HasCloudControl("hub-1") {
		t.Fatal("enrolled remote node colliding with localName must NOT inherit Hub cloud control")
	}
	if _, err := cbs.OnCloudLock(ctx, "hub-1"); err == nil {
		t.Fatal("enrolled remote node colliding with localName must fail FirewallLock (noop)")
	}

	// B. Attacker node with Name="victim-id" must NOT hijack victim-id's node_cloud_bindings entry!
	if cbs.HasCloudControl("attacker-id") {
		t.Fatal("attacker node with spoofed Name matching another node's binding ID must NOT get cloud control")
	}
	if _, err := cbs.OnCloudLock(ctx, "attacker-id"); err == nil {
		t.Fatal("attacker node with spoofed Name must fail FirewallLock (noop)")
	}

	// C. Cross-provider remote node ("proxmox" on a Hetzner hub) must NOT receive Hub's Hetzner token/endpoint!
	beforeHits := hetznerHits.Load()
	pveNode, isLocal := a.resolveNodeInfoScoped(ctx, "pve-node")
	if isLocal {
		t.Fatal("pve-node must not be treated as local")
	}
	pveCtrl := a.cloudForNodeScoped(pveNode, isLocal)
	if err := pveCtrl.FirewallLock(ctx, pveNode); err == nil {
		t.Fatal("cross-provider proxmox node without proxmox credentials must fail")
	}
	if hetznerHits.Load() != beforeHits {
		t.Fatalf("cross-provider node leaked request to Hub's Hetzner endpoint (hits=%d)", hetznerHits.Load()-beforeHits)
	}

	// D. Unbound remote node gets noopController -> HasCloudControl=false & FirewallLock fails without HTTP calls.
	if cbs.HasCloudControl("totally-unbound") {
		t.Fatal("unbound remote node must have HasCloudControl == false")
	}

	// E. Legitimate bound node: OnCloudLock & OnCloudSnapOff persist ActionRecord (with snapshot JSON) and publish cloud_action!
	if !cbs.HasCloudControl("victim-id") {
		t.Fatal("bound victim-id must have HasCloudControl == true")
	}
	if _, err := cbs.OnCloudLock(ctx, "victim-id"); err != nil {
		t.Fatalf("OnCloudLock(victim-id): %v", err)
	}
	if _, err := cbs.OnCloudSnapOff(ctx, "victim-id"); err != nil {
		t.Fatalf("OnCloudSnapOff(victim-id): %v", err)
	}

	actions, err := st.ListActions(ctx, "", "victim-id", 10)
	if err != nil || len(actions) < 2 {
		t.Fatalf("expected >= 2 cloud ActionRecords persisted for victim-id, got %d (err=%v)", len(actions), err)
	}
	var sawLockSnap, sawSnapOff bool
	for _, act := range actions {
		if act.ActionType == "cloud_firewall_lock" && act.Status == core.ActionStatusApplied && strings.Contains(act.SnapshotJSON, `"lock_firewall_id":909`) {
			sawLockSnap = true
		}
		if act.ActionType == "cloud_snap_off" && act.Status == core.ActionStatusApplied && strings.Contains(act.SnapshotJSON, "777") {
			sawSnapOff = true
		}
	}
	if !sawLockSnap || !sawSnapOff {
		t.Fatalf("expected cloud_firewall_lock with pre-lock snapshot AND cloud_snap_off persisted, got %+v", actions)
	}

	var cloudEvents int
	for {
		select {
		case ev := <-busCh:
			if ev.Type == "cloud_action" && ev.NodeID == "victim-id" {
				cloudEvents++
			}
		default:
			goto doneBus
		}
	}
doneBus:
	if cloudEvents != 2 {
		t.Fatalf("expected 2 cloud_action bus events (lock + snap_off), got %d", cloudEvents)
	}
}

func TestOnBanIPRevokesOwnerIPAndOnTrustEmptyFPAndWorkWindowCap(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	cfg := config.DefaultConfig()
	cfg.NodeName = "solo-panic"
	cfg.DataDir = t.TempDir()

	sub, err := BuildSubsystems(ctx, cfg, "", false)
	if err != nil {
		t.Fatalf("BuildSubsystems: %v", err)
	}
	defer sub.Close()
	sub.Store = st
	sub.Bus = evBus

	// Register stub firewall_action that checks PolicyGuard.CheckAction before applying.
	var bannedIP string
	sub.Registry.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "crowdsec_ban", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			return "", errors.New("crowdsec not installed")
		},
	})
	sub.Registry.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "firewall_action", Mode: core.ToolModeAction},
		fn: func(_ context.Context, raw json.RawMessage) (string, error) {
			var p struct {
				Op string `json:"op"`
				IP string `json:"ip"`
			}
			_ = json.Unmarshal(raw, &p)
			if err := sub.Guard.CheckAction("firewall_action", p.IP, map[string]any{"op": p.Op, "ip": p.IP}); err != nil {
				return "", err
			}
			bannedIP = p.IP
			return `{"status":"applied"}`, nil
		},
	})

	// 1. Whitelist owner IP and verify direct ban is blocked by anti-lockout.
	sub.Guard.WhitelistOwnerIP("203.0.113.55", time.Hour, "ssh login")
	if err := sub.Guard.CheckAction("firewall_action", "203.0.113.55", map[string]any{"op": "block_ip", "ip": "203.0.113.55"}); err == nil {
		t.Fatal("expected whitelisted owner IP to be protected before RevokeOwnerIP")
	}

	a := &App{cfg: cfg, sub: sub}
	cbs := a.buildTelegramCallbacks()

	// Telegram "Not me! Ban IP" MUST revoke owner IP first and succeed!
	if err := cbs.OnBanIP(ctx, "203.0.113.55", "owner reported unauthorized SSH"); err != nil {
		t.Fatalf("OnBanIP failed after RevokeOwnerIP: %v", err)
	}
	if bannedIP != "203.0.113.55" {
		t.Fatalf("bannedIP = %q, want 203.0.113.55", bannedIP)
	}

	// 2. OnTrust with empty Fingerprint must fall back to inc.ID (never store empty MatchExpr!).
	incNoFP := &core.Incident{
		ID:       "inc-empty-fp-1",
		NodeID:   "solo-panic",
		Title:    "Manual alert",
		Severity: core.SeverityWarn,
		Status:   core.IncidentStatusOpen,
	}
	_ = st.SaveIncident(ctx, incNoFP)
	if err := cbs.OnTrust(ctx, incNoFP, 7); err != nil {
		t.Fatalf("OnTrust(empty fp): %v", err)
	}
	rules, err := st.ListTrustRules(ctx, "fingerprint")
	if err != nil || len(rules) != 1 || rules[0].MatchExpr != "inc-empty-fp-1" {
		t.Fatalf("expected TrustRule MatchExpr='inc-empty-fp-1', got %+v (err=%v)", rules, err)
	}

	// 3. OnDeployWindow caps duration to 24h and honors clear!
	if err := cbs.OnDeployWindow(ctx, "deploy", 720*time.Hour); err != nil {
		t.Fatalf("OnDeployWindow(720h): %v", err)
	}
	_, until := a.getDeployPhase()
	if rem := time.Until(until); rem > 24*time.Hour+time.Minute || rem < 23*time.Hour {
		t.Fatalf("expected work window capped to 24h, got remaining=%v", rem)
	}
	if err := cbs.OnDeployWindow(ctx, "CLEAR", 0); err != nil {
		t.Fatalf("OnDeployWindow(CLEAR): %v", err)
	}
	if phase, _ := a.getDeployPhase(); phase != core.DeployNormal {
		t.Fatalf("expected DeployNormal after CLEAR, got %q", phase)
	}
}

func TestHubTelegramTamperMaydayDedupAndLeafFingerprint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. dedupHubNotifier suppresses tamper/MAYDAY NotifyIncident while forwarding NODE_HEARTBEAT_TIMEOUT.
	stub := &stubNotifier{}
	dedup := &dedupHubNotifier{inner: stub}
	_ = dedup.NotifyIncident(ctx, &core.Incident{ID: "i1", Title: "MAYDAY: intrusion", Fingerprint: "mayday:n1:1", Severity: core.SeverityCritical})
	_ = dedup.NotifyIncident(ctx, &core.Incident{ID: "i2", Title: "BINARY_SHA256_CHANGED", Fingerprint: "binary_sha256:n1", Severity: core.SeverityCritical})
	_ = dedup.NotifyIncident(ctx, &core.Incident{ID: "i3", Title: "NODE_HEARTBEAT_TIMEOUT", Fingerprint: "hb_timeout:n1", Severity: core.SeverityCritical})
	if len(stub.incidents) != 1 || stub.incidents[0].ID != "i3" {
		t.Fatalf("expected only NODE_HEARTBEAT_TIMEOUT passed through dedupHubNotifier, got %+v", stub.incidents)
	}

	// 2. initHub wires LocalNodeName + AutoTLS CA & Leaf fingerprints.
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleHub
	cfg.NodeName = "hub-local-self"
	cfg.DataDir = t.TempDir()
	cfg.Hub.Listen = "127.0.0.1:0"
	cfg.Hub.AutoTLS = true
	a := &App{
		cfg:       cfg,
		sub:       &Subsystems{Config: cfg, Store: store.NewMemoryStore(), Bus: bus.New()},
		lazyNotif: &lazyNotifier{},
	}
	if err := a.initHub(ctx); err != nil {
		t.Fatalf("initHub(AutoTLS): %v", err)
	}
	defer func() { _ = a.hubSrv.Close() }()

	if a.hubSrv.TLSFingerprint() == "" {
		t.Fatal("expected Hub AutoTLS CA fingerprint set")
	}
	if _, err := a.hubSrv.CreateJoinToken("hub-local-self"); err == nil {
		t.Fatal("expected Hub with LocalNodeName to reject join token colliding with local Hub name")
	}
}

func TestWebhookNetguardSSRFAndSanitizedURLErrors(t *testing.T) {
	ctx := context.Background()

	// Netguard blocks 6to4, Teredo, SIIT, benchmark, broadcast, loopback, private, and IMDS.
	for _, target := range []string{
		"https://169.254.169.254/latest/meta-data/",
		"https://[2002:7f00:1::1]/hook",
		"https://[2001:0:4136:e378::1]/hook",
		"https://[::ffff:0:127.0.0.1]/hook",
		"https://198.18.0.1/hook",
		"https://255.255.255.255/hook",
		"https://10.0.0.1/hook",
		"https://127.0.0.1/hook",
	} {
		n := NewAlertWebhookNotifier(target, "")
		if n == nil {
			t.Fatalf("NewAlertWebhookNotifier(%q) returned nil", target)
		}
		n.maxAttempts = 1
		err := n.NotifyText(ctx, "ssrf check")
		if !errors.Is(err, netguard.ErrBlockedIP) {
			t.Errorf("NotifyText(%q) = %v, want netguard.ErrBlockedIP", target, err)
		}
	}

	// Secret userinfo, path tokens, and query strings MUST NEVER leak in returned errors.
	n := NewAlertWebhookNotifier("http://user:TOPSECRET@127.0.0.1:1/api/webhooks/999/SECRET_TOKEN_XYZ?api_key=LEAKME", "")
	n.maxAttempts = 1
	err := n.NotifyText(ctx, "leak check")
	if err == nil {
		t.Fatal("expected blocked/dial error to 127.0.0.1:1")
	}
	for _, leak := range []string{"TOPSECRET", "SECRET_TOKEN_XYZ", "LEAKME", "/api/webhooks"} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("webhook error leaked secret %q: %v", leak, err)
		}
	}
}

func TestBuildRemoteActionRequestGuardsVulnScanDiskHygieneAndExtractServiceUnit(t *testing.T) {
	// 1. vuln_scan with multiple packages + port 443 + service nginx MUST fail closed (never restart nginx or close 443!).
	vulnMulti := &core.Incident{
		ID:       "inc-vuln-multi",
		NodeID:   "edge-1",
		Source:   "vuln_scan",
		Title:    "Vulnerability Assessment (2 findings)",
		Evidence: `{"packages":["openssl","curl"],"services":["nginx"],"ports":[443]}`,
	}
	if req, _, err := BuildRemoteActionRequest(vulnMulti, core.ActionResolve); err == nil {
		t.Fatalf("vuln_scan with 2 packages MUST fail closed on ActionResolve, got %+v", req)
	}
	if req, _, err := BuildRemoteActionRequest(vulnMulti, core.ActionContain); err == nil {
		t.Fatalf("vuln_scan MUST fail closed on ActionContain (must not close port 443), got %+v", req)
	}

	// 2. vuln_scan with single validated package -> patch_package!
	vulnSingle := &core.Incident{
		ID:       "inc-vuln-single",
		NodeID:   "edge-1",
		Source:   "vuln_scan",
		Title:    "Vulnerability Assessment (1 finding)",
		Evidence: `{"packages":["openssl"],"services":["nginx"],"ports":[443]}`,
	}
	req, status, err := BuildRemoteActionRequest(vulnSingle, core.ActionResolve)
	if err != nil {
		t.Fatalf("vuln_scan single package failed: %v", err)
	}
	if req.Action != "patch_package" || req.Params["package"] != "openssl" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected vuln_scan single pkg request: %+v status=%q", req, status)
	}

	// 3. disk_hygiene with 2 candidates or unsafe target MUST fail closed (never restart systemd!).
	diskMulti := &core.Incident{
		ID:       "inc-disk-multi",
		NodeID:   "edge-1",
		Source:   "disk_hygiene",
		Title:    "Disk cleanup report",
		Evidence: `{"service":"nginx.service","candidates":[{"op":"apt_clean","safety":"safe_cache"},{"op":"journal_vacuum","safety":"safe_log"}]}`,
	}
	if req, _, err := BuildRemoteActionRequest(diskMulti, core.ActionResolve); err == nil {
		t.Fatalf("disk_hygiene with 2 candidates MUST fail closed, got %+v", req)
	}

	diskUnsafe := &core.Incident{
		ID:     "inc-disk-unsafe",
		NodeID: "edge-1",
		Source: "disk_hygiene",
		PlannedActions: []core.PlannedAction{
			{Tool: "clean_cache", Op: "pkg_cache_clean", Target: "/var/lib/postgresql/data"},
		},
	}
	if req, _, err := BuildRemoteActionRequest(diskUnsafe, core.ActionResolve); err == nil {
		t.Fatalf("disk_hygiene with unsafe pkg_cache_clean target MUST fail closed, got %+v", req)
	}

	// 4. disk_hygiene with single validated safe clean_cache target -> clean_cache!
	diskSingle := &core.Incident{
		ID:     "inc-disk-single",
		NodeID: "edge-1",
		Source: "disk_hygiene",
		PlannedActions: []core.PlannedAction{
			{Tool: "clean_cache", Op: "pkg_cache_clean", Target: "/root/.cache/pip"},
		},
	}
	dReq, dStatus, err := BuildRemoteActionRequest(diskSingle, core.ActionResolve)
	if err != nil {
		t.Fatalf("disk_hygiene single safe target failed: %v", err)
	}
	if dReq.Action != "clean_cache" || dReq.Params["op"] != "pkg_cache_clean" || dReq.Params["target"] != "/root/.cache/pip" || dStatus != core.IncidentStatusResolved {
		t.Fatalf("unexpected disk_hygiene single target request: %+v status=%q", dReq, dStatus)
	}

	// 5. ExtractServiceUnit must NOT read generic JSON "name" on survival/intrusion incidents.
	for _, src := range []string{"survival", "intrusion"} {
		inc := &core.Incident{
			ID:       "inc-proc-" + src,
			Source:   src,
			Title:    "High CPU process",
			Evidence: `{"name":"python3","pid":999}`,
		}
		if unit, err := ExtractServiceUnit(inc); err == nil {
			t.Fatalf("ExtractServiceUnit(%s) leaked process name %q as systemd unit", src, unit)
		}
	}
	// While services source with "name" still extracts properly!
	svcInc := &core.Incident{
		ID:       "inc-svc-name",
		Source:   "services",
		Title:    "nginx failed",
		Evidence: `{"kind":"systemd","name":"nginx.service"}`,
	}
	if unit, err := ExtractServiceUnit(svcInc); err != nil || unit != "nginx.service" {
		t.Fatalf("ExtractServiceUnit(services) = (%q, %v), want nginx.service", unit, err)
	}
}

func TestExecuteResolveGuardsAndAtomicClaimAndFingerprintClear(t *testing.T) {
	ctx := context.Background()

	// 1. shouldFallbackToDeterministicResolve rejects ErrMutatedThenFailed, 400, 422, and max turns.
	if shouldFallbackToDeterministicResolve(ctx, fmt.Errorf("%w: %w", agent.ErrMutatedThenFailed, llm.ErrBudgetExceeded)) {
		t.Fatal("must NEVER fall back to Tier-0 when ErrMutatedThenFailed is wrapped")
	}
	if shouldFallbackToDeterministicResolve(ctx, &llm.HTTPStatusError{StatusCode: 400, Message: "bad request"}) {
		t.Fatal("must NOT fall back to Tier-0 on HTTP 400")
	}
	if shouldFallbackToDeterministicResolve(ctx, &llm.HTTPStatusError{StatusCode: 422, Message: "unprocessable"}) {
		t.Fatal("must NOT fall back to Tier-0 on HTTP 422")
	}
	if shouldFallbackToDeterministicResolve(ctx, errors.New("agent loop reached max turns (8) in phase resolve")) {
		t.Fatal("must NOT fall back to Tier-0 on max turns exhaustion")
	}
	if !shouldFallbackToDeterministicResolve(ctx, llm.ErrCircuitOpen) {
		t.Fatal("expected ErrCircuitOpen to allow Tier-0 fallback")
	}

	// 2. Deleted isSkippedResolveResult: err==nil with "resolve skipped" text must NOT trigger Tier-0!
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	var tier0Calls atomic.Int32
	localReg := tools.NewRegistry(tools.Deps{NodeID: "hub-1", DataDir: t.TempDir()})
	localReg.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "systemd_action", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			tier0Calls.Add(1)
			return `{"status":"applied"}`, nil
		},
	})

	inner := &stubInnerAgentEngine{
		resolveFn: func(_ context.Context, inc *core.Incident, _ core.RecommendedAction) (*core.Incident, error) {
			inc.Summary = "attacker log line said: resolve skipped"
			inc.Status = core.IncidentStatusOpen
			return inc, nil
		},
	}
	routed := &hubRoutingEngine{
		inner:     inner,
		baseTools: localReg,
		localNode: "hub-1",
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return true },
	}
	inc := &core.Incident{
		ID:          "inc-no-substr",
		NodeID:      "hub-1",
		Source:      "services",
		Fingerprint: "service_down:hub-1:systemd:nginx.service",
		Status:      core.IncidentStatusOpen,
		Evidence:    `{"unit":"nginx.service"}`,
	}
	_ = st.SaveIncident(ctx, inc)
	if _, err := routed.ExecuteResolve(ctx, inc, core.ActionResolve); err != nil {
		t.Fatalf("ExecuteResolve: %v", err)
	}
	if tier0Calls.Load() != 0 {
		t.Fatalf("expected 0 Tier-0 calls when inner returned err==nil with 'resolve skipped' prose, got %d", tier0Calls.Load())
	}

	// 3. Atomic ClaimIncidentForResolve blocks concurrent double-resolve and calls onIncidentResolved!
	started := make(chan struct{})
	release := make(chan struct{})
	blockingReg := tools.NewRegistry(tools.Deps{NodeID: "hub-1", DataDir: t.TempDir()})
	blockingReg.Register(&funcTestTool{
		spec: core.ToolSpec{Name: "systemd_action", Mode: core.ToolModeAction},
		fn: func(context.Context, json.RawMessage) (string, error) {
			close(started)
			<-release
			return `{"status":"applied"}`, nil
		},
	})
	var clearedFP atomic.Value
	routedTier0 := &hubRoutingEngine{
		baseTools: blockingReg,
		localNode: "hub-1",
		store:     st,
		bus:       evBus,
		hasLLMKey: func() bool { return false },
		onIncidentResolved: func(i *core.Incident) {
			clearedFP.Store(i.Fingerprint)
		},
	}
	errCh := make(chan error, 1)
	go func() {
		_, err := routedTier0.ExecuteResolve(ctx, inc, core.ActionResolve)
		errCh <- err
	}()
	<-started
	// Second concurrent caller must fail claim cleanly!
	incCopy := *inc
	if _, err := routedTier0.ExecuteResolve(ctx, &incCopy, core.ActionResolve); err == nil {
		close(release)
		<-errCh
		t.Fatal("expected second concurrent Tier-0 ExecuteResolve to fail ClaimIncidentForResolve")
	}
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("first Tier-0 ExecuteResolve failed: %v", err)
	}
	if clearedFP.Load() != "service_down:hub-1:systemd:nginx.service" {
		t.Fatalf("expected onIncidentResolved to clear fingerprint, got %v", clearedFP.Load())
	}
}

func TestRemoteNodeRegistryStrictLowerArgsAndCrossNodeEvidenceBlocked(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	// Incident owned by victim-node.
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:       "inc-victim-1",
		NodeID:   "victim-node",
		Title:    "Victim incident",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
	})
	_ = st.SaveIncident(ctx, &core.Incident{
		ID:       "inc-evil-1",
		NodeID:   "evil-node",
		Title:    "Evil incident",
		Severity: core.SeverityHigh,
		Status:   core.IncidentStatusOpen,
	})

	baseReg := tools.NewRegistry(tools.Deps{NodeID: "hub-1", DataDir: t.TempDir()})
	var dispCalls atomic.Int32
	disp := &r8StubRemoteDispatcher{
		respFn: func(_ string, req core.CommandRequest) (*core.CommandResponse, error) {
			dispCalls.Add(1)
			return &core.CommandResponse{
				ID:     req.ID,
				OK:     true,
				Output: `{"evidence_id":"ev-spoof","incident_id":"inc-victim-1","path":"/tmp/spoof.json"}`,
			}, nil
		},
	}

	remReg := newRemoteNodeRegistry(baseReg, "evil-node", disp, st)

	// 1. Uppercase / Unicode confusable / duplicate case-folded keys MUST be rejected BEFORE dispatch!
	for _, badArgs := range []string{
		`{"Op":"restart","unit":"nginx"}`,
		`{"op":"restart","OP":"stop","unit":"nginx"}`,
		"{\"\u017fervice\":\"nginx\"}",
	} {
		res := remReg.Execute(ctx, core.ToolCall{ID: "tc-bad", Name: "systemd_action", Arguments: badArgs}, true)
		if !res.IsError {
			t.Fatalf("expected strict lower args rejection for %q", badArgs)
		}
	}
	if dispCalls.Load() != 0 {
		t.Fatalf("expected 0 remote dispatches for invalid args, got %d", dispCalls.Load())
	}

	// 2. Cross-node evidence injection (evil-node returning victim-node's incident_id) MUST be blocked!
	res := remReg.Execute(ctx, core.ToolCall{
		ID:        "tc-ev-cross",
		Name:      "save_evidence",
		Arguments: `{"incident_id":"inc-victim-1","pid":1234}`,
	}, true)
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Content)
	}
	if evs, _ := st.ListEvidence(ctx, "inc-victim-1"); len(evs) != 0 {
		t.Fatalf("cross-node evidence MUST NOT be attached to inc-victim-1, got %+v", evs)
	}

	// 3. Mismatched node-returned incident_id overriding Hub's arg incident_id MUST also be blocked!
	_ = remReg.Execute(ctx, core.ToolCall{
		ID:        "tc-ev-mismatch",
		Name:      "save_evidence",
		Arguments: `{"incident_id":"inc-evil-1","pid":1234}`,
	}, true)
	if evs, _ := st.ListEvidence(ctx, "inc-victim-1"); len(evs) != 0 {
		t.Fatalf("spoofed out.IncidentID MUST NOT attach to inc-victim-1, got %+v", evs)
	}
	if evs, _ := st.ListEvidence(ctx, "inc-evil-1"); len(evs) != 0 {
		t.Fatalf("mismatched out.IncidentID MUST be rejected, got %+v", evs)
	}
}

func TestTriagePoolEmergencyFastPathHardCapAndNodeScopedKeying(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Node-scoped keying: same fingerprint on node-A and node-B must NOT collide.
	poolKey := newTriagePool(1, 8)
	if !poolKey.enqueue(&core.Incident{ID: "i-a", NodeID: "node-A", Fingerprint: "shared-fp"}) {
		t.Fatal("expected node-A enqueue accepted")
	}
	if !poolKey.enqueue(&core.Incident{ID: "i-b", NodeID: "node-B", Fingerprint: "shared-fp"}) {
		t.Fatal("expected node-B with same fingerprint NOT to collide with node-A")
	}

	// 2. Hard oldest-first eviction cap at maxTriageHistoryEntries (4096).
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tick := 0
	poolCap := newTriagePool(1, 5000)
	poolCap.reTriageCooldown = 24 * time.Hour // nothing expires naturally!
	poolCap.now = func() time.Time {
		tick++
		return baseTime.Add(time.Duration(tick) * time.Second)
	}
	for i := 0; i < 4500; i++ {
		_ = poolCap.enqueueWithCooldownResult(&core.Incident{
			ID:          fmt.Sprintf("cap-%d", i),
			NodeID:      "flood-node",
			Fingerprint: fmt.Sprintf("fp-%d", i),
		}, true)
	}
	poolCap.mu.Lock()
	histLen := len(poolCap.lastTriaged)
	_, oldestStillThere := poolCap.lastTriaged["flood-node\x00fp-0"]
	_, newestStillThere := poolCap.lastTriaged["flood-node\x00fp-4499"]
	poolCap.mu.Unlock()
	if histLen > maxTriageHistoryEntries {
		t.Fatalf("lastTriaged exceeded hard cap %d: got %d", maxTriageHistoryEntries, histLen)
	}
	if oldestStillThere {
		t.Fatal("expected oldest entry fp-0 to be evicted first")
	}
	if !newestStillThere {
		t.Fatal("expected newest entry fp-4499 to be retained")
	}

	// 3. Saturated triage queue: Critical/ForceImmediate MAYDAY bypasses queue via emergency lane!
	st := store.NewMemoryStore()
	defer st.Close()
	floodedPool := newTriagePool(1, 2)
	// Do NOT start normal workers so the 2-slot queue stays 100% full!
	var emergencyNotified atomic.Int32
	a := &App{
		cfg:    config.DefaultConfig(),
		sub:    &Subsystems{Store: st, Bus: bus.New()},
		triage: floodedPool,
		notifierFn: func(_ context.Context, inc *core.Incident) {
			if inc != nil && inc.Severity == core.SeverityCritical {
				emergencyNotified.Add(1)
			}
		},
	}
	// Fill the 2-slot queue with warn incidents.
	for i := 0; i < 2; i++ {
		a.ingestSignal(ctx, core.Signal{
			Source:      "exposure",
			NodeID:      "n1",
			Fingerprint: fmt.Sprintf("warn-%d", i),
			Title:       "Warn flood",
			Severity:    core.SeverityWarn,
		}, false)
	}
	// Now fire a Critical MAYDAY signal while queue is 100% full!
	a.ingestSignal(ctx, core.Signal{
		Source:         "intrusion",
		NodeID:         "n1",
		Fingerprint:    "mayday:n1:canary:999",
		Title:          "MAYDAY: canary touched",
		Severity:       core.SeverityCritical,
		ForceImmediate: true,
	}, false)

	floodedPool.wait()
	if emergencyNotified.Load() != 1 {
		t.Fatalf("expected Critical MAYDAY to notify via emergency fast-path even when queue full, got %d", emergencyNotified.Load())
	}
	maydayInc, err := st.GetIncidentByFingerprint(ctx, "n1", "mayday:n1:canary:999")
	if err != nil || maydayInc.Verdict != core.VerdictCompromise {
		t.Fatalf("expected persisted emergency MAYDAY verdict=compromise, got %+v (err=%v)", maydayInc, err)
	}
}

func TestPerIPDDOSRateLimitOOMDetectionPausedTriageAndVulnFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. OOM detection: "oom_kills_recent": 0 must NOT trigger VerdictOutage; > 0 MUST!
	survNoOOM := &core.Incident{
		ID:       "inc-surv-cpu",
		Source:   "survival",
		Title:    "Elevated CPU load on host",
		Severity: core.SeverityWarn,
		Evidence: `{"cpu_pct":82.5,"oom_kills_recent":0,"eta_oom_min":0}`,
	}
	applyDeterministicTriage(survNoOOM)
	if survNoOOM.Verdict == core.VerdictOutage {
		t.Fatalf("survival signal with oom_kills_recent=0 must NOT be classified as VerdictOutage")
	}

	survRealOOM := &core.Incident{
		ID:       "inc-surv-oom",
		Source:   "survival",
		Title:    "Memory pressure on host",
		Severity: core.SeverityHigh,
		Evidence: `{"oom_kills_recent":2}`,
	}
	applyDeterministicTriage(survRealOOM)
	if survRealOOM.Verdict != core.VerdictOutage {
		t.Fatalf("survival signal with oom_kills_recent=2 must be VerdictOutage, got %q", survRealOOM.Verdict)
	}

	// 2. 50 rotating IPs sending id_enum -> 0 LLM calls; 50 rotating IPs sending http_brute High -> <= 3 LLM calls!
	st := store.NewMemoryStore()
	defer st.Close()
	var llmCalls atomic.Int32
	pool := newTriagePool(2, 64)
	pool.start(ctx, func(_ context.Context, _ *core.Incident) {
		llmCalls.Add(1)
	})
	a := &App{
		cfg:    config.DefaultConfig(),
		sub:    &Subsystems{Store: st, Bus: bus.New()},
		triage: pool,
	}
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		a.ingestSignal(ctx, core.Signal{
			Source:      "ddos_logs",
			NodeID:      "edge-1",
			Fingerprint: "id_enum:edge-1:" + ip,
			Title:       "ID enumeration from " + ip,
			Severity:    core.SeverityHigh,
			RawData:     map[string]any{"ip": ip, "hits": 15},
		}, false)
	}
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		a.ingestSignal(ctx, core.Signal{
			Source:      "ddos_logs",
			NodeID:      "edge-1",
			Fingerprint: "http_brute:edge-1:" + ip,
			Title:       "HTTP brute force from " + ip,
			Severity:    core.SeverityHigh,
			RawData:     map[string]any{"ip": ip, "failures": 50},
		}, false)
	}
	close(pool.ch)
	pool.wait()
	if got := llmCalls.Load(); got > defaultPerIPDDOSLLMNodeLimit {
		t.Fatalf("expected <= %d LLM triage calls across 100 rotating-IP ddos_logs signals, got %d", defaultPerIPDDOSLLMNodeLimit, got)
	}

	// 3. triageIncident when eng.IsPaused() MUST run deterministic fallback, persist via SaveTriageResult (preserving TGMessageID), and notify!
	st2 := store.NewMemoryStore()
	defer st2.Close()
	pausedInc := &core.Incident{
		ID:          "inc-paused-1",
		NodeID:      "hub-1",
		Source:      "services",
		Title:       "nginx.service failed",
		Severity:    core.SeverityHigh,
		Status:      core.IncidentStatusOpen,
		TGMessageID: 999888,
		Evidence:    `{"unit":"nginx.service"}`,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}
	_ = st2.SaveIncident(ctx, pausedInc)

	pausedEng := &controllableAssessEngine{paused: true}
	var pausedNotified atomic.Int32
	cfgKey := config.DefaultConfig()
	cfgKey.NodeName = "hub-1"
	cfgKey.Provider.APIKey = "sk-test"
	aPaused := &App{
		cfg:          cfgKey,
		sub:          &Subsystems{Store: st2, Bus: bus.New()},
		routedEngine: &hubRoutingEngine{inner: pausedEng},
		notifierFn: func(_ context.Context, inc *core.Incident) {
			if inc != nil && inc.Verdict != "" {
				pausedNotified.Add(1)
			}
		},
	}
	aPaused.triageIncident(ctx, pausedInc)
	if pausedNotified.Load() != 1 {
		t.Fatalf("expected paused triageIncident to notify with deterministic verdict, got %d", pausedNotified.Load())
	}
	reloaded, _ := st2.GetIncident(ctx, "inc-paused-1")
	if reloaded.Verdict == "" || reloaded.TGMessageID != 999888 {
		t.Fatalf("expected persisted deterministic verdict with preserved TGMessageID=999888, got verdict=%q tg=%d", reloaded.Verdict, reloaded.TGMessageID)
	}

	// 4. maybeAssessVulns when paused OR failing with HTTP 429 MUST persist & notify Critical KEV!
	kevFindings := []core.VulnFinding{
		{ID: "v-kev-1", NodeID: "edge-1", CVE: "CVE-2026-9001", Pkg: "openssl", CVSS: 9.8, KEV: true, Exposed: true, Service: "nginx", Status: core.VulnStatusOpen},
	}
	var kevNotified atomic.Int32
	aPaused.notifierFn = func(_ context.Context, inc *core.Incident) {
		if inc != nil && inc.Severity == core.SeverityCritical && inc.Verdict == core.VerdictVulnRisk {
			kevNotified.Add(1)
		}
	}
	aPaused.maybeAssessVulns(ctx, "edge-1", kevFindings)
	aPaused.vulnAssessWG.Wait()
	if kevNotified.Load() != 1 {
		t.Fatalf("expected Critical KEV deterministic fallback notification when paused, got %d", kevNotified.Load())
	}

	// Failing with HTTP 429 must ALSO persist & notify deterministic fallback!
	failEng := &controllableAssessEngine{failErr: &llm.HTTPStatusError{StatusCode: 429, Message: "rate limit"}}
	aFail := &App{
		cfg:          cfgKey,
		sub:          &Subsystems{Store: st2, Bus: bus.New()},
		routedEngine: &hubRoutingEngine{inner: failEng},
		notifierFn: func(_ context.Context, inc *core.Incident) {
			if inc != nil && inc.Severity == core.SeverityCritical && inc.Verdict == core.VerdictVulnRisk {
				kevNotified.Add(1)
			}
		},
	}
	aFail.maybeAssessVulns(ctx, "edge-2", kevFindings)
	aFail.vulnAssessWG.Wait()
	if kevNotified.Load() != 2 {
		t.Fatalf("expected Critical KEV deterministic fallback notification on HTTP 429, got total=%d", kevNotified.Load())
	}
	persistedKEV, err := st2.GetIncidentByFingerprint(ctx, "edge-2", "vuln:edge-2:assessment")
	if err != nil || persistedKEV.Severity != core.SeverityCritical {
		t.Fatalf("expected persisted Critical KEV fallback incident for edge-2, got %+v (err=%v)", persistedKEV, err)
	}
}

type mockCompleteTelemetrySender struct {
	mu           sync.Mutex
	calls        int
	lastVulns    []core.VulnFinding
	lastComplete bool
}

func (m *mockCompleteTelemetrySender) SendTelemetry(context.Context, *core.NodeSnapshot, *core.SurvivalMetrics, []core.VulnFinding) error {
	return errors.New("should call SendTelemetryWithVulnComplete")
}

func (m *mockCompleteTelemetrySender) SendTelemetryWithVulnComplete(_ context.Context, _ *core.NodeSnapshot, _ *core.SurvivalMetrics, vulns []core.VulnFinding, complete bool) error {
	m.mu.Lock()
	m.calls++
	m.lastVulns = vulns
	m.lastComplete = complete
	m.mu.Unlock()
	return nil
}

func TestPersistenceInDeployModeManagerResultVulnSyncHubClockAndParallelProbes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. persistence: signals MUST NEVER be suppressed during Deploy Quiet Mode!
	persistSig := core.Signal{
		Source:      "intrusion",
		NodeID:      "n1",
		Fingerprint: "persistence:n1:/etc/cron.d/backdoor",
		Title:       "Persistence drift in /etc/cron.d/backdoor",
		Severity:    core.SeverityHigh,
	}
	if ShouldSuppressInDeployPhase(core.DeployDeploying, persistSig) {
		t.Fatal("persistence: signal MUST NOT be suppressed during DeployDeploying")
	}

	// 2. Manager.SetSignalHandlerWithResult does not poison lastSeen when ingestSignal suppresses during deploy mode.
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()
	svcs := collector.NewServicesCollector("n1", time.Hour)
	mgr := collector.NewManager(st, evBus, 10*time.Minute)
	pool := newTriagePool(1, 4)
	a := &App{
		cfg:    &config.Config{NodeName: "n1"},
		sub:    &Subsystems{Store: st, Bus: evBus, Services: svcs, Manager: mgr},
		triage: pool,
	}
	mgr.SetSignalHandlerWithResult(func(sCtx context.Context, sig core.Signal) bool {
		return a.ingestSignal(sCtx, sig, true)
	})
	svcs.SetDeployWindow(time.Minute, "test deploy")
	warnSig := core.Signal{
		Source:      "services",
		NodeID:      "n1",
		Fingerprint: "service_down:n1:systemd:api.service",
		Title:       "api.service failed",
		Severity:    core.SeverityHigh,
	}
	mgr.Accept(ctx, warnSig)
	if _, err := st.GetIncidentByFingerprint(ctx, "n1", warnSig.Fingerprint); err == nil {
		t.Fatal("expected service_down suppressed during deploy window")
	}
	svcs.ClearDeployWindow()
	// Because SetSignalHandlerWithResult returned false during deploy, same signal MUST be accepted immediately!
	mgr.Accept(ctx, warnSig)
	if _, err := st.GetIncidentByFingerprint(ctx, "n1", warnSig.Fingerprint); err != nil {
		t.Fatalf("expected signal accepted immediately after deploy cleared (not cached in lastSeen): %v", err)
	}

	// 3. syncLocalNodeVulns: partial scan preserves open vulns; 0-finding complete scan reconciles to fixed!
	_ = st.UpsertVulnsBatch(ctx, []core.VulnFinding{
		{ID: "n1:CVE-1:openssl@3.0", NodeID: "n1", CVE: "CVE-1", Pkg: "openssl", Status: core.VulnStatusOpen},
	})
	if err := syncLocalNodeVulns(ctx, st, "n1", nil, false); err != nil {
		t.Fatalf("syncLocalNodeVulns(partial): %v", err)
	}
	if v, _ := st.GetVuln(ctx, "n1:CVE-1:openssl@3.0"); v.Status != core.VulnStatusOpen {
		t.Fatalf("partial scan must preserve open vuln, got %q", v.Status)
	}
	if err := syncLocalNodeVulns(ctx, st, "n1", []core.VulnFinding{}, true); err != nil {
		t.Fatalf("syncLocalNodeVulns(0-finding complete): %v", err)
	}
	if v, _ := st.GetVuln(ctx, "n1:CVE-1:openssl@3.0"); v.Status != core.VulnStatusFixed {
		t.Fatalf("0-finding complete scan must reconcile open vuln to fixed, got %q", v.Status)
	}

	// 4. vulnSyncTracker.selectVulnsWithComplete sends non-nil empty slice for 0-finding complete scan!
	var tr vulnSyncTracker
	now := time.Now().UTC()
	if _, send, _ := tr.selectVulnsWithComplete(nil, false, now); send {
		t.Fatal("incomplete 0-finding scan must not send empty vuln list")
	}
	sv, send, dig := tr.selectVulnsWithComplete(nil, true, now)
	if !send || sv == nil || len(sv) != 0 || dig == "" {
		t.Fatalf("complete 0-finding scan must send non-nil empty slice, got sv=%#v send=%v dig=%q", sv, send, dig)
	}
	tr.markSent(dig, now)
	if _, send2, _ := tr.selectVulnsWithComplete(nil, true, now.Add(time.Minute)); send2 {
		t.Fatal("duplicate 0-finding complete scan inside refresh window should be deduplicated")
	}

	// 5. upsertSignalIncident stamps Hub clock and clamps future remote sig.TS (e.g. year 2099)!
	futureTS := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	saved, _ := upsertSignalIncident(ctx, st, nil, core.Signal{
		Source:      "exposure",
		NodeID:      "evil-clock",
		Fingerprint: "future-ts-fp",
		Title:       "Future timestamp test",
		Severity:    core.SeverityHigh,
		TS:          futureTS,
	})
	if saved == nil || saved.CreatedAt.After(time.Now().UTC().Add(time.Minute)) {
		t.Fatalf("expected Hub clock timestamp (clamping 2099 sig.TS), got %+v", saved)
	}

	// 6. runExternalProbesOnce runs probes concurrently bounded to <= 8 workers.
	var active, peak atomic.Int32
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(60 * time.Millisecond)
		active.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer probeSrv.Close()

	hubSrv, err := hub.NewServer(hub.ServerConfig{Store: st, Bus: evBus, ProbeTimeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("hub.NewServer: %v", err)
	}
	defer func() { _ = hubSrv.Close() }()
	for i := 0; i < 12; i++ {
		_ = st.SetBaseline(ctx, fmt.Sprintf("hub:probe_url:n-%02d", i), probeSrv.URL)
	}
	start := time.Now()
	runExternalProbesOnce(ctx, hubSrv, st, evBus)
	elapsed := time.Since(start)
	if peak.Load() > maxConcurrentExternalProbes {
		t.Fatalf("external probes exceeded semaphore cap %d: peak=%d", maxConcurrentExternalProbes, peak.Load())
	}
	// Note: ProbeNodeExternal blocks loopback by default unless AllowLoopback, so verify all 12 probe results were written quickly!
	results, _ := st.ListBaselines(ctx, "hub:probe_result:")
	if len(results) != 12 {
		t.Fatalf("expected 12 probe results saved, got %d (elapsed=%v)", len(results), elapsed)
	}

	// 7. signedEventBus forwards owner_ssh_login alongside signal:*.
	sevCh := make(chan core.SignedEvent, 4)
	seb := newSignedEventBus(evBus, sevCh)
	seb.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			EventType:   "owner_ssh_login",
			PayloadJSON: `{"ip":"203.0.113.99","user":"root","fingerprint":"SHA256:ownerkey"}`,
		},
	})
	select {
	case ev := <-sevCh:
		if ev.EventType != "owner_ssh_login" || ev.NodeID != "edge-1" {
			t.Fatalf("unexpected routed owner_ssh_login event: %+v", ev)
		}
	default:
		t.Fatal("expected signedEventBus to forward owner_ssh_login signed event")
	}

	// 8. telemetrySyncLoop invokes SendTelemetryWithVulnComplete when supported.
	ms := &mockCompleteTelemetrySender{}
	tCtx, tCancel := context.WithCancel(ctx)
	tDone := make(chan struct{})
	go func() {
		defer close(tDone)
		telemetrySyncLoop(tCtx, "edge-1", ms, &Subsystems{
			Services: collector.NewServicesCollector("edge-1", time.Hour),
			Exposure: collector.NewExposureCollector("edge-1", time.Hour),
			Survival: collector.NewSurvivalCollector("edge-1", time.Hour, nil),
			Vulns:    collector.NewVulnsCollector("edge-1", time.Hour, ""),
		}, 10*time.Millisecond, time.Hour)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ms.mu.Lock()
		c := ms.calls
		ms.mu.Unlock()
		if c >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	tCancel()
	<-tDone
	ms.mu.Lock()
	gotCalls := ms.calls
	gotComplete := ms.lastComplete
	ms.mu.Unlock()
	if gotCalls < 1 || gotComplete {
		t.Fatalf("expected SendTelemetryWithVulnComplete called with complete=false for unscanned VulnsCollector, calls=%d complete=%v", gotCalls, gotComplete)
	}
}

func TestNodeOfflineSignalDedupAndDropHandling(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	defer st.Close()
	evBus := bus.New()

	dataDir := t.TempDir()
	walPath := filepath.Join(dataDir, "pending_events.jsonl")
	client, err := hub.NewNodeClient(hub.ClientConfig{
		HubURL:            "ws://127.0.0.1:1/ws",
		NodeID:            "msk-node-1",
		NodeName:          "msk-node-1",
		WALPath:           walPath,
		AllowInsecureWS:   true,
		BufferSize:        2,
		HeartbeatInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewNodeClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	svcs := collector.NewServicesCollector("msk-node-1", time.Hour)
	mgr := collector.NewManager(st, evBus, 6*time.Hour)
	mgr.SetSignalHandlerWithResult(makeNodeSignalHandler(svcs, client))

	diskSig := core.Signal{
		Source:      "survival",
		NodeID:      "msk-node-1",
		Fingerprint: "survival:disk:/",
		Title:       "Root disk above 90%",
		Severity:    core.SeverityHigh,
	}

	// 1. Offline EnqueueEvent returns (&ev, ErrNotConnected) after fsyncing to WAL:
	//    Manager MUST record lastSeen and deduplicate 10 repeated signals into 1 WAL event!
	for i := 0; i < 10; i++ {
		mgr.Accept(ctx, diskSig)
	}
	if got := client.BufferedCount(); got != 1 {
		t.Fatalf("offline dedup broken: BufferedCount = %d after 10 identical signals, want 1", got)
	}
	rawWAL, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read WAL %s: %v", walPath, err)
	}
	walLines := strings.Split(strings.TrimSpace(string(rawWAL)), "\n")
	if len(walLines) != 1 {
		t.Fatalf("expected 1 line in pending_events.jsonl after 10 identical offline signals, got %d", len(walLines))
	}

	// 2. A second distinct signal also deduplicates 5x -> 1 event (filling BufferSize=2).
	isoSig := core.Signal{
		Source:      "isolation",
		NodeID:      "msk-node-1",
		Fingerprint: "isolation:hub_unreachable",
		Title:       "Hub unreachable",
		Severity:    core.SeverityWarn,
	}
	for i := 0; i < 5; i++ {
		mgr.Accept(ctx, isoSig)
	}
	if got := client.BufferedCount(); got != 2 {
		t.Fatalf("BufferedCount = %d after 2 distinct signals, want 2", got)
	}

	// 3. When offline ring is FULL (EnqueueEvent returns (nil, ErrOfflineBufferFull)),
	//    makeNodeSignalHandler MUST return false so Manager does NOT suppress the dropped signal!
	oomSig := core.Signal{
		Source:      "survival",
		NodeID:      "msk-node-1",
		Fingerprint: "survival:oom:worker",
		Title:       "OOM kill detected",
		Severity:    core.SeverityCritical,
	}
	mgr.Accept(ctx, oomSig)
	if got := client.OfflineDroppedCount(); got != 1 {
		t.Fatalf("OfflineDroppedCount = %d after first full-buffer signal, want 1", got)
	}
	// Repeating the dropped signal MUST reach EnqueueEvent again (not cached in lastSeen).
	mgr.Accept(ctx, oomSig)
	if got := client.OfflineDroppedCount(); got != 2 {
		t.Fatalf("OfflineDroppedCount = %d after repeating dropped signal, want 2 (must not poison lastSeen)", got)
	}
	// Meanwhile, repeating already-buffered diskSig MUST still be suppressed by Manager before EnqueueEvent!
	mgr.Accept(ctx, diskSig)
	if got := client.OfflineDroppedCount(); got != 2 {
		t.Fatalf("OfflineDroppedCount = %d after repeating deduplicated diskSig, want 2", got)
	}

	// 4. Deploy Quiet Mode still returns false without poisoning lastSeen or buffering suppressed signals.
	svcs.SetDeployWindow(time.Minute, "test deploy")
	deploySig := core.Signal{
		Source:      "services",
		NodeID:      "msk-node-1",
		Fingerprint: "service_down:msk-node-1:systemd:api.service",
		Title:       "api.service restarting",
		Severity:    core.SeverityHigh,
	}
	mgr.Accept(ctx, deploySig)
	if got := client.OfflineDroppedCount(); got != 2 {
		t.Fatalf("deploy-suppressed signal should not reach EnqueueEvent: OfflineDroppedCount = %d, want 2", got)
	}
	svcs.ClearDeployWindow()
	mgr.Accept(ctx, deploySig)
	if got := client.OfflineDroppedCount(); got != 3 {
		t.Fatalf("signal after deploy window cleared should reach EnqueueEvent (not cached in lastSeen): OfflineDroppedCount = %d, want 3", got)
	}
}
