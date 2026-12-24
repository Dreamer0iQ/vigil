package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
)

// TestRunNodeOnSelfWriteAndGracefulClose verifies that runNode wires
// ClientConfig.OnSelfWrite to sub.Intrusion.SuppressSelfWrite, suppresses
// join.token deletion in OnEnrolled, and calls client.Close() on shutdown so
// no self-inflicted MAYDAY storms occur on live enrolled nodes.
func TestRunNodeOnSelfWriteAndGracefulClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, hubPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate hub key: %v", err)
	}
	st := store.NewMemoryStore()
	evBus := bus.New()

	var maydayMu sync.Mutex
	var maydays []string
	hubSrv, err := hub.NewServer(hub.ServerConfig{
		Store:            st,
		Bus:              evBus,
		HubPrivKey:       hubPriv,
		HeartbeatTimeout: 30 * time.Second,
		OnMayday: func(_ context.Context, _ core.NodeInfo, ev core.SignedEvent) {
			maydayMu.Lock()
			maydays = append(maydays, ev.EventType+":"+ev.PayloadJSON)
			maydayMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("hub.NewServer: %v", err)
	}
	defer func() { _ = hubSrv.Close() }()

	ts := httptest.NewServer(hubSrv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"

	joinTok, err := hubSrv.CreateJoinToken("edge-r7")
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}

	// Nest beyond IntrusionCollector's /tmp recursive SUID scan depth (4) so
	// AuditSUID walking /tmp does not open the test's keys/ dir (in production
	// /etc/vigil and /var/lib/vigil live outside /tmp).
	root := filepath.Join(t.TempDir(), "fs", "host")
	cfgDir := filepath.Join(root, "etc", "vigil")
	dataDir := filepath.Join(root, "var", "lib", "vigil")
	keysDir := filepath.Join(dataDir, "keys")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir cfgDir: %v", err)
	}
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatalf("mkdir keysDir: %v", err)
	}
	tokPath := filepath.Join(keysDir, "join.token")
	if err := os.WriteFile(tokPath, []byte(joinTok), 0o600); err != nil {
		t.Fatalf("write join.token: %v", err)
	}

	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfg := config.DefaultConfig()
	cfg.Role = core.RoleNode
	cfg.NodeName = "edge-r7"
	cfg.DataDir = dataDir
	cfg.Hub.URL = wsURL
	cfg.Hub.AllowInsecureWS = true
	cfg.Intervals.SurvivalSec = 3600
	cfg.Intervals.ExposureSec = 3600
	cfg.Intervals.ServicesSec = 3600
	cfg.Intervals.IntrusionSec = 3600
	cfg.Intervals.VulnsHours = 24
	cfg.Intervals.DDOSec = 3600
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("cfg.Save: %v", err)
	}

	nodeCtx, nodeCancel := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() {
		runErr <- runNode(nodeCtx, cfg, cfgPath)
	}()

	// Wait until the node enrolls, removes join.token, and persists hub pin.
	deadline := time.Now().Add(8 * time.Second)
	enrolled := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat(tokPath); os.IsNotExist(err) {
			if n, err := st.GetNode(ctx, "edge-r7"); err == nil && n != nil && n.Status == core.NodeStatusOnline {
				enrolled = true
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !enrolled {
		nodeCancel()
		<-runErr
		t.Fatalf("timed out waiting for node enrollment and join.token cleanup")
	}

	// Allow inotify + telemetry/event_ack cycles to settle briefly, then cleanly shut down runNode.
	time.Sleep(300 * time.Millisecond)
	nodeCancel()
	if err := <-runErr; err != nil {
		t.Fatalf("runNode exited with error: %v", err)
	}

	maydayMu.Lock()
	gotMaydays := append([]string(nil), maydays...)
	maydayMu.Unlock()
	if len(gotMaydays) != 0 {
		t.Fatalf("expected 0 self-inflicted MAYDAY events during node enroll/write/close, got %d: %v", len(gotMaydays), gotMaydays)
	}
}

// TestCloudForNodeHubBindingsFallbackAndDBPrecedence verifies Hub-operator-assigned
// cloud bindings from both Store (SetNodeCloudBinding) and config.yaml
// (hub.node_cloud_bindings) without ever falling back to the hub host's InstanceID.
func TestCloudForNodeHubBindingsFallbackAndDBPrecedence(t *testing.T) {
	ctx := context.Background()

	var mu sync.Mutex
	var lockedServerIDs []int64
	hetznerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/servers/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server": map[string]any{
					"id":          1,
					"public_net":  map[string]any{"firewalls": []any{}},
					"private_net": []any{},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/firewalls":
			_ = json.NewEncoder(w).Encode(map[string]any{"firewalls": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/firewalls":
			var body struct {
				ApplyTo []struct {
					Server struct {
						ID int64 `json:"id"`
					} `json:"server"`
				} `json:"apply_to"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.ApplyTo) > 0 {
				mu.Lock()
				lockedServerIDs = append(lockedServerIDs, body.ApplyTo[0].Server.ID)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"firewall": map[string]any{"id": 91},
				"actions":  []map[string]any{{"id": 1001, "status": "success"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer hetznerSrv.Close()

	st := store.NewMemoryStore()
	for _, n := range []core.NodeInfo{
		{ID: "edge-cfg", Name: "edge-cfg", Status: core.NodeStatusOnline},
		{ID: "edge-both", Name: "edge-both", Status: core.NodeStatusOnline},
		{ID: "edge-unbound", Name: "edge-unbound", Status: core.NodeStatusOnline},
	} {
		cp := n
		if err := st.UpsertNode(ctx, &cp); err != nil {
			t.Fatalf("UpsertNode %s: %v", n.ID, err)
		}
	}
	// Hub operator assigns DB binding for edge-both via SetNodeCloudBinding.
	if err := st.SetNodeCloudBinding(ctx, "edge-both", "hetzner", "99999"); err != nil {
		t.Fatalf("SetNodeCloudBinding edge-both: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.NodeName = "hub-1"
	cfg.Cloud = config.CloudConfig{
		Provider:   "hetzner",
		APIToken:   "hetzner-secret",
		Endpoint:   hetznerSrv.URL,
		InstanceID: "11111", // Hub host's own ID — remote nodes must NEVER inherit this!
	}
	cfg.Hub.NodeCloudBindings = map[string]config.CloudBindingConfig{
		"edge-cfg":  {Provider: "hetzner", InstanceID: "55555"},
		"edge-both": {Provider: "hetzner", InstanceID: "66666"}, // DB binding 99999 must take precedence
	}
	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: st},
	}

	// 1. edge-cfg has no DB binding -> falls back to hub.node_cloud_bindings (55555).
	rawCfgNode, err := st.GetNode(ctx, "edge-cfg")
	if err != nil {
		t.Fatalf("GetNode edge-cfg: %v", err)
	}
	if err := a.cloudForNode(*rawCfgNode).FirewallLock(ctx, *rawCfgNode); err != nil {
		t.Fatalf("FirewallLock edge-cfg via hub.node_cloud_bindings fallback: %v", err)
	}

	// 2. edge-both has DB binding (99999) + config fallback (66666) -> DB binding wins.
	rawBothNode, err := st.GetNode(ctx, "edge-both")
	if err != nil {
		t.Fatalf("GetNode edge-both: %v", err)
	}
	if err := a.cloudForNode(*rawBothNode).FirewallLock(ctx, *rawBothNode); err != nil {
		t.Fatalf("FirewallLock edge-both via DB binding: %v", err)
	}

	// 3. edge-unbound has neither DB nor config binding -> MUST fail, never target hub 11111.
	rawUnbound, err := st.GetNode(ctx, "edge-unbound")
	if err != nil {
		t.Fatalf("GetNode edge-unbound: %v", err)
	}
	if err := a.cloudForNode(*rawUnbound).FirewallLock(ctx, *rawUnbound); err == nil {
		t.Fatal("expected FirewallLock on unbound remote node to fail instead of targeting hub 11111")
	}

	// 4. resolveNodeInfo merges config fallback for edge-cfg and never leaks hub InstanceID to unknown remote node.
	resolvedCfg := a.resolveNodeInfo(ctx, "edge-cfg")
	if resolvedCfg.CloudProvider != "hetzner" || resolvedCfg.CloudInstanceID != "55555" {
		t.Fatalf("resolveNodeInfo(edge-cfg) = %+v, want hetzner/55555", resolvedCfg)
	}
	resolvedUnknown := a.resolveNodeInfo(ctx, "edge-ghost")
	if resolvedUnknown.CloudInstanceID != "" {
		t.Fatalf("resolveNodeInfo(edge-ghost) leaked CloudInstanceID=%q", resolvedUnknown.CloudInstanceID)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(lockedServerIDs) != 2 || lockedServerIDs[0] != 55555 || lockedServerIDs[1] != 99999 {
		t.Fatalf("locked Hetzner server IDs = %v, want [55555 99999]", lockedServerIDs)
	}
}

// TestPureTier0DeterministicTriageAndTelegramButtons verifies that when no LLM
// API key is configured (!hasLLMKey()), triageIncident invokes
// applyDeterministicTriage, persists the verdict/action, and Telegram renders
// actionable Resolve/Contain buttons.
func TestPureTier0DeterministicTriageAndTelegramButtons(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	evBus := bus.New()

	cfg := config.DefaultConfig()
	cfg.NodeName = "solo-tier0"
	cfg.Provider.APIKey = ""
	cfg.Provider.Preset = "openrouter"
	cfg.Provider.BaseURL = "https://openrouter.ai/api/v1"

	var notified []*core.Incident
	var notifiedCount atomic.Int32
	a := &App{
		cfg: cfg,
		sub: &Subsystems{Config: cfg, Store: st, Bus: evBus},
		notifierFn: func(_ context.Context, inc *core.Incident) {
			cp := *inc
			notified = append(notified, &cp)
			notifiedCount.Add(1)
		},
	}
	if a.hasLLMKey() {
		t.Fatal("expected hasLLMKey() == false in pure Tier-0 config")
	}

	hasButtonPrefix := func(kb *telegram.InlineKeyboardMarkup, prefix string) bool {
		if kb == nil {
			return false
		}
		for _, row := range kb.InlineKeyboard {
			for _, btn := range row {
				if strings.HasPrefix(btn.CallbackData, prefix) {
					return true
				}
			}
		}
		return false
	}

	// Case 1: Service outage -> VerdictOutage + ActionResolve + CanResolve -> Telegram Resolve button.
	incOutage := &core.Incident{
		ID:       "inc-t0-outage",
		NodeID:   "solo-tier0",
		Source:   "services",
		Title:    "nginx.service failed",
		Severity: core.SeverityHigh,
		Evidence: `{"service":"nginx.service"}`,
		Status:   core.IncidentStatusOpen,
	}
	if err := st.SaveIncident(ctx, incOutage); err != nil {
		t.Fatalf("SaveIncident outage: %v", err)
	}
	a.triageIncident(ctx, incOutage)
	savedOutage, err := st.GetIncident(ctx, incOutage.ID)
	if err != nil {
		t.Fatalf("GetIncident outage: %v", err)
	}
	if savedOutage.Verdict != core.VerdictOutage || savedOutage.RecommendedAction != core.ActionResolve || !savedOutage.CanResolve {
		t.Fatalf("Tier-0 outage triage = verdict:%q action:%q canResolve:%v, want outage/resolve/true",
			savedOutage.Verdict, savedOutage.RecommendedAction, savedOutage.CanResolve)
	}
	kbOutage := telegram.BuildIncidentKeyboard(savedOutage)
	if !hasButtonPrefix(kbOutage, "act:resolve:") {
		t.Fatalf("expected Telegram Resolve button for Tier-0 outage, keyboard=%+v", kbOutage)
	}

	// Case 2: SSH brute force with source_ip -> VerdictAttack + ActionContain -> Telegram Contain button.
	incAttack := &core.Incident{
		ID:       "inc-t0-attack",
		NodeID:   "solo-tier0",
		Source:   "ddos_logs",
		Title:    "SSH brute force burst",
		Severity: core.SeverityHigh,
		Evidence: `{"source_ip":"203.0.113.55","attempts":40}`,
		Status:   core.IncidentStatusOpen,
	}
	if err := st.SaveIncident(ctx, incAttack); err != nil {
		t.Fatalf("SaveIncident attack: %v", err)
	}
	a.triageIncident(ctx, incAttack)
	savedAttack, err := st.GetIncident(ctx, incAttack.ID)
	if err != nil {
		t.Fatalf("GetIncident attack: %v", err)
	}
	if savedAttack.Verdict != core.VerdictAttack || savedAttack.RecommendedAction != core.ActionContain {
		t.Fatalf("Tier-0 attack triage = verdict:%q action:%q, want attack/contain",
			savedAttack.Verdict, savedAttack.RecommendedAction)
	}
	kbAttack := telegram.BuildIncidentKeyboard(savedAttack)
	if !hasButtonPrefix(kbAttack, "act:contain:") {
		t.Fatalf("expected Telegram Contain button for Tier-0 attack, keyboard=%+v", kbAttack)
	}

	// Case 3: Canary trigger with PID -> VerdictCompromise + Critical + ActionContain -> Contain + Cloud buttons.
	incComp := &core.Incident{
		ID:       "inc-t0-comp",
		NodeID:   "solo-tier0",
		Source:   "intrusion",
		Title:    "Canary file touched",
		Severity: core.SeverityHigh,
		Evidence: `{"pids":[4321]}`,
		Status:   core.IncidentStatusOpen,
	}
	if err := st.SaveIncident(ctx, incComp); err != nil {
		t.Fatalf("SaveIncident comp: %v", err)
	}
	a.triageIncident(ctx, incComp)
	savedComp, err := st.GetIncident(ctx, incComp.ID)
	if err != nil {
		t.Fatalf("GetIncident comp: %v", err)
	}
	if savedComp.Verdict != core.VerdictCompromise || savedComp.Severity != core.SeverityCritical || savedComp.RecommendedAction != core.ActionContain {
		t.Fatalf("Tier-0 compromise triage = verdict:%q sev:%q action:%q",
			savedComp.Verdict, savedComp.Severity, savedComp.RecommendedAction)
	}
	kbComp := telegram.BuildIncidentKeyboard(savedComp)
	if !hasButtonPrefix(kbComp, "act:contain:") || !hasButtonPrefix(kbComp, "act:cloudlock:") {
		t.Fatalf("expected Contain + CloudLock buttons for Tier-0 compromise, keyboard=%+v", kbComp)
	}

	if notifiedCount.Load() != 3 || len(notified) != 3 {
		t.Fatalf("expected 3 notifications, got %d", notifiedCount.Load())
	}
}

// TestBuildRemoteActionRequestExtractorsAndPrecedence verifies support for
// source_ip, top_sources, plural services/pids/ips, and Evidence-before-ProposedPlan
// precedence in BuildRemoteActionRequest extractors.
func TestBuildRemoteActionRequestExtractorsAndPrecedence(t *testing.T) {
	t.Run("source_ip", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-srcip",
			NodeID:   "edge-1",
			Evidence: `{"source_ip":"198.51.100.42"}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "198.51.100.42" || status != core.IncidentStatusContained {
			t.Fatalf("unexpected req=%+v status=%q", req, status)
		}
	})

	t.Run("top_sources_objects", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-topobj",
			NodeID:   "edge-1",
			Source:   "ddos_logs",
			Evidence: `{"syn_recv_total":500,"top_sources":[{"ip":"198.51.100.7","count":320},{"ip":"198.51.100.8","count":180}]}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["ip"] != "198.51.100.7" || status != core.IncidentStatusContained {
			t.Fatalf("unexpected req=%+v status=%q", req, status)
		}
	})

	t.Run("top_sources_strings", func(t *testing.T) {
		req, _, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-topstr",
			NodeID:   "edge-1",
			Evidence: `{"top_sources":["198.51.100.9"]}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["ip"] != "198.51.100.9" {
			t.Fatalf("unexpected req=%+v", req)
		}
	})

	t.Run("plural_ips", func(t *testing.T) {
		req, _, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-ips",
			NodeID:   "edge-1",
			Evidence: `{"ips":["not-an-ip","203.0.113.99"]}`,
		}, core.ActionContain)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest: %v", err)
		}
		if req.Action != "firewall_action" || req.Params["ip"] != "203.0.113.99" {
			t.Fatalf("unexpected req=%+v", req)
		}
	})

	t.Run("plural_pids_skips_pid_1", func(t *testing.T) {
		req, status, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-pids",
			NodeID:   "edge-1",
			Evidence: `{"pids":[1,4242,5000]}`,
		}, core.ActionFreeze)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest: %v", err)
		}
		if req.Action != "freeze_process" || req.Params["pid"] != 4242 || status != core.IncidentStatusContained {
			t.Fatalf("unexpected req=%+v status=%q", req, status)
		}
	})

	t.Run("plural_services_strings_and_objects", func(t *testing.T) {
		req1, status1, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-svcs-str",
			NodeID:   "edge-1",
			Evidence: `{"services":["redis.service","nginx.service"]}`,
		}, core.ActionResolve)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest string services: %v", err)
		}
		if req1.Action != "systemd_action" || req1.Params["op"] != "restart" || req1.Params["unit"] != "redis.service" || status1 != core.IncidentStatusResolved {
			t.Fatalf("unexpected req1=%+v status=%q", req1, status1)
		}

		req2, _, err := BuildRemoteActionRequest(&core.Incident{
			ID:       "inc-svcs-obj",
			NodeID:   "edge-1",
			Evidence: `{"services":[{"name":"postgres.service"}]}`,
		}, core.ActionDisableService)
		if err != nil {
			t.Fatalf("BuildRemoteActionRequest object services: %v", err)
		}
		if req2.Action != "systemd_action" || req2.Params["op"] != "disable" || req2.Params["unit"] != "postgres.service" {
			t.Fatalf("unexpected req2=%+v", req2)
		}
	})

	t.Run("evidence_precedes_proposed_plan", func(t *testing.T) {
		inc := &core.Incident{
			ID:           "inc-prec",
			NodeID:       "edge-1",
			Title:        "service alert",
			Evidence:     "collector detected crash in nginx.service (pid=7777)",
			ProposedPlan: "restart sshd.service and freeze pid=9999",
		}
		unit, err := ExtractServiceUnit(inc)
		if err != nil {
			t.Fatalf("ExtractServiceUnit: %v", err)
		}
		if unit != "nginx.service" {
			t.Fatalf("ExtractServiceUnit returned %q, want nginx.service from Evidence (not sshd.service from ProposedPlan)", unit)
		}
		if pid := extractTargetPID(inc); pid != 7777 {
			t.Fatalf("extractTargetPID returned %d, want 7777 from Evidence (not 9999 from ProposedPlan)", pid)
		}
	})
}
