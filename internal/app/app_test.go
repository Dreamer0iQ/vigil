package app

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"vigil/internal/bus"
	"vigil/internal/core"
)

func TestShouldSuppressInDeployPhase(t *testing.T) {
	warnSig := core.Signal{Source: "services", Severity: core.SeverityWarn, Title: "service restarted"}
	if ShouldSuppressInDeployPhase(core.DeployNormal, warnSig) {
		t.Fatal("should not suppress warn in normal phase")
	}
	if !ShouldSuppressInDeployPhase(core.DeployDeploying, warnSig) {
		t.Fatal("should suppress non-critical service restart during deploy window")
	}
	if !ShouldSuppressInDeployPhase(core.DeploySettling, warnSig) {
		t.Fatal("should suppress non-critical warn during settling window")
	}

	forcedSig := core.Signal{Source: "services", Severity: core.SeverityWarn, Title: "manual escalation", ForceImmediate: true}
	if ShouldSuppressInDeployPhase(core.DeployDeploying, forcedSig) {
		t.Fatal("must never suppress ForceImmediate signal")
	}

	critSig := core.Signal{Source: "exposure", Severity: core.SeverityCritical, Title: "open proxy"}
	if ShouldSuppressInDeployPhase(core.DeployDeploying, critSig) {
		t.Fatal("must never suppress critical signal")
	}

	for _, tc := range []struct {
		name string
		sig  core.Signal
	}{
		{"canary", core.Signal{Source: "intrusion", Severity: core.SeverityHigh, Title: "canary touched", Fingerprint: "canary:/etc/secret"}},
		{"tamper", core.Signal{Source: "hub", Severity: core.SeverityHigh, Title: "node tamper detected"}},
		{"compromise", core.Signal{Source: "intrusion", Severity: core.SeverityHigh, Title: "possible compromise"}},
		{"log_truncat", core.Signal{Source: "logs", Severity: core.SeverityHigh, Title: "auth log_truncated"}},
		{"identity", core.Signal{Source: "auth", Severity: core.SeverityHigh, Title: "identity changed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ShouldSuppressInDeployPhase(core.DeploySettling, tc.sig) {
				t.Fatalf("must never suppress %s signal", tc.name)
			}
		})
	}
}

func TestExtractServiceUnitAndTargets(t *testing.T) {
	incJSON := &core.Incident{
		ID:       "inc-1",
		Title:    "Suspicious exposed service",
		Evidence: `{"unit":"nginx.service","pid":4242,"ip":"203.0.113.10"}`,
	}
	unit, err := ExtractServiceUnit(incJSON)
	if err != nil || unit != "nginx.service" {
		t.Fatalf("expected nginx.service, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(incJSON); pid != 4242 {
		t.Fatalf("expected pid 4242, got %d", pid)
	}
	if ip := extractTargetIP(incJSON); ip != "203.0.113.10" {
		t.Fatalf("expected ip 203.0.113.10, got %q", ip)
	}

	incAltKeys := &core.Incident{
		ID:       "inc-alt",
		Evidence: `{"service":"caddy.service","pid":"5150","src_ip":"198.51.100.42"}`,
	}
	if unit, err := ExtractServiceUnit(incAltKeys); err != nil || unit != "caddy.service" {
		t.Fatalf("expected caddy.service, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(incAltKeys); pid != 5150 {
		t.Fatalf("expected string pid 5150, got %d", pid)
	}
	if ip := extractTargetIP(incAltKeys); ip != "198.51.100.42" {
		t.Fatalf("expected src_ip 198.51.100.42, got %q", ip)
	}

	incPlan := &core.Incident{
		ID:           "inc-2",
		Title:        "High CPU on worker",
		ProposedPlan: "Disable suspicious cron helper via systemctl disable evil-miner.service",
	}
	unit, err = ExtractServiceUnit(incPlan)
	if err != nil || unit != "evil-miner.service" {
		t.Fatalf("expected evil-miner.service from plan, got (%q, %v)", unit, err)
	}
	if pid := extractTargetPID(&core.Incident{ID: "inc-pid", Title: "rogue pid=777"}); pid != 777 {
		t.Fatalf("expected regex pid 777, got %d", pid)
	}
	if pid := extractTargetPID(&core.Incident{ID: "inc-pid1", Evidence: `{"pid":1}`}); pid != 0 {
		t.Fatalf("must reject pid <= 1, got %d", pid)
	}
	if ip := extractTargetIP(&core.Incident{ID: "inc-badip", Evidence: `{"ip":"not-an-ip"}`}); ip != "" {
		t.Fatalf("expected empty string for invalid IP, got %q", ip)
	}

	incBad := &core.Incident{
		ID:       "inc-3",
		Title:    "Alert: multiple words without unit!",
		Evidence: `{"unit":"-dangerous"}`,
	}
	if _, err := ExtractServiceUnit(incBad); err == nil {
		t.Fatal("expected error when no safe unit name exists")
	}
	if _, err := ExtractServiceUnit(nil); err == nil {
		t.Fatal("expected error for nil incident")
	}
}

func TestBuildRemoteActionRequestUsesOpKey(t *testing.T) {
	inc := &core.Incident{
		ID:       "inc-r1",
		NodeID:   "prod-1",
		Title:    "Exposed vulnerable proxy",
		Evidence: `{"unit":"tinyproxy.service","pid":9001,"ip":"198.51.100.7"}`,
	}

	req, status, err := BuildRemoteActionRequest(inc, core.ActionDisableService)
	if err != nil {
		t.Fatalf("disable_service: %v", err)
	}
	if req.Action != "systemd_action" || req.Params["op"] != "disable" || req.Params["unit"] != "tinyproxy.service" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected disable_service req: %+v status=%s", req, status)
	}
	if _, hasOld := req.Params["action"]; hasOld {
		t.Fatalf("must not use legacy 'action' key: %+v", req.Params)
	}

	req, status, err = BuildRemoteActionRequest(inc, core.ActionFreeze)
	if err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 9001 || status != core.IncidentStatusContained {
		t.Fatalf("unexpected freeze req: %+v status=%s", req, status)
	}

	req, status, err = BuildRemoteActionRequest(inc, core.ActionContain)
	if err != nil {
		t.Fatalf("contain: %v", err)
	}
	if req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "198.51.100.7" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain req: %+v status=%s", req, status)
	}

	// Contain falls back to PID then systemd unit.
	incPIDOnly := &core.Incident{ID: "inc-r2", NodeID: "prod-1", Evidence: `{"pid":3333}`}
	req, status, err = BuildRemoteActionRequest(incPIDOnly, core.ActionContain)
	if err != nil || req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 3333 || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain PID fallback: %+v status=%s err=%v", req, status, err)
	}

	incUnitOnly := &core.Incident{ID: "inc-r3", NodeID: "prod-1", Evidence: `{"unit":"worker.service"}`}
	req, status, err = BuildRemoteActionRequest(incUnitOnly, core.ActionContain)
	if err != nil || req.Action != "systemd_action" || req.Params["op"] != "stop" || req.Params["unit"] != "worker.service" || status != core.IncidentStatusContained {
		t.Fatalf("unexpected contain unit fallback: %+v status=%s err=%v", req, status, err)
	}

	// Resolve prioritizes unit restart, then IP block, then PID freeze.
	req, status, err = BuildRemoteActionRequest(inc, core.ActionResolve)
	if err != nil || req.Action != "systemd_action" || req.Params["op"] != "restart" || req.Params["unit"] != "tinyproxy.service" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve unit req: %+v status=%s err=%v", req, status, err)
	}

	incIPOnly := &core.Incident{ID: "inc-r4", NodeID: "prod-1", Evidence: `{"ip":"203.0.113.55"}`}
	req, status, err = BuildRemoteActionRequest(incIPOnly, core.ActionResolve)
	if err != nil || req.Action != "firewall_action" || req.Params["op"] != "block_ip" || req.Params["ip"] != "203.0.113.55" || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve IP req: %+v status=%s err=%v", req, status, err)
	}

	req, status, err = BuildRemoteActionRequest(incPIDOnly, core.ActionResolve)
	if err != nil || req.Action != "freeze_process" || req.Params["op"] != "freeze" || req.Params["pid"] != 3333 || status != core.IncidentStatusResolved {
		t.Fatalf("unexpected resolve PID req: %+v status=%s err=%v", req, status, err)
	}

	incEmpty := &core.Incident{ID: "inc-r5", NodeID: "prod-1", Title: "nothing actionable"}
	if _, _, err := BuildRemoteActionRequest(incEmpty, core.ActionContain); err == nil {
		t.Fatal("expected error when contain has no target")
	}
	if _, _, err := BuildRemoteActionRequest(incEmpty, core.ActionResolve); err == nil {
		t.Fatal("expected error when resolve has no target")
	}
	if _, _, err := BuildRemoteActionRequest(inc, core.RecommendedAction("unknown")); err == nil {
		t.Fatal("expected error for unsupported remote action")
	}
}

func TestParseOwnerSSHLine(t *testing.T) {
	user, fp := parseOwnerSSHLine("Accepted publickey for deploy from 198.51.100.2 port 55122 ssh2: ED25519 SHA256:abcdef123456")
	if user != "deploy" || fp != "SHA256:abcdef123456" {
		t.Fatalf("got (%q, %q), want (deploy, SHA256:abcdef123456)", user, fp)
	}
	user, fp = parseOwnerSSHLine("Accepted publickey for invalid user ghost from 203.0.113.9")
	if user != "ghost" || fp != "" {
		t.Fatalf("got (%q, %q), want (ghost, \"\")", user, fp)
	}
	user, _ = parseOwnerSSHLine("garbled line")
	if user != "unknown" {
		t.Fatalf("expected unknown user, got %q", user)
	}
}

func TestTriagePoolDeduplicatesAndBounds(t *testing.T) {
	pool := newTriagePool(1, 2)
	ctx, cancel := context.WithCancel(context.Background())

	started := make(chan string, 4)
	release := make(chan struct{})
	var mu sync.Mutex
	var processed []string

	pool.start(ctx, func(_ context.Context, inc *core.Incident) {
		started <- inc.ID
		<-release
		mu.Lock()
		processed = append(processed, inc.ID)
		mu.Unlock()
	})

	if !pool.enqueue(&core.Incident{ID: "i1", Fingerprint: "fp-a"}) {
		t.Fatal("expected first incident to enqueue")
	}
	if pool.enqueue(&core.Incident{ID: "i1-dup", Fingerprint: "fp-a"}) {
		t.Fatal("expected duplicate in-flight fingerprint to be rejected")
	}
	<-started

	close(release)
	// Wait briefly for worker to remove fp-a from inFlight.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pool.mu.Lock()
		_, busy := pool.inFlight["fp-a"]
		pool.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	pool.wait()

	mu.Lock()
	defer mu.Unlock()
	if len(processed) != 1 || processed[0] != "i1" {
		t.Fatalf("expected [i1], got %v", processed)
	}
}

func TestSignedEventLoopFiltersAndIngests(t *testing.T) {
	b := bus.New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gotCh := make(chan core.Signal, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		signedEventLoop(ctx, b, func(_ context.Context, sig core.Signal, checkLocalDeploy bool) {
			if checkLocalDeploy {
				t.Error("remote signed events must not check local deploy window")
			}
			gotCh <- sig
		})
	}()

	// Give subscriber time to attach.
	time.Sleep(15 * time.Millisecond)

	now := time.Now().UTC()
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         1,
			EventType:   "MAYDAY:intrusion",
			PayloadJSON: `{"title":"ignored here"}`,
			TS:          now,
		},
	})
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         2,
			EventType:   "heartbeat",
			PayloadJSON: `{}`,
			TS:          now,
		},
	})
	rawSig, _ := json.Marshal(core.Signal{Title: "Port 2375 exposed"})
	b.Publish(core.BusEvent{
		Type: "signed_event",
		Payload: core.SignedEvent{
			NodeID:      "edge-1",
			Seq:         3,
			EventType:   "signal:exposure",
			PayloadJSON: string(rawSig),
			TS:          now,
		},
	})

	select {
	case sig := <-gotCh:
		if sig.NodeID != "edge-1" || sig.Source != "exposure" || sig.Severity != core.SeverityWarn || sig.Title != "Port 2375 exposed" {
			t.Fatalf("unexpected ingested signal: %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for signed_event signal")
	}

	cancel()
	<-done
}

func TestLazyNotifierNilSafe(t *testing.T) {
	n := &lazyNotifier{}
	ctx := context.Background()
	if err := n.NotifyIncident(ctx, &core.Incident{ID: "i1"}); err != nil {
		t.Fatalf("expected nil error on unset NotifyIncident, got %v", err)
	}
	if err := n.NotifyText(ctx, "hello"); err != nil {
		t.Fatalf("expected nil error on unset NotifyText, got %v", err)
	}
	if err := n.notifyTamperAlert(ctx, "n1", "t", "s"); err != nil {
		t.Fatalf("expected nil error on unset notifyTamperAlert, got %v", err)
	}
}
