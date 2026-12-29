package actions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Mock Executors ---

type mockFirewallExec struct {
	mu      sync.Mutex
	backend string
	rules   map[string]bool
	calls   []string
	failOp  string
}

func newMockFirewallExec() *mockFirewallExec {
	return &mockFirewallExec{
		backend: "nft",
		rules:   make(map[string]bool),
	}
}

func (m *mockFirewallExec) ruleKey(op, ip string, port int, proto string) string {
	switch op {
	case "block_ip", "unblock_ip":
		return "ip:" + ip
	default:
		if proto == "" {
			proto = "tcp"
		}
		return fmt.Sprintf("port:%d/%s", port, proto)
	}
}

func (m *mockFirewallExec) DetectBackend(_ context.Context) string { return m.backend }

func (m *mockFirewallExec) IsRulePresent(_ context.Context, op, ip string, port int, proto string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rules[m.ruleKey(op, ip, port, proto)], nil
}

func (m *mockFirewallExec) ApplyRule(_ context.Context, op, ip string, port int, proto string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, fmt.Sprintf("%s:%s:%d:%s", op, ip, port, proto))
	if m.failOp == op {
		return "", errors.New("simulated firewall error")
	}
	k := m.ruleKey(op, ip, port, proto)
	switch op {
	case "block_ip", "close_port":
		m.rules[k] = true
	case "unblock_ip", "open_port":
		delete(m.rules, k)
	}
	return "ok", nil
}

type mockCrowdSecExec struct {
	decisions map[string]bool
	calls     []string
}

func (m *mockCrowdSecExec) HasDecision(_ context.Context, ip string) (bool, error) {
	return m.decisions[ip], nil
}

func (m *mockCrowdSecExec) AddDecision(_ context.Context, ip, duration, reason string) (string, error) {
	m.calls = append(m.calls, "add:"+ip+":"+duration+":"+reason)
	m.decisions[ip] = true
	return "decision added", nil
}

func (m *mockCrowdSecExec) DeleteDecision(_ context.Context, ip string) (string, error) {
	m.calls = append(m.calls, "del:"+ip)
	delete(m.decisions, ip)
	return "decision deleted", nil
}

type mockSystemdExec struct {
	active    map[string]string
	enabled   map[string]string
	aliasToID map[string]string
	calls     []string
	resolveFn func(unit string) (string, []string, error)
}

func (m *mockSystemdExec) ResolveUnit(_ context.Context, unit string) (string, []string, error) {
	if m.resolveFn != nil {
		return m.resolveFn(unit)
	}
	if id, ok := m.aliasToID[unit]; ok {
		return id, []string{id, unit}, nil
	}
	return unit, []string{unit}, nil
}

func (m *mockSystemdExec) IsActive(_ context.Context, unit string) (string, error) {
	return m.active[unit], nil
}

func (m *mockSystemdExec) IsEnabled(_ context.Context, unit string) (string, error) {
	return m.enabled[unit], nil
}

func (m *mockSystemdExec) Run(_ context.Context, op, unit string) (string, error) {
	m.calls = append(m.calls, op+":"+unit)
	switch op {
	case "stop":
		m.active[unit] = "inactive"
	case "start", "restart":
		m.active[unit] = "active"
	case "disable":
		m.enabled[unit] = "disabled"
	case "enable":
		m.enabled[unit] = "enabled"
	}
	return "ok", nil
}

type mockDockerExec struct {
	containers map[string]DockerContainerMeta
	calls      []string
}

func (m *mockDockerExec) Inspect(_ context.Context, container string) (DockerContainerMeta, error) {
	meta, ok := m.containers[container]
	if !ok {
		return DockerContainerMeta{}, fmt.Errorf("container %q not found", container)
	}
	return meta, nil
}

func (m *mockDockerExec) Run(_ context.Context, op, container string) (string, error) {
	m.calls = append(m.calls, op+":"+container)
	meta := m.containers[container]
	switch op {
	case "stop":
		meta.State = "exited"
	case "start", "restart", "unpause":
		meta.State = "running"
	case "pause":
		meta.State = "paused"
	}
	m.containers[container] = meta
	return "ok", nil
}

type mockProcessExec struct {
	startTimes map[int]uint64
	states     map[int]string
	signals    []string
}

func (m *mockProcessExec) ReadStartTime(_ context.Context, pid int) (uint64, error) {
	st, ok := m.startTimes[pid]
	if !ok {
		return 0, fmt.Errorf("pid %d not found", pid)
	}
	return st, nil
}

func (m *mockProcessExec) ReadState(_ context.Context, pid int) (string, error) {
	st, ok := m.states[pid]
	if !ok {
		return "", fmt.Errorf("pid %d not found", pid)
	}
	return st, nil
}

func (m *mockProcessExec) Signal(_ context.Context, pid int, startTime uint64, sig string) error {
	cur, ok := m.startTimes[pid]
	if !ok || cur != startTime {
		return fmt.Errorf("pid %d reused or missing", pid)
	}
	m.signals = append(m.signals, fmt.Sprintf("%s:%d:%d", sig, pid, startTime))
	switch sig {
	case "SIGSTOP":
		m.states[pid] = "T"
	case "SIGCONT":
		m.states[pid] = "S"
	case "SIGTERM", "SIGKILL":
		delete(m.startTimes, pid)
		delete(m.states, pid)
	}
	return nil
}

type mockPackagePatchExec struct {
	versions map[string]string
	sim      PackagePatchSim
	calls    []string
}

func (m *mockPackagePatchExec) Simulate(_ context.Context, pkg string) (PackagePatchSim, error) {
	sim := m.sim
	if sim.CurrentVersion == "" {
		sim.CurrentVersion = m.versions[pkg]
	}
	return sim, nil
}

func (m *mockPackagePatchExec) Upgrade(_ context.Context, pkg string) (string, error) {
	m.calls = append(m.calls, "upgrade:"+pkg)
	if m.sim.CandidateVersion != "" {
		m.versions[pkg] = m.sim.CandidateVersion
	}
	return "upgraded " + pkg, nil
}

func (m *mockPackagePatchExec) InstalledVersion(_ context.Context, pkg string) (string, error) {
	return m.versions[pkg], nil
}

type mockCacheCleanExec struct {
	estimate uint64
	free     uint64
	reclaim  uint64
	calls    []string
}

func (m *mockCacheCleanExec) EstimateBytes(_ context.Context, _, _ string) (uint64, error) {
	return m.estimate, nil
}

func (m *mockCacheCleanExec) FreeBytes(_ context.Context, _ string) (uint64, error) {
	return m.free, nil
}

func (m *mockCacheCleanExec) Clean(_ context.Context, op, target string, keepMB, minAgeDays int) (CacheCleanResult, error) {
	m.calls = append(m.calls, fmt.Sprintf("%s:%s:%d:%d", op, target, keepMB, minAgeDays))
	m.free += m.reclaim
	return CacheCleanResult{FreedBytes: m.reclaim, Output: "cleaned"}, nil
}

type mockCloudLockExec struct {
	provider       string
	supportsUnlock bool
	locked         map[string]bool
	lockSnapshot   string
	unlockCalls    []string
}

func (m *mockCloudLockExec) ProviderName() string { return m.provider }
func (m *mockCloudLockExec) SupportsUnlock() bool { return m.supportsUnlock }

func (m *mockCloudLockExec) Lock(_ context.Context, _, instanceID string) (string, error) {
	m.locked[instanceID] = true
	return m.lockSnapshot, nil
}

func (m *mockCloudLockExec) Unlock(_ context.Context, instanceID, snapshotJSON string) error {
	m.unlockCalls = append(m.unlockCalls, instanceID+"|"+snapshotJSON)
	delete(m.locked, instanceID)
	return nil
}

func (m *mockCloudLockExec) IsLocked(_ context.Context, instanceID string) (bool, error) {
	return m.locked[instanceID], nil
}

// --- Tests ---

func TestRegistrySingleSourceOfTruthReversibilityAndMetadata(t *testing.T) {
	reg := NewDefaultRegistry()

	cases := []struct {
		actionType      string
		wantReversible  bool
		wantTTL         time.Duration
		wantDeadman     bool
		expectInCatalog bool
	}{
		{"firewall_action", true, 24 * time.Hour, true, true},
		{"firewall_block", true, 24 * time.Hour, true, true},
		{"firewall_close_port", true, 24 * time.Hour, true, true},
		{"crowdsec_ban", true, 24 * time.Hour, true, true},
		{"systemd_action", true, 24 * time.Hour, false, true},
		{"systemd_restart", false, 0, false, true},
		{"systemd_stop", true, 24 * time.Hour, false, true},
		{"systemd_disable", true, 24 * time.Hour, false, true},
		{"docker_action", true, 24 * time.Hour, false, true},
		{"process_freeze", true, 24 * time.Hour, false, true},
		{"freeze_process", true, 24 * time.Hour, false, true},
		{"kill_process", false, 0, false, true},
		{"patch_package", false, 0, false, true},
		{"clean_cache", false, 0, false, true},
		{"vuln_quarantine", false, 0, false, true},
		{"vuln_restore", false, 0, false, true},
		{"node_repin", false, 0, false, true},
		{"node_unquarantine", false, 0, false, true},
		{"node_set_cloud", false, 0, false, true},
		{"cloud_firewall_lock", true, 24 * time.Hour, false, true},
		{"autonomous_cloud_lock", true, 24 * time.Hour, false, true},
		{"cloud_snap_off", false, 0, false, true},
		{"cloud_snapshot", false, 0, false, true},
		{"cloud_power_off", false, 0, false, true},
		{"cloud_suspend", false, 0, false, true},
		{"autonomy_toggle", false, 0, false, true},
		{"ai_mode_change", false, 0, false, true},
		{"unknown_future_action", false, 0, false, false},
		{"", false, 0, false, false},
	}

	meta := reg.Metadata()
	byName := make(map[string]Descriptor, len(meta))
	for _, d := range meta {
		byName[d.Name] = d
	}

	for _, tc := range cases {
		if got := reg.IsReversible(tc.actionType); got != tc.wantReversible {
			t.Errorf("reg.IsReversible(%q) = %v, want %v", tc.actionType, got, tc.wantReversible)
		}
		if got := IsReversible(tc.actionType); got != tc.wantReversible {
			t.Errorf("IsReversible(%q) = %v, want %v", tc.actionType, got, tc.wantReversible)
		}
		if gotRev, gotKnown := IsReversibleActionType(tc.actionType); gotRev != tc.wantReversible || gotKnown != tc.expectInCatalog {
			t.Errorf("IsReversibleActionType(%q) = (%v, %v), want (%v, %v)", tc.actionType, gotRev, gotKnown, tc.wantReversible, tc.expectInCatalog)
		}
		wantNonRev := tc.expectInCatalog && !tc.wantReversible
		if gotNR := IsNonReversibleActionType(tc.actionType); gotNR != wantNonRev {
			t.Errorf("IsNonReversibleActionType(%q) = %v, want %v", tc.actionType, gotNR, wantNonRev)
		}
		desc, ok := reg.Descriptor(tc.actionType)
		if ok != tc.expectInCatalog {
			t.Errorf("reg.Descriptor(%q) ok = %v, want %v", tc.actionType, ok, tc.expectInCatalog)
		}
		if tc.expectInCatalog {
			if desc.Reversible != tc.wantReversible || desc.DefaultUndoTTL != tc.wantTTL || desc.RequiresDeadman != tc.wantDeadman {
				t.Errorf("descriptor(%q) = %+v, want rev=%v ttl=%v deadman=%v",
					tc.actionType, desc, tc.wantReversible, tc.wantTTL, tc.wantDeadman)
			}
			if _, inMeta := byName[tc.actionType]; !inMeta {
				t.Errorf("Metadata() missing %q", tc.actionType)
			}
		}
	}

	// cloud_firewall_lock snapshot-aware reversibility checks.
	if !reg.IsReversibleSnapshot("cloud_firewall_lock", `{"firewall_id":"fw-1","prev_rules":[]}`) {
		t.Fatal("expected cloud_firewall_lock reversible when snapshot does not flag reversible=false")
	}
	if !IsReversibleSnapshot("cloud_firewall_lock", "") {
		t.Fatal("expected cloud_firewall_lock reversible with empty snapshot")
	}
	if reg.IsReversibleSnapshot("cloud_firewall_lock", `{"reversible":false}`) {
		t.Fatal("expected cloud_firewall_lock non-reversible when snapshot has reversible=false")
	}
	if IsReversibleSnapshot("cloud_firewall_lock", `{"non_reversible":true}`) {
		t.Fatal("expected cloud_firewall_lock non-reversible when snapshot has non_reversible=true")
	}

	// Alias resolution via Get().
	for alias, wantCanon := range map[string]string{
		"firewall_block":        "firewall_action",
		"firewall_close_port":   "firewall_action",
		"systemd_stop":          "systemd_action",
		"systemd_disable":       "systemd_action",
		"freeze_process":        "process_freeze",
		"autonomous_cloud_lock": "cloud_firewall_lock",
	} {
		act, ok := reg.Get(alias)
		if !ok || act == nil {
			t.Fatalf("reg.Get(%q) failed, want canonical %q", alias, wantCanon)
		}
		if act.Name() != wantCanon {
			t.Fatalf("reg.Get(%q).Name() = %q, want %q", alias, act.Name(), wantCanon)
		}
	}

	if got := len(reg.List()); got != len(reg.Names()) || got < 9 {
		t.Fatalf("expected >= 9 default actions, got list=%d names=%v", got, reg.Names())
	}

	// Verify NonReversibleActionTypes contains required irreversible actions and excludes cloud_firewall_lock.
	nrSet := make(map[string]bool)
	for _, n := range NonReversibleActionTypes() {
		nrSet[n] = true
	}
	for _, mustNR := range []string{"patch_package", "clean_cache", "kill_process", "vuln_quarantine", "node_repin", "cloud_snap_off", "autonomy_toggle", "ai_mode_change"} {
		if !nrSet[mustNR] {
			t.Errorf("NonReversibleActionTypes() missing %q", mustNR)
		}
	}
	if nrSet["cloud_firewall_lock"] {
		t.Errorf("cloud_firewall_lock must NOT be in NonReversibleActionTypes()")
	}

	allDescs := AllDescriptors()
	if len(allDescs) != len(meta) || len(allDescs) == 0 {
		t.Fatalf("AllDescriptors() len = %d, want %d", len(allDescs), len(meta))
	}
	for _, d := range allDescs {
		if IsNonReversibleActionType(d.Name) != !d.Reversible {
			t.Errorf("IsNonReversibleActionType(%q) = %v, want %v", d.Name, IsNonReversibleActionType(d.Name), !d.Reversible)
		}
	}
	if IsNonReversibleActionType("custom_undo") {
		t.Errorf("unknown/custom action type must return false from IsNonReversibleActionType")
	}
}

func TestFirewallActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := newMockFirewallExec()
	policyDenied := false
	act := NewFirewallAction(exec, func(actionType, target string, params Params) error {
		if target == "10.0.0.1" {
			policyDenied = true
			return errors.New("anti-lockout")
		}
		return nil
	})

	// Anti-lockout policy check.
	if err := act.Validate(Params{"op": "block_ip", "ip": "10.0.0.1"}); err == nil || !policyDenied {
		t.Fatalf("expected anti-lockout policy denial, got err=%v", err)
	}
	if err := act.Validate(Params{"op": "block_ip", "ip": "not-an-ip"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for bad IP, got %v", err)
	}
	if err := act.Validate(Params{"op": "close_port", "port": 70000}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for invalid port, got %v", err)
	}

	// Full lifecycle: block_ip (IPv4) -> Verify -> Undo -> Verify unblocked.
	params := Params{"op": "block_ip", "ip": "198.51.100.42"}
	if err := act.Validate(params); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	plan, err := act.DryRun(ctx, params)
	if err != nil {
		t.Fatalf("DryRun failed: %v", err)
	}
	if !plan.Reversible || len(plan.BreakingRisks) == 0 || plan.Details["backend"] != "nft" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	snap, err := act.Apply(ctx, params)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !snap.IsReversible() || snap.Target != "198.51.100.42" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if err := act.Verify(ctx, params); err != nil {
		t.Fatalf("Verify after Apply failed: %v", err)
	}
	if err := act.Undo(ctx, snap); err != nil {
		t.Fatalf("Undo failed: %v", err)
	}
	if err := act.Verify(ctx, Params{"op": "unblock_ip", "ip": "198.51.100.42"}); err != nil {
		t.Fatalf("Verify unblocked after Undo failed: %v", err)
	}

	// Preexisting block must NOT be removed on Undo.
	exec.rules["ip:2001:db8:abcd:1::/64"] = true
	v6Params := Params{"op": "block_ip", "ip": "2001:db8:abcd:1::55/64"}
	snapPre, err := act.Apply(ctx, v6Params)
	if err != nil {
		t.Fatalf("Apply IPv6 /64 failed: %v", err)
	}
	if err := act.Undo(ctx, snapPre); err != nil {
		t.Fatalf("Undo preexisting failed: %v", err)
	}
	if !exec.rules["ip:2001:db8:abcd:1::/64"] {
		t.Fatal("Undo must preserve preexisting firewall rule")
	}

	// close_port lifecycle with udp proto.
	portParams := Params{"op": "close_port", "port": 6379, "proto": "udp"}
	portSnap, err := act.Apply(ctx, portParams)
	if err != nil {
		t.Fatalf("close_port Apply failed: %v", err)
	}
	if err := act.Verify(ctx, portParams); err != nil {
		t.Fatalf("close_port Verify failed: %v", err)
	}
	if err := act.Undo(ctx, portSnap); err != nil {
		t.Fatalf("close_port Undo failed: %v", err)
	}
	if exec.rules["port:6379/udp"] {
		t.Fatal("expected port 6379/udp reopened after Undo")
	}
}

func TestCrowdSecActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockCrowdSecExec{decisions: make(map[string]bool)}
	act := NewCrowdSecAction(exec, nil)

	params := Params{"ip": "203.0.113.77", "duration": "2h", "reason": "ssh brute"}
	plan, err := act.DryRun(ctx, params)
	if err != nil || !plan.Reversible {
		t.Fatalf("DryRun = %+v, err=%v", plan, err)
	}
	snap, err := act.Apply(ctx, params)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if err := act.Verify(ctx, params); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if err := act.Undo(ctx, snap); err != nil {
		t.Fatalf("Undo failed: %v", err)
	}
	if exec.decisions["203.0.113.77"] {
		t.Fatal("expected CrowdSec decision deleted after Undo")
	}
}

func TestSystemdActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockSystemdExec{
		active:  map[string]string{"nginx.service": "active"},
		enabled: map[string]string{"nginx.service": "enabled"},
	}
	act := NewSystemdAction(exec, nil)

	if err := act.Validate(Params{"op": "stop", "unit": "../etc/passwd"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for traversal unit, got %v", err)
	}

	// Reversible stop -> Verify inactive -> Undo restores active.
	stopParams := Params{"op": "stop", "unit": "nginx.service"}
	plan, err := act.DryRun(ctx, stopParams)
	if err != nil || !plan.Reversible {
		t.Fatalf("DryRun(stop) = %+v, err=%v", plan, err)
	}
	snap, err := act.Apply(ctx, stopParams)
	if err != nil || !snap.IsReversible() {
		t.Fatalf("Apply(stop) = %+v, err=%v", snap, err)
	}
	if err := act.Verify(ctx, stopParams); err != nil {
		t.Fatalf("Verify(stop) failed: %v", err)
	}
	if err := act.Undo(ctx, snap); err != nil {
		t.Fatalf("Undo(stop) failed: %v", err)
	}
	if exec.active["nginx.service"] != "active" {
		t.Fatalf("expected nginx.service restarted to active, got %q", exec.active["nginx.service"])
	}

	// Irreversible restart -> Plan.Reversible=false, Undo returns ErrNotReversible.
	restartParams := Params{"op": "restart", "unit": "nginx.service"}
	rPlan, err := act.DryRun(ctx, restartParams)
	if err != nil || rPlan.Reversible {
		t.Fatalf("DryRun(restart) = %+v, err=%v (want Reversible=false)", rPlan, err)
	}
	rSnap, err := act.Apply(ctx, restartParams)
	if err != nil || rSnap.IsReversible() {
		t.Fatalf("Apply(restart) = %+v, err=%v (want Reversible=false)", rSnap, err)
	}
	if err := act.Verify(ctx, restartParams); err != nil {
		t.Fatalf("Verify(restart) failed: %v", err)
	}
	if err := act.Undo(ctx, rSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(restart) = %v, want ErrNotReversible", err)
	}
}

func TestDockerActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockDockerExec{
		containers: map[string]DockerContainerMeta{
			"web-app": {ID: "abc123", Name: "/web-app", Image: "nginx:alpine", State: "running"},
		},
	}
	act := NewDockerAction(exec, nil)

	if err := act.Validate(Params{"op": "stop", "container": "--privileged"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for flag container, got %v", err)
	}

	// Pause -> Verify paused -> Undo unpauses to running.
	pauseParams := Params{"op": "pause", "container": "web-app"}
	plan, err := act.DryRun(ctx, pauseParams)
	if err != nil || !plan.Reversible {
		t.Fatalf("DryRun(pause) = %+v, err=%v", plan, err)
	}
	snap, err := act.Apply(ctx, pauseParams)
	if err != nil || !snap.IsReversible() {
		t.Fatalf("Apply(pause) = %+v, err=%v", snap, err)
	}
	if err := act.Verify(ctx, pauseParams); err != nil {
		t.Fatalf("Verify(pause) failed: %v", err)
	}
	if err := act.Undo(ctx, snap); err != nil {
		t.Fatalf("Undo(pause) failed: %v", err)
	}
	if exec.containers["web-app"].State != "running" {
		t.Fatalf("expected web-app running after Undo, got %q", exec.containers["web-app"].State)
	}

	// Restart is non-reversible.
	rSnap, err := act.Apply(ctx, Params{"op": "restart", "container": "web-app"})
	if err != nil || rSnap.IsReversible() {
		t.Fatalf("Apply(restart) = %+v, err=%v", rSnap, err)
	}
	if err := act.Undo(ctx, rSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(restart) = %v, want ErrNotReversible", err)
	}
}

func TestProcessFreezeAndKillLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockProcessExec{
		startTimes: map[int]uint64{4242: 987654321, 5150: 11223344},
		states:     map[int]string{4242: "S", 5150: "R"},
	}

	// ProcessFreezeAction: Validate -> DryRun -> Apply -> Verify -> Undo.
	freeze := NewProcessFreezeAction(exec, nil)
	if err := freeze.Validate(Params{"pid": 1}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams for pid=1, got %v", err)
	}
	fParams := Params{"pid": 4242, "op": "freeze"}
	fPlan, err := freeze.DryRun(ctx, fParams)
	if err != nil || !fPlan.Reversible {
		t.Fatalf("DryRun(freeze) = %+v, err=%v", fPlan, err)
	}
	fSnap, err := freeze.Apply(ctx, fParams)
	if err != nil || !fSnap.IsReversible() {
		t.Fatalf("Apply(freeze) = %+v, err=%v", fSnap, err)
	}
	if err := freeze.Verify(ctx, fParams); err != nil {
		t.Fatalf("Verify(freeze) failed: %v", err)
	}
	if err := freeze.Undo(ctx, fSnap); err != nil {
		t.Fatalf("Undo(freeze) failed: %v", err)
	}
	if exec.states[4242] != "S" {
		t.Fatalf("expected pid 4242 resumed to S, got %q", exec.states[4242])
	}

	// Missing starttime in freeze snapshot must fail closed on Undo.
	badSnap := Snapshot{
		ActionType: "process_freeze",
		Target:     "4242",
		Reversible: true,
		Data:       map[string]any{"pid": 4242, "op": "freeze"},
	}
	if err := freeze.Undo(ctx, badSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo without starttime = %v, want ErrNotReversible", err)
	}

	// KillProcessAction: Validate -> DryRun -> Apply -> Verify -> Undo(ErrNotReversible).
	kill := NewKillProcessAction(exec, nil)
	kParams := Params{"pid": 5150, "force": true}
	kPlan, err := kill.DryRun(ctx, kParams)
	if err != nil || kPlan.Reversible {
		t.Fatalf("DryRun(kill) = %+v, err=%v", kPlan, err)
	}
	kSnap, err := kill.Apply(ctx, kParams)
	if err != nil || kSnap.IsReversible() {
		t.Fatalf("Apply(kill) = %+v, err=%v", kSnap, err)
	}
	if err := kill.Verify(ctx, kParams); err != nil {
		t.Fatalf("Verify(kill) failed: %v", err)
	}
	if err := kill.Undo(ctx, kSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(kill) = %v, want ErrNotReversible", err)
	}
}

func TestPackagePatchActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockPackagePatchExec{
		versions: map[string]string{"openssl": "3.0.11-1"},
		sim: PackagePatchSim{
			PackageManager:   "apt-get",
			CurrentVersion:   "3.0.11-1",
			CandidateVersion: "3.0.13-1",
			UpgradedPackages: []string{"openssl", "libssl3"},
			AffectedServices: []string{"nginx.service"},
		},
	}
	act := NewPackagePatchAction(exec, nil)

	// Bare "linux" and "kernel" are rejected unconditionally even without IsKernelPkgFn.
	for _, bare := range []string{"linux", "kernel"} {
		if err := act.Validate(Params{"package": bare}); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("expected unconditional rejection for %q, got %v", bare, err)
		}
	}

	// Custom kernel checker hook blocks kernel flavor packages without duplicating lists in actions.
	act.SetKernelChecker(func(pkg string) bool {
		return strings.HasPrefix(pkg, "linux-image") || strings.HasPrefix(pkg, "pve-kernel-")
	})
	if err := act.Validate(Params{"package": "linux-image-6.8.0-generic"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected kernel package rejected via IsKernelPkgFn, got %v", err)
	}
	if err := act.Validate(Params{"package": "-o=evil"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected flag injection rejected, got %v", err)
	}

	chained := NewPackagePatchAction(exec, nil).WithKernelChecker(func(pkg string) bool {
		return pkg == "pve-kernel-6.8"
	})
	if err := chained.Validate(Params{"package": "pve-kernel-6.8"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected WithKernelChecker rejection, got %v", err)
	}

	params := Params{"package": "openssl", "target_version": "3.0.13-1"}
	plan, err := act.DryRun(ctx, params)
	if err != nil || plan.Reversible || len(plan.BreakingRisks) == 0 {
		t.Fatalf("DryRun(patch_package) = %+v, err=%v", plan, err)
	}
	snap, err := act.Apply(ctx, params)
	if err != nil || snap.IsReversible() {
		t.Fatalf("Apply(patch_package) = %+v, err=%v", snap, err)
	}
	if err := act.Verify(ctx, params); err != nil {
		t.Fatalf("Verify(patch_package) failed: %v", err)
	}
	if err := act.Undo(ctx, snap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(patch_package) = %v, want ErrNotReversible", err)
	}
}

func TestCacheCleanActionLifecycle(t *testing.T) {
	ctx := context.Background()
	exec := &mockCacheCleanExec{
		estimate: 512 << 20,
		free:     1 << 30,
		reclaim:  512 << 20,
	}
	// Unconfigured CacheCleanAction MUST fail closed on pkg_cache_clean.
	unconfigured := NewCacheCleanAction(exec, nil)
	if err := unconfigured.Validate(Params{"op": "pkg_cache_clean", "target": "/home/deploy/.cache/pip"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("unconfigured pkg_cache_clean = %v, want ErrInvalidParams (fail-closed)", err)
	}
	// Non-pkg_cache_clean built-in allowlisted ops remain valid on unconfigured action.
	if err := unconfigured.Validate(Params{"op": "journal_vacuum"}); err != nil {
		t.Fatalf("unconfigured journal_vacuum unexpected error: %v", err)
	}

	// Test validator injected via WithCacheTargetValidator / SetCacheTargetValidator.
	allowedTargets := map[string]bool{
		"/root/.npm/_cacache":           true,
		"/home/deploy/.npm/_cacache":    true,
		"/root/go/pkg/mod/cache":        true,
		"/home/deploy/go/pkg/mod/cache": true,
		"/home/deploy/.cache/pip":       true,
	}
	testValidator := func(raw string) (string, bool) {
		if allowedTargets[raw] {
			return raw, true
		}
		return "", false
	}
	act := NewCacheCleanAction(exec, nil).WithCacheTargetValidator(testValidator)

	// Reject disallowed targets and traversal.
	for _, bad := range []Params{
		{"op": "pkg_cache_clean", "target": "/var/lib/postgresql"},
		{"op": "pkg_cache_clean", "target": "/root/.cache/../.ssh"},
		{"op": "pkg_cache_clean", "target": "/root/.cache//pip"},
		{"op": "tmp_stale_clean", "target": "/etc"},
		{"op": "rm_rf", "target": "/"},
	} {
		if err := act.Validate(bad); !errors.Is(err, ErrInvalidParams) {
			t.Fatalf("Validate(%+v) = %v, want ErrInvalidParams", bad, err)
		}
	}

	// Accept aligned npm/go module cache targets via validator callback.
	for _, good := range []string{
		"/root/.npm/_cacache",
		"/home/deploy/.npm/_cacache",
		"/root/go/pkg/mod/cache",
		"/home/deploy/go/pkg/mod/cache",
	} {
		if err := act.Validate(Params{"op": "pkg_cache_clean", "target": good}); err != nil {
			t.Fatalf("Validate(pkg_cache_clean, %q) failed: %v", good, err)
		}
	}

	// SetCacheTargetValidator also wires the callback; policyCheck-only also allowed when policyCheck validates.
	policyChecked := false
	policyOnly := NewCacheCleanAction(exec, func(actionType, target string, params Params) error {
		policyChecked = true
		if target != "/home/deploy/.cache/pip" {
			return ErrInvalidParams
		}
		return nil
	})
	if err := policyOnly.Validate(Params{"op": "pkg_cache_clean", "target": "/home/deploy/.cache/pip"}); err != nil || !policyChecked {
		t.Fatalf("policyCheck-only Validate failed: err=%v checked=%v", err, policyChecked)
	}
	policyOnly.SetCacheTargetValidator(testValidator)
	if err := policyOnly.Validate(Params{"op": "pkg_cache_clean", "target": "/var/lib/postgresql"}); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("SetCacheTargetValidator failed to reject disallowed target: %v", err)
	}

	params := Params{"op": "pkg_cache_clean", "target": "/home/deploy/.cache/pip", "min_free_bytes": int(1 << 30)}
	plan, err := act.DryRun(ctx, params)
	if err != nil || plan.Reversible {
		t.Fatalf("DryRun(clean_cache) = %+v, err=%v", plan, err)
	}
	snap, err := act.Apply(ctx, params)
	if err != nil || snap.IsReversible() {
		t.Fatalf("Apply(clean_cache) = %+v, err=%v", snap, err)
	}
	if err := act.Verify(ctx, params); err != nil {
		t.Fatalf("Verify(clean_cache) failed: %v", err)
	}
	if err := act.Undo(ctx, snap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(clean_cache) = %v, want ErrNotReversible", err)
	}
}

func TestCloudLockActionReversibleAndNonReversibleProviders(t *testing.T) {
	ctx := context.Background()

	// 1. Reversible provider (e.g. Hetzner with saved rule snapshot).
	revExec := &mockCloudLockExec{
		provider:       "hetzner",
		supportsUnlock: true,
		locked:         make(map[string]bool),
		lockSnapshot:   `{"firewall_id":"42","previous_rules":[{"direction":"in","port":"22"}]}`,
	}
	revAct := NewCloudLockAction(revExec, nil)
	params := Params{"node_id": "edge-1", "instance_id": "998877"}

	plan, err := revAct.DryRun(ctx, params)
	if err != nil || !plan.Reversible {
		t.Fatalf("DryRun(reversible cloud lock) = %+v, err=%v", plan, err)
	}
	snap, err := revAct.Apply(ctx, params)
	if err != nil {
		t.Fatalf("Apply(reversible cloud lock) failed: %v", err)
	}
	if !snap.IsReversible() || !IsReversibleSnapshot("cloud_firewall_lock", snap.RawJSON) {
		t.Fatalf("expected reversible snapshot, got %+v", snap)
	}
	if err := revAct.Verify(ctx, params); err != nil {
		t.Fatalf("Verify(cloud lock) failed: %v", err)
	}
	if err := revAct.Undo(ctx, snap); err != nil {
		t.Fatalf("Undo(cloud lock) failed: %v", err)
	}
	if revExec.locked["998877"] || len(revExec.unlockCalls) != 1 {
		t.Fatalf("expected instance unlocked once, locked=%v calls=%v", revExec.locked, revExec.unlockCalls)
	}

	// 2. Non-reversible provider (e.g. generic webhook without unlock).
	nrExec := &mockCloudLockExec{
		provider:       "webhook",
		supportsUnlock: false,
		locked:         make(map[string]bool),
	}
	nrAct := NewCloudLockAction(nrExec, nil)
	nrPlan, err := nrAct.DryRun(ctx, params)
	if err != nil || nrPlan.Reversible {
		t.Fatalf("DryRun(non-reversible cloud lock) = %+v, err=%v", nrPlan, err)
	}
	nrSnap, err := nrAct.Apply(ctx, params)
	if err != nil {
		t.Fatalf("Apply(non-reversible cloud lock) failed: %v", err)
	}
	if nrSnap.IsReversible() {
		t.Fatalf("expected Snapshot.IsReversible()=false, got %+v", nrSnap)
	}
	if IsReversibleSnapshot("cloud_firewall_lock", nrSnap.RawJSON) {
		t.Fatalf("expected IsReversibleSnapshot=false for %s", nrSnap.RawJSON)
	}
	if err := nrAct.Undo(ctx, nrSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(non-reversible cloud lock) = %v, want ErrNotReversible", err)
	}

	// 3. Provider supports unlock in general, but specific lock snapshot flags non_reversible=true.
	overrideExec := &mockCloudLockExec{
		provider:       "hetzner",
		supportsUnlock: true,
		locked:         make(map[string]bool),
		lockSnapshot:   `{"non_reversible":true,"reason":"shared firewall policy"}`,
	}
	overrideAct := NewCloudLockAction(overrideExec, nil)
	ovSnap, err := overrideAct.Apply(ctx, params)
	if err != nil {
		t.Fatalf("Apply(snapshot non_reversible override) failed: %v", err)
	}
	if ovSnap.IsReversible() || IsReversibleSnapshot("cloud_firewall_lock", ovSnap.RawJSON) {
		t.Fatalf("expected snapshot non_reversible flag to disable reversibility, got %+v", ovSnap)
	}
	if err := overrideAct.Undo(ctx, ovSnap); !errors.Is(err, ErrNotReversible) {
		t.Fatalf("Undo(snapshot non_reversible override) = %v, want ErrNotReversible", err)
	}
}

func TestRegistryConcurrentAccessAndCustomAction(t *testing.T) {
	reg := NewRegistry()
	if len(reg.Names()) != 0 {
		t.Fatalf("expected empty registered actions on NewRegistry(), got %v", reg.Names())
	}

	fw := NewFirewallAction(newMockFirewallExec(), nil)
	if err := reg.Register(fw); err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if err := reg.RegisterAlias("custom_fw_alias", "firewall_action"); err != nil {
		t.Fatalf("RegisterAlias failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if _, ok := reg.Get("custom_fw_alias"); !ok {
					t.Errorf("expected custom_fw_alias lookup to succeed")
				}
				if !reg.IsReversible("custom_fw_alias") {
					t.Errorf("expected custom_fw_alias reversible")
				}
				_ = reg.Metadata()
				_ = reg.List()
				_ = reg.Names()
			}
		}()
	}
	wg.Wait()

	// Params helpers sanity checks.
	p := Params{"s": "  hi ", "i": float64(42), "b": "true"}
	if got := p.String("s"); got != "hi" {
		t.Fatalf("Params.String = %q, want hi", got)
	}
	if got, ok := p.Int("i"); !ok || got != 42 {
		t.Fatalf("Params.Int = (%d,%v), want (42,true)", got, ok)
	}
	if got, ok := p.Bool("b"); !ok || !got {
		t.Fatalf("Params.Bool = (%v,%v), want (true,true)", got, ok)
	}
	if !strings.Contains(fw.Name(), "firewall") {
		t.Fatalf("unexpected fw name %q", fw.Name())
	}
}
