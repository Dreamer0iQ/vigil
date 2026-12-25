package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vigil/internal/collector"
	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func TestReadOnlyToolsWithFreshCollect(t *testing.T) {
	ctx := context.Background()
	var nilCtx context.Context
	if IsFreshCollect(ctx) || IsFreshCollect(nilCtx) {
		t.Fatal("expected IsFreshCollect false for plain/nil context")
	}
	freshCtx := WithFreshCollect(ctx)
	if !IsFreshCollect(freshCtx) {
		t.Fatal("expected IsFreshCollect true after WithFreshCollect")
	}

	// 1. get_survival: verify cached Latest() vs live Collect(ctx) under WithFreshCollect.
	procDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(procDir, "stat"), []byte("cpu  100 0 100 800 0 0 0 0 0 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal:       1000000 kB\nMemAvailable:    500000 kB\n"), 0o644)

	t1 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(45 * time.Second)
	curNow := t1
	var nowMu sync.Mutex

	surv := collector.NewSurvivalCollector("node-1", 10*time.Second, nil)
	surv.SetProcRoot(procDir)
	surv.SetNowFunc(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	})

	// 2. list_ports: open a real ephemeral TCP listener on loopback, warm cache, close it,
	//    verify plain list_ports returns stale port while WithFreshCollect drops it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral tcp: %v", err)
	}
	ephPort := ln.Addr().(*net.TCPAddr).Port
	exp := collector.NewExposureCollector("node-1", 30*time.Second)
	exp.SetActiveScan(false)

	// 3. list_services: fake systemctl script reading dynamic state file on PATH.
	binDir := t.TempDir()
	stateFile := filepath.Join(binDir, "svc_state.txt")
	if err := os.WriteFile(stateFile, []byte("demo-app.service loaded active running Demo App\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	systemctlPath := filepath.Join(binDir, "systemctl")
	script := fmt.Sprintf("#!/bin/sh\nwhile IFS= read -r line; do printf '%%s\\n' \"$line\"; done < %q\n", stateFile)
	if err := os.WriteFile(systemctlPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	svcs := collector.NewServicesCollector("node-1", 30*time.Second)

	reg := NewRegistry(Deps{
		NodeID:   "node-1",
		Survival: surv,
		Exposure: exp,
		Services: svcs,
	})

	// Warm caches via initial plain calls.
	r1 := reg.Execute(ctx, core.ToolCall{ID: "s1", Name: "get_survival"}, false)
	if r1.IsError {
		t.Fatalf("initial get_survival failed: %+v", r1)
	}
	var m1 core.SurvivalMetrics
	if err := json.Unmarshal([]byte(r1.Content), &m1); err != nil {
		t.Fatalf("unmarshal m1: %v", err)
	}
	if !m1.Timestamp.Equal(t1) {
		t.Fatalf("initial survival timestamp = %v, want %v", m1.Timestamp, t1)
	}

	p1 := reg.Execute(ctx, core.ToolCall{ID: "p1", Name: "list_ports"}, false)
	if p1.IsError {
		t.Fatalf("initial list_ports failed: %+v", p1)
	}
	hasPort := func(jsonStr string, port int) bool {
		var ports []core.PortExposure
		if err := json.Unmarshal([]byte(jsonStr), &ports); err != nil {
			t.Fatalf("unmarshal ports: %v", err)
		}
		for _, p := range ports {
			if p.Port == port {
				return true
			}
		}
		return false
	}
	if !hasPort(p1.Content, ephPort) {
		t.Fatalf("expected initial list_ports to include listener port %d, got %s", ephPort, p1.Content)
	}

	sv1 := reg.Execute(ctx, core.ToolCall{ID: "v1", Name: "list_services"}, false)
	if sv1.IsError || !strings.Contains(sv1.Content, `"state": "active"`) && !strings.Contains(sv1.Content, `"state":"active"`) {
		t.Fatalf("expected initial list_services active, got %+v", sv1)
	}

	// Mutate underlying host state AFTER caches are warm.
	nowMu.Lock()
	curNow = t2
	nowMu.Unlock()
	_ = ln.Close()
	if err := os.WriteFile(stateFile, []byte("demo-app.service loaded inactive dead Demo App\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plain calls MUST still return cached state (preserving normal poll throttling).
	rCached := reg.Execute(ctx, core.ToolCall{ID: "s2", Name: "get_survival"}, false)
	var mCached core.SurvivalMetrics
	_ = json.Unmarshal([]byte(rCached.Content), &mCached)
	if !mCached.Timestamp.Equal(t1) {
		t.Fatalf("expected cached get_survival timestamp %v, got %v", t1, mCached.Timestamp)
	}
	pCached := reg.Execute(ctx, core.ToolCall{ID: "p2", Name: "list_ports"}, false)
	if !hasPort(pCached.Content, ephPort) {
		t.Fatalf("expected cached list_ports to still return port %d", ephPort)
	}
	svCached := reg.Execute(ctx, core.ToolCall{ID: "v2", Name: "list_services"}, false)
	if !strings.Contains(svCached.Content, `"state": "active"`) && !strings.Contains(svCached.Content, `"state":"active"`) {
		t.Fatalf("expected cached list_services active, got %s", svCached.Content)
	}

	// Calls with WithFreshCollect(ctx) MUST perform live Collect(ctx) and observe new state immediately!
	rFresh := reg.Execute(freshCtx, core.ToolCall{ID: "s3", Name: "get_survival"}, false)
	if rFresh.IsError {
		t.Fatalf("fresh get_survival failed: %+v", rFresh)
	}
	var mFresh core.SurvivalMetrics
	if err := json.Unmarshal([]byte(rFresh.Content), &mFresh); err != nil {
		t.Fatalf("unmarshal mFresh: %v", err)
	}
	if !mFresh.Timestamp.Equal(t2) {
		t.Fatalf("fresh get_survival returned stale timestamp %v, want %v", mFresh.Timestamp, t2)
	}

	pFresh := reg.Execute(freshCtx, core.ToolCall{ID: "p3", Name: "list_ports"}, false)
	if pFresh.IsError {
		t.Fatalf("fresh list_ports failed: %+v", pFresh)
	}
	if hasPort(pFresh.Content, ephPort) {
		t.Fatalf("fresh list_ports still reported closed port %d: %s", ephPort, pFresh.Content)
	}

	svFreshDefault := reg.Execute(freshCtx, core.ToolCall{ID: "v3a", Name: "list_services"}, false)
	if svFreshDefault.IsError || !strings.Contains(svFreshDefault.Content, `"inactive_systemd_count":1`) {
		t.Fatalf("fresh default list_services did not reflect live inactive count: %+v", svFreshDefault)
	}
	svFresh := reg.Execute(freshCtx, core.ToolCall{ID: "v3", Name: "list_services", Arguments: `{"include_inactive":true}`}, false)
	if svFresh.IsError || (!strings.Contains(svFresh.Content, `"state": "inactive"`) && !strings.Contains(svFresh.Content, `"state":"inactive"`)) {
		t.Fatalf("fresh list_services(include_inactive=true) did not reflect live inactive state: %+v", svFresh)
	}
}

func TestFirewallClosePortProtoAndNFTablesForwardChain(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	defer func() {
		lookPathFn = origLook
		runCmdFn = origRun
	}()

	type cmdCall struct {
		name string
		args string
	}
	var calls []cmdCall
	avail := map[string]bool{}
	ufwStatusOut := "Status: active\n"
	hasDockerUser := true
	iptRules := map[string]bool{}
	nftElems := map[string]bool{}

	lookPathFn = func(file string) (string, error) {
		if avail[file] {
			return "/usr/sbin/" + file, nil
		}
		return "", fmt.Errorf("not found: %s", file)
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		calls = append(calls, cmdCall{name: name, args: joined})
		if name == "ufw" && joined == "status" {
			return []byte(ufwStatusOut), nil
		}
		if name == "iptables" || name == "ip6tables" {
			eff := stripIPTablesWaitArgs(t, name, args)
			effJoined := strings.Join(eff, " ")
			if effJoined == "-L DOCKER-USER -n" {
				if !hasDockerUser {
					return nil, fmt.Errorf("no chain")
				}
				return []byte("Chain DOCKER-USER"), nil
			}
			if len(eff) >= 2 {
				ruleKey := name + ":" + strings.Join(eff[1:], " ")
				if eff[0] == "-I" && len(eff) >= 3 && eff[1] == "DOCKER-USER" && eff[2] == "1" {
					ruleKey = name + ":DOCKER-USER " + strings.Join(eff[3:], " ")
				}
				switch eff[0] {
				case "-C":
					if iptRules[ruleKey] {
						return []byte(""), nil
					}
					return nil, fmt.Errorf("rule not present")
				case "-I":
					iptRules[ruleKey] = true
					return []byte("ok"), nil
				case "-D":
					if !iptRules[ruleKey] {
						return nil, fmt.Errorf("rule not present")
					}
					delete(iptRules, ruleKey)
					return []byte("ok"), nil
				}
			}
		}
		if name == "nft" {
			if strings.HasPrefix(joined, "list chain inet vigil ") {
				return []byte(""), nil
			}
			if len(args) >= 6 && args[1] == "element" {
				elemKey := args[4] + ":" + args[5]
				switch args[0] {
				case "get":
					if nftElems[elemKey] {
						return []byte("ok"), nil
					}
					return nil, fmt.Errorf("not found")
				case "add":
					nftElems[elemKey] = true
					return []byte("ok"), nil
				case "delete":
					delete(nftElems, elemKey)
					return []byte("ok"), nil
				}
			}
		}
		return []byte("ok"), nil
	}
	hasCall := func(name, substr string) bool {
		for _, c := range calls {
			if c.name == name && strings.Contains(c.args, substr) {
				return true
			}
		}
		return false
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := NewRegistry(Deps{NodeID: "node-fw", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	extractActionID := func(res core.ToolResult) string {
		if res.IsError {
			t.Fatalf("tool call %s failed: %+v", res.CallID, res)
		}
		var out struct {
			ActionID string `json:"action_id"`
		}
		if err := json.Unmarshal([]byte(res.Content), &out); err != nil {
			t.Fatalf("unmarshal %s: %v", res.CallID, err)
		}
		return out.ActionID
	}

	// 1. Invalid proto must be rejected.
	bad := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-bad-proto",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":5353,"proto":"icmp"}`,
	}, true)
	if !bad.IsError {
		t.Fatalf("expected invalid proto icmp to fail, got %+v", bad)
	}

	// 2. UFW UDP + both + DNAT-scoped DOCKER-USER + undo.
	avail = map[string]bool{"ufw": true, "iptables": true, "ip6tables": true}
	calls = nil
	actUDP := extractActionID(reg.Execute(ctx, core.ToolCall{
		ID:        "ufw-udp",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":5353,"proto":"udp"}`,
	}, true))
	if !hasCall("ufw", "insert 1 deny 5353/udp") ||
		!hasCall("iptables", "-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p udp --dport 5353 -j DROP") ||
		!hasCall("ip6tables", "-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p udp --dport 5353 -j DROP") {
		t.Fatalf("expected ufw 5353/udp + DNAT DOCKER-USER udp rules, got %+v", calls)
	}
	calls = nil
	if _, err := j.UndoAction(ctx, actUDP); err != nil {
		t.Fatalf("undo ufw udp: %v", err)
	}
	if !hasCall("ufw", "delete deny 5353/udp") || !hasCall("iptables", "-D DOCKER-USER -m conntrack --ctstate DNAT -p udp --dport 5353 -j DROP") {
		t.Fatalf("expected ufw 5353/udp + DNAT DOCKER-USER delete on undo, got %+v", calls)
	}

	calls = nil
	actBoth := extractActionID(reg.Execute(ctx, core.ToolCall{
		ID:        "ufw-both",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":5300,"proto":"both"}`,
	}, true))
	if !hasCall("ufw", "insert 1 deny 5300") ||
		!hasCall("iptables", "-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p tcp --dport 5300 -j DROP") ||
		!hasCall("iptables", "-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p udp --dport 5300 -j DROP") {
		t.Fatalf("expected ufw 5300 (both) + DNAT DOCKER-USER tcp+udp rules, got %+v", calls)
	}
	calls = nil
	if _, err := j.UndoAction(ctx, actBoth); err != nil {
		t.Fatalf("undo ufw both: %v", err)
	}
	if !hasCall("ufw", "delete deny 5300") ||
		!hasCall("iptables", "-D DOCKER-USER -m conntrack --ctstate DNAT -p tcp --dport 5300 -j DROP") ||
		!hasCall("iptables", "-D DOCKER-USER -m conntrack --ctstate DNAT -p udp --dport 5300 -j DROP") {
		t.Fatalf("expected ufw + DNAT DOCKER-USER tcp+udp delete on undo, got %+v", calls)
	}

	// 3. nftables: lo-exempt input + DNAT-scoped vigil_forward + UDP & both sets + undo.
	avail = map[string]bool{"nft": true, "iptables": true, "ip6tables": true}
	calls = nil
	actNFTBoth := extractActionID(reg.Execute(ctx, core.ToolCall{
		ID:        "nft-both",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":9091,"proto":"both"}`,
	}, true))
	for _, want := range []string{
		"add chain inet vigil input { type filter hook input priority 0; policy accept; }",
		"add chain inet vigil vigil_forward { type filter hook forward priority 0; policy accept; }",
		`add rule inet vigil input iifname != "lo" tcp dport @blocked_ports drop`,
		`add rule inet vigil vigil_forward ct status dnat tcp dport @blocked_ports drop`,
		"add element inet vigil blocked_ports { 9091 }",
		`add rule inet vigil input iifname != "lo" udp dport @blocked_udp_ports drop`,
		`add rule inet vigil vigil_forward ct status dnat udp dport @blocked_udp_ports drop`,
		"add element inet vigil blocked_udp_ports { 9091 }",
	} {
		if !hasCall("nft", want) {
			t.Fatalf("missing expected nft call %q in %+v", want, calls)
		}
	}
	calls = nil
	if _, err := j.UndoAction(ctx, actNFTBoth); err != nil {
		t.Fatalf("undo nft both: %v", err)
	}
	if !hasCall("nft", "delete element inet vigil blocked_ports { 9091 }") ||
		!hasCall("nft", "delete element inet vigil blocked_udp_ports { 9091 }") {
		t.Fatalf("expected both tcp and udp nft elements deleted on undo, got %+v", calls)
	}

	// Verify nftables block_ip also enforces vigil_forward for routed/Docker traffic.
	calls = nil
	if _, err := applyFirewallProto(ctx, "block_ip", "203.0.113.77", 0, ""); err != nil {
		t.Fatalf("nft block_ip: %v", err)
	}
	if !hasCall("nft", "add rule inet vigil vigil_forward ip saddr @blocked_v4 drop") {
		t.Fatalf("expected nft vigil_forward drop rule for blocked_v4, got %+v", calls)
	}

	// 4. iptables / ip6tables (no ufw/nft) with proto="both", lo-exempt INPUT, and DNAT DOCKER-USER.
	avail = map[string]bool{"iptables": true, "ip6tables": true}
	calls = nil
	actIPTBoth := extractActionID(reg.Execute(ctx, core.ToolCall{
		ID:        "ipt-both",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":11211,"proto":"both"}`,
	}, true))
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, pr := range []string{"tcp", "udp"} {
			if !hasCall(bin, fmt.Sprintf("-I INPUT ! -i lo -p %s --dport 11211 -j DROP", pr)) {
				t.Fatalf("missing %s lo-exempt INPUT %s rule in %+v", bin, pr, calls)
			}
			if !hasCall(bin, fmt.Sprintf("-I DOCKER-USER 1 -m conntrack --ctstate DNAT -p %s --dport 11211 -j DROP", pr)) {
				t.Fatalf("missing %s DNAT DOCKER-USER %s rule in %+v", bin, pr, calls)
			}
		}
	}
	calls = nil
	if _, err := j.UndoAction(ctx, actIPTBoth); err != nil {
		t.Fatalf("undo iptables both: %v", err)
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		for _, pr := range []string{"tcp", "udp"} {
			if !hasCall(bin, fmt.Sprintf("-D INPUT ! -i lo -p %s --dport 11211 -j DROP", pr)) {
				t.Fatalf("missing %s lo-exempt INPUT %s delete on undo in %+v", bin, pr, calls)
			}
			if !hasCall(bin, fmt.Sprintf("-D DOCKER-USER -m conntrack --ctstate DNAT -p %s --dport 11211 -j DROP", pr)) {
				t.Fatalf("missing %s DNAT DOCKER-USER %s delete on undo in %+v", bin, pr, calls)
			}
		}
	}
}
