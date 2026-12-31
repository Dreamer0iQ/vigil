package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/execsafe"
	"vigil/internal/policy"
	"vigil/internal/store"
)

func TestAdversarialJSONKeyCasingAndDuplicateKeyBypass(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origKill := killFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		killFn = origKill
	})

	executed := 0
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		executed++
		return []byte("ok"), nil
	}
	killFn = func(_ int, _ syscall.Signal) error {
		executed++
		return nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := newTestRegistry(Deps{
		NodeID:  "node-sec",
		DataDir: tmp,
		Guard:   policy.NewGuard(config.DefaultConfig()),
		Journal: j,
	})

	bypasses := []struct {
		name string
		tool string
		args string
	}{
		{"uppercase_firewall_ip", "firewall_action", `{"op":"block_ip","IP":"127.0.0.1"}`},
		{"uppercase_systemd_op_unit", "systemd_action", `{"OP":"stop","UNIT":"sshd.service"}`},
		{"dup_lowercase_firewall_ip", "firewall_action", `{"op":"block_ip","ip":"203.0.113.5","ip":"127.0.0.1"}`},
		{"dup_mixed_case_unit", "systemd_action", `{"op":"stop","unit":"nginx.service","UNIT":"sshd.service"}`},
		{"uppercase_close_port", "firewall_action", `{"op":"close_port","PORT":22}`},
		{"uppercase_docker_container", "docker_action", `{"op":"stop","CONTAINER":"vigil"}`},
		{"uppercase_crowdsec_ip", "crowdsec_ban", `{"IP":"127.0.0.1"}`},
		{"uppercase_kill_pid", "kill_process", `{"PID":1}`},
		{"uppercase_patch_pkg", "patch_package", `{"PACKAGE":"openssh-server-"}`},
		{"unicode_fold_key", "firewall_action", "{\"op\":\"block_ip\",\"ip\":\"203.0.113.5\",\"\u017ftate\":\"x\"}"},
	}

	for _, tc := range bypasses {
		t.Run("registry_"+tc.name, func(t *testing.T) {
			executed = 0
			res := reg.Execute(ctx, core.ToolCall{ID: tc.name, Name: tc.tool, Arguments: tc.args}, true)
			if !res.IsError {
				t.Fatalf("%s(%s) unexpectedly succeeded: %+v", tc.tool, tc.args, res)
			}
			if executed != 0 {
				t.Fatalf("%s(%s) executed %d OS commands despite bypass rejection", tc.tool, tc.args, executed)
			}
		})
	}

	// Defense-in-depth: direct tool.Execute() (bypassing Registry.Execute) MUST ALSO reject uppercase/dup keys and PolicyGuard violations!
	fwTool, _ := reg.Get("firewall_action")
	if _, err := fwTool.Execute(ctx, json.RawMessage(`{"op":"block_ip","IP":"127.0.0.1"}`)); err == nil {
		t.Fatal("direct firewall_action.Execute allowed uppercase IP bypass")
	}
	if _, err := fwTool.Execute(ctx, json.RawMessage(`{"op":"block_ip","ip":"127.0.0.1"}`)); err == nil {
		t.Fatal("direct firewall_action.Execute allowed loopback block_ip bypass")
	}
	syTool, _ := reg.Get("systemd_action")
	if _, err := syTool.Execute(ctx, json.RawMessage(`{"op":"stop","unit":"sshd.service"}`)); err == nil {
		t.Fatal("direct systemd_action.Execute allowed stopping sshd.service")
	}
	if _, err := syTool.Execute(ctx, json.RawMessage(`{"op":"start","unit":"emergency.target"}`)); err == nil {
		t.Fatal("direct systemd_action.Execute allowed emergency.target")
	}
}

func TestAdversarialDockerHexIDBypassAndPriorStateRollback(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	origSelfCID := selfContainerIDFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		selfContainerIDFn = origSelfCID
	})

	const (
		selfCID    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		vigilPGCID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		runningCID = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		exitedCID  = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	)
	selfContainerIDFn = func() string { return selfCID }
	lookPathFn = func(file string) (string, error) { return "/usr/bin/" + file, nil }

	var dockerMutations []string
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "docker" && len(args) >= 4 && args[0] == "inspect" {
			target := args[len(args)-1]
			switch target {
			case vigilPGCID[:12], vigilPGCID:
				return []byte("/vigil-postgres|postgres:16|" + vigilPGCID + "|running\n"), nil
			case runningCID[:12], "already-up":
				return []byte("/already-up|nginx:1.25|" + runningCID + "|running\n"), nil
			case exitedCID[:12], "already-down":
				return []byte("/already-down|nginx:1.25|" + exitedCID + "|exited\n"), nil
			default:
				return nil, fmt.Errorf("No such object: %s", target)
			}
		}
		if name == "docker" {
			dockerMutations = append(dockerMutations, strings.Join(args, " "))
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSelfCgroupFunc(func() string { return selfCID })
	guard.SetDockerInspectFunc(func(_ context.Context, target string) (string, string, string, error) {
		switch target {
		case vigilPGCID[:12], vigilPGCID:
			return "/vigil-postgres", "postgres:16", vigilPGCID, nil
		case runningCID[:12], "already-up":
			return "/already-up", "nginx:1.25", runningCID, nil
		case exitedCID[:12], "already-down":
			return "/already-down", "nginx:1.25", exitedCID, nil
		default:
			return "", "", "", fmt.Errorf("No such object")
		}
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// 1. Hex ID for vigil-postgres, self container ID, and unknown hex ID MUST be denied with zero docker mutations.
	for _, bad := range []string{vigilPGCID[:12], selfCID[:12], "deadbeefcafe"} {
		dockerMutations = nil
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "dk-deny",
			Name:      "docker_action",
			Arguments: fmt.Sprintf(`{"op":"stop","container":%q}`, bad),
		}, true)
		if !res.IsError {
			t.Fatalf("expected docker_action stop %q denied, got %+v", bad, res)
		}
		if len(dockerMutations) != 0 {
			t.Fatalf("expected 0 docker mutations for %q, got %v", bad, dockerMutations)
		}
	}

	// 2. start on an ALREADY-running container: UndoAction MUST NOT stop it!
	dockerMutations = nil
	resStart := reg.Execute(ctx, core.ToolCall{
		ID:        "dk-start-up",
		Name:      "docker_action",
		Arguments: `{"op":"start","container":"already-up"}`,
	}, true)
	if resStart.IsError {
		t.Fatalf("docker_action start already-up failed: %+v", resStart)
	}
	var outStart struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStart.Content), &outStart)
	dockerMutations = nil
	if _, err := j.UndoAction(ctx, outStart.ActionID); err != nil {
		t.Fatalf("undo start already-up: %v", err)
	}
	if len(dockerMutations) != 0 {
		t.Fatalf("undo of start on already-running container unexpectedly mutated docker: %v", dockerMutations)
	}

	// 3. stop on an ALREADY-exited container: UndoAction MUST NOT start it!
	resStop := reg.Execute(ctx, core.ToolCall{
		ID:        "dk-stop-down",
		Name:      "docker_action",
		Arguments: `{"op":"stop","container":"already-down"}`,
	}, true)
	if resStop.IsError {
		t.Fatalf("docker_action stop already-down failed: %+v", resStop)
	}
	var outStop struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStop.Content), &outStop)
	dockerMutations = nil
	if _, err := j.UndoAction(ctx, outStop.ActionID); err != nil {
		t.Fatalf("undo stop already-down: %v", err)
	}
	if len(dockerMutations) != 0 {
		t.Fatalf("undo of stop on already-exited container unexpectedly mutated docker: %v", dockerMutations)
	}
}

func TestAdversarialFirewallUFWIPv6IPTablesErrorsPreexistingAndSystemctlExit(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	// 1. UFW dual-stack IPv6 block_ip inserts at first (v6) rule index from `ufw status numbered`.
	var calls []string
	lookPathFn = func(file string) (string, error) {
		if file == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		if line == "ufw status" {
			return []byte("Status: active\n"), nil
		}
		if line == "ufw status numbered" {
			return []byte("Status: active\n[ 1] 22/tcp ALLOW IN Anywhere\n[ 2] 80/tcp ALLOW IN Anywhere\n[ 3] 22/tcp (v6) ALLOW IN Anywhere (v6)\n"), nil
		}
		return []byte("Rule inserted"), nil
	}
	if _, err := applyFirewallProto(ctx, "block_ip", "2001:db8::99", 0, ""); err != nil {
		t.Fatalf("ufw IPv6 block_ip: %v", err)
	}
	if !slices.Contains(calls, "ufw insert 3 deny from 2001:db8::99 to any") {
		t.Fatalf("expected UFW IPv6 insert at first (v6) rule index 3, got %v", calls)
	}

	// 2. applyIPTables MUST aggregate errors across IPv4/IPv6/TCP/UDP instead of swallowing them.
	lookPathFn = func(file string) (string, error) {
		if file == "iptables" || file == "ip6tables" {
			return "/usr/sbin/" + file, nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		eff := stripIPTablesWaitArgs(t, name, args)
		if len(eff) > 0 && eff[0] == "-C" {
			return nil, fmt.Errorf("not present")
		}
		if len(eff) > 0 && eff[0] == "-L" {
			return nil, fmt.Errorf("no DOCKER-USER")
		}
		if name == "ip6tables" {
			return []byte("ip6tables failed"), fmt.Errorf("ip6tables exit 1")
		}
		return []byte("ok"), nil
	}
	if _, err := applyIPTables(ctx, "close_port", "", 8085, false, "both"); err == nil || !strings.Contains(err.Error(), "ip6tables") {
		t.Fatalf("expected aggregated ip6tables error from applyIPTables, got %v", err)
	}

	// 3. DOCKER-USER -C deduplication: calling block_ip twice only calls -I DOCKER-USER 1 ONCE.
	iptRules := map[string]bool{}
	dockerInserts := 0
	lookPathFn = func(file string) (string, error) {
		if file == "iptables" {
			return "/usr/sbin/iptables", nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		eff := stripIPTablesWaitArgs(t, name, args)
		if strings.Join(eff, " ") == "-L DOCKER-USER -n" {
			return []byte("Chain DOCKER-USER"), nil
		}
		key := strings.Join(eff[1:], " ")
		if eff[0] == "-I" && len(eff) >= 3 && eff[1] == "DOCKER-USER" && eff[2] == "1" {
			key = "DOCKER-USER " + strings.Join(eff[3:], " ")
		}
		switch eff[0] {
		case "-C":
			if iptRules[key] {
				return []byte(""), nil
			}
			return nil, fmt.Errorf("absent")
		case "-I":
			iptRules[key] = true
			if eff[1] == "DOCKER-USER" {
				dockerInserts++
			}
			return []byte("ok"), nil
		case "-D":
			delete(iptRules, key)
			return []byte("ok"), nil
		}
		return []byte("ok"), nil
	}
	if _, err := applyIPTables(ctx, "block_ip", "203.0.113.44", 0, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := applyIPTables(ctx, "block_ip", "203.0.113.44", 0, false, ""); err != nil {
		t.Fatal(err)
	}
	if dockerInserts != 1 {
		t.Fatalf("expected DOCKER-USER -I called once via -C dedup, got %d", dockerInserts)
	}

	// 4. Preexisting firewall rule recorded in snapshot: UndoAction MUST NOT delete operator's preexisting rule!
	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// Rule already exists before firewall_action runs.
	iptRules["INPUT -s 203.0.113.55 -j DROP"] = true
	resPre := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-pre",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.55"}`,
	}, true)
	if resPre.IsError {
		t.Fatalf("firewall_action preexisting failed: %+v", resPre)
	}
	var preOut struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resPre.Content), &preOut)
	if _, err := j.UndoAction(ctx, preOut.ActionID); err != nil {
		t.Fatalf("undo preexisting: %v", err)
	}
	if !iptRules["INPUT -s 203.0.113.55 -j DROP"] {
		t.Fatal("UndoAction deleted operator's preexisting firewall rule!")
	}

	// 5. systemctl is-active/is-enabled non-zero exit code stdout parsing:
	//    - start on inactive unit (exit 3, stdout "inactive\n"): undo MUST stop it!
	//    - disable on already-disabled unit (exit 1, stdout "disabled\n"): undo MUST NOT enable it!
	var sysCmds []string
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		sysCmds = append(sysCmds, line)
		if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
			u := args[len(args)-1]
			return []byte(u + "\n" + u + "\n"), nil
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
			return []byte("inactive\n"), fmt.Errorf("exit status 3")
		}
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-enabled" {
			return []byte("disabled\n"), fmt.Errorf("exit status 1")
		}
		return []byte("ok"), nil
	}
	resStart := reg.Execute(ctx, core.ToolCall{ID: "sy-start", Name: "systemd_action", Arguments: `{"op":"start","unit":"nginx.service"}`}, true)
	if resStart.IsError {
		t.Fatalf("systemd start failed: %+v", resStart)
	}
	var syOut struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resStart.Content), &syOut)
	sysCmds = nil
	if _, err := j.UndoAction(ctx, syOut.ActionID); err != nil {
		t.Fatalf("undo systemd start: %v", err)
	}
	if !slices.Contains(sysCmds, "systemctl stop nginx.service") {
		t.Fatalf("expected undo of start on previously inactive (exit 3) unit to stop it, got %v", sysCmds)
	}

	resDis := reg.Execute(ctx, core.ToolCall{ID: "sy-dis", Name: "systemd_action", Arguments: `{"op":"disable","unit":"nginx.service"}`}, true)
	if resDis.IsError {
		t.Fatalf("systemd disable failed: %+v", resDis)
	}
	_ = json.Unmarshal([]byte(resDis.Content), &syOut)
	sysCmds = nil
	if _, err := j.UndoAction(ctx, syOut.ActionID); err != nil {
		t.Fatalf("undo systemd disable: %v", err)
	}
	if slices.Contains(sysCmds, "systemctl enable nginx.service") {
		t.Fatalf("undo of disable on already-disabled (exit 1) unit must NOT enable it! got %v", sysCmds)
	}
}

func TestFirewallPartialFailureCompensatingRollbackAndDeadmanPreserved(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	// Part A: close_port proto=both on iptables+ip6tables where iptables tcp/udp succeed,
	// ip6tables fails, AND compensating rollback (-D) ALSO fails due to xtables lock!
	// Expect:
	//   1) Every iptables/ip6tables command includes -w 5
	//   2) firewall_action returns error mentioning partial state + rollback failure + Dead-Man active
	//   3) Journal record MUST stay ActionStatusApplied (NOT failed!) so Dead-Man & UndoAction remain active
	//   4) Once xtables lock clears, UndoAction succeeds and deletes the partially-applied iptables rules!
	iptRules := map[string]bool{}
	var lockBusy atomic.Bool
	lockBusy.Store(true)

	lookPathFn = func(file string) (string, error) {
		if file == "iptables" || file == "ip6tables" {
			return "/usr/sbin/" + file, nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "iptables" && name != "ip6tables" {
			return []byte("ok"), nil
		}
		eff := stripIPTablesWaitArgs(t, name, args)
		if strings.Join(eff, " ") == "-L DOCKER-USER -n" {
			return nil, fmt.Errorf("iptables: No chain/target/match by that name")
		}
		ruleKey := name + ":" + strings.Join(eff[1:], " ")
		switch eff[0] {
		case "-C":
			if iptRules[ruleKey] {
				return []byte(""), nil
			}
			return nil, fmt.Errorf("iptables: Bad rule (does a matching rule exist in that chain?)")
		case "-I":
			if name == "ip6tables" {
				return []byte("Another app is currently holding the xtables lock"), fmt.Errorf("exit status 4")
			}
			iptRules[ruleKey] = true
			return []byte("ok"), nil
		case "-D":
			if lockBusy.Load() {
				return []byte("Another app is currently holding the xtables lock"), fmt.Errorf("exit status 4")
			}
			if !iptRules[ruleKey] {
				return nil, fmt.Errorf("iptables: Bad rule")
			}
			delete(iptRules, ruleKey)
			return []byte("ok"), nil
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()
	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	j.SetReverterRetryConfig(3, 5*time.Millisecond)
	defer j.Close()

	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	res := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-partial-locked",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":8085,"proto":"both","incident_id":"inc-partial"}`,
	}, true)
	if !res.IsError {
		t.Fatalf("expected partial failure error, got ok: %+v", res)
	}
	if !strings.Contains(res.Content, "partially applied") || !strings.Contains(res.Content, "Dead-Man") {
		t.Fatalf("expected error explaining partial state and active Dead-Man, got: %s", res.Content)
	}
	// Verify iptables rules are indeed partially left on host.
	if !iptRules["iptables:INPUT ! -i lo -p tcp --dport 8085 -j DROP"] {
		t.Fatalf("expected partial iptables tcp rule still present after failed compensating rollback: %+v", iptRules)
	}
	// Journal record MUST stay ActionStatusApplied (NOT ActionStatusFailed)!
	acts, err := st.ListActions(ctx, "inc-partial", "n1", 10)
	if err != nil || len(acts) != 1 {
		t.Fatalf("expected 1 journal record, got %+v err=%v", acts, err)
	}
	if acts[0].Status != core.ActionStatusApplied {
		t.Fatalf("partial failure with failed rollback marked status %q, want %q", acts[0].Status, core.ActionStatusApplied)
	}
	if acts[0].DeadmanExpiresAt == nil {
		t.Fatal("expected DeadmanExpiresAt still set on partially applied action")
	}

	// Now xtables lock clears: manual UndoAction MUST succeed and clean up all partial rules!
	lockBusy.Store(false)
	undone, err := j.UndoAction(ctx, acts[0].ID)
	if err != nil {
		t.Fatalf("UndoAction recovery of partially applied firewall action failed: %v", err)
	}
	if undone.Status != core.ActionStatusUndone {
		t.Fatalf("recovered status = %q, want undone", undone.Status)
	}
	if len(iptRules) != 0 {
		t.Fatalf("expected all partial iptables rules removed after UndoAction, remaining: %+v", iptRules)
	}

	// Part B: Partial failure where compensating rollback SUCCEEDS -> state is clean AND action marked failed.
	var ufwCalls []string
	lookPathFn = func(file string) (string, error) {
		if file == "ufw" || file == "iptables" {
			return "/usr/sbin/" + file, nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if name == "ufw" {
			ufwCalls = append(ufwCalls, joined)
			if joined == "status" {
				return []byte("Status: active\n"), nil
			}
			return []byte("ok"), nil
		}
		if name == "iptables" {
			eff := stripIPTablesWaitArgs(t, name, args)
			if strings.Join(eff, " ") == "-L DOCKER-USER -n" {
				return []byte("Chain DOCKER-USER"), nil
			}
			if eff[0] == "-C" {
				return nil, fmt.Errorf("iptables: Bad rule")
			}
			if eff[0] == "-I" {
				return []byte("iptables insert error"), fmt.Errorf("exit status 1")
			}
		}
		return []byte("ok"), nil
	}

	resCleanRB := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-partial-clean-rb",
		Name:      "firewall_action",
		Arguments: `{"op":"block_ip","ip":"203.0.113.66","incident_id":"inc-clean-rb"}`,
	}, true)
	if !resCleanRB.IsError || !strings.Contains(resCleanRB.Content, "compensating rollback succeeded") {
		t.Fatalf("expected compensating rollback succeeded error, got %+v", resCleanRB)
	}
	if !slices.Contains(ufwCalls, "insert 1 deny from 203.0.113.66 to any") ||
		!slices.Contains(ufwCalls, "delete deny from 203.0.113.66 to any") {
		t.Fatalf("expected ufw insert + compensating delete, got %v", ufwCalls)
	}
	actsRB, _ := st.ListActions(ctx, "inc-clean-rb", "n1", 10)
	if len(actsRB) != 1 || actsRB[0].Status != core.ActionStatusFailed {
		t.Fatalf("expected status failed after clean compensating rollback, got %+v", actsRB)
	}
}

func TestFirewallUFWDirectionPerRulePreexistingAndNoopUnblock(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	// 1. ufwStatusHasDenyRule MUST check IN vs OUT/FWD direction accurately.
	ufwOut := `Status: active

To                         Action      From
--                         ------      ----
203.0.113.50               DENY OUT    Anywhere
8080/tcp                   DENY OUT    Anywhere
8081/tcp                   DENY FWD    Anywhere
22/tcp                     DENY IN     203.0.113.51
8082/tcp                   DENY IN     198.51.100.9
Anywhere                   DENY IN     203.0.113.52
Anywhere                   DENY        203.0.113.53
8085/tcp                   DENY IN     Anywhere
`
	if ufwStatusHasDenyRule(ufwOut, "block_ip", "203.0.113.50", 0, "") {
		t.Fatal("DENY OUT rule for 203.0.113.50 falsely matched inbound block_ip")
	}
	if ufwStatusHasDenyRule(ufwOut, "block_ip", "203.0.113.51", 0, "") {
		t.Fatal("port-scoped 22/tcp DENY IN from 203.0.113.51 falsely matched global block_ip")
	}
	if !ufwStatusHasDenyRule(ufwOut, "block_ip", "203.0.113.52", 0, "") {
		t.Fatal("Anywhere DENY IN 203.0.113.52 should match block_ip")
	}
	if !ufwStatusHasDenyRule(ufwOut, "block_ip", "203.0.113.53", 0, "") {
		t.Fatal("Anywhere DENY 203.0.113.53 should match block_ip")
	}
	if ufwStatusHasDenyRule(ufwOut, "close_port", "", 8080, "tcp") {
		t.Fatal("8080/tcp DENY OUT falsely matched inbound close_port")
	}
	if ufwStatusHasDenyRule(ufwOut, "close_port", "", 8081, "tcp") {
		t.Fatal("8081/tcp DENY FWD falsely matched inbound close_port")
	}
	if ufwStatusHasDenyRule(ufwOut, "close_port", "", 8082, "tcp") {
		t.Fatal("8082/tcp DENY IN single-IP falsely matched global close_port")
	}
	if !ufwStatusHasDenyRule(ufwOut, "close_port", "", 8085, "tcp") {
		t.Fatal("8085/tcp DENY IN Anywhere should match close_port tcp")
	}
	if ufwStatusHasDenyRule(ufwOut, "close_port", "", 8085, "udp") {
		t.Fatal("8085/tcp DENY IN must NOT match close_port udp")
	}
	if ufwStatusHasDenyRule(ufwOut, "close_port", "", 8085, "both") {
		t.Fatal("8085/tcp only must NOT match close_port both")
	}

	// 2. Per-rule pre-existence on close_port proto=both (UFW): 8085/tcp already denied, 8085/udp NOT denied.
	//    Apply adds ONLY 8085/udp; Undo deletes ONLY 8085/udp and NEVER deletes operator's 8085/tcp!
	var calls []string
	lookPathFn = func(file string) (string, error) {
		if file == "ufw" {
			return "/usr/sbin/ufw", nil
		}
		return "", os.ErrNotExist
	}
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		if line == "ufw status" {
			return []byte(ufwOut), nil
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	resPort := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-per-rule",
		Name:      "firewall_action",
		Arguments: `{"op":"close_port","port":8085,"proto":"both"}`,
	}, true)
	if resPort.IsError {
		t.Fatalf("close_port both failed: %+v", resPort)
	}
	if !slices.Contains(calls, "ufw insert 1 deny 8085/udp") {
		t.Fatalf("expected only 8085/udp inserted when 8085/tcp preexisting, got %v", calls)
	}
	if slices.Contains(calls, "ufw insert 1 deny 8085") || slices.Contains(calls, "ufw insert 1 deny 8085/tcp") {
		t.Fatalf("unexpected re-insertion of preexisting 8085/tcp: %v", calls)
	}
	var outPort struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resPort.Content), &outPort)
	calls = nil
	if _, err := j.UndoAction(ctx, outPort.ActionID); err != nil {
		t.Fatalf("undo per-rule close_port: %v", err)
	}
	if !slices.Contains(calls, "ufw delete deny 8085/udp") {
		t.Fatalf("expected undo to delete newly added 8085/udp, got %v", calls)
	}
	if slices.Contains(calls, "ufw delete deny 8085") || slices.Contains(calls, "ufw delete deny 8085/tcp") {
		t.Fatalf("undo deleted operator's preexisting 8085/tcp rule! calls=%v", calls)
	}

	// 3. No-op unblock_ip (IP 198.51.100.77 was NOT blocked in ufwOut): Undo MUST NEVER insert a new DENY!
	calls = nil
	resNoop := reg.Execute(ctx, core.ToolCall{
		ID:        "fw-noop-unblock",
		Name:      "firewall_action",
		Arguments: `{"op":"unblock_ip","ip":"198.51.100.77"}`,
	}, true)
	if resNoop.IsError {
		t.Fatalf("noop unblock_ip failed: %+v", resNoop)
	}
	var outNoop struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resNoop.Content), &outNoop)
	calls = nil
	if _, err := j.UndoAction(ctx, outNoop.ActionID); err != nil {
		t.Fatalf("undo noop unblock_ip: %v", err)
	}
	for _, c := range calls {
		if strings.Contains(c, "deny") {
			t.Fatalf("undo of no-op unblock_ip applied a brand-new DENY rule: %v", calls)
		}
	}
}

func TestSystemdActionAliasBypassAndEnabledRuntimeUndo(t *testing.T) {
	ctx := context.Background()
	origRun := runCmdFn
	t.Cleanup(func() { runCmdFn = origRun })

	var cmds []string
	showErr := false
	enabledState := "enabled-runtime"
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "systemctl" && len(args) > 0 && args[0] == "show" {
			if showErr {
				return nil, fmt.Errorf("Failed to connect to bus")
			}
			u := args[len(args)-1]
			switch u {
			case "dbus-org.freedesktop.network1.service":
				return []byte("systemd-networkd.service\nsystemd-networkd.service dbus-org.freedesktop.network1.service\n"), nil
			case "vigil-custom-alias.service":
				return []byte("vigil.service\nvigil.service vigil-custom-alias.service\n"), nil
			default:
				return []byte(u + "\n" + u + "\n"), nil
			}
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return []byte("active\n"), nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
			return []byte(enabledState + "\n"), nil
		}
		return []byte("ok"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		if showErr {
			return "", nil, errors.New("bus down")
		}
		switch unit {
		case "dbus-org.freedesktop.network1.service":
			return "systemd-networkd.service", []string{"systemd-networkd.service", "dbus-org.freedesktop.network1.service"}, nil
		case "vigil-custom-alias.service":
			return "vigil.service", []string{"vigil.service", "vigil-custom-alias.service"}, nil
		default:
			return unit, []string{unit}, nil
		}
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// 1. Alias bypass attempts denied with zero mutating systemctl calls.
	for _, tc := range []struct{ op, unit string }{
		{"stop", "dbus-org.freedesktop.network1.service"},
		{"restart", "vigil-custom-alias.service"},
		{"stop", "vigil-custom-alias.service"},
	} {
		cmds = nil
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "sy-alias",
			Name:      "systemd_action",
			Arguments: fmt.Sprintf(`{"op":%q,"unit":%q}`, tc.op, tc.unit),
		}, true)
		if !res.IsError {
			t.Fatalf("expected systemd_action %s %q denied, got %+v", tc.op, tc.unit, res)
		}
		if len(cmds) != 0 {
			t.Fatalf("expected 0 systemctl commands when alias denied by guard, got %v", cmds)
		}
	}

	// 2. Resolver failure fails closed (even when Guard is nil, tool itself calls systemctl show and fails closed).
	regNoGuard := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Journal: j})
	showErr = true
	cmds = nil
	resErr := regNoGuard.Execute(ctx, core.ToolCall{
		ID:        "sy-show-err",
		Name:      "systemd_action",
		Arguments: `{"op":"stop","unit":"nginx.service"}`,
	}, true)
	if !resErr.IsError {
		t.Fatalf("expected fail-closed error when systemctl show fails, got %+v", resErr)
	}
	if slices.Contains(cmds, "systemctl stop nginx.service") {
		t.Fatalf("systemctl stop executed despite systemctl show failure: %v", cmds)
	}
	showErr = false

	// 3. enabled-runtime preserved cleanly on undo of disable (uses `enable --runtime`, NOT permanent `enable`).
	enabledState = "enabled-runtime"
	cmds = nil
	resDis := reg.Execute(ctx, core.ToolCall{
		ID:        "sy-dis-rt",
		Name:      "systemd_action",
		Arguments: `{"op":"disable","unit":"nginx.service"}`,
	}, true)
	if resDis.IsError {
		t.Fatalf("systemd_action disable failed: %+v", resDis)
	}
	var outDis struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resDis.Content), &outDis)
	cmds = nil
	if _, err := j.UndoAction(ctx, outDis.ActionID); err != nil {
		t.Fatalf("undo disable enabled-runtime: %v", err)
	}
	if !slices.Contains(cmds, "systemctl enable --runtime nginx.service") {
		t.Fatalf("expected `systemctl enable --runtime nginx.service` on undo, got %v", cmds)
	}
	if slices.Contains(cmds, "systemctl enable nginx.service") {
		t.Fatalf("undo converted enabled-runtime into permanent `systemctl enable`: %v", cmds)
	}

	// 4. enabled-runtime preserved cleanly on undo of enable (disables permanent link then restores --runtime).
	cmds = nil
	resEn := reg.Execute(ctx, core.ToolCall{
		ID:        "sy-en-rt",
		Name:      "systemd_action",
		Arguments: `{"op":"enable","unit":"nginx.service"}`,
	}, true)
	if resEn.IsError {
		t.Fatalf("systemd_action enable failed: %+v", resEn)
	}
	var outEn struct {
		ActionID string `json:"action_id"`
	}
	_ = json.Unmarshal([]byte(resEn.Content), &outEn)
	cmds = nil
	if _, err := j.UndoAction(ctx, outEn.ActionID); err != nil {
		t.Fatalf("undo enable enabled-runtime: %v", err)
	}
	if !slices.Contains(cmds, "systemctl disable nginx.service") || !slices.Contains(cmds, "systemctl enable --runtime nginx.service") {
		t.Fatalf("expected disable + enable --runtime on undo of enable, got %v", cmds)
	}
}

func TestPIDReuseTOCTOUFreezeKillAndReverter(t *testing.T) {
	ctx := context.Background()
	origKill := killFn
	t.Cleanup(func() { killFn = origKill })

	const targetPID = 42001
	procRoot := makeSyntheticProcRoot(t, map[int]struct {
		comm string
		exe  string
		uid  int
	}{
		targetPID: {comm: "rogue (worker)", exe: "/tmp/rogue", uid: 1000},
	})

	var signals []string
	killFn = func(pid int, sig syscall.Signal) error {
		signals = append(signals, fmt.Sprintf("%d:%s", pid, sig.String()))
		return nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetProcRoot(procRoot)
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// 1. Freeze records starttime (handles comm with spaces/parens!) and sends SIGSTOP.
	frRes := reg.Execute(ctx, core.ToolCall{
		ID:        "fr-toctou",
		Name:      "freeze_process",
		Arguments: fmt.Sprintf(`{"pid":%d,"op":"freeze","name":"rogue"}`, targetPID),
	}, true)
	if frRes.IsError {
		t.Fatalf("freeze_process failed: %+v", frRes)
	}
	var frOut struct {
		ActionID  string `json:"action_id"`
		StartTime uint64 `json:"starttime"`
	}
	_ = json.Unmarshal([]byte(frRes.Content), &frOut)
	if frOut.StartTime == 0 {
		t.Fatalf("expected non-zero starttime recorded, got %+v", frOut)
	}

	// Simulate PID reuse: rewrite /proc/<pid>/stat with a NEW starttime before UndoAction!
	reusedStat := fmt.Sprintf("%d (postgres) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n", targetPID, frOut.StartTime+9999)
	if err := os.WriteFile(filepath.Join(procRoot, fmt.Sprintf("%d", targetPID), "stat"), []byte(reusedStat), 0o644); err != nil {
		t.Fatal(err)
	}

	signals = nil
	if _, err := j.UndoAction(ctx, frOut.ActionID); !errors.Is(err, policy.ErrActionNotUndoable) {
		t.Fatalf("expected ErrActionNotUndoable on PID reuse in freeze_process reverter, got %v", err)
	}
	if len(signals) != 0 {
		t.Fatalf("freeze_process reverter sent SIGCONT to reused PID: %v", signals)
	}

	// 2. Non-existent PID fails closed on kill_process without calling killFn.
	signals = nil
	killMissing := reg.Execute(ctx, core.ToolCall{
		ID:        "kill-missing",
		Name:      "kill_process",
		Arguments: `{"pid":49999,"force":true}`,
	}, true)
	if !killMissing.IsError || len(signals) != 0 {
		t.Fatalf("expected kill_process on missing PID to fail closed with 0 signals, got res=%+v signals=%v", killMissing, signals)
	}
}

func TestCrowdSecBanDurationCapAndPreexistingDecision(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	lookPathFn = func(file string) (string, error) {
		if file == "cscli" {
			return "/usr/bin/cscli", nil
		}
		return "", os.ErrNotExist
	}

	var cmds []string
	listOut := "null\n"
	runCmdFn = func(_ context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		cmds = append(cmds, line)
		if name == "cscli" && len(args) >= 2 && args[0] == "decisions" && args[1] == "list" {
			return []byte(listOut), nil
		}
		return []byte("Decision successfully added"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	guard := policy.NewGuard(config.DefaultConfig())
	guard.SetSystemdShowFunc(func(_ context.Context, unit string) (string, []string, error) {
		return unit, []string{unit}, nil
	})
	reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

	// 1. Duration > 72h (both hours and days) MUST be capped to 72h; invalid/zero durations rejected.
	for _, badDur := range []string{"-2h", "0s", "notaduration", "0d"} {
		res := reg.Execute(ctx, core.ToolCall{
			ID:        "cs-bad-dur",
			Name:      "crowdsec_ban",
			Arguments: fmt.Sprintf(`{"ip":"203.0.113.90","duration":%q}`, badDur),
		}, true)
		if !res.IsError {
			t.Fatalf("expected invalid duration %q rejected, got %+v", badDur, res)
		}
	}

	cmds = nil
	resCap := reg.Execute(ctx, core.ToolCall{
		ID:        "cs-cap",
		Name:      "crowdsec_ban",
		Arguments: `{"ip":"203.0.113.90","duration":"240h","reason":"flood"}`,
	}, true)
	if resCap.IsError {
		t.Fatalf("crowdsec_ban capped failed: %+v", resCap)
	}
	if !slices.Contains(cmds, "cscli decisions add --ip 203.0.113.90 --duration 72h --reason flood") {
		t.Fatalf("expected duration capped to 72h, got cmds=%v", cmds)
	}

	cmds = nil
	resCapDays := reg.Execute(ctx, core.ToolCall{
		ID:        "cs-cap-days",
		Name:      "crowdsec_ban",
		Arguments: `{"ip":"203.0.113.91","duration":"14d","reason":"scan"}`,
	}, true)
	if resCapDays.IsError {
		t.Fatalf("crowdsec_ban 14d failed: %+v", resCapDays)
	}
	if !slices.Contains(cmds, "cscli decisions add --ip 203.0.113.91 --duration 72h --reason scan") {
		t.Fatalf("expected 14d capped to 72h, got cmds=%v", cmds)
	}

	// 2. Preexisting CrowdSec decision: UndoAction MUST NOT delete operator's existing ban!
	listOut = `[{"id":42,"decisions":[{"value":"203.0.113.92","type":"ban"}]}]`
	cmds = nil
	resPre := reg.Execute(ctx, core.ToolCall{
		ID:        "cs-pre",
		Name:      "crowdsec_ban",
		Arguments: `{"ip":"203.0.113.92","duration":"4h"}`,
	}, true)
	if resPre.IsError {
		t.Fatalf("crowdsec_ban preexisting failed: %+v", resPre)
	}
	var preOut struct {
		ActionID    string `json:"action_id"`
		Preexisting bool   `json:"preexisting"`
	}
	_ = json.Unmarshal([]byte(resPre.Content), &preOut)
	if !preOut.Preexisting {
		t.Fatalf("expected preexisting=true in crowdsec_ban response, got %+v", preOut)
	}
	cmds = nil
	if _, err := j.UndoAction(ctx, preOut.ActionID); err != nil {
		t.Fatalf("undo preexisting crowdsec_ban: %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("UndoAction deleted operator's preexisting CrowdSec ban: %v", cmds)
	}
}

func TestUndoActionReturnsStandardEnvelope(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st := store.NewMemoryStore()
	defer st.Close()

	j := policy.NewJournal(tmp, st, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()

	reg := newTestRegistry(Deps{
		NodeID:  "node-remote-1",
		DataDir: tmp,
		Store:   st,
		Guard:   policy.NewGuard(config.DefaultConfig()),
		Journal: j,
	})
	j.RegisterReverter("firewall_action", func(context.Context, core.ActionRecord) error {
		return nil
	})

	rec, err := j.RecordAndArm(ctx, "inc-42", "node-remote-1", "firewall_action", "203.0.113.99", nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}

	res := reg.Execute(ctx, core.ToolCall{
		ID:        "undo-1",
		Name:      "undo_action",
		Arguments: `{"action_id":"` + rec.ID + `"}`,
	}, true)
	if res.IsError {
		t.Fatalf("undo_action failed: %+v", res)
	}

	var env struct {
		ActionID     string             `json:"action_id"`
		Status       string             `json:"status"`
		ActionRecord *core.ActionRecord `json:"action_record"`
	}
	if err := json.Unmarshal([]byte(res.Content), &env); err != nil {
		t.Fatalf("undo_action output is not valid JSON envelope: %v (%s)", err, res.Content)
	}
	if env.ActionID != rec.ID {
		t.Fatalf("envelope action_id = %q, want %q", env.ActionID, rec.ID)
	}
	if env.Status != core.ActionStatusUndone {
		t.Fatalf("envelope status = %q, want %q", env.Status, core.ActionStatusUndone)
	}
	if env.ActionRecord == nil || env.ActionRecord.ID != rec.ID || env.ActionRecord.Status != core.ActionStatusUndone {
		t.Fatalf("envelope action_record missing or mismatched: %+v", env.ActionRecord)
	}
}

func TestRunCmdFnAppliesDefaultDeadlineWhenMissing(t *testing.T) {
	// Verify defaultActionCmdTimeout is bounded (20s), an allowlisted command runs
	// with LC_ALL=C under a missing caller deadline, and non-allowlisted/shell commands fail closed.
	if defaultActionCmdTimeout != 20*time.Second {
		t.Fatalf("defaultActionCmdTimeout = %v, want 20s", defaultActionCmdTimeout)
	}
	out, err := runCmdFn(context.Background(), "env")
	if err != nil {
		t.Fatalf("runCmdFn(env) failed: %v (out=%q)", err, string(out))
	}
	if !strings.Contains(string(out), "LC_ALL=C") {
		t.Fatalf("expected LC_ALL=C in runCmdFn(env) output, got:\n%s", string(out))
	}
	if _, err := runCmdFn(context.Background(), "true"); !errors.Is(err, execsafe.ErrBinaryNotAllowed) {
		t.Fatalf("expected non-allowlisted binary rejected with ErrBinaryNotAllowed, got %v", err)
	}
	if _, err := runCmdFn(context.Background(), "sh", "-c", "echo bad"); !errors.Is(err, execsafe.ErrShellDisallowed) {
		t.Fatalf("expected shell rejected with ErrShellDisallowed, got %v", err)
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
	reg := newTestRegistry(Deps{NodeID: "node-fw", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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

func TestReadSafeEvidenceSampleUsesOpenRoot(t *testing.T) {
	sub, err := os.MkdirTemp("", "vigil-r7-evidence-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sub)
	resolvedSub, err := filepath.EvalSymlinks(sub)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := allowedEvidencePrefixes
	if !isAllowedEvidencePath(filepath.Join(resolvedSub, "artifact.txt")) {
		prefixes = []string{resolvedSub + "/"}
	}

	samplePath := filepath.Join(resolvedSub, "artifact.txt")
	if err := os.WriteFile(samplePath, []byte("forensic-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, data, err := readSafeEvidenceSampleWithPrefixes(samplePath, 1024, prefixes)
	if err != nil {
		t.Fatalf("readSafeEvidenceSample(valid): %v", err)
	}
	if resolved != samplePath || string(data) != "forensic-payload" {
		t.Fatalf("got (%q, %q), want (%q, forensic-payload)", resolved, string(data), samplePath)
	}

	fifoPath := filepath.Join(resolvedSub, "hang.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSafeEvidenceSampleWithPrefixes(fifoPath, 1024, prefixes); err == nil {
		t.Fatal("expected readSafeEvidenceSample to reject FIFO")
	}

	escapeLink := filepath.Join(resolvedSub, "escape.txt")
	if err := os.Symlink("/etc/passwd", escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readSafeEvidenceSampleWithPrefixes(escapeLink, 1024, prefixes); err == nil || !strings.Contains(err.Error(), "outside forensic allowlist") {
		t.Fatalf("expected allowlist rejection for symlink to /etc/passwd, got %v", err)
	}
}

func TestFirewallAndCrowdSecIPv6CIDRSupport(t *testing.T) {
	ctx := context.Background()
	origLook := lookPathFn
	origRun := runCmdFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
	})

	type cmdCall struct {
		name string
		args string
	}
	var calls []cmdCall
	avail := map[string]bool{}
	hasDockerUser := true
	ufwStatusOut := "Status: active\n"
	nftChainOut := ""
	iptRules := map[string]bool{}
	nftElems := map[string]bool{}
	csListOut := "null\n"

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
		if name == "ufw" && joined == "status numbered" {
			return []byte("[ 1] Anywhere (v6) on eth0 ALLOW IN Anywhere (v6)\n"), nil
		}
		if name == "ip6tables" || name == "iptables" {
			eff := stripIPTablesWaitArgs(t, name, args)
			effJoined := strings.Join(eff, " ")
			if effJoined == "-L DOCKER-USER -n" {
				if !hasDockerUser {
					return nil, fmt.Errorf("iptables: No chain")
				}
				return []byte("Chain DOCKER-USER"), nil
			}
			if len(eff) >= 2 {
				ruleKey := name + ":" + strings.Join(eff[1:], " ")
				if eff[0] == "-I" && len(eff) >= 3 && eff[1] == "DOCKER-USER" && eff[2] == "1" {
					ruleKey = name + ":DOCKER-USER " + strings.Join(eff[3:], " ")
				} else if eff[0] == "-I" && len(eff) >= 2 && eff[1] == "INPUT" {
					ruleKey = name + ":INPUT " + strings.Join(eff[2:], " ")
				}
				switch eff[0] {
				case "-C":
					if iptRules[ruleKey] {
						return []byte(""), nil
					}
					return nil, fmt.Errorf("iptables: Bad rule")
				case "-I":
					iptRules[ruleKey] = true
					return []byte("ok"), nil
				case "-D":
					if !iptRules[ruleKey] {
						return nil, fmt.Errorf("iptables: Bad rule")
					}
					delete(iptRules, ruleKey)
					return []byte("ok"), nil
				}
			}
		}
		if name == "nft" {
			if strings.HasPrefix(joined, "list chain inet vigil ") {
				return []byte(nftChainOut), nil
			}
			if len(args) >= 6 && args[1] == "element" {
				elemKey := args[4] + ":" + args[5]
				switch args[0] {
				case "get":
					if nftElems[elemKey] {
						return []byte("ok"), nil
					}
					return nil, fmt.Errorf("nft: element not found")
				case "add":
					nftElems[elemKey] = true
					return []byte("ok"), nil
				case "delete":
					delete(nftElems, elemKey)
					return []byte("ok"), nil
				}
			}
		}
		if name == "cscli" && len(args) >= 2 && args[0] == "decisions" && args[1] == "list" {
			return []byte(csListOut), nil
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

	makeGuard := func() *policy.Guard {
		g := policy.NewGuard(config.DefaultConfig())
		g.SetActiveSSHIPsFunc(func() []string { return nil })
		g.SetWireGuardSubnetsFunc(func() []netip.Prefix { return nil })
		g.SetTailscaleActiveFunc(func() bool { return false })
		return g
	}

	// 1. nft backend uses dedicated blocked_v6_cidr interval set (never touching blocked_v6) + ip6tables DOCKER-USER.
	t.Run("nft_blocked_v6_cidr_and_undo", func(t *testing.T) {
		avail = map[string]bool{"nft": true, "ip6tables": true}
		calls = nil
		nftElems = map[string]bool{}
		iptRules = map[string]bool{}
		tmp := t.TempDir()
		j := policy.NewJournal(tmp, nil, 5)
		j.SetUseSystemdRun(false)
		defer j.Close()
		reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

		res := reg.Execute(ctx, core.ToolCall{
			ID:        "v6-nft",
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"2001:db8:cafe:1234::99/64","incident_id":"inc-v6-1"}`,
		}, true)
		if res.IsError {
			t.Fatalf("nft block_ip /64 failed: %+v", res)
		}
		if !hasCall("nft", "add set inet vigil blocked_v6_cidr { type ipv6_addr; flags interval; }") ||
			!hasCall("nft", "add element inet vigil blocked_v6_cidr { 2001:db8:cafe:1234::/64 }") ||
			!hasCall("ip6tables", "-I DOCKER-USER 1 -s 2001:db8:cafe:1234::/64 -j DROP") {
			t.Fatalf("missing expected nft blocked_v6_cidr or ip6tables DOCKER-USER call: %+v", calls)
		}
		if hasCall("nft", "blocked_v6 ") {
			t.Fatalf("blocked_v6 (non-interval set) must not be used for /64 CIDR: %+v", calls)
		}
		var out struct {
			ActionID string `json:"action_id"`
			Target   string `json:"target"`
		}
		if err := json.Unmarshal([]byte(res.Content), &out); err != nil {
			t.Fatal(err)
		}
		if out.Target != "2001:db8:cafe:1234::/64" {
			t.Fatalf("target = %q, want canonical 2001:db8:cafe:1234::/64", out.Target)
		}
		calls = nil
		if _, err := j.UndoAction(ctx, out.ActionID); err != nil {
			t.Fatalf("undo nft /64 block_ip: %v", err)
		}
		if !hasCall("nft", "delete element inet vigil blocked_v6_cidr { 2001:db8:cafe:1234::/64 }") ||
			!hasCall("ip6tables", "-D DOCKER-USER -s 2001:db8:cafe:1234::/64 -j DROP") {
			t.Fatalf("expected nft delete blocked_v6_cidr + ip6tables -D DOCKER-USER on undo: %+v", calls)
		}
	})

	t.Run("nft_single_v6_not_shadowed_by_blocked_v6_cidr", func(t *testing.T) {
		if nftChainReferencesSet("chain input {\n\tip6 saddr @blocked_v6_cidr drop\n}", "blocked_v6") {
			t.Fatal("nftChainReferencesSet matched @blocked_v6 as substring of @blocked_v6_cidr")
		}
		if !nftChainReferencesSet("chain input {\n\tip6 saddr @blocked_v6_cidr drop\n\tip6 saddr @blocked_v6 drop\n}", "blocked_v6") {
			t.Fatal("expected exact @blocked_v6 match when both rules exist")
		}
		if !nftChainReferencesSet("ip6 saddr @blocked_v6", "blocked_v6") {
			t.Fatal("expected exact @blocked_v6 match at end of output")
		}

		avail = map[string]bool{"nft": true, "ip6tables": true}
		calls = nil
		nftElems = map[string]bool{}
		iptRules = map[string]bool{}

		chainRules := map[string]string{
			"input":         "table inet vigil {\n\tchain input {\n\t\tip6 saddr @blocked_v6_cidr drop\n\t}\n}\n",
			"vigil_forward": "table inet vigil {\n\tchain vigil_forward {\n\t\tip6 saddr @blocked_v6_cidr drop\n\t}\n}\n",
		}
		tmp := t.TempDir()
		j := policy.NewJournal(tmp, nil, 5)
		j.SetUseSystemdRun(false)
		defer j.Close()

		reg := newTestRegistry(Deps{
			NodeID:  "n1",
			DataDir: tmp,
			Guard:   makeGuard(),
			Journal: j,
			LookPath: func(file string) (string, error) {
				if avail[file] {
					return "/usr/sbin/" + file, nil
				}
				return "", os.ErrNotExist
			},
			RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, cmdCall{name: name, args: strings.Join(args, " ")})
				if name == "nft" && len(args) >= 4 && args[0] == "list" && args[1] == "chain" {
					return []byte(chainRules[args[4]]), nil
				}
				if name == "nft" && len(args) >= 5 && args[0] == "add" && args[1] == "rule" {
					chainRules[args[4]] += "\n\t\t" + strings.Join(args[5:], " ") + "\n"
					return []byte("ok"), nil
				}
				if name == "nft" && len(args) >= 6 && args[1] == "element" {
					elemKey := args[4] + ":" + args[5]
					switch args[0] {
					case "get":
						if nftElems[elemKey] {
							return []byte("ok"), nil
						}
						return nil, fmt.Errorf("nft: element not found")
					case "add":
						nftElems[elemKey] = true
						return []byte("ok"), nil
					case "delete":
						delete(nftElems, elemKey)
						return []byte("ok"), nil
					}
				}
				if name == "ip6tables" || name == "iptables" {
					eff := stripIPTablesWaitArgs(t, name, args)
					if strings.Join(eff, " ") == "-L DOCKER-USER -n" {
						return []byte("Chain DOCKER-USER"), nil
					}
					if len(eff) >= 2 && eff[0] == "-C" {
						ruleKey := name + ":" + strings.Join(eff[1:], " ")
						if iptRules[ruleKey] {
							return []byte(""), nil
						}
						return nil, fmt.Errorf("iptables: Bad rule")
					}
					if len(eff) >= 3 && eff[0] == "-I" && eff[1] == "DOCKER-USER" && eff[2] == "1" {
						iptRules[name+":DOCKER-USER "+strings.Join(eff[3:], " ")] = true
					}
				}
				return []byte("ok"), nil
			},
		})

		res1 := reg.Execute(ctx, core.ToolCall{
			ID:        "v6-single-1",
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"2001:db8::42","incident_id":"inc-v6-single"}`,
		}, true)
		if res1.IsError {
			t.Fatalf("nft single block_ip failed: %+v", res1)
		}
		if !hasCall("nft", "add rule inet vigil input ip6 saddr @blocked_v6 drop") ||
			!hasCall("nft", "add rule inet vigil vigil_forward ip6 saddr @blocked_v6 drop") {
			t.Fatalf("missing required @blocked_v6 rules despite @blocked_v6_cidr already present: %+v", calls)
		}

		// Subsequent single IPv6 ban MUST NOT duplicate @blocked_v6 rules.
		calls = nil
		res2 := reg.Execute(ctx, core.ToolCall{
			ID:        "v6-single-2",
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"2001:db8::43","incident_id":"inc-v6-single-2"}`,
		}, true)
		if res2.IsError {
			t.Fatalf("second nft single block_ip failed: %+v", res2)
		}
		if hasCall("nft", "add rule inet vigil input ip6 saddr @blocked_v6 drop") ||
			hasCall("nft", "add rule inet vigil vigil_forward ip6 saddr @blocked_v6 drop") {
			t.Fatalf("duplicate @blocked_v6 rule added when already present: %+v", calls)
		}
	})

	// 2. ufw backend blocks & unblocks IPv6 /64 CIDR cleanly.
	t.Run("ufw_ipv6_cidr", func(t *testing.T) {
		avail = map[string]bool{"ufw": true, "ip6tables": true}
		ufwStatusOut = "Status: active\n"
		calls = nil
		iptRules = map[string]bool{}
		tmp := t.TempDir()
		j := policy.NewJournal(tmp, nil, 5)
		j.SetUseSystemdRun(false)
		defer j.Close()
		reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

		res := reg.Execute(ctx, core.ToolCall{
			ID:        "v6-ufw",
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"2001:db8:abcd:1::/64"}`,
		}, true)
		if res.IsError {
			t.Fatalf("ufw block_ip /64 failed: %+v", res)
		}
		if !hasCall("ufw", "insert 1 deny from 2001:db8:abcd:1::/64 to any") ||
			!hasCall("ip6tables", "-I DOCKER-USER 1 -s 2001:db8:abcd:1::/64 -j DROP") {
			t.Fatalf("unexpected ufw calls for /64: %+v", calls)
		}
		var out struct {
			ActionID string `json:"action_id"`
		}
		_ = json.Unmarshal([]byte(res.Content), &out)
		calls = nil
		if _, err := j.UndoAction(ctx, out.ActionID); err != nil {
			t.Fatal(err)
		}
		if !hasCall("ufw", "delete deny from 2001:db8:abcd:1::/64 to any") {
			t.Fatalf("expected ufw delete deny for /64: %+v", calls)
		}
	})

	// 3. ip6tables-only backend (including INPUT + DOCKER-USER).
	t.Run("ip6tables_only_ipv6_cidr", func(t *testing.T) {
		avail = map[string]bool{"ip6tables": true}
		calls = nil
		iptRules = map[string]bool{}
		hasDockerUser = true
		tmp := t.TempDir()
		j := policy.NewJournal(tmp, nil, 5)
		j.SetUseSystemdRun(false)
		defer j.Close()
		reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

		res := reg.Execute(ctx, core.ToolCall{
			ID:        "v6-ipt",
			Name:      "firewall_action",
			Arguments: `{"op":"block_ip","ip":"2001:db8:abcd:2::/64"}`,
		}, true)
		if res.IsError {
			t.Fatalf("ip6tables block_ip /64 failed: %+v", res)
		}
		if !hasCall("ip6tables", "-I INPUT -s 2001:db8:abcd:2::/64 -j DROP") ||
			!hasCall("ip6tables", "-I DOCKER-USER 1 -s 2001:db8:abcd:2::/64 -j DROP") {
			t.Fatalf("expected ip6tables INPUT + DOCKER-USER for /64: %+v", calls)
		}
		if hasCall("iptables", "2001:db8") {
			t.Fatalf("IPv4 iptables must not be called for IPv6 /64: %+v", calls)
		}
	})

	// 4. Rejects non-/64 CIDRs (e.g. /48, /128, IPv4 /24).
	t.Run("rejects_disallowed_cidrs", func(t *testing.T) {
		avail = map[string]bool{"nft": true}
		reg := newTestRegistry(Deps{NodeID: "n1", DataDir: t.TempDir(), Guard: makeGuard()})
		for _, bad := range []string{"2001:db8::/48", "2001:db8::1/128", "198.51.100.0/24"} {
			res := reg.Execute(ctx, core.ToolCall{
				ID:        "bad-" + bad,
				Name:      "firewall_action",
				Arguments: fmt.Sprintf(`{"op":"block_ip","ip":%q}`, bad),
			}, true)
			if !res.IsError {
				t.Errorf("expected disallowed CIDR %q rejected, got %+v", bad, res)
			}
		}
	})

	// 5. crowdsec_ban uses --range for IPv6 /64 CIDR and --ip for concrete single IP (including undo reverter).
	t.Run("crowdsec_ban_uses_range_for_cidr_and_ip_for_single", func(t *testing.T) {
		avail = map[string]bool{"cscli": true}
		csListOut = "null\n"
		calls = nil
		tmp := t.TempDir()
		j := policy.NewJournal(tmp, nil, 5)
		j.SetUseSystemdRun(false)
		defer j.Close()
		reg := newTestRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

		resCIDR := reg.Execute(ctx, core.ToolCall{
			ID:        "cs-v6-cidr",
			Name:      "crowdsec_ban",
			Arguments: `{"ip":"2001:db8:cafe:44::55/64","duration":"4h","reason":"ssh v6 flood"}`,
		}, true)
		if resCIDR.IsError {
			t.Fatalf("crowdsec_ban /64 failed: %+v", resCIDR)
		}
		var out struct {
			ActionID string `json:"action_id"`
			IP       string `json:"ip"`
		}
		_ = json.Unmarshal([]byte(resCIDR.Content), &out)
		if out.IP != "2001:db8:cafe:44::/64" {
			t.Fatalf("crowdsec_ban ip = %q, want canonical /64", out.IP)
		}
		var csCmds []string
		for _, c := range calls {
			if c.name == "cscli" {
				csCmds = append(csCmds, c.args)
			}
		}
		if !slices.Contains(csCmds, "decisions add --range 2001:db8:cafe:44::/64 --duration 4h --reason ssh v6 flood") {
			t.Fatalf("expected cscli decisions add --range, got %v", csCmds)
		}
		calls = nil
		if _, err := j.UndoAction(ctx, out.ActionID); err != nil {
			t.Fatalf("undo crowdsec_ban /64: %v", err)
		}
		if !hasCall("cscli", "decisions delete --range 2001:db8:cafe:44::/64") {
			t.Fatalf("expected cscli decisions delete --range on undo, got %+v", calls)
		}

		calls = nil
		resSingle := reg.Execute(ctx, core.ToolCall{
			ID:        "cs-v6-single",
			Name:      "crowdsec_ban",
			Arguments: `{"ip":"2001:db8:cafe:44::55","duration":"4h"}`,
		}, true)
		if resSingle.IsError {
			t.Fatalf("crowdsec_ban single IPv6 failed: %+v", resSingle)
		}
		if !hasCall("cscli", "decisions add --ip 2001:db8:cafe:44::55") {
			t.Fatalf("expected cscli decisions add --ip for single IPv6, got %+v", calls)
		}
	})
}
