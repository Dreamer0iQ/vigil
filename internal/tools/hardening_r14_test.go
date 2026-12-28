package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"vigil/internal/policy"
	"vigil/internal/store"
)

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

	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Store: st, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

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
	regNoGuard := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Journal: j})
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
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: guard, Journal: j})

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
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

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

func TestPatchPackageDefaultTimeoutFiveMinutes(t *testing.T) {
	if defaultPatchPackageTimeout != 5*time.Minute {
		t.Fatalf("defaultPatchPackageTimeout = %v, want 5m", defaultPatchPackageTimeout)
	}
	origLook := lookPathFn
	origRun := runCmdFn
	origPS := isProtectSystemFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runCmdFn = origRun
		isProtectSystemFn = origPS
	})

	isProtectSystemFn = func() bool { return false }
	lookPathFn = func(file string) (string, error) {
		if file == "apk" {
			return "/sbin/apk", nil
		}
		return "", os.ErrNotExist
	}
	var upgradeRemaining time.Duration
	runCmdFn = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		isRealAPKUpgrade := (name == "apk" && len(args) > 0 && args[0] == "upgrade" && !slices.Contains(args, "--simulate")) ||
			(name == "env" && slices.Contains(args, "apk") && slices.Contains(args, "upgrade") && !slices.Contains(args, "--simulate"))
		if isRealAPKUpgrade {
			dl, ok := ctx.Deadline()
			if !ok {
				return nil, fmt.Errorf("missing deadline")
			}
			upgradeRemaining = time.Until(dl)
			return []byte("OK: 1 upgraded"), nil
		}
		if name == "env" && slices.Contains(args, "--simulate") {
			return []byte("(1/1) Upgrading openssl (3.0 -> 3.0.1)\n"), nil
		}
		return []byte("openssl-3.0"), nil
	}

	tmp := t.TempDir()
	j := policy.NewJournal(tmp, nil, 5)
	j.SetUseSystemdRun(false)
	defer j.Close()
	reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: policy.NewGuard(config.DefaultConfig()), Journal: j})

	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "pp-timeout",
		Name:      "patch_package",
		Arguments: `{"package":"openssl"}`,
	}, true)
	if res.IsError {
		t.Fatalf("patch_package failed: %+v", res)
	}
	if upgradeRemaining < 4*time.Minute+30*time.Second || upgradeRemaining > 5*time.Minute+5*time.Second {
		t.Fatalf("patch_package default deadline remaining = %v, want ~5m", upgradeRemaining)
	}
}

func TestDiskHygieneMapsScannerErrHasOpenFailClosedAndCrossUIDOverflow(t *testing.T) {
	origMaxTok := mapsScannerMaxTokenBytes
	origRoot := diskHygieneFSRoot
	origScan := scanOpenFilesFn
	origRead := readOpenFDsFn
	origNow := diskHygieneNowFn
	t.Cleanup(func() {
		mapsScannerMaxTokenBytes = origMaxTok
		diskHygieneFSRoot = origRoot
		scanOpenFilesFn = origScan
		readOpenFDsFn = origRead
		diskHygieneNowFn = origNow
	})

	// 1. Overlong line in /proc/<pid>/maps triggers scanner.Err() -> snap.truncated = true (fail closed).
	mapsScannerMaxTokenBytes = 4096
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "7777", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	hugeLine := "7f0000000000-7f0000001000 r--p 00000000 08:01 12345 /tmp/" + strings.Repeat("a", 5000) + "\n"
	if err := os.WriteFile(filepath.Join(procDir, "7777", "maps"), []byte(hugeLine), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := collectOpenFilesCtx(context.Background(), procDir, 100)
	if !snap.truncated {
		t.Fatal("expected collectOpenFilesCtx to fail closed (truncated=true) on /proc/<pid>/maps scanner.Err()")
	}

	// 2. hasOpenOrMappedFileAtFD fails closed on invalid dirfd (readdir error) and unreadable subdir (EACCES).
	if hit, found := hasOpenOrMappedFileAtFD(context.Background(), -1, "/root/.cache/pip", 0, openFileSnapshot{}, 0); !found || hit == "" {
		t.Fatalf("expected hasOpenOrMappedFileAtFD to fail closed on readdir error, got hit=%q found=%v", hit, found)
	}
	if os.Getuid() != 0 {
		dir := t.TempDir()
		sub := filepath.Join(dir, "locked")
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sub, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sub, 0o700) })

		fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		var rootSt syscall.Stat_t
		if err := syscall.Fstat(fd, &rootSt); err != nil {
			t.Fatal(err)
		}
		if _, found := hasOpenOrMappedFileAtFD(context.Background(), fd, "/root/.cache/pip", statDevUint64(&rootSt), openFileSnapshot{}, 0); !found {
			t.Fatal("expected hasOpenOrMappedFileAtFD to fail closed on EACCES opening subdir")
		}
	}

	// 3. Cross-UID overflow: when a NON-SELF UID (e.g. 9999) overflows open-FD cap,
	//    stale /tmp files owned by current UID MUST NOT be deleted or counted as reclaimable!
	fsRoot := t.TempDir()
	tmpDir := filepath.Join(fsRoot, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleFile := filepath.Join(tmpDir, "cross-uid-stale.dat")
	if err := os.WriteFile(staleFile, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(20 * 24 * time.Hour)
	oldTime := time.Now().Add(-15 * 24 * time.Hour)
	if err := os.Chtimes(staleFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	diskHygieneFSRoot = fsRoot
	diskHygieneNowFn = func() time.Time { return now }
	otherUID := uint32(os.Getuid()) + 999
	scanOpenFilesFn = func(_ context.Context) openFileSnapshot {
		return openFileSnapshot{
			paths:          map[string]struct{}{},
			devInos:        map[fileDevIno]struct{}{},
			overflowedUIDs: map[uint32]struct{}{otherUID: {}},
			truncated:      false,
		}
	}
	removed, skipped, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil {
		t.Fatalf("cleanStaleTmp: %v", err)
	}
	if removed != 0 || skipped < 1 {
		t.Fatalf("cross-UID overflow allowed deletion or missed skip! removed=%d skipped=%d", removed, skipped)
	}
	if _, err := os.Stat(staleFile); err != nil {
		t.Fatalf("stale /tmp file was deleted despite non-self UID overflow: %v", err)
	}
	// Positive control: once overflow clears, the stale file IS cleanly removed.
	scanOpenFilesFn = func(_ context.Context) openFileSnapshot {
		return openFileSnapshot{
			paths:          map[string]struct{}{},
			devInos:        map[fileDevIno]struct{}{},
			overflowedUIDs: map[uint32]struct{}{},
			truncated:      false,
		}
	}
	removed2, _, err := cleanStaleTmp(context.Background(), "/tmp", 7)
	if err != nil || removed2 != 1 {
		t.Fatalf("positive control cleanStaleTmp without overflow = (%d, %v), want (1, nil)", removed2, err)
	}
}

func TestReadOnlyDeniedPathsAndReadLogsKeepsTail(t *testing.T) {
	// 1. htpasswd, .htpasswd, and *.env denied in BOTH isDeniedConfigName and isDeniedEvidencePath.
	for _, p := range []string{
		"/etc/nginx/htpasswd",
		"/etc/nginx/.htpasswd",
		"/etc/nginx/admin.htpasswd",
		"/etc/nginx/prod.env",
		"/etc/caddy/app.env",
		"/etc/systemd/system/service.env.local",
		"/tmp/staging.env",
	} {
		if !isDeniedEvidencePath(p) {
			t.Fatalf("expected isDeniedEvidencePath(%q) = true", p)
		}
		if !isDeniedConfigName(p) {
			t.Fatalf("expected isDeniedConfigName(%q) = true", p)
		}
	}

	// 2. limitedWriter preserves the TAIL (newest bytes) instead of discarding the tail.
	lw := &limitedWriter{max: 32}
	_, _ = lw.Write([]byte("OLD_HEAD_DATA_000000000000000000"))
	_, _ = lw.Write([]byte("MIDDLE_DATA_11111111111111111111"))
	_, _ = lw.Write([]byte("NEWEST_TAIL_9999"))
	if !lw.truncated || lw.buf.Len() != 32 {
		t.Fatalf("limitedWriter len=%d truncated=%v, want 32/true", lw.buf.Len(), lw.truncated)
	}
	if !strings.HasSuffix(lw.buf.String(), "NEWEST_TAIL_9999") {
		t.Fatalf("limitedWriter discarded tail! got %q", lw.buf.String())
	}
	if strings.Contains(lw.buf.String(), "OLD_HEAD_DATA") {
		t.Fatalf("limitedWriter kept old head instead of tail! got %q", lw.buf.String())
	}

	// 3. read_logs through Registry.Execute keeps the NEWEST tail lines when output exceeds 16KB!
	origLook := lookPathFn
	origJctl := runJournalctlFn
	t.Cleanup(func() {
		lookPathFn = origLook
		runJournalctlFn = origJctl
	})
	lookPathFn = func(file string) (string, error) {
		if file == "journalctl" {
			return "/usr/bin/journalctl", nil
		}
		return "", os.ErrNotExist
	}
	var sb strings.Builder
	sb.WriteString("FIRST_OLDEST_LINE_0001\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "line-%04d %s\n", i, strings.Repeat("x", 60))
	}
	sb.WriteString("FINAL_NEWEST_ERROR_LINE_9999\n")
	bigLogs := sb.String()
	runJournalctlFn = func(_ context.Context, _ ...string) ([]byte, error) {
		return []byte(bigLogs), nil
	}

	reg := NewRegistry(Deps{NodeID: "n1"})
	res := reg.Execute(context.Background(), core.ToolCall{
		ID:        "rl-tail",
		Name:      "read_logs",
		Arguments: `{"unit":"nginx.service","lines":200}`,
	}, false)
	if res.IsError {
		t.Fatalf("read_logs failed: %+v", res)
	}
	if !strings.Contains(res.Content, "FINAL_NEWEST_ERROR_LINE_9999") {
		t.Fatalf("read_logs truncated away the newest tail line! content tail=%q", res.Content[max(0, len(res.Content)-200):])
	}
	if strings.Contains(res.Content, "FIRST_OLDEST_LINE_0001") {
		t.Fatal("read_logs kept oldest line instead of tail")
	}
}
