package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"vigil/internal/config"
	"vigil/internal/core"
	"vigil/internal/policy"
)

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
		reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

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
		reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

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
		reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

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
		reg := NewRegistry(Deps{NodeID: "n1", DataDir: t.TempDir(), Guard: makeGuard()})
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
		reg := NewRegistry(Deps{NodeID: "n1", DataDir: tmp, Guard: makeGuard(), Journal: j})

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
