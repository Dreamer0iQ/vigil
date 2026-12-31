package actions

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"vigil/internal/core"
	"vigil/internal/policy"
)

var reUFWV6RuleLine = regexp.MustCompile(`^\[\s*(\d+)\]\s+.*\(v6\)`)

type firewallStep struct {
	Kind  string `json:"kind"` // "ufw", "nft", "iptables_input", "docker_user"
	Bin   string `json:"bin,omitempty"`
	Op    string `json:"op"` // "block_ip", "unblock_ip", "close_port", "open_port"
	IP    string `json:"ip,omitempty"`
	Port  int    `json:"port,omitempty"`
	Proto string `json:"proto,omitempty"` // "tcp", "udp", or "both"
}

type firewallPreexistence struct {
	AllPresent bool
	AnyPresent bool
	Rules      map[string]bool
}

func (e execEnv) runIPTablesCmd(ctx context.Context, bin string, args ...string) ([]byte, error) {
	full := make([]string, 0, len(args)+2)
	full = append(full, "-w", "5")
	full = append(full, args...)
	return e.run(ctx, bin, full...)
}

func ufwRuleKey(op, proto string) string {
	if op == "close_port" || op == "open_port" {
		return "ufw:close_port:" + proto
	}
	return "ufw:block_ip"
}

func nftRuleKey(op, proto string) string {
	if op == "close_port" || op == "open_port" {
		return "nft:close_port:" + proto
	}
	return "nft:block_ip"
}

func iptablesInputRuleKey(bin, op, proto string) string {
	if op == "close_port" || op == "open_port" {
		return fmt.Sprintf("iptables_input:%s:close_port:%s", bin, proto)
	}
	return fmt.Sprintf("iptables_input:%s:block_ip", bin)
}

func dockerUserRuleKey(bin, op, proto string) string {
	if op == "close_port" || op == "open_port" {
		return fmt.Sprintf("docker_user:%s:close_port:%s", bin, proto)
	}
	return fmt.Sprintf("docker_user:%s:block_ip", bin)
}

func registerFirewallActionTool(r core.ToolRegistry, deps Deps, env execEnv) {
	// 3. firewall_action (arms Dead-Man's Switch on blocking/closing ops)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "firewall_action",
			Description: "Block/unblock an IP (IPv4/IPv6) or close a port (tcp/udp/both) via ufw, nftables (input + vigil_forward), or iptables/ip6tables (plus DOCKER-USER). Automatically arms the Dead-Man's Switch rollback timer on blocking ops.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["block_ip","unblock_ip","close_port"]},
					"ip":{"type":"string"},
					"port":{"type":"integer"},
					"proto":{"type":"string","enum":["tcp","udp","both"],"description":"transport protocol for close_port (default tcp)"},
					"incident_id":{"type":"string"}
				},
				"required":["op"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op         string `json:"op"`
				IP         string `json:"ip"`
				Port       int    `json:"port"`
				Proto      string `json:"proto"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "block_ip", "unblock_ip", "close_port") {
				return "", fmt.Errorf("unsupported firewall op %q", p.Op)
			}
			var target string
			var proto string
			if p.Op == "close_port" {
				if p.Port <= 0 || p.Port > 65535 {
					return "", fmt.Errorf("invalid port %d", p.Port)
				}
				var protoErr error
				proto, protoErr = normalizeFirewallProto(p.Proto)
				if protoErr != nil {
					return "", protoErr
				}
				target = strconv.Itoa(p.Port)
			} else if canonical, _, _, ok := policy.NormalizeBlockTarget(p.IP); !ok {
				return "", fmt.Errorf("invalid IP or IPv6 /64 CIDR %q", p.IP)
			} else {
				p.IP = canonical
				target = p.IP
			}

			if deps.Guard != nil {
				checkParams := map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port}
				if proto != "" {
					checkParams["proto"] = proto
				}
				if err := deps.Guard.CheckAction("firewall_action", target, checkParams); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}

			backend := env.detectFirewallBackend(ctx)
			pre := env.inspectFirewallPreexistence(ctx, backend, p.Op, p.IP, p.Port, proto)

			armDeadman := p.Op != "unblock_ip"
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				paramsMeta := map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port}
				snapMeta := map[string]any{
					"op":      p.Op,
					"ip":      p.IP,
					"port":    p.Port,
					"backend": backend,
				}
				if p.Op == "unblock_ip" {
					snapMeta["had_block"] = pre.AnyPresent
					if len(pre.Rules) > 0 {
						snapMeta["had_rules"] = pre.Rules
					}
				} else {
					snapMeta["preexisting"] = pre.AllPresent
					if len(pre.Rules) > 0 {
						snapMeta["preexisting_rules"] = pre.Rules
					}
				}
				if proto != "" {
					paramsMeta["proto"] = proto
					snapMeta["proto"] = proto
				}
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "firewall_action", target,
					paramsMeta,
					snapMeta,
					armDeadman,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing firewall_action without rollback protection): %w", jErr)
				}
			}

			var skipRules map[string]bool
			if p.Op != "unblock_ip" {
				skipRules = pre.Rules
			}
			out, applied, err := env.applyFirewallTracked(ctx, backend, p.Op, p.IP, p.Port, proto, skipRules, false)
			if err != nil {
				if len(applied) > 0 {
					rbErr := env.rollbackFirewallSteps(ctx, applied)
					if rbErr != nil {
						// Partial state may still be enforced on the host!
						// DO NOT call Journal.MarkFailed (which would disarm Dead-Man and block UndoAction).
						// Keep ActionStatusApplied with Dead-Man ACTIVE so operator undo or auto-revert can recover.
						return out, fmt.Errorf(
							"firewall_action %s partially applied (%d sub-step(s) succeeded before error: %w); compensating rollback failed (%v); action %s remains in applied state with Dead-Man's Switch and undo active",
							p.Op, len(applied), err, rbErr, recordID(rec),
						)
					}
					if deps.Journal != nil && rec != nil {
						_ = deps.Journal.MarkFailed(ctx, rec.ID)
					} else if deps.Store != nil && rec != nil {
						_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
					}
					return out, fmt.Errorf("firewall_action %s failed after %d partial step(s) (compensating rollback succeeded): %w", p.Op, len(applied), err)
				}
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return out, err
			}
			resp := map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"op":            p.Op,
				"target":        target,
				"backend":       backend,
				"deadman_armed": armDeadman && rec != nil,
				"output":        out,
			}
			if proto != "" {
				resp["proto"] = proto
			}
			return mustJSON(resp), nil
		},
	})
}

func registerFirewallReverter(j *policy.Journal, guard core.PolicyGuard, env execEnv) {
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op               string          `json:"op"`
			IP               string          `json:"ip"`
			Port             int             `json:"port"`
			Proto            string          `json:"proto"`
			Backend          string          `json:"backend"`
			Preexisting      bool            `json:"preexisting"`
			PreexistingRules map[string]bool `json:"preexisting_rules"`
			HadBlock         *bool           `json:"had_block"`
			HadRules         map[string]bool `json:"had_rules"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		switch snap.Op {
		case "block_ip":
			canonical, _, _, ok := policy.NormalizeBlockTarget(snap.IP)
			if !ok {
				return fmt.Errorf("%w: invalid IP in firewall_action snapshot: %q", policy.ErrActionNotUndoable, snap.IP)
			}
			if guard != nil {
				if err := guard.CheckAction("firewall_action", canonical, map[string]any{"op": "block_ip", "ip": canonical}); err != nil {
					return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
				}
				if err := guard.CheckAction("firewall_action", canonical, map[string]any{"op": "unblock_ip", "ip": canonical}); err != nil {
					return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
				}
			}
			if snap.Preexisting {
				// Operator already had all applicable rules in place before vigil ran; do not delete them.
				return nil
			}
			_, _, err := env.applyFirewallTracked(ctx, snap.Backend, "unblock_ip", canonical, 0, "", snap.PreexistingRules, true)
			return err
		case "unblock_ip":
			canonical, _, _, ok := policy.NormalizeBlockTarget(snap.IP)
			if !ok {
				return fmt.Errorf("%w: invalid IP in firewall_action snapshot: %q", policy.ErrActionNotUndoable, snap.IP)
			}
			if guard != nil {
				// Reverting unblock_ip re-applies a block_ip rule; must satisfy block_ip PolicyGuard invariants.
				if err := guard.CheckAction("firewall_action", canonical, map[string]any{"op": "block_ip", "ip": canonical}); err != nil {
					return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
				}
			}
			if snap.HadBlock != nil && !*snap.HadBlock {
				// Original unblock_ip was a no-op (IP was not blocked); never apply a brand-new DENY on undo.
				return nil
			}
			if len(snap.HadRules) > 0 {
				return env.reapplyOnlyBlockedRules(ctx, snap.Backend, canonical, snap.HadRules)
			}
			_, _, err := env.applyFirewallTracked(ctx, snap.Backend, "block_ip", canonical, 0, "", nil, false)
			return err
		case "close_port":
			if snap.Port <= 0 || snap.Port > 65535 {
				return fmt.Errorf("%w: invalid port in firewall_action snapshot: %d", policy.ErrActionNotUndoable, snap.Port)
			}
			proto, err := normalizeFirewallProto(snap.Proto)
			if err != nil {
				return fmt.Errorf("%w: invalid proto in firewall_action snapshot: %v", policy.ErrActionNotUndoable, err)
			}
			if guard != nil {
				if err := guard.CheckAction("firewall_action", strconv.Itoa(snap.Port), map[string]any{"op": "close_port", "port": snap.Port, "proto": proto}); err != nil {
					return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
				}
				if err := guard.CheckAction("firewall_action", strconv.Itoa(snap.Port), map[string]any{"op": "open_port", "port": snap.Port, "proto": proto}); err != nil {
					return fmt.Errorf("%w: policy denied revert: %w", policy.ErrActionNotUndoable, err)
				}
			}
			if snap.Preexisting {
				return nil
			}
			_, _, err = env.applyFirewallTracked(ctx, snap.Backend, "open_port", "", snap.Port, proto, snap.PreexistingRules, true)
			return err
		default:
			return fmt.Errorf("%w: unsupported firewall_action op in snapshot: %q", policy.ErrActionNotUndoable, snap.Op)
		}
	})
}

func (e execEnv) reapplyOnlyBlockedRules(ctx context.Context, preferredBackend, ip string, hadRules map[string]bool) error {
	backend := strings.ToLower(strings.TrimSpace(preferredBackend))
	if backend == "" {
		backend = e.detectFirewallBackend(ctx)
	}
	isV6 := isIPv6Target(ip)
	bin := "iptables"
	if isV6 {
		bin = "ip6tables"
	}
	var errs []error
	switch backend {
	case "ufw":
		if hadRules[ufwRuleKey("block_ip", "")] {
			if _, err := e.applyUFW(ctx, "block_ip", ip, 0, isV6, ""); err != nil {
				errs = append(errs, err)
			}
		}
		if hadRules[dockerUserRuleKey(bin, "block_ip", "")] {
			if _, _, err := e.applyDockerUserForBinTracked(ctx, bin, "block_ip", ip, 0, "", nil, false); err != nil {
				errs = append(errs, err)
			}
		}
	case "nft":
		if hadRules[nftRuleKey("block_ip", "")] {
			if _, _, err := e.applyNFTablesTracked(ctx, "block_ip", ip, 0, isV6, "", nil, false); err != nil {
				errs = append(errs, err)
			}
		}
		if hadRules[dockerUserRuleKey(bin, "block_ip", "")] {
			if _, _, err := e.applyDockerUserForBinTracked(ctx, bin, "block_ip", ip, 0, "", nil, false); err != nil {
				errs = append(errs, err)
			}
		}
	case "iptables":
		if hadRules[iptablesInputRuleKey(bin, "block_ip", "")] {
			if _, err := e.look(bin); err == nil {
				if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
					if _, err := e.runIPTablesCmd(ctx, bin, "-I", "INPUT", "-s", ip, "-j", "DROP"); err != nil {
						errs = append(errs, err)
					}
				}
			}
		}
		if hadRules[dockerUserRuleKey(bin, "block_ip", "")] {
			if _, _, err := e.applyDockerUserForBinTracked(ctx, bin, "block_ip", ip, 0, "", nil, false); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func isIPv6Target(ip string) bool {
	_, _, isV6, ok := policy.NormalizeBlockTarget(ip)
	return ok && isV6
}

func nftIPSetTarget(ip string, isV6 bool) nftSetTarget {
	if isV6 && strings.Contains(ip, "/") {
		return nftSetTarget{
			setName:     "blocked_v6_cidr",
			setType:     "ipv6_addr",
			setFlags:    "flags interval;",
			inputExpr:   "ip6 saddr @blocked_v6_cidr drop",
			forwardExpr: "ip6 saddr @blocked_v6_cidr drop",
			elem:        ip,
		}
	}
	if isV6 {
		return nftSetTarget{
			setName:     "blocked_v6",
			setType:     "ipv6_addr",
			inputExpr:   "ip6 saddr @blocked_v6 drop",
			forwardExpr: "ip6 saddr @blocked_v6 drop",
			elem:        ip,
		}
	}
	return nftSetTarget{
		setName:     "blocked_v4",
		setType:     "ipv4_addr",
		inputExpr:   "ip saddr @blocked_v4 drop",
		forwardExpr: "ip saddr @blocked_v4 drop",
		elem:        ip,
	}
}

// isUFWActive reports whether ufw is installed AND actively enforcing rules.
// If ufw is installed but disabled ("Status: inactive"), callers fall through to nft/iptables.
func (e execEnv) isUFWActive(ctx context.Context) bool {
	if _, err := e.look("ufw"); err != nil {
		return false
	}
	out, err := e.run(ctx, "ufw", "status")
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Status: active")
}

func (e execEnv) detectFirewallBackend(ctx context.Context) string {
	if e.isUFWActive(ctx) {
		return "ufw"
	}
	if _, err := e.look("nft"); err == nil {
		return "nft"
	}
	if _, err := e.look("iptables"); err == nil {
		return "iptables"
	}
	if _, err := e.look("ip6tables"); err == nil {
		return "iptables"
	}
	return ""
}

func (e execEnv) dockerUserChainExists(ctx context.Context, bin string) bool {
	if _, err := e.look(bin); err != nil {
		return false
	}
	_, err := e.runIPTablesCmd(ctx, bin, "-L", "DOCKER-USER", "-n")
	return err == nil
}

func (e execEnv) inspectDockerUserPreexistence(ctx context.Context, op, ip string, port int, proto string, rules map[string]bool) (checked, present int) {
	switch op {
	case "block_ip":
		bin := "iptables"
		if isIPv6Target(ip) {
			bin = "ip6tables"
		}
		if !e.dockerUserChainExists(ctx, bin) {
			return 0, 0
		}
		checked++
		if _, err := e.runIPTablesCmd(ctx, bin, "-C", "DOCKER-USER", "-s", ip, "-j", "DROP"); err == nil {
			rules[dockerUserRuleKey(bin, "block_ip", "")] = true
			present++
		}
	case "close_port":
		portStr := strconv.Itoa(port)
		for _, bin := range []string{"iptables", "ip6tables"} {
			if !e.dockerUserChainExists(ctx, bin) {
				continue
			}
			for _, pr := range expandFirewallProtos(proto) {
				checked++
				if _, err := e.runIPTablesCmd(ctx, bin, "-C", "DOCKER-USER", "-m", "conntrack", "--ctstate", "DNAT", "-p", pr, "--dport", portStr, "-j", "DROP"); err == nil {
					rules[dockerUserRuleKey(bin, "close_port", pr)] = true
					present++
				}
			}
		}
	}
	return checked, present
}

func (e execEnv) inspectFirewallPreexistence(ctx context.Context, backend, op, ip string, port int, proto string) firewallPreexistence {
	checkOp := op
	if op == "unblock_ip" {
		checkOp = "block_ip"
	}
	if checkOp != "block_ip" && checkOp != "close_port" {
		return firewallPreexistence{}
	}

	rules := make(map[string]bool)
	checked := 0
	present := 0

	switch backend {
	case "ufw":
		out, err := e.run(ctx, "ufw", "status")
		statusStr := ""
		if err == nil {
			statusStr = string(out)
		}
		if checkOp == "block_ip" {
			checked++
			if statusStr != "" && ufwStatusHasDenyRule(statusStr, "block_ip", ip, 0, "") {
				rules[ufwRuleKey("block_ip", "")] = true
				present++
			}
		} else if checkOp == "close_port" {
			for _, pr := range expandFirewallProtos(proto) {
				checked++
				if statusStr != "" && ufwStatusHasDenyRule(statusStr, "close_port", "", port, pr) {
					rules[ufwRuleKey("close_port", pr)] = true
					present++
				}
			}
		}
		dc, dp := e.inspectDockerUserPreexistence(ctx, checkOp, ip, port, proto, rules)
		checked += dc
		present += dp

	case "nft":
		if checkOp == "block_ip" {
			setName := nftIPSetTarget(ip, isIPv6Target(ip)).setName
			checked++
			if _, err := e.run(ctx, "nft", "get", "element", "inet", "vigil", setName, fmt.Sprintf("{ %s }", ip)); err == nil {
				rules[nftRuleKey("block_ip", "")] = true
				present++
			}
		} else if checkOp == "close_port" {
			for _, pr := range expandFirewallProtos(proto) {
				setName := "blocked_ports"
				if pr == "udp" {
					setName = "blocked_udp_ports"
				}
				checked++
				if _, err := e.run(ctx, "nft", "get", "element", "inet", "vigil", setName, fmt.Sprintf("{ %d }", port)); err == nil {
					rules[nftRuleKey("close_port", pr)] = true
					present++
				}
			}
		}
		dc, dp := e.inspectDockerUserPreexistence(ctx, checkOp, ip, port, proto, rules)
		checked += dc
		present += dp

	case "iptables":
		if checkOp == "block_ip" {
			bin := "iptables"
			if isIPv6Target(ip) {
				bin = "ip6tables"
			}
			if _, err := e.look(bin); err == nil {
				checked++
				if _, err := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); err == nil {
					rules[iptablesInputRuleKey(bin, "block_ip", "")] = true
					present++
				}
			}
		} else if checkOp == "close_port" {
			portStr := strconv.Itoa(port)
			for _, bin := range []string{"iptables", "ip6tables"} {
				if _, err := e.look(bin); err != nil {
					continue
				}
				for _, pr := range expandFirewallProtos(proto) {
					checked++
					if _, err := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP"); err == nil {
						rules[iptablesInputRuleKey(bin, "close_port", pr)] = true
						present++
					}
				}
			}
		}
		dc, dp := e.inspectDockerUserPreexistence(ctx, checkOp, ip, port, proto, rules)
		checked += dc
		present += dp
	}

	return firewallPreexistence{
		AllPresent: checked > 0 && present == checked,
		AnyPresent: present > 0,
		Rules:      rules,
	}
}

func sameFirewallIP(a, b string) bool {
	sa := strings.Trim(strings.TrimSpace(a), "[]")
	sb := strings.Trim(strings.TrimSpace(b), "[]")
	if sa == sb {
		return true
	}
	ca, _, _, okA := policy.NormalizeBlockTarget(sa)
	cb, _, _, okB := policy.NormalizeBlockTarget(sb)
	if okA && okB {
		return ca == cb
	}
	return false
}

// ufwStatusHasDenyRule parses `ufw status` output and checks whether an INBOUND DENY rule
// (explicit `DENY IN` or default `DENY`, strictly rejecting `DENY OUT` and `DENY FWD`)
// already covers the target IP (for block_ip) or port/proto (for close_port).
func ufwStatusHasDenyRule(statusOut, op, ip string, port int, proto string) bool {
	if op == "close_port" && strings.EqualFold(strings.TrimSpace(proto), "both") {
		return ufwStatusHasDenyRule(statusOut, "close_port", "", port, "tcp") &&
			ufwStatusHasDenyRule(statusOut, "close_port", "", port, "udp")
	}

	scanner := bufio.NewScanner(strings.NewReader(statusOut))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if !strings.Contains(line, "DENY") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		denyIdx := -1
		for i, f := range fields {
			if f == "DENY" {
				denyIdx = i
				break
			}
		}
		if denyIdx <= 0 {
			continue
		}

		// Verify direction: UFW defaults to IN when omitted; reject OUT / FWD / ROUTED.
		fromStart := denyIdx + 1
		if fromStart < len(fields) {
			switch strings.ToUpper(fields[fromStart]) {
			case "IN":
				fromStart++
			case "OUT", "FWD", "ROUTED":
				continue
			}
		}
		toFields := fields[:denyIdx]
		if fromStart >= len(fields) {
			continue
		}
		fromFields := fields[fromStart:]

		if op == "block_ip" && ip != "" {
			if len(toFields) >= 1 && strings.EqualFold(toFields[0], "Anywhere") &&
				len(fromFields) >= 1 && sameFirewallIP(fromFields[0], ip) {
				return true
			}
		}
		if op == "close_port" && port > 0 {
			if len(fromFields) == 0 || !strings.EqualFold(fromFields[0], "Anywhere") {
				continue
			}
			portStr := strconv.Itoa(port)
			wantSpec := portStr
			normProto := strings.ToLower(strings.TrimSpace(proto))
			if normProto == "tcp" || normProto == "udp" {
				wantSpec = fmt.Sprintf("%d/%s", port, normProto)
			}
			if toFields[0] == wantSpec || toFields[0] == portStr {
				return true
			}
		}
	}
	return false
}

func normalizeFirewallProto(proto string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		return "tcp", nil
	}
	switch p {
	case "tcp", "udp", "both":
		return p, nil
	default:
		return "", fmt.Errorf("unsupported firewall proto %q (expected tcp, udp, or both)", proto)
	}
}

func expandFirewallProtos(proto string) []string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp":
		return []string{"udp"}
	case "both":
		return []string{"tcp", "udp"}
	default:
		return []string{"tcp"}
	}
}

func isIPTablesRuleAbsentErr(out []byte, err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(string(out) + " " + err.Error())
	if strings.Contains(msg, "lock") || strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "temporarily") || strings.Contains(msg, "permission") {
		return false
	}
	return strings.Contains(msg, "bad rule") ||
		strings.Contains(msg, "does a matching rule exist") ||
		strings.Contains(msg, "no chain") ||
		strings.Contains(msg, "not present") ||
		strings.Contains(msg, "absent") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "doesn't exist")
}

func isNFTElementAbsentErr(out []byte, err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(string(out) + " " + err.Error())
	if strings.Contains(msg, "lock") || strings.Contains(msg, "timeout") || strings.Contains(msg, "permission") {
		return false
	}
	return strings.Contains(msg, "not found") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "element does not exist")
}

func invertFirewallOp(op string) string {
	switch op {
	case "block_ip":
		return "unblock_ip"
	case "unblock_ip":
		return "block_ip"
	case "close_port":
		return "open_port"
	case "open_port":
		return "close_port"
	default:
		return ""
	}
}

func (e execEnv) rollbackFirewallSteps(ctx context.Context, applied []firewallStep) error {
	var errs []error
	for i := len(applied) - 1; i >= 0; i-- {
		step := applied[i]
		invOp := invertFirewallOp(step.Op)
		if invOp == "" {
			continue
		}
		isV6 := isIPv6Target(step.IP)
		switch step.Kind {
		case "ufw":
			if _, err := e.applyUFW(ctx, invOp, step.IP, step.Port, isV6, step.Proto); err != nil {
				errs = append(errs, fmt.Errorf("rollback ufw %s: %w", invOp, err))
			}
		case "nft":
			if _, _, err := e.applyNFTablesTracked(ctx, invOp, step.IP, step.Port, isV6, step.Proto, nil, true); err != nil {
				errs = append(errs, fmt.Errorf("rollback nft %s: %w", invOp, err))
			}
		case "iptables_input":
			if err := e.applySingleIPTablesInput(ctx, step.Bin, invOp, step.IP, step.Port, step.Proto, true); err != nil {
				errs = append(errs, fmt.Errorf("rollback %s INPUT %s: %w", step.Bin, invOp, err))
			}
		case "docker_user":
			if _, _, err := e.applyDockerUserForBinTracked(ctx, step.Bin, invOp, step.IP, step.Port, step.Proto, nil, true); err != nil {
				errs = append(errs, fmt.Errorf("rollback %s DOCKER-USER %s: %w", step.Bin, invOp, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (e execEnv) applySingleIPTablesInput(ctx context.Context, bin, op, ip string, port int, proto string, ignoreAbsent bool) error {
	if _, err := e.look(bin); err != nil {
		return fmt.Errorf("no supported firewall CLI (ufw/nft/%s) available", bin)
	}
	switch op {
	case "block_ip":
		if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
			if _, err := e.runIPTablesCmd(ctx, bin, "-I", "INPUT", "-s", ip, "-j", "DROP"); err != nil {
				return err
			}
		}
		return nil
	case "unblock_ip":
		if ignoreAbsent {
			if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
				if isIPTablesRuleAbsentErr(checkOut, checkErr) {
					return nil
				}
				return checkErr
			}
		}
		_, err := e.runIPTablesCmd(ctx, bin, "-D", "INPUT", "-s", ip, "-j", "DROP")
		return err
	case "close_port":
		portStr := strconv.Itoa(port)
		if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", proto, "--dport", portStr, "-j", "DROP"); checkErr != nil {
			if _, err := e.runIPTablesCmd(ctx, bin, "-I", "INPUT", "!", "-i", "lo", "-p", proto, "--dport", portStr, "-j", "DROP"); err != nil {
				return err
			}
		}
		return nil
	case "open_port":
		portStr := strconv.Itoa(port)
		if ignoreAbsent {
			if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", proto, "--dport", portStr, "-j", "DROP"); checkErr != nil {
				if isIPTablesRuleAbsentErr(checkOut, checkErr) {
					return nil
				}
				return checkErr
			}
		}
		_, err := e.runIPTablesCmd(ctx, bin, "-D", "INPUT", "!", "-i", "lo", "-p", proto, "--dport", portStr, "-j", "DROP")
		return err
	default:
		return fmt.Errorf("unsupported firewall op %q", op)
	}
}

func applyFirewall(ctx context.Context, op, ip string, port int) (string, error) {
	return applyFirewallProto(ctx, op, ip, port, "tcp")
}

func applyFirewallProto(ctx context.Context, op, ip string, port int, proto string) (string, error) {
	return applyFirewallProtoWithBackend(ctx, "", op, ip, port, proto)
}

func applyFirewallProtoWithBackend(ctx context.Context, preferredBackend, op, ip string, port int, proto string) (string, error) {
	out, _, err := (execEnv{}).applyFirewallTracked(ctx, preferredBackend, op, ip, port, proto, nil, false)
	return out, err
}

func (e execEnv) applyFirewallTracked(
	ctx context.Context,
	preferredBackend, op, ip string,
	port int,
	proto string,
	skipRules map[string]bool,
	ignoreAbsent bool,
) (string, []firewallStep, error) {
	isV6 := isIPv6Target(ip)
	normProto := "tcp"
	if op == "close_port" || op == "open_port" {
		var err error
		normProto, err = normalizeFirewallProto(proto)
		if err != nil {
			return "", nil, err
		}
	}

	backend := strings.ToLower(strings.TrimSpace(preferredBackend))
	if backend == "" {
		backend = e.detectFirewallBackend(ctx)
	}

	var applied []firewallStep
	switch backend {
	case "ufw":
		out, ufwSteps, err := e.applyUFWTracked(ctx, op, ip, port, isV6, normProto, skipRules)
		applied = append(applied, ufwSteps...)
		if err != nil {
			return out, applied, err
		}
		dockerNote, dockerSteps, dockerErr := e.applyDockerUserTracked(ctx, op, ip, port, isV6, normProto, skipRules, ignoreAbsent)
		applied = append(applied, dockerSteps...)
		return combineOutputs(out, dockerNote), applied, dockerErr

	case "nft":
		out, nftSteps, err := e.applyNFTablesTracked(ctx, op, ip, port, isV6, normProto, skipRules, ignoreAbsent)
		applied = append(applied, nftSteps...)
		if err != nil {
			return out, applied, err
		}
		dockerNote, dockerSteps, dockerErr := e.applyDockerUserTracked(ctx, op, ip, port, isV6, normProto, skipRules, ignoreAbsent)
		applied = append(applied, dockerSteps...)
		return combineOutputs(out, dockerNote), applied, dockerErr

	case "iptables":
		return e.applyIPTablesTracked(ctx, op, ip, port, isV6, normProto, skipRules, ignoreAbsent)

	default:
		// Fallback to applyIPTablesTracked so callers receive the canonical "no supported firewall CLI" error.
		return e.applyIPTablesTracked(ctx, op, ip, port, isV6, normProto, skipRules, ignoreAbsent)
	}
}

func (e execEnv) findUFWFirstV6RulePos(ctx context.Context) int {
	out, err := e.run(ctx, "ufw", "status", "numbered")
	if err != nil {
		return 0
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := reUFWV6RuleLine.FindStringSubmatch(line); len(m) >= 2 {
			if pos, pErr := strconv.Atoi(m[1]); pErr == nil && pos > 0 {
				return pos
			}
		}
	}
	return 0
}

func (e execEnv) applyUFWTracked(ctx context.Context, op, ip string, port int, isV6 bool, normProto string, skipRules map[string]bool) (string, []firewallStep, error) {
	switch op {
	case "block_ip", "unblock_ip":
		if skipRules[ufwRuleKey(op, "")] {
			return "", nil, nil
		}
		out, err := e.applyUFW(ctx, op, ip, port, isV6, normProto)
		if err != nil {
			return out, nil, err
		}
		return out, []firewallStep{{Kind: "ufw", Op: op, IP: ip}}, nil

	case "close_port", "open_port":
		if normProto == "both" {
			skipTCP := skipRules[ufwRuleKey(op, "tcp")]
			skipUDP := skipRules[ufwRuleKey(op, "udp")]
			if skipTCP && skipUDP {
				return "", nil, nil
			}
			if !skipTCP && !skipUDP {
				out, err := e.applyUFW(ctx, op, "", port, isV6, "both")
				if err != nil {
					return out, nil, err
				}
				return out, []firewallStep{{Kind: "ufw", Op: op, Port: port, Proto: "both"}}, nil
			}
			targetProto := "tcp"
			if skipTCP {
				targetProto = "udp"
			}
			out, err := e.applyUFW(ctx, op, "", port, isV6, targetProto)
			if err != nil {
				return out, nil, err
			}
			return out, []firewallStep{{Kind: "ufw", Op: op, Port: port, Proto: targetProto}}, nil
		}
		if skipRules[ufwRuleKey(op, normProto)] {
			return "", nil, nil
		}
		out, err := e.applyUFW(ctx, op, "", port, isV6, normProto)
		if err != nil {
			return out, nil, err
		}
		return out, []firewallStep{{Kind: "ufw", Op: op, Port: port, Proto: normProto}}, nil

	default:
		return "", nil, fmt.Errorf("unsupported firewall op %q", op)
	}
}

func (e execEnv) applyUFW(ctx context.Context, op, ip string, port int, isV6 bool, normProto string) (string, error) {
	ufwPortSpec := strconv.Itoa(port)
	if normProto == "tcp" || normProto == "udp" {
		ufwPortSpec = fmt.Sprintf("%d/%s", port, normProto)
	}

	switch op {
	case "block_ip":
		if isV6 {
			if v6Pos := e.findUFWFirstV6RulePos(ctx); v6Pos > 0 {
				out, err := e.run(ctx, "ufw", "insert", strconv.Itoa(v6Pos), "deny", "from", ip, "to", "any")
				if err == nil {
					return strings.TrimSpace(string(out)), nil
				}
			}
			out, err := e.run(ctx, "ufw", "prepend", "deny", "from", ip, "to", "any")
			if err == nil {
				return strings.TrimSpace(string(out)), nil
			}
			out, err = e.run(ctx, "ufw", "deny", "from", ip, "to", "any")
			return strings.TrimSpace(string(out)), err
		}
		out, err := e.run(ctx, "ufw", "insert", "1", "deny", "from", ip, "to", "any")
		if err != nil && strings.Contains(strings.ToLower(string(out)), "invalid position") {
			out, err = e.run(ctx, "ufw", "deny", "from", ip, "to", "any")
		}
		return strings.TrimSpace(string(out)), err

	case "unblock_ip":
		out, err := e.run(ctx, "ufw", "delete", "deny", "from", ip, "to", "any")
		return strings.TrimSpace(string(out)), err

	case "close_port":
		out, err := e.run(ctx, "ufw", "insert", "1", "deny", ufwPortSpec)
		if err != nil && strings.Contains(strings.ToLower(string(out)), "invalid position") {
			out, err = e.run(ctx, "ufw", "deny", ufwPortSpec)
		}
		return strings.TrimSpace(string(out)), err

	case "open_port":
		out, err := e.run(ctx, "ufw", "delete", "deny", ufwPortSpec)
		return strings.TrimSpace(string(out)), err

	default:
		return "", fmt.Errorf("unsupported firewall op %q", op)
	}
}

type nftSetTarget struct {
	ruleKey     string
	proto       string
	setName     string
	setType     string
	setFlags    string
	inputExpr   string
	forwardExpr string
	elem        string
}

func (e execEnv) applyNFTablesTracked(ctx context.Context, op, ip string, port int, isV6 bool, proto string, skipRules map[string]bool, ignoreAbsent bool) (string, []firewallStep, error) {
	var nftOp string
	var targets []nftSetTarget
	switch op {
	case "block_ip", "unblock_ip":
		nftOp = "add"
		if op == "unblock_ip" {
			nftOp = "delete"
		}
		rk := nftRuleKey(op, "")
		if skipRules[rk] {
			return "", nil, nil
		}
		tgt := nftIPSetTarget(ip, isV6)
		tgt.ruleKey = rk
		targets = append(targets, tgt)
	case "close_port", "open_port":
		nftOp = "add"
		if op == "open_port" {
			nftOp = "delete"
		}
		portStr := strconv.Itoa(port)
		for _, pr := range expandFirewallProtos(proto) {
			rk := nftRuleKey(op, pr)
			if skipRules[rk] {
				continue
			}
			if pr == "udp" {
				targets = append(targets, nftSetTarget{
					ruleKey:     rk,
					proto:       "udp",
					setName:     "blocked_udp_ports",
					setType:     "inet_service",
					inputExpr:   `iifname != "lo" udp dport @blocked_udp_ports drop`,
					forwardExpr: `ct status dnat udp dport @blocked_udp_ports drop`,
					elem:        portStr,
				})
			} else {
				targets = append(targets, nftSetTarget{
					ruleKey:     rk,
					proto:       "tcp",
					setName:     "blocked_ports",
					setType:     "inet_service",
					inputExpr:   `iifname != "lo" tcp dport @blocked_ports drop`,
					forwardExpr: `ct status dnat tcp dport @blocked_ports drop`,
					elem:        portStr,
				})
			}
		}
		if len(targets) == 0 {
			return "", nil, nil
		}
	default:
		return "", nil, fmt.Errorf("unsupported firewall op %q", op)
	}

	if out, err := e.run(ctx, "nft", "add", "table", "inet", "vigil"); err != nil {
		return strings.TrimSpace(string(out)), nil, fmt.Errorf("nft add table: %w", err)
	}
	if out, err := e.run(ctx, "nft", "add", "chain", "inet", "vigil", "input", "{ type filter hook input priority 0; policy accept; }"); err != nil {
		return strings.TrimSpace(string(out)), nil, fmt.Errorf("nft add chain input: %w", err)
	}
	if out, err := e.run(ctx, "nft", "add", "chain", "inet", "vigil", "vigil_forward", "{ type filter hook forward priority 0; policy accept; }"); err != nil {
		return strings.TrimSpace(string(out)), nil, fmt.Errorf("nft add chain vigil_forward: %w", err)
	}

	var outputs []string
	var applied []firewallStep
	for _, tgt := range targets {
		setSpec := fmt.Sprintf("{ type %s; }", tgt.setType)
		if tgt.setFlags != "" {
			setSpec = fmt.Sprintf("{ type %s; %s }", tgt.setType, tgt.setFlags)
		}
		if out, err := e.run(ctx, "nft", "add", "set", "inet", "vigil", tgt.setName, setSpec); err != nil {
			return combineOutputs(strings.Join(outputs, "\n"), string(out)), applied, fmt.Errorf("nft add set %s: %w", tgt.setName, err)
		}
		if nftOp == "add" {
			chainExprs := []struct {
				chain string
				expr  string
			}{
				{"input", tgt.inputExpr},
				{"vigil_forward", tgt.forwardExpr},
			}
			for _, ce := range chainExprs {
				chainOut, _ := e.run(ctx, "nft", "list", "chain", "inet", "vigil", ce.chain)
				if !nftChainReferencesSet(string(chainOut), tgt.setName) {
					ruleArgs := append([]string{"add", "rule", "inet", "vigil", ce.chain}, strings.Fields(ce.expr)...)
					if out, err := e.run(ctx, "nft", ruleArgs...); err != nil {
						return combineOutputs(strings.Join(outputs, "\n"), string(out)), applied, fmt.Errorf("nft add rule for %s in %s: %w", tgt.setName, ce.chain, err)
					}
				}
			}
		} else if ignoreAbsent {
			if getOut, getErr := e.run(ctx, "nft", "get", "element", "inet", "vigil", tgt.setName, fmt.Sprintf("{ %s }", tgt.elem)); getErr != nil {
				if isNFTElementAbsentErr(getOut, getErr) {
					continue
				}
				return combineOutputs(strings.Join(outputs, "\n"), string(getOut)), applied, getErr
			}
		}
		out, err := e.run(ctx, "nft", nftOp, "element", "inet", "vigil", tgt.setName, fmt.Sprintf("{ %s }", tgt.elem))
		if err != nil {
			if nftOp == "delete" && ignoreAbsent && isNFTElementAbsentErr(out, err) {
				continue
			}
			return combineOutputs(strings.Join(outputs, "\n"), string(out)), applied, err
		}
		applied = append(applied, firewallStep{
			Kind:  "nft",
			Op:    op,
			IP:    ip,
			Port:  port,
			Proto: tgt.proto,
		})
		if s := strings.TrimSpace(string(out)); s != "" {
			outputs = append(outputs, s)
		}
	}
	return strings.Join(outputs, "\n"), applied, nil
}

func isNFTIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func nftChainReferencesSet(chainOut, setName string) bool {
	if setName == "" {
		return false
	}
	needle := "@" + setName
	offset := 0
	for {
		idx := strings.Index(chainOut[offset:], needle)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(needle)
		leftOK := start == 0 || !isNFTIdentChar(chainOut[start-1])
		rightOK := end == len(chainOut) || !isNFTIdentChar(chainOut[end])
		if leftOK && rightOK {
			return true
		}
		offset = end
	}
}

func applyIPTables(ctx context.Context, op, ip string, port int, isV6 bool, proto string) (string, error) {
	out, _, err := (execEnv{}).applyIPTablesTracked(ctx, op, ip, port, isV6, proto, nil, false)
	return out, err
}

func (e execEnv) applyIPTablesTracked(ctx context.Context, op, ip string, port int, isV6 bool, proto string, skipRules map[string]bool, ignoreAbsent bool) (string, []firewallStep, error) {
	switch op {
	case "block_ip", "unblock_ip":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		if _, err := e.look(bin); err != nil {
			return "", nil, fmt.Errorf("no supported firewall CLI (ufw/nft/%s) available", bin)
		}
		var out []byte
		var err error
		var applied []firewallStep
		if !skipRules[iptablesInputRuleKey(bin, op, "")] {
			if op == "block_ip" {
				if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
					out, err = e.runIPTablesCmd(ctx, bin, "-I", "INPUT", "-s", ip, "-j", "DROP")
					if err == nil {
						applied = append(applied, firewallStep{Kind: "iptables_input", Bin: bin, Op: op, IP: ip})
					}
				}
			} else {
				doDelete := true
				if ignoreAbsent {
					if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
						if isIPTablesRuleAbsentErr(checkOut, checkErr) {
							doDelete = false
						} else {
							return strings.TrimSpace(string(checkOut)), applied, checkErr
						}
					}
				}
				if doDelete {
					out, err = e.runIPTablesCmd(ctx, bin, "-D", "INPUT", "-s", ip, "-j", "DROP")
					if err == nil {
						applied = append(applied, firewallStep{Kind: "iptables_input", Bin: bin, Op: op, IP: ip})
					}
				}
			}
		}
		if err != nil {
			return strings.TrimSpace(string(out)), applied, err
		}
		dockerNote, dockerSteps, dockerErr := e.applyDockerUserForBinTracked(ctx, bin, op, ip, port, proto, skipRules, ignoreAbsent)
		applied = append(applied, dockerSteps...)
		return combineOutputs(string(out), dockerNote), applied, dockerErr

	case "close_port", "open_port":
		protos := expandFirewallProtos(proto)
		var outputs []string
		var errs []error
		var applied []firewallStep
		available := 0
		for _, bin := range []string{"iptables", "ip6tables"} {
			if _, err := e.look(bin); err != nil {
				continue
			}
			available++
			binHadAttempt := false
			for _, pr := range protos {
				if skipRules[iptablesInputRuleKey(bin, op, pr)] {
					binHadAttempt = true
					continue
				}
				portStr := strconv.Itoa(port)
				var out []byte
				var err error
				if op == "close_port" {
					if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP"); checkErr != nil {
						out, err = e.runIPTablesCmd(ctx, bin, "-I", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP")
						if err == nil {
							applied = append(applied, firewallStep{Kind: "iptables_input", Bin: bin, Op: op, Port: port, Proto: pr})
						}
					}
				} else {
					doDelete := true
					if ignoreAbsent {
						if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP"); checkErr != nil {
							if isIPTablesRuleAbsentErr(checkOut, checkErr) {
								doDelete = false
							} else {
								err = checkErr
								out = checkOut
								doDelete = false
							}
						}
					}
					if doDelete {
						out, err = e.runIPTablesCmd(ctx, bin, "-D", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP")
						if err == nil {
							applied = append(applied, firewallStep{Kind: "iptables_input", Bin: bin, Op: op, Port: port, Proto: pr})
						}
					}
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s %s %s/%d: %w", bin, op, pr, port, err))
					if s := strings.TrimSpace(string(out)); s != "" {
						outputs = append(outputs, s)
					}
					continue
				}
				binHadAttempt = true
				if s := strings.TrimSpace(string(out)); s != "" {
					outputs = append(outputs, s)
				}
			}
			if binHadAttempt {
				dn, dSteps, dErr := e.applyDockerUserForBinTracked(ctx, bin, op, "", port, proto, skipRules, ignoreAbsent)
				applied = append(applied, dSteps...)
				if dn != "" {
					outputs = append(outputs, dn)
				}
				if dErr != nil {
					errs = append(errs, dErr)
				}
			}
		}
		if available == 0 {
			return "", nil, fmt.Errorf("no supported firewall CLI (ufw/nft/iptables/ip6tables) available")
		}
		if len(errs) > 0 {
			return strings.Join(outputs, "\n"), applied, errors.Join(errs...)
		}
		return strings.Join(outputs, "\n"), applied, nil
	default:
		return "", nil, fmt.Errorf("unsupported firewall op %q", op)
	}
}

func (e execEnv) applyDockerUserTracked(ctx context.Context, op, ip string, port int, isV6 bool, proto string, skipRules map[string]bool, ignoreAbsent bool) (string, []firewallStep, error) {
	var notes []string
	var errs []error
	var applied []firewallStep
	switch op {
	case "block_ip", "unblock_ip":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		n, steps, err := e.applyDockerUserForBinTracked(ctx, bin, op, ip, port, proto, skipRules, ignoreAbsent)
		applied = append(applied, steps...)
		if n != "" {
			notes = append(notes, n)
		}
		if err != nil {
			errs = append(errs, err)
		}
	case "close_port", "open_port":
		for _, bin := range []string{"iptables", "ip6tables"} {
			n, steps, err := e.applyDockerUserForBinTracked(ctx, bin, op, "", port, proto, skipRules, ignoreAbsent)
			applied = append(applied, steps...)
			if n != "" {
				notes = append(notes, n)
			}
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return strings.Join(notes, "\n"), applied, errors.Join(errs...)
	}
	return strings.Join(notes, "\n"), applied, nil
}

func (e execEnv) applyDockerUserForBinTracked(ctx context.Context, bin, op, ip string, port int, proto string, skipRules map[string]bool, ignoreAbsent bool) (string, []firewallStep, error) {
	if _, err := e.look(bin); err != nil {
		return "", nil, nil
	}
	if listOut, err := e.runIPTablesCmd(ctx, bin, "-L", "DOCKER-USER", "-n"); err != nil {
		if isIPTablesRuleAbsentErr(listOut, err) {
			return "", nil, nil
		}
		if strings.Contains(strings.ToLower(string(listOut)+" "+err.Error()), "lock") {
			return "", nil, fmt.Errorf("%s DOCKER-USER check: %w", bin, err)
		}
		return "", nil, nil
	}
	switch op {
	case "block_ip":
		if skipRules[dockerUserRuleKey(bin, op, "")] {
			return "", nil, nil
		}
		if _, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "DOCKER-USER", "-s", ip, "-j", "DROP"); checkErr == nil {
			return fmt.Sprintf("%s DOCKER-USER %s already present", bin, op), nil, nil
		}
		if _, err := e.runIPTablesCmd(ctx, bin, "-I", "DOCKER-USER", "1", "-s", ip, "-j", "DROP"); err != nil {
			return "", nil, fmt.Errorf("%s DOCKER-USER %s: %w", bin, op, err)
		}
		return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), []firewallStep{{Kind: "docker_user", Bin: bin, Op: op, IP: ip}}, nil

	case "unblock_ip":
		if skipRules[dockerUserRuleKey(bin, op, "")] {
			return "", nil, nil
		}
		if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, "-C", "DOCKER-USER", "-s", ip, "-j", "DROP"); checkErr != nil {
			if isIPTablesRuleAbsentErr(checkOut, checkErr) || !strings.Contains(strings.ToLower(string(checkOut)+" "+checkErr.Error()), "lock") {
				return "", nil, nil
			}
			return "", nil, fmt.Errorf("%s DOCKER-USER %s check: %w", bin, op, checkErr)
		}
		if _, err := e.runIPTablesCmd(ctx, bin, "-D", "DOCKER-USER", "-s", ip, "-j", "DROP"); err != nil {
			return "", nil, fmt.Errorf("%s DOCKER-USER %s: %w", bin, op, err)
		}
		return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), []firewallStep{{Kind: "docker_user", Bin: bin, Op: op, IP: ip}}, nil

	case "close_port", "open_port":
		okCount := 0
		var errs []error
		var applied []firewallStep
		portStr := strconv.Itoa(port)
		for _, pr := range expandFirewallProtos(proto) {
			if skipRules[dockerUserRuleKey(bin, op, pr)] {
				continue
			}
			matchArgs := []string{"-m", "conntrack", "--ctstate", "DNAT", "-p", pr, "--dport", portStr, "-j", "DROP"}
			checkArgs := append([]string{"-C", "DOCKER-USER"}, matchArgs...)
			if op == "close_port" {
				if _, checkErr := e.runIPTablesCmd(ctx, bin, checkArgs...); checkErr == nil {
					okCount++
					continue
				}
				insArgs := append([]string{"-I", "DOCKER-USER", "1"}, matchArgs...)
				if _, err := e.runIPTablesCmd(ctx, bin, insArgs...); err != nil {
					errs = append(errs, fmt.Errorf("%s DOCKER-USER %s %s/%d: %w", bin, op, pr, port, err))
				} else {
					okCount++
					applied = append(applied, firewallStep{Kind: "docker_user", Bin: bin, Op: op, Port: port, Proto: pr})
				}
			} else {
				if checkOut, checkErr := e.runIPTablesCmd(ctx, bin, checkArgs...); checkErr != nil {
					if ignoreAbsent && !isIPTablesRuleAbsentErr(checkOut, checkErr) &&
						strings.Contains(strings.ToLower(string(checkOut)+" "+checkErr.Error()), "lock") {
						errs = append(errs, fmt.Errorf("%s DOCKER-USER %s %s/%d check: %w", bin, op, pr, port, checkErr))
					}
					continue
				}
				delArgs := append([]string{"-D", "DOCKER-USER"}, matchArgs...)
				if _, err := e.runIPTablesCmd(ctx, bin, delArgs...); err != nil {
					errs = append(errs, fmt.Errorf("%s DOCKER-USER %s %s/%d: %w", bin, op, pr, port, err))
				} else {
					okCount++
					applied = append(applied, firewallStep{Kind: "docker_user", Bin: bin, Op: op, Port: port, Proto: pr})
				}
			}
		}
		if len(errs) > 0 {
			return "", applied, errors.Join(errs...)
		}
		if okCount > 0 {
			return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), applied, nil
		}
	}
	return "", nil, nil
}

func combineOutputs(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	return strings.Join(nonEmpty, "\n")
}
