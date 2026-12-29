package actions

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// FirewallExecutor abstracts host firewall inspection and rule mutation
// (ufw, nftables, iptables/ip6tables) so FirewallAction is 100% unit-testable.
type FirewallExecutor interface {
	DetectBackend(ctx context.Context) string
	IsRulePresent(ctx context.Context, op, ip string, port int, proto string) (bool, error)
	ApplyRule(ctx context.Context, op, ip string, port int, proto string) (string, error)
}

// FirewallAction implements the unified Action lifecycle for firewall_action
// (block_ip, unblock_ip, close_port, open_port).
type FirewallAction struct {
	exec        FirewallExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*FirewallAction)(nil)

// NewFirewallAction constructs a FirewallAction with pluggable executor and policy hooks.
func NewFirewallAction(exec FirewallExecutor, policyCheck PolicyCheckFunc) *FirewallAction {
	return &FirewallAction{exec: exec, policyCheck: policyCheck}
}

func (a *FirewallAction) Name() string     { return "firewall_action" }
func (a *FirewallAction) Reversible() bool { return true }

type firewallArgs struct {
	Op     string
	IP     string
	Port   int
	Proto  string
	Target string
}

func parseFirewallArgs(params Params) (firewallArgs, error) {
	op := strings.ToLower(params.String("op"))
	if op == "" {
		return firewallArgs{}, fmt.Errorf("%w: firewall op is required", ErrInvalidParams)
	}
	switch op {
	case "block_ip", "unblock_ip":
		rawIP := params.String("ip")
		if rawIP == "" {
			rawIP = params.String("target")
		}
		norm, err := normalizeFirewallIPOrCIDR(rawIP)
		if err != nil {
			return firewallArgs{}, fmt.Errorf("%w: %v", ErrInvalidParams, err)
		}
		return firewallArgs{Op: op, IP: norm, Target: norm}, nil
	case "close_port", "open_port":
		port, ok := params.Int("port")
		if !ok || port <= 0 || port > 65535 {
			return firewallArgs{}, fmt.Errorf("%w: valid port 1..65535 required", ErrInvalidParams)
		}
		proto, err := normalizeFirewallProto(params.String("proto"))
		if err != nil {
			return firewallArgs{}, fmt.Errorf("%w: %v", ErrInvalidParams, err)
		}
		return firewallArgs{
			Op:     op,
			Port:   port,
			Proto:  proto,
			Target: strconv.Itoa(port),
		}, nil
	default:
		return firewallArgs{}, fmt.Errorf("%w: unsupported firewall op %q", ErrInvalidParams, op)
	}
}

func normalizeFirewallIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("ip is required")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		if !pfx.Addr().Is6() || pfx.Bits() != 64 {
			return "", fmt.Errorf("only IPv6 /64 CIDR blocks are supported, got %q", raw)
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	return addr.Unmap().String(), nil
}

func normalizeFirewallProto(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "tcp":
		return "tcp", nil
	case "udp":
		return "udp", nil
	case "both":
		return "both", nil
	default:
		return "", fmt.Errorf("unsupported firewall proto %q (expected tcp, udp, or both)", raw)
	}
}

func (a *FirewallAction) Validate(params Params) error {
	args, err := parseFirewallArgs(params)
	if err != nil {
		return err
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["op"] = args.Op
		if args.IP != "" {
			checkParams["ip"] = args.IP
		}
		if args.Port > 0 {
			checkParams["port"] = args.Port
			checkParams["proto"] = args.Proto
		}
		if err := a.policyCheck(a.Name(), args.Target, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *FirewallAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	args, _ := parseFirewallArgs(params)

	backend := "unknown"
	preexisting := false
	if a.exec != nil {
		backend = a.exec.DetectBackend(ctx)
		if present, err := a.exec.IsRulePresent(ctx, args.Op, args.IP, args.Port, args.Proto); err == nil {
			preexisting = present
		}
	}

	var risks []string
	switch args.Op {
	case "block_ip":
		risks = append(risks, "Blocking an IP drops active connections from that source; Dead-Man's Switch must be armed.")
	case "close_port":
		risks = append(risks, fmt.Sprintf("Closing port %d/%s blocks inbound traffic on that port; Dead-Man's Switch must be armed.", args.Port, args.Proto))
	}

	return Plan{
		Summary:       fmt.Sprintf("firewall %s target=%s via %s", args.Op, args.Target, backend),
		Reversible:    true,
		BreakingRisks: risks,
		Details: map[string]any{
			"op":               args.Op,
			"target":           args.Target,
			"ip":               args.IP,
			"port":             args.Port,
			"proto":            args.Proto,
			"backend":          backend,
			"preexisting":      preexisting,
			"requires_deadman": args.Op == "block_ip" || args.Op == "close_port",
		},
	}, nil
}

func (a *FirewallAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: firewall executor", ErrExecutorUnavailable)
	}
	args, _ := parseFirewallArgs(params)

	backend := a.exec.DetectBackend(ctx)
	present, _ := a.exec.IsRulePresent(ctx, args.Op, args.IP, args.Port, args.Proto)

	out, err := a.exec.ApplyRule(ctx, args.Op, args.IP, args.Port, args.Proto)
	if err != nil {
		return Snapshot{}, fmt.Errorf("firewall %s %s failed: %w", args.Op, args.Target, err)
	}

	data := map[string]any{
		"op":         args.Op,
		"ip":         args.IP,
		"port":       args.Port,
		"proto":      args.Proto,
		"backend":    backend,
		"reversible": true,
		"output":     strings.TrimSpace(out),
	}
	if args.Op == "unblock_ip" || args.Op == "open_port" {
		data["had_block"] = present
	} else {
		data["preexisting"] = present
	}

	return Snapshot{
		ActionType: a.Name(),
		Target:     args.Target,
		Reversible: true,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *FirewallAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: firewall executor", ErrExecutorUnavailable)
	}
	args, _ := parseFirewallArgs(params)
	present, err := a.exec.IsRulePresent(ctx, args.Op, args.IP, args.Port, args.Proto)
	if err != nil {
		return fmt.Errorf("%w: firewall verify %s %s: %v", ErrVerificationFailed, args.Op, args.Target, err)
	}
	wantPresent := args.Op == "block_ip" || args.Op == "close_port"
	if present != wantPresent {
		return fmt.Errorf("%w: firewall %s %s expected present=%t, got %t", ErrVerificationFailed, args.Op, args.Target, wantPresent, present)
	}
	return nil
}

func (a *FirewallAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: firewall snapshot marked non-reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: firewall executor", ErrExecutorUnavailable)
	}
	var data struct {
		Op          string `json:"op"`
		IP          string `json:"ip"`
		Port        int    `json:"port"`
		Proto       string `json:"proto"`
		Preexisting bool   `json:"preexisting"`
		HadBlock    *bool  `json:"had_block"`
	}
	if err := snap.DecodeData(&data); err != nil {
		return fmt.Errorf("%w: decode firewall snapshot: %v", ErrInvalidParams, err)
	}
	switch strings.ToLower(strings.TrimSpace(data.Op)) {
	case "block_ip":
		if data.Preexisting {
			return nil
		}
		_, err := a.exec.ApplyRule(ctx, "unblock_ip", data.IP, 0, "")
		return err
	case "unblock_ip":
		if data.HadBlock != nil && !*data.HadBlock {
			return nil
		}
		_, err := a.exec.ApplyRule(ctx, "block_ip", data.IP, 0, "")
		return err
	case "close_port":
		if data.Preexisting {
			return nil
		}
		proto, err := normalizeFirewallProto(data.Proto)
		if err != nil {
			proto = "tcp"
		}
		_, err = a.exec.ApplyRule(ctx, "open_port", "", data.Port, proto)
		return err
	case "open_port":
		if data.HadBlock != nil && !*data.HadBlock {
			return nil
		}
		proto, err := normalizeFirewallProto(data.Proto)
		if err != nil {
			proto = "tcp"
		}
		_, err = a.exec.ApplyRule(ctx, "close_port", "", data.Port, proto)
		return err
	default:
		return fmt.Errorf("%w: unsupported firewall snapshot op %q", ErrInvalidParams, data.Op)
	}
}

// CrowdSecExecutor abstracts CrowdSec decision inspection and add/delete calls.
type CrowdSecExecutor interface {
	HasDecision(ctx context.Context, ip string) (bool, error)
	AddDecision(ctx context.Context, ip, duration, reason string) (string, error)
	DeleteDecision(ctx context.Context, ip string) (string, error)
}

// CrowdSecAction implements the unified Action lifecycle for crowdsec_ban.
type CrowdSecAction struct {
	exec        CrowdSecExecutor
	policyCheck PolicyCheckFunc
}

var _ Action = (*CrowdSecAction)(nil)

// NewCrowdSecAction constructs a CrowdSecAction with pluggable executor and policy hooks.
func NewCrowdSecAction(exec CrowdSecExecutor, policyCheck PolicyCheckFunc) *CrowdSecAction {
	return &CrowdSecAction{exec: exec, policyCheck: policyCheck}
}

func (a *CrowdSecAction) Name() string     { return "crowdsec_ban" }
func (a *CrowdSecAction) Reversible() bool { return true }

func (a *CrowdSecAction) Validate(params Params) error {
	rawIP := params.String("ip")
	if rawIP == "" {
		rawIP = params.String("target")
	}
	norm, err := normalizeFirewallIPOrCIDR(rawIP)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	if a.policyCheck != nil {
		checkParams := params.Clone()
		checkParams["ip"] = norm
		if err := a.policyCheck(a.Name(), norm, checkParams); err != nil {
			return err
		}
	}
	return nil
}

func (a *CrowdSecAction) DryRun(ctx context.Context, params Params) (Plan, error) {
	if err := a.Validate(params); err != nil {
		return Plan{}, err
	}
	rawIP := params.String("ip")
	if rawIP == "" {
		rawIP = params.String("target")
	}
	norm, _ := normalizeFirewallIPOrCIDR(rawIP)
	dur := params.String("duration")
	if dur == "" {
		dur = "4h"
	}
	preexisting := false
	if a.exec != nil {
		if has, err := a.exec.HasDecision(ctx, norm); err == nil {
			preexisting = has
		}
	}
	return Plan{
		Summary:       fmt.Sprintf("crowdsec ban ip=%s duration=%s", norm, dur),
		Reversible:    true,
		BreakingRisks: []string{"Active traffic from the target IP will be blocked by CrowdSec bouncers; Dead-Man's Switch must be armed."},
		Details: map[string]any{
			"ip":               norm,
			"duration":         dur,
			"preexisting":      preexisting,
			"requires_deadman": true,
		},
	}, nil
}

func (a *CrowdSecAction) Apply(ctx context.Context, params Params) (Snapshot, error) {
	if err := a.Validate(params); err != nil {
		return Snapshot{}, err
	}
	if a.exec == nil {
		return Snapshot{}, fmt.Errorf("%w: crowdsec executor", ErrExecutorUnavailable)
	}
	rawIP := params.String("ip")
	if rawIP == "" {
		rawIP = params.String("target")
	}
	norm, _ := normalizeFirewallIPOrCIDR(rawIP)
	dur := params.String("duration")
	if dur == "" {
		dur = "4h"
	}
	reason := params.String("reason")
	if reason == "" {
		reason = "vigil containment"
	}
	preexisting, _ := a.exec.HasDecision(ctx, norm)
	out, err := a.exec.AddDecision(ctx, norm, dur, reason)
	if err != nil {
		return Snapshot{}, fmt.Errorf("crowdsec_ban %s failed: %w", norm, err)
	}
	data := map[string]any{
		"ip":          norm,
		"duration":    dur,
		"reason":      reason,
		"preexisting": preexisting,
		"reversible":  true,
		"output":      strings.TrimSpace(out),
	}
	return Snapshot{
		ActionType: a.Name(),
		Target:     norm,
		Reversible: true,
		Data:       data,
		RawJSON:    marshalSnapshotData(data),
	}, nil
}

func (a *CrowdSecAction) Verify(ctx context.Context, params Params) error {
	if err := a.Validate(params); err != nil {
		return err
	}
	if a.exec == nil {
		return fmt.Errorf("%w: crowdsec executor", ErrExecutorUnavailable)
	}
	rawIP := params.String("ip")
	if rawIP == "" {
		rawIP = params.String("target")
	}
	norm, _ := normalizeFirewallIPOrCIDR(rawIP)
	has, err := a.exec.HasDecision(ctx, norm)
	if err != nil {
		return fmt.Errorf("%w: crowdsec verify %s: %v", ErrVerificationFailed, norm, err)
	}
	if !has {
		return fmt.Errorf("%w: crowdsec decision missing for %s", ErrVerificationFailed, norm)
	}
	return nil
}

func (a *CrowdSecAction) Undo(ctx context.Context, snap Snapshot) error {
	if !snap.IsReversible() {
		return fmt.Errorf("%w: crowdsec snapshot marked non-reversible", ErrNotReversible)
	}
	if a.exec == nil {
		return fmt.Errorf("%w: crowdsec executor", ErrExecutorUnavailable)
	}
	var data struct {
		IP          string `json:"ip"`
		Preexisting bool   `json:"preexisting"`
	}
	if err := snap.DecodeData(&data); err != nil {
		return fmt.Errorf("%w: decode crowdsec snapshot: %v", ErrInvalidParams, err)
	}
	if data.Preexisting {
		return nil
	}
	norm, err := normalizeFirewallIPOrCIDR(data.IP)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidParams, err)
	}
	_, err = a.exec.DeleteDecision(ctx, norm)
	return err
}
