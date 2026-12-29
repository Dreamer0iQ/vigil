package execd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
)

const (
	defaultCmdTimeout      = 25 * time.Second
	maxCrowdSecDuration    = 72 * time.Hour
	maxEvidenceCopyBytes   = 1 << 20 // 1 MiB
	maxToolOutputChars     = 16384
	maxJournalVacuumKeepMB = 10240
)

var (
	reSystemdUnit    = regexp.MustCompile(`^[A-Za-z0-9@_.:-]+$`)
	reDockerTarget   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	rePackageName    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9+.-]{0,126}[a-z0-9])?$`)
	reValidLinuxUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// PrivilegedDeps bundles dependencies for the minimal zero-HTTP privileged action registry
// hosted inside vigil-execd.
type PrivilegedDeps struct {
	NodeID   string
	DataDir  string
	Guard    core.PolicyGuard
	Journal  *policy.Journal
	Redactor *policy.Redactor

	// Optional test hooks (nil uses real OS binaries/syscalls).
	RunCmd                  func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
	LookPath                func(file string) (string, error)
	SignalPID               func(pid int, sig int) error
	ProcRoot                string
	EvidenceAllowedPrefixes []string // defaults to defaultAllowedEvidencePrefixes
	CacheFSRoot             string   // optional root prefix for cache cleanup tests (empty = real "/")
}

// PrivilegedRegistry implements core.ToolRegistry containing ONLY strictly allowlisted
// typed privileged remediation actions, with zero HTTP/collector/log-parsing dependencies.
type PrivilegedRegistry struct {
	mu               sync.RWMutex
	tools            map[string]core.Tool
	guard            core.PolicyGuard
	journal          *policy.Journal
	redactor         *policy.Redactor
	nodeID           string
	dataDir          string
	procRoot         string
	evidencePrefixes []string
	cacheFSRoot      string
	runCmd           func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
	lookPath         func(file string) (string, error)
	signalPID        func(pid int, sig int) error
}

var _ core.ToolRegistry = (*PrivilegedRegistry)(nil)

type execdFuncTool struct {
	spec core.ToolSpec
	fn   func(ctx context.Context, args json.RawMessage) (string, error)
}

func (f *execdFuncTool) Spec() core.ToolSpec { return f.spec }
func (f *execdFuncTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	return f.fn(ctx, args)
}

// NewPrivilegedRegistry constructs the minimal privileged action registry used by vigil-execd.
func NewPrivilegedRegistry(deps PrivilegedDeps) *PrivilegedRegistry {
	red := deps.Redactor
	if red == nil {
		red = policy.NewRedactor()
	}
	runFn := deps.RunCmd
	if runFn == nil {
		runFn = defaultRunCmd
	}
	lookFn := deps.LookPath
	if lookFn == nil {
		lookFn = exec.LookPath
	}
	sigFn := deps.SignalPID
	if sigFn == nil {
		sigFn = defaultSignalPID
	}
	procRoot := strings.TrimSpace(deps.ProcRoot)
	if procRoot == "" {
		procRoot = "/proc"
	}

	evPrefixes := deps.EvidenceAllowedPrefixes
	if len(evPrefixes) == 0 {
		evPrefixes = defaultAllowedEvidencePrefixes
	}

	r := &PrivilegedRegistry{
		tools:            make(map[string]core.Tool),
		guard:            deps.Guard,
		journal:          deps.Journal,
		redactor:         red,
		nodeID:           deps.NodeID,
		dataDir:          deps.DataDir,
		procRoot:         procRoot,
		evidencePrefixes: evPrefixes,
		cacheFSRoot:      strings.TrimSpace(deps.CacheFSRoot),
		runCmd:           runFn,
		lookPath:         lookFn,
		signalPID:        sigFn,
	}

	r.registerBuiltins()
	if r.journal != nil {
		r.registerReverters()
	}
	return r
}

func defaultRunCmd(ctx context.Context, extraEnv []string, name string, args ...string) ([]byte, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCmdTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	env := append(os.Environ(), "LC_ALL=C")
	env = append(env, extraEnv...)
	cmd.Env = env
	return cmd.CombinedOutput()
}

func (r *PrivilegedRegistry) Register(t core.Tool) {
	if t == nil {
		return
	}
	r.mu.Lock()
	r.tools[t.Spec().Name] = t
	r.mu.Unlock()
}

func (r *PrivilegedRegistry) Get(name string) (core.Tool, bool) {
	r.mu.RLock()
	t, ok := r.tools[name]
	r.mu.RUnlock()
	return t, ok
}

func (r *PrivilegedRegistry) List(mode core.ToolMode) []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []core.ToolSpec
	for _, t := range r.tools {
		s := t.Spec()
		if s.Mode == mode {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *PrivilegedRegistry) ListAll() []core.ToolSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]core.ToolSpec, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Spec())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Execute enforces allowAction, strict lowercase JSON canonicalization, PolicyGuard,
// and secret redaction.
func (r *PrivilegedRegistry) Execute(ctx context.Context, call core.ToolCall, allowAction bool) core.ToolResult {
	start := time.Now()
	t, ok := r.Get(call.Name)
	if !ok {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: unknown privileged tool %q", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if !allowAction {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: privileged tool %q denied in read-only mode", call.Name),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if r.guard == nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    "error: policy guard unavailable",
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	rawArgs := json.RawMessage(call.Arguments)
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	params, canonicalArgs, err := policy.DecodeStrictLowerArgs(rawArgs)
	if err != nil {
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    fmt.Sprintf("error: invalid JSON arguments: %v", err),
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	for _, tgt := range extractActionTargets(params) {
		if err := r.guard.CheckAction(call.Name, tgt, params); err != nil {
			return core.ToolResult{
				CallID:     call.ID,
				Name:       call.Name,
				Content:    fmt.Sprintf("error: policy denied: %v", err),
				IsError:    true,
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}

	output, execErr := t.Execute(ctx, canonicalArgs)
	redacted, _ := r.redactor.Redact(output)
	if len(redacted) > maxToolOutputChars {
		redacted = redacted[:maxToolOutputChars] + "\n...[truncated]"
	}
	if execErr != nil {
		errMsg, _ := r.redactor.Redact(execErr.Error())
		if redacted != "" {
			redacted += "\nerror: " + errMsg
		} else {
			redacted = "error: " + errMsg
		}
		return core.ToolResult{
			CallID:     call.ID,
			Name:       call.Name,
			Content:    redacted,
			IsError:    true,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	return core.ToolResult{
		CallID:     call.ID,
		Name:       call.Name,
		Content:    redacted,
		IsError:    false,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func (r *PrivilegedRegistry) registerBuiltins() {
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "firewall_action",
			Description: "Block/unblock IP (IPv4/IPv6) or close port via ufw, nft, or iptables/ip6tables",
			Mode:        core.ToolModeAction,
		},
		fn: r.execFirewallAction,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "Restart, stop, or reload a non-protected systemd unit",
			Mode:        core.ToolModeAction,
		},
		fn: r.execSystemdAction,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "docker_action",
			Description: "Restart, stop, pause, or unpause a non-protected Docker container",
			Mode:        core.ToolModeAction,
		},
		fn: r.execDockerAction,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "freeze_process",
			Description: "Freeze a compromised non-protected process via cgroup.freeze or SIGSTOP",
			Mode:        core.ToolModeAction,
		},
		fn: r.execFreezeProcess,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "kill_process",
			Description: "Terminate a non-protected process via SIGKILL with starttime verification",
			Mode:        core.ToolModeAction,
		},
		fn: r.execKillProcess,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "crowdsec_ban",
			Description: "Add or remove a CrowdSec IP ban decision",
			Mode:        core.ToolModeAction,
		},
		fn: r.execCrowdSecBan,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "clean_cache",
			Description: "Safely vacuum allowlisted system/package caches",
			Mode:        core.ToolModeAction,
		},
		fn: r.execCleanCache,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "patch_package",
			Description: "Upgrade a single non-kernel OS package via apt-get/dnf/yum/apk",
			Mode:        core.ToolModeAction,
		},
		fn: r.execPatchPackage,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "save_evidence",
			Description: "Copy a non-secret forensic artifact snapshot to the evidence directory",
			Mode:        core.ToolModeAction,
		},
		fn: r.execSaveEvidence,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "undo_action",
			Description: "Rollback a journaled reversible action by action_id",
			Mode:        core.ToolModeAction,
		},
		fn: r.execUndoAction,
	})
	r.Register(&execdFuncTool{
		spec: core.ToolSpec{
			Name:        "confirm_action",
			Description: "Confirm a Dead-Man's Switch journaled action to disarm its auto-revert timer",
			Mode:        core.ToolModeAction,
		},
		fn: r.execConfirmAction,
	})
}

func (r *PrivilegedRegistry) registerReverters() {
	r.journal.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Backend string `json:"backend"`
			Op      string `json:"op"`
			IP      string `json:"ip"`
			Port    int    `json:"port"`
			Proto   string `json:"proto"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return fmt.Errorf("decode firewall snapshot: %w", err)
		}
		switch snap.Op {
		case "block_ip":
			return r.revertFirewallBlockIP(ctx, snap.Backend, snap.IP)
		case "close_port":
			return r.revertFirewallClosePort(ctx, snap.Backend, snap.Port, snap.Proto)
		default:
			return nil
		}
	})
	r.journal.RegisterReverter("systemd_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op   string `json:"op"`
			Unit string `json:"unit"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.Op == "stop" && snap.Unit != "" && reSystemdUnit.MatchString(snap.Unit) {
			_, err := r.runCmd(ctx, nil, "systemctl", "start", "--", snap.Unit)
			return err
		}
		return nil
	})
	r.journal.RegisterReverter("docker_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op        string `json:"op"`
			Container string `json:"container"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if !reDockerTarget.MatchString(snap.Container) {
			return fmt.Errorf("invalid docker container %q", snap.Container)
		}
		switch snap.Op {
		case "stop":
			_, err := r.runCmd(ctx, nil, "docker", "start", snap.Container)
			return err
		case "pause":
			_, err := r.runCmd(ctx, nil, "docker", "unpause", snap.Container)
			return err
		default:
			return nil
		}
	})
	r.journal.RegisterReverter("freeze_process", func(_ context.Context, rec core.ActionRecord) error {
		var snap struct {
			PID       int    `json:"pid"`
			StartTime uint64 `json:"start_time"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.PID <= 1 {
			return nil
		}
		if snap.StartTime > 0 {
			if cur, err := readProcStartTime(r.procRoot, snap.PID); err == nil && cur != snap.StartTime {
				return nil // PID already exited/reused
			}
		}
		return r.signalPID(snap.PID, sigContNum)
	})
	r.journal.RegisterReverter("crowdsec_ban", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		canonical, _, _, ok := policy.NormalizeBlockTarget(snap.IP)
		if !ok {
			return fmt.Errorf("invalid ip %q in snapshot", snap.IP)
		}
		_, err := r.runCmd(ctx, nil, "cscli", "decisions", "delete", "--ip", canonical)
		return err
	})
}

func (r *PrivilegedRegistry) execFirewallAction(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Op         string `json:"op"`
		IP         string `json:"ip"`
		Port       int    `json:"port"`
		Proto      string `json:"proto"`
		IncidentID string `json:"incident_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	p.Op = strings.ToLower(strings.TrimSpace(p.Op))
	if p.Op != "block_ip" && p.Op != "unblock_ip" && p.Op != "close_port" {
		return "", fmt.Errorf("unsupported firewall op %q", p.Op)
	}

	var target, proto string
	var isV6 bool
	if p.Op == "close_port" {
		if p.Port <= 0 || p.Port > 65535 {
			return "", fmt.Errorf("invalid port %d", p.Port)
		}
		proto = strings.ToLower(strings.TrimSpace(p.Proto))
		if proto == "" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "udp" && proto != "both" {
			return "", fmt.Errorf("unsupported proto %q", p.Proto)
		}
		target = strconv.Itoa(p.Port)
	} else {
		canonical, v6, _, ok := policy.NormalizeBlockTarget(p.IP)
		if !ok {
			return "", fmt.Errorf("invalid IP or IPv6 /64 CIDR %q", p.IP)
		}
		p.IP = canonical
		isV6 = v6
		target = canonical
	}

	backend, out, err := r.applyFirewall(ctx, p.Op, p.IP, isV6, p.Port, proto)
	if err != nil {
		return string(out), err
	}

	res := map[string]any{
		"status":  "ok",
		"op":      p.Op,
		"target":  target,
		"backend": backend,
		"output":  strings.TrimSpace(string(out)),
	}
	if r.journal != nil && (p.Op == "block_ip" || p.Op == "close_port") {
		rec, jErr := r.journal.RecordAndArm(
			ctx,
			p.IncidentID,
			r.nodeID,
			"firewall_action",
			target,
			map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port, "proto": proto},
			map[string]any{"backend": backend, "op": p.Op, "ip": p.IP, "port": p.Port, "proto": proto},
			true,
		)
		if jErr == nil && rec != nil {
			res["action_id"] = rec.ID
			res["action_record"] = rec
		}
	}
	return marshalCompact(res), nil
}

func (r *PrivilegedRegistry) applyFirewall(ctx context.Context, op, ip string, isV6 bool, port int, proto string) (string, []byte, error) {
	if _, err := r.lookPath("ufw"); err == nil {
		switch op {
		case "block_ip":
			out, err := r.runCmd(ctx, nil, "ufw", "insert", "1", "deny", "from", ip, "to", "any")
			return "ufw", out, err
		case "unblock_ip":
			out, err := r.runCmd(ctx, nil, "ufw", "delete", "deny", "from", ip, "to", "any")
			return "ufw", out, err
		case "close_port":
			portSpec := fmt.Sprintf("%d/%s", port, proto)
			if proto == "both" {
				portSpec = strconv.Itoa(port)
			}
			out, err := r.runCmd(ctx, nil, "ufw", "deny", portSpec)
			return "ufw", out, err
		}
	}

	bin := "iptables"
	if isV6 {
		bin = "ip6tables"
	}
	if _, err := r.lookPath(bin); err == nil {
		switch op {
		case "block_ip":
			out, err := r.runCmd(ctx, nil, bin, "-w", "5", "-I", "INPUT", "1", "-s", ip, "-j", "DROP")
			return bin, out, err
		case "unblock_ip":
			out, err := r.runCmd(ctx, nil, bin, "-w", "5", "-D", "INPUT", "-s", ip, "-j", "DROP")
			return bin, out, err
		case "close_port":
			protos := []string{proto}
			if proto == "both" {
				protos = []string{"tcp", "udp"}
			}
			var combined []byte
			for _, pr := range protos {
				out, err := r.runCmd(ctx, nil, bin, "-w", "5", "-I", "INPUT", "1", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP")
				combined = append(combined, out...)
				if err != nil {
					return bin, combined, err
				}
			}
			return bin, combined, nil
		}
	}
	return "", nil, errors.New("no supported firewall binary (ufw/iptables) found")
}

func (r *PrivilegedRegistry) revertFirewallBlockIP(ctx context.Context, backend, ip string) error {
	canonical, isV6, _, ok := policy.NormalizeBlockTarget(ip)
	if !ok {
		return fmt.Errorf("invalid ip %q in snapshot", ip)
	}
	if backend == "ufw" {
		_, err := r.runCmd(ctx, nil, "ufw", "delete", "deny", "from", canonical, "to", "any")
		return err
	}
	bin := "iptables"
	if isV6 {
		bin = "ip6tables"
	}
	_, err := r.runCmd(ctx, nil, bin, "-w", "5", "-D", "INPUT", "-s", canonical, "-j", "DROP")
	return err
}

func (r *PrivilegedRegistry) revertFirewallClosePort(ctx context.Context, backend string, port int, proto string) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid port %d in snapshot", port)
	}
	if proto == "" {
		proto = "tcp"
	}
	if backend == "ufw" {
		portSpec := fmt.Sprintf("%d/%s", port, proto)
		if proto == "both" {
			portSpec = strconv.Itoa(port)
		}
		_, err := r.runCmd(ctx, nil, "ufw", "delete", "deny", portSpec)
		return err
	}
	protos := []string{proto}
	if proto == "both" {
		protos = []string{"tcp", "udp"}
	}
	for _, pr := range protos {
		if _, err := r.runCmd(ctx, nil, "iptables", "-w", "5", "-D", "INPUT", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP"); err != nil {
			return err
		}
	}
	return nil
}

func (r *PrivilegedRegistry) execSystemdAction(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Op         string `json:"op"`
		Unit       string `json:"unit"`
		IncidentID string `json:"incident_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	p.Op = strings.ToLower(strings.TrimSpace(p.Op))
	p.Unit = strings.TrimSpace(p.Unit)
	if p.Op != "restart" && p.Op != "stop" && p.Op != "reload" {
		return "", fmt.Errorf("unsupported systemd op %q", p.Op)
	}
	if !reSystemdUnit.MatchString(p.Unit) {
		return "", fmt.Errorf("invalid systemd unit %q", p.Unit)
	}

	out, err := r.runCmd(ctx, nil, "systemctl", p.Op, "--", p.Unit)
	if err != nil {
		return string(out), fmt.Errorf("systemctl %s %s: %w", p.Op, p.Unit, err)
	}
	res := map[string]any{
		"status": "ok",
		"op":     p.Op,
		"unit":   p.Unit,
		"output": strings.TrimSpace(string(out)),
	}
	if r.journal != nil && p.Op == "stop" {
		rec, jErr := r.journal.RecordAndArm(
			ctx, p.IncidentID, r.nodeID, "systemd_action", p.Unit,
			map[string]any{"op": p.Op, "unit": p.Unit},
			map[string]any{"op": p.Op, "unit": p.Unit},
			false,
		)
		if jErr == nil && rec != nil {
			res["action_id"] = rec.ID
			res["action_record"] = rec
		}
	}
	return marshalCompact(res), nil
}

func (r *PrivilegedRegistry) execDockerAction(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Op         string `json:"op"`
		Container  string `json:"container"`
		IncidentID string `json:"incident_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	p.Op = strings.ToLower(strings.TrimSpace(p.Op))
	p.Container = strings.TrimSpace(p.Container)
	if p.Op != "restart" && p.Op != "stop" && p.Op != "pause" && p.Op != "unpause" {
		return "", fmt.Errorf("unsupported docker op %q", p.Op)
	}
	if !reDockerTarget.MatchString(p.Container) {
		return "", fmt.Errorf("invalid container name/id %q", p.Container)
	}

	out, err := r.runCmd(ctx, nil, "docker", p.Op, p.Container)
	if err != nil {
		return string(out), fmt.Errorf("docker %s %s: %w", p.Op, p.Container, err)
	}
	res := map[string]any{
		"status":    "ok",
		"op":        p.Op,
		"container": p.Container,
		"output":    strings.TrimSpace(string(out)),
	}
	if r.journal != nil && (p.Op == "stop" || p.Op == "pause") {
		rec, jErr := r.journal.RecordAndArm(
			ctx, p.IncidentID, r.nodeID, "docker_action", p.Container,
			map[string]any{"op": p.Op, "container": p.Container},
			map[string]any{"op": p.Op, "container": p.Container},
			false,
		)
		if jErr == nil && rec != nil {
			res["action_id"] = rec.ID
			res["action_record"] = rec
		}
	}
	return marshalCompact(res), nil
}

func (r *PrivilegedRegistry) execFreezeProcess(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		PID        int    `json:"pid"`
		StartTime  uint64 `json:"start_time"`
		IncidentID string `json:"incident_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	if p.PID <= 1 {
		return "", fmt.Errorf("invalid pid %d", p.PID)
	}
	curStart, _ := readProcStartTime(r.procRoot, p.PID)
	if p.StartTime > 0 && curStart > 0 && curStart != p.StartTime {
		return "", fmt.Errorf("pid %d reused (expected starttime %d, got %d)", p.PID, p.StartTime, curStart)
	}
	if err := r.signalPID(p.PID, sigStopNum); err != nil {
		return "", fmt.Errorf("freeze pid %d: %w", p.PID, err)
	}
	res := map[string]any{
		"status": "frozen",
		"pid":    p.PID,
	}
	if r.journal != nil {
		rec, jErr := r.journal.RecordAndArm(
			ctx, p.IncidentID, r.nodeID, "freeze_process", strconv.Itoa(p.PID),
			map[string]any{"pid": p.PID},
			map[string]any{"pid": p.PID, "start_time": curStart},
			false,
		)
		if jErr == nil && rec != nil {
			res["action_id"] = rec.ID
			res["action_record"] = rec
		}
	}
	return marshalCompact(res), nil
}

func (r *PrivilegedRegistry) execKillProcess(_ context.Context, args json.RawMessage) (string, error) {
	var p struct {
		PID       int    `json:"pid"`
		StartTime uint64 `json:"start_time"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	if p.PID <= 1 {
		return "", fmt.Errorf("invalid pid %d", p.PID)
	}
	if p.StartTime > 0 {
		curStart, err := readProcStartTime(r.procRoot, p.PID)
		if err != nil {
			return "", fmt.Errorf("verify pid %d starttime: %w", p.PID, err)
		}
		if curStart != p.StartTime {
			return "", fmt.Errorf("pid %d reused (expected starttime %d, got %d)", p.PID, p.StartTime, curStart)
		}
	}
	if err := r.signalPID(p.PID, sigKillNum); err != nil {
		return "", fmt.Errorf("kill pid %d: %w", p.PID, err)
	}
	return marshalCompact(map[string]any{
		"status": "killed",
		"pid":    p.PID,
	}), nil
}

func (r *PrivilegedRegistry) execCrowdSecBan(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		IP         string `json:"ip"`
		Duration   string `json:"duration"`
		Reason     string `json:"reason"`
		IncidentID string `json:"incident_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	canonical, _, _, ok := policy.NormalizeBlockTarget(p.IP)
	if !ok {
		return "", fmt.Errorf("invalid IP %q", p.IP)
	}
	dur := 4 * time.Hour
	if strings.TrimSpace(p.Duration) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(p.Duration))
		if err != nil || d <= 0 {
			return "", fmt.Errorf("invalid duration %q", p.Duration)
		}
		if d > maxCrowdSecDuration {
			d = maxCrowdSecDuration
		}
		dur = d
	}
	reason := strings.TrimSpace(p.Reason)
	if reason == "" {
		reason = "vigil security response"
	}
	out, err := r.runCmd(ctx, nil, "cscli", "decisions", "add", "--ip", canonical, "--duration", dur.String(), "--reason", reason)
	if err != nil {
		return string(out), fmt.Errorf("cscli ban %s: %w", canonical, err)
	}
	res := map[string]any{
		"status":   "banned",
		"ip":       canonical,
		"duration": dur.String(),
		"output":   strings.TrimSpace(string(out)),
	}
	if r.journal != nil {
		rec, jErr := r.journal.RecordAndArm(
			ctx, p.IncidentID, r.nodeID, "crowdsec_ban", canonical,
			map[string]any{"ip": canonical, "duration": dur.String()},
			map[string]any{"ip": canonical},
			true,
		)
		if jErr == nil && rec != nil {
			res["action_id"] = rec.ID
			res["action_record"] = rec
		}
	}
	return marshalCompact(res), nil
}

func (r *PrivilegedRegistry) execCleanCache(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Op     string `json:"op"`
		Target string `json:"target"`
		KeepMB int    `json:"keep_mb"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	p.Op = strings.ToLower(strings.TrimSpace(p.Op))
	switch p.Op {
	case "journal_vacuum":
		keep := p.KeepMB
		if keep <= 0 {
			keep = 200
		}
		if keep > maxJournalVacuumKeepMB {
			keep = maxJournalVacuumKeepMB
		}
		out, err := r.runCmd(ctx, nil, "journalctl", fmt.Sprintf("--vacuum-size=%dM", keep))
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "ok", "op": p.Op, "keep_mb": keep, "output": strings.TrimSpace(string(out))}), nil
	case "apt_clean":
		out, err := r.runCmd(ctx, nil, "apt-get", "clean")
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "ok", "op": p.Op, "output": strings.TrimSpace(string(out))}), nil
	case "docker_builder_prune":
		out, err := r.runCmd(ctx, nil, "docker", "builder", "prune", "-f")
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "ok", "op": p.Op, "output": strings.TrimSpace(string(out))}), nil
	case "docker_image_prune":
		out, err := r.runCmd(ctx, nil, "docker", "image", "prune", "-f")
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "ok", "op": p.Op, "output": strings.TrimSpace(string(out))}), nil
	case "pkg_cache_clean":
		cleanPath, ok := validateAllowedCacheDir(p.Target)
		if !ok {
			return "", fmt.Errorf("cache path %q is not in strict allowlist", p.Target)
		}
		removed, err := r.cleanConfinedCacheDir(cleanPath)
		if err != nil {
			return "", err
		}
		return marshalCompact(map[string]any{"status": "ok", "op": p.Op, "target": cleanPath, "removed_entries": removed}), nil
	default:
		return "", fmt.Errorf("unsupported clean_cache op %q", p.Op)
	}
}

// cleanConfinedCacheDir verifies that NO ancestor or leaf component of cleanPath
// is a symlink, re-validates the resolved path against validateAllowedCacheDir,
// and confines all deletions inside an os.OpenRoot handle so symlinks cannot
// redirect root deletions outside the cache directory.
func (r *PrivilegedRegistry) cleanConfinedCacheDir(cleanPath string) (int, error) {
	baseRoot := "/"
	if r.cacheFSRoot != "" {
		resolvedBase, err := filepath.EvalSymlinks(r.cacheFSRoot)
		if err != nil {
			return 0, fmt.Errorf("resolve cache root: %w", err)
		}
		baseRoot = filepath.Clean(resolvedBase)
	}

	relTarget := strings.TrimPrefix(cleanPath, "/")
	if relTarget == "" || strings.Contains(relTarget, "..") {
		return 0, fmt.Errorf("invalid cache path %q", cleanPath)
	}

	// Open the root boundary and verify EVERY path component from root to leaf is a real non-symlink directory.
	fsRoot, err := os.OpenRoot(baseRoot)
	if err != nil {
		return 0, fmt.Errorf("open root %s: %w", baseRoot, err)
	}
	defer func() { _ = fsRoot.Close() }()

	parts := strings.Split(relTarget, "/")
	curRel := ""
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return 0, fmt.Errorf("invalid cache path component %q", part)
		}
		if curRel == "" {
			curRel = part
		} else {
			curRel = curRel + "/" + part
		}
		fi, lErr := fsRoot.Lstat(curRel)
		if lErr != nil {
			return 0, fmt.Errorf("lstat cache path component %q: %w", curRel, lErr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("refusing cache cleanup across symlink component %q", "/"+curRel)
		}
		if !fi.IsDir() {
			return 0, fmt.Errorf("cache path component %q is not a directory", "/"+curRel)
		}
	}

	// Double-check with EvalSymlinks and re-validate the canonical relative path against the strict allowlist.
	fullPath := filepath.Join(baseRoot, filepath.FromSlash(relTarget))
	resolved, err := filepath.EvalSymlinks(fullPath)
	if err != nil {
		return 0, fmt.Errorf("resolve cache path %q: %w", cleanPath, err)
	}
	resolved = filepath.Clean(resolved)
	if resolved != fullPath {
		return 0, fmt.Errorf("refusing cache cleanup: %q resolved through symlink to %q", cleanPath, resolved)
	}
	if _, ok := validateAllowedCacheDir(cleanPath); !ok {
		return 0, fmt.Errorf("resolved cache path %q is not in strict allowlist", cleanPath)
	}

	cacheRoot, err := fsRoot.OpenRoot(relTarget)
	if err != nil {
		return 0, fmt.Errorf("open confined cache root %q: %w", cleanPath, err)
	}
	defer func() { _ = cacheRoot.Close() }()

	entries, err := os.ReadDir(fullPath)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		if err := cacheRoot.RemoveAll(name); err == nil {
			removed++
		}
	}
	return removed, nil
}

// TODO(wave2): delegate to policy.IsAllowedPkgCachePath once Wave 1 merges.
func validateAllowedCacheDir(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) || strings.Contains(raw, "..") {
		return "", false
	}
	clean := filepath.Clean(strings.TrimSpace(raw))
	if !filepath.IsAbs(clean) {
		return "", false
	}
	allowedSubdirs := map[string]struct{}{
		"pip": {}, "uv": {}, "npm": {}, "yarn": {}, "pnpm": {},
		"go-build": {}, "huggingface": {}, "torch": {}, "node-gyp": {},
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(parts) == 3 && parts[0] == "root" && parts[1] == ".cache" {
		if _, ok := allowedSubdirs[parts[2]]; ok {
			return clean, true
		}
	}
	if len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".cache" {
		if _, ok := allowedSubdirs[parts[3]]; ok {
			return clean, true
		}
	}
	if clean == "/root/.npm/_cacache" || clean == "/root/go/pkg/mod/cache" {
		return clean, true
	}
	if len(parts) == 4 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) && parts[2] == ".npm" && parts[3] == "_cacache" {
		return clean, true
	}
	if len(parts) == 6 && parts[0] == "home" && reValidLinuxUser.MatchString(parts[1]) &&
		parts[2] == "go" && parts[3] == "pkg" && parts[4] == "mod" && parts[5] == "cache" {
		return clean, true
	}
	return "", false
}

func (r *PrivilegedRegistry) execPatchPackage(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Package string `json:"package"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	pkg := strings.TrimSpace(p.Package)
	if !rePackageName.MatchString(pkg) {
		return "", fmt.Errorf("invalid package name %q", pkg)
	}
	if policy.IsKernelPackageName(pkg) {
		return "", fmt.Errorf("kernel package %q cannot be patched automatically", pkg)
	}

	switch {
	case r.hasBin("apt-get"):
		out, err := r.runCmd(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "install", "-y", "--only-upgrade", "--no-remove", "--", pkg)
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "patched", "manager": "apt", "package": pkg, "output": strings.TrimSpace(string(out))}), nil
	case r.hasBin("dnf"):
		out, err := r.runCmd(ctx, nil, "dnf", "upgrade", "-y", "--", pkg)
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "patched", "manager": "dnf", "package": pkg, "output": strings.TrimSpace(string(out))}), nil
	case r.hasBin("apk"):
		out, err := r.runCmd(ctx, nil, "apk", "upgrade", "--", pkg)
		if err != nil {
			return string(out), err
		}
		return marshalCompact(map[string]any{"status": "patched", "manager": "apk", "package": pkg, "output": strings.TrimSpace(string(out))}), nil
	default:
		return "", errors.New("no supported package manager (apt-get/dnf/apk) found")
	}
}

func (r *PrivilegedRegistry) hasBin(name string) bool {
	_, err := r.lookPath(name)
	return err == nil
}

var defaultAllowedEvidencePrefixes = []string{
	"/var/log/",
	"/etc/nginx/",
	"/etc/caddy/",
	"/etc/systemd/system/",
	"/etc/cron.d/",
	"/etc/cron.daily/",
	"/etc/cron.hourly/",
	"/tmp/",
	"/dev/shm/",
}

func matchAllowedEvidenceRoot(clean string, prefixes []string) (rootDir, relPath string, ok bool) {
	for _, pfx := range prefixes {
		norm := filepath.Clean(pfx) + string(filepath.Separator)
		if strings.HasPrefix(clean, norm) {
			rel := strings.TrimPrefix(clean, norm)
			if rel == "" || rel == "." {
				return "", "", false
			}
			return strings.TrimSuffix(norm, string(filepath.Separator)), rel, true
		}
	}
	return "", "", false
}

func scrubSystemdEnvLines(text string) string {
	lines := strings.Split(text, "\n")
	changed := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "EnvironmentFile="):
			lines[i] = "EnvironmentFile=[REDACTED:systemd_env_file]"
			changed = true
		case strings.HasPrefix(trimmed, "Environment="):
			lines[i] = "Environment=[REDACTED:systemd_env]"
			changed = true
		}
	}
	if !changed {
		return text
	}
	return strings.Join(lines, "\n")
}

func (r *PrivilegedRegistry) execSaveEvidence(_ context.Context, args json.RawMessage) (string, error) {
	var p struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	if strings.ContainsRune(p.Path, 0) {
		return "", fmt.Errorf("invalid evidence path %q", p.Path)
	}
	clean := filepath.Clean(strings.TrimSpace(p.Path))
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("invalid evidence path %q", p.Path)
	}
	if _, _, ok := matchAllowedEvidenceRoot(clean, r.evidencePrefixes); !ok {
		return "", fmt.Errorf("evidence path %q is outside forensic allowlist", clean)
	}
	if isDeniedEvidenceSecretPath(clean) {
		return "", fmt.Errorf("refusing to collect sensitive secret path %q", clean)
	}

	// Resolve all parent and leaf symlinks, then re-verify BOTH forensic allowlist and secret denylist.
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("resolve evidence path %q: %w", clean, err)
	}
	resolved = filepath.Clean(resolved)
	rootDir, relPath, ok := matchAllowedEvidenceRoot(resolved, r.evidencePrefixes)
	if !ok {
		return "", fmt.Errorf("resolved evidence path %q escapes forensic allowlist", clean)
	}
	if isDeniedEvidenceSecretPath(resolved) {
		return "", fmt.Errorf("refusing to collect sensitive secret path %q", clean)
	}

	// Open strictly confined within rootDir via os.OpenRoot, verifying every component is non-symlink
	// and checking Lstat + fstat SameFile to eliminate TOCTOU symlink swaps.
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return "", fmt.Errorf("open evidence root %s: %w", rootDir, err)
	}
	defer func() { _ = root.Close() }()

	relSlash := filepath.ToSlash(relPath)
	parts := strings.Split(relSlash, "/")
	cur := ""
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("invalid evidence relative path %q", relPath)
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		fi, lErr := root.Lstat(cur)
		if lErr != nil {
			return "", lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing evidence symlink component %q", cur)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return "", fmt.Errorf("evidence parent %q is not a directory", cur)
		}
		if i == len(parts)-1 && !fi.Mode().IsRegular() {
			return "", fmt.Errorf("evidence path %q must be a regular file", clean)
		}
	}

	lstatInfo, err := root.Lstat(relSlash)
	if err != nil {
		return "", err
	}
	if !lstatInfo.Mode().IsRegular() {
		return "", fmt.Errorf("evidence path %q must be a regular non-symlink file", clean)
	}

	src, err := root.Open(relSlash)
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()

	fstatInfo, err := src.Stat()
	if err != nil {
		return "", err
	}
	if !fstatInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fstatInfo) {
		return "", fmt.Errorf("evidence path %q changed concurrently during open", clean)
	}

	if strings.TrimSpace(r.dataDir) == "" {
		return "", errors.New("evidence data directory not configured")
	}
	evDir := filepath.Join(r.dataDir, "evidence")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		return "", err
	}

	data, err := io.ReadAll(io.LimitReader(src, maxEvidenceCopyBytes))
	if err != nil {
		return "", err
	}

	// Scrub systemd env secrets and redact all credentials BEFORE persisting evidence to disk.
	content := string(data)
	if strings.HasPrefix(resolved, "/etc/systemd/system/") {
		content = scrubSystemdEnvLines(content)
	}
	if r.redactor != nil {
		content, _ = r.redactor.Redact(content)
	}

	dstName := fmt.Sprintf("%d-%s", time.Now().UTC().UnixNano(), filepath.Base(resolved))
	dstPath := filepath.Join(evDir, dstName)
	if err := os.WriteFile(dstPath, []byte(content), 0o600); err != nil {
		return "", err
	}
	return marshalCompact(map[string]any{
		"status": "saved",
		"source": resolved,
		"saved":  dstPath,
		"bytes":  len(content),
	}), nil
}

// TODO(wave2): delegate to policy.IsDeniedSecretPath once Wave 1 merges.
func isDeniedEvidenceSecretPath(clean string) bool {
	lower := strings.ToLower(clean)
	base := filepath.Base(lower)
	switch lower {
	case "/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/master.passwd", "/etc/vigil":
		return true
	}
	if strings.HasPrefix(lower, "/etc/vigil/") {
		return true
	}
	if strings.HasPrefix(lower, "/proc/") && strings.HasSuffix(lower, "/environ") {
		return true
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") ||
		strings.Contains(base, "htpasswd") || base == ".netrc" || base == ".pgpass" {
		return true
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, sshKey := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
		if base == sshKey {
			return true
		}
	}
	return false
}

func (r *PrivilegedRegistry) execUndoAction(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		ActionID string `json:"action_id"`
	}
	if err := json.Unmarshal(args, &p); err != nil || strings.TrimSpace(p.ActionID) == "" {
		return "", errors.New("action_id is required")
	}
	if r.journal == nil {
		return "", errors.New("action journal unavailable")
	}
	rec, err := r.journal.UndoAction(ctx, strings.TrimSpace(p.ActionID))
	if err != nil {
		return "", err
	}
	return marshalCompact(map[string]any{
		"action_id":     rec.ID,
		"action_record": rec,
		"status":        rec.Status,
	}), nil
}

func (r *PrivilegedRegistry) execConfirmAction(ctx context.Context, args json.RawMessage) (string, error) {
	var p struct {
		ActionID string `json:"action_id"`
		ID       string `json:"id"`
	}
	if err := json.Unmarshal(args, &p); err != nil {
		return "", err
	}
	id := strings.TrimSpace(p.ActionID)
	if id == "" {
		id = strings.TrimSpace(p.ID)
	}
	if id == "" {
		return "", errors.New("action_id is required")
	}
	if r.journal == nil {
		return "", errors.New("action journal unavailable")
	}
	if err := r.journal.ConfirmAction(ctx, id); err != nil {
		return "", err
	}
	return marshalCompact(map[string]any{
		"action_id": id,
		"status":    "confirmed",
	}), nil
}

func readProcStartTime(procRoot string, pid int) (uint64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	data, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	line := strings.TrimSpace(string(data))
	idx := strings.LastIndexByte(line, ')')
	if idx < 0 || idx+1 >= len(line) {
		return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(line[idx+1:])
	if len(fields) <= 19 {
		return 0, fmt.Errorf("truncated /proc/%d/stat", pid)
	}
	st, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || st == 0 {
		return 0, fmt.Errorf("invalid starttime in /proc/%d/stat", pid)
	}
	return st, nil
}

func marshalCompact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	return string(b)
}
