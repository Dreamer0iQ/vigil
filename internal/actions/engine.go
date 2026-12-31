package actions

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
	"vigil/internal/policy"
)

const (
	defaultActionCmdTimeout      = 20 * time.Second
	maxCrowdSecBanDuration       = 72 * time.Hour
	defaultMaxEvidenceFiles      = 200
	defaultMaxEvidenceTotalBytes = int64(16 << 20)
	defaultMaxSingleEvidenceSize = int64(256 << 10)
)

var evidenceWriteMu sync.Mutex

// Deps bundles dependencies injected into the canonical action tool set.
type Deps struct {
	NodeID           string
	DataDir          string
	Store            core.Store
	Guard            core.PolicyGuard
	Journal          *policy.Journal
	Redactor         *policy.Redactor
	CaptureSocketsFn func(pid int) any

	// Optional per-instance overrides (nil/zero uses package defaults).
	RunCmd                  func(ctx context.Context, name string, args ...string) ([]byte, error)
	LookPath                func(file string) (string, error)
	EvidenceAllowedPrefixes []string
	CacheFSRoot             string
	MaxEvidenceFiles        int
	MaxEvidenceTotalBytes   int64
}

type execEnv struct {
	runCmd   func(ctx context.Context, name string, args ...string) ([]byte, error)
	lookPath func(file string) (string, error)
}

func newExecEnv(deps Deps) execEnv {
	return execEnv{
		runCmd:   deps.RunCmd,
		lookPath: deps.LookPath,
	}
}

func (e execEnv) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.runCmd != nil {
		return e.runCmd(ctx, name, args...)
	}
	return runCmdFn(ctx, name, args...)
}

func (e execEnv) look(file string) (string, error) {
	if e.lookPath != nil {
		return e.lookPath(file)
	}
	return lookPathFn(file)
}

func (e execEnv) hasBin(name string) bool {
	_, err := e.look(name)
	return err == nil
}

func (e execEnv) runPkgMgr(ctx context.Context, name string, args ...string) ([]byte, error) {
	if isProtectSystemFn != nil && isProtectSystemFn() {
		if _, err := e.look("systemd-run"); err == nil {
			srArgs := make([]string, 0, len(args)+6)
			srArgs = append(srArgs, "--wait", "--pipe", "--collect", "--property=PrivateTmp=no", "--", name)
			srArgs = append(srArgs, args...)
			return e.run(ctx, "systemd-run", srArgs...)
		}
	}
	return e.run(ctx, name, args...)
}

var (
	errPIDVerificationFailed = errors.New("pid verification failed")
	errPIDReused             = errors.New("pid reused")

	actionsCmdAllowlist = []string{
		"ufw",
		"nft",
		"iptables",
		"ip6tables",
		"cscli",
		"systemctl",
		"systemd-run",
		"docker",
		"journalctl",
		"apt-get",
		"apt-cache",
		"dpkg-query",
		"dpkg",
		"dnf",
		"yum",
		"rpm",
		"apk",
		"env",
		"stat",
	}

	lookPathFn = exec.LookPath
	runCmdFn   = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if ctx == nil {
			ctx = context.Background()
		}
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, defaultActionCmdTimeout)
			defer cancel()
		}
		cmd, err := execsafe.CommandContext(ctx, actionsCmdAllowlist, name, args...)
		if err != nil {
			return nil, err
		}
		return cmd.CombinedOutput()
	}
	killFn            = syscall.Kill
	selfContainerIDFn = defaultReadSelfContainerID
	isProtectSystemFn = DefaultIsProtectSystemActive
	actionProcRoot    = ""
)

// LookPath resolves an allowlisted binary using the configured lookup hook.
func LookPath(file string) (string, error) {
	return lookPathFn(file)
}

// RunCmd executes an allowlisted binary via execsafe with a default deadline.
func RunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runCmdFn(ctx, name, args...)
}

// SetCmdHooks overrides LookPath and RunCmd for unit tests and returns a restore callback.
func SetCmdHooks(
	lookPath func(file string) (string, error),
	runCmd func(ctx context.Context, name string, args ...string) ([]byte, error),
) func() {
	origLook := lookPathFn
	origRun := runCmdFn
	if lookPath != nil {
		lookPathFn = lookPath
	}
	if runCmd != nil {
		runCmdFn = runCmd
	}
	return func() {
		lookPathFn = origLook
		runCmdFn = origRun
	}
}

func procRootForGuard(g core.PolicyGuard) string {
	if strings.TrimSpace(actionProcRoot) != "" {
		return actionProcRoot
	}
	if pg, ok := g.(*policy.Guard); ok && pg != nil {
		return pg.ProcRoot()
	}
	return "/proc"
}

// ReadProcStartTime parses field 22 (starttime, in clock ticks since boot) from /proc/<pid>/stat.
// Uses LastIndexByte(')') so process names containing spaces or parentheses are parsed safely.
func ReadProcStartTime(procRoot string, pid int) (uint64, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid pid %d", pid)
	}
	if strings.TrimSpace(procRoot) == "" {
		procRoot = "/proc"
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
	// After "(comm)", fields[0] is field 3 (state) and fields[19] is field 22 (starttime).
	if len(fields) <= 19 {
		return 0, fmt.Errorf("truncated /proc/%d/stat (%d fields)", pid, len(fields))
	}
	st, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || st == 0 {
		return 0, fmt.Errorf("invalid starttime %q in /proc/%d/stat", fields[19], pid)
	}
	return st, nil
}

func readProcStartTime(procRoot string, pid int) (uint64, error) {
	return ReadProcStartTime(procRoot, pid)
}

func parseCrowdSecDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 4 * time.Hour, nil
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("invalid negative duration %q", raw)
	}
	if strings.HasSuffix(strings.ToLower(s), "d") {
		daysStr := strings.TrimSpace(s[:len(s)-1])
		days, err := strconv.Atoi(daysStr)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		if days > 3650 {
			return maxCrowdSecBanDuration + time.Hour, nil
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return d, nil
}

func crowdsecHasExistingDecision(raw []byte, ip string) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "[]" {
		return false
	}
	if strings.Contains(strings.ToLower(trimmed), "no active decisions") {
		return false
	}
	var arr []any
	if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
		return len(arr) > 0
	}
	return strings.Contains(trimmed, ip)
}

func unmarshalStrictLower(raw json.RawMessage, dst any) error {
	_, canonical, err := policy.DecodeStrictLowerArgs(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(canonical, dst)
}

func defaultReadSelfContainerID() string {
	if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		if cid := policy.ParseSelfContainerID(string(data)); cid != "" {
			return cid
		}
	}
	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		if cid := policy.ParseSelfContainerID(string(data)); cid != "" {
			return cid
		}
	}
	return ""
}

func parseSystemctlStateToken(raw string) string {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		tok := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if tok == "" {
			continue
		}
		switch tok {
		case "active", "reloading", "inactive", "failed", "activating", "deactivating", "maintenance", "dead",
			"enabled", "enabled-runtime", "disabled", "masked", "masked-runtime", "static", "indirect",
			"generated", "transient", "linked", "linked-runtime", "alias", "not-found":
			return tok
		}
		return ""
	}
	return ""
}

type dockerInspectMeta struct {
	name      string
	image     string
	id        string
	state     string
	inspected bool
}

func (e execEnv) inspectDockerContainer(ctx context.Context, container string) (dockerInspectMeta, error) {
	out, err := e.run(ctx, "docker", "inspect", "--format", "{{.Name}}|{{.Config.Image}}|{{.Id}}|{{.State.Status}}", "--", container)
	if err != nil {
		return dockerInspectMeta{}, err
	}
	line := strings.TrimSpace(string(out))
	parts := strings.SplitN(line, "|", 4)
	if len(parts) < 3 {
		return dockerInspectMeta{}, fmt.Errorf("unexpected docker inspect output: %q", line)
	}
	meta := dockerInspectMeta{
		name:      strings.TrimSpace(parts[0]),
		image:     strings.TrimSpace(parts[1]),
		id:        strings.TrimSpace(parts[2]),
		inspected: true,
	}
	if len(parts) >= 4 {
		meta.state = strings.ToLower(strings.TrimSpace(parts[3]))
	}
	return meta, nil
}

// RegisterActionTools registers all 11 canonical privileged/remediation action tools onto r.
func RegisterActionTools(r core.ToolRegistry, deps Deps) {
	if r == nil {
		return
	}
	env := newExecEnv(deps)
	redactor := deps.Redactor
	if redactor == nil {
		redactor = policy.NewRedactor()
	}

	// 1. systemd_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "Control a systemd .service/.socket/.timer unit (restart/stop/start/disable/enable). Protected services (sshd, systemd, vigil, tailscaled, wg-quick@*, postgresql*, ufw, nftables, firewalld, crowdsec, fail2ban, docker, containerd, dbus-broker, systemd-logind) cannot be stopped/disabled.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["restart","stop","start","disable","enable"]},
					"unit":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["op","unit"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op         string `json:"op"`
				Unit       string `json:"unit"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "restart", "stop", "start", "disable", "enable") {
				return "", fmt.Errorf("unsupported systemd op %q", p.Op)
			}
			unit := strings.TrimSpace(p.Unit)
			if !policy.IsAllowedSystemdActionUnit(unit) {
				return "", fmt.Errorf("invalid or disallowed systemd unit %q (only .service, .socket, .timer allowed)", p.Unit)
			}
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("systemd_action", unit, map[string]any{"op": p.Op, "unit": unit}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}
			// Fail-closed alias resolution via `systemctl show --property=Id,Names --value -- <unit>`
			// so systemd aliases cannot bypass protected/vigil/dangerous unit guards even when Guard is nil.
			showOut, showErr := env.run(ctx, "systemctl", "show", "--property=Id,Names", "--value", "--", unit)
			if showErr != nil {
				return "", fmt.Errorf("policy denied: %w: refusing to %s systemd unit %q (alias resolution failed: %v)", policy.ErrAntiLockout, p.Op, unit, showErr)
			}
			resolvedID, resolvedNames := policy.ParseSystemdShowOutput(string(showOut))
			if err := policy.CheckResolvedSystemdUnit(p.Op, unit, resolvedID, resolvedNames); err != nil {
				return "", fmt.Errorf("policy denied: %w", err)
			}
			// Parse stdout even on non-zero exit codes (systemctl is-active exits 3 for inactive/failed;
			// systemctl is-enabled exits 1 for disabled/masked).
			prevState := "unknown"
			if out, _ := env.run(ctx, "systemctl", "is-active", unit); len(out) > 0 {
				if tok := parseSystemctlStateToken(string(out)); tok != "" {
					prevState = tok
				}
			}
			prevEnabled := "unknown"
			if out, _ := env.run(ctx, "systemctl", "is-enabled", unit); len(out) > 0 {
				if tok := parseSystemctlStateToken(string(out)); tok != "" {
					prevEnabled = tok
				}
			}
			snap := map[string]any{
				"unit":         unit,
				"prev_state":   prevState,
				"prev_enabled": prevEnabled,
				"op":           p.Op,
			}
			if p.Op == "restart" {
				snap["reversible"] = false
				snap["non_reversible"] = true
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "systemd_action", unit,
					map[string]any{"op": p.Op, "unit": unit},
					snap,
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing systemd_action without rollback protection): %w", jErr)
				}
			}
			out, err := env.run(ctx, "systemctl", p.Op, unit)
			if err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return string(out), fmt.Errorf("systemctl %s %s failed: %w", p.Op, unit, err)
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"op":            p.Op,
				"unit":          unit,
				"output":        strings.TrimSpace(string(out)),
			}), nil
		},
	})

	// 2. docker_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "docker_action",
			Description: "Control a Docker container (restart/stop/start/pause). Resolves container IDs via docker inspect and refuses protected vigil/vigil-postgres/self containers.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["restart","stop","start","pause"]},
					"container":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["op","container"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op         string `json:"op"`
				Container  string `json:"container"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "restart", "stop", "start", "pause") {
				return "", fmt.Errorf("unsupported docker op %q", p.Op)
			}
			container := strings.TrimSpace(p.Container)
			if container == "" || strings.HasPrefix(container, "-") {
				return "", fmt.Errorf("invalid docker container %q", p.Container)
			}

			selfCID := ""
			if selfContainerIDFn != nil {
				selfCID = selfContainerIDFn()
			}
			if p.Op != "start" && policy.IsProtectedDockerTarget(container, selfCID) {
				return "", fmt.Errorf("policy denied: %w: refusing to %s protected container %q", policy.ErrAntiLockout, p.Op, container)
			}
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("docker_action", container, map[string]any{"op": p.Op, "container": container}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}

			// Resolve container metadata via docker inspect to block hex-ID/alias bypasses and record prior state.
			// Fail CLOSED on ALL inspect errors for destructive operations.
			meta, inspectErr := env.inspectDockerContainer(ctx, container)
			if inspectErr == nil && meta.inspected {
				if p.Op != "start" && policy.IsProtectedDockerMeta(meta.name, meta.image, meta.id, selfCID) {
					return "", fmt.Errorf("policy denied: %w: refusing to %s protected container %q (name=%q image=%q)", policy.ErrAntiLockout, p.Op, container, meta.name, meta.image)
				}
			} else if p.Op != "start" {
				return "", fmt.Errorf("policy denied: %w: refusing to %s unverified container %q (docker inspect failed: %v)", policy.ErrAntiLockout, p.Op, container, inspectErr)
			}

			snap := map[string]any{
				"container":  container,
				"op":         p.Op,
				"prev_state": meta.state,
			}
			if p.Op == "restart" {
				snap["reversible"] = false
				snap["non_reversible"] = true
			}
			if meta.id != "" {
				snap["resolved_id"] = meta.id
			}
			if meta.name != "" {
				snap["resolved_name"] = meta.name
			}

			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "docker_action", container,
					map[string]any{"op": p.Op, "container": container},
					snap,
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing docker_action without rollback protection): %w", jErr)
				}
			}
			out, err := env.run(ctx, "docker", p.Op, container)
			if err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return string(out), fmt.Errorf("docker %s %s failed: %w", p.Op, container, err)
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"op":            p.Op,
				"container":     container,
				"output":        strings.TrimSpace(string(out)),
			}), nil
		},
	})

	// 3. firewall_action
	registerFirewallActionTool(r, deps, env)

	// 4. freeze_process (SIGSTOP / SIGCONT)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "freeze_process",
			Description: "Pause (SIGSTOP) or resume (SIGCONT) a process. Strictly refuses protected processes and owner interactive SSH sessions.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"pid":{"type":"integer"},
					"op":{"type":"string","enum":["freeze","resume"]},
					"name":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["pid"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				PID        int    `json:"pid"`
				Op         string `json:"op"`
				Name       string `json:"name"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil || p.PID <= 1 {
				return "", fmt.Errorf("valid pid > 1 required")
			}
			if p.Op == "" {
				p.Op = "freeze"
			}
			if !isOneOf(p.Op, "freeze", "resume") {
				return "", fmt.Errorf("op must be freeze or resume")
			}
			procRoot := procRootForGuard(deps.Guard)
			startTime, stErr := readProcStartTime(procRoot, p.PID)
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("freeze_process", strconv.Itoa(p.PID), map[string]any{"pid": p.PID, "op": p.Op, "name": p.Name}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
				if !deps.Guard.CanAutoFreeze(p.PID, p.Name, false) {
					return "", fmt.Errorf("policy: refusing to %s protected/interactive process pid=%d (%s)", p.Op, p.PID, p.Name)
				}
			}
			if stErr != nil {
				return "", fmt.Errorf("cannot verify process %d starttime: %w", p.PID, stErr)
			}
			afterGuardST, afterErr := readProcStartTime(procRoot, p.PID)
			if afterErr != nil || afterGuardST != startTime {
				return "", fmt.Errorf("pid %d exited or was reused during policy verification (before=%d after=%d err=%v)", p.PID, startTime, afterGuardST, afterErr)
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "freeze_process", strconv.Itoa(p.PID),
					map[string]any{"pid": p.PID, "op": p.Op, "starttime": startTime},
					map[string]any{"pid": p.PID, "op": p.Op, "name": p.Name, "starttime": startTime},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing freeze_process without rollback protection): %w", jErr)
				}
			}
			sig := syscall.SIGSTOP
			if p.Op == "resume" {
				sig = syscall.SIGCONT
			}
			if err := sendVerifiedSignalWithProcRoot(procRoot, p.PID, startTime, sig); err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"pid":           p.PID,
				"op":            p.Op,
				"starttime":     startTime,
			}), nil
		},
	})

	// 5. kill_process
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "kill_process",
			Description: "Send SIGTERM or SIGKILL to a non-protected process (recorded in action audit journal).",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"pid":{"type":"integer"},
					"force":{"type":"boolean"},
					"name":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["pid"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				PID        int    `json:"pid"`
				Force      bool   `json:"force"`
				Name       string `json:"name"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil || p.PID <= 1 {
				return "", fmt.Errorf("valid pid > 1 required")
			}
			procRoot := procRootForGuard(deps.Guard)
			startTime, stErr := readProcStartTime(procRoot, p.PID)
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("kill_process", strconv.Itoa(p.PID), map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
				if deps.Guard.IsProtectedProcess(p.PID, p.Name, false) {
					return "", fmt.Errorf("policy: refusing to kill protected process pid=%d (%s)", p.PID, p.Name)
				}
			}
			if stErr != nil {
				return "", fmt.Errorf("cannot verify process %d starttime: %w", p.PID, stErr)
			}
			afterGuardST, afterErr := readProcStartTime(procRoot, p.PID)
			if afterErr != nil || afterGuardST != startTime {
				return "", fmt.Errorf("pid %d exited or was reused during policy verification (before=%d after=%d err=%v)", p.PID, startTime, afterGuardST, afterErr)
			}
			sig := syscall.SIGTERM
			if p.Force {
				sig = syscall.SIGKILL
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "kill_process", strconv.Itoa(p.PID),
					map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name, "signal": sig.String(), "starttime": startTime},
					map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name, "signal": sig.String(), "starttime": startTime, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing kill_process without audit trail): %w", jErr)
				}
			}
			if err := sendVerifiedSignalWithProcRoot(procRoot, p.PID, startTime, sig); err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"pid":           p.PID,
				"signal":        sig.String(),
				"starttime":     startTime,
			}), nil
		},
	})

	// 6. save_evidence (Forensic Vault with symlink-safe os.OpenRoot + O_EXCL writes)
	evPrefixes := deps.EvidenceAllowedPrefixes
	if len(evPrefixes) == 0 {
		evPrefixes = allowedEvidencePrefixes
	}
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "save_evidence",
			Description: "Preserve forensic snapshot (cmdline, open sockets, bounded file sample from allowlisted forensic paths) into <dataDir>/evidence/.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"incident_id":{"type":"string"},
					"pid":{"type":"integer"},
					"path":{"type":"string"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				IncidentID string `json:"incident_id"`
				PID        int    `json:"pid"`
				Path       string `json:"path"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			if strings.TrimSpace(deps.DataDir) == "" {
				return "", fmt.Errorf("data_dir not configured for forensic vault")
			}
			evID := newEvidenceID()
			bundle := map[string]any{
				"id":          evID,
				"incident_id": p.IncidentID,
				"node_id":     deps.NodeID,
				"captured_at": time.Now().UTC().Format(time.RFC3339),
			}
			if p.PID > 0 {
				procRoot := procRootForGuard(deps.Guard)
				cmd, _ := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(p.PID), "cmdline"))
				exe, _ := os.Readlink(filepath.Join(procRoot, strconv.Itoa(p.PID), "exe"))
				cmdline, _ := redactor.Redact(strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")))
				bundle["pid"] = p.PID
				bundle["exe"] = exe
				bundle["cmdline"] = cmdline
			}
			if strings.TrimSpace(p.Path) != "" {
				resolved, data, err := readSafeEvidenceSampleWithPrefixes(p.Path, 32*1024, evPrefixes)
				if err != nil {
					return "", err
				}
				sample := string(data)
				if isSystemdUnitPath(resolved) {
					sample = ScrubSystemdEnvLines(sample)
				}
				red, _ := redactor.Redact(sample)
				bundle["file_path"] = resolved
				bundle["file_sample"] = red
			}
			var socks any
			sockCount := 0
			if deps.CaptureSocketsFn != nil {
				socks = deps.CaptureSocketsFn(p.PID)
				sockCount = countCapturedSockets(socks)
			}
			bundle["sockets"] = socks

			payload, err := json.MarshalIndent(bundle, "", "  ")
			if err != nil {
				return "", err
			}
			outPath, err := writeSafeEvidenceFileWithQuota(deps.DataDir, evID+".json", payload, deps.MaxEvidenceFiles, deps.MaxEvidenceTotalBytes)
			if err != nil {
				return "", err
			}
			if deps.Store != nil {
				_ = deps.Store.SaveEvidence(ctx, &core.EvidenceItem{
					ID:         evID,
					IncidentID: p.IncidentID,
					NodeID:     deps.NodeID,
					Kind:       "forensic_bundle",
					Path:       outPath,
					Summary:    fmt.Sprintf("captured pid=%d path=%s sockets=%d", p.PID, p.Path, sockCount),
					CreatedAt:  time.Now().UTC(),
				})
			}
			return mustJSON(map[string]any{"evidence_id": evID, "path": outPath, "sockets": sockCount}), nil
		},
	})

	// 7. crowdsec_ban (arms Dead-Man's Switch so accidental lockout auto-reverts)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "crowdsec_ban",
			Description: "Add a CrowdSec IP ban decision if cscli is installed (respects owner IP anti-lockout, records in action journal, and arms the Dead-Man's Switch).",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"ip":{"type":"string"},
					"duration":{"type":"string","description":"e.g. 4h"},
					"reason":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["ip"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				IP         string `json:"ip"`
				Duration   string `json:"duration"`
				Reason     string `json:"reason"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			canonical, isCIDR, _, ok := policy.NormalizeBlockTarget(p.IP)
			if !ok {
				return "", fmt.Errorf("invalid IP or IPv6 /64 CIDR %q", p.IP)
			}
			p.IP = canonical
			targetFlag := "--ip"
			if isCIDR {
				targetFlag = "--range"
			}
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("crowdsec_ban", p.IP, map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}
			if _, err := env.look("cscli"); err != nil {
				return "", fmt.Errorf("cscli not installed")
			}
			if strings.TrimSpace(p.Duration) == "" {
				p.Duration = "4h"
			}
			dur, durErr := parseCrowdSecDuration(p.Duration)
			if durErr != nil {
				return "", durErr
			}
			if dur > maxCrowdSecBanDuration {
				p.Duration = "72h"
			} else {
				p.Duration = strings.TrimSpace(p.Duration)
			}
			if p.Reason == "" {
				p.Reason = "vigil containment"
			}
			preexisting := false
			if listOut, listErr := env.run(ctx, "cscli", "decisions", "list", targetFlag, p.IP, "-o", "json"); listErr == nil {
				preexisting = crowdsecHasExistingDecision(listOut, p.IP)
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "crowdsec_ban", p.IP,
					map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason},
					map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason, "preexisting": preexisting},
					true,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing crowdsec_ban without rollback protection): %w", jErr)
				}
			}
			out, err := env.run(ctx, "cscli", "decisions", "add", targetFlag, p.IP, "--duration", p.Duration, "--reason", p.Reason)
			if err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return string(out), fmt.Errorf("cscli ban failed: %w", err)
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"ip":            p.IP,
				"duration":      p.Duration,
				"preexisting":   preexisting,
				"deadman_armed": rec != nil,
				"output":        strings.TrimSpace(string(out)),
			}), nil
		},
	})

	// 8-11. undo_action, confirm_action, clean_cache, patch_package
	registerUndoActionTool(r, deps)
	registerConfirmActionTool(r, deps)
	registerCleanCacheActionTool(r, deps, env)
	registerPatchPackageActionTool(r, deps, env)
}

func countCapturedSockets(v any) int {
	if v == nil {
		return 0
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		return rv.Len()
	}
	return 0
}

// writeSafeEvidenceFile confines forensic bundle writes strictly beneath
// <dataDir>/evidence/ using os.OpenRoot, rejecting any symlinked evidence
// directory and creating the destination file atomically with O_CREATE|O_EXCL (0600).
func writeSafeEvidenceFile(dataDir, fileName string, content []byte) (string, error) {
	return writeSafeEvidenceFileWithQuota(dataDir, fileName, content, 0, 0)
}

func writeSafeEvidenceFileWithQuota(dataDir, fileName string, content []byte, maxFiles int, maxTotalBytes int64) (string, error) {
	if maxFiles <= 0 {
		maxFiles = defaultMaxEvidenceFiles
	}
	if maxTotalBytes <= 0 {
		maxTotalBytes = defaultMaxEvidenceTotalBytes
	}
	if int64(len(content)) > defaultMaxSingleEvidenceSize {
		return "", fmt.Errorf("policy: evidence bundle size %d exceeds %d byte cap", len(content), defaultMaxSingleEvidenceSize)
	}
	cleanDataDir := filepath.Clean(strings.TrimSpace(dataDir))
	if cleanDataDir == "" || cleanDataDir == "." {
		return "", fmt.Errorf("data_dir not configured for forensic vault")
	}
	if fileName == "" || fileName == "." || fileName == ".." || strings.ContainsAny(fileName, `/\`) || strings.ContainsRune(fileName, 0) {
		return "", fmt.Errorf("invalid evidence filename %q", fileName)
	}

	evidenceWriteMu.Lock()
	defer evidenceWriteMu.Unlock()

	dataRoot, err := os.OpenRoot(cleanDataDir)
	if err != nil {
		return "", fmt.Errorf("open evidence data_dir %q: %w", cleanDataDir, err)
	}
	defer func() { _ = dataRoot.Close() }()

	evInfo, err := dataRoot.Lstat("evidence")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("lstat evidence dir: %w", err)
		}
		if mkErr := dataRoot.Mkdir("evidence", 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", fmt.Errorf("create evidence dir: %w", mkErr)
		}
		evInfo, err = dataRoot.Lstat("evidence")
		if err != nil {
			return "", fmt.Errorf("lstat created evidence dir: %w", err)
		}
	}
	if evInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("policy: refusing to write evidence into symlinked directory %q", filepath.Join(cleanDataDir, "evidence"))
	}
	if !evInfo.IsDir() {
		return "", fmt.Errorf("policy: evidence path %q is not a directory", filepath.Join(cleanDataDir, "evidence"))
	}

	evRoot, err := dataRoot.OpenRoot("evidence")
	if err != nil {
		return "", fmt.Errorf("open confined evidence root: %w", err)
	}
	defer func() { _ = evRoot.Close() }()

	dotInfo, err := evRoot.Stat(".")
	if err != nil {
		return "", fmt.Errorf("stat confined evidence root: %w", err)
	}
	if !dotInfo.IsDir() || !os.SameFile(evInfo, dotInfo) {
		return "", fmt.Errorf("policy: evidence directory changed concurrently during open")
	}

	dirHandle, dErr := evRoot.Open(".")
	if dErr != nil {
		return "", fmt.Errorf("open evidence directory for quota check: %w", dErr)
	}
	entries, rErr := dirHandle.ReadDir(-1)
	_ = dirHandle.Close()
	if rErr != nil {
		return "", fmt.Errorf("read evidence directory for quota check: %w", rErr)
	}
	var fileCount int
	var totalBytes int64
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		fi, iErr := ent.Info()
		if iErr != nil || !fi.Mode().IsRegular() {
			continue
		}
		fileCount++
		totalBytes += fi.Size()
	}
	if fileCount >= maxFiles {
		return "", fmt.Errorf("policy: forensic evidence vault file quota exceeded (%d >= %d)", fileCount, maxFiles)
	}
	if totalBytes+int64(len(content)) > maxTotalBytes {
		return "", fmt.Errorf("policy: forensic evidence vault byte quota exceeded (%d + %d > %d)", totalBytes, len(content), maxTotalBytes)
	}

	f, err := evRoot.OpenFile(fileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create evidence file %q: %w", fileName, err)
	}
	_, writeErr := f.Write(content)
	closeErr := f.Close()
	if writeErr != nil {
		_ = evRoot.Remove(fileName)
		return "", writeErr
	}
	if closeErr != nil {
		_ = evRoot.Remove(fileName)
		return "", closeErr
	}
	return filepath.Join(cleanDataDir, "evidence", fileName), nil
}

// ScrubSystemdEnvLines redacts Environment= and EnvironmentFile= directives
// (case-insensitive, arbitrary whitespace around '=', including backslash-continued
// multiline directives and embedded #/; comment lines) in systemd unit files so
// secrets never leak into LLM tool outputs or persisted forensic bundles.
func ScrubSystemdEnvLines(raw string) string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	inEnvContinuation := false

	for idx, line := range lines {
		// Preserve trailing empty element produced by Split on trailing newline.
		if idx == len(lines)-1 && line == "" {
			out = append(out, "")
			continue
		}
		trimmedRightCR := strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(trimmedRightCR)

		if inEnvContinuation {
			// Systemd ignores #/; comment lines inside a line continuation without ending it.
			if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			if !strings.HasSuffix(strings.TrimRight(trimmedRightCR, " \t"), "\\") {
				inEnvContinuation = false
			}
			continue
		}

		if key, _, hasEq := strings.Cut(trimmed, "="); hasEq {
			keyTrim := strings.TrimSpace(key)
			leadingWS := trimmedRightCR[:len(trimmedRightCR)-len(strings.TrimLeft(trimmedRightCR, " \t"))]
			if strings.EqualFold(keyTrim, "Environment") {
				out = append(out, leadingWS+"Environment=[REDACTED:systemd_env]")
				if strings.HasSuffix(strings.TrimRight(trimmedRightCR, " \t"), "\\") {
					inEnvContinuation = true
				}
				continue
			}
			if strings.EqualFold(keyTrim, "EnvironmentFile") {
				out = append(out, leadingWS+"EnvironmentFile=[REDACTED:systemd_env_file]")
				if strings.HasSuffix(strings.TrimRight(trimmedRightCR, " \t"), "\\") {
					inEnvContinuation = true
				}
				continue
			}
		}

		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func isSystemdUnitPath(resolved string) bool {
	slash := filepath.ToSlash(filepath.Clean(resolved))
	return strings.HasPrefix(slash, "/etc/systemd/system/") || strings.Contains(slash, "/etc/systemd/system/")
}

var allowedEvidencePrefixes = []string{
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

func isAllowedEvidencePath(p string) bool {
	_, _, ok := matchAllowedEvidenceRoot(p, allowedEvidencePrefixes)
	return ok
}

func matchAllowedEvidenceRoot(p string, prefixes []string) (rootDir, relPath string, ok bool) {
	clean := filepath.Clean(p)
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

func readSafeEvidenceSampleWithPrefixes(rawPath string, maxBytes int64, prefixes []string) (string, []byte, error) {
	if strings.ContainsRune(rawPath, 0) {
		return "", nil, fmt.Errorf("invalid evidence path %q", rawPath)
	}
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "" || cleaned == "." || !filepath.IsAbs(cleaned) {
		return "", nil, fmt.Errorf("invalid evidence path %q", rawPath)
	}
	if _, _, ok := matchAllowedEvidenceRoot(cleaned, prefixes); !ok {
		return "", nil, fmt.Errorf("policy: evidence path %q outside forensic allowlist", rawPath)
	}
	if IsDeniedEvidenceSecretPath(cleaned) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", nil, fmt.Errorf("resolve evidence path %q: %w", rawPath, err)
	}
	resolved = filepath.Clean(resolved)
	rootDir, relPath, ok := matchAllowedEvidenceRoot(resolved, prefixes)
	if !ok {
		return "", nil, fmt.Errorf("policy: resolved evidence path %q outside forensic allowlist", rawPath)
	}
	if IsDeniedEvidenceSecretPath(resolved) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	f, err := OpenRegularNoFollowInRoot(rootDir, relPath)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", nil, err
	}
	return resolved, data, nil
}

// OpenRegularNoFollowInRoot opens relPath confined beneath rootDir using os.OpenRoot
// (preventing intermediate directory symlink swaps from escaping rootDir), then opens the
// final path component relative to the pinned parent directory fd with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC
// and verifies via fstat that it is a regular file.
func OpenRegularNoFollowInRoot(rootDir, relPath string) (*os.File, error) {
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "" || cleanRel == "." || filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
		return nil, fmt.Errorf("policy: invalid relative path %q under root %q", relPath, rootDir)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	parentRel := filepath.Dir(cleanRel)
	base := filepath.Base(cleanRel)
	parentDir, err := root.Open(parentRel)
	if err != nil {
		return nil, err
	}
	defer parentDir.Close()

	fd, err := openatNoFollowReadOnly(int(parentDir.Fd()), base)
	runtime.KeepAlive(parentDir)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(rootDir, cleanRel))
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("policy: failed to wrap opened fd for %q", filepath.Join(rootDir, cleanRel))
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("policy: refusing to read non-regular file %q (mode %s)", filepath.Join(rootDir, cleanRel), fi.Mode())
	}
	return f, nil
}

// OpenRegularNoFollow opens path read-only without following symlinks and without blocking on
// FIFOs/devices, then verifies via fstat that the opened fd refers to a regular file.
func OpenRegularNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("policy: refusing to read non-regular file %q (mode %s)", path, fi.Mode())
	}
	return f, nil
}

// IsDeniedEvidenceSecretPath reports whether p points to a denied secret path
// or vigil state/key directory that must never be copied into forensic evidence.
func IsDeniedEvidenceSecretPath(p string) bool {
	if policy.IsDeniedSecretPath(p) {
		return true
	}
	norm := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	for _, dir := range []string{"/var/lib/vigil", "/var/lib/vigil-agent", "/var/lib/vigil-hub", "/var/lib/vigil-execd"} {
		if norm == dir || strings.HasPrefix(norm, dir+"/") {
			return true
		}
	}
	return false
}

func isOneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func recordID(rec *core.ActionRecord) string {
	if rec == nil {
		return ""
	}
	return rec.ID
}

func newEvidenceID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "ev-" + hex.EncodeToString(b[:])
}
