package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
)

const defaultActionCmdTimeout = 20 * time.Second

var (
	lookPathFn = exec.LookPath
	runCmdFn   = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, defaultActionCmdTimeout)
			defer cancel()
		}
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
	killFn            = syscall.Kill
	selfContainerIDFn = defaultReadSelfContainerID
	isProtectSystemFn = defaultIsProtectSystemActive

	reUFWV6RuleLine = regexp.MustCompile(`^\[\s*(\d+)\]\s+.*\(v6\)`)
)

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

// defaultIsProtectSystemActive detects whether vigil is running inside a systemd service
// with ProtectSystem=full (or strict), where /usr or /etc is mounted read-only in our mount namespace.
func defaultIsProtectSystemActive() bool {
	if strings.TrimSpace(os.Getenv("INVOCATION_ID")) == "" {
		return false
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// mountinfo format: id parent major:minor root mountpoint mountopts ...
		if len(fields) < 6 {
			continue
		}
		mp := fields[4]
		if mp != "/usr" && mp != "/etc" {
			continue
		}
		for _, opt := range strings.Split(fields[5], ",") {
			if opt == "ro" {
				return true
			}
		}
	}
	return false
}

func runPkgManagerCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	if isProtectSystemFn != nil && isProtectSystemFn() {
		if _, err := lookPathFn("systemd-run"); err == nil {
			srArgs := make([]string, 0, len(args)+6)
			srArgs = append(srArgs, "--wait", "--pipe", "--collect", "--property=PrivateTmp=no", "--", name)
			srArgs = append(srArgs, args...)
			return runCmdFn(ctx, "systemd-run", srArgs...)
		}
	}
	return runCmdFn(ctx, name, args...)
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

func inspectDockerContainer(ctx context.Context, container string) (dockerInspectMeta, error) {
	out, err := runCmdFn(ctx, "docker", "inspect", "--format", "{{.Name}}|{{.Config.Image}}|{{.Id}}|{{.State.Status}}", "--", container)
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

func registerActionTools(r *Registry, deps Deps) {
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
			// Parse stdout even on non-zero exit codes (systemctl is-active exits 3 for inactive/failed;
			// systemctl is-enabled exits 1 for disabled/masked).
			prevState := "unknown"
			if out, _ := runCmdFn(ctx, "systemctl", "is-active", unit); len(out) > 0 {
				if tok := parseSystemctlStateToken(string(out)); tok != "" {
					prevState = tok
				}
			}
			prevEnabled := "unknown"
			if out, _ := runCmdFn(ctx, "systemctl", "is-enabled", unit); len(out) > 0 {
				if tok := parseSystemctlStateToken(string(out)); tok != "" {
					prevEnabled = tok
				}
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "systemd_action", unit,
					map[string]any{"op": p.Op, "unit": unit},
					map[string]any{"unit": unit, "prev_state": prevState, "prev_enabled": prevEnabled, "op": p.Op},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing systemd_action without rollback protection): %w", jErr)
				}
			}
			out, err := runCmdFn(ctx, "systemctl", p.Op, unit)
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

			// Resolve container metadata via docker inspect to block hex-ID bypasses and record prior state.
			meta, inspectErr := inspectDockerContainer(ctx, container)
			if inspectErr == nil && meta.inspected {
				if p.Op != "start" && policy.IsProtectedDockerMeta(meta.name, meta.image, meta.id, selfCID) {
					return "", fmt.Errorf("policy denied: %w: refusing to %s protected container %q (name=%q image=%q)", policy.ErrAntiLockout, p.Op, container, meta.name, meta.image)
				}
			} else if p.Op != "start" && policy.IsHexContainerID(container) {
				return "", fmt.Errorf("policy denied: %w: refusing to %s unverified hex container ID %q (docker inspect failed: %v)", policy.ErrAntiLockout, p.Op, container, inspectErr)
			}

			snap := map[string]any{
				"container":  container,
				"op":         p.Op,
				"prev_state": meta.state,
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
			out, err := runCmdFn(ctx, "docker", p.Op, container)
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
			} else if addr, err := netip.ParseAddr(strings.TrimSpace(p.IP)); err != nil {
				return "", fmt.Errorf("invalid IP %q", p.IP)
			} else {
				p.IP = addr.Unmap().String()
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

			backend := detectFirewallBackend(ctx)
			preexisting := firewallRulePreexists(ctx, backend, p.Op, p.IP, p.Port, proto)

			armDeadman := p.Op != "unblock_ip"
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				paramsMeta := map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port}
				snapMeta := map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port, "backend": backend, "preexisting": preexisting}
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
			out, err := applyFirewallProtoWithBackend(ctx, backend, p.Op, p.IP, p.Port, proto)
			if err != nil {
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
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("freeze_process", strconv.Itoa(p.PID), map[string]any{"pid": p.PID, "op": p.Op, "name": p.Name}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
				if p.Op == "freeze" && !deps.Guard.CanAutoFreeze(p.PID, p.Name, false) {
					return "", fmt.Errorf("policy: refusing to freeze protected/interactive process pid=%d (%s)", p.PID, p.Name)
				}
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "freeze_process", strconv.Itoa(p.PID),
					map[string]any{"pid": p.PID, "op": p.Op},
					map[string]any{"pid": p.PID, "op": p.Op},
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
			if err := killFn(p.PID, sig); err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				}
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"action_record": rec,
				"pid":           p.PID,
				"op":            p.Op,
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
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("kill_process", strconv.Itoa(p.PID), map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
				if deps.Guard.IsProtectedProcess(p.PID, p.Name, false) {
					return "", fmt.Errorf("policy: refusing to kill protected process pid=%d (%s)", p.PID, p.Name)
				}
			}
			sig := syscall.SIGTERM
			if p.Force {
				sig = syscall.SIGKILL
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "kill_process", strconv.Itoa(p.PID),
					map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name, "signal": sig.String()},
					map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name, "signal": sig.String(), "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing kill_process without audit trail): %w", jErr)
				}
			}
			if err := killFn(p.PID, sig); err != nil {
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
			}), nil
		},
	})

	// 6. save_evidence (Forensic Vault)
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
			if deps.DataDir == "" {
				return "", fmt.Errorf("data_dir not configured for forensic vault")
			}
			evDir := filepath.Join(deps.DataDir, "evidence")
			if err := os.MkdirAll(evDir, 0o700); err != nil {
				return "", err
			}
			evID := newEvidenceID()
			bundle := map[string]any{
				"id":          evID,
				"incident_id": p.IncidentID,
				"node_id":     deps.NodeID,
				"captured_at": time.Now().UTC().Format(time.RFC3339),
			}
			if p.PID > 0 {
				cmd, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(p.PID), "cmdline"))
				exe, _ := os.Readlink(filepath.Join("/proc", strconv.Itoa(p.PID), "exe"))
				cmdline, _ := r.redactor.Redact(strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " ")))
				bundle["pid"] = p.PID
				bundle["exe"] = exe
				bundle["cmdline"] = cmdline
			}
			if strings.TrimSpace(p.Path) != "" {
				resolved, data, err := readSafeEvidenceSample(p.Path, 32*1024)
				if err != nil {
					return "", err
				}
				red, _ := r.redactor.Redact(string(data))
				bundle["file_path"] = resolved
				bundle["file_sample"] = red
			}
			// Include matching sockets snapshot.
			inodes := collector.BuildInodePIDMap("/proc")
			var socks []collector.TCPConn
			for _, f := range []struct{ path, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
				rows, _ := collector.ParseProcNetTCP(f.path, f.proto)
				for _, row := range rows {
					row.PID = inodes[row.Inode]
					if p.PID == 0 || row.PID == p.PID {
						socks = append(socks, row)
					}
					if len(socks) >= 100 {
						break
					}
				}
			}
			bundle["sockets"] = socks

			outPath := filepath.Join(evDir, evID+".json")
			data, _ := json.MarshalIndent(bundle, "", "  ")
			if err := os.WriteFile(outPath, data, 0o600); err != nil {
				return "", err
			}
			if deps.Store != nil {
				_ = deps.Store.SaveEvidence(ctx, &core.EvidenceItem{
					ID:         evID,
					IncidentID: p.IncidentID,
					NodeID:     deps.NodeID,
					Kind:       "forensic_bundle",
					Path:       outPath,
					Summary:    fmt.Sprintf("captured pid=%d path=%s sockets=%d", p.PID, p.Path, len(socks)),
					CreatedAt:  time.Now().UTC(),
				})
			}
			return mustJSON(map[string]any{"evidence_id": evID, "path": outPath, "sockets": len(socks)}), nil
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
			addr, err := netip.ParseAddr(strings.TrimSpace(p.IP))
			if err != nil {
				return "", fmt.Errorf("invalid IP %q", p.IP)
			}
			p.IP = addr.Unmap().String()
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("crowdsec_ban", p.IP, map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}
			if _, err := lookPathFn("cscli"); err != nil {
				return "", fmt.Errorf("cscli not installed")
			}
			if p.Duration == "" {
				p.Duration = "4h"
			}
			if strings.HasPrefix(p.Duration, "-") {
				return "", fmt.Errorf("invalid duration %q", p.Duration)
			}
			if p.Reason == "" {
				p.Reason = "vigil containment"
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "crowdsec_ban", p.IP,
					map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason},
					map[string]any{"ip": p.IP, "duration": p.Duration, "reason": p.Reason},
					true,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing crowdsec_ban without rollback protection): %w", jErr)
				}
			}
			out, err := runCmdFn(ctx, "cscli", "decisions", "add", "--ip", p.IP, "--duration", p.Duration, "--reason", p.Reason)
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
				"deadman_armed": rec != nil,
				"output":        strings.TrimSpace(string(out)),
			}), nil
		},
	})

	// 8. undo_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "undo_action",
			Description:    "Rollback a previously applied reversible action by action_id using the Action Journal snapshot.",
			Mode:           core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"action_id":{"type":"string"}},"required":["action_id"]}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				ActionID string `json:"action_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil || p.ActionID == "" {
				return "", fmt.Errorf("action_id required")
			}
			if deps.Journal == nil {
				return "", fmt.Errorf("action journal unavailable")
			}
			rec, err := deps.Journal.UndoAction(ctx, p.ActionID)
			if err != nil {
				return "", err
			}
			return mustJSON(map[string]any{
				"action_id":     rec.ID,
				"action_record": rec,
				"status":        rec.Status,
			}), nil
		},
	})

	// 9. clean_cache (strict allowlisted cache & stale /tmp cleanup)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "clean_cache",
			Description: "Safely clean reclaimable system/build caches or stale unreferenced /tmp files (journal_vacuum, apt_clean, docker_builder_prune, docker_image_prune, pkg_cache_clean, tmp_stale_clean). Never deletes live app/DB data or open files.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["journal_vacuum","apt_clean","docker_builder_prune","docker_image_prune","pkg_cache_clean","tmp_stale_clean"]},
					"target":{"type":"string"},
					"keep_mb":{"type":"integer"},
					"min_age_days":{"type":"integer"},
					"incident_id":{"type":"string"}
				},
				"required":["op"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Op         string `json:"op"`
				Target     string `json:"target"`
				KeepMB     int    `json:"keep_mb"`
				MinAgeDays int    `json:"min_age_days"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			op := strings.TrimSpace(p.Op)
			if !isOneOf(op, "journal_vacuum", "apt_clean", "docker_builder_prune", "docker_image_prune", "pkg_cache_clean", "tmp_stale_clean") {
				return "", fmt.Errorf("unsupported clean_cache op %q", p.Op)
			}
			target := strings.TrimSpace(p.Target)
			if target == "" {
				switch op {
				case "journal_vacuum":
					target = "/var/log/journal"
				case "apt_clean":
					target = "/var/cache/apt/archives"
				case "docker_builder_prune":
					target = "docker:build_cache"
				case "docker_image_prune":
					target = "docker:unused_images"
				case "tmp_stale_clean":
					target = "/tmp"
				}
			}
			if op == "pkg_cache_clean" {
				cleanTarget, ok := isAllowedPkgCachePath(target)
				if !ok {
					return "", fmt.Errorf("pkg_cache_clean target %q is not an allowlisted cache path", target)
				}
				target = cleanTarget
			} else if op == "tmp_stale_clean" {
				cleanTarget := filepath.Clean(target)
				if cleanTarget != "/tmp" && cleanTarget != "/var/tmp" {
					return "", fmt.Errorf("tmp_stale_clean target must be /tmp or /var/tmp, got %q", target)
				}
				target = cleanTarget
			}

			statMount := "/"
			if strings.HasPrefix(target, "/") {
				statMount = target
			} else if strings.HasPrefix(target, "docker:") {
				statMount = detectDockerRootDir(ctx)
			}
			before := readRootFSInfo(statMount).FreeBytes
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "clean_cache", target,
					map[string]any{"op": op, "target": target, "keep_mb": p.KeepMB, "min_age_days": p.MinAgeDays},
					map[string]any{"op": op, "target": target, "before_free_bytes": before, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing clean_cache without audit record): %w", jErr)
				}
			}

			var outStr string
			var execErr error
			switch op {
			case "journal_vacuum":
				keepMB := p.KeepMB
				if keepMB <= 0 {
					keepMB = defaultJournalKeepMB
				}
				if keepMB < minJournalKeepMB {
					keepMB = minJournalKeepMB
				}
				if keepMB > maxJournalKeepMB {
					keepMB = maxJournalKeepMB
				}
				out, err := runCmdFn(ctx, "journalctl", fmt.Sprintf("--vacuum-size=%dM", keepMB))
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "apt_clean":
				out, err := runCmdFn(ctx, "apt-get", "clean")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "docker_builder_prune":
				out, err := runCmdFn(ctx, "docker", "builder", "prune", "-af")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "docker_image_prune":
				out, err := runCmdFn(ctx, "docker", "image", "prune", "-f")
				outStr = strings.TrimSpace(string(out))
				execErr = err
			case "pkg_cache_clean":
				removed, err := cleanAllowedPkgCacheCtx(ctx, target)
				outStr = fmt.Sprintf("removed %d entries inside %s", removed, target)
				execErr = err
			case "tmp_stale_clean":
				removed, skipped, err := cleanStaleTmp(ctx, target, p.MinAgeDays)
				outStr = fmt.Sprintf("removed %d stale files from %s (skipped %d open/protected)", removed, target, skipped)
				execErr = err
			}

			if execErr != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return outStr, fmt.Errorf("clean_cache %s failed: %w", op, execErr)
			}

			after := readRootFSInfo(statMount).FreeBytes
			var freed uint64
			if after > before {
				freed = after - before
			}
			return mustJSON(map[string]any{
				"action_id":         recordID(rec),
				"action_record":     rec,
				"op":                op,
				"target":            target,
				"before_free_bytes": before,
				"after_free_bytes":  after,
				"freed_bytes":       freed,
				"output":            outStr,
			}), nil
		},
	})

	// 10. patch_package (targeted non-removing upgrade for an installed package via apt-get / apk / dnf / yum)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "patch_package",
			Description: "Upgrade a single installed OS package (resolving Debian/Ubuntu source packages to installed binary packages) via apt-get (--only-upgrade --no-remove), apk upgrade --no-cache, or dnf/yum upgrade -y.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"package":{"type":"string"},
					"incident_id":{"type":"string"}
				},
				"required":["package"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Package    string `json:"package"`
				IncidentID string `json:"incident_id"`
			}
			if err := unmarshalStrictLower(args, &p); err != nil {
				return "", err
			}
			pkg := strings.TrimSpace(p.Package)
			if !reValidAptPkg.MatchString(pkg) {
				return "", fmt.Errorf("invalid package name %q", p.Package)
			}
			if deps.Guard != nil {
				if err := deps.Guard.CheckAction("patch_package", pkg, map[string]any{"package": pkg}); err != nil {
					return "", fmt.Errorf("policy denied: %w", err)
				}
			}

			cmdCtx := ctx
			if _, hasDeadline := cmdCtx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				cmdCtx, cancel = context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
			}

			// Determine package manager and fail CLOSED if package is not installed BEFORE journaling.
			pkgMgr := ""
			var targets []string
			switch {
			case hasBinary("apt-get"):
				pkgMgr = "apt-get"
				resolved, rErr := resolveAptTargets(cmdCtx, pkg)
				if rErr != nil || len(resolved) == 0 {
					return "", fmt.Errorf("patch_package %s refused (fail-closed): %w", pkg, rErr)
				}
				targets = resolved
			case hasBinary("apk"):
				pkgMgr = "apk"
				if _, err := runCmdFn(cmdCtx, "apk", "info", "-e", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in apk (%w)", pkg, err)
				}
				targets = []string{pkg}
			case hasBinary("dnf"):
				pkgMgr = "dnf"
				if _, err := runCmdFn(cmdCtx, "rpm", "-q", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in rpm (%w)", pkg, err)
				}
				targets = []string{pkg}
			case hasBinary("yum"):
				pkgMgr = "yum"
				if _, err := runCmdFn(cmdCtx, "rpm", "-q", "--", pkg); err != nil {
					return "", fmt.Errorf("patch_package %s refused: package not installed in rpm (%w)", pkg, err)
				}
				targets = []string{pkg}
			default:
				return "", fmt.Errorf("no supported package manager (apt-get/apk/dnf/yum) available")
			}

			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "patch_package", pkg,
					map[string]any{"package": pkg, "package_manager": pkgMgr},
					map[string]any{"package": pkg, "package_manager": pkgMgr, "resolved_packages": targets, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing patch_package without audit record): %w", jErr)
				}
			}

			failAction := func(outStr string, err error) (string, error) {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return outStr, fmt.Errorf("patch_package %s failed: %w", pkg, err)
			}

			var out []byte
			var err error
			switch pkgMgr {
			case "apt-get":
				updCtx, cancelUpd := context.WithTimeout(cmdCtx, 30*time.Second)
				updOut, updErr := runPkgManagerCmd(updCtx, "env",
					"DEBIAN_FRONTEND=noninteractive",
					"apt-get", "update", "-qq",
					"-o", "DPkg::Lock::Timeout=15",
				)
				cancelUpd()
				if updErr != nil {
					return failAction(strings.TrimSpace(string(updOut)), fmt.Errorf("apt-get update failed: %w", updErr))
				}

				cmdArgs := []string{
					"DEBIAN_FRONTEND=noninteractive",
					"UCF_FORCE_CONFFOLD=1",
					"APT_LISTCHANGES_FRONTEND=none",
					"NEEDRESTART_MODE=l",
					"apt-get", "install", "-y", "--only-upgrade", "--no-remove",
					"-o", "DPkg::Lock::Timeout=15",
					"-o", "Dpkg::Options::=--force-confdef",
					"-o", "Dpkg::Options::=--force-confold",
					"--",
				}
				cmdArgs = append(cmdArgs, targets...)
				out, err = runPkgManagerCmd(cmdCtx, "env", cmdArgs...)
			case "apk":
				out, err = runPkgManagerCmd(cmdCtx, "apk", "upgrade", "--no-cache", "--", pkg)
			case "dnf":
				out, err = runPkgManagerCmd(cmdCtx, "dnf", "upgrade", "-y", "--", pkg)
			case "yum":
				out, err = runPkgManagerCmd(cmdCtx, "yum", "upgrade", "-y", "--", pkg)
			}

			outStr := strings.TrimSpace(string(out))
			if err != nil {
				return failAction(outStr, err)
			}
			lowerOut := strings.ToLower(outStr)
			upgraded := !strings.Contains(lowerOut, "0 upgraded") && !strings.Contains(lowerOut, "nothing to do")
			return mustJSON(map[string]any{
				"action_id":         recordID(rec),
				"action_record":     rec,
				"package":           pkg,
				"package_manager":   pkgMgr,
				"resolved_packages": targets,
				"upgraded":          upgraded,
				"output":            outStr,
			}), nil
		},
	})
}

func hasBinary(name string) bool {
	_, err := lookPathFn(name)
	return err == nil
}

const (
	maxResolvedAptTargets      = 64
	maxBatchResolvedAptTargets = 128
)

func isInstalledDPKGStatus(status string) bool {
	s := strings.TrimSpace(status)
	if s == "install ok installed" || s == "hold ok installed" || strings.HasSuffix(s, " ok installed") {
		return true
	}
	return len(s) >= 2 && s[1] == 'i' && (s[0] == 'i' || s[0] == 'h')
}

// resolveAptTargets maps a Debian/Ubuntu package name (which may be a source package
// like "glibc" or "brotli" from OSV advisories) to up to 64 installed binary packages.
// FAILS CLOSED if dpkg-query fails or pkg does not exactly match an installed binary or
// source package (NEVER falls back to raw []string{pkg}).
func resolveAptTargets(ctx context.Context, pkg string) ([]string, error) {
	pkg = strings.TrimSpace(pkg)
	if !reValidAptPkg.MatchString(pkg) {
		return nil, fmt.Errorf("invalid package name %q", pkg)
	}
	resolved, _, err := resolveAptTargetsBatchStrict(ctx, []string{pkg})
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("package %q does not match any installed binary or source package in dpkg-query", pkg)
	}
	return resolved, nil
}

// resolveAptTargetsBatch resolves one or more Debian/Ubuntu package or source package names
// to installed binary packages in a single dpkg-query call. Returns deduplicated resolved
// targets plus human-readable source->binary mapping notes for any source name that expanded
// to different binary package names. Never synthesizes unmatched raw package names.
func resolveAptTargetsBatch(ctx context.Context, pkgs []string) ([]string, []string) {
	resolved, mappings, _ := resolveAptTargetsBatchStrict(ctx, pkgs)
	return resolved, mappings
}

func resolveAptTargetsBatchStrict(ctx context.Context, pkgs []string) ([]string, []string, error) {
	if len(pkgs) == 0 {
		return nil, nil, nil
	}
	out, err := runCmdFn(ctx, "dpkg-query", "-W", "-f=${Status}\t${Package}\t${Source}\n")
	if err != nil {
		return nil, nil, fmt.Errorf("dpkg-query failed: %w", err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil, fmt.Errorf("dpkg-query returned empty package inventory")
	}
	byBin := make(map[string]struct{})
	bySrc := make(map[string][]string)
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		if !isInstalledDPKGStatus(parts[0]) {
			continue
		}
		binName := strings.TrimSpace(parts[1])
		if binName == "" || !reValidAptPkg.MatchString(binName) {
			continue
		}
		byBin[binName] = struct{}{}
		if len(parts) >= 3 {
			src := strings.TrimSpace(parts[2])
			if idx := strings.IndexByte(src, ' '); idx > 0 {
				src = strings.TrimSpace(src[:idx])
			}
			if src != "" {
				bySrc[src] = append(bySrc[src], binName)
			}
		}
	}

	var allResolved []string
	var mappings []string
	seenGlobal := make(map[string]struct{})

	for _, pkg := range pkgs {
		var matches []string
		seenPkg := make(map[string]struct{})
		if _, ok := byBin[pkg]; ok {
			seenPkg[pkg] = struct{}{}
			matches = append(matches, pkg)
		}
		for _, binName := range bySrc[pkg] {
			if _, dup := seenPkg[binName]; dup {
				continue
			}
			if len(matches) >= maxResolvedAptTargets {
				break
			}
			seenPkg[binName] = struct{}{}
			matches = append(matches, binName)
		}
		if len(matches) == 0 {
			continue
		}
		if len(matches) > 1 || matches[0] != pkg {
			mappings = append(mappings, fmt.Sprintf("%s->%s", pkg, strings.Join(matches, ",")))
		}
		for _, m := range matches {
			if _, dup := seenGlobal[m]; dup {
				continue
			}
			if len(allResolved) >= maxBatchResolvedAptTargets {
				break
			}
			seenGlobal[m] = struct{}{}
			allResolved = append(allResolved, m)
		}
	}
	return allResolved, mappings, nil
}

func registerDefaultReverters(j *policy.Journal) {
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op          string `json:"op"`
			IP          string `json:"ip"`
			Port        int    `json:"port"`
			Proto       string `json:"proto"`
			Backend     string `json:"backend"`
			Preexisting bool   `json:"preexisting"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.Preexisting {
			// Operator already had this rule in place before vigil ran; do not delete it.
			return nil
		}
		switch snap.Op {
		case "block_ip":
			_, err := applyFirewallProtoWithBackend(ctx, snap.Backend, "unblock_ip", snap.IP, 0, "")
			return err
		case "unblock_ip":
			_, err := applyFirewallProtoWithBackend(ctx, snap.Backend, "block_ip", snap.IP, 0, "")
			return err
		case "close_port":
			proto, err := normalizeFirewallProto(snap.Proto)
			if err != nil {
				proto = "tcp"
			}
			_, err = applyFirewallProtoWithBackend(ctx, snap.Backend, "open_port", "", snap.Port, proto)
			return err
		}
		return nil
	})

	j.RegisterReverter("freeze_process", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			PID int    `json:"pid"`
			Op  string `json:"op"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		if snap.Op == "freeze" && snap.PID > 1 {
			return killFn(snap.PID, syscall.SIGCONT)
		}
		return nil
	})

	j.RegisterReverter("systemd_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Unit        string `json:"unit"`
			PrevState   string `json:"prev_state"`
			PrevEnabled string `json:"prev_enabled"`
			Op          string `json:"op"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		unit := strings.TrimSpace(snap.Unit)
		if !policy.IsAllowedSystemdActionUnit(unit) {
			return fmt.Errorf("invalid systemd unit in snapshot: %q", snap.Unit)
		}
		switch snap.Op {
		case "stop":
			if snap.PrevState == "active" {
				_, err := runCmdFn(ctx, "systemctl", "start", unit)
				return err
			}
		case "start":
			if snap.PrevState == "inactive" || snap.PrevState == "failed" || snap.PrevState == "dead" {
				_, err := runCmdFn(ctx, "systemctl", "stop", unit)
				return err
			}
		case "disable":
			if snap.PrevEnabled == "enabled" || snap.PrevEnabled == "enabled-runtime" {
				_, err := runCmdFn(ctx, "systemctl", "enable", unit)
				return err
			}
		case "enable":
			if snap.PrevEnabled == "disabled" {
				_, err := runCmdFn(ctx, "systemctl", "disable", unit)
				return err
			}
		case "restart":
			return fmt.Errorf("%w: systemd restart is not reversible", policy.ErrActionNotUndoable)
		}
		return nil
	})

	j.RegisterReverter("docker_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Container string `json:"container"`
			Op        string `json:"op"`
			PrevState string `json:"prev_state"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		container := strings.TrimSpace(snap.Container)
		if container == "" || strings.HasPrefix(container, "-") {
			return fmt.Errorf("invalid docker container in snapshot: %q", snap.Container)
		}
		prev := strings.ToLower(strings.TrimSpace(snap.PrevState))
		switch snap.Op {
		case "stop":
			if prev == "" || prev == "running" || prev == "restarting" {
				_, err := runCmdFn(ctx, "docker", "start", container)
				return err
			}
		case "start":
			if prev != "running" {
				_, err := runCmdFn(ctx, "docker", "stop", container)
				return err
			}
		case "pause":
			if prev != "paused" {
				_, err := runCmdFn(ctx, "docker", "unpause", container)
				return err
			}
		case "restart":
			return fmt.Errorf("%w: docker restart is not reversible", policy.ErrActionNotUndoable)
		}
		return nil
	})

	j.RegisterReverter("crowdsec_ban", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			IP string `json:"ip"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(snap.IP))
		if err != nil {
			return fmt.Errorf("invalid IP in crowdsec_ban snapshot: %q", snap.IP)
		}
		if _, err := lookPathFn("cscli"); err != nil {
			return fmt.Errorf("cscli not available to revert ban for %s", addr.Unmap().String())
		}
		_, err = runCmdFn(ctx, "cscli", "decisions", "delete", "--ip", addr.Unmap().String())
		return err
	})
}

func isIPv6Target(ip string) bool {
	if strings.TrimSpace(ip) == "" {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return addr.Unmap().Is6()
}

// isUFWActive reports whether ufw is installed AND actively enforcing rules.
// If ufw is installed but disabled ("Status: inactive"), callers fall through to nft/iptables.
func isUFWActive(ctx context.Context) bool {
	if _, err := lookPathFn("ufw"); err != nil {
		return false
	}
	out, err := runCmdFn(ctx, "ufw", "status")
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "Status: active")
}

func detectFirewallBackend(ctx context.Context) string {
	if isUFWActive(ctx) {
		return "ufw"
	}
	if _, err := lookPathFn("nft"); err == nil {
		return "nft"
	}
	if _, err := lookPathFn("iptables"); err == nil {
		return "iptables"
	}
	if _, err := lookPathFn("ip6tables"); err == nil {
		return "iptables"
	}
	return ""
}

func firewallRulePreexists(ctx context.Context, backend, op, ip string, port int, proto string) bool {
	if op != "block_ip" && op != "close_port" {
		return false
	}
	switch backend {
	case "ufw":
		out, err := runCmdFn(ctx, "ufw", "status")
		if err != nil {
			return false
		}
		return ufwStatusHasDenyRule(string(out), op, ip, port, proto)
	case "nft":
		if op == "block_ip" {
			setName := "blocked_v4"
			if isIPv6Target(ip) {
				setName = "blocked_v6"
			}
			_, err := runCmdFn(ctx, "nft", "get", "element", "inet", "vigil", setName, fmt.Sprintf("{ %s }", ip))
			return err == nil
		}
		if op == "close_port" {
			protos := expandFirewallProtos(proto)
			for _, pr := range protos {
				setName := "blocked_ports"
				if pr == "udp" {
					setName = "blocked_udp_ports"
				}
				if _, err := runCmdFn(ctx, "nft", "get", "element", "inet", "vigil", setName, fmt.Sprintf("{ %d }", port)); err != nil {
					return false
				}
			}
			return len(protos) > 0
		}
	case "iptables":
		if op == "block_ip" {
			bin := "iptables"
			if isIPv6Target(ip) {
				bin = "ip6tables"
			}
			if _, err := lookPathFn(bin); err != nil {
				return false
			}
			_, err := runCmdFn(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP")
			return err == nil
		}
		if op == "close_port" {
			checked := 0
			for _, bin := range []string{"iptables", "ip6tables"} {
				if _, err := lookPathFn(bin); err != nil {
					continue
				}
				for _, pr := range expandFirewallProtos(proto) {
					checked++
					if _, err := runCmdFn(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP"); err != nil {
						return false
					}
				}
			}
			return checked > 0
		}
	}
	return false
}

func ufwStatusHasDenyRule(statusOut, op, ip string, port int, proto string) bool {
	scanner := bufio.NewScanner(strings.NewReader(statusOut))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.Contains(line, "DENY") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if op == "block_ip" && ip != "" {
			for _, f := range fields {
				if f == ip {
					return true
				}
			}
		}
		if op == "close_port" && port > 0 {
			portStr := strconv.Itoa(port)
			wantSpec := portStr
			if proto == "tcp" || proto == "udp" {
				wantSpec = fmt.Sprintf("%d/%s", port, proto)
			}
			if fields[0] == wantSpec || fields[0] == portStr {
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

// applyFirewall enforces block_ip, unblock_ip, close_port, and open_port (defaulting to tcp) across:
//  1. ufw (ONLY when installed AND active; IPv4 uses `insert 1`, IPv6 inserts at first `(v6)` rule index or `prepend`)
//  2. nftables (when nft is installed and ufw is absent or inactive; exempts `lo` on input and scopes `vigil_forward` to `ct status dnat`)
//  3. iptables / ip6tables (IPv4/IPv6 aware, exempts `! -i lo`, aggregates partial errors across families/protos)
//
// In addition, whenever Docker's DOCKER-USER chain exists in iptables/ip6tables, rules are deduplicated
// with `-C` before `-I` and port blocks are scoped to `-m conntrack --ctstate DNAT`.
func applyFirewall(ctx context.Context, op, ip string, port int) (string, error) {
	return applyFirewallProto(ctx, op, ip, port, "tcp")
}

func applyFirewallProto(ctx context.Context, op, ip string, port int, proto string) (string, error) {
	return applyFirewallProtoWithBackend(ctx, "", op, ip, port, proto)
}

func applyFirewallProtoWithBackend(ctx context.Context, preferredBackend, op, ip string, port int, proto string) (string, error) {
	isV6 := isIPv6Target(ip)
	normProto := "tcp"
	if op == "close_port" || op == "open_port" {
		var err error
		normProto, err = normalizeFirewallProto(proto)
		if err != nil {
			return "", err
		}
	}

	backend := strings.ToLower(strings.TrimSpace(preferredBackend))
	if backend == "" {
		backend = detectFirewallBackend(ctx)
	}

	switch backend {
	case "ufw":
		out, err := applyUFW(ctx, op, ip, port, isV6, normProto)
		if err != nil {
			return out, err
		}
		dockerNote, dockerErr := applyDockerUser(ctx, op, ip, port, isV6, normProto)
		return combineOutputs(out, dockerNote), dockerErr

	case "nft":
		out, err := applyNFTables(ctx, op, ip, port, isV6, normProto)
		if err != nil {
			return out, err
		}
		dockerNote, dockerErr := applyDockerUser(ctx, op, ip, port, isV6, normProto)
		return combineOutputs(out, dockerNote), dockerErr

	case "iptables":
		return applyIPTables(ctx, op, ip, port, isV6, normProto)

	default:
		// Fallback to applyIPTables so callers receive the canonical "no supported firewall CLI" error.
		return applyIPTables(ctx, op, ip, port, isV6, normProto)
	}
}

func findUFWFirstV6RulePos(ctx context.Context) int {
	out, err := runCmdFn(ctx, "ufw", "status", "numbered")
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

func applyUFW(ctx context.Context, op, ip string, port int, isV6 bool, normProto string) (string, error) {
	ufwPortSpec := strconv.Itoa(port)
	if normProto == "tcp" || normProto == "udp" {
		ufwPortSpec = fmt.Sprintf("%d/%s", port, normProto)
	}

	switch op {
	case "block_ip":
		if isV6 {
			// On dual-stack UFW hosts, `insert 1` fails with "Invalid position '1'" when IPv4 rules occupy
			// positions 1..N. Insert at the first `(v6)` rule index or use `ufw prepend` so IPv6 DENY
			// always precedes IPv6 ALLOW rules.
			if v6Pos := findUFWFirstV6RulePos(ctx); v6Pos > 0 {
				out, err := runCmdFn(ctx, "ufw", "insert", strconv.Itoa(v6Pos), "deny", "from", ip, "to", "any")
				if err == nil {
					return strings.TrimSpace(string(out)), nil
				}
			}
			out, err := runCmdFn(ctx, "ufw", "prepend", "deny", "from", ip, "to", "any")
			if err == nil {
				return strings.TrimSpace(string(out)), nil
			}
			out, err = runCmdFn(ctx, "ufw", "deny", "from", ip, "to", "any")
			return strings.TrimSpace(string(out)), err
		}
		out, err := runCmdFn(ctx, "ufw", "insert", "1", "deny", "from", ip, "to", "any")
		if err != nil && strings.Contains(strings.ToLower(string(out)), "invalid position") {
			out, err = runCmdFn(ctx, "ufw", "deny", "from", ip, "to", "any")
		}
		return strings.TrimSpace(string(out)), err

	case "unblock_ip":
		out, err := runCmdFn(ctx, "ufw", "delete", "deny", "from", ip, "to", "any")
		return strings.TrimSpace(string(out)), err

	case "close_port":
		out, err := runCmdFn(ctx, "ufw", "insert", "1", "deny", ufwPortSpec)
		if err != nil && strings.Contains(strings.ToLower(string(out)), "invalid position") {
			out, err = runCmdFn(ctx, "ufw", "deny", ufwPortSpec)
		}
		return strings.TrimSpace(string(out)), err

	case "open_port":
		out, err := runCmdFn(ctx, "ufw", "delete", "deny", ufwPortSpec)
		return strings.TrimSpace(string(out)), err

	default:
		return "", fmt.Errorf("unsupported firewall op %q", op)
	}
}

type nftSetTarget struct {
	setName     string
	setType     string
	inputExpr   string
	forwardExpr string
	elem        string
}

func applyNFTables(ctx context.Context, op, ip string, port int, isV6 bool, proto string) (string, error) {
	// Ensure table inet vigil and both input and vigil_forward hook chains exist (idempotent)
	// so both host-bound and routed/Docker-forwarded traffic are enforced by nftables.
	if out, err := runCmdFn(ctx, "nft", "add", "table", "inet", "vigil"); err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("nft add table: %w", err)
	}
	if out, err := runCmdFn(ctx, "nft", "add", "chain", "inet", "vigil", "input", "{ type filter hook input priority 0; policy accept; }"); err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("nft add chain input: %w", err)
	}
	if out, err := runCmdFn(ctx, "nft", "add", "chain", "inet", "vigil", "vigil_forward", "{ type filter hook forward priority 0; policy accept; }"); err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("nft add chain vigil_forward: %w", err)
	}

	var nftOp string
	var targets []nftSetTarget
	switch op {
	case "block_ip", "unblock_ip":
		nftOp = "add"
		if op == "unblock_ip" {
			nftOp = "delete"
		}
		if isV6 {
			targets = append(targets, nftSetTarget{
				setName:     "blocked_v6",
				setType:     "ipv6_addr",
				inputExpr:   "ip6 saddr @blocked_v6 drop",
				forwardExpr: "ip6 saddr @blocked_v6 drop",
				elem:        ip,
			})
		} else {
			targets = append(targets, nftSetTarget{
				setName:     "blocked_v4",
				setType:     "ipv4_addr",
				inputExpr:   "ip saddr @blocked_v4 drop",
				forwardExpr: "ip saddr @blocked_v4 drop",
				elem:        ip,
			})
		}
	case "close_port", "open_port":
		nftOp = "add"
		if op == "open_port" {
			nftOp = "delete"
		}
		portStr := strconv.Itoa(port)
		for _, pr := range expandFirewallProtos(proto) {
			if pr == "udp" {
				targets = append(targets, nftSetTarget{
					setName:     "blocked_udp_ports",
					setType:     "inet_service",
					inputExpr:   `iifname != "lo" udp dport @blocked_udp_ports drop`,
					forwardExpr: `ct status dnat udp dport @blocked_udp_ports drop`,
					elem:        portStr,
				})
			} else {
				targets = append(targets, nftSetTarget{
					setName:     "blocked_ports",
					setType:     "inet_service",
					inputExpr:   `iifname != "lo" tcp dport @blocked_ports drop`,
					forwardExpr: `ct status dnat tcp dport @blocked_ports drop`,
					elem:        portStr,
				})
			}
		}
	default:
		return "", fmt.Errorf("unsupported firewall op %q", op)
	}

	var outputs []string
	for _, tgt := range targets {
		if out, err := runCmdFn(ctx, "nft", "add", "set", "inet", "vigil", tgt.setName, fmt.Sprintf("{ type %s; }", tgt.setType)); err != nil {
			return strings.TrimSpace(string(out)), fmt.Errorf("nft add set %s: %w", tgt.setName, err)
		}
		if nftOp == "add" {
			// Ensure drop rule references the set once in both input (exempting lo on ports)
			// and vigil_forward (scoped to DNAT ingress on ports).
			chainExprs := []struct {
				chain string
				expr  string
			}{
				{"input", tgt.inputExpr},
				{"vigil_forward", tgt.forwardExpr},
			}
			for _, ce := range chainExprs {
				chainOut, _ := runCmdFn(ctx, "nft", "list", "chain", "inet", "vigil", ce.chain)
				if !strings.Contains(string(chainOut), "@"+tgt.setName) {
					ruleArgs := append([]string{"add", "rule", "inet", "vigil", ce.chain}, strings.Fields(ce.expr)...)
					if out, err := runCmdFn(ctx, "nft", ruleArgs...); err != nil {
						return strings.TrimSpace(string(out)), fmt.Errorf("nft add rule for %s in %s: %w", tgt.setName, ce.chain, err)
					}
				}
			}
		}
		out, err := runCmdFn(ctx, "nft", nftOp, "element", "inet", "vigil", tgt.setName, fmt.Sprintf("{ %s }", tgt.elem))
		if err != nil {
			return strings.TrimSpace(string(out)), err
		}
		if s := strings.TrimSpace(string(out)); s != "" {
			outputs = append(outputs, s)
		}
	}
	return strings.Join(outputs, "\n"), nil
}

func applyIPTables(ctx context.Context, op, ip string, port int, isV6 bool, proto string) (string, error) {
	switch op {
	case "block_ip", "unblock_ip":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		if _, err := lookPathFn(bin); err != nil {
			return "", fmt.Errorf("no supported firewall CLI (ufw/nft/%s) available", bin)
		}
		var out []byte
		var err error
		if op == "block_ip" {
			if _, checkErr := runCmdFn(ctx, bin, "-C", "INPUT", "-s", ip, "-j", "DROP"); checkErr != nil {
				out, err = runCmdFn(ctx, bin, "-I", "INPUT", "-s", ip, "-j", "DROP")
			}
		} else {
			out, err = runCmdFn(ctx, bin, "-D", "INPUT", "-s", ip, "-j", "DROP")
		}
		if err != nil {
			return strings.TrimSpace(string(out)), err
		}
		dockerNote, dockerErr := applyDockerUserForBin(ctx, bin, op, ip, port, proto)
		return combineOutputs(string(out), dockerNote), dockerErr

	case "close_port", "open_port":
		protos := expandFirewallProtos(proto)
		var outputs []string
		var errs []error
		available := 0
		for _, bin := range []string{"iptables", "ip6tables"} {
			if _, err := lookPathFn(bin); err != nil {
				continue
			}
			available++
			binApplied := false
			for _, pr := range protos {
				portStr := strconv.Itoa(port)
				var out []byte
				var err error
				if op == "close_port" {
					// Exempt loopback (! -i lo) so local ports like Vigil->PostgreSQL stay reachable,
					// and deduplicate with -C before inserting.
					if _, checkErr := runCmdFn(ctx, bin, "-C", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP"); checkErr != nil {
						out, err = runCmdFn(ctx, bin, "-I", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP")
					}
				} else {
					out, err = runCmdFn(ctx, bin, "-D", "INPUT", "!", "-i", "lo", "-p", pr, "--dport", portStr, "-j", "DROP")
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s %s %s/%d: %w", bin, op, pr, port, err))
					if s := strings.TrimSpace(string(out)); s != "" {
						outputs = append(outputs, s)
					}
					continue
				}
				binApplied = true
				if s := strings.TrimSpace(string(out)); s != "" {
					outputs = append(outputs, s)
				}
			}
			if binApplied {
				dn, dErr := applyDockerUserForBin(ctx, bin, op, "", port, proto)
				if dn != "" {
					outputs = append(outputs, dn)
				}
				if dErr != nil {
					errs = append(errs, dErr)
				}
			}
		}
		if available == 0 {
			return "", fmt.Errorf("no supported firewall CLI (ufw/nft/iptables/ip6tables) available")
		}
		if len(errs) > 0 {
			return strings.Join(outputs, "\n"), errors.Join(errs...)
		}
		return strings.Join(outputs, "\n"), nil
	default:
		return "", fmt.Errorf("unsupported firewall op %q", op)
	}
}

func applyDockerUser(ctx context.Context, op, ip string, port int, isV6 bool, proto string) (string, error) {
	var notes []string
	var errs []error
	switch op {
	case "block_ip", "unblock_ip":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		n, err := applyDockerUserForBin(ctx, bin, op, ip, port, proto)
		if n != "" {
			notes = append(notes, n)
		}
		if err != nil {
			errs = append(errs, err)
		}
	case "close_port", "open_port":
		for _, bin := range []string{"iptables", "ip6tables"} {
			n, err := applyDockerUserForBin(ctx, bin, op, "", port, proto)
			if n != "" {
				notes = append(notes, n)
			}
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return strings.Join(notes, "\n"), errors.Join(errs...)
	}
	return strings.Join(notes, "\n"), nil
}

func applyDockerUserForBin(ctx context.Context, bin, op, ip string, port int, proto string) (string, error) {
	if _, err := lookPathFn(bin); err != nil {
		return "", nil
	}
	// Only touch DOCKER-USER if the chain actually exists on this host.
	if _, err := runCmdFn(ctx, bin, "-L", "DOCKER-USER", "-n"); err != nil {
		return "", nil
	}
	switch op {
	case "block_ip":
		// Deduplicate with -C before inserting so repeated bans never leave orphaned rules after single -D undo.
		if _, checkErr := runCmdFn(ctx, bin, "-C", "DOCKER-USER", "-s", ip, "-j", "DROP"); checkErr == nil {
			return fmt.Sprintf("%s DOCKER-USER %s already present", bin, op), nil
		}
		if _, err := runCmdFn(ctx, bin, "-I", "DOCKER-USER", "1", "-s", ip, "-j", "DROP"); err != nil {
			return "", fmt.Errorf("%s DOCKER-USER %s: %w", bin, op, err)
		}
		return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), nil

	case "unblock_ip":
		if _, checkErr := runCmdFn(ctx, bin, "-C", "DOCKER-USER", "-s", ip, "-j", "DROP"); checkErr != nil {
			return "", nil
		}
		if _, err := runCmdFn(ctx, bin, "-D", "DOCKER-USER", "-s", ip, "-j", "DROP"); err != nil {
			return "", fmt.Errorf("%s DOCKER-USER %s: %w", bin, op, err)
		}
		return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), nil

	case "close_port", "open_port":
		okCount := 0
		var errs []error
		portStr := strconv.Itoa(port)
		for _, pr := range expandFirewallProtos(proto) {
			// Scope DOCKER-USER port blocks strictly to DNAT ingress (-m conntrack --ctstate DNAT)
			// so outbound container traffic to port 80/443/53 is never disrupted.
			matchArgs := []string{"-m", "conntrack", "--ctstate", "DNAT", "-p", pr, "--dport", portStr, "-j", "DROP"}
			checkArgs := append([]string{"-C", "DOCKER-USER"}, matchArgs...)
			if op == "close_port" {
				if _, checkErr := runCmdFn(ctx, bin, checkArgs...); checkErr == nil {
					okCount++
					continue
				}
				insArgs := append([]string{"-I", "DOCKER-USER", "1"}, matchArgs...)
				if _, err := runCmdFn(ctx, bin, insArgs...); err != nil {
					errs = append(errs, fmt.Errorf("%s DOCKER-USER %s %s/%d: %w", bin, op, pr, port, err))
				} else {
					okCount++
				}
			} else {
				if _, checkErr := runCmdFn(ctx, bin, checkArgs...); checkErr != nil {
					continue
				}
				delArgs := append([]string{"-D", "DOCKER-USER"}, matchArgs...)
				if _, err := runCmdFn(ctx, bin, delArgs...); err != nil {
					errs = append(errs, fmt.Errorf("%s DOCKER-USER %s %s/%d: %w", bin, op, pr, port, err))
				} else {
					okCount++
				}
			}
		}
		if len(errs) > 0 {
			return "", errors.Join(errs...)
		}
		if okCount > 0 {
			return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op), nil
		}
	}
	return "", nil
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
	_, _, ok := matchAllowedEvidenceRoot(p)
	return ok
}

func matchAllowedEvidenceRoot(p string) (rootDir, relPath string, ok bool) {
	clean := filepath.Clean(p)
	for _, pfx := range allowedEvidencePrefixes {
		if strings.HasPrefix(clean, pfx) {
			rel := strings.TrimPrefix(clean, pfx)
			if rel == "" || rel == "." {
				return "", "", false
			}
			return strings.TrimSuffix(pfx, "/"), rel, true
		}
	}
	return "", "", false
}

func readSafeEvidenceSample(rawPath string, maxBytes int64) (string, []byte, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "" || cleaned == "." || !filepath.IsAbs(cleaned) {
		return "", nil, fmt.Errorf("invalid evidence path %q", rawPath)
	}
	if !isAllowedEvidencePath(cleaned) {
		return "", nil, fmt.Errorf("policy: evidence path %q outside forensic allowlist", rawPath)
	}
	if isDeniedEvidencePath(cleaned) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", nil, fmt.Errorf("resolve evidence path %q: %w", rawPath, err)
	}
	resolved = filepath.Clean(resolved)
	rootDir, relPath, ok := matchAllowedEvidenceRoot(resolved)
	if !ok {
		return "", nil, fmt.Errorf("policy: resolved evidence path %q outside forensic allowlist", rawPath)
	}
	if isDeniedEvidencePath(resolved) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	f, err := openRegularNoFollowInRoot(rootDir, relPath)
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

// openRegularNoFollowInRoot opens relPath confined beneath rootDir using os.OpenRoot
// (preventing intermediate directory symlink swaps from escaping rootDir), then opens the
// final path component relative to the pinned parent directory fd with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC
// and verifies via fstat that it is a regular file.
func openRegularNoFollowInRoot(rootDir, relPath string) (*os.File, error) {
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

	fd, err := syscall.Openat(int(parentDir.Fd()), base, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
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

// openRegularNoFollow opens path read-only without following symlinks and without blocking on
// FIFOs/devices, then verifies via fstat that the opened fd refers to a regular file.
func openRegularNoFollow(path string) (*os.File, error) {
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

func isDeniedEvidencePath(p string) bool {
	clean := filepath.Clean(p)
	lower := strings.ToLower(clean)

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

	base := strings.ToLower(filepath.Base(clean))
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".netrc" || base == ".pgpass" {
		return true
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	for _, privKey := range []string{"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"} {
		if base == privKey || (strings.HasPrefix(base, privKey+".") && !strings.HasSuffix(base, ".pub")) {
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
