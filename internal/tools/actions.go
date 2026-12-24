package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	killFn = syscall.Kill
)

func registerActionTools(r *Registry, deps Deps) {
	// 1. systemd_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "Control a systemd unit (restart/stop/start/disable/enable). Protected services (sshd, systemd, vigil, tailscaled, ufw, crowdsec, fail2ban, docker, containerd) cannot be stopped/disabled.",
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
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "restart", "stop", "start", "disable", "enable") {
				return "", fmt.Errorf("unsupported systemd op %q", p.Op)
			}
			unit := strings.TrimSpace(p.Unit)
			if !policy.IsValidSystemdUnit(unit) {
				return "", fmt.Errorf("invalid systemd unit %q", p.Unit)
			}
			prevState := "unknown"
			if out, err := runCmdFn(ctx, "systemctl", "is-active", unit); err == nil {
				prevState = strings.TrimSpace(string(out))
			}
			prevEnabled := "unknown"
			if out, err := runCmdFn(ctx, "systemctl", "is-enabled", unit); err == nil {
				prevEnabled = strings.TrimSpace(string(out))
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
			Description: "Control a Docker container (restart/stop/start/pause).",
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
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "restart", "stop", "start", "pause") {
				return "", fmt.Errorf("unsupported docker op %q", p.Op)
			}
			container := strings.TrimSpace(p.Container)
			if container == "" || strings.HasPrefix(container, "-") {
				return "", fmt.Errorf("invalid docker container %q", p.Container)
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "docker_action", container,
					map[string]any{"op": p.Op, "container": container},
					map[string]any{"container": container, "op": p.Op},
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
			if err := json.Unmarshal(args, &p); err != nil {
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

			armDeadman := p.Op != "unblock_ip"
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				meta := map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port}
				if proto != "" {
					meta["proto"] = proto
				}
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "firewall_action", target,
					meta,
					meta,
					armDeadman,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing firewall_action without rollback protection): %w", jErr)
				}
			}
			out, err := applyFirewallProto(ctx, p.Op, p.IP, p.Port, proto)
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
			if err := json.Unmarshal(args, &p); err != nil || p.PID <= 1 {
				return "", fmt.Errorf("valid pid > 1 required")
			}
			if p.Op == "" {
				p.Op = "freeze"
			}
			if !isOneOf(p.Op, "freeze", "resume") {
				return "", fmt.Errorf("op must be freeze or resume")
			}
			if p.Op == "freeze" && deps.Guard != nil && !deps.Guard.CanAutoFreeze(p.PID, p.Name, false) {
				return "", fmt.Errorf("policy: refusing to freeze protected/interactive process pid=%d (%s)", p.PID, p.Name)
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
			if err := json.Unmarshal(args, &p); err != nil || p.PID <= 1 {
				return "", fmt.Errorf("valid pid > 1 required")
			}
			if deps.Guard != nil && deps.Guard.IsProtectedProcess(p.PID, p.Name, false) {
				return "", fmt.Errorf("policy: refusing to kill protected process pid=%d (%s)", p.PID, p.Name)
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
					map[string]any{"pid": p.PID, "force": p.Force, "name": p.Name, "signal": sig.String()},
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
			_ = json.Unmarshal(args, &p)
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

	// 7. crowdsec_ban
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "crowdsec_ban",
			Description: "Add a CrowdSec IP ban decision if cscli is installed (respects owner IP anti-lockout and records in action journal).",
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
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(p.IP))
			if err != nil {
				return "", fmt.Errorf("invalid IP %q", p.IP)
			}
			p.IP = addr.Unmap().String()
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
					false,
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
			if err := json.Unmarshal(args, &p); err != nil || p.ActionID == "" {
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
			if err := json.Unmarshal(args, &p); err != nil {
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
				removed, err := cleanAllowedPkgCache(target)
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

	// 10. patch_package (targeted apt-get --only-upgrade for a validated Debian/Ubuntu package or source package)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "patch_package",
			Description: "Upgrade a single Debian/Ubuntu package (resolving source packages to installed binary packages) using apt-get update + install -y --only-upgrade with confdef/confold.",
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
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			pkg := strings.TrimSpace(p.Package)
			if !reValidAptPkg.MatchString(pkg) {
				return "", fmt.Errorf("invalid package name %q", p.Package)
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				var jErr error
				rec, jErr = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "patch_package", pkg,
					map[string]any{"package": pkg},
					map[string]any{"package": pkg, "reversible": false},
					false,
				)
				if jErr != nil {
					return "", fmt.Errorf("record action journal (refusing patch_package without audit record): %w", jErr)
				}
			}
			cmdCtx := ctx
			if _, hasDeadline := cmdCtx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				cmdCtx, cancel = context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
			}
			targets := resolveAptTargets(cmdCtx, pkg)

			updCtx, cancelUpd := context.WithTimeout(cmdCtx, 30*time.Second)
			_, _ = runCmdFn(updCtx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq")
			cancelUpd()

			cmdArgs := []string{
				"DEBIAN_FRONTEND=noninteractive",
				"apt-get", "install", "-y", "--only-upgrade",
				"-o", "Dpkg::Options::=--force-confdef",
				"-o", "Dpkg::Options::=--force-confold",
				"--",
			}
			cmdArgs = append(cmdArgs, targets...)
			out, err := runCmdFn(cmdCtx, "env", cmdArgs...)
			outStr := strings.TrimSpace(string(out))
			if err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.MarkFailed(ctx, rec.ID)
				} else if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return outStr, fmt.Errorf("patch_package %s failed: %w", pkg, err)
			}
			upgraded := !strings.Contains(strings.ToLower(outStr), "0 upgraded")
			return mustJSON(map[string]any{
				"action_id":         recordID(rec),
				"action_record":     rec,
				"package":           pkg,
				"resolved_packages": targets,
				"upgraded":          upgraded,
				"output":            outStr,
			}), nil
		},
	})
}

const (
	maxResolvedAptTargets      = 12
	maxBatchResolvedAptTargets = 48
)

// resolveAptTargets maps a Debian/Ubuntu package name (which may be a source package
// like "glibc" or "brotli" from OSV advisories) to up to 12 installed binary packages.
// Falls back to []string{pkg} if dpkg-query is unavailable or finds no match.
func resolveAptTargets(ctx context.Context, pkg string) []string {
	resolved, _ := resolveAptTargetsBatch(ctx, []string{pkg})
	if len(resolved) == 0 {
		return []string{pkg}
	}
	return resolved
}

// resolveAptTargetsBatch resolves one or more Debian/Ubuntu package or source package names
// to installed binary packages in a single dpkg-query call. Returns deduplicated resolved
// targets plus human-readable source->binary mapping notes for any source name that expanded
// to different binary package names.
func resolveAptTargetsBatch(ctx context.Context, pkgs []string) ([]string, []string) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	out, err := runCmdFn(ctx, "dpkg-query", "-W", "-f=${Status}\t${Package}\t${Source}\n")
	if err != nil || len(out) == 0 {
		return append([]string(nil), pkgs...), nil
	}
	byBin := make(map[string]struct{})
	bySrc := make(map[string][]string)
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		status := strings.TrimSpace(parts[0])
		if status != "install ok installed" && !strings.HasPrefix(status, "ii") {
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
			matches = []string{pkg}
		} else if len(matches) > 1 || matches[0] != pkg {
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
	return allResolved, mappings
}

func registerDefaultReverters(j *policy.Journal) {
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op    string `json:"op"`
			IP    string `json:"ip"`
			Port  int    `json:"port"`
			Proto string `json:"proto"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		switch snap.Op {
		case "block_ip":
			_, err := applyFirewallProto(ctx, "unblock_ip", snap.IP, 0, "")
			return err
		case "unblock_ip":
			_, err := applyFirewallProto(ctx, "block_ip", snap.IP, 0, "")
			return err
		case "close_port":
			proto, err := normalizeFirewallProto(snap.Proto)
			if err != nil {
				proto = "tcp"
			}
			_, err = applyFirewallProto(ctx, "open_port", "", snap.Port, proto)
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
		if !policy.IsValidSystemdUnit(unit) {
			return fmt.Errorf("invalid systemd unit in snapshot: %q", snap.Unit)
		}
		switch snap.Op {
		case "stop":
			if snap.PrevState == "active" {
				_, err := runCmdFn(ctx, "systemctl", "start", unit)
				return err
			}
		case "start":
			if snap.PrevState != "active" && snap.PrevState != "unknown" {
				_, err := runCmdFn(ctx, "systemctl", "stop", unit)
				return err
			}
		case "disable":
			if snap.PrevEnabled == "" || snap.PrevEnabled == "unknown" || snap.PrevEnabled == "enabled" {
				_, err := runCmdFn(ctx, "systemctl", "enable", unit)
				return err
			}
		case "enable":
			if snap.PrevEnabled == "disabled" {
				_, err := runCmdFn(ctx, "systemctl", "disable", unit)
				return err
			}
		}
		return nil
	})

	j.RegisterReverter("docker_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Container string `json:"container"`
			Op        string `json:"op"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		container := strings.TrimSpace(snap.Container)
		if container == "" || strings.HasPrefix(container, "-") {
			return fmt.Errorf("invalid docker container in snapshot: %q", snap.Container)
		}
		switch snap.Op {
		case "stop":
			_, err := runCmdFn(ctx, "docker", "start", container)
			return err
		case "start":
			_, err := runCmdFn(ctx, "docker", "stop", container)
			return err
		case "pause":
			_, err := runCmdFn(ctx, "docker", "unpause", container)
			return err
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
//  1. ufw (ONLY when installed AND active; uses `insert 1` so deny rules precede ALLOW 22/80/443)
//  2. nftables (when nft is installed and ufw is absent or inactive; blocks both input and vigil_forward hooks)
//  3. iptables / ip6tables (IPv4/IPv6 aware)
//
// In addition, whenever Docker's DOCKER-USER chain exists in iptables/ip6tables, the matching
// rule is applied or removed there as well so published Docker containers cannot bypass host blocks.
func applyFirewall(ctx context.Context, op, ip string, port int) (string, error) {
	return applyFirewallProto(ctx, op, ip, port, "tcp")
}

func applyFirewallProto(ctx context.Context, op, ip string, port int, proto string) (string, error) {
	isV6 := isIPv6Target(ip)
	normProto := "tcp"
	if op == "close_port" || op == "open_port" {
		var err error
		normProto, err = normalizeFirewallProto(proto)
		if err != nil {
			return "", err
		}
	}

	if isUFWActive(ctx) {
		var args []string
		ufwPortSpec := strconv.Itoa(port)
		if normProto == "tcp" || normProto == "udp" {
			ufwPortSpec = fmt.Sprintf("%d/%s", port, normProto)
		}
		switch op {
		case "block_ip":
			args = []string{"insert", "1", "deny", "from", ip, "to", "any"}
		case "unblock_ip":
			args = []string{"delete", "deny", "from", ip, "to", "any"}
		case "close_port":
			args = []string{"insert", "1", "deny", ufwPortSpec}
		case "open_port":
			args = []string{"delete", "deny", ufwPortSpec}
		default:
			return "", fmt.Errorf("unsupported firewall op %q", op)
		}
		out, err := runCmdFn(ctx, "ufw", args...)
		if err != nil && len(args) > 2 && args[0] == "insert" && strings.Contains(strings.ToLower(string(out)), "invalid position") {
			// Active UFW with zero existing rules rejects `insert 1`; append directly as rule 1.
			out, err = runCmdFn(ctx, "ufw", args[2:]...)
		}
		if err != nil {
			return strings.TrimSpace(string(out)), err
		}
		dockerNote := applyDockerUserBestEffort(ctx, op, ip, port, isV6, normProto)
		return combineOutputs(string(out), dockerNote), nil
	}

	if _, err := lookPathFn("nft"); err == nil {
		out, err := applyNFTables(ctx, op, ip, port, isV6, normProto)
		if err != nil {
			return out, err
		}
		dockerNote := applyDockerUserBestEffort(ctx, op, ip, port, isV6, normProto)
		return combineOutputs(out, dockerNote), nil
	}

	return applyIPTables(ctx, op, ip, port, isV6, normProto)
}

type nftSetTarget struct {
	setName   string
	setType   string
	matchExpr string
	elem      string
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
				setName:   "blocked_v6",
				setType:   "ipv6_addr",
				matchExpr: "ip6 saddr @blocked_v6 drop",
				elem:      ip,
			})
		} else {
			targets = append(targets, nftSetTarget{
				setName:   "blocked_v4",
				setType:   "ipv4_addr",
				matchExpr: "ip saddr @blocked_v4 drop",
				elem:      ip,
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
					setName:   "blocked_udp_ports",
					setType:   "inet_service",
					matchExpr: "udp dport @blocked_udp_ports drop",
					elem:      portStr,
				})
			} else {
				targets = append(targets, nftSetTarget{
					setName:   "blocked_ports",
					setType:   "inet_service",
					matchExpr: "tcp dport @blocked_ports drop",
					elem:      portStr,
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
			// Ensure drop rule references the set once in both input and vigil_forward chains.
			for _, chain := range []string{"input", "vigil_forward"} {
				chainOut, _ := runCmdFn(ctx, "nft", "list", "chain", "inet", "vigil", chain)
				if !strings.Contains(string(chainOut), "@"+tgt.setName) {
					ruleArgs := append([]string{"add", "rule", "inet", "vigil", chain}, strings.Fields(tgt.matchExpr)...)
					if out, err := runCmdFn(ctx, "nft", ruleArgs...); err != nil {
						return strings.TrimSpace(string(out)), fmt.Errorf("nft add rule for %s in %s: %w", tgt.setName, chain, err)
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
		flag := "-I"
		if op == "unblock_ip" {
			flag = "-D"
		}
		out, err := runCmdFn(ctx, bin, flag, "INPUT", "-s", ip, "-j", "DROP")
		if err != nil {
			return strings.TrimSpace(string(out)), err
		}
		dockerNote := applyDockerUserForBin(ctx, bin, op, ip, port, proto)
		return combineOutputs(string(out), dockerNote), nil

	case "close_port", "open_port":
		flag := "-I"
		if op == "open_port" {
			flag = "-D"
		}
		protos := expandFirewallProtos(proto)
		var outputs []string
		applied := 0
		for _, bin := range []string{"iptables", "ip6tables"} {
			if _, err := lookPathFn(bin); err != nil {
				continue
			}
			binApplied := false
			for _, pr := range protos {
				out, err := runCmdFn(ctx, bin, flag, "INPUT", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP")
				if err != nil {
					if applied == 0 && bin == "iptables" {
						return strings.TrimSpace(string(out)), err
					}
					if applied == 0 {
						return strings.TrimSpace(string(out)), err
					}
					continue
				}
				applied++
				binApplied = true
				if s := strings.TrimSpace(string(out)); s != "" {
					outputs = append(outputs, s)
				}
			}
			if binApplied {
				if dn := applyDockerUserForBin(ctx, bin, op, "", port, proto); dn != "" {
					outputs = append(outputs, dn)
				}
			}
		}
		if applied == 0 {
			return "", fmt.Errorf("no supported firewall CLI (ufw/nft/iptables/ip6tables) available")
		}
		return strings.Join(outputs, "\n"), nil
	default:
		return "", fmt.Errorf("unsupported firewall op %q", op)
	}
}

func applyDockerUserBestEffort(ctx context.Context, op, ip string, port int, isV6 bool, proto string) string {
	var notes []string
	switch op {
	case "block_ip", "unblock_ip":
		bin := "iptables"
		if isV6 {
			bin = "ip6tables"
		}
		if n := applyDockerUserForBin(ctx, bin, op, ip, port, proto); n != "" {
			notes = append(notes, n)
		}
	case "close_port", "open_port":
		for _, bin := range []string{"iptables", "ip6tables"} {
			if n := applyDockerUserForBin(ctx, bin, op, "", port, proto); n != "" {
				notes = append(notes, n)
			}
		}
	}
	return strings.Join(notes, "\n")
}

func applyDockerUserForBin(ctx context.Context, bin, op, ip string, port int, proto string) string {
	if _, err := lookPathFn(bin); err != nil {
		return ""
	}
	// Only touch DOCKER-USER if the chain actually exists on this host.
	if _, err := runCmdFn(ctx, bin, "-L", "DOCKER-USER", "-n"); err != nil {
		return ""
	}
	switch op {
	case "block_ip":
		if _, err := runCmdFn(ctx, bin, "-I", "DOCKER-USER", "1", "-s", ip, "-j", "DROP"); err == nil {
			return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op)
		}
	case "unblock_ip":
		if _, err := runCmdFn(ctx, bin, "-D", "DOCKER-USER", "-s", ip, "-j", "DROP"); err == nil {
			return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op)
		}
	case "close_port", "open_port":
		okCount := 0
		for _, pr := range expandFirewallProtos(proto) {
			var args []string
			if op == "close_port" {
				args = []string{"-I", "DOCKER-USER", "1", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP"}
			} else {
				args = []string{"-D", "DOCKER-USER", "-p", pr, "--dport", strconv.Itoa(port), "-j", "DROP"}
			}
			if _, err := runCmdFn(ctx, bin, args...); err == nil {
				okCount++
			}
		}
		if okCount > 0 {
			return fmt.Sprintf("%s DOCKER-USER %s ok", bin, op)
		}
	}
	return ""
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
