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
	"strconv"
	"strings"
	"syscall"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/policy"
)

func registerActionTools(r *Registry, deps Deps) {
	// 1. systemd_action
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "systemd_action",
			Description: "Control a systemd unit (restart/stop/start/disable/enable). Protected services (sshd, systemd, vigil, tailscaled) cannot be stopped/disabled.",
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
			if out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output(); err == nil {
				prevState = strings.TrimSpace(string(out))
			}
			prevEnabled := "unknown"
			if out, err := exec.CommandContext(ctx, "systemctl", "is-enabled", unit).Output(); err == nil {
				prevEnabled = strings.TrimSpace(string(out))
			}
			var rec *core.ActionRecord
			if deps.Journal != nil {
				rec, _ = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "systemd_action", unit,
					map[string]any{"op": p.Op, "unit": unit},
					map[string]any{"unit": unit, "prev_state": prevState, "prev_enabled": prevEnabled, "op": p.Op},
					false,
				)
			}
			out, err := exec.CommandContext(ctx, "systemctl", p.Op, unit).CombinedOutput()
			if err != nil {
				if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return string(out), fmt.Errorf("systemctl %s %s failed: %w", p.Op, unit, err)
			}
			return mustJSON(map[string]any{"action_id": recordID(rec), "op": p.Op, "unit": unit, "output": strings.TrimSpace(string(out))}), nil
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
				rec, _ = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "docker_action", container,
					map[string]any{"op": p.Op, "container": container},
					map[string]any{"container": container, "op": p.Op},
					false,
				)
			}
			out, err := exec.CommandContext(ctx, "docker", p.Op, container).CombinedOutput()
			if err != nil {
				if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return string(out), fmt.Errorf("docker %s %s failed: %w", p.Op, container, err)
			}
			return mustJSON(map[string]any{"action_id": recordID(rec), "op": p.Op, "container": container, "output": strings.TrimSpace(string(out))}), nil
		},
	})

	// 3. firewall_action (arms Dead-Man's Switch on blocking/closing ops)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "firewall_action",
			Description: "Block/unblock an IP or close a port via ufw/iptables. Automatically arms the Dead-Man's Switch rollback timer on blocking ops.",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"op":{"type":"string","enum":["block_ip","unblock_ip","close_port"]},
					"ip":{"type":"string"},
					"port":{"type":"integer"},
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
				IncidentID string `json:"incident_id"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			if !isOneOf(p.Op, "block_ip", "unblock_ip", "close_port") {
				return "", fmt.Errorf("unsupported firewall op %q", p.Op)
			}
			target := p.IP
			if p.Op == "close_port" {
				if p.Port <= 0 || p.Port > 65535 {
					return "", fmt.Errorf("invalid port %d", p.Port)
				}
				target = strconv.Itoa(p.Port)
			} else if addr, err := netip.ParseAddr(strings.TrimSpace(p.IP)); err != nil {
				return "", fmt.Errorf("invalid IP %q", p.IP)
			} else {
				p.IP = addr.String()
				target = p.IP
			}

			armDeadman := p.Op != "unblock_ip"
			var rec *core.ActionRecord
			if deps.Journal != nil {
				rec, _ = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "firewall_action", target,
					map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port},
					map[string]any{"op": p.Op, "ip": p.IP, "port": p.Port},
					armDeadman,
				)
			}
			out, err := applyFirewall(ctx, p.Op, p.IP, p.Port)
			if err != nil {
				if deps.Journal != nil && rec != nil {
					_ = deps.Journal.ConfirmAction(ctx, rec.ID)
				}
				if deps.Store != nil && rec != nil {
					_ = deps.Store.UpdateActionStatus(ctx, rec.ID, core.ActionStatusFailed)
				}
				return out, err
			}
			return mustJSON(map[string]any{
				"action_id":     recordID(rec),
				"op":            p.Op,
				"target":        target,
				"deadman_armed": armDeadman && rec != nil,
				"output":        out,
			}), nil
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
				rec, _ = deps.Journal.RecordAndArm(ctx, p.IncidentID, deps.NodeID, "freeze_process", strconv.Itoa(p.PID),
					map[string]any{"pid": p.PID, "op": p.Op},
					map[string]any{"pid": p.PID, "op": p.Op},
					false,
				)
			}
			sig := syscall.SIGSTOP
			if p.Op == "resume" {
				sig = syscall.SIGCONT
			}
			if err := syscall.Kill(p.PID, sig); err != nil {
				return "", err
			}
			return mustJSON(map[string]any{"action_id": recordID(rec), "pid": p.PID, "op": p.Op}), nil
		},
	})

	// 5. kill_process
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "kill_process",
			Description: "Send SIGTERM or SIGKILL to a non-protected process.",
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
			if err := syscall.Kill(p.PID, sig); err != nil {
				return "", err
			}
			return mustJSON(map[string]any{"pid": p.PID, "signal": sig.String()}), nil
		},
	})

	// 6. save_evidence (Forensic Vault)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "save_evidence",
			Description: "Preserve forensic snapshot (cmdline, open sockets, bounded file sample) into <dataDir>/evidence/.",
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
			Description: "Add a CrowdSec IP ban decision if cscli is installed (respects owner IP anti-lockout).",
			Mode:        core.ToolModeAction,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"ip":{"type":"string"},
					"duration":{"type":"string","description":"e.g. 4h"},
					"reason":{"type":"string"}
				},
				"required":["ip"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				IP       string `json:"ip"`
				Duration string `json:"duration"`
				Reason   string `json:"reason"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(p.IP))
			if err != nil {
				return "", fmt.Errorf("invalid IP %q", p.IP)
			}
			p.IP = addr.String()
			if !collector.CrowdSecAvailable() {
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
			out, err := exec.CommandContext(ctx, "cscli", "decisions", "add", "--ip", p.IP, "--duration", p.Duration, "--reason", p.Reason).CombinedOutput()
			if err != nil {
				return string(out), fmt.Errorf("cscli ban failed: %w", err)
			}
			return strings.TrimSpace(string(out)), nil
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
			return mustJSON(rec), nil
		},
	})
}

func registerDefaultReverters(j *policy.Journal) {
	j.RegisterReverter("firewall_action", func(ctx context.Context, rec core.ActionRecord) error {
		var snap struct {
			Op   string `json:"op"`
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
			return err
		}
		switch snap.Op {
		case "block_ip":
			_, err := applyFirewall(ctx, "unblock_ip", snap.IP, 0)
			return err
		case "unblock_ip":
			_, err := applyFirewall(ctx, "block_ip", snap.IP, 0)
			return err
		case "close_port":
			if _, err := exec.LookPath("ufw"); err == nil {
				return exec.CommandContext(ctx, "ufw", "delete", "deny", strconv.Itoa(snap.Port)).Run()
			}
			if _, err := exec.LookPath("iptables"); err == nil {
				return exec.CommandContext(ctx, "iptables", "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(snap.Port), "-j", "DROP").Run()
			}
			return fmt.Errorf("no supported firewall CLI (ufw/iptables) available to reopen port %d", snap.Port)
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
			return syscall.Kill(snap.PID, syscall.SIGCONT)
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
				return exec.CommandContext(ctx, "systemctl", "start", unit).Run()
			}
		case "start":
			if snap.PrevState != "active" && snap.PrevState != "unknown" {
				return exec.CommandContext(ctx, "systemctl", "stop", unit).Run()
			}
		case "disable":
			if snap.PrevEnabled == "" || snap.PrevEnabled == "unknown" || snap.PrevEnabled == "enabled" {
				return exec.CommandContext(ctx, "systemctl", "enable", unit).Run()
			}
		case "enable":
			if snap.PrevEnabled == "disabled" {
				return exec.CommandContext(ctx, "systemctl", "disable", unit).Run()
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
			return exec.CommandContext(ctx, "docker", "start", container).Run()
		case "start":
			return exec.CommandContext(ctx, "docker", "stop", container).Run()
		case "pause":
			return exec.CommandContext(ctx, "docker", "unpause", container).Run()
		}
		return nil
	})
}

func applyFirewall(ctx context.Context, op, ip string, port int) (string, error) {
	if _, err := exec.LookPath("ufw"); err == nil {
		var cmd *exec.Cmd
		switch op {
		case "block_ip":
			cmd = exec.CommandContext(ctx, "ufw", "deny", "from", ip)
		case "unblock_ip":
			cmd = exec.CommandContext(ctx, "ufw", "delete", "deny", "from", ip)
		case "close_port":
			cmd = exec.CommandContext(ctx, "ufw", "deny", strconv.Itoa(port))
		}
		if cmd != nil {
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		var cmd *exec.Cmd
		switch op {
		case "block_ip":
			cmd = exec.CommandContext(ctx, "iptables", "-I", "INPUT", "-s", ip, "-j", "DROP")
		case "unblock_ip":
			cmd = exec.CommandContext(ctx, "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP")
		case "close_port":
			cmd = exec.CommandContext(ctx, "iptables", "-I", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "DROP")
		}
		if cmd != nil {
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
	}
	return "", fmt.Errorf("no supported firewall CLI (ufw/iptables) available")
}

func readSafeEvidenceSample(rawPath string, maxBytes int64) (string, []byte, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "" || cleaned == "." {
		return "", nil, fmt.Errorf("invalid evidence path %q", rawPath)
	}
	if isDeniedEvidencePath(cleaned) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", nil, fmt.Errorf("resolve evidence path %q: %w", rawPath, err)
	}
	resolved = filepath.Clean(resolved)
	if isDeniedEvidencePath(resolved) {
		return "", nil, fmt.Errorf("policy: refusing to read sensitive evidence path %q", rawPath)
	}
	f, err := os.OpenFile(resolved, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", nil, fmt.Errorf("policy: refusing to read non-regular file %q (mode %s)", rawPath, fi.Mode())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", nil, err
	}
	return resolved, data, nil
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
