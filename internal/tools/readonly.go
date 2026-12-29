package tools

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
	"vigil/internal/execsafe"
	"vigil/internal/netguard"
	"vigil/internal/policy"
)

const (
	defaultListVulnsLimit      = 40
	maxListVulnsLimit          = 100
	maxCVEsPerVulnGroup        = 12
	maxCompactToolOutputBytes  = 15872
	maxCheckPatchBatchPackages = 12
	maxConfigDirEntries        = 120
	maxConfigENOENTHints       = 20
	readLogsCmdTimeout         = 10 * time.Second
	maxReadLogsOutputBytes     = 256 * 1024
)

type survivalSnapshotter interface {
	Snapshot(ctx context.Context) (core.SurvivalMetrics, error)
}

// limitedWriter captures the trailing up to max bytes into buf (preserving the newest log tail)
// and silently discards older overflow so child processes writing large output never stall on a pipe.
type limitedWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.max <= 0 {
		if len(p) > 0 {
			w.truncated = true
		}
		return len(p), nil
	}
	if len(p) >= w.max {
		w.buf.Reset()
		_, _ = w.buf.Write(p[len(p)-w.max:])
		w.truncated = true
		return len(p), nil
	}
	if w.buf.Len()+len(p) > w.max {
		excess := w.buf.Len() + len(p) - w.max
		_ = w.buf.Next(excess)
		w.truncated = true
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

// runJournalctlFn is overridable in tests for read_logs timeout and output-cap verification.
var runJournalctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx, cancel := context.WithTimeout(ctx, readLogsCmdTimeout)
	defer cancel()
	cmd, err := execsafe.CommandContext(cmdCtx, []string{"journalctl"}, "journalctl", args...)
	if err != nil {
		return nil, err
	}
	lw := &limitedWriter{max: maxReadLogsOutputBytes}
	cmd.Stdout = lw
	cmd.Stderr = lw
	err = cmd.Run()
	return lw.buf.Bytes(), err
}

type compactVulnGroup struct {
	Pkg            string   `json:"pkg"`
	Version        string   `json:"version,omitempty"`
	Ecosystem      string   `json:"ecosystem,omitempty"`
	Service        string   `json:"service,omitempty"`
	Exposed        bool     `json:"exposed,omitempty"`
	KEV            bool     `json:"kev,omitempty"`
	MaxCVSS        float64  `json:"max_cvss,omitempty"`
	PatchAvailable bool     `json:"patch_available,omitempty"`
	PatchVersion   string   `json:"patch_version,omitempty"`
	CVECount       int      `json:"cve_count"`
	CVEs           []string `json:"cves"`
}

type compactServiceItem struct {
	Name              string `json:"name"`
	Kind              string `json:"kind"`
	State             string `json:"state"`
	SubState          string `json:"sub_state,omitempty"`
	Active            bool   `json:"active,omitempty"`
	Healthy           bool   `json:"healthy,omitempty"`
	Restarts          int    `json:"restarts,omitempty"`
	User              string `json:"user,omitempty"`
	WorkingDir        string `json:"working_dir,omitempty"`
	Privileged        bool   `json:"privileged,omitempty"`
	DockerSockMounted bool   `json:"docker_sock_mounted,omitempty"`
	Image             string `json:"image,omitempty"`
}

type compactServicesEnvelope struct {
	DeployPhase          core.DeployPhase     `json:"deploy_phase"`
	TotalServices        int                  `json:"total_services"`
	InactiveSystemdCount int                  `json:"inactive_systemd_count"`
	OmittedCount         int                  `json:"omitted_count,omitempty"`
	Services             []compactServiceItem `json:"services"`
}

type netConnectionsEnvelope struct {
	Filter           string              `json:"filter"`
	TotalConnections int                 `json:"total_connections"`
	StateCounts      map[string]int      `json:"state_counts"`
	Connections      []collector.TCPConn `json:"connections"`
}

func registerReadOnlyTools(r *Registry, deps Deps) {
	// 1. get_survival
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "get_survival",
			Description:    "Return latest host survival metrics (PSI, CPU/iowait/steal, memory/leak trend, disk/inodes, conntrack, top-5 offenders).",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Survival == nil {
				return "", fmt.Errorf("survival collector unavailable")
			}
			fresh := freshCollectFromContext(ctx)
			m := deps.Survival.Latest()
			if fresh {
				if snap, ok := any(deps.Survival).(survivalSnapshotter); ok {
					if live, err := snap.Snapshot(ctx); err == nil {
						return mustJSON(live), nil
					}
				}
				_, _ = deps.Survival.Collect(ctx)
				m = deps.Survival.Latest()
			} else if m.Timestamp.IsZero() {
				_, _ = deps.Survival.Collect(ctx)
				m = deps.Survival.Latest()
			}
			return mustJSON(m), nil
		},
	})

	// 2. list_ports
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "list_ports",
			Description:    "List listening TCP/TCP6 ports with owning PID, process name, exposure, proxy fan-out, and warnings.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Exposure == nil {
				return "", fmt.Errorf("exposure collector unavailable")
			}
			fresh := freshCollectFromContext(ctx)
			ports := deps.Exposure.LatestPorts()
			if fresh || len(ports) == 0 {
				_, _ = deps.Exposure.Collect(ctx)
				ports = deps.Exposure.LatestPorts()
			}
			if ports == nil {
				ports = []core.PortExposure{}
			}
			return mustJSON(ports), nil
		},
	})

	// 3. firewall_status
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "firewall_status",
			Description:    "Read current ufw, nftables, or iptables firewall rules (read-only).",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			return collector.GetFirewallStatus(ctx), nil
		},
	})

	// 4. list_services
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "list_services",
			Description: "List monitored systemd units and Docker containers sorted by failed/unhealthy -> Docker -> active systemd, plus Deploy Quiet Mode phase. Omits healthy inactive/exited systemd units by default (reported in inactive_systemd_count).",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"include_inactive":{"type":"boolean","description":"include healthy inactive/exited systemd units (default false)"},
					"filter":{"type":"string","description":"optional case-insensitive substring filter on unit/container name, kind, state, or image"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Services == nil {
				return "", fmt.Errorf("services collector unavailable")
			}
			var p struct {
				IncludeInactive bool   `json:"include_inactive"`
				Filter          string `json:"filter"`
			}
			if len(args) > 0 {
				_ = json.Unmarshal(args, &p)
			}
			fresh := freshCollectFromContext(ctx)
			svcs := deps.Services.LatestServices()
			if fresh || len(svcs) == 0 {
				_, _ = deps.Services.Collect(ctx)
				svcs = deps.Services.LatestServices()
			}
			return formatCompactServices(deps.Services.Phase(), svcs, p.IncludeInactive, p.Filter), nil
		},
	})

	// 5. read_logs
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "read_logs",
			Description: "Read bounded tail lines from a systemd unit (journalctl) or a log file path under /var/log (redacted), with optional case-insensitive grep substring filter.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"unit":{"type":"string","description":"systemd unit name"},
					"path":{"type":"string","description":"log file path under /var/log"},
					"lines":{"type":"integer","description":"max lines (default 80, max 200)"},
					"grep":{"type":"string","description":"optional case-insensitive substring filter applied to log lines before tailing"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Unit  string `json:"unit"`
				Path  string `json:"path"`
				Lines int    `json:"lines"`
				Grep  string `json:"grep"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", fmt.Errorf("invalid read_logs arguments: %w", err)
			}
			if p.Lines <= 0 {
				p.Lines = 80
			}
			if p.Lines > 200 {
				p.Lines = 200
			}
			grep := strings.TrimSpace(p.Grep)
			if p.Unit != "" {
				unit := strings.TrimSpace(p.Unit)
				if !policy.IsValidSystemdUnit(unit) {
					return "", fmt.Errorf("invalid systemd unit %q", p.Unit)
				}
				if _, err := lookPathFn("journalctl"); err != nil {
					return "", fmt.Errorf("journalctl not available")
				}
				fetchLines := p.Lines
				if grep != "" {
					fetchLines = p.Lines * 10
					if fetchLines < 500 {
						fetchLines = 500
					}
					if fetchLines > 2000 {
						fetchLines = 2000
					}
				}
				out, err := runJournalctlFn(ctx, "-u", unit, "-n", strconv.Itoa(fetchLines), "--no-pager")
				if err != nil {
					return string(out), err
				}
				if grep != "" {
					return filterAndTailLogText(string(out), grep, p.Lines), nil
				}
				return tailCompactLogOutput(string(out)), nil
			}
			if p.Path != "" {
				clean := filepath.Clean(p.Path)
				if !strings.HasPrefix(clean, "/var/log/") {
					return "", fmt.Errorf("read_logs only permits paths under /var/log/")
				}
				resolved, err := filepath.EvalSymlinks(clean)
				if err != nil {
					return "", fmt.Errorf("read_logs cannot resolve %q: %w", clean, err)
				}
				if !strings.HasPrefix(resolved, "/var/log/") {
					return "", fmt.Errorf("read_logs symlink escapes /var/log/")
				}
				return readTailLinesFilteredInRoot("/var/log", strings.TrimPrefix(resolved, "/var/log/"), p.Lines, grep)
			}
			return "", fmt.Errorf("specify unit or path")
		},
	})

	// 6. net_connections
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "net_connections",
			Description: "List TCP/TCP6 connections from /proc/net/tcp* with PID mapping and per-state count summary. Defaults to external non-loopback ESTABLISHED (01) connections; set state or include_all=true for other states/loopback.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"state":{"type":"string","description":"optional hex TCP state e.g. 01=ESTABLISHED, 03=SYN_RECV, 0A=LISTEN"},
					"include_all":{"type":"boolean","description":"include loopback and all TCP states (default false)"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				State      string `json:"state"`
				IncludeAll bool   `json:"include_all"`
			}
			if len(args) > 0 {
				_ = json.Unmarshal(args, &p)
			}
			inodes := collector.BuildInodePIDMap("/proc")
			allRows := make([]collector.TCPConn, 0)
			for _, f := range []struct{ path, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
				rows, err := collector.ParseProcNetTCP(f.path, f.proto)
				if err != nil {
					continue
				}
				for i := range rows {
					rows[i].PID = inodes[rows[i].Inode]
					allRows = append(allRows, rows[i])
				}
			}
			return formatNetConnections(allRows, p.State, p.IncludeAll), nil
		},
	})

	// 7. http_probe
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "http_probe",
			Description: "Run bounded read-only HTTP GET probe against a loopback/local port for /.env, /.git/config, /metrics, /debug/pprof, CORS reflection. Host must be loopback (default 127.0.0.1; 0.0.0.0/:: are normalized to 127.0.0.1/::1).",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"host":{"type":"string","description":"loopback host (default 127.0.0.1; 0.0.0.0 -> 127.0.0.1, :: -> ::1)"},
					"port":{"type":"integer","description":"TCP port to probe"},
					"path":{"type":"string","description":"optional single path to GET"}
				},
				"required":["port"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Host string `json:"host"`
				Port int    `json:"port"`
				Path string `json:"path"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			host, ok := normalizeLoopbackProbeHost(p.Host)
			if !ok {
				return "", fmt.Errorf("http_probe restricted to loopback targets")
			}
			if p.Port < 1 || p.Port > 65535 {
				return "", fmt.Errorf("http_probe port must be in [1, 65535], got %d", p.Port)
			}
			p.Host = host
			if p.Path != "" {
				cleanPath, err := validateHTTPProbePath(p.Path)
				if err != nil {
					return "", err
				}
				client := netguard.NewLoopbackClient(2*time.Second, false)
				hostPort := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
				rawURL := "http://" + hostPort + cleanPath
				parsedURL, err := url.ParseRequestURI(rawURL)
				if err != nil || parsedURL.Host != hostPort || parsedURL.User != nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
					return "", fmt.Errorf("http_probe rejected malformed target URL")
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
				if err != nil {
					return "", err
				}
				resp, err := client.Do(req)
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
				return mustJSON(map[string]any{
					"status":  resp.StatusCode,
					"headers": resp.Header,
					"body":    string(body),
				}), nil
			}
			findings := collector.ProbeHTTPExposure(ctx, p.Host, p.Port)
			if findings == nil {
				findings = []string{}
			}
			return mustJSON(map[string]any{"host": p.Host, "port": p.Port, "findings": findings}), nil
		},
	})

	// 8. check_proxy
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "check_proxy",
			Description: "Probe a local loopback port for open SOCKS5/SOCKS4/HTTP CONNECT proxying and loopback-SSRF. Host must be loopback (default 127.0.0.1; 0.0.0.0/:: are normalized to 127.0.0.1/::1).",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"host":{"type":"string","description":"loopback host (default 127.0.0.1; 0.0.0.0 -> 127.0.0.1, :: -> ::1)"},
					"port":{"type":"integer","description":"local TCP port to probe"}
				},
				"required":["port"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Host string `json:"host"`
				Port int    `json:"port"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			host, ok := normalizeLoopbackProbeHost(p.Host)
			if !ok {
				return "", fmt.Errorf("check_proxy restricted to loopback targets")
			}
			p.Host = host
			open, ssrf, detail := collector.CheckOpenProxy(ctx, p.Host, p.Port)
			return mustJSON(map[string]any{
				"host":          p.Host,
				"port":          p.Port,
				"open_proxy":    open,
				"loopback_ssrf": ssrf,
				"detail":        detail,
			}), nil
		},
	})

	// 9. audit_isolation
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "audit_isolation",
			Description:    "Run cross-user isolation audit (docker/lxd/sudo groups, /proc hidepid, world-readable .env/sockets, unexpected SUID).",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Intrusion == nil {
				return "", fmt.Errorf("intrusion collector unavailable")
			}
			return mustJSON(formatAuditEnvelope(deps.Intrusion.AuditIsolation())), nil
		},
	})

	// 10. check_persistence
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "check_persistence",
			Description:    "Audit persistence drift (authorized_keys, cron, systemd timers, sudoers, UID=0 users, /tmp & deleted executables).",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Intrusion == nil {
				return "", fmt.Errorf("intrusion collector unavailable")
			}
			return mustJSON(formatAuditEnvelope(deps.Intrusion.AuditPersistence())), nil
		},
	})

	// 11. list_vulns
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "list_vulns",
			Description: "Return compact package-grouped matched OSV.dev and CISA KEV vulnerability findings sorted by priority (KEV > Critical+Exposed > Critical > Exposed), omitting repetitive CVE prose. Default limit 40 package groups, max 100.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"limit":{"type":"integer","description":"max package groups to return (default 40, max 100)"},
					"pkg":{"type":"string","description":"optional case-insensitive substring filter matching package or service name"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Limit int    `json:"limit"`
				Pkg   string `json:"pkg"`
			}
			if len(args) > 0 {
				_ = json.Unmarshal(args, &p)
			}
			limit := p.Limit
			if limit <= 0 {
				limit = defaultListVulnsLimit
			}
			if limit > maxListVulnsLimit {
				limit = maxListVulnsLimit
			}

			var vs []core.VulnFinding
			if deps.Vulns != nil {
				vs = deps.Vulns.LatestVulns()
			} else if deps.Store != nil {
				var err error
				vs, err = deps.Store.ListVulns(ctx, deps.NodeID, "")
				if err != nil {
					return "", err
				}
			}

			if needle := strings.ToLower(strings.TrimSpace(p.Pkg)); needle != "" && len(vs) > 0 {
				filtered := make([]core.VulnFinding, 0)
				for _, v := range vs {
					if strings.Contains(strings.ToLower(v.Pkg), needle) ||
						strings.Contains(strings.ToLower(v.Service), needle) {
						filtered = append(filtered, v)
					}
				}
				vs = filtered
			}

			return formatGroupedVulns(vs, limit)
		},
	})

	// 12. check_package_patch
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "check_package_patch",
			Description: "Check apt-cache/apk/dnf policy for available upgrade versions of one package or a batch of up to 12 packages. Automatically resolves Debian/Ubuntu source package names (e.g. brotli, glibc, pcre2) to installed binary packages.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"package":{"type":"string","description":"single package or Debian/Ubuntu source package name"},
					"packages":{"type":"array","items":{"type":"string"},"description":"batch of up to 12 package or source package names to check in one call"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Package  string   `json:"package"`
				Packages []string `json:"packages"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			reqPkgs, err := normalizeCheckPatchArgs(p.Package, p.Packages)
			if err != nil {
				return "", err
			}
			return checkPackagesPatch(ctx, reqPkgs)
		},
	})

	// 13. read_config_snippet (bounded & redacted; refuses /etc/shadow & private keys)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "read_config_snippet",
			Description: "Read a bounded snippet (max 120 lines) from an allowed config file under /etc/nginx, /etc/caddy, /etc/systemd/system, or /etc/ssh (automatically redacted), or list non-denied filenames when given an allowed config directory.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"path":{"type":"string","description":"config file or directory path under /etc/nginx, /etc/caddy, /etc/systemd/system, or /etc/ssh"},
					"max_lines":{"type":"integer"}
				},
				"required":["path"]
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Path     string `json:"path"`
				MaxLines int    `json:"max_lines"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			return readConfigSnippetInRoots(p.Path, p.MaxLines, defaultConfigSnippetRoots)
		},
	})

	// 14. inspect_process
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "inspect_process",
			Description:    "Inspect a PID's status, cmdline, exe symlink, cwd, and protection flags (redacted).",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"pid":{"type":"integer"}},"required":["pid"]}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				PID int `json:"pid"`
			}
			if err := json.Unmarshal(args, &p); err != nil || p.PID <= 0 {
				return "", fmt.Errorf("valid positive pid required")
			}
			dir := filepath.Join("/proc", strconv.Itoa(p.PID))
			exe, _ := os.Readlink(filepath.Join(dir, "exe"))
			cwd, _ := os.Readlink(filepath.Join(dir, "cwd"))
			cmdBytes, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
			cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
			statusBytes, err := os.ReadFile(filepath.Join(dir, "status"))
			if err != nil {
				return "", fmt.Errorf("process %d not found or unreadable: %w", p.PID, err)
			}
			name := ""
			ppid := 0
			for _, line := range strings.Split(string(statusBytes), "\n") {
				if strings.HasPrefix(line, "Name:") {
					name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
				} else if strings.HasPrefix(line, "PPid:") {
					ppid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")))
				}
			}
			protected := false
			canFreeze := true
			if deps.Guard != nil {
				protected = deps.Guard.IsProtectedProcess(p.PID, name, false)
				canFreeze = deps.Guard.CanAutoFreeze(p.PID, name, false)
			}
			return mustJSON(map[string]any{
				"pid":             p.PID,
				"name":            name,
				"ppid":            ppid,
				"exe":             exe,
				"cwd":             cwd,
				"cmdline":         cmdline,
				"is_protected":    protected,
				"can_auto_freeze": canFreeze,
			}), nil
		},
	})

	// 15. audit_log_integrity
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "audit_log_integrity",
			Description:    "Check watched log files for truncation without rotation, inode swaps, and journald liveness.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Intrusion == nil {
				return "", fmt.Errorf("intrusion collector unavailable")
			}
			return mustJSON(formatAuditEnvelope(deps.Intrusion.AuditLogIntegrity(ctx))), nil
		},
	})

	// 16. inspect_disk_usage
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "inspect_disk_usage",
			Description:    "Inspect root disk usage, safe reclaimable caches (journald, apt .deb cache, unused Docker build cache/images, allowlisted build caches, stale unreferenced /tmp files), and large protected data directories that must NOT be deleted.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			rep, err := InspectDiskUsage(ctx)
			if err != nil {
				return "", err
			}
			return mustJSON(rep), nil
		},
	})

	// 17. simulate_package_patch (read-only dry-run & service blast-radius check)
	registerSimulatePackagePatchTool(r, deps)
}

func servicePriorityTier(s core.ServiceStatus) int {
	st := strings.ToLower(strings.TrimSpace(s.State))
	if !s.Healthy || st == "failed" || st == "restarting" || st == "dead" {
		return 0
	}
	if s.Kind == core.ServiceKindDocker {
		return 1
	}
	if s.Kind == core.ServiceKindSystemd && s.Active {
		return 2
	}
	return 3
}

func isHealthyInactiveOrExitedSystemd(s core.ServiceStatus) bool {
	if s.Kind != core.ServiceKindSystemd || !s.Healthy {
		return false
	}
	st := strings.ToLower(strings.TrimSpace(s.State))
	sub := strings.ToLower(strings.TrimSpace(s.SubState))
	return st == "inactive" || (st == "active" && sub == "exited")
}

func formatCompactServices(phase core.DeployPhase, svcs []core.ServiceStatus, includeInactive bool, filter string) string {
	needle := strings.ToLower(strings.TrimSpace(filter))
	filtered := make([]core.ServiceStatus, 0, len(svcs))
	inactiveOmitted := 0

	for _, s := range svcs {
		if needle != "" {
			if !strings.Contains(strings.ToLower(s.Name), needle) &&
				!strings.Contains(strings.ToLower(s.Kind), needle) &&
				!strings.Contains(strings.ToLower(s.State), needle) &&
				!strings.Contains(strings.ToLower(s.SubState), needle) &&
				!strings.Contains(strings.ToLower(s.Image), needle) {
				continue
			}
		} else if !includeInactive && isHealthyInactiveOrExitedSystemd(s) {
			inactiveOmitted++
			continue
		}
		filtered = append(filtered, s)
	}

	sort.Slice(filtered, func(i, j int) bool {
		ti, tj := servicePriorityTier(filtered[i]), servicePriorityTier(filtered[j])
		if ti != tj {
			return ti < tj
		}
		return filtered[i].Name < filtered[j].Name
	})

	items := make([]compactServiceItem, 0, len(filtered))
	const envelopeHeadroom = 160
	budget := maxCompactToolOutputBytes - envelopeHeadroom
	used := 2 // "[]"
	omitted := 0
	for _, s := range filtered {
		item := compactServiceItem{
			Name:              s.Name,
			Kind:              s.Kind,
			State:             s.State,
			SubState:          s.SubState,
			Active:            s.Active,
			Healthy:           s.Healthy,
			Restarts:          s.Restarts,
			User:              s.User,
			WorkingDir:        s.WorkingDir,
			Privileged:        s.Privileged,
			DockerSockMounted: s.DockerSockMounted,
			Image:             s.Image,
		}
		raw, err := json.Marshal(item)
		if err != nil {
			continue
		}
		sep := 0
		if len(items) > 0 {
			sep = 1
		}
		if len(items) > 0 && used+sep+len(raw) > budget {
			omitted = len(filtered) - len(items)
			break
		}
		items = append(items, item)
		used += sep + len(raw)
	}

	return mustJSON(compactServicesEnvelope{
		DeployPhase:          phase,
		TotalServices:        len(svcs),
		InactiveSystemdCount: inactiveOmitted,
		OmittedCount:         omitted,
		Services:             items,
	})
}

func isLoopbackIPString(raw string) bool {
	s := strings.TrimSpace(strings.Trim(raw, "[]"))
	if s == "" || s == "localhost" {
		return true
	}
	ip := net.ParseIP(s)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func formatNetConnections(allRows []collector.TCPConn, stateFilter string, includeAll bool) string {
	stateCounts := make(map[string]int)
	for _, r := range allRows {
		st := strings.ToUpper(strings.TrimSpace(r.State))
		if st == "" {
			st = "UNKNOWN"
		}
		stateCounts[st]++
	}

	stFilter := strings.ToUpper(strings.TrimSpace(stateFilter))
	filterLabel := "external_established"
	maxRows := 100
	switch {
	case stFilter != "":
		filterLabel = "state:" + stFilter
		maxRows = 200
	case includeAll:
		filterLabel = "all"
		maxRows = 200
	}

	conns := make([]collector.TCPConn, 0)
	for _, r := range allRows {
		if len(conns) >= maxRows {
			break
		}
		switch {
		case stFilter != "":
			if !strings.EqualFold(r.State, stFilter) {
				continue
			}
		case includeAll:
			// keep all rows
		default:
			if !strings.EqualFold(r.State, "01") || isLoopbackIPString(r.RemoteAddr) {
				continue
			}
		}
		conns = append(conns, r)
	}

	return mustJSON(netConnectionsEnvelope{
		Filter:           filterLabel,
		TotalConnections: len(allRows),
		StateCounts:      stateCounts,
		Connections:      conns,
	})
}

func normalizeLoopbackProbeHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	switch h {
	case "", "0.0.0.0":
		return "127.0.0.1", true
	case "::", "[::]":
		return "::1", true
	case "localhost":
		return "localhost", true
	}
	unbracketed := strings.Trim(h, "[]")
	ip := net.ParseIP(unbracketed)
	if ip == nil || !ip.IsLoopback() {
		return "", false
	}
	return ip.String(), true
}

func validateHTTPProbePath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, "//") {
		return "", fmt.Errorf("http_probe path must start with a single '/' and contain no '//'")
	}
	if strings.ContainsAny(raw, "\\?#@") {
		return "", fmt.Errorf("http_probe path must not contain userinfo, query, fragment, or backslash characters")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("http_probe path must not contain control or whitespace characters")
		}
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%0d") || strings.Contains(lower, "%0a") || strings.Contains(lower, "%00") || strings.Contains(lower, "%40") || strings.Contains(lower, "%3f") || strings.Contains(lower, "%23") {
		return "", fmt.Errorf("http_probe path contains disallowed percent-encoded delimiter or control character")
	}
	for _, seg := range strings.Split(strings.TrimPrefix(raw, "/"), "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("http_probe path must not contain traversal segments")
		}
	}
	return raw, nil
}

func normalizeCheckPatchArgs(single string, batch []string) ([]string, error) {
	var raw []string
	if s := strings.TrimSpace(single); s != "" {
		raw = append(raw, s)
	}
	for _, b := range batch {
		if s := strings.TrimSpace(b); s != "" {
			raw = append(raw, s)
		}
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("specify package or packages")
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, pkg := range raw {
		if !policy.IsValidPackageName(pkg) {
			return nil, fmt.Errorf("invalid package name %q", pkg)
		}
		if _, dup := seen[pkg]; dup {
			continue
		}
		seen[pkg] = struct{}{}
		out = append(out, pkg)
		if len(out) >= maxCheckPatchBatchPackages {
			break
		}
	}
	return out, nil
}

func checkPackagesPatch(ctx context.Context, pkgs []string) (string, error) {
	if _, err := lookPathFn("apt-cache"); err == nil {
		resolved, mappings := resolveAptTargetsBatch(ctx, pkgs)
		if len(resolved) == 0 {
			resolved = pkgs
		}
		cmdArgs := append([]string{"policy", "--"}, resolved...)
		out, err := runCmdFn(ctx, "apt-cache", cmdArgs...)
		if err == nil {
			body := strings.TrimSpace(string(out))
			if len(mappings) > 0 {
				header := "# resolved source->binary: " + strings.Join(mappings, "; ")
				if body != "" {
					return header + "\n" + body, nil
				}
				return header, nil
			}
			return body, nil
		}
	}
	parts := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		out, err := collector.CheckPackagePatch(ctx, pkg)
		if err != nil {
			return "", err
		}
		if s := strings.TrimSpace(out); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n"), nil
}

func formatCompactCVEEntry(v core.VulnFinding) string {
	cve := strings.TrimSpace(v.CVE)
	if cve == "" {
		return ""
	}
	var tags []string
	if v.CVSS > 0 {
		tags = append(tags, fmt.Sprintf("%.1f", v.CVSS))
	}
	if v.KEV {
		tags = append(tags, "KEV")
	}
	if len(tags) == 0 {
		return cve
	}
	return cve + "(" + strings.Join(tags, ",") + ")"
}

func mergeServiceCSV(existing, add string) string {
	add = strings.TrimSpace(add)
	if add == "" {
		return existing
	}
	if existing == "" {
		return add
	}
	seen := make(map[string]struct{})
	var merged []string
	for _, raw := range append(strings.Split(existing, ","), strings.Split(add, ",")...) {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		key := strings.ToLower(tok)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		merged = append(merged, tok)
	}
	return strings.Join(merged, ",")
}

func vulnGroupPriorityTier(g compactVulnGroup) int {
	isListening := g.Exposed || strings.TrimSpace(g.Service) != ""
	isCritical := g.MaxCVSS >= 9.0
	switch {
	case g.KEV:
		return 0
	case isCritical && isListening:
		return 1
	case isCritical:
		return 2
	case isListening:
		return 3
	default:
		return 4
	}
}

func formatGroupedVulns(vs []core.VulnFinding, limit int) (string, error) {
	if len(vs) == 0 {
		return "[]", nil
	}
	sorted := sortVulnsByPriority(vs)
	type groupAcc struct {
		group    compactVulnGroup
		seenCVEs map[string]struct{}
	}
	groups := make([]*groupAcc, 0)
	byKey := make(map[string]*groupAcc)
	for _, v := range sorted {
		pkg := strings.TrimSpace(v.Pkg)
		ver := strings.TrimSpace(v.Version)
		eco := strings.TrimSpace(v.Ecosystem)
		key := strings.ToLower(eco + "|" + pkg + "|" + ver)
		acc, ok := byKey[key]
		if !ok {
			acc = &groupAcc{
				group: compactVulnGroup{
					Pkg:       pkg,
					Version:   ver,
					Ecosystem: eco,
					CVEs:      make([]string, 0, 4),
				},
				seenCVEs: make(map[string]struct{}),
			}
			byKey[key] = acc
			groups = append(groups, acc)
		}
		acc.group.Service = mergeServiceCSV(acc.group.Service, v.Service)
		if v.Exposed {
			acc.group.Exposed = true
		}
		if v.KEV {
			acc.group.KEV = true
		}
		if v.CVSS > acc.group.MaxCVSS {
			acc.group.MaxCVSS = v.CVSS
		}
		if v.PatchAvailable {
			acc.group.PatchAvailable = true
		}
		if acc.group.PatchVersion == "" && strings.TrimSpace(v.PatchVersion) != "" {
			acc.group.PatchVersion = strings.TrimSpace(v.PatchVersion)
		}
		cveKey := strings.ToUpper(strings.TrimSpace(v.CVE))
		if cveKey != "" {
			if _, dup := acc.seenCVEs[cveKey]; !dup {
				acc.seenCVEs[cveKey] = struct{}{}
				acc.group.CVECount++
				if len(acc.group.CVEs) < maxCVEsPerVulnGroup {
					if entry := formatCompactCVEEntry(v); entry != "" {
						acc.group.CVEs = append(acc.group.CVEs, entry)
					}
				}
			}
		}
	}

	sort.Slice(groups, func(i, j int) bool {
		a, b := groups[i].group, groups[j].group
		ta, tb := vulnGroupPriorityTier(a), vulnGroupPriorityTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.Exposed != b.Exposed {
			return a.Exposed
		}
		aSvc := strings.TrimSpace(a.Service) != ""
		bSvc := strings.TrimSpace(b.Service) != ""
		if aSvc != bSvc {
			return aSvc
		}
		if a.MaxCVSS != b.MaxCVSS {
			return a.MaxCVSS > b.MaxCVSS
		}
		if a.CVECount != b.CVECount {
			return a.CVECount > b.CVECount
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.Version < b.Version
	})

	if len(groups) > limit {
		groups = groups[:limit]
	}

	out := make([]compactVulnGroup, 0, len(groups))
	used := 2 // "[]"
	for _, acc := range groups {
		raw, err := json.Marshal(acc.group)
		if err != nil {
			continue
		}
		sep := 0
		if len(out) > 0 {
			sep = 1
		}
		if len(out) > 0 && used+sep+len(raw) > maxCompactToolOutputBytes {
			break
		}
		out = append(out, acc.group)
		used += sep + len(raw)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

type auditEnvelope[T any] struct {
	Status        string `json:"status"`
	FindingsCount int    `json:"findings_count"`
	Findings      []T    `json:"findings"`
}

func formatAuditEnvelope[T any](findings []T) auditEnvelope[T] {
	if findings == nil {
		findings = make([]T, 0)
	}
	status := "clean"
	if len(findings) > 0 {
		status = "findings_detected"
	}
	return auditEnvelope[T]{
		Status:        status,
		FindingsCount: len(findings),
		Findings:      findings,
	}
}

func vulnToolPriorityTier(v core.VulnFinding) int {
	isListening := v.Exposed || strings.TrimSpace(v.Service) != ""
	isCritical := v.CVSS >= 9.0
	switch {
	case v.KEV:
		return 0
	case isCritical && isListening:
		return 1
	case isCritical:
		return 2
	case isListening:
		return 3
	default:
		return 4
	}
}

func sortVulnsByPriority(vs []core.VulnFinding) []core.VulnFinding {
	if len(vs) == 0 {
		return make([]core.VulnFinding, 0)
	}
	sorted := make([]core.VulnFinding, len(vs))
	copy(sorted, vs)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		ta, tb := vulnToolPriorityTier(a), vulnToolPriorityTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.Exposed != b.Exposed {
			return a.Exposed
		}
		aSvc := strings.TrimSpace(a.Service) != ""
		bSvc := strings.TrimSpace(b.Service) != ""
		if aSvc != bSvc {
			return aSvc
		}
		if a.CVSS != b.CVSS {
			return a.CVSS > b.CVSS
		}
		if a.CVE != b.CVE {
			return a.CVE < b.CVE
		}
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.Version < b.Version
	})
	return sorted
}

func readTailLines(path string, n int) (string, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readTailLinesFromFile(f, n, "")
}

func readTailLinesFilteredInRoot(rootDir, relPath string, n int, grep string) (string, error) {
	f, err := openRegularNoFollowInRoot(rootDir, relPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readTailLinesFromFile(f, n, grep)
}

func tailCompactLogOutput(s string) string {
	if len(s) <= maxCompactToolOutputBytes {
		return s
	}
	return "...[earlier log lines truncated]\n" + truncateTailUTF8(s, maxCompactToolOutputBytes)
}

func filterAndTailLogText(raw, grep string, n int) string {
	lines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	if needle := strings.ToLower(strings.TrimSpace(grep)); needle != "" {
		matched := make([]string, 0, n)
		for _, line := range lines {
			if strings.Contains(strings.ToLower(line), needle) {
				matched = append(matched, line)
			}
		}
		if len(matched) == 0 {
			return fmt.Sprintf("no log lines matching %q in recent tail", grep)
		}
		lines = matched
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return tailCompactLogOutput(strings.Join(lines, "\n"))
}

func readTailLinesFromFile(f *os.File, n int, grep string) (string, error) {
	const maxTailBytes = 128 * 1024
	if fi, sErr := f.Stat(); sErr == nil && fi.Mode().IsRegular() && fi.Size() > maxTailBytes {
		if _, seekErr := f.Seek(fi.Size()-maxTailBytes, io.SeekStart); seekErr != nil {
			return "", seekErr
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTailBytes))
	if err != nil {
		return "", err
	}
	return filterAndTailLogText(string(data), grep, n), nil
}

type configSnippetRoots struct {
	exactFiles []string
	prefixes   []string
}

var defaultConfigSnippetRoots = configSnippetRoots{
	exactFiles: []string{"/etc/ssh/sshd_config"},
	prefixes:   []string{"/etc/ssh/sshd_config.d/", "/etc/nginx/", "/etc/caddy/", "/etc/systemd/system/"},
}

func isDeniedConfigName(path string) bool {
	return policy.IsDeniedSecretPath(path)
}

func matchAllowedConfigRoot(path string, roots configSnippetRoots) (rootDir, relPath string, ok bool) {
	if isDeniedConfigName(path) {
		return "", "", false
	}
	for _, exact := range roots.exactFiles {
		if path == exact {
			return filepath.Dir(exact), filepath.Base(exact), true
		}
	}
	for _, pfx := range roots.prefixes {
		if strings.HasPrefix(path, pfx) {
			rel := strings.TrimPrefix(path, pfx)
			if rel == "" || rel == "." {
				return "", "", false
			}
			return strings.TrimSuffix(pfx, "/"), rel, true
		}
	}
	return "", "", false
}

func matchAllowedConfigDir(path string, roots configSnippetRoots) (rootDir, relDir string, ok bool) {
	if isDeniedConfigName(path) {
		return "", "", false
	}
	for _, pfx := range roots.prefixes {
		dir := strings.TrimSuffix(pfx, "/")
		if path == dir {
			return dir, ".", true
		}
		if strings.HasPrefix(path, pfx) {
			rel := strings.TrimPrefix(path, pfx)
			if rel == "" || rel == "." {
				return dir, ".", true
			}
			return dir, rel, true
		}
	}
	return "", "", false
}

func listConfigDirInRoot(rootDir, relDir string, limit int) ([]string, bool, error) {
	if limit <= 0 {
		limit = maxConfigDirEntries
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	fi, err := root.Lstat(relDir)
	if err != nil {
		return nil, false, err
	}
	if !fi.IsDir() {
		return nil, false, nil
	}
	dirFile, err := root.Open(relDir)
	if err != nil {
		return nil, true, err
	}
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, true, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if isDeniedConfigName(name) {
			continue
		}
		if e.IsDir() {
			name += "/"
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > limit {
		names = names[:limit]
	}
	return names, true, nil
}

func configParentHints(cleanPath string, roots configSnippetRoots) []string {
	parent := filepath.Clean(filepath.Dir(cleanPath))
	if _, _, ok := matchAllowedConfigDir(parent, roots); !ok {
		return nil
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil
	}
	resolvedParent = filepath.Clean(resolvedParent)
	rootDir, relDir, ok := matchAllowedConfigDir(resolvedParent, roots)
	if !ok {
		return nil
	}
	names, isDir, err := listConfigDirInRoot(rootDir, relDir, maxConfigENOENTHints)
	if err != nil || !isDir || len(names) == 0 {
		return nil
	}
	return names
}

func readConfigSnippetInRoots(rawPath string, maxLines int, roots configSnippetRoots) (string, error) {
	clean := filepath.Clean(rawPath)
	_, _, fileAllowed := matchAllowedConfigRoot(clean, roots)
	_, _, dirAllowed := matchAllowedConfigDir(clean, roots)
	if !fileAllowed && !dirAllowed {
		return "", fmt.Errorf("read_config_snippet denied for path %q", clean)
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		if os.IsNotExist(err) {
			if hints := configParentHints(clean, roots); len(hints) > 0 {
				return "", fmt.Errorf("read_config_snippet: %q not found (available in %s: [%s])", clean, filepath.Dir(clean), strings.Join(hints, ", "))
			}
		}
		return "", fmt.Errorf("read_config_snippet cannot resolve %q: %w", clean, err)
	}
	resolved = filepath.Clean(resolved)
	if rootDir, relDir, ok := matchAllowedConfigDir(resolved, roots); ok {
		entries, isDir, lErr := listConfigDirInRoot(rootDir, relDir, maxConfigDirEntries)
		if lErr != nil {
			return "", fmt.Errorf("read_config_snippet list dir %q: %w", clean, lErr)
		}
		if isDir {
			return mustJSON(map[string]any{
				"dir":     resolved,
				"entries": entries,
			}), nil
		}
	}
	rootDir, relPath, ok := matchAllowedConfigRoot(resolved, roots)
	if !ok {
		return "", fmt.Errorf("read_config_snippet denied for resolved path %q", resolved)
	}
	return readConfigSnippetFromRoot(rootDir, relPath, maxLines)
}

func isSystemdUnitRoot(rootDir string) bool {
	clean := filepath.ToSlash(filepath.Clean(rootDir))
	return clean == "/etc/systemd/system" || strings.HasSuffix(clean, "/etc/systemd/system")
}

// scrubSystemdUnitSnippet redacts Environment= and EnvironmentFile= directives
// (including backslash-continued multiline directives) in systemd unit files so
// secrets embedded in /etc/systemd/system/ units never leak to the LLM.
func scrubSystemdUnitSnippet(raw string) string {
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

func readConfigSnippetFromRoot(rootDir, relPath string, maxLines int) (string, error) {
	if maxLines <= 0 || maxLines > 120 {
		maxLines = 120
	}
	f, err := openRegularNoFollowInRoot(rootDir, relPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var b strings.Builder
	scanner := bufio.NewScanner(io.LimitReader(f, 32*1024))
	for i := 0; i < maxLines && scanner.Scan(); i++ {
		b.WriteString(scanner.Text())
		b.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	content := b.String()
	if isSystemdUnitRoot(rootDir) {
		content = scrubSystemdUnitSnippet(content)
	}
	return content, nil
}
