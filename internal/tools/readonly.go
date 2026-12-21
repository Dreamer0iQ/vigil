package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vigil/internal/collector"
	"vigil/internal/core"
)

const (
	defaultListVulnsLimit    = 40
	maxListVulnsLimit        = 100
	maxListVulnsSummaryBytes = 240
)

type compactListVulnItem struct {
	ID             string  `json:"id,omitempty"`
	CVE            string  `json:"cve"`
	KEV            bool    `json:"kev,omitempty"`
	CVSS           float64 `json:"cvss,omitempty"`
	Pkg            string  `json:"pkg"`
	Version        string  `json:"version,omitempty"`
	Ecosystem      string  `json:"ecosystem,omitempty"`
	Service        string  `json:"service,omitempty"`
	Exposed        bool    `json:"exposed,omitempty"`
	PatchAvailable bool    `json:"patch_available,omitempty"`
	PatchVersion   string  `json:"patch_version,omitempty"`
	Summary        string  `json:"summary,omitempty"`
	Status         string  `json:"status,omitempty"`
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
			if fresh || m.Timestamp.IsZero() {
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
			Name:           "list_services",
			Description:    "List monitored systemd units, Docker containers, and current Deploy Quiet Mode phase.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			if deps.Services == nil {
				return "", fmt.Errorf("services collector unavailable")
			}
			fresh := freshCollectFromContext(ctx)
			svcs := deps.Services.LatestServices()
			if fresh || len(svcs) == 0 {
				_, _ = deps.Services.Collect(ctx)
				svcs = deps.Services.LatestServices()
			}
			if svcs == nil {
				svcs = []core.ServiceStatus{}
			}
			return mustJSON(map[string]any{
				"deploy_phase": deps.Services.Phase(),
				"services":     svcs,
			}), nil
		},
	})

	// 5. read_logs
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "read_logs",
			Description: "Read bounded tail lines from a systemd unit (journalctl) or a log file path (redacted).",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"unit":{"type":"string","description":"systemd unit name"},
					"path":{"type":"string","description":"log file path under /var/log"},
					"lines":{"type":"integer","description":"max lines (default 80, max 200)"}
				}
			}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Unit  string `json:"unit"`
				Path  string `json:"path"`
				Lines int    `json:"lines"`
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
			if p.Unit != "" {
				unit := strings.TrimSpace(p.Unit)
				if unit == "" || strings.HasPrefix(unit, "-") {
					return "", fmt.Errorf("invalid systemd unit %q", p.Unit)
				}
				if _, err := exec.LookPath("journalctl"); err != nil {
					return "", fmt.Errorf("journalctl not available")
				}
				out, err := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(p.Lines), "--no-pager").CombinedOutput()
				if err != nil {
					return string(out), err
				}
				return string(out), nil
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
				return readTailLinesInRoot("/var/log", strings.TrimPrefix(resolved, "/var/log/"), p.Lines)
			}
			return "", fmt.Errorf("specify unit or path")
		},
	})

	// 6. net_connections
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "net_connections",
			Description:    "List active TCP/TCP6 connections parsed from /proc/net/tcp* with PID mapping.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"state":{"type":"string","description":"optional hex TCP state e.g. 01=ESTABLISHED, 03=SYN_RECV, 0A=LISTEN"}}}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				State string `json:"state"`
			}
			_ = json.Unmarshal(args, &p)
			inodes := collector.BuildInodePIDMap("/proc")
			conns := make([]collector.TCPConn, 0)
			for _, f := range []struct{ path, proto string }{{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"}} {
				rows, err := collector.ParseProcNetTCP(f.path, f.proto)
				if err != nil {
					continue
				}
				for i := range rows {
					if p.State != "" && !strings.EqualFold(rows[i].State, p.State) {
						continue
					}
					rows[i].PID = inodes[rows[i].Inode]
					conns = append(conns, rows[i])
					if len(conns) >= 200 {
						break
					}
				}
			}
			return mustJSON(conns), nil
		},
	})

	// 7. http_probe
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "http_probe",
			Description: "Run bounded read-only HTTP GET probe against loopback/local port for /.env, /.git/config, /metrics, /debug/pprof, CORS reflection.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"host":{"type":"string","description":"loopback host (default 127.0.0.1)"},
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
			if p.Host == "" {
				p.Host = "127.0.0.1"
			}
			// Restrict active probes strictly to loopback.
			ip := net.ParseIP(p.Host)
			if p.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return "", fmt.Errorf("http_probe restricted to loopback targets")
			}
			if p.Path != "" {
				if !strings.HasPrefix(p.Path, "/") || strings.HasPrefix(p.Path, "//") {
					return "", fmt.Errorf("http_probe path must start with a single '/'")
				}
				client := &http.Client{
					Timeout: 2 * time.Second,
					CheckRedirect: func(req *http.Request, via []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
				url := "http://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) + p.Path
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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
			Description: "Probe a local port for open SOCKS5/SOCKS4/HTTP CONNECT proxying and loopback-SSRF.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{"host":{"type":"string"},"port":{"type":"integer"}},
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
			if p.Host == "" {
				p.Host = "127.0.0.1"
			}
			ip := net.ParseIP(p.Host)
			if p.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return "", fmt.Errorf("check_proxy restricted to loopback targets")
			}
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
			Description: "Return top-priority matched OSV.dev and CISA KEV vulnerability findings (default limit 40, max 100), optionally filtered by package or service substring.",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"limit":{"type":"integer","description":"max findings to return (default 40, max 100)"},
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

			sorted := sortVulnsByPriority(vs)
			if len(sorted) > limit {
				sorted = sorted[:limit]
			}
			const maxListVulnsOutputBytes = 15872
			out := make([]compactListVulnItem, 0, len(sorted))
			used := 2 // "[]"
			for _, v := range sorted {
				summary := v.Summary
				if len(summary) > maxListVulnsSummaryBytes {
					summary = truncateUTF8(summary, maxListVulnsSummaryBytes) + "..."
				}
				item := compactListVulnItem{
					ID:             v.ID,
					CVE:            v.CVE,
					KEV:            v.KEV,
					CVSS:           v.CVSS,
					Pkg:            v.Pkg,
					Version:        v.Version,
					Ecosystem:      v.Ecosystem,
					Service:        v.Service,
					Exposed:        v.Exposed,
					PatchAvailable: v.PatchAvailable,
					PatchVersion:   v.PatchVersion,
					Summary:        summary,
					Status:         v.Status,
				}
				raw, err := json.Marshal(item)
				if err != nil {
					continue
				}
				sep := 0
				if len(out) > 0 {
					sep = 1
				}
				if len(out) > 0 && used+sep+len(raw) > maxListVulnsOutputBytes {
					break
				}
				out = append(out, item)
				used += sep + len(raw)
			}
			b, err := json.Marshal(out)
			if err != nil {
				return "", err
			}
			return string(b), nil
		},
	})

	// 12. check_package_patch
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:           "check_package_patch",
			Description:    "Check apt-cache/apk policy for an available upgrade version of a package.",
			Mode:           core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{"type":"object","properties":{"package":{"type":"string"}},"required":["package"]}`),
		},
		fn: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Package string `json:"package"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			return collector.CheckPackagePatch(ctx, p.Package)
		},
	})

	// 13. read_config_snippet (bounded & redacted; refuses /etc/shadow & private keys)
	r.Register(&funcTool{
		spec: core.ToolSpec{
			Name:        "read_config_snippet",
			Description: "Read a bounded snippet (max 120 lines) from an allowed config path under /etc/nginx, /etc/caddy, /etc/systemd/system, or /etc/ssh (automatically redacted).",
			Mode:        core.ToolModeReadOnly,
			ParametersJSON: json.RawMessage(`{
				"type":"object",
				"properties":{
					"path":{"type":"string"},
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
	return readTailLinesFromFile(f, n)
}

func readTailLinesInRoot(rootDir, relPath string, n int) (string, error) {
	f, err := openRegularNoFollowInRoot(rootDir, relPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return readTailLinesFromFile(f, n)
}

func readTailLinesFromFile(f *os.File, n int) (string, error) {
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
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n"), nil
}

type configSnippetRoots struct {
	exactFiles []string
	prefixes   []string
}

var defaultConfigSnippetRoots = configSnippetRoots{
	exactFiles: []string{"/etc/ssh/sshd_config"},
	prefixes:   []string{"/etc/ssh/sshd_config.d/", "/etc/nginx/", "/etc/caddy/", "/etc/systemd/system/"},
}

func matchAllowedConfigRoot(path string, roots configSnippetRoots) (rootDir, relPath string, ok bool) {
	lower := strings.ToLower(path)
	for _, denied := range []string{"shadow", "_key", ".key", ".pem", "id_rsa", "id_ed25519", "htpasswd"} {
		if strings.Contains(lower, denied) {
			return "", "", false
		}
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

func readConfigSnippetInRoots(rawPath string, maxLines int, roots configSnippetRoots) (string, error) {
	clean := filepath.Clean(rawPath)
	if _, _, ok := matchAllowedConfigRoot(clean, roots); !ok {
		return "", fmt.Errorf("read_config_snippet denied for path %q", clean)
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("read_config_snippet cannot resolve %q: %w", clean, err)
	}
	resolved = filepath.Clean(resolved)
	rootDir, relPath, ok := matchAllowedConfigRoot(resolved, roots)
	if !ok {
		return "", fmt.Errorf("read_config_snippet denied for resolved path %q", resolved)
	}
	return readConfigSnippetFromRoot(rootDir, relPath, maxLines)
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
	return b.String(), nil
}
