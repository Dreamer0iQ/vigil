package collector

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

const (
	tcpStateEstablished = "01"
	tcpStateSynRecv     = "03"
	tcpStateListen      = "0A"
)

// TCPConn represents a parsed row from /proc/net/tcp or /proc/net/tcp6.
type TCPConn struct {
	Proto      string `json:"proto"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  int    `json:"local_port"`
	RemoteAddr string `json:"remote_addr"`
	RemotePort int    `json:"remote_port"`
	State      string `json:"state"`
	Inode      string `json:"inode"`
	PID        int    `json:"pid"`
}

// ExposureCollector monitors listening ports, firewall state, post-deploy misconfigs,
// self-red-team HTTP exposure, open proxies / loopback-SSRF, and proxy fan-out.
type ExposureCollector struct {
	mu               sync.RWMutex
	nodeID           string
	interval         time.Duration
	procRoot         string
	nginxDirs        []string
	systemdDirs      []string
	fanOutThreshold  int
	enableActiveScan bool
	latestPorts      []core.PortExposure
}

var _ core.Collector = (*ExposureCollector)(nil)

// NewExposureCollector initializes an ExposureCollector.
func NewExposureCollector(nodeID string, interval time.Duration) *ExposureCollector {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &ExposureCollector{
		nodeID:           nodeID,
		interval:         interval,
		procRoot:         "/proc",
		nginxDirs:        []string{"/etc/nginx", "/etc/caddy"},
		systemdDirs:      []string{"/etc/systemd/system"},
		fanOutThreshold:  20,
		enableActiveScan: true,
	}
}

// SetActiveScan enables or disables bounded loopback self-red-team & proxy probes.
func (c *ExposureCollector) SetActiveScan(enabled bool) {
	c.mu.Lock()
	c.enableActiveScan = enabled
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *ExposureCollector) Name() string { return "exposure" }

// Interval returns the polling interval.
func (c *ExposureCollector) Interval() time.Duration { return c.interval }

// LatestPorts returns the most recent listening port inventory.
func (c *ExposureCollector) LatestPorts() []core.PortExposure {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]core.PortExposure, len(c.latestPorts))
	copy(out, c.latestPorts)
	return out
}

// Collect inspects listening sockets, maps PIDs/binaries, checks proxy fan-out,
// runs bounded self-red-team & open-proxy probes, and audits post-deploy configs.
func (c *ExposureCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	c.mu.RLock()
	procRoot := c.procRoot
	nginxDirs := append([]string(nil), c.nginxDirs...)
	systemdDirs := append([]string(nil), c.systemdDirs...)
	threshold := c.fanOutThreshold
	activeScan := c.enableActiveScan
	c.mu.RUnlock()

	inodeToPID := BuildInodePIDMap(procRoot)
	var allConns []TCPConn
	for _, spec := range []struct{ file, proto string }{
		{"net/tcp", "tcp"},
		{"net/tcp6", "tcp6"},
	} {
		conns, err := ParseProcNetTCP(filepath.Join(procRoot, spec.file), spec.proto)
		if err != nil {
			continue
		}
		for i := range conns {
			conns[i].PID = inodeToPID[conns[i].Inode]
		}
		allConns = append(allConns, conns...)
	}

	fanOut := DetectProxyFanOut(allConns, threshold)
	var ports []core.PortExposure
	var signals []core.Signal
	seenListen := make(map[string]struct{})
	now := time.Now().UTC()

	for _, conn := range allConns {
		if conn.State != tcpStateListen {
			continue
		}
		key := fmt.Sprintf("%s:%s:%d", conn.Proto, conn.LocalAddr, conn.LocalPort)
		if _, ok := seenListen[key]; ok {
			continue
		}
		seenListen[key] = struct{}{}

		pe := core.PortExposure{
			Proto:     conn.Proto,
			LocalAddr: conn.LocalAddr,
			Port:      conn.LocalPort,
			Public:    isPublicBind(conn.LocalAddr),
			PID:       conn.PID,
		}
		if conn.PID > 0 {
			pe.ProcessName, pe.CWD, pe.User, pe.BinaryAgeDays = inspectPIDBasic(procRoot, conn.PID)
			if fo := fanOut[conn.PID]; fo > 0 {
				pe.ProxyFanOut = fo
				if fo >= threshold {
					pe.IsProxy = true
					pe.Warnings = append(pe.Warnings, fmt.Sprintf("proxy fan-out: %d distinct outbound external IPs", fo))
				}
			}
		}

		// Bounded read-only active probes on loopback/listening port.
		if activeScan && pe.Port > 0 && pe.Port != 22 {
			targetHost := "127.0.0.1"
			if conn.Proto == "tcp6" && !pe.Public {
				targetHost = "::1"
			}
			// Only probe non-high ephemeral or public/known ports quickly within context.
			if pe.Public || isInterestingLocalPort(pe.Port) {
				openProxy, ssrf, detail := CheckOpenProxy(ctx, targetHost, pe.Port)
				if openProxy {
					pe.OpenProxy = true
					pe.IsProxy = true
					pe.Warnings = append(pe.Warnings, "open proxy: "+detail)
				}
				if ssrf {
					pe.LoopbackSSRF = true
					pe.Warnings = append(pe.Warnings, "loopback SSRF via proxy: "+detail)
				}
				if pe.Port == 6379 {
					if probeRedisUnauth(ctx, targetHost, pe.Port) {
						pe.Warnings = append(pe.Warnings, "unauthenticated Redis PING succeeded")
					}
				}
				if pe.Port == 2375 || pe.Port == 2376 {
					if probeDockerUnauth(ctx, targetHost, pe.Port) {
						pe.Warnings = append(pe.Warnings, "unauthenticated Docker API /version exposed")
					}
				}
			}
		}

		if pe.OpenProxy || pe.LoopbackSSRF {
			sev := core.SeverityHigh
			if pe.LoopbackSSRF || pe.Public {
				sev = core.SeverityCritical
			}
			signals = append(signals, core.Signal{
				Source:         "exposure",
				NodeID:         c.nodeID,
				Fingerprint:    fmt.Sprintf("open_proxy:%s:%d", c.nodeID, pe.Port),
				Title:          fmt.Sprintf("Open proxy / SSRF risk on port %d (%s)", pe.Port, pe.ProcessName),
				Severity:       sev,
				ForceImmediate: pe.LoopbackSSRF && pe.Public,
				RawData: map[string]any{
					"port":          pe.Port,
					"local_addr":    pe.LocalAddr,
					"pid":           pe.PID,
					"process":       pe.ProcessName,
					"open_proxy":    pe.OpenProxy,
					"loopback_ssrf": pe.LoopbackSSRF,
					"warnings":      pe.Warnings,
				},
				TS: now,
			})
		} else if pe.ProxyFanOut >= threshold {
			signals = append(signals, core.Signal{
				Source:      "exposure",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("proxy_fanout:%s:%d:%d", c.nodeID, pe.PID, pe.Port),
				Title:       fmt.Sprintf("Proxy fan-out detected: PID %d (%s) connected to %d external IPs", pe.PID, pe.ProcessName, pe.ProxyFanOut),
				Severity:    core.SeverityHigh,
				RawData: map[string]any{
					"pid":     pe.PID,
					"process": pe.ProcessName,
					"port":    pe.Port,
					"fan_out": pe.ProxyFanOut,
				},
				TS: now,
			})
		}

		ports = append(ports, pe)
	}

	// Post-deploy static audit (systemd + nginx/caddy).
	auditWarnings := AuditPostDeployDirs(systemdDirs, nginxDirs)
	for _, w := range auditWarnings {
		signals = append(signals, core.Signal{
			Source:      "exposure",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("post_deploy:%s:%s", c.nodeID, w.Rule+":"+w.File),
			Title:       "Post-deploy misconfig: " + w.Detail,
			Severity:    w.Severity,
			RawData: map[string]any{
				"rule":   w.Rule,
				"file":   w.File,
				"detail": w.Detail,
			},
			TS: now,
		})
	}

	c.mu.Lock()
	c.latestPorts = ports
	c.mu.Unlock()

	return signals, nil
}

// AuditFinding describes a post-deploy or isolation misconfiguration.
type AuditFinding struct {
	Rule     string        `json:"rule"`
	File     string        `json:"file"`
	Detail   string        `json:"detail"`
	Severity core.Severity `json:"severity"`
}

var (
	reNginxRoot      = regexp.MustCompile(`(?m)^\s*root\s+(?:/|/root)\s*;`)
	reNginxAutoindex = regexp.MustCompile(`(?mi)^\s*autoindex\s+on\s*;`)
	reNginxAlias     = regexp.MustCompile(`(?m)^\s*location\s+([^\s{]+)\s*\{[^}]*\balias\s+([^\s;]+)\s*;`)
	reCaddyRoot      = regexp.MustCompile(`(?m)^\s*root\s+\*\s+(?:/|/root)\s*$`)
)

// AuditPostDeployDirs scans systemd unit files and nginx/caddy configs for risky directives.
func AuditPostDeployDirs(systemdDirs, webDirs []string) []AuditFinding {
	var findings []AuditFinding
	for _, dir := range systemdDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(path)
			if err != nil || len(data) > 64*1024 {
				continue
			}
			findings = append(findings, AuditSystemdUnit(path, string(data))...)
		}
	}
	for _, dir := range webDirs {
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > 256*1024 {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			findings = append(findings, AuditWebConfig(path, string(data))...)
			return nil
		})
	}
	return findings
}

// AuditSystemdUnit flags User=root and WorkingDirectory=/ or /root.
func AuditSystemdUnit(path, content string) []AuditFinding {
	var out []AuditFinding
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.EqualFold(line, "User=root") {
			out = append(out, AuditFinding{
				Rule:     "systemd_user_root",
				File:     path,
				Detail:   "service runs as User=root in " + filepath.Base(path),
				Severity: core.SeverityWarn,
			})
		}
		if line == "WorkingDirectory=/" || line == "WorkingDirectory=/root" {
			out = append(out, AuditFinding{
				Rule:     "systemd_bad_workdir",
				File:     path,
				Detail:   fmt.Sprintf("service uses %s in %s", line, filepath.Base(path)),
				Severity: core.SeverityWarn,
			})
		}
	}
	return out
}

// AuditWebConfig flags nginx/caddy root /, root /root, autoindex on, and alias traversal bugs.
func AuditWebConfig(path, content string) []AuditFinding {
	var out []AuditFinding
	if reNginxRoot.MatchString(content) || reCaddyRoot.MatchString(content) {
		out = append(out, AuditFinding{
			Rule:     "web_root_filesystem",
			File:     path,
			Detail:   "web server exposes / or /root in " + filepath.Base(path),
			Severity: core.SeverityCritical,
		})
	}
	if reNginxAutoindex.MatchString(content) {
		out = append(out, AuditFinding{
			Rule:     "nginx_autoindex_on",
			File:     path,
			Detail:   "autoindex on enabled in " + filepath.Base(path),
			Severity: core.SeverityWarn,
		})
	}
	for _, m := range reNginxAlias.FindAllStringSubmatch(content, -1) {
		loc, alias := m[1], m[2]
		if !strings.HasSuffix(loc, "/") && strings.HasSuffix(alias, "/") {
			out = append(out, AuditFinding{
				Rule:     "nginx_alias_traversal",
				File:     path,
				Detail:   fmt.Sprintf("location %q lacks trailing slash with alias %q (off-by-slash traversal)", loc, alias),
				Severity: core.SeverityHigh,
			})
		}
	}
	return out
}

// CheckOpenProxy probes host:port for unauthenticated SOCKS5, SOCKS4, and HTTP CONNECT proxying,
// and checks whether HTTP CONNECT allows loopback-SSRF dialing.
func CheckOpenProxy(ctx context.Context, host string, port int) (openProxy bool, loopbackSSRF bool, detail string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// 1. SOCKS5 no-auth handshake: \x05\x01\x00 -> \x05\x00
	if ok := probeSOCKS5(ctx, addr); ok {
		return true, false, "SOCKS5 no-auth accepted"
	}
	// 2. SOCKS4 probe
	if ok := probeSOCKS4(ctx, addr); ok {
		return true, false, "SOCKS4 proxy accepted"
	}
	// 3. HTTP CONNECT probe against a dummy loopback target (tests open HTTP proxy + loopback-SSRF).
	httpOpen, ssrf, msg := probeHTTPConnect(ctx, addr)
	if httpOpen || ssrf {
		return httpOpen, ssrf, msg
	}
	return false, false, ""
}

func probeSOCKS5(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false
	}
	return buf[0] == 0x05 && buf[1] == 0x00
}

func probeSOCKS4(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	// CONNECT 127.0.0.1:80, empty userid
	req := []byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0x00}
	if _, err := conn.Write(req); err != nil {
		return false
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false
	}
	return buf[0] == 0x00 && buf[1] == 0x5A
}

func probeHTTPConnect(ctx context.Context, addr string) (openProxy bool, loopbackSSRF bool, detail string) {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, false, ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	req := "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return false, false, ""
	}
	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return false, false, ""
	}
	statusLine = strings.TrimSpace(statusLine)
	if strings.HasPrefix(statusLine, "HTTP/1.") && (strings.Contains(statusLine, " 200 ") || strings.HasSuffix(statusLine, " 200")) {
		return true, true, "HTTP CONNECT allowed loopback target (" + statusLine + ")"
	}
	// 502/503/504 from an HTTP proxy means it accepted CONNECT and attempted to dial loopback.
	if strings.HasPrefix(statusLine, "HTTP/1.") && (strings.Contains(statusLine, " 502 ") || strings.Contains(statusLine, " 504 ")) {
		return true, true, "HTTP CONNECT attempted loopback dial (" + statusLine + ")"
	}
	return false, false, ""
}

// ProbeHTTPExposure executes bounded read-only HTTP checks for exposed secrets/debug endpoints and CORS reflection.
func ProbeHTTPExposure(ctx context.Context, host string, port int) []string {
	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(port))
	paths := []string{"/.env", "/.git/config", "/swagger.json", "/docs", "/metrics", "/debug/pprof"}
	var findings []string

	for _, p := range paths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			break // service not HTTP
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && len(body) > 0 {
			content := string(body)
			switch p {
			case "/.env":
				if strings.Contains(content, "=") && !strings.Contains(strings.ToLower(content), "<html") {
					findings = append(findings, "exposed /.env (HTTP 200)")
				}
			case "/.git/config":
				if strings.Contains(content, "[core]") {
					findings = append(findings, "exposed /.git/config (HTTP 200)")
				}
			case "/metrics":
				if strings.Contains(content, "# HELP") || strings.Contains(content, "# TYPE") {
					findings = append(findings, "exposed Prometheus /metrics (HTTP 200)")
				}
			case "/debug/pprof":
				if strings.Contains(content, "goroutine") || strings.Contains(content, "pprof") {
					findings = append(findings, "exposed /debug/pprof (HTTP 200)")
				}
			case "/swagger.json":
				if strings.Contains(content, "openapi") || strings.Contains(content, "swagger") {
					findings = append(findings, "exposed /swagger.json (HTTP 200)")
				}
			case "/docs":
				if strings.Contains(strings.ToLower(content), "swagger") || strings.Contains(strings.ToLower(content), "redoc") {
					findings = append(findings, "exposed API /docs (HTTP 200)")
				}
			}
		}
	}

	// CORS reflection check
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err == nil {
		const evilOrigin = "https://vigil-cors-check.invalid"
		req.Header.Set("Origin", evilOrigin)
		if resp, err := client.Do(req); err == nil {
			acao := resp.Header.Get("Access-Control-Allow-Origin")
			acac := resp.Header.Get("Access-Control-Allow-Credentials")
			_ = resp.Body.Close()
			if acao == evilOrigin && strings.EqualFold(acac, "true") {
				findings = append(findings, "reflected CORS Origin with Allow-Credentials: true")
			}
		}
	}
	return findings
}

func probeRedisUnauth(ctx context.Context, host string, port int) bool {
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false
	}
	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	return strings.HasPrefix(string(buf[:n]), "+PONG")
}

func probeDockerUnauth(ctx context.Context, host string, port int) bool {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, strconv.Itoa(port))+"/version", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode == http.StatusOK && strings.Contains(string(body), "ApiVersion")
}

// DetectProxyFanOut counts distinct outbound external IPs per PID for ESTABLISHED sockets.
func DetectProxyFanOut(conns []TCPConn, threshold int) map[int]int {
	byPID := make(map[int]map[string]struct{})
	for _, c := range conns {
		if c.PID <= 0 || c.State != tcpStateEstablished {
			continue
		}
		if !isPublicBind(c.RemoteAddr) {
			continue
		}
		if byPID[c.PID] == nil {
			byPID[c.PID] = make(map[string]struct{})
		}
		byPID[c.PID][c.RemoteAddr] = struct{}{}
	}
	out := make(map[int]int)
	for pid, ips := range byPID {
		if threshold <= 0 || len(ips) >= threshold {
			out[pid] = len(ips)
		}
	}
	return out
}

// ParseProcNetTCP parses /proc/net/tcp or /proc/net/tcp6 rows.
func ParseProcNetTCP(path, proto string) ([]TCPConn, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []TCPConn
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		la, lp := parseHexAddrPort(fields[1])
		ra, rp := parseHexAddrPort(fields[2])
		out = append(out, TCPConn{
			Proto:      proto,
			LocalAddr:  la,
			LocalPort:  lp,
			RemoteAddr: ra,
			RemotePort: rp,
			State:      strings.ToUpper(fields[3]),
			Inode:      fields[9],
		})
	}
	return out, nil
}

func parseHexAddrPort(s string) (string, int) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0
	}
	portVal, _ := strconv.ParseInt(portHex, 16, 32)
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return ipHex, int(portVal)
	}
	if len(raw) == 4 {
		// Linux /proc/net/tcp stores IPv4 in little-endian.
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		return ip.String(), int(portVal)
	}
	if len(raw) == 16 {
		// IPv6 stored as four 32-bit little-endian words.
		out := make(net.IP, 16)
		for i := 0; i < 16; i += 4 {
			out[i] = raw[i+3]
			out[i+1] = raw[i+2]
			out[i+2] = raw[i+1]
			out[i+3] = raw[i]
		}
		return out.String(), int(portVal)
	}
	return ipHex, int(portVal)
}

// BuildInodePIDMap scans /proc/<pid>/fd to associate socket inodes with owning PIDs.
func BuildInodePIDMap(procRoot string) map[string]int {
	res := make(map[string]int)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return res
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procRoot, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := target[8 : len(target)-1]
				res[inode] = pid
			}
		}
	}
	return res
}

func inspectPIDBasic(procRoot string, pid int) (name, cwd, uid string, ageDays float64) {
	pDir := filepath.Join(procRoot, strconv.Itoa(pid))
	name, _, uid = parseProcStatusBasic(filepath.Join(pDir, "status"))
	if c, err := os.Readlink(filepath.Join(pDir, "cwd")); err == nil {
		cwd = c
	}
	if exe, err := os.Readlink(filepath.Join(pDir, "exe")); err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		if fi, err := os.Stat(exe); err == nil {
			ageDays = round2(time.Since(fi.ModTime()).Hours() / 24.0)
		}
	}
	return name, cwd, uid, ageDays
}

// GetFirewallStatus reads ufw, nft, or iptables state gracefully.
func GetFirewallStatus(ctx context.Context) string {
	var sections []string
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, err := exec.CommandContext(ctx, "ufw", "status", "verbose").CombinedOutput(); err == nil {
			sections = append(sections, "=== ufw ===\n"+strings.TrimSpace(string(out)))
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if out, err := exec.CommandContext(ctx, "nft", "list", "ruleset").CombinedOutput(); err == nil {
			sections = append(sections, "=== nftables ===\n"+strings.TrimSpace(string(out)))
		}
	}
	if len(sections) == 0 {
		if _, err := exec.LookPath("iptables"); err == nil {
			if out, err := exec.CommandContext(ctx, "iptables", "-S").CombinedOutput(); err == nil {
				sections = append(sections, "=== iptables ===\n"+strings.TrimSpace(string(out)))
			}
		}
	}
	if len(sections) == 0 {
		return "no firewall tool (ufw/nft/iptables) available or insufficient permissions"
	}
	return strings.Join(sections, "\n\n")
}

func isPublicBind(addrStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(addrStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return true
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return false
	}
	return true
}

func isInterestingLocalPort(port int) bool {
	switch port {
	case 80, 443, 1080, 2375, 2376, 3000, 3128, 5000, 6379, 8000, 8080, 8081, 8443, 8888, 9000, 9090:
		return true
	}
	return false
}
