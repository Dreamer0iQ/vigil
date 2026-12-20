package collector

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
)

// OwnerLoginEvent is produced when an SSH login matches a configured owner fingerprint.
type OwnerLoginEvent struct {
	IP      string    `json:"ip"`
	IsNewIP bool      `json:"is_new_ip"`
	Line    string    `json:"line"`
	TS      time.Time `json:"ts"`
}

// SSHLogProcessor is implemented by policy.Guard to auto-whitelist owner SSH key logins.
type SSHLogProcessor interface {
	ProcessSSHLogLine(line string) (ip string, matched bool, isNewIP bool)
}

// DDOSLogsCollector detects SYN_RECV surges, SSH brute-force attacks, owner SSH logins,
// and web access-log enumeration/traversal/exfiltration spikes.
type DDOSLogsCollector struct {
	mu               sync.Mutex
	nodeID           string
	interval         time.Duration
	guard            core.PolicyGuard
	procRoot         string
	authLogPaths     []string
	accessLogPaths   []string
	synRecvThreshold int
	sshFailThreshold int
	onOwnerNewIP     func(ev OwnerLoginEvent)
	fileOffsets      map[string]int64
}

var _ core.Collector = (*DDOSLogsCollector)(nil)

var (
	reSSHFailed  = regexp.MustCompile(`(?i)(?:Failed password|Invalid user|authentication failure).*(?:\bfrom\s+([0-9a-fA-F.:]+)(?:\s+port\s+\d+)?|\brhost=([0-9a-fA-F.:]+))`)
	reAccessLog  = regexp.MustCompile(`^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"[A-Z]+\s+([^\s"]+)\s+HTTP/[^"]+"\s+(\d{3})\s+(\d+)`)
	reSeqIDPath  = regexp.MustCompile(`/[a-zA-Z0-9_-]+/(\d+)(?:\b|/|\?)`)
	reSeqIDQuery = regexp.MustCompile(`(?i)[?&][a-zA-Z0-9_-]*id=(\d+)(?:\b|&|$)`)
)

// NewDDOSLogsCollector initializes a DDOSLogsCollector.
func NewDDOSLogsCollector(nodeID string, interval time.Duration, guard core.PolicyGuard, authLogs, accessLogs []string) *DDOSLogsCollector {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if len(authLogs) == 0 {
		authLogs = []string{"/var/log/auth.log", "/var/log/secure"}
	}
	if len(accessLogs) == 0 {
		accessLogs = []string{"/var/log/nginx/access.log", "/var/log/caddy/access.log"}
	}
	return &DDOSLogsCollector{
		nodeID:           nodeID,
		interval:         interval,
		guard:            guard,
		procRoot:         "/proc",
		authLogPaths:     authLogs,
		accessLogPaths:   accessLogs,
		synRecvThreshold: 50,
		sshFailThreshold: 10,
		fileOffsets:      make(map[string]int64),
	}
}

// SetOwnerNewIPCallback registers a callback fired when a new IP authenticates with the owner's SSH key.
func (c *DDOSLogsCollector) SetOwnerNewIPCallback(fn func(ev OwnerLoginEvent)) {
	c.mu.Lock()
	c.onOwnerNewIP = fn
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *DDOSLogsCollector) Name() string { return "ddos_logs" }

// Interval returns the polling interval.
func (c *DDOSLogsCollector) Interval() time.Duration { return c.interval }

// Collect inspects /proc/net/tcp* SYN_RECV counts, auth logs, and access logs.
func (c *DDOSLogsCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	_ = ctx
	now := time.Now().UTC()
	var signals []core.Signal

	// 1. SYN_RECV surge detection
	if sig := c.checkSYNFlood(now); sig != nil {
		signals = append(signals, *sig)
	}

	// 2. Auth logs: SSH brute-force + Owner SSH key detection
	for _, p := range c.authLogPaths {
		lines := c.readNewLines(p, 256*1024)
		if len(lines) == 0 {
			continue
		}
		brute, ownerLogins := c.AnalyzeSSHLogLines(lines, now)
		signals = append(signals, brute...)
		c.mu.Lock()
		cb := c.onOwnerNewIP
		c.mu.Unlock()
		for _, ev := range ownerLogins {
			if ev.IsNewIP && cb != nil {
				cb(ev)
			}
		}
	}

	// 3. Access logs: enumeration, path traversal, high bytes_sent
	for _, p := range c.accessLogPaths {
		lines := c.readNewLines(p, 512*1024)
		if len(lines) == 0 {
			continue
		}
		signals = append(signals, c.AnalyzeAccessLogLines(lines, now)...)
	}

	return signals, nil
}

func (c *DDOSLogsCollector) checkSYNFlood(now time.Time) *core.Signal {
	c.mu.Lock()
	procRoot := c.procRoot
	threshold := c.synRecvThreshold
	c.mu.Unlock()

	ipCounts := make(map[string]int)
	total := 0
	for _, f := range []struct{ path, proto string }{
		{filepath.Join(procRoot, "net/tcp"), "tcp"},
		{filepath.Join(procRoot, "net/tcp6"), "tcp6"},
	} {
		conns, err := ParseProcNetTCP(f.path, f.proto)
		if err != nil {
			continue
		}
		for _, conn := range conns {
			if conn.State == tcpStateSynRecv {
				total++
				ipCounts[conn.RemoteAddr]++
			}
		}
	}
	if total < threshold {
		return nil
	}

	type kv struct {
		IP    string `json:"ip"`
		Count int    `json:"count"`
	}
	var top []kv
	for ip, cnt := range ipCounts {
		top = append(top, kv{IP: ip, Count: cnt})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	if len(top) > 10 {
		top = top[:10]
	}

	sev := core.SeverityHigh
	if total >= threshold*4 {
		sev = core.SeverityCritical
	}
	return &core.Signal{
		Source:         "ddos_logs",
		NodeID:         c.nodeID,
		Fingerprint:    fmt.Sprintf("syn_flood:%s", c.nodeID),
		Title:          fmt.Sprintf("SYN_RECV surge detected (%d half-open sockets)", total),
		Severity:       sev,
		ForceImmediate: sev == core.SeverityCritical,
		RawData: map[string]any{
			"syn_recv_total": total,
			"top_sources":    top,
		},
		TS: now,
	}
}

// AnalyzeSSHLogLines counts SSH failures per IP (ignoring owner IPs) and extracts owner key logins.
func (c *DDOSLogsCollector) AnalyzeSSHLogLines(lines []string, now time.Time) ([]core.Signal, []OwnerLoginEvent) {
	failCounts := make(map[string]int)
	var ownerLogins []OwnerLoginEvent

	proc, hasProc := c.guard.(SSHLogProcessor)
	for _, line := range lines {
		if hasProc {
			if ip, matched, isNew := proc.ProcessSSHLogLine(line); matched {
				ownerLogins = append(ownerLogins, OwnerLoginEvent{
					IP:      ip,
					IsNewIP: isNew,
					Line:    line,
					TS:      now,
				})
				continue
			}
		}
		if m := reSSHFailed.FindStringSubmatch(line); len(m) >= 3 {
			ip := m[1]
			if ip == "" {
				ip = m[2]
			}
			if _, err := netip.ParseAddr(ip); err != nil {
				continue
			}
			if c.guard != nil && c.guard.IsOwnerIP(ip) {
				continue
			}
			failCounts[ip]++
		}
	}

	c.mu.Lock()
	threshold := c.sshFailThreshold
	c.mu.Unlock()

	var signals []core.Signal
	for ip, cnt := range failCounts {
		if cnt < threshold {
			continue
		}
		sev := core.SeverityWarn
		if cnt >= threshold*3 {
			sev = core.SeverityHigh
		}
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("ssh_brute:%s:%s", c.nodeID, ip),
			Title:       fmt.Sprintf("SSH brute-force from %s (%d failed attempts)", ip, cnt),
			Severity:    sev,
			RawData:     map[string]any{"ip": ip, "failures": cnt},
			TS:          now,
		})
	}
	return signals, ownerLogins
}

func parseAccessLogLine(line string) (ip, uri, statusStr string, bytesSent int64, ok bool) {
	if m := reAccessLog.FindStringSubmatch(line); len(m) >= 5 {
		b, _ := strconv.ParseInt(m[4], 10, 64)
		return m[1], m[2], m[3], b, true
	}
	trimmed := strings.TrimSpace(line)
	if len(trimmed) > 2 && trimmed[0] == '{' {
		var entry struct {
			Request struct {
				ClientIP string `json:"client_ip"`
				RemoteIP string `json:"remote_ip"`
				URI      string `json:"uri"`
			} `json:"request"`
			Status int   `json:"status"`
			Size   int64 `json:"size"`
		}
		if err := json.Unmarshal([]byte(trimmed), &entry); err == nil && entry.Request.URI != "" {
			addr := entry.Request.ClientIP
			if addr == "" {
				addr = entry.Request.RemoteIP
			}
			if addr != "" {
				return addr, entry.Request.URI, strconv.Itoa(entry.Status), entry.Size, true
			}
		}
	}
	return "", "", "", 0, false
}

// AnalyzeAccessLogLines detects sequential ID enumeration (path or query param),
// ../ / %2e%2e traversal, Caddy JSON access logs, and high 200 OK bytes_sent.
func (c *DDOSLogsCollector) AnalyzeAccessLogLines(lines []string, now time.Time) []core.Signal {
	traversalByIP := make(map[string]int)
	bytes200ByIP := make(map[string]int64)
	seqIDsByIP := make(map[string]map[int]struct{})

	for _, line := range lines {
		ip, uri, statusStr, bytesSent, ok := parseAccessLogLine(line)
		if !ok {
			continue
		}
		if c.guard != nil && c.guard.IsOwnerIP(ip) {
			continue
		}
		lowerURI := strings.ToLower(uri)
		if strings.Contains(lowerURI, "../") || strings.Contains(lowerURI, "%2e%2e") {
			traversalByIP[ip]++
		}
		if statusStr == "200" {
			bytes200ByIP[ip] += bytesSent
			var idStr string
			if sm := reSeqIDPath.FindStringSubmatch(uri); len(sm) >= 2 {
				idStr = sm[1]
			} else if qm := reSeqIDQuery.FindStringSubmatch(uri); len(qm) >= 2 {
				idStr = qm[1]
			}
			if idStr != "" {
				if id, err := strconv.Atoi(idStr); err == nil {
					if seqIDsByIP[ip] == nil {
						seqIDsByIP[ip] = make(map[int]struct{})
					}
					seqIDsByIP[ip][id] = struct{}{}
				}
			}
		}
	}

	var signals []core.Signal
	for ip, cnt := range traversalByIP {
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("path_traversal:%s:%s", c.nodeID, ip),
			Title:       fmt.Sprintf("Path traversal attempts from %s (%d hits)", ip, cnt),
			Severity:    core.SeverityHigh,
			RawData:     map[string]any{"ip": ip, "hits": cnt},
			TS:          now,
		})
	}
	for ip, ids := range seqIDsByIP {
		if len(ids) >= 15 && hasSequentialRun(ids, 8) {
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("id_enum:%s:%s", c.nodeID, ip),
				Title:       fmt.Sprintf("Sequential ID enumeration from %s (%d distinct IDs)", ip, len(ids)),
				Severity:    core.SeverityHigh,
				RawData:     map[string]any{"ip": ip, "distinct_ids": len(ids), "bytes_200": bytes200ByIP[ip]},
				TS:          now,
			})
		}
	}
	for ip, totalBytes := range bytes200ByIP {
		if totalBytes >= 100<<20 { // >= 100 MB in single polling window
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("high_egress:%s:%s", c.nodeID, ip),
				Title:       fmt.Sprintf("High 200 OK egress to %s (%.1f MB)", ip, float64(totalBytes)/(1<<20)),
				Severity:    core.SeverityWarn,
				RawData:     map[string]any{"ip": ip, "bytes_200": totalBytes},
				TS:          now,
			})
		}
	}
	return signals
}

func hasSequentialRun(ids map[int]struct{}, minRun int) bool {
	if len(ids) < minRun {
		return false
	}
	sorted := make([]int, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	sort.Ints(sorted)
	run := 1
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1]+1 {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

func (c *DDOSLogsCollector) readNewLines(path string, maxBytes int64) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	size := fi.Size()

	c.mu.Lock()
	offset, seen := c.fileOffsets[path]
	if !seen {
		// On first read, seek to EOF so historical logs from days ago are not replayed as a single window.
		c.fileOffsets[path] = size
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	if size < offset {
		offset = 0
	}
	if size == offset {
		return nil
	}
	if size-offset > maxBytes {
		offset = size - maxBytes
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil
	}

	var lines []string
	reader := bufio.NewReaderSize(io.LimitReader(f, maxBytes), 64*1024)
	for {
		line, isPrefix, err := reader.ReadLine()
		if isPrefix {
			// Drain and skip overlong lines (>64KB) rather than aborting the rest of the chunk.
			for isPrefix && err == nil {
				_, isPrefix, err = reader.ReadLine()
			}
			if err != nil {
				break
			}
			continue
		}
		if len(line) > 0 {
			lines = append(lines, string(line))
		}
		if err != nil {
			break
		}
	}

	c.mu.Lock()
	c.fileOffsets[path] = size
	c.mu.Unlock()
	return lines
}
