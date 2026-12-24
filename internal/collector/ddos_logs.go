package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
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
	defaultSlidingWindow     = 5 * time.Minute
	defaultHTTPFailThreshold = 30
	maxTrackedWindowIPs      = 4096
	maxWindowEventsPerIP     = 512
	maxJournalSeenLines      = 4096
)

type timedSeqID struct {
	ts time.Time
	id int
}

type timedBytes struct {
	ts    time.Time
	bytes int64
}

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
// and web access-log enumeration/traversal/exfiltration/auth-brute spikes across a 5-minute sliding window,
// with automatic journald fallback when flat auth log files are absent.
type DDOSLogsCollector struct {
	mu                sync.Mutex
	nodeID            string
	interval          time.Duration
	guard             core.PolicyGuard
	procRoot          string
	authLogPaths      []string
	accessLogPaths    []string
	synRecvThreshold  int
	sshFailThreshold  int
	httpFailThreshold int
	slidingWindow     time.Duration
	onOwnerNewIP      func(ev OwnerLoginEvent)
	fileOffsets       map[string]int64

	sshFailWindow              map[string][]time.Time
	httpFailWindow             map[string][]time.Time
	httpTraversalWindow        map[string][]time.Time
	httpTraversalSuccessWindow map[string][]time.Time
	httpSeqWindow              map[string][]timedSeqID
	httpBytesWindow            map[string][]timedBytes
	journalCmdFn               func(ctx context.Context) ([]byte, error)
	journalLastTS              time.Time
	journalSeenLines           map[string]time.Time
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
		nodeID:                     nodeID,
		interval:                   interval,
		guard:                      guard,
		procRoot:                   "/proc",
		authLogPaths:               authLogs,
		accessLogPaths:             accessLogs,
		synRecvThreshold:           50,
		sshFailThreshold:           10,
		httpFailThreshold:          defaultHTTPFailThreshold,
		slidingWindow:              defaultSlidingWindow,
		fileOffsets:                make(map[string]int64),
		sshFailWindow:              make(map[string][]time.Time),
		httpFailWindow:             make(map[string][]time.Time),
		httpTraversalWindow:        make(map[string][]time.Time),
		httpTraversalSuccessWindow: make(map[string][]time.Time),
		httpSeqWindow:              make(map[string][]timedSeqID),
		httpBytesWindow:            make(map[string][]timedBytes),
		journalCmdFn:               defaultJournaldSSHCommand,
		journalSeenLines:           make(map[string]time.Time),
	}
}

// SetOwnerNewIPCallback registers a callback fired when a new IP authenticates with the owner's SSH key.
func (c *DDOSLogsCollector) SetOwnerNewIPCallback(fn func(ev OwnerLoginEvent)) {
	c.mu.Lock()
	c.onOwnerNewIP = fn
	c.mu.Unlock()
}

// SetJournaldCommand overrides the journalctl invocation (for unit tests).
func (c *DDOSLogsCollector) SetJournaldCommand(fn func(ctx context.Context) ([]byte, error)) {
	c.mu.Lock()
	c.journalCmdFn = fn
	c.mu.Unlock()
}

// SetSlidingWindow configures the sliding window duration for SSH/HTTP brute-force and abuse tracking.
func (c *DDOSLogsCollector) SetSlidingWindow(d time.Duration) {
	c.mu.Lock()
	if d <= 0 {
		d = defaultSlidingWindow
	}
	c.slidingWindow = d
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *DDOSLogsCollector) Name() string { return "ddos_logs" }

// Interval returns the polling interval.
func (c *DDOSLogsCollector) Interval() time.Duration { return c.interval }

// Collect inspects /proc/net/tcp* SYN_RECV counts, auth logs (or journald fallback), and access logs.
func (c *DDOSLogsCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	now := time.Now().UTC()
	var signals []core.Signal

	// 1. SYN_RECV surge detection
	if sig := c.checkSYNFlood(now); sig != nil {
		signals = append(signals, *sig)
	}

	// 2. Auth logs: SSH brute-force + Owner SSH key detection (with journald fallback on systemd-only hosts)
	authFileExists := false
	for _, p := range c.authLogPaths {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		authFileExists = true
		lines := c.readNewLines(p, 256*1024)
		if len(lines) == 0 {
			continue
		}
		c.processSSHLines(lines, now, &signals)
	}
	if !authFileExists {
		if jlines := c.readJournaldSSHLines(ctx, now); len(jlines) > 0 {
			c.processSSHLines(jlines, now, &signals)
		}
	}

	// 3. Access logs: enumeration, path traversal, HTTP auth brute-force, high bytes_sent
	for _, p := range c.accessLogPaths {
		lines := c.readNewLines(p, 512*1024)
		if len(lines) == 0 {
			continue
		}
		signals = append(signals, c.AnalyzeAccessLogLines(lines, now)...)
	}

	return signals, nil
}

func (c *DDOSLogsCollector) processSSHLines(lines []string, now time.Time, signals *[]core.Signal) {
	brute, ownerLogins := c.AnalyzeSSHLogLines(lines, now)
	*signals = append(*signals, brute...)
	c.mu.Lock()
	cb := c.onOwnerNewIP
	c.mu.Unlock()
	for _, ev := range ownerLogins {
		if ev.IsNewIP && cb != nil {
			cb(ev)
		}
	}
}

func defaultJournaldSSHCommand(ctx context.Context) ([]byte, error) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, "journalctl", "-u", "ssh", "-u", "sshd", "--since", "-2m", "--no-pager", "-o", "short-iso").Output()
}

var journaldTimestampLayouts = []string{
	"2006-01-02T15:04:05-0700",
	time.RFC3339,
	"2006-01-02T15:04:05.999999-0700",
	time.RFC3339Nano,
}

func parseJournaldTimestamp(line string) (time.Time, bool) {
	idx := strings.IndexAny(line, " \t")
	if idx <= 0 {
		return time.Time{}, false
	}
	tok := line[:idx]
	for _, layout := range journaldTimestampLayouts {
		if ts, err := time.Parse(layout, tok); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// ParseJournaldSSHLines parses `journalctl -o short-iso` output and deduplicates lines
// across overlapping `--since "-2m"` polls using a monotonic timestamp cursor and bounded line cache.
func (c *DDOSLogsCollector) ParseJournaldSSHLines(raw []byte, now time.Time) []string {
	if len(raw) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.journalSeenLines == nil {
		c.journalSeenLines = make(map[string]time.Time)
	}
	window := c.slidingWindow
	if window <= 0 {
		window = defaultSlidingWindow
	}
	expireBefore := now.Add(-window)
	if len(c.journalSeenLines) > maxJournalSeenLines/2 {
		for k, seenAt := range c.journalSeenLines {
			if seenAt.Before(expireBefore) {
				delete(c.journalSeenLines, k)
			}
		}
	}

	var fresh []string
	maxTS := c.journalLastTS
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 16*1024), 128*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "-- ") {
			continue
		}
		ts, hasTS := parseJournaldTimestamp(line)
		if hasTS && !c.journalLastTS.IsZero() && ts.Before(c.journalLastTS) {
			continue
		}
		if _, dup := c.journalSeenLines[line]; dup {
			continue
		}
		if len(c.journalSeenLines) >= maxJournalSeenLines {
			for k, seenAt := range c.journalSeenLines {
				if seenAt.Before(expireBefore) {
					delete(c.journalSeenLines, k)
				}
			}
			for len(c.journalSeenLines) >= maxJournalSeenLines {
				for k := range c.journalSeenLines {
					delete(c.journalSeenLines, k)
					break
				}
			}
		}
		c.journalSeenLines[line] = now
		if hasTS && ts.After(maxTS) {
			maxTS = ts
		}
		fresh = append(fresh, line)
	}
	if maxTS.After(c.journalLastTS) {
		c.journalLastTS = maxTS
	}
	return fresh
}

func (c *DDOSLogsCollector) readJournaldSSHLines(ctx context.Context, now time.Time) []string {
	c.mu.Lock()
	fn := c.journalCmdFn
	c.mu.Unlock()
	if fn == nil {
		return nil
	}
	out, err := fn(ctx)
	if err != nil || len(out) == 0 {
		return nil
	}
	return c.ParseJournaldSSHLines(out, now)
}

func pruneTimestamps(ts []time.Time, cutoff time.Time) []time.Time {
	keep := 0
	for keep < len(ts) && ts[keep].Before(cutoff) {
		keep++
	}
	if keep == 0 {
		return ts
	}
	if keep >= len(ts) {
		return ts[:0]
	}
	copy(ts, ts[keep:])
	return ts[:len(ts)-keep]
}

func recordWindowTimestamp(m map[string][]time.Time, ip string, now, cutoff time.Time) int {
	if _, exists := m[ip]; !exists && len(m) >= maxTrackedWindowIPs {
		for k, v := range m {
			pruned := pruneTimestamps(v, cutoff)
			if len(pruned) == 0 {
				delete(m, k)
			} else {
				m[k] = pruned
			}
		}
		for len(m) >= maxTrackedWindowIPs {
			for k := range m {
				delete(m, k)
				break
			}
		}
	}
	list := pruneTimestamps(m[ip], cutoff)
	list = append(list, now)
	if len(list) > maxWindowEventsPerIP {
		list = list[len(list)-maxWindowEventsPerIP:]
	}
	m[ip] = list
	return len(list)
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

// AnalyzeSSHLogLines counts SSH failures per IP across a bounded 5-minute sliding window
// (ignoring owner IPs) and extracts owner key logins.
func (c *DDOSLogsCollector) AnalyzeSSHLogLines(lines []string, now time.Time) ([]core.Signal, []OwnerLoginEvent) {
	var failedIPs []string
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
			failedIPs = append(failedIPs, ip)
		}
	}

	c.mu.Lock()
	threshold := c.sshFailThreshold
	window := c.slidingWindow
	if window <= 0 {
		window = defaultSlidingWindow
	}
	if c.sshFailWindow == nil {
		c.sshFailWindow = make(map[string][]time.Time)
	}
	cutoff := now.Add(-window)
	touched := make(map[string]int)
	for _, ip := range failedIPs {
		touched[ip] = recordWindowTimestamp(c.sshFailWindow, ip, now, cutoff)
	}
	c.mu.Unlock()

	var signals []core.Signal
	for ip, cnt := range touched {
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
			RawData: map[string]any{
				"ip":         ip,
				"failures":   cnt,
				"window_sec": int(window.Seconds()),
			},
			TS: now,
		})
	}
	return signals, ownerLogins
}

func extractRealClientIPFromHeaders(headers map[string][]string) string {
	if len(headers) == 0 {
		return ""
	}
	getHeader := func(name string) string {
		for k, vals := range headers {
			if strings.EqualFold(k, name) {
				for _, v := range vals {
					if s := strings.TrimSpace(v); s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	parseValidIP := func(raw string) string {
		raw = strings.Trim(strings.TrimSpace(raw), "[]")
		if raw == "" {
			return ""
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.Unmap().WithZone("").String()
		}
		return ""
	}
	for _, h := range []string{"CF-Connecting-IP", "True-Client-IP", "Fastly-Client-IP", "X-Real-IP"} {
		if ip := parseValidIP(getHeader(h)); ip != "" {
			return ip
		}
	}
	if xff := getHeader("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			if ip := parseValidIP(part); ip != "" && !policy.IsKnownCDNIP(ip) {
				return ip
			}
		}
	}
	return ""
}

func parseAccessLogLine(line string) (ip, uri, statusStr string, bytesSent int64, ok bool) {
	ip, _, uri, statusStr, bytesSent, ok = parseAccessLogLineWithRealIP(line)
	return ip, uri, statusStr, bytesSent, ok
}

func parseAccessLogLineWithRealIP(line string) (ip, realClientIP, uri, statusStr string, bytesSent int64, ok bool) {
	if m := reAccessLog.FindStringSubmatch(line); len(m) >= 5 {
		b, _ := strconv.ParseInt(m[4], 10, 64)
		return m[1], "", m[2], m[3], b, true
	}
	trimmed := strings.TrimSpace(line)
	if len(trimmed) > 2 && trimmed[0] == '{' {
		var entry struct {
			Request struct {
				ClientIP string              `json:"client_ip"`
				RemoteIP string              `json:"remote_ip"`
				URI      string              `json:"uri"`
				Headers  map[string][]string `json:"headers"`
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
				realIP := extractRealClientIPFromHeaders(entry.Request.Headers)
				return addr, realIP, entry.Request.URI, strconv.Itoa(entry.Status), entry.Size, true
			}
		}
	}
	return "", "", "", "", 0, false
}

// isPathTraversalURI reports whether uri contains directory traversal indicators,
// including standard, backslash, encoded, double-encoded, mixed-encoded, or trailing /.. forms.
func isPathTraversalURI(uri string) bool {
	u := strings.ToLower(strings.TrimSpace(uri))
	if u == "" {
		return false
	}
	if strings.Contains(u, "../") ||
		strings.Contains(u, `..\`) ||
		strings.Contains(u, "%2e%2e") ||
		strings.Contains(u, "%252e%252e") ||
		strings.Contains(u, ".%2e/") ||
		strings.Contains(u, "%2e./") ||
		strings.Contains(u, `.%2e\`) ||
		strings.Contains(u, `%2e.\`) ||
		strings.Contains(u, "..%5c") ||
		strings.Contains(u, ".%2e%5c") ||
		strings.Contains(u, "%2e.%5c") ||
		strings.Contains(u, "%5c..") {
		return true
	}
	pathPart := u
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	return pathPart == ".." || strings.HasSuffix(pathPart, "/..")
}

type trustedProxyChecker interface {
	IsTrustedProxyIP(ip string) bool
}

func (c *DDOSLogsCollector) isTrustedProxyOrCDN(ip string) bool {
	if policy.IsKnownCDNIP(ip) {
		return true
	}
	if tp, ok := c.guard.(trustedProxyChecker); ok && tp.IsTrustedProxyIP(ip) {
		return true
	}
	return false
}

// AnalyzeAccessLogLines detects sequential ID enumeration (path or query param),
// path traversal, HTTP 401/403 auth brute-force, Caddy JSON access logs,
// and high 200 OK bytes_sent across a bounded 5-minute sliding window.
func (c *DDOSLogsCollector) AnalyzeAccessLogLines(lines []string, now time.Time) []core.Signal {
	var traversalHitIPs []string
	var traversalSuccessIPs []string
	batchBytes200ByIP := make(map[string]int64)
	batchSeqIDsByIP := make(map[string][]int)
	var httpFailIPs []string
	cdnMisconfigHits := make(map[string]int)

	for _, line := range lines {
		ip, realClientIP, uri, statusStr, bytesSent, ok := parseAccessLogLineWithRealIP(line)
		if !ok {
			continue
		}
		isTraversal := isPathTraversalURI(uri)
		isHTTPFail := statusStr == "401" || statusStr == "403"

		if c.isTrustedProxyOrCDN(ip) {
			if realClientIP != "" && !c.isTrustedProxyOrCDN(realClientIP) {
				ip = realClientIP
			} else {
				// Never attribute attacks to a CDN/trusted-proxy edge IP; record a
				// real-IP misconfiguration hint when suspicious traffic arrives via it.
				if isTraversal || isHTTPFail {
					cdnMisconfigHits[ip]++
				}
				continue
			}
		}

		if c.guard != nil && c.guard.IsOwnerIP(ip) {
			continue
		}
		if isTraversal {
			traversalHitIPs = append(traversalHitIPs, ip)
			if strings.HasPrefix(statusStr, "2") && statusStr != "204" && bytesSent > 0 {
				traversalSuccessIPs = append(traversalSuccessIPs, ip)
			}
		}
		if isHTTPFail {
			httpFailIPs = append(httpFailIPs, ip)
		}
		if statusStr == "200" {
			batchBytes200ByIP[ip] += bytesSent
			var idStr string
			if sm := reSeqIDPath.FindStringSubmatch(uri); len(sm) >= 2 {
				idStr = sm[1]
			} else if qm := reSeqIDQuery.FindStringSubmatch(uri); len(qm) >= 2 {
				idStr = qm[1]
			}
			if idStr != "" {
				if id, err := strconv.Atoi(idStr); err == nil {
					batchSeqIDsByIP[ip] = append(batchSeqIDsByIP[ip], id)
				}
			}
		}
	}

	c.mu.Lock()
	window := c.slidingWindow
	if window <= 0 {
		window = defaultSlidingWindow
	}
	httpFailThresh := c.httpFailThreshold
	if httpFailThresh <= 0 {
		httpFailThresh = defaultHTTPFailThreshold
	}
	if c.httpFailWindow == nil {
		c.httpFailWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalWindow == nil {
		c.httpTraversalWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalSuccessWindow == nil {
		c.httpTraversalSuccessWindow = make(map[string][]time.Time)
	}
	if c.httpSeqWindow == nil {
		c.httpSeqWindow = make(map[string][]timedSeqID)
	}
	if c.httpBytesWindow == nil {
		c.httpBytesWindow = make(map[string][]timedBytes)
	}
	cutoff := now.Add(-window)

	touchedTraversal := make(map[string]int)
	for _, ip := range traversalHitIPs {
		touchedTraversal[ip] = recordWindowTimestamp(c.httpTraversalWindow, ip, now, cutoff)
	}
	touchedTraversalSuccess := make(map[string]int)
	for _, ip := range traversalSuccessIPs {
		touchedTraversalSuccess[ip] = recordWindowTimestamp(c.httpTraversalSuccessWindow, ip, now, cutoff)
	}
	for ip := range touchedTraversal {
		if _, ok := touchedTraversalSuccess[ip]; !ok {
			pruned := pruneTimestamps(c.httpTraversalSuccessWindow[ip], cutoff)
			if len(pruned) == 0 {
				delete(c.httpTraversalSuccessWindow, ip)
			} else {
				c.httpTraversalSuccessWindow[ip] = pruned
				touchedTraversalSuccess[ip] = len(pruned)
			}
		}
	}

	touchedHTTPFails := make(map[string]int)
	for _, ip := range httpFailIPs {
		touchedHTTPFails[ip] = recordWindowTimestamp(c.httpFailWindow, ip, now, cutoff)
	}

	bytes200ByIP := make(map[string]int64, len(batchBytes200ByIP))
	for ip, deltaBytes := range batchBytes200ByIP {
		if _, exists := c.httpBytesWindow[ip]; !exists && len(c.httpBytesWindow) >= maxTrackedWindowIPs {
			for k := range c.httpBytesWindow {
				delete(c.httpBytesWindow, k)
				break
			}
		}
		list := c.httpBytesWindow[ip]
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep > 0 {
			list = append(list[:0], list[keep:]...)
		}
		if deltaBytes > 0 {
			list = append(list, timedBytes{ts: now, bytes: deltaBytes})
			if len(list) > maxWindowEventsPerIP {
				list = list[len(list)-maxWindowEventsPerIP:]
			}
		}
		c.httpBytesWindow[ip] = list
		var total int64
		for _, item := range list {
			total += item.bytes
		}
		bytes200ByIP[ip] = total
	}

	seqIDsByIP := make(map[string]map[int]struct{}, len(batchSeqIDsByIP))
	for ip, newIDs := range batchSeqIDsByIP {
		if _, exists := c.httpSeqWindow[ip]; !exists && len(c.httpSeqWindow) >= maxTrackedWindowIPs {
			for k := range c.httpSeqWindow {
				delete(c.httpSeqWindow, k)
				break
			}
		}
		list := c.httpSeqWindow[ip]
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep > 0 {
			list = append(list[:0], list[keep:]...)
		}
		for _, id := range newIDs {
			list = append(list, timedSeqID{ts: now, id: id})
		}
		if len(list) > maxWindowEventsPerIP {
			list = list[len(list)-maxWindowEventsPerIP:]
		}
		c.httpSeqWindow[ip] = list
		distinct := make(map[int]struct{}, len(list))
		for _, item := range list {
			distinct[item.id] = struct{}{}
		}
		seqIDsByIP[ip] = distinct
	}
	c.mu.Unlock()

	var signals []core.Signal
	for ip, cnt := range touchedTraversal {
		successHits := touchedTraversalSuccess[ip]
		sev := core.SeverityInfo
		switch {
		case successHits > 0:
			sev = core.SeverityHigh
		case cnt >= 50:
			sev = core.SeverityHigh
		case cnt >= 10:
			sev = core.SeverityWarn
		}
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("path_traversal:%s:%s", c.nodeID, ip),
			Title:          fmt.Sprintf("Path traversal attempts from %s (%d hits)", ip, cnt),
			Severity:       sev,
			ForceImmediate: successHits > 0,
			RawData: map[string]any{
				"ip":           ip,
				"hits":         cnt,
				"success_hits": successHits,
				"window_sec":   int(window.Seconds()),
			},
			TS: now,
		})
	}
	for ip, cnt := range touchedHTTPFails {
		if cnt < httpFailThresh {
			continue
		}
		sev := core.SeverityWarn
		if cnt >= httpFailThresh*3 {
			sev = core.SeverityHigh
		}
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("http_brute:%s:%s", c.nodeID, ip),
			Title:       fmt.Sprintf("HTTP auth brute-force from %s (%d 401/403 responses)", ip, cnt),
			Severity:    sev,
			RawData: map[string]any{
				"ip":         ip,
				"failures":   cnt,
				"window_sec": int(window.Seconds()),
			},
			TS: now,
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
		if totalBytes >= 100<<20 { // >= 100 MB within 5-minute sliding window
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("high_egress:%s:%s", c.nodeID, ip),
				Title:       fmt.Sprintf("High 200 OK egress to %s (%.1f MB)", ip, float64(totalBytes)/(1<<20)),
				Severity:    core.SeverityWarn,
				RawData:     map[string]any{"ip": ip, "bytes_200": totalBytes, "window_sec": int(window.Seconds())},
				TS:          now,
			})
		}
	}
	if len(cdnMisconfigHits) > 0 {
		topIP := ""
		topCnt := 0
		totalHits := 0
		for ip, cnt := range cdnMisconfigHits {
			totalHits += cnt
			if cnt > topCnt || (cnt == topCnt && ip < topIP) {
				topIP = ip
				topCnt = cnt
			}
		}
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("cdn_realip_misconfig:%s", c.nodeID),
			Title:       fmt.Sprintf("Web access logs attribute traffic to CDN/proxy edge IP %s (%d suspicious hits) — configure real-IP headers", topIP, totalHits),
			Severity:    core.SeverityInfo,
			RawData: map[string]any{
				"cdn_ip": topIP,
				"hits":   totalHits,
				"hint":   "configure nginx set_real_ip_from/real_ip_header (e.g. CF-Connecting-IP) or Caddy trusted_proxies",
			},
			TS: now,
		})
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
