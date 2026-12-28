package collector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"vigil/internal/core"
)

const (
	defaultSlidingWindow       = 5 * time.Minute
	defaultHTTPFailThreshold   = 30
	defaultHTTPFloodWindow     = 10 * time.Second
	defaultHTTPFloodWindowSec  = 10
	defaultHTTPFloodIPHits     = 120
	defaultHTTPFloodGlobalHits = 500
	defaultHTTPFloodGlobalCrit = 1000
	defaultHTTPFloodGlobalIPs  = 5
	defaultHTTPFloodErrorPct   = 30
	maxHTTPFloodPathsPerIP     = 32
	maxConcreteSourcesPerKey   = 16
	maxReportedSourceIPs       = 8
	maxTrackedWindowIPs        = 4096
	maxWindowEventsPerIP       = 512
	maxJournalSeenLines        = 4096
	ddosMaxLineBytes           = 256 * 1024
	ddosMaxOversizedDrainBytes = 16 << 20
	ddosMaxJournalOutputBytes  = 4 << 20
	ddosMaxJournalLineBytes    = 512 * 1024
	ddosJournalTimeout         = 5 * time.Second
	ddosAuthStaleAfter         = 1 * time.Hour
	ddosIDPrefixSweepMin       = 15
)

type ddosFileCursor struct {
	dev    uint64
	ino    uint64
	offset int64
}

type timedSeqID struct {
	ts     time.Time
	id     int
	prefix string
}

type timedBytes struct {
	ts    time.Time
	bytes int64
}

type httpReqBucket struct {
	ts        time.Time
	hits      int
	status5xx int
	status499 int
	topPath   string
	topPathN  int
	sources   map[string]int
}

type httpGlobalReqBucket struct {
	ts        time.Time
	hits      int
	errHits   int
	uniqueIPs int
}

type ddosSourceBucket struct {
	ts     time.Time
	counts map[string]int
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

type ddosOwnerFPChecker interface {
	HasOwnerSSHFingerprints() bool
}

// DDOSLogsCollector detects SYN_RECV surges, SSH brute-force attacks, owner/non-owner SSH logins,
// L7 HTTP/API floods (10s window), and web access-log enumeration/traversal/exfiltration/auth-brute spikes
// across a 5-minute sliding window, with automatic journald fallback when flat auth log files are absent,
// empty, or stale.
type DDOSLogsCollector struct {
	mu                sync.Mutex
	tailMu            sync.Mutex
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
	fileCursors       map[string]ddosFileCursor
	sawOwnerFPMatch   bool

	sshFailWindow              map[string][]time.Time
	sshFailSources             map[string][]ddosSourceBucket
	httpFailWindow             map[string][]time.Time
	httpFailSources            map[string][]ddosSourceBucket
	httpTraversalWindow        map[string][]time.Time
	httpTraversalSuccessWindow map[string][]time.Time
	httpTraversalSources       map[string][]ddosSourceBucket
	httpSeqWindow              map[string][]timedSeqID
	httpSeqSources             map[string][]ddosSourceBucket
	httpBytesWindow            map[string][]timedBytes
	httpBytesSources           map[string][]ddosSourceBucket
	httpReqWindow              map[string][]httpReqBucket
	httpGlobalWindow           []httpGlobalReqBucket
	lastAccessPollAt           time.Time
	journalCmdFn               func(ctx context.Context) ([]byte, error)
	journalLastTS              time.Time
	journalSeenLines           map[string]time.Time
}

var _ core.Collector = (*DDOSLogsCollector)(nil)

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
		fileCursors:                make(map[string]ddosFileCursor),
		sshFailWindow:              make(map[string][]time.Time),
		sshFailSources:             make(map[string][]ddosSourceBucket),
		httpFailWindow:             make(map[string][]time.Time),
		httpFailSources:            make(map[string][]ddosSourceBucket),
		httpTraversalWindow:        make(map[string][]time.Time),
		httpTraversalSuccessWindow: make(map[string][]time.Time),
		httpTraversalSources:       make(map[string][]ddosSourceBucket),
		httpSeqWindow:              make(map[string][]timedSeqID),
		httpSeqSources:             make(map[string][]ddosSourceBucket),
		httpBytesWindow:            make(map[string][]timedBytes),
		httpBytesSources:           make(map[string][]ddosSourceBucket),
		httpReqWindow:              make(map[string][]httpReqBucket),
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

func (c *DDOSLogsCollector) ddosOversizedLineSignal(path string, count int, now time.Time) core.Signal {
	return core.Signal{
		Source:      "ddos_logs",
		NodeID:      c.nodeID,
		Fingerprint: fmt.Sprintf("log_oversized_line:%s:%s", c.nodeID, filepath.Base(path)),
		Title:       fmt.Sprintf("Oversized log lines skipped in %s (%d lines > %d KiB)", filepath.Base(path), count, ddosMaxLineBytes/1024),
		Severity:    core.SeverityWarn,
		RawData: map[string]any{
			"path":            path,
			"oversized_lines": count,
			"max_line_bytes":  ddosMaxLineBytes,
		},
		TS: now,
	}
}

// Collect inspects /proc/net/tcp* SYN_RECV counts, auth logs (or journald fallback), and access logs.
func (c *DDOSLogsCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	now := time.Now().UTC()
	var signals []core.Signal

	// 1. SYN_RECV surge detection
	if sig := c.checkSYNFlood(now); sig != nil {
		signals = append(signals, *sig)
	}

	// 2. Auth logs: SSH brute-force + Owner/non-owner SSH logins (with journald fallback when
	// flat auth logs are absent, empty, or stale with no writes in >1h).
	authFileActive := false
	for _, p := range c.authLogPaths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		stale := now.Sub(fi.ModTime()) > ddosAuthStaleAfter
		if fi.Size() > 0 && !stale {
			authFileActive = true
		}
		lines, oversized := c.ddosReadNewLines(p, 512*1024)
		if oversized > 0 {
			if !stale {
				authFileActive = true
			}
			signals = append(signals, c.ddosOversizedLineSignal(p, oversized, now))
		}
		if len(lines) == 0 {
			continue
		}
		if !stale {
			authFileActive = true
		}
		c.processSSHLines(lines, now, &signals)
	}
	if !authFileActive {
		if jlines := c.readJournaldSSHLines(ctx, now); len(jlines) > 0 {
			c.processSSHLines(jlines, now, &signals)
		}
	}

	// 3. Access logs: enumeration, path traversal, HTTP auth brute-force, high bytes_sent
	var accessSignals []core.Signal
	for _, p := range c.accessLogPaths {
		lines, oversized := c.ddosReadNewLines(p, 1024*1024)
		if oversized > 0 {
			accessSignals = append(accessSignals, c.ddosOversizedLineSignal(p, oversized, now))
		}
		if len(lines) == 0 {
			continue
		}
		accessSignals = append(accessSignals, c.AnalyzeAccessLogLines(lines, now)...)
	}
	c.mu.Lock()
	c.lastAccessPollAt = now
	c.mu.Unlock()
	signals = append(signals, accessSignals...)

	return signals, nil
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
			var oldestKey string
			var oldestTS time.Time
			first := true
			for k, v := range m {
				last := time.Time{}
				if len(v) > 0 {
					last = v[len(v)-1]
				}
				if first || last.Before(oldestTS) {
					oldestKey = k
					oldestTS = last
					first = false
				}
			}
			delete(m, oldestKey)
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

var (
	ddosCloudflarePrefixes = []netip.Prefix{
		// Cloudflare IPv4
		netip.MustParsePrefix("173.245.48.0/20"),
		netip.MustParsePrefix("103.21.244.0/22"),
		netip.MustParsePrefix("103.22.200.0/22"),
		netip.MustParsePrefix("103.31.4.0/22"),
		netip.MustParsePrefix("141.101.64.0/18"),
		netip.MustParsePrefix("108.162.192.0/18"),
		netip.MustParsePrefix("190.93.240.0/20"),
		netip.MustParsePrefix("188.114.96.0/20"),
		netip.MustParsePrefix("197.234.240.0/22"),
		netip.MustParsePrefix("198.41.128.0/17"),
		netip.MustParsePrefix("162.158.0.0/15"),
		netip.MustParsePrefix("104.16.0.0/13"),
		netip.MustParsePrefix("104.24.0.0/14"),
		netip.MustParsePrefix("172.64.0.0/13"),
		netip.MustParsePrefix("131.0.72.0/22"),
		// Cloudflare IPv6
		netip.MustParsePrefix("2400:cb00::/32"),
		netip.MustParsePrefix("2606:4700::/32"),
		netip.MustParsePrefix("2803:f800::/32"),
		netip.MustParsePrefix("2405:b500::/32"),
		netip.MustParsePrefix("2405:8100::/32"),
		netip.MustParsePrefix("2a06:98c0::/29"),
		netip.MustParsePrefix("2c0f:f248::/32"),
	}

	ddosFastlyPrefixes = []netip.Prefix{
		// Fastly IPv4
		netip.MustParsePrefix("23.235.32.0/20"),
		netip.MustParsePrefix("43.249.72.0/22"),
		netip.MustParsePrefix("103.244.50.0/24"),
		netip.MustParsePrefix("103.245.222.0/23"),
		netip.MustParsePrefix("103.245.224.0/24"),
		netip.MustParsePrefix("104.156.80.0/20"),
		netip.MustParsePrefix("140.248.64.0/18"),
		netip.MustParsePrefix("140.248.128.0/17"),
		netip.MustParsePrefix("146.75.0.0/17"),
		netip.MustParsePrefix("151.101.0.0/16"),
		netip.MustParsePrefix("157.52.64.0/18"),
		netip.MustParsePrefix("167.82.0.0/17"),
		netip.MustParsePrefix("167.82.128.0/20"),
		netip.MustParsePrefix("167.82.160.0/20"),
		netip.MustParsePrefix("167.82.224.0/20"),
		netip.MustParsePrefix("172.111.64.0/18"),
		netip.MustParsePrefix("185.31.16.0/22"),
		netip.MustParsePrefix("199.27.72.0/21"),
		netip.MustParsePrefix("199.232.0.0/16"),
		// Fastly IPv6
		netip.MustParsePrefix("2a04:4e40::/32"),
		netip.MustParsePrefix("2a04:4e42::/32"),
	}
)

func ddosNormalizeIP(raw string) (string, netip.Addr, bool) {
	trimmed := strings.Trim(strings.TrimSpace(raw), "[]")
	if trimmed == "" {
		return "", netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", netip.Addr{}, false
	}
	addr = addr.Unmap().WithZone("")
	return addr.String(), addr, true
}

func ddosWindowKey(normIP string, addr netip.Addr) string {
	if !addr.IsValid() {
		return normIP
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if pfx, err := addr.Prefix(64); err == nil {
			return pfx.Masked().String()
		}
	}
	return addr.String()
}

func ddosIsDisallowedForwardedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	return addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast()
}

func ddosMatchesPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func ddosIsCloudflareAddr(addr netip.Addr) bool {
	return ddosMatchesPrefixes(addr, ddosCloudflarePrefixes)
}

func ddosIsFastlyAddr(addr netip.Addr) bool {
	return ddosMatchesPrefixes(addr, ddosFastlyPrefixes)
}

func ddosAddCappedSourceCount(dst map[string]int, src string, count int) map[string]int {
	if src == "" || count <= 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]int, 4)
	}
	if _, ok := dst[src]; ok || len(dst) < maxConcreteSourcesPerKey {
		dst[src] += count
	}
	return dst
}

func ddosMergeSourceCounts(dst, src map[string]int) map[string]int {
	for ip, cnt := range src {
		dst = ddosAddCappedSourceCount(dst, ip, cnt)
	}
	return dst
}

func ddosCapSourceCounts(src map[string]int) map[string]int {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]int, min(len(src), maxConcreteSourcesPerKey))
	for ip, cnt := range src {
		out = ddosAddCappedSourceCount(out, ip, cnt)
	}
	return out
}

func ddosRecordWinSourceMap(m map[string][]ddosSourceBucket, winKey string, ts time.Time, batchCounts map[string]int, cutoff time.Time) map[string]int {
	if winKey == "" || !strings.ContainsRune(winKey, '/') || len(batchCounts) == 0 {
		return nil
	}
	if _, exists := m[winKey]; !exists && len(m) >= maxTrackedWindowIPs {
		for k, v := range m {
			keep := 0
			for keep < len(v) && v[keep].ts.Before(cutoff) {
				keep++
			}
			if keep >= len(v) {
				delete(m, k)
			} else if keep > 0 {
				m[k] = append(v[:0], v[keep:]...)
			}
		}
		for len(m) >= maxTrackedWindowIPs {
			var oldestKey string
			var oldestTS time.Time
			first := true
			for k, v := range m {
				last := time.Time{}
				if len(v) > 0 {
					last = v[len(v)-1].ts
				}
				if first || last.Before(oldestTS) {
					oldestKey = k
					oldestTS = last
					first = false
				}
			}
			delete(m, oldestKey)
		}
	}

	list := m[winKey]
	keep := 0
	for keep < len(list) && list[keep].ts.Before(cutoff) {
		keep++
	}
	if keep >= len(list) {
		list = list[:0]
	} else if keep > 0 {
		list = append(list[:0], list[keep:]...)
	}

	if len(list) > 0 && list[len(list)-1].ts.Equal(ts) {
		list[len(list)-1].counts = ddosMergeSourceCounts(list[len(list)-1].counts, batchCounts)
	} else {
		list = append(list, ddosSourceBucket{ts: ts, counts: ddosCapSourceCounts(batchCounts)})
	}
	if len(list) > maxWindowEventsPerIP {
		list = list[len(list)-maxWindowEventsPerIP:]
	}
	m[winKey] = list

	agg := make(map[string]int)
	for _, b := range list {
		agg = ddosMergeSourceCounts(agg, b.counts)
	}
	return agg
}

func ddosAggregateWinSourceMap(m map[string][]ddosSourceBucket, winKey string, cutoff time.Time) map[string]int {
	if m == nil || winKey == "" || !strings.ContainsRune(winKey, '/') {
		return nil
	}
	list := m[winKey]
	if len(list) == 0 {
		return nil
	}
	keep := 0
	for keep < len(list) && list[keep].ts.Before(cutoff) {
		keep++
	}
	if keep >= len(list) {
		delete(m, winKey)
		return nil
	}
	if keep > 0 {
		list = append(list[:0], list[keep:]...)
		m[winKey] = list
	}
	agg := make(map[string]int)
	for _, b := range list {
		agg = ddosMergeSourceCounts(agg, b.counts)
	}
	return agg
}

func ddosResolveReportIP(winKey string, concreteCounts map[string]int) (reportIP string, sourceIPs []string, cidr string) {
	if !strings.ContainsRune(winKey, '/') {
		return winKey, nil, ""
	}
	cidr = winKey
	type srcCount struct {
		ip  string
		cnt int
	}
	var items []srcCount
	for ip, cnt := range concreteCounts {
		if ip != "" && cnt > 0 {
			items = append(items, srcCount{ip: ip, cnt: cnt})
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].cnt != items[j].cnt {
			return items[i].cnt > items[j].cnt
		}
		return items[i].ip < items[j].ip
	})
	if len(items) > maxReportedSourceIPs {
		items = items[:maxReportedSourceIPs]
	}
	sourceIPs = make([]string, 0, len(items))
	for _, it := range items {
		sourceIPs = append(sourceIPs, it.ip)
	}
	if len(sourceIPs) == 1 {
		return sourceIPs[0], sourceIPs, cidr
	}
	return winKey, sourceIPs, cidr
}

func ddosPopulateIPRawData(raw map[string]any, winKey string, concreteCounts map[string]int) string {
	reportIP, sourceIPs, cidr := ddosResolveReportIP(winKey, concreteCounts)
	raw["ip"] = reportIP
	if cidr != "" {
		raw["window_key"] = winKey
		raw["cidr"] = cidr
		if len(sourceIPs) > 0 {
			raw["source_ip"] = sourceIPs[0]
			raw["source_ips"] = sourceIPs
			raw["distinct_source_ips"] = len(concreteCounts)
		}
	}
	return reportIP
}

func (c *DDOSLogsCollector) readNewLines(path string, maxBytes int64) []string {
	lines, _ := c.ddosReadNewLines(path, maxBytes)
	return lines
}

// ddosReadNewLines tails path sequentially using (dev, ino, offset) tracking serialized by tailMu.
// It detects inode swaps (log rotation) and truncations, never skips ahead past unread bytes,
// never splits mid-line on chunk caps, and reports skipped lines exceeding ddosMaxLineBytes.
func (c *DDOSLogsCollector) ddosReadNewLines(path string, maxBytes int64) ([]string, int) {
	c.tailMu.Lock()
	defer c.tailMu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0
	}
	size := fi.Size()
	var dev, ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		dev = uint64(st.Dev)
		ino = uint64(st.Ino)
	}

	if c.fileCursors == nil {
		c.fileCursors = make(map[string]ddosFileCursor)
	}
	if c.fileOffsets == nil {
		c.fileOffsets = make(map[string]int64)
	}
	cur, seen := c.fileCursors[path]
	if !seen {
		// On first read, seek to EOF so historical logs from days ago are not replayed as a single window.
		c.fileCursors[path] = ddosFileCursor{dev: dev, ino: ino, offset: size}
		c.fileOffsets[path] = size
		return nil, 0
	}

	offset := cur.offset
	if cur.dev != dev || cur.ino != ino || size < offset {
		// Log rotation (new inode/device) or copytruncate detected; start from beginning of new file.
		offset = 0
	}
	if size == offset {
		c.fileCursors[path] = ddosFileCursor{dev: dev, ino: ino, offset: offset}
		c.fileOffsets[path] = offset
		return nil, 0
	}
	if maxBytes <= 0 {
		maxBytes = ddosMaxLineBytes
	}

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0
	}

	toRead := size - offset
	if toRead > maxBytes {
		toRead = maxBytes
	}
	buf, err := io.ReadAll(io.LimitReader(f, toRead))
	if err != nil || len(buf) == 0 {
		return nil, 0
	}

	var lines []string
	oversized := 0
	newOffset := offset

	lastNL := bytes.LastIndexByte(buf, '\n')
	if lastNL >= 0 {
		chunk := buf[:lastNL+1]
		newOffset = offset + int64(len(chunk))
		for len(chunk) > 0 {
			nl := bytes.IndexByte(chunk, '\n')
			var rawLine []byte
			if nl >= 0 {
				rawLine = chunk[:nl]
				chunk = chunk[nl+1:]
			} else {
				rawLine = chunk
				chunk = nil
			}
			rawLine = bytes.TrimSuffix(rawLine, []byte{'\r'})
			if len(rawLine) > ddosMaxLineBytes {
				oversized++
				continue
			}
			if len(rawLine) > 0 {
				lines = append(lines, string(rawLine))
			}
		}
	} else {
		// No newline within this chunk.
		reachedEOF := offset+int64(len(buf)) >= size
		if reachedEOF && int64(len(buf)) <= ddosMaxLineBytes {
			// Incomplete line still being written at EOF; wait for newline on next poll without splitting.
			return nil, 0
		}
		// Single line extends past maxBytes or ddosMaxLineBytes; scan forward to find '\n'.
		lineBuf := buf
		totalLineBytes := int64(len(buf))
		foundNL := false
		if totalLineBytes <= ddosMaxLineBytes {
			extraBudget := int64(ddosMaxLineBytes) - totalLineBytes + 1
			extra, _ := io.ReadAll(io.LimitReader(f, extraBudget))
			if nl := bytes.IndexByte(extra, '\n'); nl >= 0 {
				lineBuf = append(lineBuf, extra[:nl]...)
				totalLineBytes += int64(nl) + 1
				foundNL = true
			} else {
				totalLineBytes += int64(len(extra))
			}
		}
		if foundNL {
			rawLine := bytes.TrimSuffix(lineBuf, []byte{'\r'})
			if len(rawLine) > ddosMaxLineBytes {
				oversized++
			} else if len(rawLine) > 0 {
				lines = append(lines, string(rawLine))
			}
			newOffset = offset + totalLineBytes
		} else {
			// Line exceeds ddosMaxLineBytes; drain boundedly until next '\n' or EOF and emit warning indicator.
			oversized++
			drained := totalLineBytes
			drainBuf := make([]byte, 32*1024)
			for drained < ddosMaxOversizedDrainBytes {
				n, rerr := f.Read(drainBuf)
				if n > 0 {
					if nl := bytes.IndexByte(drainBuf[:n], '\n'); nl >= 0 {
						drained += int64(nl) + 1
						break
					}
					drained += int64(n)
				}
				if rerr != nil {
					break
				}
			}
			newOffset = offset + drained
			if newOffset > size {
				newOffset = size
			}
		}
	}

	c.fileCursors[path] = ddosFileCursor{dev: dev, ino: ino, offset: newOffset}
	c.fileOffsets[path] = newOffset
	return lines, oversized
}
