package collector

import (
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
	"syscall"
	"time"

	"vigil/internal/core"
	"vigil/internal/policy"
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

const ddosSSHDLinePrefix = `^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+)?sshd(?:-session)?\[\d+\]:\s+`

var (
	// Strict end-anchored SSH failure patterns (one per real OpenSSH / pam_unix log format).
	// OpenSSH patterns anchor to end-of-line so usernames containing spaces or spoofed
	// "from <IP>" text cannot hijack the peer IP capture. Publickey patterns separate valid-user
	// (\S+), strict fingerprint-anchored non-cert, and -CERT auth lines so trailing text after
	// "ssh2:" containing "from <victim> port <N> ssh2" can never hijack the captured IP.
	// The PAM pattern matches non-greedily before rhost= and rejects any prefix containing
	// user=/rhost= so attacker-controlled user= payloads can never spoof rhost=.
	reSSHDPrefixCapture                   = regexp.MustCompile(ddosSSHDLinePrefix)
	reSSHFailedPasswordOrKbdSSH2          = regexp.MustCompile(ddosSSHDLinePrefix + `Failed (?:password|keyboard-interactive(?:/\S+)?) for (?:invalid user )?.+ from (\S+) port \d+ ssh2\s*$`)
	reSSHFailedPasswordOrKbdBare          = regexp.MustCompile(ddosSSHDLinePrefix + `Failed (?:password|keyboard-interactive(?:/\S+)?) for (?:invalid user )?.+ from (\S+) port \d+\s*$`)
	reSSHFailedPublicKeyValidUserSSH2     = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for \S+ from (\S+) port \d+ ssh2: [A-Za-z0-9@._+-]+ (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)\b[^\n]*$`)
	reSSHFailedPublicKeyCertSSH2          = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for (?:invalid user )?\S+ from (\S+) port \d+ ssh2: [A-Za-z0-9@._+-]+-CERT (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)(?:\s+ID\s+[^\n]*)?\s*$`)
	reSSHFailedPublicKeyInvalidSingleTail = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for invalid user \S+ from (\S+) port \d+ ssh2: [A-Za-z0-9@._+-]+ (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)\s*$`)
	reSSHFailedPublicKeyInvalidMultiCert  = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for invalid user (.+?) from (\S+) port \d+ ssh2: [A-Za-z0-9@._+-]+-CERT (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)(?:\s+ID\s+[^\n]*)?\s*$`)
	reSSHFailedPublicKeyInvalidMultiSSH2  = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for invalid user (.+?) from (\S+) port \d+ ssh2: [A-Za-z0-9@._+-]+ (?:SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+)\s*$`)
	reSSHFailedPublicKeyNoFPSHH2          = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for (?:invalid user (.+?)|\S+) from (\S+) port \d+ ssh2\s*$`)
	reSSHFailedPublicKeyBare              = regexp.MustCompile(ddosSSHDLinePrefix + `Failed publickey for (?:invalid user (.+?)|\S+) from (\S+) port \d+\s*$`)
	reSSHTrailingBarePeer                 = regexp.MustCompile(`(?i)\s+from\s+\S+\s+port\s+\d+\s+ssh2(?:\s+\[preauth\])?\s*$`)
	reSSHCertIDUnquotedPeerSpoof          = regexp.MustCompile(`(?i)\s+ID\s+[^"\n]*\bfrom\s+\S+\s+port\s+\d+\s+ssh2`)
	reSSHInvalidUser                      = regexp.MustCompile(ddosSSHDLinePrefix + `Invalid user .* from (\S+)(?: port \d+)?\s*$`)
	reSSHConnClosedPreauth                = regexp.MustCompile(ddosSSHDLinePrefix + `Connection closed by (?:authenticating|invalid) user .+ (\S+) port \d+ \[preauth\]\s*$`)
	reSSHMaxAuthExceeded                  = regexp.MustCompile(ddosSSHDLinePrefix + `error:\s+maximum authentication attempts exceeded for (?:invalid user )?.+ from (\S+) port \d+(?:\s+ssh\d?)?(?:\s+\[preauth\])?\s*$`)
	reSSHFailedPAM                        = regexp.MustCompile(ddosSSHDLinePrefix + `pam_unix\(sshd(?:-session)?:auth\):\s+authentication failure;([^\n]*?)\brhost=([^\s;]+)(?:\s+user=[^\n]*)?\s*$`)
	reSSHPAMForbiddenPrefix               = regexp.MustCompile(`(?:^|[\s;])(?:user|rhost)=`)

	reSSHFailedOpenSSHPatterns = []*regexp.Regexp{
		reSSHFailedPasswordOrKbdSSH2,
		reSSHInvalidUser,
		reSSHConnClosedPreauth,
		reSSHMaxAuthExceeded,
	}
	reSSHFailedPublicKeySinglePatterns = []*regexp.Regexp{
		reSSHFailedPublicKeyValidUserSSH2,
		reSSHFailedPublicKeyCertSSH2,
		reSSHFailedPublicKeyInvalidSingleTail,
	}
	reSSHFailedPublicKeyMultiPatterns = []*regexp.Regexp{
		reSSHFailedPublicKeyInvalidMultiCert,
		reSSHFailedPublicKeyInvalidMultiSSH2,
	}

	ddosReSSHAcceptedPublicKey = regexp.MustCompile(ddosSSHDLinePrefix + `Accepted\s+publickey\s+for\s+([^\s:]+)\s+from\s+([0-9a-fA-F.:]+)\s+port\s+\d+\s+ssh\d?(?::\s+[^\s:]+\s+(SHA256:[A-Za-z0-9+/=]+|MD5:[0-9a-fA-F:]+))?\s*$`)
	ddosReSSHAcceptedPassword  = regexp.MustCompile(ddosSSHDLinePrefix + `Accepted\s+(?:password|keyboard-interactive(?:/\S+)?)\s+for\s+([^\s:]+)\s+from\s+([0-9a-fA-F.:]+)\s+port\s+\d+\s+ssh\d?\s*$`)

	reAccessLog  = regexp.MustCompile(`^([0-9a-fA-F.:]+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"[A-Z]+\s+([^\s"]+)\s+HTTP/[^"]+"\s+(\d{3})\s+(\d+|-)`)
	reSeqIDPath  = regexp.MustCompile(`/[a-zA-Z0-9_-]+/(\d+)(?:\b|/|\?)`)
	reSeqIDQuery = regexp.MustCompile(`(?i)[?&]([a-zA-Z0-9_-]*id)=(\d+)(?:\b|&|$)`)
)

const maxSSHDMultiWordMsgBytes = 900

func extractSSHDMessageBody(line string) string {
	if loc := reSSHDPrefixCapture.FindStringIndex(line); len(loc) == 2 {
		return line[loc[1]:]
	}
	return line
}

func isSuspiciousMultiWordSSHUser(user string) bool {
	return strings.Contains(user, " from ") ||
		strings.Contains(user, " ssh2") ||
		strings.Contains(user, "-CERT ")
}

func extractSSHFailedIP(line string) (string, bool) {
	for _, re := range reSSHFailedOpenSSHPatterns {
		if m := re.FindStringSubmatch(line); len(m) >= 2 && m[1] != "" {
			return m[1], true
		}
	}
	isInvalidPublicKey := strings.Contains(line, "Failed publickey for invalid user ")
	if isInvalidPublicKey {
		if len(extractSSHDMessageBody(line)) >= maxSSHDMultiWordMsgBytes {
			return "", false
		}
		if strings.Contains(line, " ssh2:") {
			if strings.Count(line, " ssh2:") != 1 ||
				reSSHTrailingBarePeer.MatchString(line) ||
				reSSHCertIDUnquotedPeerSpoof.MatchString(line) {
				return "", false
			}
		}
	}
	for _, re := range reSSHFailedPublicKeySinglePatterns {
		if m := re.FindStringSubmatch(line); len(m) >= 2 && m[1] != "" {
			return m[1], true
		}
	}
	if isInvalidPublicKey && strings.Count(line, " ssh2:") == 1 && len(extractSSHDMessageBody(line)) < maxSSHDMultiWordMsgBytes {
		for _, re := range reSSHFailedPublicKeyMultiPatterns {
			if m := re.FindStringSubmatch(line); len(m) >= 3 && m[1] != "" && m[2] != "" {
				if isSuspiciousMultiWordSSHUser(m[1]) {
					return "", false
				}
				return m[2], true
			}
		}
	}
	// Legacy OpenSSH "Failed publickey ... ssh2" without key fingerprint is only matched
	// when the line has no " ssh2:" section, preventing greedy crossing past a real key tail.
	if !strings.Contains(line, " ssh2:") {
		if m := reSSHFailedPublicKeyNoFPSHH2.FindStringSubmatch(line); len(m) >= 3 && m[2] != "" {
			if m[1] != "" && strings.ContainsAny(m[1], " \t") {
				if len(extractSSHDMessageBody(line)) >= maxSSHDMultiWordMsgBytes || isSuspiciousMultiWordSSHUser(m[1]) {
					return "", false
				}
			}
			return m[2], true
		}
	}
	// Bare "Failed ... from <IP> port <N>" without trailing ssh2 is only accepted when
	// the line has no earlier " ssh2" token (preventing trailing-garbage spoofing).
	if !strings.Contains(line, " ssh2") {
		if m := reSSHFailedPasswordOrKbdBare.FindStringSubmatch(line); len(m) >= 2 && m[1] != "" {
			return m[1], true
		}
		if m := reSSHFailedPublicKeyBare.FindStringSubmatch(line); len(m) >= 3 && m[2] != "" {
			if m[1] != "" && strings.ContainsAny(m[1], " \t") {
				if len(extractSSHDMessageBody(line)) >= maxSSHDMultiWordMsgBytes || isSuspiciousMultiWordSSHUser(m[1]) {
					return "", false
				}
			}
			return m[2], true
		}
	}
	if m := reSSHFailedPAM.FindStringSubmatch(line); len(m) >= 3 && m[2] != "" {
		// Reject matches where an empty rhost= caused non-greedy scanning to cross into user=
		// (word-boundary checked so legitimate ruser= never falsely triggers rejection).
		if reSSHPAMForbiddenPrefix.MatchString(m[1]) {
			return "", false
		}
		return m[2], true
	}
	return "", false
}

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
	jctx, cancel := context.WithTimeout(ctx, ddosJournalTimeout)
	defer cancel()
	cmd := exec.CommandContext(jctx, "journalctl", "-t", "sshd", "-t", "sshd-session", "--since", "-2m", "-n", "5000", "--no-pager", "-o", "short-iso")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, ddosMaxJournalOutputBytes))
	if len(out) >= ddosMaxJournalOutputBytes {
		cancel()
	}
	waitErr := cmd.Wait()
	if readErr != nil && len(out) == 0 {
		return nil, readErr
	}
	if waitErr != nil && len(out) == 0 {
		return nil, waitErr
	}
	return out, nil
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
// Supports entries up to 512 KiB and skips any oversized line without dropping subsequent entries.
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
	rem := raw
	for len(rem) > 0 {
		var lineBytes []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			lineBytes = rem[:nl]
			rem = rem[nl+1:]
		} else {
			lineBytes = rem
			rem = nil
		}
		if len(lineBytes) > ddosMaxJournalLineBytes {
			// Skip oversized journal entry without aborting or losing subsequent entries.
			continue
		}
		line := strings.TrimSpace(string(lineBytes))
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
				var oldestKey string
				var oldestTS time.Time
				first := true
				for k, seenAt := range c.journalSeenLines {
					if first || seenAt.Before(oldestTS) {
						oldestKey = k
						oldestTS = seenAt
						first = false
					}
				}
				delete(c.journalSeenLines, oldestKey)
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

// AnalyzeSSHLogLines counts SSH failures per IP (IPv6 aggregated by /64) across a bounded
// 5-minute sliding window, extracts owner key logins, and alerts on non-owner accepted SSH logins.
func (c *DDOSLogsCollector) AnalyzeSSHLogLines(lines []string, now time.Time) ([]core.Signal, []OwnerLoginEvent) {
	var failedEntries []struct {
		winKey string
		normIP string
	}
	var ownerLogins []OwnerLoginEvent
	var nonOwnerSignals []core.Signal
	seenNonOwner := make(map[string]struct{})

	proc, hasProc := c.guard.(SSHLogProcessor)
	fpChecker, hasFPChecker := c.guard.(ddosOwnerFPChecker)
	c.mu.Lock()
	hasConfiguredOwnerFPs := c.sawOwnerFPMatch
	c.mu.Unlock()
	if hasFPChecker && fpChecker.HasOwnerSSHFingerprints() {
		hasConfiguredOwnerFPs = true
	}

	for _, line := range lines {
		if hasProc {
			if ip, matched, isNew := proc.ProcessSSHLogLine(line); matched {
				c.mu.Lock()
				c.sawOwnerFPMatch = true
				c.mu.Unlock()
				hasConfiguredOwnerFPs = true
				ownerLogins = append(ownerLogins, OwnerLoginEvent{
					IP:      ip,
					IsNewIP: isNew,
					Line:    line,
					TS:      now,
				})
				continue
			}
		}
		if m := ddosReSSHAcceptedPublicKey.FindStringSubmatch(line); len(m) >= 3 {
			user := m[1]
			normIP, addr, ok := ddosNormalizeIP(m[2])
			if !ok {
				continue
			}
			fp := ""
			if len(m) >= 4 {
				fp = m[3]
			}
			isOwnerIP := c.guard != nil && c.guard.IsOwnerIP(normIP)
			if !isOwnerIP || hasConfiguredOwnerFPs {
				winKey := ddosWindowKey(normIP, addr)
				sigFP := fmt.Sprintf("ssh_non_owner_login:%s:publickey:%s", c.nodeID, winKey)
				if _, dup := seenNonOwner[sigFP]; !dup {
					seenNonOwner[sigFP] = struct{}{}
					nonOwnerSignals = append(nonOwnerSignals, core.Signal{
						Source:      "ddos_logs",
						NodeID:      c.nodeID,
						Fingerprint: sigFP,
						Title:       fmt.Sprintf("Non-owner SSH publickey login for %s from %s", user, normIP),
						Severity:    core.SeverityHigh,
						RawData: map[string]any{
							"ip":          normIP,
							"window_key":  winKey,
							"user":        user,
							"method":      "publickey",
							"fingerprint": fp,
						},
						TS: now,
					})
				}
			}
			continue
		}
		if m := ddosReSSHAcceptedPassword.FindStringSubmatch(line); len(m) >= 3 {
			user := m[1]
			normIP, addr, ok := ddosNormalizeIP(m[2])
			if !ok {
				continue
			}
			if c.guard != nil && c.guard.IsOwnerIP(normIP) {
				continue
			}
			winKey := ddosWindowKey(normIP, addr)
			sigFP := fmt.Sprintf("ssh_non_owner_login:%s:password:%s", c.nodeID, winKey)
			if _, dup := seenNonOwner[sigFP]; !dup {
				seenNonOwner[sigFP] = struct{}{}
				nonOwnerSignals = append(nonOwnerSignals, core.Signal{
					Source:      "ddos_logs",
					NodeID:      c.nodeID,
					Fingerprint: sigFP,
					Title:       fmt.Sprintf("Non-owner SSH password login for %s from %s", user, normIP),
					Severity:    core.SeverityHigh,
					RawData: map[string]any{
						"ip":         normIP,
						"window_key": winKey,
						"user":       user,
						"method":     "password",
					},
					TS: now,
				})
			}
			continue
		}
		if rawIP, matched := extractSSHFailedIP(line); matched {
			normIP, addr, ok := ddosNormalizeIP(rawIP)
			if !ok {
				continue
			}
			if c.guard != nil && c.guard.IsOwnerIP(normIP) {
				continue
			}
			winKey := ddosWindowKey(normIP, addr)
			failedEntries = append(failedEntries, struct {
				winKey string
				normIP string
			}{winKey: winKey, normIP: normIP})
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
	if c.sshFailSources == nil {
		c.sshFailSources = make(map[string][]ddosSourceBucket)
	}
	cutoff := now.Add(-window)
	touched := make(map[string]int)
	batchSSHSources := make(map[string]map[string]int)
	for _, entry := range failedEntries {
		touched[entry.winKey] = recordWindowTimestamp(c.sshFailWindow, entry.winKey, now, cutoff)
		if strings.ContainsRune(entry.winKey, '/') {
			batchSSHSources[entry.winKey] = ddosAddCappedSourceCount(batchSSHSources[entry.winKey], entry.normIP, 1)
		}
	}
	sshAggSources := make(map[string]map[string]int, len(batchSSHSources))
	for winKey, counts := range batchSSHSources {
		sshAggSources[winKey] = ddosRecordWinSourceMap(c.sshFailSources, winKey, now, counts, cutoff)
	}
	c.mu.Unlock()

	signals := append([]core.Signal(nil), nonOwnerSignals...)
	for winKey, cnt := range touched {
		if cnt < threshold {
			continue
		}
		sev := core.SeverityWarn
		if cnt >= threshold*3 {
			sev = core.SeverityHigh
		}
		raw := map[string]any{
			"failures":   cnt,
			"window_sec": int(window.Seconds()),
		}
		reportIP := ddosPopulateIPRawData(raw, winKey, sshAggSources[winKey])
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("ssh_brute:%s:%s", c.nodeID, winKey),
			Title:       fmt.Sprintf("SSH brute-force from %s (%d failed attempts)", reportIP, cnt),
			Severity:    sev,
			RawData:     raw,
			TS:          now,
		})
	}
	return signals, ownerLogins
}

func ddosGetHeaderFirst(headers map[string][]string, name string) string {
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

func ddosGetHeaderAll(headers map[string][]string, name string) []string {
	var out []string
	for k, vals := range headers {
		if strings.EqualFold(k, name) {
			for _, v := range vals {
				if s := strings.TrimSpace(v); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func ddosWalkXFFRightToLeft(headers map[string][]string, isTrusted func(ip string) bool) string {
	xffVals := ddosGetHeaderAll(headers, "X-Forwarded-For")
	if len(xffVals) == 0 {
		return ""
	}
	var hops []string
	for _, val := range xffVals {
		for _, part := range strings.Split(val, ",") {
			if s := strings.TrimSpace(part); s != "" {
				hops = append(hops, s)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		norm, addr, ok := ddosNormalizeIP(hops[i])
		if !ok {
			// Stop on malformed hop; never skip attacker garbage to trust earlier spoofed entries.
			return ""
		}
		if isTrusted != nil && isTrusted(norm) {
			continue
		}
		if ddosIsDisallowedForwardedAddr(addr) {
			// Reject spoofed loopback/link-local/unspecified IPs from forwarded headers.
			return ""
		}
		return norm
	}
	return ""
}

func (c *DDOSLogsCollector) ddosIsConfiguredTrustedProxy(ip string) bool {
	if tp, ok := c.guard.(trustedProxyChecker); ok && tp.IsTrustedProxyIP(ip) {
		return true
	}
	return false
}

// ddosExtractRealClientIP honors provider-specific real-IP headers ONLY when the peer IP belongs
// to that specific provider's CIDRs (or explicitly configured TrustedProxies for X-Real-IP),
// walks X-Forwarded-For right-to-left skipping only trusted proxy/CDN hops, and rejects
// loopback, link-local, and unspecified IPs extracted from forwarded headers.
func (c *DDOSLogsCollector) ddosExtractRealClientIP(peerIP string, headers map[string][]string) string {
	if len(headers) == 0 {
		return ""
	}
	peerNorm, peerAddr, ok := ddosNormalizeIP(peerIP)
	if !ok {
		return ""
	}

	trySingleHeader := func(name string) (string, bool) {
		raw := ddosGetHeaderFirst(headers, name)
		if raw == "" {
			return "", false
		}
		norm, addr, valid := ddosNormalizeIP(raw)
		if !valid || ddosIsDisallowedForwardedAddr(addr) || c.isTrustedProxyOrCDN(norm) {
			return "", false
		}
		return norm, true
	}

	if ddosIsCloudflareAddr(peerAddr) {
		if ip, ok := trySingleHeader("CF-Connecting-IP"); ok {
			return ip
		}
		if ip, ok := trySingleHeader("True-Client-IP"); ok {
			return ip
		}
	} else if ddosIsFastlyAddr(peerAddr) {
		if ip, ok := trySingleHeader("Fastly-Client-IP"); ok {
			return ip
		}
	}

	if c.ddosIsConfiguredTrustedProxy(peerNorm) {
		if ip, ok := trySingleHeader("X-Real-IP"); ok {
			return ip
		}
	}

	return ddosWalkXFFRightToLeft(headers, c.isTrustedProxyOrCDN)
}

func ddosParseCLFTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"02/Jan/2006:15:04:05 -0700",
		"02/Jan/2006:15:04:05",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

func ddosParseJSONTimestamp(raw any) (time.Time, bool) {
	switch v := raw.(type) {
	case float64:
		if v <= 1e9 || v >= 1e11 {
			return time.Time{}, false
		}
		sec := int64(v)
		nsec := int64((v - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC(), true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006/01/02 15:04:05"} {
			if ts, err := time.Parse(layout, s); err == nil {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func ddosParseAccessLogLineWithTS(line string) (ip string, headers map[string][]string, uri, statusStr string, bytesSent int64, ts time.Time, hasTS bool, ok bool) {
	if m := reAccessLog.FindStringSubmatch(line); len(m) >= 6 {
		b, _ := strconv.ParseInt(m[5], 10, 64)
		parsedTS, parsedHasTS := ddosParseCLFTimestamp(m[2])
		return m[1], nil, m[3], m[4], b, parsedTS, parsedHasTS, true
	}
	trimmed := strings.TrimSpace(line)
	if len(trimmed) > 2 && trimmed[0] == '{' {
		var entry struct {
			TS      any `json:"ts"`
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
				parsedTS, parsedHasTS := ddosParseJSONTimestamp(entry.TS)
				return addr, entry.Request.Headers, entry.Request.URI, strconv.Itoa(entry.Status), entry.Size, parsedTS, parsedHasTS, true
			}
		}
	}
	return "", nil, "", "", 0, time.Time{}, false, false
}

func ddosParseAccessLogLine(line string) (ip string, headers map[string][]string, uri, statusStr string, bytesSent int64, ok bool) {
	ip, headers, uri, statusStr, bytesSent, _, _, ok = ddosParseAccessLogLineWithTS(line)
	return ip, headers, uri, statusStr, bytesSent, ok
}

func parseAccessLogLine(line string) (ip, uri, statusStr string, bytesSent int64, ok bool) {
	ip, _, uri, statusStr, bytesSent, ok = ddosParseAccessLogLine(line)
	return ip, uri, statusStr, bytesSent, ok
}

func ddosHexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// ddosPercentDecodeOnce decodes valid %XX hex sequences while preserving malformed '%' literals
// so an attacker cannot disable decoding by appending a stray '%'.
func ddosPercentDecodeOnce(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := ddosHexDigit(s[i+1]); ok1 {
				if lo, ok2 := ddosHexDigit(s[i+2]); ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func ddosMatchesRawTraversal(u string) bool {
	if strings.Contains(u, "../") ||
		strings.Contains(u, `..\`) ||
		strings.Contains(u, `\..`) ||
		strings.Contains(u, "/..;") ||
		strings.Contains(u, `\..;`) ||
		strings.HasPrefix(u, "..;") {
		return true
	}
	pathPart := u
	if idx := strings.IndexAny(pathPart, "?#"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	return pathPart == ".." ||
		strings.HasSuffix(pathPart, "/..") ||
		strings.HasSuffix(pathPart, `\..`)
}

// isPathTraversalURI reports whether uri contains directory traversal indicators,
// iteratively percent-decoding up to 2 passes to catch encoded, double-encoded,
// mixed-encoded (%2f/%2e/%252f/%5c), backslash, trailing /.., and /..;/ semicolon forms.
func isPathTraversalURI(uri string) bool {
	cur := strings.ToLower(strings.TrimSpace(uri))
	if cur == "" {
		return false
	}
	if strings.Contains(cur, "%2e%2e") || ddosMatchesRawTraversal(cur) {
		return true
	}
	for pass := 0; pass < 2; pass++ {
		next := strings.ToLower(ddosPercentDecodeOnce(cur))
		if next == cur {
			break
		}
		cur = next
		if strings.Contains(cur, "%2e%2e") || ddosMatchesRawTraversal(cur) {
			return true
		}
	}
	return false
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

func ddosExtractNumericIDTarget(uri string) (prefix string, id int, ok bool) {
	pathPart := uri
	if qIdx := strings.IndexByte(pathPart, '?'); qIdx >= 0 {
		pathPart = pathPart[:qIdx]
	}
	if loc := reSeqIDPath.FindStringSubmatchIndex(pathPart); len(loc) >= 4 {
		idStr := pathPart[loc[2]:loc[3]]
		if parsed, err := strconv.Atoi(idStr); err == nil {
			return pathPart[:loc[2]], parsed, true
		}
	}
	if qm := reSeqIDQuery.FindStringSubmatch(uri); len(qm) >= 3 {
		if parsed, err := strconv.Atoi(qm[2]); err == nil {
			return pathPart + "?" + strings.ToLower(qm[1]) + "=", parsed, true
		}
	}
	return "", 0, false
}

func ddosPruneAndEvictBytesWindow(m map[string][]timedBytes, key string, cutoff time.Time) {
	if _, exists := m[key]; exists || len(m) < maxTrackedWindowIPs {
		return
	}
	for k, list := range m {
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep >= len(list) {
			delete(m, k)
		} else if keep > 0 {
			m[k] = append(list[:0], list[keep:]...)
		}
	}
	for len(m) >= maxTrackedWindowIPs {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, list := range m {
			last := time.Time{}
			if len(list) > 0 {
				last = list[len(list)-1].ts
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

func ddosPruneAndEvictSeqWindow(m map[string][]timedSeqID, key string, cutoff time.Time) {
	if _, exists := m[key]; exists || len(m) < maxTrackedWindowIPs {
		return
	}
	for k, list := range m {
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep >= len(list) {
			delete(m, k)
		} else if keep > 0 {
			m[k] = append(list[:0], list[keep:]...)
		}
	}
	for len(m) >= maxTrackedWindowIPs {
		var oldestKey string
		var oldestTS time.Time
		first := true
		for k, list := range m {
			last := time.Time{}
			if len(list) > 0 {
				last = list[len(list)-1].ts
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

func ddosNormalizeFloodPath(uri string) string {
	p := strings.TrimSpace(uri)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/"
	}
	if len(p) > 128 {
		p = p[:128]
	}
	return p
}

func ddosIsFloodErrorStatus(statusStr string) bool {
	switch statusStr {
	case "429", "499", "502", "503", "504":
		return true
	default:
		return false
	}
}

func ddosPruneReqBuckets(list []httpReqBucket, cutoff time.Time) []httpReqBucket {
	keep := 0
	for keep < len(list) && list[keep].ts.Before(cutoff) {
		keep++
	}
	if keep == 0 {
		return list
	}
	if keep >= len(list) {
		return list[:0]
	}
	return append(list[:0], list[keep:]...)
}

func ddosPruneExpiredReqWindow(m map[string][]httpReqBucket, cutoff time.Time) {
	for k, list := range m {
		pruned := ddosPruneReqBuckets(list, cutoff)
		if len(pruned) == 0 {
			delete(m, k)
		} else {
			m[k] = pruned
		}
	}
}

func ddosEvictReqWindowBatch(m map[string][]httpReqBucket, targetLen int) {
	if len(m) <= targetLen {
		return
	}
	type evictCand struct {
		key  string
		last time.Time
		hits int
	}
	cands := make([]evictCand, 0, len(m))
	for k, list := range m {
		var last time.Time
		hits := 0
		for _, b := range list {
			hits += b.hits
			last = b.ts
		}
		cands = append(cands, evictCand{key: k, last: last, hits: hits})
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].last.Equal(cands[j].last) {
			return cands[i].last.Before(cands[j].last)
		}
		if cands[i].hits != cands[j].hits {
			return cands[i].hits < cands[j].hits
		}
		return cands[i].key < cands[j].key
	})
	toEvict := len(m) - targetLen
	for i := 0; i < toEvict && i < len(cands); i++ {
		delete(m, cands[i].key)
	}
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

func ddosMergeReqBucketInto(dst *httpReqBucket, src httpReqBucket) {
	dst.hits += src.hits
	dst.status5xx += src.status5xx
	dst.status499 += src.status499
	if src.topPathN > dst.topPathN || (src.topPathN == dst.topPathN && dst.topPath == "") {
		dst.topPath = src.topPath
		dst.topPathN = src.topPathN
	}
	if len(src.sources) > 0 {
		dst.sources = ddosMergeSourceCounts(dst.sources, src.sources)
	}
}

func ddosMergeReqBuckets(existing, incoming []httpReqBucket, pruneBefore time.Time) []httpReqBucket {
	existing = ddosPruneReqBuckets(existing, pruneBefore)
	for _, b := range incoming {
		n := len(existing)
		if n == 0 || b.ts.After(existing[n-1].ts) {
			existing = append(existing, b)
			continue
		}
		if existing[n-1].ts.Equal(b.ts) {
			ddosMergeReqBucketInto(&existing[n-1], b)
			continue
		}
		idx := sort.Search(n, func(i int) bool { return !existing[i].ts.Before(b.ts) })
		if idx < n && existing[idx].ts.Equal(b.ts) {
			ddosMergeReqBucketInto(&existing[idx], b)
		} else {
			existing = append(existing, httpReqBucket{})
			copy(existing[idx+1:], existing[idx:])
			existing[idx] = b
		}
	}
	if len(existing) > maxWindowEventsPerIP {
		existing = existing[len(existing)-maxWindowEventsPerIP:]
	}
	return existing
}

func ddosMergeGlobalReqBuckets(existing, incoming []httpGlobalReqBucket, pruneBefore time.Time) []httpGlobalReqBucket {
	gKeep := 0
	for gKeep < len(existing) && existing[gKeep].ts.Before(pruneBefore) {
		gKeep++
	}
	if gKeep >= len(existing) {
		existing = existing[:0]
	} else if gKeep > 0 {
		existing = append(existing[:0], existing[gKeep:]...)
	}
	for _, b := range incoming {
		n := len(existing)
		if n == 0 || b.ts.After(existing[n-1].ts) {
			existing = append(existing, b)
			continue
		}
		if existing[n-1].ts.Equal(b.ts) {
			existing[n-1].hits += b.hits
			existing[n-1].errHits += b.errHits
			if b.uniqueIPs > existing[n-1].uniqueIPs {
				existing[n-1].uniqueIPs = b.uniqueIPs
			}
			continue
		}
		idx := sort.Search(n, func(i int) bool { return !existing[i].ts.Before(b.ts) })
		if idx < n && existing[idx].ts.Equal(b.ts) {
			existing[idx].hits += b.hits
			existing[idx].errHits += b.errHits
			if b.uniqueIPs > existing[idx].uniqueIPs {
				existing[idx].uniqueIPs = b.uniqueIPs
			}
		} else {
			existing = append(existing, httpGlobalReqBucket{})
			copy(existing[idx+1:], existing[idx:])
			existing[idx] = b
		}
	}
	if len(existing) > maxWindowEventsPerIP {
		existing = existing[len(existing)-maxWindowEventsPerIP:]
	}
	return existing
}

// AnalyzeAccessLogLines detects L7 HTTP/API floods (10s sliding window for timestamped logs,
// elapsed-poll-scaled window for untimestamped batches, per-IP and distributed), sequential &
// strided ID enumeration (path or query param), path traversal, HTTP 401/403 auth brute-force,
// Caddy JSON access logs, and high 200/206 bytes_sent across a bounded 5-minute sliding window
// (IPv6 aggregated by /64 while retaining concrete source IPs for containment).
func (c *DDOSLogsCollector) AnalyzeAccessLogLines(lines []string, now time.Time) []core.Signal {
	type idHit struct {
		prefix string
		id     int
	}
	type parsedFloodReq struct {
		winKey     string
		normIP     string
		topPath    string
		rawTS      time.Time
		hasTS      bool
		is5xx      bool
		is499      bool
		isFloodErr bool
	}

	var traversalHits []struct {
		winKey string
		normIP string
	}
	var traversalSuccessHits []struct {
		winKey string
		normIP string
	}
	batchBytes200ByIP := make(map[string]int64)
	batchBytesSources := make(map[string]map[string]int)
	batchSeqIDsByIP := make(map[string][]idHit)
	batchSeqSources := make(map[string]map[string]int)
	var httpFailHits []struct {
		winKey string
		normIP string
	}
	cdnMisconfigHits := make(map[string]int)

	c.mu.Lock()
	window := c.slidingWindow
	if window <= 0 {
		window = defaultSlidingWindow
	}
	httpFailThresh := c.httpFailThreshold
	if httpFailThresh <= 0 {
		httpFailThresh = defaultHTTPFailThreshold
	}
	pollInterval := c.interval
	lastPoll := c.lastAccessPollAt
	c.mu.Unlock()

	liveCutoff := now.Add(-window)
	futureCutoff := now.Add(time.Minute)
	floodCutoff := now.Add(-defaultHTTPFloodWindow)

	var floodReqs []parsedFloodReq
	liveTSCount := 0
	var minLiveTS, maxLiveTS time.Time

	for _, line := range lines {
		rawIP, headers, uri, statusStr, bytesSent, parsedTS, hasTS, ok := ddosParseAccessLogLineWithTS(line)
		if !ok {
			continue
		}
		normIP, addr, validIP := ddosNormalizeIP(rawIP)
		if !validIP {
			continue
		}
		isTraversal := isPathTraversalURI(uri)
		isHTTPFail := statusStr == "401" || statusStr == "403"

		fromForwarded := false
		if c.isTrustedProxyOrCDN(normIP) {
			realClientIP := c.ddosExtractRealClientIP(normIP, headers)
			if realClientIP != "" && !c.isTrustedProxyOrCDN(realClientIP) {
				if rNorm, rAddr, rOK := ddosNormalizeIP(realClientIP); rOK && !ddosIsDisallowedForwardedAddr(rAddr) {
					normIP = rNorm
					addr = rAddr
					fromForwarded = true
				}
			}
			if !fromForwarded {
				// Never attribute attacks to a CDN/trusted-proxy edge IP; record a
				// real-IP misconfiguration hint when suspicious traffic arrives via it.
				if isTraversal || isHTTPFail {
					cdnMisconfigHits[normIP]++
				}
				continue
			}
		}

		// Never exempt loopback/link-local/unspecified IPs extracted from forwarded headers as owner IPs.
		if c.guard != nil && (!fromForwarded || !ddosIsDisallowedForwardedAddr(addr)) && c.guard.IsOwnerIP(normIP) {
			continue
		}

		winKey := ddosWindowKey(normIP, addr)
		isV6Key := strings.ContainsRune(winKey, '/')
		if !addr.IsLoopback() {
			isLive := hasTS && !parsedTS.Before(liveCutoff) && !parsedTS.After(futureCutoff)
			if isLive {
				clamped := parsedTS
				if clamped.After(now) {
					clamped = now
				}
				if liveTSCount == 0 || clamped.Before(minLiveTS) {
					minLiveTS = clamped
				}
				if liveTSCount == 0 || clamped.After(maxLiveTS) {
					maxLiveTS = clamped
				}
				liveTSCount++
			}
			floodReqs = append(floodReqs, parsedFloodReq{
				winKey:     winKey,
				normIP:     normIP,
				topPath:    ddosNormalizeFloodPath(uri),
				rawTS:      parsedTS,
				hasTS:      isLive,
				is5xx:      strings.HasPrefix(statusStr, "5"),
				is499:      statusStr == "499",
				isFloodErr: ddosIsFloodErrorStatus(statusStr),
			})
		}
		if isTraversal {
			traversalHits = append(traversalHits, struct {
				winKey string
				normIP string
			}{winKey: winKey, normIP: normIP})
			if strings.HasPrefix(statusStr, "2") && statusStr != "204" && bytesSent > 0 {
				traversalSuccessHits = append(traversalSuccessHits, struct {
					winKey string
					normIP string
				}{winKey: winKey, normIP: normIP})
			}
		}
		if isHTTPFail {
			httpFailHits = append(httpFailHits, struct {
				winKey string
				normIP string
			}{winKey: winKey, normIP: normIP})
		}
		if statusStr == "200" || statusStr == "206" {
			batchBytes200ByIP[winKey] += bytesSent
			if isV6Key {
				batchBytesSources[winKey] = ddosAddCappedSourceCount(batchBytesSources[winKey], normIP, 1)
			}
			if prefix, id, hasID := ddosExtractNumericIDTarget(uri); hasID {
				batchSeqIDsByIP[winKey] = append(batchSeqIDsByIP[winKey], idHit{prefix: prefix, id: id})
				if isV6Key {
					batchSeqSources[winKey] = ddosAddCappedSourceCount(batchSeqSources[winKey], normIP, 1)
				}
			}
		}
	}

	useTimestamps := liveTSCount > 0 && (!maxLiveTS.Before(floodCutoff) || maxLiveTS.After(minLiveTS))
	effWindowSec := defaultHTTPFloodWindowSec
	if !useTimestamps && !lastPoll.IsZero() && now.After(lastPoll) {
		elapsed := now.Sub(lastPoll)
		if elapsed > defaultHTTPFloodWindow {
			maxScale := 30 * time.Second
			if 2*pollInterval > maxScale {
				maxScale = 2 * pollInterval
			}
			if elapsed > maxScale {
				elapsed = maxScale
			}
			if sec := int((elapsed + time.Second - 1) / time.Second); sec > effWindowSec {
				effWindowSec = sec
			}
		}
	}
	ipThresh := (defaultHTTPFloodIPHits*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec
	globalThresh := (defaultHTTPFloodGlobalHits*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec
	globalCritThresh := (defaultHTTPFloodGlobalCrit*effWindowSec + defaultHTTPFloodWindowSec - 1) / defaultHTTPFloodWindowSec

	type tsBucketAcc struct {
		hits      int
		status5xx int
		status499 int
		paths     map[string]int
		sources   map[string]int
	}
	type globalTSAcc struct {
		hits      int
		errHits   int
		uniqueSet map[string]struct{}
	}
	batchByIPTS := make(map[string]map[time.Time]*tsBucketAcc)
	batchTotalHitsByIP := make(map[string]int)
	batchGlobalByTS := make(map[time.Time]*globalTSAcc)

	nowSec := now.Truncate(time.Second)
	for _, req := range floodReqs {
		bTS := now
		if useTimestamps {
			if req.hasTS {
				ts := req.rawTS
				if ts.After(now) {
					ts = now
				}
				bTS = ts.Truncate(time.Second)
			} else {
				bTS = nowSec
			}
		}
		gAcc := batchGlobalByTS[bTS]
		if gAcc == nil {
			gAcc = &globalTSAcc{uniqueSet: make(map[string]struct{}, 8)}
			batchGlobalByTS[bTS] = gAcc
		}
		gAcc.hits++
		if req.isFloodErr {
			gAcc.errHits++
		}
		gAcc.uniqueSet[req.winKey] = struct{}{}

		byTS := batchByIPTS[req.winKey]
		if byTS == nil {
			byTS = make(map[time.Time]*tsBucketAcc, 4)
			batchByIPTS[req.winKey] = byTS
		}
		acc := byTS[bTS]
		if acc == nil {
			acc = &tsBucketAcc{}
			byTS[bTS] = acc
		}
		acc.hits++
		batchTotalHitsByIP[req.winKey]++
		if req.is5xx {
			acc.status5xx++
		}
		if req.is499 {
			acc.status499++
		}
		if acc.paths == nil {
			acc.paths = make(map[string]int, 4)
		}
		if _, exists := acc.paths[req.topPath]; exists || len(acc.paths) < maxHTTPFloodPathsPerIP {
			acc.paths[req.topPath]++
		}
		if strings.ContainsRune(req.winKey, '/') {
			acc.sources = ddosAddCappedSourceCount(acc.sources, req.normIP, 1)
		}
	}

	c.mu.Lock()
	if c.httpFailWindow == nil {
		c.httpFailWindow = make(map[string][]time.Time)
	}
	if c.httpFailSources == nil {
		c.httpFailSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpTraversalWindow == nil {
		c.httpTraversalWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalSuccessWindow == nil {
		c.httpTraversalSuccessWindow = make(map[string][]time.Time)
	}
	if c.httpTraversalSources == nil {
		c.httpTraversalSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpSeqWindow == nil {
		c.httpSeqWindow = make(map[string][]timedSeqID)
	}
	if c.httpSeqSources == nil {
		c.httpSeqSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpBytesWindow == nil {
		c.httpBytesWindow = make(map[string][]timedBytes)
	}
	if c.httpBytesSources == nil {
		c.httpBytesSources = make(map[string][]ddosSourceBucket)
	}
	if c.httpReqWindow == nil {
		c.httpReqWindow = make(map[string][]httpReqBucket)
	}
	cutoff := now.Add(-window)
	if !useTimestamps && (c.lastAccessPollAt.IsZero() || now.After(c.lastAccessPollAt)) {
		c.lastAccessPollAt = now
	}

	touchedTraversal := make(map[string]int)
	batchTraversalSrcs := make(map[string]map[string]int)
	for _, item := range traversalHits {
		touchedTraversal[item.winKey] = recordWindowTimestamp(c.httpTraversalWindow, item.winKey, now, cutoff)
		if strings.ContainsRune(item.winKey, '/') {
			batchTraversalSrcs[item.winKey] = ddosAddCappedSourceCount(batchTraversalSrcs[item.winKey], item.normIP, 1)
		}
	}
	traversalAggSources := make(map[string]map[string]int, len(batchTraversalSrcs))
	for winKey, counts := range batchTraversalSrcs {
		traversalAggSources[winKey] = ddosRecordWinSourceMap(c.httpTraversalSources, winKey, now, counts, cutoff)
	}
	touchedTraversalSuccess := make(map[string]int)
	for _, item := range traversalSuccessHits {
		touchedTraversalSuccess[item.winKey] = recordWindowTimestamp(c.httpTraversalSuccessWindow, item.winKey, now, cutoff)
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
	batchHTTPFailSrcs := make(map[string]map[string]int)
	for _, item := range httpFailHits {
		touchedHTTPFails[item.winKey] = recordWindowTimestamp(c.httpFailWindow, item.winKey, now, cutoff)
		if strings.ContainsRune(item.winKey, '/') {
			batchHTTPFailSrcs[item.winKey] = ddosAddCappedSourceCount(batchHTTPFailSrcs[item.winKey], item.normIP, 1)
		}
	}
	httpFailAggSources := make(map[string]map[string]int, len(batchHTTPFailSrcs))
	for winKey, counts := range batchHTTPFailSrcs {
		httpFailAggSources[winKey] = ddosRecordWinSourceMap(c.httpFailSources, winKey, now, counts, cutoff)
	}

	bytes200ByIP := make(map[string]int64, len(batchBytes200ByIP))
	bytesAggSources := make(map[string]map[string]int, len(batchBytesSources))
	for ip, deltaBytes := range batchBytes200ByIP {
		ddosPruneAndEvictBytesWindow(c.httpBytesWindow, ip, cutoff)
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
		if counts := batchBytesSources[ip]; len(counts) > 0 {
			bytesAggSources[ip] = ddosRecordWinSourceMap(c.httpBytesSources, ip, now, counts, cutoff)
		} else if strings.ContainsRune(ip, '/') {
			bytesAggSources[ip] = ddosAggregateWinSourceMap(c.httpBytesSources, ip, cutoff)
		}
	}

	type idWindowSummary struct {
		allDistinct   map[int]struct{}
		maxPrefixHits int
		topPrefix     string
	}
	seqIDsByIP := make(map[string]idWindowSummary, len(batchSeqIDsByIP))
	seqAggSources := make(map[string]map[string]int, len(batchSeqSources))
	for ip, newHits := range batchSeqIDsByIP {
		ddosPruneAndEvictSeqWindow(c.httpSeqWindow, ip, cutoff)
		list := c.httpSeqWindow[ip]
		keep := 0
		for keep < len(list) && list[keep].ts.Before(cutoff) {
			keep++
		}
		if keep > 0 {
			list = append(list[:0], list[keep:]...)
		}
		for _, h := range newHits {
			list = append(list, timedSeqID{ts: now, id: h.id, prefix: h.prefix})
		}
		if len(list) > maxWindowEventsPerIP {
			list = list[len(list)-maxWindowEventsPerIP:]
		}
		c.httpSeqWindow[ip] = list
		distinct := make(map[int]struct{}, len(list))
		byPrefix := make(map[string]map[int]struct{})
		for _, item := range list {
			distinct[item.id] = struct{}{}
			if item.prefix != "" {
				if byPrefix[item.prefix] == nil {
					byPrefix[item.prefix] = make(map[int]struct{})
				}
				byPrefix[item.prefix][item.id] = struct{}{}
			}
		}
		maxPrefixHits := 0
		topPrefix := ""
		for pfx, pIDs := range byPrefix {
			if len(pIDs) > maxPrefixHits || (len(pIDs) == maxPrefixHits && pfx < topPrefix) {
				maxPrefixHits = len(pIDs)
				topPrefix = pfx
			}
		}
		seqIDsByIP[ip] = idWindowSummary{
			allDistinct:   distinct,
			maxPrefixHits: maxPrefixHits,
			topPrefix:     topPrefix,
		}
		if counts := batchSeqSources[ip]; len(counts) > 0 {
			seqAggSources[ip] = ddosRecordWinSourceMap(c.httpSeqSources, ip, now, counts, cutoff)
		}
	}

	type perIPFloodSummary struct {
		winKey    string
		hits      int
		status5xx int
		status499 int
		topPath   string
		windowSec int
		sources   map[string]int
	}
	type globalFloodSummary struct {
		totalHits int
		errHits   int
		uniqueIPs int
		windowSec int
		topIPs    []map[string]any
	}
	var perIPFloods []perIPFloodSummary
	var globalFlood *globalFloodSummary

	if len(floodReqs) > 0 {
		evalPruneCutoff := floodCutoff
		if useTimestamps {
			minEval := minLiveTS.Truncate(time.Second).Add(-defaultHTTPFloodWindow)
			if minEval.Before(evalPruneCutoff) {
				evalPruneCutoff = minEval
			}
			floodCutoff = nowSec.Add(-defaultHTTPFloodWindow)
		}

		// Build sorted incoming global buckets and merge into c.httpGlobalWindow.
		globalTSList := make([]time.Time, 0, len(batchGlobalByTS))
		for ts := range batchGlobalByTS {
			globalTSList = append(globalTSList, ts)
		}
		sort.Slice(globalTSList, func(i, j int) bool { return globalTSList[i].Before(globalTSList[j]) })
		incomingGlobal := make([]httpGlobalReqBucket, 0, len(globalTSList))
		for _, ts := range globalTSList {
			gAcc := batchGlobalByTS[ts]
			incomingGlobal = append(incomingGlobal, httpGlobalReqBucket{
				ts:        ts,
				hits:      gAcc.hits,
				errHits:   gAcc.errHits,
				uniqueIPs: len(gAcc.uniqueSet),
			})
		}
		c.httpGlobalWindow = ddosMergeGlobalReqBuckets(c.httpGlobalWindow, incomingGlobal, evalPruneCutoff)

		// Expired-first prune once per batch when approaching/exceeding map cap.
		if len(c.httpReqWindow)+len(batchByIPTS) > maxTrackedWindowIPs {
			ddosPruneExpiredReqWindow(c.httpReqWindow, evalPruneCutoff)
		}

		type batchKV struct {
			ip   string
			hits int
			byTS map[time.Time]*tsBucketAcc
		}
		batchList := make([]batchKV, 0, len(batchByIPTS))
		for ip, byTS := range batchByIPTS {
			batchList = append(batchList, batchKV{ip: ip, hits: batchTotalHitsByIP[ip], byTS: byTS})
		}
		// Under a massive botnet (>4096 distinct IPs in one poll), prioritize highest-volume IPs
		// so heavy hitters are never lost and map size stays strictly bounded.
		if len(batchList) > maxTrackedWindowIPs {
			sort.Slice(batchList, func(i, j int) bool {
				if batchList[i].hits != batchList[j].hits {
					return batchList[i].hits > batchList[j].hits
				}
				return batchList[i].ip < batchList[j].ip
			})
			batchList = batchList[:maxTrackedWindowIPs]
		}

		evictBatchTarget := maxTrackedWindowIPs - max(1, maxTrackedWindowIPs/8)
		for _, item := range batchList {
			ip := item.ip
			if _, exists := c.httpReqWindow[ip]; !exists && len(c.httpReqWindow) >= maxTrackedWindowIPs {
				ddosEvictReqWindowBatch(c.httpReqWindow, evictBatchTarget)
			}

			tsKeys := make([]time.Time, 0, len(item.byTS))
			for ts := range item.byTS {
				tsKeys = append(tsKeys, ts)
			}
			sort.Slice(tsKeys, func(i, j int) bool { return tsKeys[i].Before(tsKeys[j]) })
			incoming := make([]httpReqBucket, 0, len(tsKeys))
			for _, ts := range tsKeys {
				acc := item.byTS[ts]
				topPath := "/"
				topPathN := 0
				for p, cnt := range acc.paths {
					if cnt > topPathN || (cnt == topPathN && p < topPath) {
						topPath = p
						topPathN = cnt
					}
				}
				incoming = append(incoming, httpReqBucket{
					ts:        ts,
					hits:      acc.hits,
					status5xx: acc.status5xx,
					status499: acc.status499,
					topPath:   topPath,
					topPathN:  topPathN,
					sources:   acc.sources,
				})
			}

			list := ddosMergeReqBuckets(c.httpReqWindow[ip], incoming, evalPruneCutoff)
			c.httpReqWindow[ip] = list

			// Evaluate sliding 10-second peak window (or full single untimestamped window).
			winLen := defaultHTTPFloodWindow
			if !useTimestamps && effWindowSec > defaultHTTPFloodWindowSec {
				winLen = time.Duration(effWindowSec) * time.Second
			}
			bestHits := 0
			bestL, bestR := 0, -1
			left := 0
			wHits := 0
			for right := 0; right < len(list); right++ {
				wHits += list[right].hits
				winCut := list[right].ts.Add(-winLen)
				for left < right && !list[left].ts.After(winCut) {
					wHits -= list[left].hits
					left++
				}
				if wHits >= ipThresh && wHits > bestHits {
					bestHits = wHits
					bestL = left
					bestR = right
				}
			}
			if bestR >= bestL && bestHits >= ipThresh {
				total5xx := 0
				total499 := 0
				pathCounts := make(map[string]int, bestR-bestL+1)
				var winSources map[string]int
				for i := bestL; i <= bestR; i++ {
					b := list[i]
					total5xx += b.status5xx
					total499 += b.status499
					if b.topPath != "" {
						pathCounts[b.topPath] += b.topPathN
					}
					if len(b.sources) > 0 {
						winSources = ddosMergeSourceCounts(winSources, b.sources)
					}
				}
				winTopPath := "/"
				winTopPathN := 0
				for p, cnt := range pathCounts {
					if cnt > winTopPathN || (cnt == winTopPathN && p < winTopPath) {
						winTopPath = p
						winTopPathN = cnt
					}
				}
				perIPFloods = append(perIPFloods, perIPFloodSummary{
					winKey:    ip,
					hits:      bestHits,
					status5xx: total5xx,
					status499: total499,
					topPath:   winTopPath,
					windowSec: effWindowSec,
					sources:   winSources,
				})
			}
		}

		// Evaluate host-wide / distributed L7 DDoS over the 10-second sliding window.
		gWinLen := defaultHTTPFloodWindow
		if !useTimestamps && effWindowSec > defaultHTTPFloodWindowSec {
			gWinLen = time.Duration(effWindowSec) * time.Second
		}
		gBestHits := 0
		gBestErr := 0
		gBestMaxBatchUnique := 0
		var gBestEndTS time.Time
		gLeft := 0
		gHits := 0
		gErr := 0
		for gRight := 0; gRight < len(c.httpGlobalWindow); gRight++ {
			gb := c.httpGlobalWindow[gRight]
			gHits += gb.hits
			gErr += gb.errHits
			gCut := gb.ts.Add(-gWinLen)
			for gLeft < gRight && !c.httpGlobalWindow[gLeft].ts.After(gCut) {
				gHits -= c.httpGlobalWindow[gLeft].hits
				gErr -= c.httpGlobalWindow[gLeft].errHits
				gLeft++
			}
			qualifies := gHits >= globalCritThresh || (gHits >= globalThresh && gErr*100 >= gHits*defaultHTTPFloodErrorPct)
			if qualifies && gHits >= gBestHits {
				gBestHits = gHits
				gBestErr = gErr
				gBestEndTS = gb.ts
				maxU := 0
				for idx := gLeft; idx <= gRight; idx++ {
					if c.httpGlobalWindow[idx].uniqueIPs > maxU {
						maxU = c.httpGlobalWindow[idx].uniqueIPs
					}
				}
				gBestMaxBatchUnique = maxU
			}
		}

		if gBestHits >= globalThresh {
			type ipHitRank struct {
				ip   string
				hits int
			}
			gStartCut := gBestEndTS.Add(-gWinLen)
			ranked := make([]ipHitRank, 0, len(c.httpReqWindow))
			for ip, list := range c.httpReqWindow {
				sum := 0
				for _, b := range list {
					if b.ts.After(gStartCut) && !b.ts.After(gBestEndTS) {
						sum += b.hits
					}
				}
				if sum > 0 {
					ranked = append(ranked, ipHitRank{ip: ip, hits: sum})
				}
			}
			uniqueIPs := len(ranked)
			if gBestMaxBatchUnique > uniqueIPs {
				uniqueIPs = gBestMaxBatchUnique
			}
			if uniqueIPs >= defaultHTTPFloodGlobalIPs {
				sort.Slice(ranked, func(i, j int) bool {
					if ranked[i].hits != ranked[j].hits {
						return ranked[i].hits > ranked[j].hits
					}
					return ranked[i].ip < ranked[j].ip
				})
				if len(ranked) > 5 {
					ranked = ranked[:5]
				}
				topIPs := make([]map[string]any, 0, len(ranked))
				for _, r := range ranked {
					topIPs = append(topIPs, map[string]any{
						"ip":   r.ip,
						"hits": r.hits,
					})
				}
				globalFlood = &globalFloodSummary{
					totalHits: gBestHits,
					errHits:   gBestErr,
					uniqueIPs: uniqueIPs,
					windowSec: effWindowSec,
					topIPs:    topIPs,
				}
			}
		}

		// Final expiry prune to floodCutoff so idle/old buckets never linger past 10s.
		ddosPruneExpiredReqWindow(c.httpReqWindow, floodCutoff)
		c.httpGlobalWindow = ddosMergeGlobalReqBuckets(c.httpGlobalWindow, nil, floodCutoff)
	}
	c.mu.Unlock()

	var signals []core.Signal
	sort.Slice(perIPFloods, func(i, j int) bool { return perIPFloods[i].winKey < perIPFloods[j].winKey })
	for _, pf := range perIPFloods {
		raw := map[string]any{
			"rps":        round2(float64(pf.hits) / float64(pf.windowSec)),
			"hits":       pf.hits,
			"window_sec": pf.windowSec,
			"status_5xx": pf.status5xx,
			"status_499": pf.status499,
			"top_path":   pf.topPath,
		}
		reportIP := ddosPopulateIPRawData(raw, pf.winKey, pf.sources)
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("http_flood:%s:%s", c.nodeID, pf.winKey),
			Title:          fmt.Sprintf("L7 HTTP flood from %s (%d req/%ds)", reportIP, pf.hits, pf.windowSec),
			Severity:       core.SeverityHigh,
			ForceImmediate: true,
			RawData:        raw,
			TS:             now,
		})
	}
	if globalFlood != nil {
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("http_flood:%s:global", c.nodeID),
			Title:          fmt.Sprintf("Distributed L7 HTTP flood on %s (%d req/%ds, %d IPs)", c.nodeID, globalFlood.totalHits, globalFlood.windowSec, globalFlood.uniqueIPs),
			Severity:       core.SeverityCritical,
			ForceImmediate: true,
			RawData: map[string]any{
				"total_hits": globalFlood.totalHits,
				"unique_ips": globalFlood.uniqueIPs,
				"error_pct":  round2(float64(globalFlood.errHits) * 100.0 / float64(globalFlood.totalHits)),
				"top_ips":    globalFlood.topIPs,
				"window_sec": globalFlood.windowSec,
			},
			TS: now,
		})
	}
	for winKey, cnt := range touchedTraversal {
		successHits := touchedTraversalSuccess[winKey]
		sev := core.SeverityInfo
		switch {
		case successHits > 0:
			sev = core.SeverityHigh
		case cnt >= 50:
			sev = core.SeverityHigh
		case cnt >= 10:
			sev = core.SeverityWarn
		}
		raw := map[string]any{
			"hits":         cnt,
			"success_hits": successHits,
			"window_sec":   int(window.Seconds()),
		}
		reportIP := ddosPopulateIPRawData(raw, winKey, traversalAggSources[winKey])
		signals = append(signals, core.Signal{
			Source:         "ddos_logs",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("path_traversal:%s:%s", c.nodeID, winKey),
			Title:          fmt.Sprintf("Path traversal attempts from %s (%d hits)", reportIP, cnt),
			Severity:       sev,
			ForceImmediate: successHits > 0,
			RawData:        raw,
			TS:             now,
		})
	}
	for winKey, cnt := range touchedHTTPFails {
		if cnt < httpFailThresh {
			continue
		}
		sev := core.SeverityWarn
		if cnt >= httpFailThresh*3 {
			sev = core.SeverityHigh
		}
		raw := map[string]any{
			"failures":   cnt,
			"window_sec": int(window.Seconds()),
		}
		reportIP := ddosPopulateIPRawData(raw, winKey, httpFailAggSources[winKey])
		signals = append(signals, core.Signal{
			Source:      "ddos_logs",
			NodeID:      c.nodeID,
			Fingerprint: fmt.Sprintf("http_brute:%s:%s", c.nodeID, winKey),
			Title:       fmt.Sprintf("HTTP auth brute-force from %s (%d 401/403 responses)", reportIP, cnt),
			Severity:    sev,
			RawData:     raw,
			TS:          now,
		})
	}
	for winKey, sum := range seqIDsByIP {
		seqMatch := len(sum.allDistinct) >= ddosIDPrefixSweepMin && hasSequentialRun(sum.allDistinct, 8)
		prefixSweepMatch := sum.maxPrefixHits >= ddosIDPrefixSweepMin
		if seqMatch || prefixSweepMatch {
			raw := map[string]any{
				"distinct_ids": len(sum.allDistinct),
				"bytes_200":    bytes200ByIP[winKey],
			}
			if sum.topPrefix != "" {
				raw["prefix"] = sum.topPrefix
				raw["prefix_distinct_ids"] = sum.maxPrefixHits
			}
			reportIP := ddosPopulateIPRawData(raw, winKey, seqAggSources[winKey])
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("id_enum:%s:%s", c.nodeID, winKey),
				Title:       fmt.Sprintf("ID enumeration from %s (%d distinct IDs)", reportIP, len(sum.allDistinct)),
				Severity:    core.SeverityHigh,
				RawData:     raw,
				TS:          now,
			})
		}
	}
	for winKey, totalBytes := range bytes200ByIP {
		if totalBytes >= 100<<20 { // >= 100 MB within 5-minute sliding window
			raw := map[string]any{"bytes_200": totalBytes, "window_sec": int(window.Seconds())}
			reportIP := ddosPopulateIPRawData(raw, winKey, bytesAggSources[winKey])
			signals = append(signals, core.Signal{
				Source:      "ddos_logs",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("high_egress:%s:%s", c.nodeID, winKey),
				Title:       fmt.Sprintf("High 200/206 egress to %s (%.1f MB)", reportIP, float64(totalBytes)/(1<<20)),
				Severity:    core.SeverityWarn,
				RawData:     raw,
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
			Severity:    core.SeverityWarn,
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
