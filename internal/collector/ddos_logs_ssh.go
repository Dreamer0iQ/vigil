package collector

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"vigil/internal/core"
	"vigil/internal/execsafe"
)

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
	cmd, err := execsafe.CommandContext(jctx, []string{"journalctl"}, "journalctl", "-t", "sshd", "-t", "sshd-session", "--since", "-2m", "-n", "5000", "--no-pager", "-o", "short-iso")
	if err != nil {
		return nil, err
	}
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

// SeedOwnerIPsFromRecentLogs silently replays recent "Accepted publickey" lines from
// configured auth logs and journald into Guard on startup so restarts never forget active
// owner SSH session IPs without emitting new login signals or alerts.
func (c *DDOSLogsCollector) SeedOwnerIPsFromRecentLogs(ctx context.Context) {
	if c == nil || c.guard == nil {
		return
	}
	proc, ok := c.guard.(SSHLogProcessor)
	if !ok {
		return
	}
	const tailWindow = 256 * 1024

	c.mu.Lock()
	authPaths := append([]string(nil), c.authLogPaths...)
	customJournal := c.journalCmdFn != nil
	c.mu.Unlock()

	scanLines := func(r io.Reader, skipFirstPartial bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 16*1024), tailWindow)
		first := true
		for sc.Scan() {
			if first && skipFirstPartial {
				first = false
				continue
			}
			first = false
			line := sc.Text()
			if strings.Contains(line, "Accepted publickey") {
				_, _, _ = proc.ProcessSSHLogLine(line)
			}
		}
	}

	for _, p := range authPaths {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." {
			continue
		}
		f, err := os.Open(clean) // #nosec G304 -- authLogPaths come from daemon configuration or OS defaults
		if err != nil {
			continue
		}
		fi, statErr := f.Stat()
		skipFirst := false
		if statErr == nil && fi.Size() > tailWindow {
			if _, seekErr := f.Seek(-tailWindow, io.SeekEnd); seekErr == nil {
				skipFirst = true
			}
		}
		scanLines(f, skipFirst)
		_ = f.Close()
	}

	if customJournal {
		return
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		return
	}
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	jctx, cancel := context.WithTimeout(baseCtx, 3*time.Second)
	defer cancel()
	// #nosec G204 -- fixed binary name and constant flags
	cmd, err := execsafe.CommandContext(jctx, []string{"journalctl"}, "journalctl", "-t", "sshd", "-t", "sshd-session", "--since", "-24h", "-n", "2000", "--no-pager", "-o", "short-iso")
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	out, _ := io.ReadAll(io.LimitReader(stdout, ddosMaxJournalOutputBytes))
	if len(out) >= ddosMaxJournalOutputBytes {
		cancel()
	}
	_ = cmd.Wait()
	if len(out) > 0 {
		scanLines(bytes.NewReader(out), false)
	}
}
