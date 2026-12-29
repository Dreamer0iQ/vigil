package collector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"vigil/internal/core"
	"vigil/internal/execsafe"
	"vigil/internal/policy"
)

const (
	defaultCronInterval    = 5 * time.Minute
	cronMaxFileBytes       = 256 * 1024 // 256 KiB cap per crontab file
	cronMaxScriptInspect   = cronMaxFileBytes
	cronMaxEntries         = 500 // total collected cron/timer entries cap
	cronTimerMinReserve    = 100 // guaranteed capacity reserved for systemd timers
	cronMaxCommandChars    = 512 // redacted command display cap
	cronSystemctlTimeout   = 5 * time.Second
	cronMaxSystemctlOutput = 2 * 1024 * 1024 // 2 MiB cap on systemctl stdout
)

// CronCollector discovers scheduled cron jobs and systemd timers, flags
// high-risk persistence or execution patterns, and redacts embedded secrets.
type CronCollector struct {
	mu        sync.RWMutex
	nodeID    string
	interval  time.Duration
	latest    []core.CronJob
	latestAt  time.Time
	hasLatest bool
	nowFn     func() time.Time
	redactor  *policy.Redactor

	// Injectable paths and command hooks for deterministic testing.
	crontabFiles        []string
	cronDirs            []string
	cronPeriodDirs      map[string]string
	spoolDirs           []string
	systemdListTimersFn func(ctx context.Context) (string, error)
	systemdShowUnitFn   func(ctx context.Context, units []string) (string, error)
	selfExeMatchFn      func(path string) bool
}

var _ core.Collector = (*CronCollector)(nil)

// NewCronCollector creates a CronCollector with safe defaults and a 5-minute
// default polling interval when interval <= 0.
func NewCronCollector(nodeID string, interval time.Duration) *CronCollector {
	if interval <= 0 {
		interval = defaultCronInterval
	}
	return &CronCollector{
		nodeID:   nodeID,
		interval: interval,
		nowFn:    time.Now,
		redactor: policy.NewRedactor(),
		crontabFiles: []string{
			"/etc/crontab",
		},
		cronDirs: []string{
			"/etc/cron.d",
		},
		cronPeriodDirs: map[string]string{
			"/etc/cron.hourly":  "@hourly",
			"/etc/cron.daily":   "@daily",
			"/etc/cron.weekly":  "@weekly",
			"/etc/cron.monthly": "@monthly",
		},
		spoolDirs: []string{
			"/var/spool/cron/crontabs",
			"/var/spool/cron",
		},
		systemdListTimersFn: defaultSystemdListTimers,
		systemdShowUnitFn:   defaultSystemdShowUnits,
		selfExeMatchFn: func(path string) bool {
			return sameFileIdentity("/proc/self/exe", path)
		},
	}
}

// Name returns the collector identifier.
func (c *CronCollector) Name() string { return "cron" }

// Interval returns the polling interval.
func (c *CronCollector) Interval() time.Duration { return c.interval }

// Collect scans cron files, periodic scripts, user spools, and systemd timers,
// refreshes the cached snapshot, and emits SeverityHigh signals for suspicious entries.
func (c *CronCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	jobs := c.scan(ctx)

	c.mu.Lock()
	now := c.nowFn().UTC()
	c.latest = cloneCronJobs(jobs)
	c.latestAt = now
	c.hasLatest = true
	nodeID := c.nodeID
	c.mu.Unlock()

	var signals []core.Signal
	seenFP := make(map[string]struct{})
	for _, job := range jobs {
		if !job.Suspicious {
			continue
		}
		fp := fmt.Sprintf("cron_suspicious:%s:%s", nodeID, cronJobShortHash(job))
		if _, dup := seenFP[fp]; dup {
			continue
		}
		seenFP[fp] = struct{}{}

		title := fmt.Sprintf("Suspicious %s job (%s)", job.Kind, job.Source)
		if job.RiskReason != "" {
			title = fmt.Sprintf("Suspicious %s job (%s): %s", job.Kind, job.Source, job.RiskReason)
		}
		raw := map[string]any{
			"kind":        job.Kind,
			"source":      job.Source,
			"schedule":    job.Schedule,
			"user":        job.User,
			"command":     job.Command,
			"risk_reason": job.RiskReason,
		}
		if job.FilePath != "" {
			raw["file_path"] = job.FilePath
		}
		if job.NextRun != "" {
			raw["next_run"] = job.NextRun
		}
		signals = append(signals, core.Signal{
			Source:      "cron",
			NodeID:      nodeID,
			Fingerprint: fp,
			Title:       title,
			Severity:    core.SeverityHigh,
			RawData:     raw,
			TS:          now,
		})
	}
	return signals, nil
}

// Snapshot returns the current node's discovered cron jobs and systemd timers.
// If Collect has populated a fresh cache within the collector interval, it returns
// a defensive copy of the cached snapshot; otherwise it performs a bounded scan.
func (c *CronCollector) Snapshot(ctx context.Context) []core.CronJob {
	if c == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.RLock()
	if c.hasLatest && c.nowFn().UTC().Sub(c.latestAt) < c.interval {
		out := cloneCronJobs(c.latest)
		c.mu.RUnlock()
		return out
	}
	c.mu.RUnlock()

	jobs := c.scan(ctx)

	c.mu.Lock()
	c.latest = cloneCronJobs(jobs)
	c.latestAt = c.nowFn().UTC()
	c.hasLatest = true
	c.mu.Unlock()

	return cloneCronJobs(jobs)
}

func cloneCronJobs(in []core.CronJob) []core.CronJob {
	if len(in) == 0 {
		return []core.CronJob{}
	}
	out := make([]core.CronJob, len(in))
	copy(out, in)
	return out
}

func (c *CronCollector) scan(ctx context.Context) []core.CronJob {
	c.mu.RLock()
	nodeID := c.nodeID
	redactor := c.redactor
	crontabFiles := append([]string(nil), c.crontabFiles...)
	cronDirs := append([]string(nil), c.cronDirs...)
	periodDirs := make(map[string]string, len(c.cronPeriodDirs))
	for k, v := range c.cronPeriodDirs {
		periodDirs[k] = v
	}
	spoolDirs := append([]string(nil), c.spoolDirs...)
	listTimersFn := c.systemdListTimersFn
	showUnitFn := c.systemdShowUnitFn
	selfExeMatchFn := c.selfExeMatchFn
	c.mu.RUnlock()

	if redactor == nil {
		redactor = policy.NewRedactor()
	}

	jobs := make([]core.CronJob, 0, 32)
	seenJobs := make(map[string]struct{})
	addJobCapped := func(job core.CronJob, limit int) bool {
		if len(jobs) >= limit {
			return false
		}
		fileKey := job.FilePath
		if fileKey == "" {
			fileKey = job.Source
		}
		key := job.Kind + "\x00" + fileKey + "\x00" + job.Schedule + "\x00" + job.User + "\x00" + job.Command
		if _, dup := seenJobs[key]; dup {
			return true
		}
		seenJobs[key] = struct{}{}
		jobs = append(jobs, job)
		return len(jobs) < limit
	}

	cronCap := cronMaxEntries
	if listTimersFn != nil && cronMaxEntries > cronTimerMinReserve {
		cronCap = cronMaxEntries - cronTimerMinReserve
	}

cronLoop:
	for {
		// 1. System crontabs (e.g. /etc/crontab) — 6th field is user.
		for _, path := range crontabFiles {
			if ctx.Err() != nil {
				return jobs
			}
			if len(jobs) >= cronCap {
				break cronLoop
			}
			for _, job := range parseCrontabFile(path, nodeID, "", true, redactor) {
				if !addJobCapped(job, cronCap) {
					break cronLoop
				}
			}
		}

		// 2. System cron.d directories (e.g. /etc/cron.d/*) — 6th field is user.
		for _, dir := range cronDirs {
			if ctx.Err() != nil {
				return jobs
			}
			if len(jobs) >= cronCap {
				break cronLoop
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if ctx.Err() != nil {
					return jobs
				}
				if len(jobs) >= cronCap {
					break cronLoop
				}
				if shouldSkipCronDirEntry(entry, false) {
					continue
				}
				fullPath := filepath.Join(dir, entry.Name())
				for _, job := range parseCrontabFile(fullPath, nodeID, "", true, redactor) {
					if !addJobCapped(job, cronCap) {
						break cronLoop
					}
				}
			}
		}

		// 3. Periodic script directories (/etc/cron.{hourly,daily,weekly,monthly}/*).
		sortedPeriodDirs := make([]string, 0, len(periodDirs))
		for dir := range periodDirs {
			sortedPeriodDirs = append(sortedPeriodDirs, dir)
		}
		sort.Strings(sortedPeriodDirs)
		for _, dir := range sortedPeriodDirs {
			if ctx.Err() != nil {
				return jobs
			}
			if len(jobs) >= cronCap {
				break cronLoop
			}
			schedule := periodDirs[dir]
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if ctx.Err() != nil {
					return jobs
				}
				if len(jobs) >= cronCap {
					break cronLoop
				}
				if shouldSkipCronDirEntry(entry, false) {
					continue
				}
				fullPath := filepath.Join(dir, entry.Name())
				scriptBody, ok := readBoundedRegularFile(fullPath, cronMaxScriptInspect)
				if !ok {
					continue
				}
				suspicious, reason := analyzeCronRisk("", stripShellComments(scriptBody))
				redactedCmd := sanitizeCronCommand(fullPath, redactor)
				job := core.CronJob{
					NodeID:     nodeID,
					Kind:       "cron",
					Source:     fullPath,
					Schedule:   schedule,
					User:       "root",
					Command:    redactedCmd,
					FilePath:   fullPath,
					Suspicious: suspicious,
					RiskReason: reason,
				}
				if !addJobCapped(job, cronCap) {
					break cronLoop
				}
			}
		}

		// 4. User spool crontabs (/var/spool/cron/crontabs/*, /var/spool/cron/*).
		for _, dir := range spoolDirs {
			if ctx.Err() != nil {
				return jobs
			}
			if len(jobs) >= cronCap {
				break cronLoop
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, entry := range entries {
				if ctx.Err() != nil {
					return jobs
				}
				if len(jobs) >= cronCap {
					break cronLoop
				}
				if shouldSkipCronDirEntry(entry, true) {
					continue
				}
				fullPath := filepath.Join(dir, entry.Name())
				user := entry.Name()
				for _, job := range parseCrontabFile(fullPath, nodeID, user, false, redactor) {
					if !addJobCapped(job, cronCap) {
						break cronLoop
					}
				}
			}
		}
		break
	}

	// 5. Systemd timers (bounded 5s, gracefully skipped when unavailable).
	if ctx.Err() == nil && len(jobs) < cronMaxEntries && listTimersFn != nil {
		timerJobs := collectSystemdTimers(ctx, nodeID, listTimersFn, showUnitFn, redactor, cronMaxEntries-len(jobs))
		for _, job := range timerJobs {
			if isVerifiedSelfDeadmanTimer(job, selfExeMatchFn) {
				job.Suspicious = false
				job.RiskReason = ""
			}
			if !addJobCapped(job, cronMaxEntries) {
				return jobs
			}
		}
	}

	return jobs
}

func shouldSkipCronDirEntry(entry os.DirEntry, isSpool bool) bool {
	if entry == nil {
		return true
	}
	// Never follow symlinks or read subdirectories/devices/FIFOs.
	if !entry.Type().IsRegular() {
		return true
	}
	name := entry.Name()
	if name == "" || strings.HasPrefix(name, ".") {
		return true
	}
	if isSpool && strings.HasPrefix(name, "tmp.") {
		return true
	}
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, "~") ||
		strings.Contains(lower, ".dpkg-") ||
		strings.Contains(lower, ".ucf-") ||
		strings.HasSuffix(lower, ".rpmsave") ||
		strings.HasSuffix(lower, ".rpmnew") ||
		strings.HasSuffix(lower, ".rpmorig") ||
		strings.HasSuffix(lower, ".bak") ||
		strings.HasSuffix(lower, ".swp") ||
		strings.HasSuffix(lower, ".swo") ||
		strings.HasSuffix(lower, ".tmp") {
		return true
	}
	return false
}

func readBoundedRegularFile(path string, maxBytes int64) (string, bool) {
	f, err := openRegularReadOnly(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", false
	}
	return string(data), true
}

func parseCrontabFile(path, nodeID, defaultUser string, hasUserField bool, redactor *policy.Redactor) []core.CronJob {
	content, ok := readBoundedRegularFile(path, cronMaxFileBytes)
	if !ok {
		return nil
	}
	return parseCrontabContent(content, path, nodeID, defaultUser, hasUserField, redactor)
}

var cronSpecialSchedules = map[string]string{
	"@reboot":   "@reboot",
	"@yearly":   "@yearly",
	"@annually": "@annually",
	"@monthly":  "@monthly",
	"@weekly":   "@weekly",
	"@daily":    "@daily",
	"@midnight": "@midnight",
	"@hourly":   "@hourly",
}

func parseCrontabContent(content, path, nodeID, defaultUser string, hasUserField bool, redactor *policy.Redactor) []core.CronJob {
	var jobs []core.CronJob
	lines := strings.Split(content, "\n")
	for _, rawLine := range lines {
		if len(jobs) >= cronMaxEntries {
			break
		}
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if isEnv, envSusp, envReason := analyzeCronEnvLine(line); isEnv {
			if envSusp {
				user := defaultUser
				if user == "" {
					user = "root"
				}
				jobs = append(jobs, core.CronJob{
					NodeID:     nodeID,
					Kind:       "cron",
					Source:     path,
					Schedule:   "@env",
					User:       user,
					Command:    sanitizeCronCommand(line, redactor),
					FilePath:   path,
					Suspicious: true,
					RiskReason: envReason,
				})
			}
			continue
		}

		schedule, user, rawCmd, ok := parseCronLine(line, defaultUser, hasUserField)
		if !ok {
			continue
		}

		suspicious, reason := analyzeCronRisk(rawCmd, "")
		redactedCmd := sanitizeCronCommand(rawCmd, redactor)
		jobs = append(jobs, core.CronJob{
			NodeID:     nodeID,
			Kind:       "cron",
			Source:     path,
			Schedule:   schedule,
			User:       user,
			Command:    redactedCmd,
			FilePath:   path,
			Suspicious: suspicious,
			RiskReason: reason,
		})
	}
	return jobs
}

func analyzeCronEnvLine(line string) (isEnv, suspicious bool, reason string) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return false, false, ""
	}
	key := strings.TrimSpace(line[:eq])
	if key == "" {
		return false, false, ""
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		isLetter := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isLetter {
			return false, false, ""
		}
		if i > 0 && !isLetter && !isDigit {
			return false, false, ""
		}
	}

	val := strings.TrimSpace(line[eq+1:])
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = strings.TrimSpace(val[1 : len(val)-1])
	}

	var reasons []string
	addReason := func(r string) {
		for _, ex := range reasons {
			if ex == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	upperKey := strings.ToUpper(key)
	switch upperKey {
	case "LD_PRELOAD":
		if val != "" {
			addReason("LD_PRELOAD env injection")
		}
	case "LD_LIBRARY_PATH":
		if val != "" && hasSuspiciousLDLibraryPath(val) {
			addReason("suspicious LD_LIBRARY_PATH env")
		}
	case "BASH_ENV", "ENV", "PROMPT_COMMAND", "ZDOTDIR":
		if val != "" {
			addReason(fmt.Sprintf("shell hook env injection (%s)", upperKey))
		}
	case "PYTHONPATH", "NODE_OPTIONS", "PERL5OPT", "PERL5LIB", "RUBYOPT":
		if val != "" {
			addReason(fmt.Sprintf("interpreter preload env (%s)", upperKey))
		}
	case "SHELL":
		if val != "" && !isStandardCronShell(val) {
			addReason("non-standard cron SHELL")
		}
	case "PATH":
		if hasUnsafeCronPATH(val) {
			addReason("unsafe cron PATH")
		}
	}

	if rSusp, rReason := analyzeCronRisk(line, ""); rSusp {
		for _, part := range strings.Split(rReason, "; ") {
			if part != "" {
				addReason(part)
			}
		}
	}

	if len(reasons) == 0 {
		return true, false, ""
	}
	return true, true, strings.Join(reasons, "; ")
}

func isStandardCronShell(val string) bool {
	switch strings.TrimSpace(val) {
	case "/bin/sh", "/usr/bin/sh",
		"/bin/bash", "/usr/bin/bash",
		"/bin/dash", "/usr/bin/dash",
		"/bin/zsh", "/usr/bin/zsh":
		return true
	default:
		return false
	}
}

func isUnsafeCronDirPrefix(seg string) bool {
	for _, pfx := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root"} {
		if seg == pfx || strings.HasPrefix(seg, pfx+"/") {
			return true
		}
	}
	return false
}

func hasUnsafeCronPATH(val string) bool {
	if val == "" {
		return true
	}
	for _, seg := range strings.Split(val, ":") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || !strings.HasPrefix(seg, "/") {
			return true
		}
		if isUnsafeCronDirPrefix(seg) {
			return true
		}
	}
	return false
}

func hasSuspiciousLDLibraryPath(val string) bool {
	for _, seg := range strings.Split(val, ":") {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || !strings.HasPrefix(seg, "/") || isUnsafeCronDirPrefix(seg) {
			return true
		}
		allowed := false
		for _, std := range []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"} {
			if seg == std || strings.HasPrefix(seg, std+"/") {
				allowed = true
				break
			}
		}
		if !allowed {
			return true
		}
	}
	return false
}

func parseCronLine(line, defaultUser string, hasUserField bool) (schedule, user, cmd string, ok bool) {
	if strings.HasPrefix(line, "@") {
		need := 1
		if hasUserField {
			need = 2
		}
		tokens, rest, matched := splitLeadingTokens(line, need)
		if !matched || rest == "" {
			return "", "", "", false
		}
		canon, validSpecial := cronSpecialSchedules[strings.ToLower(tokens[0])]
		if !validSpecial {
			return "", "", "", false
		}
		schedule = canon
		if hasUserField {
			user = tokens[1]
		} else {
			user = defaultUser
		}
		if !isValidCronUser(user) {
			return "", "", "", false
		}
		return schedule, user, rest, true
	}

	need := 5
	if hasUserField {
		need = 6
	}
	tokens, rest, matched := splitLeadingTokens(line, need)
	if !matched || rest == "" {
		return "", "", "", false
	}
	for i := 0; i < 5; i++ {
		if !isValidCronField(tokens[i], i == 0) {
			return "", "", "", false
		}
	}
	schedule = strings.Join(tokens[:5], " ")
	if hasUserField {
		user = tokens[5]
	} else {
		user = defaultUser
	}
	if !isValidCronUser(user) {
		return "", "", "", false
	}
	return schedule, user, rest, true
}

func splitLeadingTokens(line string, count int) ([]string, string, bool) {
	tokens := make([]string, 0, count)
	i := 0
	n := len(line)
	for len(tokens) < count {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			return nil, "", false
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		tokens = append(tokens, line[start:i])
	}
	for i < n && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return tokens, strings.TrimSpace(line[i:]), true
}

func isValidCronField(tok string, isMinute bool) bool {
	if tok == "" || len(tok) > 64 {
		return false
	}
	if isMinute {
		c0 := tok[0]
		if c0 != '*' && (c0 < '0' || c0 > '9') {
			return false
		}
	}
	for i := 0; i < len(tok); i++ {
		ch := tok[i]
		valid := (ch >= '0' && ch <= '9') ||
			(ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			ch == '*' || ch == '/' || ch == '-' || ch == ',' || ch == '?' || ch == '#'
		if !valid {
			return false
		}
	}
	return true
}

func isValidCronUser(user string) bool {
	if user == "" || len(user) > 128 {
		return false
	}
	if strings.ContainsAny(user, "/ \t\r\n") {
		return false
	}
	return true
}

type cronTimerRow struct {
	timerUnit     string
	activatesUnit string
	nextRun       string
}

type systemdUnitInfo struct {
	id        string
	user      string
	execStart string
}

var reSystemdNextTimestamp = regexp.MustCompile(`^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+)?\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\s+[A-Za-z0-9_+:-]+)?`)

func collectSystemdTimers(
	ctx context.Context,
	nodeID string,
	listTimersFn func(ctx context.Context) (string, error),
	showUnitFn func(ctx context.Context, units []string) (string, error),
	redactor *policy.Redactor,
	limit int,
) []core.CronJob {
	if limit <= 0 {
		return nil
	}
	out, err := listTimersFn(ctx)
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}

	rows := parseSystemdListTimers(out, limit)
	if len(rows) == 0 {
		return nil
	}

	unitsToShow := make([]string, 0, len(rows))
	seenUnit := make(map[string]struct{}, len(rows))
	for _, row := range rows {
		if row.activatesUnit == "" || !isSafeSystemdUnitName(row.activatesUnit) {
			continue
		}
		if _, dup := seenUnit[row.activatesUnit]; dup {
			continue
		}
		seenUnit[row.activatesUnit] = struct{}{}
		unitsToShow = append(unitsToShow, row.activatesUnit)
	}

	unitInfos := make(map[string]systemdUnitInfo)
	if len(unitsToShow) > 0 && showUnitFn != nil && ctx.Err() == nil {
		if showOut, showErr := showUnitFn(ctx, unitsToShow); showErr == nil && strings.TrimSpace(showOut) != "" {
			unitInfos = parseSystemdShowOutput(showOut)
		}
	}

	jobs := make([]core.CronJob, 0, len(rows))
	for _, row := range rows {
		user := "root"
		rawCmd := row.activatesUnit
		if info, ok := unitInfos[row.activatesUnit]; ok {
			if strings.TrimSpace(info.user) != "" {
				user = strings.TrimSpace(info.user)
			}
			if strings.TrimSpace(info.execStart) != "" {
				rawCmd = strings.TrimSpace(info.execStart)
			}
		}
		if rawCmd == "" {
			rawCmd = row.timerUnit
		}

		schedule := row.activatesUnit
		if schedule == "" {
			if row.nextRun != "" {
				schedule = row.nextRun
			} else {
				schedule = "systemd-timer"
			}
		}

		suspicious, reason := analyzeCronRisk(rawCmd, "")
		redactedCmd := sanitizeCronCommand(rawCmd, redactor)

		jobs = append(jobs, core.CronJob{
			NodeID:     nodeID,
			Kind:       "timer",
			Source:     row.timerUnit,
			Schedule:   schedule,
			User:       user,
			Command:    redactedCmd,
			NextRun:    row.nextRun,
			Suspicious: suspicious,
			RiskReason: reason,
		})
	}
	return jobs
}

func parseSystemdListTimers(out string, limit int) []cronTimerRow {
	var rows []cronTimerRow
	for _, rawLine := range strings.Split(out, "\n") {
		if len(rows) >= limit {
			break
		}
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		var timerUnit, activatesUnit string
		if strings.HasSuffix(fields[len(fields)-2], ".timer") {
			timerUnit = fields[len(fields)-2]
			activatesUnit = fields[len(fields)-1]
			if activatesUnit == "-" || strings.EqualFold(activatesUnit, "n/a") {
				activatesUnit = ""
			}
		} else if strings.HasSuffix(fields[len(fields)-1], ".timer") {
			timerUnit = fields[len(fields)-1]
		} else {
			continue
		}
		if !isSafeSystemdUnitName(timerUnit) {
			continue
		}

		nextRun := ""
		if m := reSystemdNextTimestamp.FindString(line); m != "" {
			nextRun = strings.TrimSpace(m)
		}

		rows = append(rows, cronTimerRow{
			timerUnit:     timerUnit,
			activatesUnit: activatesUnit,
			nextRun:       nextRun,
		})
	}
	return rows
}

func parseSystemdShowOutput(out string) map[string]systemdUnitInfo {
	result := make(map[string]systemdUnitInfo)
	var curID, curUser string
	var curExecs []string

	flush := func() {
		if curID != "" {
			result[curID] = systemdUnitInfo{
				id:        curID,
				user:      curUser,
				execStart: strings.Join(curExecs, " && "),
			}
		}
		curID = ""
		curUser = ""
		curExecs = nil
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			flush()
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := line[:eq]
		val := line[eq+1:]
		switch key {
		case "Id":
			curID = strings.TrimSpace(val)
		case "User":
			curUser = strings.TrimSpace(val)
		case "ExecStart", "ExecStartPre", "ExecStartPost", "ExecCondition", "ExecReload":
			if parsed := parseSystemdExecStart(val); parsed != "" {
				curExecs = append(curExecs, parsed)
			}
		}
	}
	flush()
	return result
}

func parseSystemdExecStart(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return s
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if idx := strings.Index(inner, "argv[]="); idx >= 0 {
		rest := inner[idx+len("argv[]="):]
		rest = trimSystemdExecStartTail(rest)
		if rest != "" {
			return rest
		}
	}
	if idx := strings.Index(inner, "path="); idx >= 0 {
		rest := inner[idx+len("path="):]
		if sep := strings.Index(rest, " ; "); sep >= 0 {
			rest = rest[:sep]
		}
		return strings.TrimSpace(rest)
	}
	return ""
}

func trimSystemdExecStartTail(rest string) string {
	// Systemd emits known metadata keys after argv[]=... separated by " ; ".
	// Matching these exact markers preserves any literal ";" inside shell -c commands.
	markers := []string{
		" ; ignore_errors=",
		" ; start_time=",
		" ; stop_time=",
		" ; pid=",
		" ; code=",
		" ; status=",
		" ; flags=",
	}
	cut := len(rest)
	for _, m := range markers {
		if idx := strings.Index(rest, m); idx >= 0 && idx < cut {
			cut = idx
		}
	}
	return strings.TrimSpace(rest[:cut])
}

func isSafeSystemdUnitName(unit string) bool {
	if unit == "" || len(unit) > 256 || strings.HasPrefix(unit, "-") {
		return false
	}
	for i := 0; i < len(unit); i++ {
		ch := unit[i]
		ok := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '-' || ch == '_' || ch == '@' || ch == ':' || ch == '\\'
		if !ok {
			return false
		}
	}
	return true
}

type limitedWriter struct {
	buf bytes.Buffer
	max int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	rem := w.max - w.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func runBoundedSystemctl(ctx context.Context, args ...string) (string, error) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "", nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, cronSystemctlTimeout)
	defer cancel()

	cmd, err := execsafe.CommandContext(cmdCtx, []string{"systemctl"}, "systemctl", args...)
	if err != nil {
		return "", err
	}
	cmd.WaitDelay = 2 * time.Second
	out := &limitedWriter{max: cronMaxSystemctlOutput}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.buf.String(), nil
}

func defaultSystemdListTimers(ctx context.Context) (string, error) {
	return runBoundedSystemctl(ctx, "list-timers", "--all", "--no-pager", "--no-legend")
}

func defaultSystemdShowUnits(ctx context.Context, units []string) (string, error) {
	if len(units) == 0 {
		return "", nil
	}
	args := make([]string, 0, len(units)+4)
	args = append(args, "show", "--property=Id,User,ExecStart,ExecStartPre,ExecStartPost,ExecCondition,ExecReload", "--no-pager", "--")
	for _, u := range units {
		if isSafeSystemdUnitName(u) {
			args = append(args, u)
		}
	}
	if len(args) <= 4 {
		return "", nil
	}
	return runBoundedSystemctl(ctx, args...)
}

func sanitizeCronCommand(raw string, redactor *policy.Redactor) string {
	cmd := strings.TrimSpace(raw)
	if cmd == "" {
		return ""
	}
	if redactor != nil {
		cmd, _ = redactor.Redact(cmd)
	}
	return truncateCronString(cmd, cronMaxCommandChars)
}

func truncateCronString(s string, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	runes := []rune(s)
	if maxChars <= 3 {
		return string(runes[:maxChars])
	}
	return string(runes[:maxChars-3]) + "..."
}

func cronJobShortHash(job core.CronJob) string {
	fileKey := job.FilePath
	if fileKey == "" {
		fileKey = job.Source
	}
	h := sha256.New()
	_, _ = h.Write([]byte(fileKey))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(job.Schedule))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(job.Command))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func stripShellComments(script string) string {
	if script == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(script))
	for _, rawLine := range strings.Split(script, "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		b.WriteString(trimmed)
		b.WriteByte('\n')
	}
	return b.String()
}

var (
	// Piped remote execution: curl/wget piped or substituted into shell/script interpreter.
	reCronPipedRemoteExec = regexp.MustCompile(`(?i)\b(?:curl|wget|fetch|lwp-download)\b[^\n]*\|\s*(?:sudo\s+|env\s+)?(?:/\S*/)?(?:ba|da|z|a|k)?sh\b|\b(?:curl|wget|fetch|lwp-download)\b[^\n]*\|\s*(?:sudo\s+|env\s+)?(?:/\S*/)?(?:python[23]?|perl|ruby|php|node|eval)\b|(?:ba|da|z|a|k)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+["']?(?:\$\(|` + "`" + `)\s*(?:curl|wget)\b`)

	// Interactive reverse shells: bash -i, /dev/tcp/, /dev/udp/, nc -e/-c, ncat, socat exec.
	reCronReverseShell = regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:/\S*/)?(?:ba|da|z|a|k)?sh(?:\s+-[a-zA-Z0-9]+)*\s+-[a-zA-Z]*i[a-zA-Z]*\b|/dev/(?:tcp|udp)/|\b(?:nc|netcat)\b[^\n]*\s-(?:[a-zA-Z]*[ec]\b|-exec\b|-sh-exec\b)|\bncat\b|\bsocat\b[^\n]*\bexec\b|\bmkfifo\s+/tmp/\S+[^\n]*\b(?:nc|netcat|ncat|telnet)\b`)

	// Staging or execution from world-writable / memory temp directories.
	reCronDevShm           = regexp.MustCompile(`(?i)/dev/shm/`)
	reCronTempExecDirect   = regexp.MustCompile(`(?m)(?:^|[;&|` + "`" + `(])[ \t]*(?:sudo[ \t]+|env[ \t]+|exec[ \t]+)?(?:/tmp|/var/tmp)/[^\s;|&'"` + "`" + `]+`)
	reCronTempExecInterp   = regexp.MustCompile(`(?im)(?:^|[;&|(\s])(?:(?:/\S*/)?(?:ba|da|z|a|k)?sh|python[23]?|perl|ruby|php|node|source|\.)\s+(?:-\S+\s+)*['"]?(?:/tmp|/var/tmp)/[^\s;|&'"]+`)
	reCronTempCdExec       = regexp.MustCompile(`(?i)\bcd\s+['"]?(?:/tmp|/var/tmp)\b[^\n]*(?:&&|;|\n)\s*(?:\./|(?:ba|da|z|a|k)?sh\b|python[23]?\b|perl\b)`)
	reCronTempDownloadDest = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output|--output-document)[=\s]+['"]?(?:/tmp|/var/tmp)/`)

	// Obfuscated decode-exec: base64 decode piped to shell, xxd -r piped to shell, inline python/perl/php/ruby network/exec one-liners.
	reCronBase64PipeExec = regexp.MustCompile(`(?i)\bbase64\b[^\n]*(?:\s-(?:[a-zA-Z]*[dD])\b|--decode\b)[^\n]*\|\s*(?:sudo\s+|env\s+)?(?:/\S*/)?(?:(?:ba|da|z|a|k)?sh|python[23]?|perl|eval)\b|\beval\s+["']?(?:\$\(|` + "`" + `)[^\n]*\bbase64\b[^\n]*(?:-d\b|-D\b|--decode\b)|\bxxd\s+-r\b[^\n]*\|\s*(?:/\S*/)?(?:ba|da|z)?sh\b`)
	reCronPythonOneLiner = regexp.MustCompile(`(?i)\bpython[23]?\b[^\n]*\s-c\b[^\n]*(?:\bsocket\b|\burllib\b|\brequests\b|\bhttp\.client\b|\bsubprocess\b|\bpty\.spawn\b|\bos\.system\b|\bexec\s*\(|\beval\s*\(|\bb64decode\b|\bbase64\b)`)
	reCronPerlOneLiner   = regexp.MustCompile(`(?i)\bperl\b[^\n]*\s-e\b[^\n]*(?:\bsocket\b|IO::Socket|\bLWP\b|HTTP::|\bexec\b|\bsystem\b|\beval\b|decode_base64|MIME::Base64)|\bperl\b[^\n]*(?:IO::Socket|\bSocket\b|\bLWP\b|MIME::Base64)[^\n]*\s-e\b`)
	reCronPHPRubyLiner   = regexp.MustCompile(`(?i)\bphp\b[^\n]*\s-r\b[^\n]*(?:fsockopen|shell_exec|base64_decode|\bexec\s*\(|\bsystem\s*\(|\beval\s*\()|\bruby\b[^\n]*\s-e\b[^\n]*(?:TCPSocket|\bexec\b|\bsystem\b|\beval\b|Base64)`)

	// chmod +x (or octal executable bit) chained with execution.
	reCronChmodExec = regexp.MustCompile(`(?i)\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:[ugoa]*\+[rwsxt]*x|[0-7]*[1357][0-7]{0,2})\s+[^\n;]+(?:&&|;)\s*(?:\./|/|(?:/\S*/)?(?:ba|da|z|a|k)?sh\b|exec\b|python[23]?\b|perl\b)`)

	// LD_PRELOAD hijacking or /etc/ld.so.preload manipulation.
	reCronLDPreload = regexp.MustCompile(`\bLD_PRELOAD\s*=|/etc/ld\.so\.preload\b`)

	reSafeDeadmanActionID = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

func isVerifiedSelfDeadmanTimer(job core.CronJob, selfExeMatchFn func(path string) bool) bool {
	if selfExeMatchFn == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(job.Kind), "timer") {
		return false
	}
	srcLower := strings.ToLower(strings.TrimSpace(job.Source))
	if !strings.HasPrefix(srcLower, "vigil-deadman-") {
		return false
	}
	cmd := strings.TrimSpace(job.Command)
	if cmd == "" || strings.ContainsAny(cmd, ";&|$`<>\"'\n\r\\") {
		return false
	}
	toks := strings.Fields(cmd)
	if len(toks) < 3 {
		return false
	}
	if !selfExeMatchFn(toks[0]) {
		return false
	}
	// Only permit `<selfExe> [--config <path> | -c <path>] deadman-revert <safeActionID>`.
	idx := 1
	for idx < len(toks) {
		switch {
		case toks[idx] == "--config" || toks[idx] == "-c":
			if idx+1 >= len(toks) {
				return false
			}
			idx += 2
		case strings.HasPrefix(toks[idx], "--config="):
			idx++
		case toks[idx] == "deadman-revert":
			if idx+1 != len(toks)-1 {
				return false
			}
			return reSafeDeadmanActionID.MatchString(toks[idx+1])
		default:
			return false
		}
	}
	return false
}

func analyzeCronRisk(command, scriptBody string) (bool, string) {
	corpus := command
	if scriptBody != "" {
		if corpus != "" {
			corpus = corpus + "\n" + scriptBody
		} else {
			corpus = scriptBody
		}
	}
	if strings.TrimSpace(corpus) == "" {
		return false, ""
	}

	var reasons []string
	add := func(r string) {
		for _, existing := range reasons {
			if existing == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	if reCronPipedRemoteExec.MatchString(corpus) {
		add("piped remote execution")
	}
	if reCronReverseShell.MatchString(corpus) {
		add("reverse shell pattern")
	}
	if reCronDevShm.MatchString(corpus) ||
		reCronTempExecDirect.MatchString(corpus) ||
		reCronTempExecInterp.MatchString(corpus) ||
		reCronTempCdExec.MatchString(corpus) ||
		reCronTempDownloadDest.MatchString(corpus) {
		add("temp directory staging/execution")
	}
	if reCronBase64PipeExec.MatchString(corpus) ||
		reCronPythonOneLiner.MatchString(corpus) ||
		reCronPerlOneLiner.MatchString(corpus) ||
		reCronPHPRubyLiner.MatchString(corpus) {
		add("obfuscated decode-exec")
	}
	if reCronChmodExec.MatchString(corpus) {
		add("chmod +x chained with execution")
	}
	if reCronLDPreload.MatchString(corpus) {
		add("LD_PRELOAD injection")
	}

	if len(reasons) == 0 {
		return false, ""
	}
	return true, strings.Join(reasons, "; ")
}
