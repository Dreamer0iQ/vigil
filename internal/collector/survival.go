// Package collector implements 0-token Linux host, exposure, service,
// intrusion, vulnerability, and DDoS/log collectors for vigil.
package collector

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"vigil/internal/core"
)

type samplePoint struct {
	ts        time.Time
	memUsedMB float64
	diskUsedB float64
	diskMount string
}

type cpuTotals struct {
	total  uint64
	idle   uint64
	iowait uint64
	steal  uint64
}

type procIOSample struct {
	readBytes  uint64
	writeBytes uint64
	cpuTicks   uint64
	ts         time.Time
}

// StatfsResult abstracts filesystem block and inode counts.
type StatfsResult struct {
	TotalBytes  uint64
	FreeBytes   uint64
	AvailBytes  uint64
	InodesTotal uint64
	InodesFree  uint64
}

const defaultInitialCPUSampleDelay = 120 * time.Millisecond

var defaultDiskPaths = []string{"/", "/var", "/var/log", "/home", "/opt", "/tmp"}

// SurvivalCollector gathers PSI, CPU/iowait/steal, memory/swap, disk/inodes,
// file-nr, conntrack, leak trends, and top-5 offenders with zero LLM tokens.
type SurvivalCollector struct {
	mu                sync.RWMutex
	nodeID            string
	interval          time.Duration
	guard             core.PolicyGuard
	procRoot          string
	procMountsPath    string
	diskPaths         []string
	diskPathsExplicit bool
	statDevFn         func(path string) (uint64, error)
	statfsFn          func(path string) (StatfsResult, error)
	nowFn             func() time.Time
	initialCPUDelay   time.Duration

	prevCPU   cpuTotals
	hasCPU    bool
	prevSwap  [2]uint64
	prevSwapT time.Time
	prevOOM   uint64
	hasOOM    bool
	prevProcs map[int]procIOSample

	ring              []samplePoint
	ringMax           int
	latest            core.SurvivalMetrics
	latestDiskMount   string
	hysteresisSamples int
	consecNonOK       int
}

const defaultSurvivalHysteresisSamples = 3

var _ core.Collector = (*SurvivalCollector)(nil)

// NewSurvivalCollector creates a SurvivalCollector polling every interval (default 10s).
func NewSurvivalCollector(nodeID string, interval time.Duration, guard core.PolicyGuard) *SurvivalCollector {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	return &SurvivalCollector{
		nodeID:            nodeID,
		interval:          interval,
		guard:             guard,
		procRoot:          "/proc",
		diskPaths:         append([]string(nil), defaultDiskPaths...),
		statDevFn:         defaultStatDev,
		statfsFn:          defaultStatfs,
		nowFn:             time.Now,
		initialCPUDelay:   defaultInitialCPUSampleDelay,
		prevProcs:         make(map[int]procIOSample),
		ringMax:           120,
		latestDiskMount:   "/",
		hysteresisSamples: defaultSurvivalHysteresisSamples,
	}
}

// SetHysteresisSamples configures how many consecutive non-OK samples are required
// before emitting transient CPU/load/PSI/pressure survival signals (instant critical
// conditions like OOM, Disk >= 95%, Inodes >= 95%, or ETA OOM < 15m still fire immediately).
func (c *SurvivalCollector) SetHysteresisSamples(n int) {
	if n < 1 {
		n = 1
	}
	c.mu.Lock()
	c.hysteresisSamples = n
	c.mu.Unlock()
}

// SetProcRoot overrides /proc (for tests).
func (c *SurvivalCollector) SetProcRoot(root string) {
	c.mu.Lock()
	c.procRoot = root
	if filepath.Clean(root) != "/proc" {
		c.initialCPUDelay = 0
	}
	c.mu.Unlock()
}

// SetProcMountsPath overrides the /proc/mounts file path used for dynamic mount discovery (for tests).
func (c *SurvivalCollector) SetProcMountsPath(path string) {
	c.mu.Lock()
	c.procMountsPath = strings.TrimSpace(path)
	c.mu.Unlock()
}

// SetInitialCPUDelay configures the bounded wait for the first /proc/stat CPU delta sample.
func (c *SurvivalCollector) SetInitialCPUDelay(d time.Duration) {
	c.mu.Lock()
	c.initialCPUDelay = d
	c.mu.Unlock()
}

// SetDiskPaths overrides candidate mount paths inspected for disk saturation.
func (c *SurvivalCollector) SetDiskPaths(paths []string) {
	c.mu.Lock()
	if len(paths) == 0 {
		c.diskPaths = append([]string(nil), defaultDiskPaths...)
		c.diskPathsExplicit = false
	} else {
		c.diskPaths = append([]string(nil), paths...)
		c.diskPathsExplicit = true
	}
	c.mu.Unlock()
}

// SetStatDevFunc overrides filesystem device ID lookup (for tests).
func (c *SurvivalCollector) SetStatDevFunc(fn func(path string) (uint64, error)) {
	c.mu.Lock()
	c.statDevFn = fn
	c.mu.Unlock()
}

// SetStatfsFunc overrides statfs syscall (for tests).
func (c *SurvivalCollector) SetStatfsFunc(fn func(path string) (StatfsResult, error)) {
	c.mu.Lock()
	c.statfsFn = fn
	c.mu.Unlock()
}

// SetNowFunc overrides time source (for tests).
func (c *SurvivalCollector) SetNowFunc(fn func() time.Time) {
	c.mu.Lock()
	c.nowFn = fn
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *SurvivalCollector) Name() string { return "survival" }

// Interval returns the polling interval.
func (c *SurvivalCollector) Interval() time.Duration { return c.interval }

// Latest returns the most recently collected SurvivalMetrics snapshot.
func (c *SurvivalCollector) Latest() core.SurvivalMetrics {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.latest
}

// LatestDiskMount returns the mountpoint corresponding to the worst DiskPct/InodesPct snapshot.
func (c *SurvivalCollector) LatestDiskMount() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.latestDiskMount == "" {
		return "/"
	}
	return c.latestDiskMount
}

func computeCPUPercentages(prev, cur cpuTotals) (cpuPct, ioWaitPct, stealPct float64, ok bool) {
	if cur.total <= prev.total {
		return 0, 0, 0, false
	}
	dt := float64(cur.total - prev.total)
	var dIdle, dIO, dSteal float64
	if cur.idle >= prev.idle {
		dIdle = float64(cur.idle - prev.idle)
	}
	if cur.iowait >= prev.iowait {
		dIO = float64(cur.iowait - prev.iowait)
	}
	if cur.steal >= prev.steal {
		dSteal = float64(cur.steal - prev.steal)
	}
	return clampPct(((dt - dIdle - dIO) / dt) * 100),
		clampPct((dIO / dt) * 100),
		clampPct((dSteal / dt) * 100),
		true
}

// Collect reads kernel metrics, updates trend estimators, and emits pressure/critical signals.
func (c *SurvivalCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.mu.Lock()
	procRoot := c.procRoot
	procMountsPath := c.procMountsPath
	diskPaths := append([]string(nil), c.diskPaths...)
	diskPathsExplicit := c.diskPathsExplicit
	statDevFn := c.statDevFn
	statfsFn := c.statfsFn
	now := c.nowFn().UTC()
	guard := c.guard
	c.mu.Unlock()

	m := core.SurvivalMetrics{
		NodeID:    c.nodeID,
		Timestamp: now,
		NProc:     runtime.NumCPU(),
	}

	// PSI
	m.PSI.CPU = parsePSIFile(filepath.Join(procRoot, "pressure", "cpu"))
	m.PSI.Mem = parsePSIFile(filepath.Join(procRoot, "pressure", "memory"))
	m.PSI.IO = parsePSIFile(filepath.Join(procRoot, "pressure", "io"))

	// Loadavg
	if l1, l5, l15, err := parseLoadAvgFile(filepath.Join(procRoot, "loadavg")); err == nil {
		m.Load1, m.Load5, m.Load15 = l1, l5, l15
	}

	// CPU delta from /proc/stat
	statPath := filepath.Join(procRoot, "stat")
	if cur, ok := parseProcStatCPU(statPath); ok {
		c.mu.Lock()
		hasPrev := c.hasCPU
		prev := c.prevCPU
		delay := c.initialCPUDelay
		c.mu.Unlock()

		if !hasPrev && delay > 0 && ctx.Err() == nil {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
			case <-timer.C:
				if second, ok2 := parseProcStatCPU(statPath); ok2 && second.total > cur.total {
					prev = cur
					hasPrev = true
					cur = second
				}
			}
		}

		if hasPrev {
			if cpuPct, ioPct, stealPct, okDelta := computeCPUPercentages(prev, cur); okDelta {
				m.CPUPct = cpuPct
				m.IOWaitPct = ioPct
				m.StealPct = stealPct
			}
		}

		c.mu.Lock()
		c.prevCPU = cur
		c.hasCPU = true
		c.mu.Unlock()
	}

	// Meminfo
	if mem, err := parseMeminfoFile(filepath.Join(procRoot, "meminfo")); err == nil {
		m.MemTotalBytes = mem["MemTotal"]
		m.MemAvailBytes = mem["MemAvailable"]
		if m.MemAvailBytes == 0 && mem["MemFree"] > 0 {
			m.MemAvailBytes = mem["MemFree"] + mem["Buffers"] + mem["Cached"]
		}
		m.SwapTotalBytes = mem["SwapTotal"]
		swapFree := mem["SwapFree"]
		if m.SwapTotalBytes > swapFree {
			m.SwapUsedBytes = m.SwapTotalBytes - swapFree
		}
	}

	// Swap in/out rates + OOM kill DELTA from /proc/vmstat
	if vm, err := parseVMStatFile(filepath.Join(procRoot, "vmstat")); err == nil {
		pswpIn := vm["pswpin"]
		pswpOut := vm["pswpout"]
		curOOM := vm["oom_kill"]

		c.mu.Lock()
		if !c.prevSwapT.IsZero() {
			dtSec := now.Sub(c.prevSwapT).Seconds()
			if dtSec > 0 {
				if pswpIn >= c.prevSwap[0] {
					m.SwapInPerSec = round2(float64(pswpIn-c.prevSwap[0]) / dtSec)
				}
				if pswpOut >= c.prevSwap[1] {
					m.SwapOutPerSec = round2(float64(pswpOut-c.prevSwap[1]) / dtSec)
				}
			}
		}
		c.prevSwap = [2]uint64{pswpIn, pswpOut}
		c.prevSwapT = now
		if c.hasOOM && curOOM >= c.prevOOM {
			delta := curOOM - c.prevOOM
			if delta > math.MaxInt {
				m.OOMKillsRecent = math.MaxInt
			} else {
				m.OOMKillsRecent = int(delta)
			}
		}
		c.prevOOM = curOOM
		c.hasOOM = true
		c.mu.Unlock()
	}

	// Disk & inodes across dynamically discovered mounted local block filesystems
	// (deduplicated by st.Dev), falling back to defaultDiskPaths if /proc/mounts is unreadable/empty.
	if !diskPathsExplicit {
		mountsPath := procMountsPath
		if mountsPath == "" {
			mountsPath = filepath.Join(procRoot, "mounts")
		}
		if discovered := parseProcMounts(mountsPath); len(discovered) > 0 {
			diskPaths = discovered
		}
	}
	diskMount := "/"
	if bestDisk, ok := collectWorstDiskMount(diskPaths, statDevFn, statfsFn); ok {
		diskMount = bestDisk.mount
		m.DiskTotalBytes = bestDisk.totalBytes
		m.DiskFreeBytes = bestDisk.freeBytes
		m.DiskPct = bestDisk.diskPct
		m.InodesTotal = bestDisk.inodesTotal
		m.InodesUsed = bestDisk.inodesUsed
		m.InodesPct = bestDisk.inodesPct
	}

	// file-nr
	if data, err := os.ReadFile(filepath.Join(procRoot, "sys/fs/file-nr")); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			m.FileNR, _ = strconv.ParseInt(fields[0], 10, 64)
			m.FileMax, _ = strconv.ParseInt(fields[2], 10, 64)
		}
	}

	// conntrack
	if data, err := os.ReadFile(filepath.Join(procRoot, "sys/net/netfilter/nf_conntrack_count")); err == nil {
		m.ConntrackCount, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}
	if data, err := os.ReadFile(filepath.Join(procRoot, "sys/net/netfilter/nf_conntrack_max")); err == nil {
		m.ConntrackMax, _ = strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}

	// Trend estimation from ring buffer (linear regression)
	memUsedMB := 0.0
	if m.MemTotalBytes > m.MemAvailBytes {
		memUsedMB = float64(m.MemTotalBytes-m.MemAvailBytes) / (1024 * 1024)
	}
	diskUsedB := float64(0)
	if m.DiskTotalBytes > m.DiskFreeBytes {
		diskUsedB = float64(m.DiskTotalBytes - m.DiskFreeBytes)
	}

	c.mu.Lock()
	c.ring = append(c.ring, samplePoint{ts: now, memUsedMB: memUsedMB, diskUsedB: diskUsedB, diskMount: diskMount})
	if len(c.ring) > c.ringMax {
		c.ring = c.ring[len(c.ring)-c.ringMax:]
	}
	ringCopy := make([]samplePoint, len(c.ring))
	copy(ringCopy, c.ring)
	c.mu.Unlock()

	memSlopeMBMin, diskSlopeBDay := computeLinearTrends(ringCopy)
	if memSlopeMBMin > 0.01 {
		m.MemLeakMBPerMin = round2(memSlopeMBMin)
		availMB := float64(m.MemAvailBytes) / (1024 * 1024)
		m.ETAOMMMin = round2(availMB / memSlopeMBMin)
	}
	if diskSlopeBDay > 1024*1024 {
		m.DiskETAFullDays = round2(float64(m.DiskFreeBytes) / diskSlopeBDay)
	}

	// Top-5 Offenders from /proc/<pid>
	m.TopCPU, m.TopMem, m.TopIO = c.collectTopProcesses(procRoot, now, m.NProc, guard)

	// Overall survival status
	m.Status = ComputeSurvivalStatus(m)

	c.mu.Lock()
	c.latest = m
	c.latestDiskMount = diskMount
	reqSamples := c.hysteresisSamples
	if reqSamples < 1 {
		reqSamples = 1
	}
	if m.Status == core.SurvivalOK {
		c.consecNonOK = 0
	} else {
		c.consecNonOK++
	}
	emit := m.Status != core.SurvivalOK && (isInstantCriticalSurvival(m) || c.consecNonOK >= reqSamples)
	c.mu.Unlock()

	if !emit {
		return nil, nil
	}
	return buildSurvivalSignals(m, diskMount), nil
}

// isInstantCriticalSurvival reports severe conditions that bypass hysteresis and alert immediately.
func isInstantCriticalSurvival(m core.SurvivalMetrics) bool {
	memAvailPct := 100.0
	if m.MemTotalBytes > 0 {
		memAvailPct = (float64(m.MemAvailBytes) / float64(m.MemTotalBytes)) * 100
	}
	conntrackPct := 0.0
	if m.ConntrackMax > 0 {
		conntrackPct = (float64(m.ConntrackCount) / float64(m.ConntrackMax)) * 100
	}
	filePct := 0.0
	if m.FileMax > 0 {
		filePct = (float64(m.FileNR) / float64(m.FileMax)) * 100
	}
	return m.OOMKillsRecent > 0 ||
		m.DiskPct >= 95 ||
		m.InodesPct >= 95 ||
		conntrackPct >= 95 ||
		filePct >= 95 ||
		(m.ETAOMMMin > 0 && m.ETAOMMMin < 15 && memAvailPct < 30)
}

// ComputeSurvivalStatus classifies host saturation into ok, pressure, or critical.
func ComputeSurvivalStatus(m core.SurvivalMetrics) core.SurvivalStatus {
	memAvailPct := 100.0
	if m.MemTotalBytes > 0 {
		memAvailPct = (float64(m.MemAvailBytes) / float64(m.MemTotalBytes)) * 100
	}
	conntrackPct := 0.0
	if m.ConntrackMax > 0 {
		conntrackPct = (float64(m.ConntrackCount) / float64(m.ConntrackMax)) * 100
	}
	filePct := 0.0
	if m.FileMax > 0 {
		filePct = (float64(m.FileNR) / float64(m.FileMax)) * 100
	}
	loadPerCPU := 0.0
	if m.NProc > 0 {
		loadPerCPU = m.Load1 / float64(m.NProc)
	}
	swapIO := m.SwapInPerSec + m.SwapOutPerSec

	ioCritical := m.PSI.IO.FullAvg60 >= 30 || m.PSI.IO.SomeAvg60 >= 60 ||
		((m.PSI.IO.FullAvg10 >= 30 || m.PSI.IO.SomeAvg10 >= 60) && loadPerCPU >= 1.0)
	ioPressure := m.PSI.IO.FullAvg60 >= 10 || m.PSI.IO.SomeAvg60 >= 25 ||
		((m.PSI.IO.FullAvg10 >= 10 || m.PSI.IO.SomeAvg10 >= 25) && loadPerCPU >= 0.75)

	if m.OOMKillsRecent > 0 ||
		m.PSI.Mem.SomeAvg10 >= 40 || m.PSI.Mem.FullAvg10 >= 20 ||
		ioCritical ||
		m.PSI.CPU.SomeAvg10 >= 80 ||
		memAvailPct < 5 || m.DiskPct >= 95 || m.InodesPct >= 95 ||
		conntrackPct >= 95 || filePct >= 95 ||
		loadPerCPU >= 4.0 || m.IOWaitPct >= 60 || swapIO >= 1000 ||
		(m.ETAOMMMin > 0 && m.ETAOMMMin < 15 && memAvailPct < 30) ||
		(m.DiskETAFullDays > 0 && m.DiskETAFullDays < 1 && m.DiskPct >= 70) {
		return core.SurvivalCritical
	}
	if m.PSI.Mem.SomeAvg10 >= 10 || m.PSI.Mem.FullAvg10 >= 5 ||
		ioPressure ||
		m.PSI.CPU.SomeAvg10 >= 40 ||
		memAvailPct < 15 || m.DiskPct >= 85 || m.InodesPct >= 85 ||
		conntrackPct >= 80 || filePct >= 80 ||
		loadPerCPU >= 2.0 || m.IOWaitPct >= 30 || swapIO >= 200 ||
		m.StealPct >= 25 ||
		(m.ETAOMMMin > 0 && m.ETAOMMMin < 60 && memAvailPct < 50) ||
		(m.DiskETAFullDays > 0 && m.DiskETAFullDays < 3 && m.DiskPct >= 50) {
		return core.SurvivalPressure
	}
	return core.SurvivalOK
}

func buildSurvivalSignals(m core.SurvivalMetrics, diskMount string) []core.Signal {
	if m.Status == core.SurvivalOK {
		return nil
	}
	if diskMount == "" {
		diskMount = "/"
	}
	sev := core.SeverityWarn
	if m.Status == core.SurvivalCritical {
		sev = core.SeverityCritical
	}
	title := fmt.Sprintf("Host %s resource %s (CPU %.1f%%, MemAvail %.1fMB, Disk %.1f%% on %s)",
		m.NodeID, m.Status, m.CPUPct, float64(m.MemAvailBytes)/(1024*1024), m.DiskPct, diskMount)
	if m.OOMKillsRecent > 0 {
		title += fmt.Sprintf(" [OOM delta=%d]", m.OOMKillsRecent)
	}
	return []core.Signal{{
		Source:         "survival",
		NodeID:         m.NodeID,
		Fingerprint:    fmt.Sprintf("survival:%s", m.NodeID),
		Title:          title,
		Severity:       sev,
		ForceImmediate: m.Status == core.SurvivalCritical,
		RawData: map[string]any{
			"status":              m.Status,
			"cpu_pct":             m.CPUPct,
			"iowait_pct":          m.IOWaitPct,
			"steal_pct":           m.StealPct,
			"load1":               m.Load1,
			"nproc":               m.NProc,
			"swap_in_per_sec":     m.SwapInPerSec,
			"swap_out_per_sec":    m.SwapOutPerSec,
			"oom_kills_recent":    m.OOMKillsRecent,
			"mem_avail_bytes":     m.MemAvailBytes,
			"mem_leak_mb_per_min": m.MemLeakMBPerMin,
			"eta_oom_min":         m.ETAOMMMin,
			"disk_mount":          diskMount,
			"disk_free_bytes":     m.DiskFreeBytes,
			"disk_pct":            m.DiskPct,
			"disk_eta_full_days":  m.DiskETAFullDays,
			"inodes_pct":          m.InodesPct,
			"file_nr":             m.FileNR,
			"file_max":            m.FileMax,
			"psi_cpu_10":          m.PSI.CPU.SomeAvg10,
			"psi_mem_10":          m.PSI.Mem.SomeAvg10,
			"psi_mem_full_10":     m.PSI.Mem.FullAvg10,
			"psi_io_10":           m.PSI.IO.SomeAvg10,
			"psi_io_60":           m.PSI.IO.SomeAvg60,
			"psi_io_full_10":      m.PSI.IO.FullAvg10,
			"psi_io_full_60":      m.PSI.IO.FullAvg60,
			"conntrack_count":     m.ConntrackCount,
			"conntrack_max":       m.ConntrackMax,
		},
		TS: m.Timestamp,
	}}
}

func computeLinearTrends(points []samplePoint) (memMBPerMin float64, diskBytesPerDay float64) {
	if len(points) < 4 {
		return 0, 0
	}
	span := points[len(points)-1].ts.Sub(points[0].ts)
	if span < 3*time.Minute {
		return 0, 0
	}
	t0 := points[0].ts
	n := float64(len(points))
	var sumX, sumXX, sumM, sumXM float64
	for _, p := range points {
		x := p.ts.Sub(t0).Minutes()
		sumX += x
		sumXX += x * x
		sumM += p.memUsedMB
		sumXM += x * p.memUsedMB
	}
	denom := n*sumXX - sumX*sumX
	if denom <= 1e-9 {
		return 0, 0
	}
	memSlope := (n*sumXM - sumX*sumM) / denom

	// Restrict disk slope regression to the trailing contiguous window on the same mountpoint
	// so switching worst mount across filesystems of different sizes never produces a bogus ETA.
	lastMount := points[len(points)-1].diskMount
	start := len(points) - 1
	for start > 0 && points[start-1].diskMount == lastMount {
		start--
	}
	diskPts := points[start:]
	diskSlopeDay := 0.0
	if len(diskPts) >= 4 && diskPts[len(diskPts)-1].ts.Sub(diskPts[0].ts) >= 15*time.Minute {
		dt0 := diskPts[0].ts
		dn := float64(len(diskPts))
		var dSumX, dSumXX, dSumD, dSumXD float64
		for _, p := range diskPts {
			x := p.ts.Sub(dt0).Minutes()
			dSumX += x
			dSumXX += x * x
			dSumD += p.diskUsedB
			dSumXD += x * p.diskUsedB
		}
		if dDenom := dn*dSumXX - dSumX*dSumX; dDenom > 1e-9 {
			diskSlopeMin := (dn*dSumXD - dSumX*dSumD) / dDenom
			diskSlopeDay = diskSlopeMin * 1440
		}
	}
	return memSlope, diskSlopeDay
}

func (c *SurvivalCollector) collectTopProcesses(procRoot string, now time.Time, nproc int, guard core.PolicyGuard) (topCPU, topMem, topIO []core.ProcessUsage) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, nil, nil
	}
	if nproc <= 0 {
		nproc = 1
	}

	c.mu.Lock()
	prevMap := c.prevProcs
	nextMap := make(map[int]procIOSample, len(prevMap))
	c.mu.Unlock()

	var all []core.ProcessUsage
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pDir := filepath.Join(procRoot, e.Name())
		name, rss, uid := parseProcStatusBasic(filepath.Join(pDir, "status"))
		if name == "" {
			continue
		}
		cmdline := readCmdline(filepath.Join(pDir, "cmdline"))
		ticks := parseProcCPUTicks(filepath.Join(pDir, "stat"))
		rb, wb := parseProcIO(filepath.Join(pDir, "io"))

		var cpuPct float64
		var readBps, writeBps uint64
		if prev, ok := prevMap[pid]; ok {
			dt := now.Sub(prev.ts).Seconds()
			if dt > 0 {
				if ticks >= prev.cpuTicks {
					// Linux USER_HZ is typically 100 ticks/sec.
					cpuPct = round2(((float64(ticks-prev.cpuTicks) / 100.0) / dt) * 100.0)
				}
				if rb >= prev.readBytes {
					readBps = uint64(float64(rb-prev.readBytes) / dt)
				}
				if wb >= prev.writeBytes {
					writeBps = uint64(float64(wb-prev.writeBytes) / dt)
				}
			}
		}
		nextMap[pid] = procIOSample{readBytes: rb, writeBytes: wb, cpuTicks: ticks, ts: now}

		isProtected := false
		isInteractive := false
		if guard != nil {
			isProtected = guard.IsProtectedProcess(pid, name, false)
			isInteractive = isProtected && pid > 1 && name != "systemd" && name != "sshd" && name != "vigil"
		}
		all = append(all, core.ProcessUsage{
			PID:           pid,
			Name:          name,
			Cmdline:       cmdline,
			User:          uid,
			CPUPct:        cpuPct,
			RSSBytes:      rss,
			ReadBps:       readBps,
			WriteBps:      writeBps,
			IsInteractive: isInteractive,
			IsProtected:   isProtected,
		})
	}

	c.mu.Lock()
	c.prevProcs = nextMap
	c.mu.Unlock()

	if len(all) == 0 {
		return nil, nil, nil
	}

	cpCPU := append([]core.ProcessUsage(nil), all...)
	sort.Slice(cpCPU, func(i, j int) bool { return cpCPU[i].CPUPct > cpCPU[j].CPUPct })
	topCPU = takeTop(cpCPU, 5)

	cpMem := append([]core.ProcessUsage(nil), all...)
	sort.Slice(cpMem, func(i, j int) bool { return cpMem[i].RSSBytes > cpMem[j].RSSBytes })
	topMem = takeTop(cpMem, 5)

	cpIO := append([]core.ProcessUsage(nil), all...)
	sort.Slice(cpIO, func(i, j int) bool {
		return (cpIO[i].ReadBps + cpIO[i].WriteBps) > (cpIO[j].ReadBps + cpIO[j].WriteBps)
	})
	topIO = takeTop(cpIO, 5)

	return topCPU, topMem, topIO
}

func takeTop(in []core.ProcessUsage, n int) []core.ProcessUsage {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

// ParsePSI parses /proc/pressure/* content into core.PSIStats.
func ParsePSI(content string) core.PSIStats {
	var out core.PSIStats
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		kind := fields[0]
		for _, f := range fields[1:] {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			val, err := strconv.ParseFloat(v, 64)
			if err != nil {
				continue
			}
			switch kind {
			case "some":
				if k == "avg10" {
					out.SomeAvg10 = val
				} else if k == "avg60" {
					out.SomeAvg60 = val
				}
			case "full":
				if k == "avg10" {
					out.FullAvg10 = val
				} else if k == "avg60" {
					out.FullAvg60 = val
				}
			}
		}
	}
	return out
}

func parsePSIFile(path string) core.PSIStats {
	data, err := os.ReadFile(path)
	if err != nil {
		return core.PSIStats{}
	}
	return ParsePSI(string(data))
}

func parseLoadAvgFile(path string) (float64, float64, float64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("short loadavg")
	}
	l1, _ := strconv.ParseFloat(fields[0], 64)
	l5, _ := strconv.ParseFloat(fields[1], 64)
	l15, _ := strconv.ParseFloat(fields[2], 64)
	return l1, l5, l15, nil
}

func parseProcStatCPU(path string) (cpuTotals, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return cpuTotals{}, false
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuTotals{}, false
		}
		var vals [10]uint64
		for i := 1; i < len(fields) && i <= 10; i++ {
			vals[i-1], _ = strconv.ParseUint(fields[i], 10, 64)
		}
		var tot uint64
		// Linux /proc/stat already accounts guest in user (vals[0]) and guest_nice in nice (vals[1]).
		for _, v := range vals[:8] {
			tot += v
		}
		return cpuTotals{
			total:  tot,
			idle:   vals[3],
			iowait: vals[4],
			steal:  vals[7],
		}, true
	}
	return cpuTotals{}, false
}

func parseMeminfoFile(path string) (map[string]uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMeminfo(string(data)), nil
}

// ParseMeminfo parses /proc/meminfo into bytes keyed by field name.
func ParseMeminfo(content string) map[string]uint64 {
	res := make(map[string]uint64)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) >= 2 && strings.EqualFold(fields[1], "kB") {
			val *= 1024
		}
		res[strings.TrimSpace(k)] = val
	}
	return res
}

func parseVMStatFile(path string) (map[string]uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res := make(map[string]uint64)
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				res[fields[0]] = v
			}
		}
	}
	return res, nil
}

func parseProcStatusBasic(path string) (name string, rssBytes uint64, uid string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0, ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case strings.HasPrefix(line, "Name:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "VmRSS:"):
			f := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
			if len(f) >= 1 {
				kb, _ := strconv.ParseUint(f[0], 10, 64)
				rssBytes = kb * 1024
			}
		case strings.HasPrefix(line, "Uid:"):
			f := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(f) >= 1 {
				uid = f[0]
			}
		}
	}
	return name, rssBytes, uid
}

func parseProcCPUTicks(path string) uint64 {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := string(data)
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 >= len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0]=state, fields[11]=utime, fields[12]=stime
	if len(fields) < 13 {
		return 0
	}
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	return utime + stime
}

func parseProcIO(path string) (readBytes, writeBytes uint64) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "read_bytes:") {
			readBytes, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "read_bytes:")), 10, 64)
		} else if strings.HasPrefix(line, "write_bytes:") {
			writeBytes, _ = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "write_bytes:")), 10, 64)
		}
	}
	return readBytes, writeBytes
}

func readCmdline(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := strings.ReplaceAll(string(data), "\x00", " ")
	s = strings.TrimSpace(s)
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

type diskMountSample struct {
	mount       string
	totalBytes  uint64
	freeBytes   uint64
	diskPct     float64
	inodesTotal uint64
	inodesUsed  uint64
	inodesPct   float64
}

func diskSampleSeverityTier(s diskMountSample) int {
	if s.diskPct >= 95 || s.inodesPct >= 95 {
		return 2
	}
	if s.diskPct >= 85 || s.inodesPct >= 85 {
		return 1
	}
	return 0
}

func isWorseDiskMount(cand, best diskMountSample) bool {
	ct, bt := diskSampleSeverityTier(cand), diskSampleSeverityTier(best)
	if ct != bt {
		return ct > bt
	}
	if cand.diskPct != best.diskPct {
		return cand.diskPct > best.diskPct
	}
	if cand.inodesPct != best.inodesPct {
		return cand.inodesPct > best.inodesPct
	}
	return cand.freeBytes < best.freeBytes
}

var localBlockFSTypes = map[string]struct{}{
	"ext2":     {},
	"ext3":     {},
	"ext4":     {},
	"xfs":      {},
	"btrfs":    {},
	"zfs":      {},
	"f2fs":     {},
	"ntfs":     {},
	"ntfs3":    {},
	"reiserfs": {},
	"jfs":      {},
}

func unescapeProcMountPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '7' &&
			s[i+2] >= '0' && s[i+2] <= '7' &&
			s[i+3] >= '0' && s[i+3] <= '7' {
			val := (s[i+1]-'0')*64 + (s[i+2]-'0')*8 + (s[i+3] - '0')
			b.WriteByte(val)
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseProcMounts extracts mounted real local block filesystem mountpoints from a Linux
// /proc/mounts file (plus overlay/overlayfs specifically when mounted at "/" for container
// rootfs survival checks). Returns nil if the file is unreadable or has no matching mounts.
func parseProcMounts(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var mounts []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mp := unescapeProcMountPath(fields[1])
		if !strings.HasPrefix(mp, "/") {
			continue
		}
		clean := filepath.Clean(mp)
		if clean == "/boot/efi" || strings.HasPrefix(clean, "/snap/") {
			continue
		}
		fsType := strings.ToLower(fields[2])
		if _, ok := localBlockFSTypes[fsType]; !ok {
			if !(clean == "/" && (fsType == "overlay" || fsType == "overlayfs")) {
				continue
			}
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		mounts = append(mounts, clean)
	}
	return mounts
}

func collectWorstDiskMount(
	paths []string,
	statDevFn func(path string) (uint64, error),
	statfsFn func(path string) (StatfsResult, error),
) (diskMountSample, bool) {
	if statfsFn == nil {
		return diskMountSample{}, false
	}
	if len(paths) == 0 {
		paths = defaultDiskPaths
	}
	seenDev := make(map[uint64]struct{}, len(paths))
	seenPath := make(map[string]struct{}, len(paths))
	var best diskMountSample
	hasBest := false

	for _, raw := range paths {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		p := filepath.Clean(raw)
		if _, dup := seenPath[p]; dup {
			continue
		}
		seenPath[p] = struct{}{}

		if statDevFn != nil {
			dev, err := statDevFn(p)
			if err != nil {
				continue
			}
			if _, dupDev := seenDev[dev]; dupDev {
				continue
			}
			seenDev[dev] = struct{}{}
		}

		st, err := statfsFn(p)
		if err != nil || st.TotalBytes == 0 {
			continue
		}
		// Align disk% calculation to GNU df: used = TotalBytes - FreeBytes,
		// usedPct = used / (used + AvailBytes) * 100 (matches inspect_disk_usage).
		availBytes := st.AvailBytes
		if availBytes == 0 && st.FreeBytes == st.TotalBytes {
			availBytes = st.FreeBytes
		}
		freeForUsed := st.FreeBytes
		if freeForUsed < availBytes {
			freeForUsed = availBytes
		}
		var used uint64
		if st.TotalBytes > freeForUsed {
			used = st.TotalBytes - freeForUsed
		}
		var diskPct float64
		if denom := used + availBytes; denom > 0 {
			diskPct = round2((float64(used) / float64(denom)) * 100)
		}
		var inodesUsed uint64
		if st.InodesTotal > st.InodesFree {
			inodesUsed = st.InodesTotal - st.InodesFree
		}
		var inodesPct float64
		if st.InodesTotal > 0 {
			inodesPct = round2((float64(inodesUsed) / float64(st.InodesTotal)) * 100)
		}
		cand := diskMountSample{
			mount:       p,
			totalBytes:  st.TotalBytes,
			freeBytes:   availBytes,
			diskPct:     diskPct,
			inodesTotal: st.InodesTotal,
			inodesUsed:  inodesUsed,
			inodesPct:   inodesPct,
		}
		if !hasBest || isWorseDiskMount(cand, best) {
			best = cand
			hasBest = true
		}
	}
	return best, hasBest
}

func defaultStatDev(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("missing syscall.Stat_t for %s", path)
	}
	return uint64(st.Dev), nil
}

func defaultStatfs(path string) (StatfsResult, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return StatfsResult{}, err
	}
	if st.Bsize <= 0 {
		return StatfsResult{}, nil
	}
	bsize := uint64(st.Bsize)
	return StatfsResult{
		TotalBytes:  st.Blocks * bsize,
		FreeBytes:   st.Bfree * bsize,
		AvailBytes:  st.Bavail * bsize,
		InodesTotal: st.Files,
		InodesFree:  st.Ffree,
	}, nil
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return round2(v)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
