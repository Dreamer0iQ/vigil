// Package collector implements 0-token Linux host, exposure, service,
// intrusion, vulnerability, and DDoS/log collectors for vigil.
package collector

import (
	"bufio"
	"context"
	"fmt"
	"io"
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
	"vigil/internal/policy"
)

type samplePoint struct {
	ts        time.Time
	memUsedMB float64
	diskUsedB float64
	diskMount string
}

type diskHistoryPoint struct {
	ts        time.Time
	diskUsedB float64
}

type cpuTotals struct {
	total     uint64
	idle      uint64
	iowait    uint64
	steal     uint64
	fields    [8]uint64
	hasFields bool
}

type procKey struct {
	pid       int
	starttime uint64
}

type procIOSample struct {
	readBytes  uint64
	writeBytes uint64
	cpuTicks   uint64
	ts         time.Time
}

type interactiveOwnerChecker interface {
	IsInteractiveOwnerProcess(pid int) bool
}

// StatfsResult abstracts filesystem block and inode counts.
type StatfsResult struct {
	TotalBytes  uint64
	FreeBytes   uint64
	AvailBytes  uint64
	InodesTotal uint64
	InodesFree  uint64
}

const (
	defaultInitialCPUSampleDelay       = 120 * time.Millisecond
	defaultSurvivalTrendRetention      = 30 * time.Minute
	maxSurvivalRingSamples             = 600
	maxSurvivalTrackedMountHistory     = 64
	maxSurvivalProcNetTCPBytes         = 8 << 20
	maxSurvivalProcNetstatBytes        = 512 << 10
	survivalSYNRecvHighThreshold       = 128
	survivalSYNRecvCriticalThreshold   = 512
	survivalListenDropsHighDelta       = 100
	survivalListenDropsSevereDelta     = 500
	survivalListenDropsCriticalWithSYN = 50
	survivalSyncookiesSentHighDelta    = 50
)

type survivalSYNFloodStats struct {
	synRecv              int
	listenDropsDelta     uint64
	listenOverflowsDelta uint64
	syncookiesSentDelta  uint64
	listenDropsTotal     uint64
	listenOverflowsTotal uint64
	syncookiesSentTotal  uint64
}

var defaultDiskPaths = []string{"/", "/var", "/var/log", "/home", "/opt", "/tmp"}

// SurvivalCollector gathers PSI, CPU/iowait/steal, memory/swap, disk/inodes,
// file-nr, conntrack, leak trends, L4 TCP SYN-flood stats, and top-5 offenders with zero LLM tokens.
type SurvivalCollector struct {
	collectMu         sync.Mutex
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

	prevCPU             cpuTotals
	hasCPU              bool
	prevSwap            [2]uint64
	prevSwapT           time.Time
	prevOOM             uint64
	hasOOM              bool
	prevListenDrops     uint64
	prevListenOverflows uint64
	prevSyncookiesSent  uint64
	hasNetstat          bool
	prevProcs           map[procKey]procIOSample

	ring              []samplePoint
	ringMax           int
	diskHistory       map[string][]diskHistoryPoint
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
		prevProcs:         make(map[procKey]procIOSample),
		ringMax:           120,
		diskHistory:       make(map[string][]diskHistoryPoint),
		latestDiskMount:   "/",
		hysteresisSamples: defaultSurvivalHysteresisSamples,
	}
}

// SetHysteresisSamples configures how many consecutive non-OK samples are required
// before emitting transient CPU/load/PSI/pressure survival signals (instant critical
// conditions like OOM, Disk >= 95%, Inodes >= 95%, MemAvail < 5%, or ETA OOM < 15m still fire immediately).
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
	if prev.hasFields && cur.hasFields {
		var deltas [8]float64
		var dt float64
		for i := 0; i < 8; i++ {
			if cur.fields[i] > prev.fields[i] {
				deltas[i] = float64(cur.fields[i] - prev.fields[i])
				dt += deltas[i]
			}
		}
		if dt <= 0 {
			return 0, 0, 0, false
		}
		dIdle := deltas[3]
		dIO := deltas[4]
		dSteal := deltas[7]
		return clampPct(((dt - dIdle - dIO) / dt) * 100),
			clampPct((dIO / dt) * 100),
			clampPct((dSteal / dt) * 100),
			true
	}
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
	if dIdle+dIO > dt {
		dt = dIdle + dIO
	}
	if dSteal > dt {
		dt = dSteal
	}
	return clampPct(((dt - dIdle - dIO) / dt) * 100),
		clampPct((dIO / dt) * 100),
		clampPct((dSteal / dt) * 100),
		true
}

// Snapshot reads fresh kernel survival metrics without mutating internal collector delta state
// (prevOOM, prevCPU, prevSwap, prevListenDrops, prevProcs, ring, diskHistory, or hysteresis counters).
// Safe for out-of-band read-only queries such as get_survival without swallowing kernel counter deltas.
func (c *SurvivalCollector) Snapshot(ctx context.Context) (core.SurvivalMetrics, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m, _, _, _, _ := c.sampleMetrics(ctx, false)
	return m, nil
}

// Collect reads kernel metrics, updates trend estimators, and emits per-resource pressure/critical
// and L4 TCP SYN-flood signals.
func (c *SurvivalCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.collectMu.Lock()
	defer c.collectMu.Unlock()

	m, diskMount, inodeMount, mounts, synStats := c.sampleMetrics(ctx, true)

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
	consec := c.consecNonOK
	c.mu.Unlock()

	var sigs []core.Signal
	if m.Status != core.SurvivalOK {
		instant := isInstantCriticalSurvival(m)
		if instant || consec >= reqSamples {
			resSigs := buildSurvivalSignalsWithMounts(m, diskMount, inodeMount, mounts)
			if consec < reqSamples {
				// Before hysteresis is satisfied, emit only instant-critical signals.
				for _, s := range resSigs {
					if s.Severity == core.SeverityCritical && s.ForceImmediate {
						sigs = append(sigs, s)
					}
				}
			} else {
				sigs = append(sigs, resSigs...)
			}
		}
	}
	if synSig := buildSurvivalSYNFloodSignal(c.nodeID, m.Timestamp, synStats); synSig != nil {
		sigs = append(sigs, *synSig)
	}
	return sigs, nil
}

func (c *SurvivalCollector) sampleMetrics(ctx context.Context, mutate bool) (m core.SurvivalMetrics, diskMount string, inodeMount string, mounts []diskMountSample, synStats survivalSYNFloodStats) {
	c.mu.RLock()
	procRoot := c.procRoot
	procMountsPath := c.procMountsPath
	diskPaths := append([]string(nil), c.diskPaths...)
	diskPathsExplicit := c.diskPathsExplicit
	statDevFn := c.statDevFn
	statfsFn := c.statfsFn
	now := c.nowFn().UTC()
	guard := c.guard
	prevSnap := c.latest
	c.mu.RUnlock()

	m = core.SurvivalMetrics{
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
		c.mu.RLock()
		hasPrev := c.hasCPU
		prev := c.prevCPU
		delay := c.initialCPUDelay
		c.mu.RUnlock()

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
			} else if !mutate {
				m.CPUPct = prevSnap.CPUPct
				m.IOWaitPct = prevSnap.IOWaitPct
				m.StealPct = prevSnap.StealPct
			}
		}

		if mutate {
			c.mu.Lock()
			c.prevCPU = cur
			c.hasCPU = true
			c.mu.Unlock()
		}
	}

	// Meminfo (strictly check key presence so genuine MemAvailable: 0 kB is never overwritten).
	if mem, err := parseMeminfoFile(filepath.Join(procRoot, "meminfo")); err == nil {
		m.MemTotalBytes = mem["MemTotal"]
		if avail, hasAvail := mem["MemAvailable"]; hasAvail {
			m.MemAvailBytes = avail
		} else if mem["MemFree"] > 0 {
			fallback := mem["MemFree"] + mem["Buffers"] + mem["Cached"]
			if shmem := mem["Shmem"]; fallback > shmem {
				fallback -= shmem
			} else if shmem > 0 {
				fallback = mem["MemFree"]
			}
			m.MemAvailBytes = fallback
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

		if mutate {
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
		} else {
			c.mu.RLock()
			prevSwap := c.prevSwap
			prevSwapT := c.prevSwapT
			hasOOM := c.hasOOM
			prevOOM := c.prevOOM
			c.mu.RUnlock()

			if !prevSwapT.IsZero() {
				dtSec := now.Sub(prevSwapT).Seconds()
				if dtSec >= 1.0 {
					if pswpIn >= prevSwap[0] {
						m.SwapInPerSec = round2(float64(pswpIn-prevSwap[0]) / dtSec)
					}
					if pswpOut >= prevSwap[1] {
						m.SwapOutPerSec = round2(float64(pswpOut-prevSwap[1]) / dtSec)
					}
				} else {
					m.SwapInPerSec = prevSnap.SwapInPerSec
					m.SwapOutPerSec = prevSnap.SwapOutPerSec
				}
			}
			if hasOOM && curOOM >= prevOOM {
				delta := curOOM - prevOOM
				if delta > math.MaxInt {
					m.OOMKillsRecent = math.MaxInt
				} else {
					m.OOMKillsRecent = int(delta)
				}
			}
		}
	}

	// Disk & inodes across all dynamically discovered writable local block filesystems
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
	mounts = collectAllDiskMounts(diskPaths, statDevFn, statfsFn)

	// Update per-mount disk history and compute per-mount ETA independently so a fast-filling
	// secondary mount (e.g. /var/lib/postgresql) is detected immediately without waiting to overtake /.
	if len(mounts) > 0 {
		if mutate {
			c.mu.Lock()
			if c.diskHistory == nil {
				c.diskHistory = make(map[string][]diskHistoryPoint)
			}
			activeMounts := make(map[string]struct{}, len(mounts))
			for i := range mounts {
				mp := mounts[i].mount
				activeMounts[mp] = struct{}{}
				usedB := float64(0)
				if mounts[i].totalBytes > mounts[i].freeBytes {
					usedB = float64(mounts[i].totalBytes - mounts[i].freeBytes)
				}
				pts := append(c.diskHistory[mp], diskHistoryPoint{ts: now, diskUsedB: usedB})
				pts = trimDiskHistory(pts, now)
				c.diskHistory[mp] = pts
				if slope := computeMountDiskSlope(pts); slope > 1024*1024 {
					mounts[i].etaFullDays = round2(float64(mounts[i].freeBytes) / slope)
				}
			}
			if len(c.diskHistory) > maxSurvivalTrackedMountHistory {
				for mp := range c.diskHistory {
					if _, keep := activeMounts[mp]; !keep {
						delete(c.diskHistory, mp)
					}
				}
			}
			c.mu.Unlock()
		} else {
			c.mu.RLock()
			for i := range mounts {
				if pts := c.diskHistory[mounts[i].mount]; len(pts) > 0 {
					if slope := computeMountDiskSlope(pts); slope > 1024*1024 {
						mounts[i].etaFullDays = round2(float64(mounts[i].freeBytes) / slope)
					}
				}
			}
			c.mu.RUnlock()
		}
	}

	diskMount = "/"
	inodeMount = "/"
	if len(mounts) > 0 {
		worstDisk := mounts[0]
		worstInode := mounts[0]
		for _, cand := range mounts[1:] {
			if isWorseDiskSpaceMount(cand, worstDisk) {
				worstDisk = cand
			}
			if cand.inodesPct > worstInode.inodesPct ||
				(cand.inodesPct == worstInode.inodesPct && cand.inodesTotal > worstInode.inodesTotal) {
				worstInode = cand
			}
		}
		diskMount = worstDisk.mount
		m.DiskTotalBytes = worstDisk.totalBytes
		m.DiskFreeBytes = worstDisk.freeBytes
		m.DiskPct = worstDisk.diskPct
		m.DiskETAFullDays = worstDisk.etaFullDays

		inodeMount = worstInode.mount
		m.InodesTotal = worstInode.inodesTotal
		m.InodesUsed = worstInode.inodesUsed
		m.InodesPct = worstInode.inodesPct

		// If inode exhaustion severity exceeds disk space severity (e.g. /var/log 97% inodes
		// while / is healthy at 50% blocks), report inodeMount as the primary worst mount.
		inodeTier := 0
		if worstInode.inodesPct >= 95 {
			inodeTier = 2
		} else if worstInode.inodesPct >= 85 {
			inodeTier = 1
		}
		if inodeTier > diskSpaceSeverityTier(worstDisk) {
			diskMount = inodeMount
		}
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

	// Memory trend estimation from time-bounded ring buffer (linear regression)
	memUsedMB := 0.0
	if m.MemTotalBytes > m.MemAvailBytes {
		memUsedMB = float64(m.MemTotalBytes-m.MemAvailBytes) / (1024 * 1024)
	}
	diskUsedB := float64(0)
	if m.DiskTotalBytes > m.DiskFreeBytes {
		diskUsedB = float64(m.DiskTotalBytes - m.DiskFreeBytes)
	}

	var ringCopy []samplePoint
	if mutate {
		c.mu.Lock()
		c.ring = append(c.ring, samplePoint{ts: now, memUsedMB: memUsedMB, diskUsedB: diskUsedB, diskMount: diskMount})
		c.ring = trimSampleRing(c.ring, now, c.ringMax)
		ringCopy = make([]samplePoint, len(c.ring))
		copy(ringCopy, c.ring)
		c.mu.Unlock()
	} else {
		c.mu.RLock()
		ringCopy = make([]samplePoint, len(c.ring))
		copy(ringCopy, c.ring)
		c.mu.RUnlock()
	}

	memSlopeMBMin, diskSlopeBDay := computeLinearTrends(ringCopy)
	if memSlopeMBMin > 0.01 {
		m.MemLeakMBPerMin = round2(memSlopeMBMin)
		availMB := float64(m.MemAvailBytes) / (1024 * 1024)
		m.ETAOMMMin = round2(availMB / memSlopeMBMin)
	}
	if m.DiskETAFullDays == 0 && diskSlopeBDay > 1024*1024 {
		m.DiskETAFullDays = round2(float64(m.DiskFreeBytes) / diskSlopeBDay)
	}

	// L4 TCP SYN-flood counters from /proc/net/tcp, /proc/net/tcp6, and /proc/net/netstat (TcpExt)
	synStats.synRecv = countProcNetSYNRecv(filepath.Join(procRoot, "net", "tcp")) +
		countProcNetSYNRecv(filepath.Join(procRoot, "net", "tcp6"))
	if curDrops, curOverflows, curSyncookies, okNS := parseProcNetstatTCPExt(filepath.Join(procRoot, "net", "netstat")); okNS {
		synStats.listenDropsTotal = curDrops
		synStats.listenOverflowsTotal = curOverflows
		synStats.syncookiesSentTotal = curSyncookies
		if mutate {
			c.mu.Lock()
			if c.hasNetstat {
				if curDrops >= c.prevListenDrops {
					synStats.listenDropsDelta = curDrops - c.prevListenDrops
				}
				if curOverflows >= c.prevListenOverflows {
					synStats.listenOverflowsDelta = curOverflows - c.prevListenOverflows
				}
				if curSyncookies >= c.prevSyncookiesSent {
					synStats.syncookiesSentDelta = curSyncookies - c.prevSyncookiesSent
				}
			}
			c.prevListenDrops = curDrops
			c.prevListenOverflows = curOverflows
			c.prevSyncookiesSent = curSyncookies
			c.hasNetstat = true
			c.mu.Unlock()
		} else {
			c.mu.RLock()
			hasNS := c.hasNetstat
			prevDrops := c.prevListenDrops
			prevOverflows := c.prevListenOverflows
			prevSyncookies := c.prevSyncookiesSent
			c.mu.RUnlock()
			if hasNS {
				if curDrops >= prevDrops {
					synStats.listenDropsDelta = curDrops - prevDrops
				}
				if curOverflows >= prevOverflows {
					synStats.listenOverflowsDelta = curOverflows - prevOverflows
				}
				if curSyncookies >= prevSyncookies {
					synStats.syncookiesSentDelta = curSyncookies - prevSyncookies
				}
			}
		}
	}

	// Top-5 Offenders from /proc/<pid>
	m.TopCPU, m.TopMem, m.TopIO = c.collectTopProcesses(procRoot, now, m.NProc, guard, mutate)

	// Overall survival status
	m.Status = ComputeSurvivalStatus(m)
	return m, diskMount, inodeMount, mounts, synStats
}

func trimSampleRing(ring []samplePoint, now time.Time, ringMax int) []samplePoint {
	maxCap := maxSurvivalRingSamples
	if ringMax > maxCap {
		maxCap = ringMax
	}
	cutoff := now.Add(-defaultSurvivalTrendRetention)
	drop := 0
	for drop < len(ring)-4 && ring[drop].ts.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		ring = append([]samplePoint(nil), ring[drop:]...)
	}
	if len(ring) > maxCap {
		ring = append([]samplePoint(nil), ring[len(ring)-maxCap:]...)
	}
	return ring
}

func trimDiskHistory(pts []diskHistoryPoint, now time.Time) []diskHistoryPoint {
	cutoff := now.Add(-defaultSurvivalTrendRetention)
	drop := 0
	for drop < len(pts)-4 && pts[drop].ts.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		pts = append([]diskHistoryPoint(nil), pts[drop:]...)
	}
	if len(pts) > maxSurvivalRingSamples {
		pts = append([]diskHistoryPoint(nil), pts[len(pts)-maxSurvivalRingSamples:]...)
	}
	return pts
}

func computeMountDiskSlope(diskPts []diskHistoryPoint) float64 {
	if len(diskPts) < 4 || diskPts[len(diskPts)-1].ts.Sub(diskPts[0].ts) < 15*time.Minute {
		return 0
	}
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
	dDenom := dn*dSumXX - dSumX*dSumX
	if dDenom <= 1e-9 {
		return 0
	}
	diskSlopeMin := (dn*dSumXD - dSumX*dSumD) / dDenom
	return diskSlopeMin * 1440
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
		(m.MemTotalBytes > 0 && memAvailPct < 5) ||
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

func survivalRawData(m core.SurvivalMetrics, diskMount, inodeMount, resource string) map[string]any {
	return map[string]any{
		"status":              m.Status,
		"resource":            resource,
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
		"inodes_mount":        inodeMount,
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
	}
}

func buildSurvivalSignals(m core.SurvivalMetrics, diskMount string) []core.Signal {
	return buildSurvivalSignalsWithMounts(m, diskMount, diskMount, nil)
}

func buildSurvivalSignalsWithMounts(m core.SurvivalMetrics, diskMount, inodeMount string, mounts []diskMountSample) []core.Signal {
	if m.Status == core.SurvivalOK {
		return nil
	}
	if diskMount == "" {
		diskMount = "/"
	}
	if inodeMount == "" {
		inodeMount = diskMount
	}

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

	var sigs []core.Signal

	// 1. OOM kills -> dedicated urgent fingerprint survival:<node>:oom
	if m.OOMKillsRecent > 0 {
		raw := survivalRawData(m, diskMount, inodeMount, "oom")
		raw["status"] = core.SurvivalCritical
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:oom", m.NodeID),
			Title:          fmt.Sprintf("Host %s OOM killer triggered [OOM delta=%d] (MemAvail %.1fMB)", m.NodeID, m.OOMKillsRecent, float64(m.MemAvailBytes)/(1024*1024)),
			Severity:       core.SeverityCritical,
			ForceImmediate: true,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 2. Disk saturation per mount -> survival:<node>:disk:<mount>
	diskCandidates := mounts
	if len(diskCandidates) == 0 {
		diskCandidates = []diskMountSample{{
			mount:       diskMount,
			totalBytes:  m.DiskTotalBytes,
			freeBytes:   m.DiskFreeBytes,
			diskPct:     m.DiskPct,
			etaFullDays: m.DiskETAFullDays,
		}}
	}
	for _, dm := range diskCandidates {
		mp := dm.mount
		if mp == "" {
			mp = "/"
		}
		diskCrit := dm.diskPct >= 95 || (dm.etaFullDays > 0 && dm.etaFullDays < 1 && dm.diskPct >= 70)
		diskPress := dm.diskPct >= 85 || (dm.etaFullDays > 0 && dm.etaFullDays < 3 && dm.diskPct >= 50)
		if !diskCrit && !diskPress {
			continue
		}
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if diskCrit {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, mp, inodeMount, "disk")
		raw["status"] = st
		raw["disk_mount"] = mp
		raw["disk_free_bytes"] = dm.freeBytes
		raw["disk_pct"] = dm.diskPct
		raw["disk_eta_full_days"] = dm.etaFullDays
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:disk:%s", m.NodeID, mp),
			Title:          fmt.Sprintf("Host %s disk %s on %s (Disk %.1f%%, Free %.1fMB)", m.NodeID, st, mp, dm.diskPct, float64(dm.freeBytes)/(1024*1024)),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 3. Inode exhaustion -> survival:<node>:inodes
	if m.InodesPct >= 85 {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if m.InodesPct >= 95 {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "inodes")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:inodes", m.NodeID),
			Title:          fmt.Sprintf("Host %s inodes %s on %s (Inodes %.1f%%)", m.NodeID, st, inodeMount, m.InodesPct),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 4. Memory pressure / leak / swap thrashing -> survival:<node>:mem
	memCrit := (m.MemTotalBytes > 0 && memAvailPct < 5) ||
		m.PSI.Mem.SomeAvg10 >= 40 || m.PSI.Mem.FullAvg10 >= 20 ||
		swapIO >= 1000 ||
		(m.ETAOMMMin > 0 && m.ETAOMMMin < 15 && memAvailPct < 30)
	memPress := (m.MemTotalBytes > 0 && memAvailPct < 15) ||
		m.PSI.Mem.SomeAvg10 >= 10 || m.PSI.Mem.FullAvg10 >= 5 ||
		swapIO >= 200 ||
		(m.ETAOMMMin > 0 && m.ETAOMMMin < 60 && memAvailPct < 50)
	if memCrit || memPress {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if memCrit {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "mem")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:mem", m.NodeID),
			Title:          fmt.Sprintf("Host %s memory %s (MemAvail %.1fMB, PSI %.1f%%)", m.NodeID, st, float64(m.MemAvailBytes)/(1024*1024), m.PSI.Mem.SomeAvg10),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 5. CPU saturation / steal -> survival:<node>:cpu
	cpuCrit := m.PSI.CPU.SomeAvg10 >= 80 || loadPerCPU >= 4.0
	cpuPress := m.PSI.CPU.SomeAvg10 >= 40 || loadPerCPU >= 2.0 || m.StealPct >= 25
	if cpuCrit || cpuPress {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if cpuCrit {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "cpu")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:cpu", m.NodeID),
			Title:          fmt.Sprintf("Host %s CPU %s (CPU %.1f%%, Load1 %.2f, Steal %.1f%%)", m.NodeID, st, m.CPUPct, m.Load1, m.StealPct),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 6. IO stall -> survival:<node>:io
	ioCrit := m.PSI.IO.FullAvg60 >= 30 || m.PSI.IO.SomeAvg60 >= 60 ||
		((m.PSI.IO.FullAvg10 >= 30 || m.PSI.IO.SomeAvg10 >= 60) && loadPerCPU >= 1.0) ||
		m.IOWaitPct >= 60
	ioPress := m.PSI.IO.FullAvg60 >= 10 || m.PSI.IO.SomeAvg60 >= 25 ||
		((m.PSI.IO.FullAvg10 >= 10 || m.PSI.IO.SomeAvg10 >= 25) && loadPerCPU >= 0.75) ||
		m.IOWaitPct >= 30
	if ioCrit || ioPress {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if ioCrit {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "io")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:io", m.NodeID),
			Title:          fmt.Sprintf("Host %s IO %s (IOWait %.1f%%, PSI full60 %.1f%%)", m.NodeID, st, m.IOWaitPct, m.PSI.IO.FullAvg60),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 7. Conntrack exhaustion -> survival:<node>:conntrack
	if conntrackPct >= 80 {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if conntrackPct >= 95 {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "conntrack")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:conntrack", m.NodeID),
			Title:          fmt.Sprintf("Host %s conntrack %s (%d/%d, %.1f%%)", m.NodeID, st, m.ConntrackCount, m.ConntrackMax, conntrackPct),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// 8. File descriptor exhaustion -> survival:<node>:filenr
	if filePct >= 80 {
		sev := core.SeverityWarn
		st := core.SurvivalPressure
		force := false
		if filePct >= 95 {
			sev = core.SeverityCritical
			st = core.SurvivalCritical
			force = true
		}
		raw := survivalRawData(m, diskMount, inodeMount, "filenr")
		raw["status"] = st
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:filenr", m.NodeID),
			Title:          fmt.Sprintf("Host %s file descriptors %s (%d/%d, %.1f%%)", m.NodeID, st, m.FileNR, m.FileMax, filePct),
			Severity:       sev,
			ForceImmediate: force,
			RawData:        raw,
			TS:             m.Timestamp,
		})
	}

	// Fallback if caller set m.Status != SurvivalOK without populating numeric fields.
	if len(sigs) == 0 {
		sev := core.SeverityWarn
		if m.Status == core.SurvivalCritical {
			sev = core.SeverityCritical
		}
		title := fmt.Sprintf("Host %s resource %s (CPU %.1f%%, MemAvail %.1fMB, Disk %.1f%% on %s)",
			m.NodeID, m.Status, m.CPUPct, float64(m.MemAvailBytes)/(1024*1024), m.DiskPct, diskMount)
		sigs = append(sigs, core.Signal{
			Source:         "survival",
			NodeID:         m.NodeID,
			Fingerprint:    fmt.Sprintf("survival:%s", m.NodeID),
			Title:          title,
			Severity:       sev,
			ForceImmediate: m.Status == core.SurvivalCritical,
			RawData:        survivalRawData(m, diskMount, inodeMount, "general"),
			TS:             m.Timestamp,
		})
	}
	return sigs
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

func (c *SurvivalCollector) collectTopProcesses(procRoot string, now time.Time, nproc int, guard core.PolicyGuard, mutate bool) (topCPU, topMem, topIO []core.ProcessUsage) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, nil, nil
	}
	if nproc <= 0 {
		nproc = 1
	}

	c.mu.RLock()
	prevMap := c.prevProcs
	c.mu.RUnlock()

	var nextMap map[procKey]procIOSample
	if mutate {
		nextMap = make(map[procKey]procIOSample, len(prevMap))
	}

	icGuard, hasICGuard := guard.(interactiveOwnerChecker)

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
		ticks, starttime := parseProcStatProcess(filepath.Join(pDir, "stat"))
		rb, wb := parseProcIO(filepath.Join(pDir, "io"))

		pk := procKey{pid: pid, starttime: starttime}
		var cpuPct float64
		var readBps, writeBps uint64
		if prev, ok := prevMap[pk]; ok {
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
		if mutate {
			nextMap[pk] = procIOSample{readBytes: rb, writeBytes: wb, cpuTicks: ticks, ts: now}
		}

		isProtected := false
		isInteractive := false
		if guard != nil {
			isProtected = guard.IsProtectedProcess(pid, name, false)
			if hasICGuard {
				isInteractive = icGuard.IsInteractiveOwnerProcess(pid)
			}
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

	if mutate {
		c.mu.Lock()
		c.prevProcs = nextMap
		c.mu.Unlock()
	}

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
		var raw8 [8]uint64
		// Linux /proc/stat already accounts guest in user (vals[0]) and guest_nice in nice (vals[1]).
		for i, v := range vals[:8] {
			raw8[i] = v
			tot += v
		}
		return cpuTotals{
			total:     tot,
			idle:      vals[3],
			iowait:    vals[4],
			steal:     vals[7],
			fields:    raw8,
			hasFields: true,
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

func parseProcStatProcess(path string) (ticks uint64, starttime uint64) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	s := string(data)
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 >= len(s) {
		return 0, 0
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0]=state (field 3), fields[11]=utime (14), fields[12]=stime (15), fields[19]=starttime (22)
	if len(fields) < 13 {
		return 0, 0
	}
	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)
	if len(fields) >= 20 {
		starttime, _ = strconv.ParseUint(fields[19], 10, 64)
	}
	return utime + stime, starttime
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
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil || len(data) == 0 {
		return ""
	}
	s := strings.ReplaceAll(string(data), "\x00", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s, _ = policy.Redact(s)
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
	etaFullDays float64
	inodesTotal uint64
	inodesUsed  uint64
	inodesPct   float64
}

func diskSampleSeverityTier(s diskMountSample) int {
	if s.diskPct >= 95 || s.inodesPct >= 95 || (s.etaFullDays > 0 && s.etaFullDays < 1 && s.diskPct >= 70) {
		return 2
	}
	if s.diskPct >= 85 || s.inodesPct >= 85 || (s.etaFullDays > 0 && s.etaFullDays < 3 && s.diskPct >= 50) {
		return 1
	}
	return 0
}

func diskSpaceSeverityTier(s diskMountSample) int {
	if s.diskPct >= 95 || (s.etaFullDays > 0 && s.etaFullDays < 1 && s.diskPct >= 70) {
		return 2
	}
	if s.diskPct >= 85 || (s.etaFullDays > 0 && s.etaFullDays < 3 && s.diskPct >= 50) {
		return 1
	}
	return 0
}

func isWorseDiskSpaceMount(cand, best diskMountSample) bool {
	ct, bt := diskSpaceSeverityTier(cand), diskSpaceSeverityTier(best)
	if ct != bt {
		return ct > bt
	}
	if cand.diskPct != best.diskPct {
		return cand.diskPct > best.diskPct
	}
	if cand.etaFullDays > 0 && (best.etaFullDays == 0 || cand.etaFullDays < best.etaFullDays) {
		return true
	}
	if best.etaFullDays > 0 && cand.etaFullDays == 0 {
		return false
	}
	return cand.freeBytes < best.freeBytes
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

func mountOptionsContainRO(opts string) bool {
	for _, tok := range strings.Split(opts, ",") {
		if strings.TrimSpace(tok) == "ro" {
			return true
		}
	}
	return false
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

// parseProcMounts extracts mounted writable real local block filesystem mountpoints from a Linux
// /proc/mounts file (plus overlay/overlayfs specifically when mounted at "/" for container
// rootfs survival checks). Skips read-only ("ro") mounts and non-directory bind mounts.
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
		if len(fields) >= 4 && mountOptionsContainRO(fields[3]) {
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
		// Skip non-directory file bind mounts when present on the real filesystem.
		if fi, serr := os.Stat(clean); serr == nil && !fi.IsDir() {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		mounts = append(mounts, clean)
	}
	return mounts
}

func collectAllDiskMounts(
	paths []string,
	statDevFn func(path string) (uint64, error),
	statfsFn func(path string) (StatfsResult, error),
) []diskMountSample {
	if statfsFn == nil {
		return nil
	}
	if len(paths) == 0 {
		paths = defaultDiskPaths
	}

	seenPath := make(map[string]struct{}, len(paths))
	var uniquePaths []string
	for _, raw := range paths {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		p := filepath.Clean(raw)
		if _, dup := seenPath[p]; dup {
			continue
		}
		seenPath[p] = struct{}{}
		uniquePaths = append(uniquePaths, p)
	}

	var canonicalPaths []string
	if statDevFn != nil {
		devIdx := make(map[uint64]int, len(uniquePaths))
		for _, p := range uniquePaths {
			dev, err := statDevFn(p)
			if err != nil {
				continue
			}
			if idx, exists := devIdx[dev]; exists {
				// Prefer canonical shorter mountpoint path (e.g. "/" over "/var/lib/docker/bind").
				if len(p) < len(canonicalPaths[idx]) {
					canonicalPaths[idx] = p
				}
				continue
			}
			devIdx[dev] = len(canonicalPaths)
			canonicalPaths = append(canonicalPaths, p)
		}
	} else {
		canonicalPaths = uniquePaths
	}

	out := make([]diskMountSample, 0, len(canonicalPaths))
	for _, p := range canonicalPaths {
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
		out = append(out, diskMountSample{
			mount:       p,
			totalBytes:  st.TotalBytes,
			freeBytes:   availBytes,
			diskPct:     diskPct,
			inodesTotal: st.InodesTotal,
			inodesUsed:  inodesUsed,
			inodesPct:   inodesPct,
		})
	}
	return out
}

func collectWorstDiskMount(
	paths []string,
	statDevFn func(path string) (uint64, error),
	statfsFn func(path string) (StatfsResult, error),
) (diskMountSample, bool) {
	mounts := collectAllDiskMounts(paths, statDevFn, statfsFn)
	if len(mounts) == 0 {
		return diskMountSample{}, false
	}
	best := mounts[0]
	for _, cand := range mounts[1:] {
		if isWorseDiskMount(cand, best) {
			best = cand
		}
	}
	return best, true
}

func defaultStatDev(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() {
		return 0, fmt.Errorf("mountpoint %s is not a directory", path)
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

// countProcNetSYNRecv performs a bounded streaming count of TCP_SYN_RECV (state "03")
// sockets in /proc/net/tcp or /proc/net/tcp6 without allocating full connection slices.
func countProcNetSYNRecv(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(io.LimitReader(f, maxSurvivalProcNetTCPBytes))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	count := 0
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "sl") || strings.Contains(lower, "local_address") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 && strings.EqualFold(fields[3], tcpStateSynRecv) {
			count++
		}
	}
	return count
}

// parseProcNetstatTCPExt extracts ListenDrops, ListenOverflows, and SyncookiesSent
// from the TcpExt: header/value line pair in /proc/net/netstat.
func parseProcNetstatTCPExt(path string) (listenDrops, listenOverflows, syncookiesSent uint64, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, false
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(io.LimitReader(f, maxSurvivalProcNetstatBytes))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	var headerFields []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "TcpExt:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if headerFields == nil {
			headerFields = fields[1:]
			continue
		}
		vals := fields[1:]
		foundAny := false
		for i, name := range headerFields {
			if i >= len(vals) {
				break
			}
			switch name {
			case "ListenDrops":
				if v, err := strconv.ParseUint(vals[i], 10, 64); err == nil {
					listenDrops = v
					foundAny = true
				}
			case "ListenOverflows":
				if v, err := strconv.ParseUint(vals[i], 10, 64); err == nil {
					listenOverflows = v
					foundAny = true
				}
			case "SyncookiesSent":
				if v, err := strconv.ParseUint(vals[i], 10, 64); err == nil {
					syncookiesSent = v
					foundAny = true
				}
			}
		}
		return listenDrops, listenOverflows, syncookiesSent, foundAny
	}
	return 0, 0, 0, false
}

func buildSurvivalSYNFloodSignal(nodeID string, ts time.Time, st survivalSYNFloodStats) *core.Signal {
	isCritical := st.synRecv >= survivalSYNRecvCriticalThreshold ||
		(st.synRecv >= survivalSYNRecvHighThreshold && st.listenDropsDelta >= survivalListenDropsCriticalWithSYN)
	isHigh := st.synRecv >= survivalSYNRecvHighThreshold ||
		(st.syncookiesSentDelta >= survivalSyncookiesSentHighDelta && st.listenDropsDelta >= survivalListenDropsHighDelta)
	if isCritical || isHigh {
		sev := core.SeverityHigh
		status := core.SurvivalPressure
		force := false
		if isCritical {
			sev = core.SeverityCritical
			status = core.SurvivalCritical
			force = true
		}
		return &core.Signal{
			Source:         "survival",
			NodeID:         nodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:syn_flood", nodeID),
			Title:          fmt.Sprintf("TCP SYN flood on %s (SYN_RECV=%d, ListenDrops=+%d)", nodeID, st.synRecv, st.listenDropsDelta),
			Severity:       sev,
			ForceImmediate: force,
			RawData: map[string]any{
				"resource":               "syn_flood",
				"status":                 status,
				"syn_recv":               st.synRecv,
				"listen_drops_delta":     st.listenDropsDelta,
				"listen_overflows_delta": st.listenOverflowsDelta,
				"syncookies_sent_delta":  st.syncookiesSentDelta,
				"listen_drops_total":     st.listenDropsTotal,
				"listen_overflows_total": st.listenOverflowsTotal,
				"syncookies_sent_total":  st.syncookiesSentTotal,
			},
			TS: ts,
		}
	}

	if st.listenDropsDelta >= survivalListenDropsHighDelta {
		sev := core.SeverityWarn
		if st.listenDropsDelta >= survivalListenDropsSevereDelta {
			sev = core.SeverityHigh
		}
		return &core.Signal{
			Source:         "survival",
			NodeID:         nodeID,
			Fingerprint:    fmt.Sprintf("survival:%s:listen_drops", nodeID),
			Title:          fmt.Sprintf("TCP listen queue drops on %s (ListenDrops=+%d, ListenOverflows=+%d, SYN_RECV=%d)", nodeID, st.listenDropsDelta, st.listenOverflowsDelta, st.synRecv),
			Severity:       sev,
			ForceImmediate: false,
			RawData: map[string]any{
				"resource":               "listen_drops",
				"status":                 core.SurvivalPressure,
				"syn_recv":               st.synRecv,
				"listen_drops_delta":     st.listenDropsDelta,
				"listen_overflows_delta": st.listenOverflowsDelta,
				"syncookies_sent_delta":  st.syncookiesSentDelta,
				"listen_drops_total":     st.listenDropsTotal,
				"listen_overflows_total": st.listenOverflowsTotal,
				"syncookies_sent_total":  st.syncookiesSentTotal,
			},
			TS: ts,
		}
	}

	return nil
}
