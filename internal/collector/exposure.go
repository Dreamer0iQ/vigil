package collector

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
)

const (
	tcpStateEstablished    = "01"
	tcpStateSynRecv        = "03"
	udpStateUnconn         = "07"
	tcpStateListen         = "0A"
	defaultProbeCacheTTL   = 1 * time.Hour
	defaultProbeBudget     = 10 * time.Second
	maxProbeCacheEntries   = 512
	maxHTTPStatusReadBytes = 8192
)

type probeCacheKey struct {
	localAddr string
	port      int
	pid       int
	exe       string
}

type probeCacheEntry struct {
	openProxy    bool
	loopbackSSRF bool
	authGated    bool
	proxyDetail  string
	redisUnauth  bool
	dockerUnauth bool
	httpFindings []string
	probedAt     time.Time
}

// TCPConn represents a parsed row from /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, or /proc/net/udp6.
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
	probeCacheTTL    time.Duration
	probeBudget      time.Duration
	probeCache       map[probeCacheKey]probeCacheEntry
	portBaselineInit bool
	knownPublicPorts map[string]struct{}
	nowFn            func() time.Time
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
		probeCacheTTL:    defaultProbeCacheTTL,
		probeBudget:      defaultProbeBudget,
		probeCache:       make(map[probeCacheKey]probeCacheEntry),
		knownPublicPorts: make(map[string]struct{}),
		nowFn:            time.Now,
	}
}

// SetActiveScan enables or disables bounded loopback self-red-team & proxy probes.
func (c *ExposureCollector) SetActiveScan(enabled bool) {
	c.mu.Lock()
	c.enableActiveScan = enabled
	c.mu.Unlock()
}

// SetProbeCacheTTL configures how long active probe results are cached per (localAddr, port, pid, exe).
func (c *ExposureCollector) SetProbeCacheTTL(ttl time.Duration) {
	c.mu.Lock()
	if ttl <= 0 {
		ttl = defaultProbeCacheTTL
	}
	c.probeCacheTTL = ttl
	c.mu.Unlock()
}

// ClearProbeCache invalidates all cached active probe outcomes so the next Collect re-probes immediately.
func (c *ExposureCollector) ClearProbeCache() {
	c.mu.Lock()
	c.probeCache = make(map[probeCacheKey]probeCacheEntry)
	c.mu.Unlock()
}

// ScanNow clears the active probe cache and performs an immediate full exposure collection.
func (c *ExposureCollector) ScanNow(ctx context.Context) ([]core.Signal, error) {
	c.ClearProbeCache()
	return c.Collect(ctx)
}

// Name returns the collector identifier.
func (c *ExposureCollector) Name() string { return "exposure" }

// Interval returns the polling interval.
func (c *ExposureCollector) Interval() time.Duration { return c.interval }

func expClonePortExposures(in []core.PortExposure) []core.PortExposure {
	out := make([]core.PortExposure, len(in))
	for i, pe := range in {
		if len(pe.Warnings) > 0 {
			pe.Warnings = append([]string(nil), pe.Warnings...)
		}
		out[i] = pe
	}
	return out
}

func (c *ExposureCollector) expPublishLatestPorts(ports []core.PortExposure) {
	snap := expClonePortExposures(ports)
	c.mu.Lock()
	c.latestPorts = snap
	c.mu.Unlock()
}

// LatestPorts returns the most recent listening port inventory.
func (c *ExposureCollector) LatestPorts() []core.PortExposure {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return expClonePortExposures(c.latestPorts)
}

// Collect inspects listening TCP/UDP sockets, maps PIDs/binaries, checks proxy fan-out,
// runs bounded self-red-team & open-proxy probes (cached per listener/PID/exe), and audits post-deploy configs.
func (c *ExposureCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	c.mu.RLock()
	procRoot := c.procRoot
	nginxDirs := append([]string(nil), c.nginxDirs...)
	systemdDirs := append([]string(nil), c.systemdDirs...)
	threshold := c.fanOutThreshold
	activeScan := c.enableActiveScan
	cacheTTL := c.probeCacheTTL
	probeBudget := c.probeBudget
	nowFn := c.nowFn
	c.mu.RUnlock()
	if cacheTTL <= 0 {
		cacheTTL = defaultProbeCacheTTL
	}
	if probeBudget <= 0 {
		probeBudget = defaultProbeBudget
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	inodeToPID := BuildInodePIDMap(procRoot)
	var allConns []TCPConn
	for _, spec := range []struct {
		file  string
		proto string
		isUDP bool
	}{
		{"net/tcp", "tcp", false},
		{"net/tcp6", "tcp6", false},
		{"net/udp", "udp", true},
		{"net/udp6", "udp6", true},
	} {
		var (
			conns []TCPConn
			err   error
		)
		fullPath := filepath.Join(procRoot, spec.file)
		if spec.isUDP {
			conns, err = ParseProcNetUDP(fullPath, spec.proto)
		} else {
			conns, err = ParseProcNetTCP(fullPath, spec.proto)
		}
		if err != nil {
			continue
		}
		for i := range conns {
			conns[i].PID = inodeToPID[conns[i].Inode]
		}
		allConns = append(allConns, conns...)
	}

	ephemLow, ephemHigh := expReadEphemeralPortRange(procRoot)
	fanOut := DetectProxyFanOut(allConns, threshold)
	var ports []core.PortExposure
	var portExes []string
	var signals []core.Signal
	seenListen := make(map[string]struct{})
	now := nowFn().UTC()
	selfPID := os.Getpid()

	// Pass 1: discover all listening TCP and bound non-ephemeral UDP sockets and map owning PIDs.
	for _, conn := range allConns {
		isUDP := conn.Proto == "udp" || conn.Proto == "udp6"
		if isUDP {
			if conn.State != udpStateUnconn || conn.LocalPort <= 0 || conn.RemotePort != 0 || !expIsUnspecifiedAddr(conn.RemoteAddr) {
				continue
			}
			if expIsUDPEphemeralPort(conn.LocalPort, ephemLow, ephemHigh) {
				continue
			}
		} else {
			if conn.State != tcpStateListen {
				continue
			}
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
		var exe string
		if conn.PID > 0 {
			pe.ProcessName, pe.CWD, pe.User, exe, pe.BinaryAgeDays = inspectPIDBasic(procRoot, conn.PID)
			if !isUDP {
				if fo := fanOut[conn.PID]; fo > 0 {
					pe.ProxyFanOut = fo
					if fo >= threshold {
						pe.IsProxy = true
						pe.Warnings = append(pe.Warnings, fmt.Sprintf("proxy fan-out: %d distinct outbound external IPs", fo))
					}
				}
			}
		}
		ports = append(ports, pe)
		portExes = append(portExes, exe)
	}

	// Publish discovered port inventory IMMEDIATELY before slow active probes and static audits
	// so concurrent VulnsCollector startup scans never observe an empty LatestPorts() slice.
	c.expPublishLatestPorts(ports)

	// New public listening-port drift detection: baseline on first Collect, alert on brand-new public ports afterward.
	c.mu.Lock()
	if c.knownPublicPorts == nil {
		c.knownPublicPorts = make(map[string]struct{})
	}
	if !c.portBaselineInit {
		for _, pe := range ports {
			if pe.Public && pe.Port > 0 {
				pKey := fmt.Sprintf("%s:%d", expNormalizeProtoFamily(pe.Proto), pe.Port)
				c.knownPublicPorts[pKey] = struct{}{}
			}
		}
		c.portBaselineInit = true
	} else {
		for _, pe := range ports {
			if !pe.Public || pe.Port <= 0 {
				continue
			}
			protoFam := expNormalizeProtoFamily(pe.Proto)
			pKey := fmt.Sprintf("%s:%d", protoFam, pe.Port)
			if _, known := c.knownPublicPorts[pKey]; !known {
				c.knownPublicPorts[pKey] = struct{}{}
				signals = append(signals, core.Signal{
					Source:      "exposure",
					NodeID:      c.nodeID,
					Fingerprint: fmt.Sprintf("open_port:%s:%s:%d", c.nodeID, protoFam, pe.Port),
					Title:       fmt.Sprintf("New public listening port opened: %s %s:%d (%s, PID %d)", pe.Proto, pe.LocalAddr, pe.Port, pe.ProcessName, pe.PID),
					Severity:    core.SeverityHigh,
					RawData: map[string]any{
						"proto":      pe.Proto,
						"local_addr": pe.LocalAddr,
						"port":       pe.Port,
						"pid":        pe.PID,
						"process":    pe.ProcessName,
					},
					TS: now,
				})
			}
		}
	}
	c.mu.Unlock()

	// Pass 2: bounded read-only active TCP probes on loopback/listening ports within a 10s total budget.
	probeCtx, cancelProbes := context.WithTimeout(ctx, probeBudget)
	defer cancelProbes()

	fanOutSignaledPIDs := make(map[int]bool)
	for i := range ports {
		pe := &ports[i]
		exe := portExes[i]
		isUDP := pe.Proto == "udp" || pe.Proto == "udp6"

		// Never active-probe UDP sockets or vigil's own sockets (avoids self-inflicted TLS handshake error storms on hub :8445).
		var httpFindings []string
		var redisUnauth, dockerUnauth bool
		isSelfListener := pe.PID > 0 && pe.PID == selfPID
		if !isUDP && activeScan && !isSelfListener && pe.Port > 0 && pe.Port != 22 {
			targetHost := probeTargetHost(pe.LocalAddr, pe.Proto)
			// Only probe non-high ephemeral or public/known ports quickly within context budget.
			if pe.Public || isInterestingLocalPort(pe.Port) {
				cacheKey := probeCacheKey{
					localAddr: pe.LocalAddr,
					port:      pe.Port,
					pid:       pe.PID,
					exe:       exe,
				}
				c.mu.RLock()
				entry, hit := c.probeCache[cacheKey]
				c.mu.RUnlock()
				if !hit || now.Sub(entry.probedAt) >= cacheTTL || now.Before(entry.probedAt) {
					if probeCtx.Err() == nil {
						entry = probeCacheEntry{probedAt: now}
						entry.openProxy, entry.loopbackSSRF, entry.authGated, entry.proxyDetail = checkOpenProxyDetailed(probeCtx, targetHost, pe.Port)
						if probeCtx.Err() == nil && pe.Port == 6379 {
							entry.redisUnauth = probeRedisUnauth(probeCtx, targetHost, pe.Port)
						}
						if probeCtx.Err() == nil && (pe.Port == 2375 || pe.Port == 2376) {
							entry.dockerUnauth = probeDockerUnauth(probeCtx, targetHost, pe.Port)
						}
						if probeCtx.Err() == nil && pe.Public && !entry.openProxy && !entry.authGated && pe.Port != 6379 && pe.Port != 2375 && pe.Port != 2376 {
							entry.httpFindings = ProbeHTTPExposure(probeCtx, targetHost, pe.Port)
						}
						if probeCtx.Err() == nil {
							c.mu.Lock()
							if c.probeCache == nil {
								c.probeCache = make(map[probeCacheKey]probeCacheEntry)
							}
							if len(c.probeCache) >= maxProbeCacheEntries {
								for k, v := range c.probeCache {
									if now.Sub(v.probedAt) >= cacheTTL {
										delete(c.probeCache, k)
									}
								}
								for len(c.probeCache) >= maxProbeCacheEntries {
									var oldestKey probeCacheKey
									var oldestTS time.Time
									first := true
									for k, v := range c.probeCache {
										if first || v.probedAt.Before(oldestTS) {
											oldestKey = k
											oldestTS = v.probedAt
											first = false
										}
									}
									delete(c.probeCache, oldestKey)
								}
							}
							c.probeCache[cacheKey] = entry
							c.mu.Unlock()
						}
					} else {
						entry = probeCacheEntry{}
					}
				}

				if entry.openProxy {
					pe.OpenProxy = true
					pe.IsProxy = true
					pe.Warnings = append(pe.Warnings, "open proxy: "+entry.proxyDetail)
				}
				if entry.loopbackSSRF {
					pe.LoopbackSSRF = true
					pe.Warnings = append(pe.Warnings, "loopback SSRF via proxy: "+entry.proxyDetail)
				}
				if entry.redisUnauth {
					redisUnauth = true
					pe.Warnings = append(pe.Warnings, "unauthenticated Redis PING succeeded")
				}
				if entry.dockerUnauth {
					dockerUnauth = true
					pe.Warnings = append(pe.Warnings, "unauthenticated Docker API /version exposed")
				}
				if len(entry.httpFindings) > 0 {
					httpFindings = append([]string(nil), entry.httpFindings...)
					pe.Warnings = append(pe.Warnings, httpFindings...)
				}
			}
		}

		if pe.OpenProxy || pe.LoopbackSSRF {
			if pe.PID > 0 {
				fanOutSignaledPIDs[pe.PID] = true
			}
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
					"warnings":      append([]string(nil), pe.Warnings...),
				},
				TS: now,
			})
		} else if pe.ProxyFanOut >= threshold {
			if pe.PID > 0 {
				fanOutSignaledPIDs[pe.PID] = true
			}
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

		if redisUnauth {
			sev := core.SeverityHigh
			if pe.Public {
				sev = core.SeverityCritical
			}
			signals = append(signals, core.Signal{
				Source:         "exposure",
				NodeID:         c.nodeID,
				Fingerprint:    fmt.Sprintf("unauth_redis:%s:%d", c.nodeID, pe.Port),
				Title:          fmt.Sprintf("Unauthenticated Redis exposed on port %d (%s)", pe.Port, pe.LocalAddr),
				Severity:       sev,
				ForceImmediate: pe.Public,
				RawData: map[string]any{
					"port":       pe.Port,
					"local_addr": pe.LocalAddr,
					"pid":        pe.PID,
					"process":    pe.ProcessName,
					"public":     pe.Public,
				},
				TS: now,
			})
		}
		if dockerUnauth {
			sev := core.SeverityCritical
			signals = append(signals, core.Signal{
				Source:         "exposure",
				NodeID:         c.nodeID,
				Fingerprint:    fmt.Sprintf("unauth_docker:%s:%d", c.nodeID, pe.Port),
				Title:          fmt.Sprintf("Unauthenticated Docker API exposed on port %d (%s)", pe.Port, pe.LocalAddr),
				Severity:       sev,
				ForceImmediate: pe.Public,
				RawData: map[string]any{
					"port":       pe.Port,
					"local_addr": pe.LocalAddr,
					"pid":        pe.PID,
					"process":    pe.ProcessName,
					"public":     pe.Public,
				},
				TS: now,
			})
		}
		if len(httpFindings) > 0 {
			signals = append(signals, core.Signal{
				Source:      "exposure",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("http_exposure:%s:%d", c.nodeID, pe.Port),
				Title:       fmt.Sprintf("HTTP exposure on port %d (%s): %s", pe.Port, pe.ProcessName, strings.Join(httpFindings, "; ")),
				Severity:    core.SeverityHigh,
				RawData: map[string]any{
					"port":       pe.Port,
					"local_addr": pe.LocalAddr,
					"pid":        pe.PID,
					"process":    pe.ProcessName,
					"findings":   httpFindings,
				},
				TS: now,
			})
		}
	}

	// Pass 3: evaluate proxy fan-out across ALL PIDs independently of LISTEN sockets
	// (catches outbound-only reverse tunnels/proxies such as chisel/frp/ssh -R and multi-worker proxies).
	if len(fanOut) > 0 {
		pids := make([]int, 0, len(fanOut))
		for pid := range fanOut {
			pids = append(pids, pid)
		}
		sort.Ints(pids)
		for _, pid := range pids {
			fo := fanOut[pid]
			if fo < threshold || fanOutSignaledPIDs[pid] {
				continue
			}
			procName, _, _, _, _ := inspectPIDBasic(procRoot, pid)
			signals = append(signals, core.Signal{
				Source:      "exposure",
				NodeID:      c.nodeID,
				Fingerprint: fmt.Sprintf("proxy_fanout:%s:%d:0", c.nodeID, pid),
				Title:       fmt.Sprintf("Proxy fan-out detected: PID %d (%s) connected to %d external IPs", pid, procName, fo),
				Severity:    core.SeverityHigh,
				RawData: map[string]any{
					"pid":           pid,
					"process":       procName,
					"port":          0,
					"fan_out":       fo,
					"outbound_only": true,
				},
				TS: now,
			})
		}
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

	// Update latestPorts with any probe enrichments and expire stale probeCache entries.
	enrichedSnap := expClonePortExposures(ports)
	c.mu.Lock()
	c.latestPorts = enrichedSnap
	for k, v := range c.probeCache {
		if now.Sub(v.probedAt) >= cacheTTL {
			delete(c.probeCache, k)
		}
	}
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
	reNginxRoot      = regexp.MustCompile(`(?m)^[^#\n]*?(?:^|[;{\s])(?:root|alias)\s+(?:(?:"(?:/|/root/?|/etc/?)")|(?:'(?:/|/root/?|/etc/?)')|(?:/|/root/?|/etc/?))\s*;`)
	reNginxAutoindex = regexp.MustCompile(`(?mi)^\s*autoindex\s+on\s*;`)
	reNginxAlias     = regexp.MustCompile(`(?m)^\s*location\s+(?:(?:\^~|~\*|~|=)\s+)?['"]?([^\s{'"]+)['"]?\s*\{[^}]*\balias\s+['"]?([^\s;'"]+)['"]?\s*;`)
	reCaddyRoot      = regexp.MustCompile(`(?m)^\s*root\s+(?:\*\s+)?(?:(?:"(?:/|/root/?|/etc/?)")|(?:'(?:/|/root/?|/etc/?)')|(?:/|/root/?|/etc/?))\s*$`)
)

func readDirInRoot(root *os.Root, rel string) ([]os.DirEntry, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("not a directory")
	}
	return f.ReadDir(-1)
}

func readBoundedRegularInRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, fmt.Errorf("non-regular or oversized file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeded max size")
	}
	return data, nil
}

// AuditPostDeployDirs scans systemd unit files, *.service.d/*.conf drop-ins, and nginx/caddy configs for risky directives.
func AuditPostDeployDirs(systemdDirs, webDirs []string) []AuditFinding {
	var findings []AuditFinding
	for _, dir := range systemdDirs {
		root, rerr := os.OpenRoot(dir)
		if rerr != nil {
			continue
		}
		entries, err := readDirInRoot(root, ".")
		if err != nil {
			_ = root.Close()
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				if strings.HasSuffix(e.Name(), ".service.d") {
					dropEntries, derr := readDirInRoot(root, e.Name())
					if derr != nil {
						continue
					}
					for _, de := range dropEntries {
						if de.IsDir() || !strings.HasSuffix(de.Name(), ".conf") {
							continue
						}
						rel := filepath.Join(e.Name(), de.Name())
						data, rerr := readBoundedRegularInRoot(root, rel, 64*1024)
						if rerr != nil {
							continue
						}
						path := filepath.Join(dir, rel)
						findings = append(findings, AuditSystemdUnit(path, string(data))...)
					}
				}
				continue
			}
			if !strings.HasSuffix(e.Name(), ".service") {
				continue
			}
			data, rerr := readBoundedRegularInRoot(root, e.Name(), 64*1024)
			if rerr != nil {
				continue
			}
			path := filepath.Join(dir, e.Name())
			findings = append(findings, AuditSystemdUnit(path, string(data))...)
		}
		_ = root.Close()
	}
	const (
		maxWebAuditDepth = 4
		maxWebAuditFiles = 256
	)
	for _, dir := range webDirs {
		cleanDir := filepath.Clean(dir)
		root, rerr := os.OpenRoot(cleanDir)
		if rerr != nil {
			continue
		}
		auditedFiles := 0
		_ = filepath.WalkDir(cleanDir, func(path string, d os.DirEntry, err error) error {
			if auditedFiles >= maxWebAuditFiles {
				return filepath.SkipAll
			}
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			rel, rerr := filepath.Rel(cleanDir, path)
			if rerr != nil || strings.HasPrefix(rel, "..") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if rel != "." {
					depth := strings.Count(rel, string(filepath.Separator)) + 1
					if depth > maxWebAuditDepth {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if rel == "." || strings.Count(rel, string(filepath.Separator)) > maxWebAuditDepth {
				return nil
			}
			auditedFiles++
			data, derr := readBoundedRegularInRoot(root, rel, 256*1024)
			if derr != nil {
				return nil
			}
			findings = append(findings, AuditWebConfig(path, string(data))...)
			return nil
		})
		_ = root.Close()
	}
	return findings
}

var vendorSystemdPrefixes = []string{
	"/lib/systemd/system",
	"/usr/lib/systemd/system",
}

func isVendorSystemdPath(p string) bool {
	clean := filepath.Clean(p)
	for _, prefix := range vendorSystemdPrefixes {
		pref := filepath.Clean(prefix)
		if clean == pref || strings.HasPrefix(clean, pref+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// isStockSystemdUnit returns true ONLY for units living under /lib/systemd/system or
// /usr/lib/systemd/system, symlinks resolving into those vendor directories, or exact vigil.service.
func isStockSystemdUnit(path string) bool {
	if isVendorSystemdPath(path) {
		return true
	}
	if filepath.Base(path) == "vigil.service" {
		return true
	}
	if target, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		if isVendorSystemdPath(target) {
			return true
		}
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if isVendorSystemdPath(resolved) {
			return true
		}
	}
	return false
}

func expIsSuspiciousExecPath(token string) bool {
	tok := strings.TrimSpace(token)
	tok = strings.TrimLeft(tok, "-@+!:")
	tok = strings.Trim(tok, `"'`)
	if tok == "" {
		return false
	}
	for _, pref := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/", "/memfd:"} {
		if strings.HasPrefix(tok, pref) {
			return true
		}
	}
	return tok == "/tmp" || tok == "/dev/shm" || tok == "/var/tmp" || tok == "/run/shm"
}

func expExecLineHasSuspiciousPath(val string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	for _, tok := range strings.Fields(val) {
		if expIsSuspiciousExecPath(tok) {
			return true
		}
		// Handle key=value or shell -c "/tmp/..." quoted segments.
		for _, sub := range strings.FieldsFunc(tok, func(r rune) bool {
			return r == '=' || r == ';' || r == '|' || r == '&' || r == '\'' || r == '"'
		}) {
			if expIsSuspiciousExecPath(sub) {
				return true
			}
		}
	}
	return false
}

// AuditSystemdUnit flags User=root/0 (for non-stock units), risky WorkingDirectory,
// and high-risk ExecStart/Environment persistence patterns.
func AuditSystemdUnit(path, content string) []AuditFinding {
	var out []AuditFinding
	isStock := isStockSystemdUnit(path)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !isStock && strings.EqualFold(key, "User") && (strings.EqualFold(val, "root") || val == "0") {
			out = append(out, AuditFinding{
				Rule:     "systemd_user_root",
				File:     path,
				Detail:   "service runs as User=" + val + " in " + filepath.Base(path),
				Severity: core.SeverityInfo,
			})
		}
		if strings.EqualFold(key, "WorkingDirectory") {
			cleanWD := strings.Trim(val, `"'`)
			if expIsSuspiciousExecPath(cleanWD) {
				out = append(out, AuditFinding{
					Rule:     "systemd_bad_workdir",
					File:     path,
					Detail:   fmt.Sprintf("service uses high-risk %s=%s in %s", key, cleanWD, filepath.Base(path)),
					Severity: core.SeverityHigh,
				})
			} else if cleanWD == "/" || cleanWD == "/root" || cleanWD == "/root/" || strings.HasPrefix(cleanWD, "/root/") {
				out = append(out, AuditFinding{
					Rule:     "systemd_bad_workdir",
					File:     path,
					Detail:   fmt.Sprintf("service uses %s=%s in %s", key, cleanWD, filepath.Base(path)),
					Severity: core.SeverityInfo,
				})
			}
		}
		if strings.EqualFold(key, "ExecStart") ||
			strings.EqualFold(key, "ExecStartPre") ||
			strings.EqualFold(key, "ExecStartPost") ||
			strings.EqualFold(key, "ExecReload") ||
			strings.EqualFold(key, "ExecStop") {
			if expExecLineHasSuspiciousPath(val) {
				out = append(out, AuditFinding{
					Rule:     "systemd_suspicious_exec",
					File:     path,
					Detail:   fmt.Sprintf("service executes from temporary/shm path (%s) in %s", key, filepath.Base(path)),
					Severity: core.SeverityHigh,
				})
			}
		}
		if strings.EqualFold(key, "Environment") && strings.Contains(strings.ToUpper(val), "LD_PRELOAD=") {
			out = append(out, AuditFinding{
				Rule:     "systemd_suspicious_env",
				File:     path,
				Detail:   "service sets LD_PRELOAD in " + filepath.Base(path),
				Severity: core.SeverityHigh,
			})
		}
	}
	return out
}

// AuditWebConfig flags nginx/caddy root /, /root, /etc, autoindex on, and alias traversal bugs.
func AuditWebConfig(path, content string) []AuditFinding {
	var out []AuditFinding
	if reNginxRoot.MatchString(content) || reCaddyRoot.MatchString(content) {
		out = append(out, AuditFinding{
			Rule:     "web_root_filesystem",
			File:     path,
			Detail:   "web server exposes /, /root, or /etc in " + filepath.Base(path),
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
// and checks whether each proxy allows loopback-SSRF dialing.
func CheckOpenProxy(ctx context.Context, host string, port int) (openProxy bool, loopbackSSRF bool, detail string) {
	openProxy, loopbackSSRF, _, detail = checkOpenProxyDetailed(ctx, host, port)
	return openProxy, loopbackSSRF, detail
}

func checkOpenProxyDetailed(ctx context.Context, host string, port int) (openProxy bool, loopbackSSRF bool, authGated bool, detail string) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// 1. SOCKS5 no-auth handshake + CONNECT 127.0.0.1:1 SSRF check.
	if ok, ssrf, gated, msg := probeSOCKS5Detailed(ctx, addr); ok || gated {
		return ok, ssrf, gated, msg
	}
	// 2. SOCKS4 probe against 127.0.0.1:1.
	if ok, ssrf, msg := probeSOCKS4(ctx, addr); ok {
		return true, ssrf, false, msg
	}
	// 3. HTTP CONNECT probe against a dummy loopback target (tests open HTTP proxy + loopback-SSRF).
	httpOpen, ssrf, gated, msg := probeHTTPConnectDetailed(ctx, addr)
	if httpOpen || ssrf || gated {
		return httpOpen, ssrf, gated, msg
	}
	return false, false, false, ""
}

func expConnDeadline(ctx context.Context, d time.Duration) time.Time {
	dl := time.Now().Add(d)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func expParseHTTPStatusCode(statusLine string) (proto string, code int, ok bool) {
	statusLine = strings.TrimSpace(statusLine)
	if !strings.HasPrefix(statusLine, "HTTP/1.") {
		return "", 0, false
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || len(fields[1]) != 3 {
		return "", 0, false
	}
	if fields[0] != "HTTP/1.0" && fields[0] != "HTTP/1.1" {
		return "", 0, false
	}
	c, err := strconv.Atoi(fields[1])
	if err != nil || c < 100 || c > 599 {
		return "", 0, false
	}
	return fields[0], c, true
}

func probeSOCKS5Detailed(ctx context.Context, addr string) (openProxy bool, loopbackSSRF bool, authGated bool, detail string) {
	if ctx.Err() != nil {
		return false, false, false, ""
	}
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, false, false, ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(expConnDeadline(ctx, 600*time.Millisecond))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false, false, false, ""
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		return false, false, false, ""
	}
	if greet[0] != 0x05 {
		return false, false, false, ""
	}
	if greet[1] != 0x00 {
		// Valid SOCKS5 server rejected no-auth (e.g. 0x02 user/pass or 0xFF no acceptable method).
		if greet[1] == 0x02 || greet[1] == 0xff {
			return false, false, true, ""
		}
		return false, false, false, ""
	}
	// Test loopback-SSRF via CONNECT 127.0.0.1:1 (closed port).
	connectReq := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x01}
	if _, err := conn.Write(connectReq); err != nil {
		return true, false, false, "SOCKS5 no-auth accepted"
	}
	respHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, respHdr); err != nil {
		return true, false, false, "SOCKS5 no-auth accepted"
	}
	if respHdr[0] != 0x05 {
		return true, false, false, "SOCKS5 no-auth accepted"
	}
	// REP 0x00 = succeeded, 0x05 = connection refused (dialed loopback!).
	// REP 0x02 = connection not allowed by ruleset (policy-blocked).
	switch respHdr[1] {
	case 0x00:
		return true, true, false, "SOCKS5 no-auth accepted and allowed CONNECT 127.0.0.1:1"
	case 0x05:
		return true, true, false, "SOCKS5 no-auth accepted and attempted loopback dial (connection refused)"
	case 0x02:
		return true, false, false, "SOCKS5 no-auth accepted (loopback blocked by ruleset)"
	default:
		return true, false, false, fmt.Sprintf("SOCKS5 no-auth accepted (rep=0x%02x)", respHdr[1])
	}
}

func probeSOCKS4(ctx context.Context, addr string) (openProxy bool, loopbackSSRF bool, detail string) {
	if ctx.Err() != nil {
		return false, false, ""
	}
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, false, ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(expConnDeadline(ctx, 400*time.Millisecond))
	// CONNECT 127.0.0.1:1, empty userid
	req := []byte{0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00}
	if _, err := conn.Write(req); err != nil {
		return false, false, ""
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false, false, ""
	}
	if buf[0] != 0x00 {
		return false, false, ""
	}
	switch buf[1] {
	case 0x5A:
		return true, true, "SOCKS4 proxy granted CONNECT 127.0.0.1:1"
	case 0x5B:
		// Rejected or failed; cannot confirm loopback dial without distinguishing policy vs refused.
		return true, false, "SOCKS4 proxy responded rejected/failed (0x5b)"
	default:
		return false, false, ""
	}
}

func probeHTTPConnect(ctx context.Context, addr string) (openProxy bool, loopbackSSRF bool, detail string) {
	openProxy, loopbackSSRF, _, detail = probeHTTPConnectDetailed(ctx, addr)
	return openProxy, loopbackSSRF, detail
}

func probeHTTPConnectDetailed(ctx context.Context, addr string) (openProxy bool, loopbackSSRF bool, authGated bool, detail string) {
	if ctx.Err() != nil {
		return false, false, false, ""
	}
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false, false, false, ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(expConnDeadline(ctx, 500*time.Millisecond))
	req := "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return false, false, false, ""
	}
	reader := bufio.NewReader(io.LimitReader(conn, maxHTTPStatusReadBytes))
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		return false, false, false, ""
	}
	_, code, ok := expParseHTTPStatusCode(statusLine)
	if !ok {
		return false, false, false, ""
	}
	if code == http.StatusProxyAuthRequired || code == http.StatusUnauthorized {
		return false, false, true, ""
	}
	if code == http.StatusOK {
		return true, true, false, "HTTP CONNECT allowed loopback target (HTTP 200)"
	}
	// 502/504 from an HTTP proxy means it accepted CONNECT and attempted to dial loopback.
	// Verify baseline GET / does not also return 502/504 (normal reverse proxy with down upstream).
	if code == http.StatusBadGateway || code == http.StatusGatewayTimeout {
		if baseStatus := probeHTTPGetStatus(ctx, addr); baseStatus != "" {
			if _, baseCode, ok := expParseHTTPStatusCode(baseStatus); ok && (baseCode == http.StatusBadGateway || baseCode == http.StatusGatewayTimeout) {
				return false, false, false, ""
			}
		}
		return true, true, false, fmt.Sprintf("HTTP CONNECT attempted loopback dial (HTTP %d)", code)
	}
	return false, false, false, ""
}

func probeHTTPGetStatus(ctx context.Context, addr string) string {
	if ctx.Err() != nil {
		return ""
	}
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(expConnDeadline(ctx, 500*time.Millisecond))
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")); err != nil {
		return ""
	}
	statusLine, err := bufio.NewReader(io.LimitReader(conn, maxHTTPStatusReadBytes)).ReadString('\n')
	if err != nil {
		return ""
	}
	proto, code, ok := expParseHTTPStatusCode(statusLine)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %d", proto, code)
}

func isKnownTLSPort(port int) bool {
	switch port {
	case 443, 8443, 8445, 4443, 9443:
		return true
	default:
		return false
	}
}

// hasUnsolicitedNonHTTPBanner performs a brief 150ms read-only peek on a freshly dialed
// TCP socket to detect non-HTTP banner-on-connect protocols (e.g. custom TCP services,
// SMTP, POP3, SSH, MySQL) before invoking http.Client, avoiding "Unsolicited response
// received on idle HTTP channel" log noise from net/http.Transport.
func hasUnsolicitedNonHTTPBanner(ctx context.Context, host string, port int) (nonHTTP bool, unreachable bool) {
	if ctx.Err() != nil {
		return false, true
	}
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false, true
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(expConnDeadline(ctx, 150*time.Millisecond))
	buf := make([]byte, 64)
	n, rerr := conn.Read(buf)
	if n > 0 {
		prefix := strings.ToUpper(strings.TrimSpace(string(buf[:n])))
		if !strings.HasPrefix(prefix, "HTTP/") {
			return true, false
		}
		return false, false
	}
	if rerr != nil {
		var netErr net.Error
		if errors.As(rerr, &netErr) && netErr.Timeout() {
			return false, false
		}
	}
	return false, false
}

func isHTTPSMismatchBody(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "https") ||
		strings.Contains(lower, "ssl") ||
		strings.Contains(lower, "tls")
}

func isLikelyTLSTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	return true
}

const selfProbeUserAgent = "vigil-self-probe"

func probeHTTPExposureWithScheme(ctx context.Context, client *http.Client, scheme, host string, port int) (findings []string, firstStatus int, firstErr error) {
	base := scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	protoLabel := strings.ToUpper(scheme)
	paths := []string{"/.env", "/.git/config", "/swagger.json", "/docs", "/metrics", "/debug/pprof", "/admin", "/../etc/passwd", "/%2e%2e/etc/passwd"}

	for i, p := range paths {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+p, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", selfProbeUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			if i == 0 {
				return nil, 0, err
			}
			break // service stopped speaking HTTP/HTTPS
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if i == 0 {
			firstStatus = resp.StatusCode
			if scheme == "http" && resp.StatusCode == http.StatusBadRequest && isHTTPSMismatchBody(string(body)) {
				return nil, resp.StatusCode, nil
			}
		}
		if resp.StatusCode == http.StatusOK && len(body) > 0 {
			content := string(body)
			lower := strings.ToLower(content)
			switch p {
			case "/.env":
				if strings.Contains(content, "=") && !strings.Contains(lower, "<html") {
					findings = append(findings, fmt.Sprintf("exposed /.env (%s 200)", protoLabel))
				}
			case "/.git/config":
				if strings.Contains(content, "[core]") {
					findings = append(findings, fmt.Sprintf("exposed /.git/config (%s 200)", protoLabel))
				}
			case "/metrics":
				if strings.Contains(content, "# HELP") || strings.Contains(content, "# TYPE") {
					findings = append(findings, fmt.Sprintf("exposed Prometheus /metrics (%s 200)", protoLabel))
				}
			case "/debug/pprof":
				if strings.Contains(content, "goroutine") || strings.Contains(content, "pprof") {
					findings = append(findings, fmt.Sprintf("exposed /debug/pprof (%s 200)", protoLabel))
				}
			case "/swagger.json":
				if strings.Contains(content, "openapi") || strings.Contains(content, "swagger") {
					findings = append(findings, fmt.Sprintf("exposed /swagger.json (%s 200)", protoLabel))
				}
			case "/docs":
				if strings.Contains(lower, "swagger") || strings.Contains(lower, "redoc") {
					findings = append(findings, fmt.Sprintf("exposed API /docs (%s 200)", protoLabel))
				}
			case "/admin":
				hasLoginGate := strings.Contains(lower, `type="password"`) ||
					strings.Contains(lower, `type='password'`) ||
					strings.Contains(lower, "sign in") ||
					strings.Contains(lower, "log in") ||
					strings.Contains(lower, "login")
				if !hasLoginGate && (strings.Contains(lower, "admin panel") || strings.Contains(lower, "admin dashboard") || strings.Contains(lower, "<title>index of /admin")) {
					findings = append(findings, fmt.Sprintf("exposed unauthenticated /admin (%s 200)", protoLabel))
				}
			case "/../etc/passwd", "/%2e%2e/etc/passwd":
				if strings.Contains(content, "root:x:0:0:") {
					findings = append(findings, "path traversal exposes /etc/passwd via "+p)
				}
			}
		}
	}

	// CORS reflection and root directory listing check.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err == nil {
		const evilOrigin = "https://vigil-cors-check.invalid"
		req.Header.Set("User-Agent", selfProbeUserAgent)
		req.Header.Set("Origin", evilOrigin)
		if resp, err := client.Do(req); err == nil {
			acao := resp.Header.Get("Access-Control-Allow-Origin")
			acac := resp.Header.Get("Access-Control-Allow-Credentials")
			rootBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if acao == evilOrigin && strings.EqualFold(acac, "true") {
				findings = append(findings, "reflected CORS Origin with Allow-Credentials: true")
			}
			if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(string(rootBody)), "<title>index of /") {
				findings = append(findings, fmt.Sprintf("exposed directory listing on / (%s 200)", protoLabel))
			}
		}
	}
	return findings, firstStatus, nil
}

// ProbeHTTPExposure executes bounded read-only HTTP/HTTPS checks for exposed secrets,
// debug/admin endpoints, directory listings, and CORS reflection.
// Known TLS ports (443, 8443, 8445, 4443, 9443) are probed over HTTPS first, and plain HTTP
// probes that hit HTTP 400 or a TLS transport error automatically retry over HTTPS.
func ProbeHTTPExposure(ctx context.Context, host string, port int) []string {
	if !isKnownTLSPort(port) {
		if nonHTTP, unreachable := hasUnsolicitedNonHTTPBanner(ctx, host, port); nonHTTP || unreachable {
			return nil
		}
	}

	tr := &http.Transport{
		// Explicitly disable Proxy so HTTP_PROXY/HTTPS_PROXY env vars cannot hijack
		// local exposure probes (ready for Wave 2 netguard transport swap).
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 -- read-only localhost exposure probe against local/self-signed TLS listeners
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   1500 * time.Millisecond,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	if isKnownTLSPort(port) {
		findings, _, err := probeHTTPExposureWithScheme(ctx, client, "https", host, port)
		if err == nil {
			return findings
		}
		if ctx.Err() == nil && isLikelyTLSTransportError(err) {
			httpFindings, _, httpErr := probeHTTPExposureWithScheme(ctx, client, "http", host, port)
			if httpErr == nil {
				return httpFindings
			}
		}
		return findings
	}

	findings, firstStatus, firstErr := probeHTTPExposureWithScheme(ctx, client, "http", host, port)
	if ctx.Err() == nil && (firstStatus == http.StatusBadRequest || isLikelyTLSTransportError(firstErr)) {
		httpsFindings, _, httpsErr := probeHTTPExposureWithScheme(ctx, client, "https", host, port)
		if httpsErr == nil {
			return httpsFindings
		}
	}
	return findings
}

func probeRedisUnauth(ctx context.Context, host string, port int) bool {
	if ctx.Err() != nil {
		return false
	}
	d := net.Dialer{Timeout: 400 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(expConnDeadline(ctx, 400*time.Millisecond))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false
	}
	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	return strings.HasPrefix(string(buf[:n]), "+PONG")
}

func dockerProbeSchemes(port int) []string {
	if port == 2376 {
		return []string{"https", "http"}
	}
	return []string{"http", "https"}
}

func probeDockerUnauthWithScheme(ctx context.Context, client *http.Client, scheme, host string, port int) (unauth bool, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, strconv.Itoa(port))+"/version", nil)
	if err != nil {
		return false, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode == http.StatusOK && strings.Contains(string(body), "ApiVersion"), resp.StatusCode, nil
}

func probeDockerUnauth(ctx context.Context, host string, port int) bool {
	tr := &http.Transport{
		// Explicitly disable Proxy so HTTP_PROXY/HTTPS_PROXY env vars cannot hijack
		// local Docker daemon exposure probes (ready for Wave 2 netguard transport swap).
		Proxy:             nil,
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // #nosec G402 -- read-only local Docker daemon exposure probe against self-signed TLS listener
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   500 * time.Millisecond,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	schemes := dockerProbeSchemes(port)
	unauth, status, err := probeDockerUnauthWithScheme(ctx, client, schemes[0], host, port)
	if unauth {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	shouldFallback := isLikelyTLSTransportError(err) || (schemes[0] == "http" && status == http.StatusBadRequest)
	if !shouldFallback {
		return false
	}
	unauth, _, _ = probeDockerUnauthWithScheme(ctx, client, schemes[1], host, port)
	return unauth
}

func expIsExternalRemoteIP(addrStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(addrStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() || addr.IsMulticast() || cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}

// DetectProxyFanOut counts distinct outbound external IPs per PID for ESTABLISHED TCP sockets,
// excluding inbound client connections accepted on any host listening port (including multi-worker servers).
func DetectProxyFanOut(conns []TCPConn, threshold int) map[int]int {
	allListenPorts := make(map[int]struct{})
	for _, c := range conns {
		if c.Proto == "udp" || c.Proto == "udp6" {
			continue
		}
		if c.State != tcpStateListen || c.LocalPort <= 0 {
			continue
		}
		allListenPorts[c.LocalPort] = struct{}{}
	}

	byPID := make(map[int]map[string]struct{})
	for _, c := range conns {
		if c.Proto == "udp" || c.Proto == "udp6" {
			continue
		}
		if c.PID <= 0 || c.State != tcpStateEstablished {
			continue
		}
		if !expIsExternalRemoteIP(c.RemoteAddr) {
			continue
		}
		// Skip inbound visitor connections hitting a listening port on this host
		// (handles multi-worker nginx/gunicorn where worker PIDs share a listening socket).
		if _, isInbound := allListenPorts[c.LocalPort]; isInbound {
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

// ParseProcNetTCP parses /proc/net/tcp, /proc/net/tcp6, /proc/net/udp, or /proc/net/udp6 rows.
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

// ParseProcNetUDP parses /proc/net/udp or /proc/net/udp6 rows.
func ParseProcNetUDP(path, proto string) ([]TCPConn, error) {
	return ParseProcNetTCP(path, proto)
}

func expReadEphemeralPortRange(procRoot string) (int, int) {
	const (
		defaultLow  = 32768
		defaultHigh = 60999
	)
	data, err := os.ReadFile(filepath.Join(procRoot, "sys/net/ipv4/ip_local_port_range"))
	if err != nil {
		return defaultLow, defaultHigh
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return defaultLow, defaultHigh
	}
	low, err1 := strconv.Atoi(fields[0])
	high, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || low <= 0 || high < low || high > 65535 {
		return defaultLow, defaultHigh
	}
	return low, high
}

func expIsUDPEphemeralPort(port, ephemLow, ephemHigh int) bool {
	// Well-known UDP daemon ports that commonly reside in Linux's default ephemeral range.
	switch port {
	case 41641, 51820: // Tailscale, WireGuard
		return false
	}
	return port >= ephemLow && port <= ephemHigh
}

func expIsUnspecifiedAddr(addrStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(addrStr))
	if err != nil {
		return false
	}
	return addr.Unmap().IsUnspecified()
}

func expNormalizeProtoFamily(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "tcp", "tcp6":
		return "tcp"
	case "udp", "udp6":
		return "udp"
	default:
		return strings.ToLower(strings.TrimSpace(proto))
	}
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

func inspectPIDBasic(procRoot string, pid int) (name, cwd, uid, exe string, ageDays float64) {
	pDir := filepath.Join(procRoot, strconv.Itoa(pid))
	name, _, uid = parseProcStatusBasic(filepath.Join(pDir, "status"))
	if c, err := os.Readlink(filepath.Join(pDir, "cwd")); err == nil {
		cwd = c
	}
	if target, err := os.Readlink(filepath.Join(pDir, "exe")); err == nil {
		exe = target
		statPath := strings.TrimSuffix(target, " (deleted)")
		if fi, err := os.Stat(statPath); err == nil {
			ageDays = round2(time.Since(fi.ModTime()).Hours() / 24.0)
		}
	}
	return name, cwd, uid, exe, ageDays
}

func isDockerBoilerplateChain(chainName string) bool {
	up := strings.ToUpper(strings.TrimSpace(chainName))
	if up == "DOCKER-USER" {
		return false // operator-managed firewall rules live in DOCKER-USER
	}
	return up == "DOCKER" ||
		strings.HasPrefix(up, "DOCKER-ISOLATION") ||
		up == "DOCKER-FORWARD" ||
		up == "DOCKER-INTERNAL" ||
		up == "DOCKER-BRIDGE" ||
		up == "DOCKER-CT"
}

var (
	expDockerRFC1918Prefix = netip.MustParsePrefix("172.16.0.0/12")
	expReDockerIface       = regexp.MustCompile(`"(?:docker\d+|br-[0-9a-fA-F]+)"`)
)

func expExtractRuleIPs(line string) (addrs []netip.Addr, prefixes []netip.Prefix) {
	tokens := strings.FieldsFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '{' || r == '}' || r == '"' || r == '\''
	})
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(tok); err == nil {
			prefixes = append(prefixes, pfx)
			continue
		}
		if ap, err := netip.ParseAddrPort(tok); err == nil {
			addrs = append(addrs, ap.Addr().Unmap())
			continue
		}
		if addr, err := netip.ParseAddr(tok); err == nil {
			addrs = append(addrs, addr.Unmap())
			continue
		}
		if host, _, err := net.SplitHostPort(tok); err == nil {
			if addr, aerr := netip.ParseAddr(host); aerr == nil {
				addrs = append(addrs, addr.Unmap())
			}
		}
	}
	return addrs, prefixes
}

func expRuleHasPublicIP(addrs []netip.Addr, prefixes []netip.Prefix) bool {
	for _, a := range addrs {
		if !a.IsUnspecified() && isPublicBind(a.String()) {
			return true
		}
	}
	for _, p := range prefixes {
		a := p.Addr().Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsPrivate() || cgnatPrefix.Contains(a) {
			continue
		}
		return true
	}
	return false
}

func expRuleHasRFC1918DockerRange(addrs []netip.Addr, prefixes []netip.Prefix) bool {
	for _, a := range addrs {
		if a.Is4() && expDockerRFC1918Prefix.Contains(a) {
			return true
		}
	}
	for _, p := range prefixes {
		a := p.Addr().Unmap()
		if a.Is4() && expDockerRFC1918Prefix.Contains(a) && p.Bits() >= 12 {
			return true
		}
	}
	return false
}

func expRuleHasToken(fields []string, target string) bool {
	for _, f := range fields {
		if strings.EqualFold(f, target) {
			return true
		}
	}
	return false
}

func isDockerNATRuleLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return true
	}
	if strings.HasPrefix(trimmed, "type ") && strings.Contains(trimmed, " hook ") {
		return true
	}
	addrs, prefixes := expExtractRuleIPs(trimmed)
	// Never hide rules referencing public IPs/CIDRs (e.g., 172.2.x.x or external attacker IPs).
	if expRuleHasPublicIP(addrs, prefixes) {
		return false
	}
	fields := strings.Fields(trimmed)
	// Direct DNAT/SNAT/redirect rules in PREROUTING/POSTROUTING/OUTPUT are NOT Docker boilerplate
	// (Docker places container DNAT rules inside chain DOCKER).
	if expRuleHasToken(fields, "dnat") || expRuleHasToken(fields, "snat") || expRuleHasToken(fields, "redirect") {
		return false
	}
	// Genuine jumps to Docker boilerplate chains (excluding DOCKER-USER).
	for i := 0; i+1 < len(fields); i++ {
		if (strings.EqualFold(fields[i], "jump") || strings.EqualFold(fields[i], "goto")) && isDockerBoilerplateChain(fields[i+1]) {
			return true
		}
	}
	hasDockerIface := expReDockerIface.MatchString(trimmed)
	hasDockerCIDR := expRuleHasRFC1918DockerRange(addrs, prefixes)
	if expRuleHasToken(fields, "masquerade") {
		// Only summarize genuine Docker bridge or RFC1918 172.16.0.0/12 masquerade rules.
		return hasDockerIface || hasDockerCIDR
	}
	return hasDockerIface
}

// summarizeNftRuleset compacts verbose Docker-managed NAT/bridge boilerplate chains in
// `nft list ruleset` output while keeping all host INPUT/OUTPUT/FORWARD/DOCKER-USER/vigil
// firewall chains and non-Docker NAT/DNAT rules verbatim.
func summarizeNftRuleset(raw string) string {
	trimmedRaw := strings.TrimSpace(raw)
	if trimmedRaw == "" {
		return ""
	}
	lines := strings.Split(trimmedRaw, "\n")
	out := make([]string, 0, len(lines))

	currentTable := ""
	inChain := false
	chainName := ""
	chainIndent := ""
	chainDepth := 0
	var chainLines []string

	flushChain := func() {
		if len(chainLines) == 0 {
			return
		}
		ruleCount := 0
		hookLine := ""
		allDockerNAT := currentTable == "nat"
		dockerChainSafe := isDockerBoilerplateChain(chainName)
		for i, cl := range chainLines {
			if i == 0 || i == len(chainLines)-1 {
				continue
			}
			t := strings.TrimSpace(cl)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "type ") && strings.Contains(t, " hook ") {
				hookLine = t
				continue
			}
			ruleCount++
			if allDockerNAT && !isDockerNATRuleLine(t) {
				allDockerNAT = false
			}
			if dockerChainSafe {
				addrs, prefixes := expExtractRuleIPs(t)
				fields := strings.Fields(t)
				if (expRuleHasToken(fields, "dnat") || expRuleHasToken(fields, "snat") || expRuleHasToken(fields, "masquerade")) && expRuleHasPublicIP(addrs, prefixes) {
					dockerChainSafe = false
				}
			}
		}
		shouldCollapse := (dockerChainSafe && ruleCount > 0) ||
			(allDockerNAT && ruleCount >= 3 && (strings.EqualFold(chainName, "PREROUTING") || strings.EqualFold(chainName, "POSTROUTING") || strings.EqualFold(chainName, "OUTPUT")))
		if shouldCollapse {
			if hookLine != "" {
				out = append(out, fmt.Sprintf("%schain %s { %s; /* %d Docker NAT/bridge rules omitted */ }", chainIndent, chainName, hookLine, ruleCount))
			} else {
				out = append(out, fmt.Sprintf("%schain %s { /* %d Docker NAT/bridge rules omitted */ }", chainIndent, chainName, ruleCount))
			}
		} else {
			out = append(out, chainLines...)
		}
		chainLines = nil
		inChain = false
		chainName = ""
		chainDepth = 0
	}

	for _, line := range lines {
		t := strings.TrimSpace(line)
		if !inChain {
			if strings.HasPrefix(t, "table ") && strings.HasSuffix(t, "{") {
				fields := strings.Fields(t)
				if len(fields) >= 3 {
					currentTable = strings.ToLower(fields[2])
				}
				out = append(out, line)
				continue
			}
			if strings.HasPrefix(t, "chain ") && strings.HasSuffix(t, "{") {
				fields := strings.Fields(t)
				if len(fields) >= 2 {
					inChain = true
					chainName = fields[1]
					chainIndent = line[:len(line)-len(strings.TrimLeft(line, " \t"))]
					chainDepth = strings.Count(line, "{") - strings.Count(line, "}")
					chainLines = []string{line}
					if chainDepth <= 0 {
						flushChain()
					}
					continue
				}
			}
			if t == "}" {
				currentTable = ""
			}
			out = append(out, line)
			continue
		}
		chainLines = append(chainLines, line)
		chainDepth += strings.Count(line, "{") - strings.Count(line, "}")
		if chainDepth <= 0 {
			flushChain()
		}
	}
	if inChain {
		out = append(out, chainLines...)
	}
	return strings.Join(out, "\n")
}

func summarizeIptablesRules(raw string) string {
	trimmedRaw := strings.TrimSpace(raw)
	if trimmedRaw == "" {
		return ""
	}
	lines := strings.Split(trimmedRaw, "\n")
	out := make([]string, 0, len(lines))
	dockerOmitted := 0
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "-A" || fields[0] == "-N") && isDockerBoilerplateChain(fields[1]) {
			dockerOmitted++
			continue
		}
		out = append(out, line)
	}
	if dockerOmitted > 0 {
		out = append(out, fmt.Sprintf("# (%d Docker bridge/isolation rules omitted)", dockerOmitted))
	}
	return strings.Join(out, "\n")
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
			sections = append(sections, "=== nftables ===\n"+summarizeNftRuleset(string(out)))
		}
	}
	if len(sections) == 0 {
		if _, err := exec.LookPath("iptables"); err == nil {
			if out, err := exec.CommandContext(ctx, "iptables", "-w", "5", "-S").CombinedOutput(); err == nil {
				sections = append(sections, "=== iptables ===\n"+summarizeIptablesRules(string(out)))
			}
		}
	}
	if len(sections) == 0 {
		return "no firewall tool (ufw/nft/iptables) available or insufficient permissions"
	}
	return strings.Join(sections, "\n\n")
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func probeTargetHost(localAddr, proto string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(localAddr))
	if err == nil {
		addr = addr.Unmap()
		if !addr.IsUnspecified() {
			return addr.String()
		}
	}
	if proto == "tcp6" {
		return "::1"
	}
	return "127.0.0.1"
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
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() || cgnatPrefix.Contains(addr) {
		return false
	}
	return true
}

func isInterestingLocalPort(port int) bool {
	switch port {
	case 80, 443, 1080, 1081, 2375, 2376, 3000, 3128, 5000, 6379, 7890, 8000, 8080, 8081, 8118, 8443, 8888, 9000, 9050, 9090, 10808:
		return true
	}
	return false
}
