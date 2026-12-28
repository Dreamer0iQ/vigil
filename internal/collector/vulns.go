package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"vigil/internal/core"
	"vigil/internal/netguard"
)

const (
	defaultOSVBatchURL             = "https://api.osv.dev/v1/querybatch"
	defaultCISAKEVURL              = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	maxInventoryPackages           = 3000
	osvBatchChunkSize              = 500
	maxVulnDetailFetch             = 250
	maxVulnCacheEntries            = 5000
	maxOSVAffectedPerVuln          = 32
	maxOSVBinariesPerAff           = 16
	maxOSVDetailCacheBytes         = 4 << 20 // 4 MiB hard serialized JSON disk budget
	osvDetailCacheVersion          = 2
	vulnDetailConc                 = 6
	maxProcMapsBytes               = 2 << 20
	maxOSVBatchPages               = 5
	osvMaxDetailBodyBytes          = 16 << 20
	osvMaxBatchBodyBytes           = 16 << 20
	vulnMaxSummaryBytes            = 240
	vulnPkgCmdTimeout              = 15 * time.Second
	vulnKEVCacheTTL                = 24 * time.Hour
	vulnDetailCacheFilename        = "osv-detail-cache.json"
	vulnKEVCacheFilename           = "cisa-kev.json"
	apkDefaultInstalledDBPath      = "/lib/apk/db/installed"
	vulnDefaultUbuntuProStatusPath = "/var/lib/ubuntu-advantage/status.json"
)

var (
	reAPKPackage           = regexp.MustCompile(`^(.+)-([0-9][^\s-]*-r[0-9]+)$`)
	vulnReGoPre            = regexp.MustCompile(`^([0-9]+)\.([0-9]+)(?:\.([0-9]+))?(alpha|beta|rc)([0-9]+)$`)
	vulnReGoTwoPart        = regexp.MustCompile(`^([0-9]+)\.([0-9]+)$`)
	runningKernelReleaseFn = defaultRunningKernelRelease
)

// PackageRef identifies a discovered software package or Go module dependency.
type PackageRef struct {
	Name      string  `json:"name"`
	Version   string  `json:"version"`
	Ecosystem string  `json:"ecosystem"` // Go, Debian, Alpine, etc.
	Service   string  `json:"service"`
	Exposed   bool    `json:"exposed"`
	BinaryAge float64 `json:"binary_age_days,omitempty"`
}

// VulnsCollector builds a live software inventory (including Go debug/buildinfo
// parsed from ELF binaries of listening services) and matches against OSV.dev and CISA KEV.
type VulnsCollector struct {
	mu                     sync.RWMutex
	nodeID                 string
	interval               time.Duration
	cachePath              string
	procRoot               string
	osvURL                 string
	kevURL                 string
	osReleasePath          string
	apkInstalledPath       string
	ubuntuProStatusPath    string
	httpClient             *http.Client
	portsFn                func() []core.PortExposure
	inventoryFn            func(ctx context.Context) []PackageRef
	exeOwnerFn             func(ctx context.Context, exePath string) []string
	goInspectFn            func(binPath string) ([]PackageRef, error)
	runningKernelReleaseFn func() string
	latest                 []core.VulnFinding
	generation             uint64
	kevSet                 map[string]struct{}
	kevUpdatedAt           time.Time
	kevLoaded              bool
	vulnCache              map[string]osvVuln
	vulnCacheTouch         map[string]int64
	vulnCacheSeq           int64
	vulnCacheLoaded        bool
	detailCacheEcosystems  []string
	maxDetailCacheBytes    int
	lastScanComplete       bool
	lastQueryPartial       bool
	nowFn                  func() time.Time
}

var _ core.Collector = (*VulnsCollector)(nil)

var vulnsNetguardOpts = netguard.Options{
	AllowLoopback: false,
	AllowPrivate:  false,
}

func newSafeVulnsHTTPClient(opts netguard.Options) *http.Client {
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		tr = def.Clone()
	} else {
		tr = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	tr.DialContext = netguard.DialContext(opts, &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	})
	return &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *VulnsCollector) now() time.Time {
	c.mu.RLock()
	fn := c.nowFn
	c.mu.RUnlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// NewVulnsCollector creates a VulnsCollector querying OSV.dev batch and CISA KEV.
func NewVulnsCollector(nodeID string, interval time.Duration, cachePath string) *VulnsCollector {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	return &VulnsCollector{
		nodeID:              nodeID,
		interval:            interval,
		cachePath:           cachePath,
		procRoot:            "/proc",
		osvURL:              defaultOSVBatchURL,
		kevURL:              defaultCISAKEVURL,
		osReleasePath:       "/etc/os-release",
		apkInstalledPath:    apkDefaultInstalledDBPath,
		ubuntuProStatusPath: vulnDefaultUbuntuProStatusPath,
		httpClient:          newSafeVulnsHTTPClient(vulnsNetguardOpts),
		kevSet:              make(map[string]struct{}),
		vulnCache:           make(map[string]osvVuln),
		vulnCacheTouch:      make(map[string]int64),
		nowFn:               time.Now,
	}
}

// SetProcRoot overrides /proc (for tests).
func (c *VulnsCollector) SetProcRoot(root string) {
	c.mu.Lock()
	c.procRoot = root
	c.mu.Unlock()
}

// SetEndpoints overrides OSV.dev and CISA KEV URLs (for mock testing or mirrors).
func (c *VulnsCollector) SetEndpoints(osvURL, kevURL string) {
	c.mu.Lock()
	if osvURL != "" {
		c.osvURL = osvURL
	}
	if kevURL != "" {
		c.kevURL = kevURL
	}
	c.mu.Unlock()
}

// SetHTTPClient overrides the HTTP client.
func (c *VulnsCollector) SetHTTPClient(client *http.Client) {
	c.mu.Lock()
	if client != nil {
		c.httpClient = client
	}
	c.mu.Unlock()
}

// SetPortsProvider supplies listening PortExposure records so Go binaries and exposure flags match.
func (c *VulnsCollector) SetPortsProvider(fn func() []core.PortExposure) {
	c.mu.Lock()
	c.portsFn = fn
	c.mu.Unlock()
}

// SetInventoryFunc overrides live package inventory collection (for tests).
func (c *VulnsCollector) SetInventoryFunc(fn func(ctx context.Context) []PackageRef) {
	c.mu.Lock()
	c.inventoryFn = fn
	c.mu.Unlock()
}

// SetExeOwnerResolver overrides the /proc/<pid>/exe owning-package resolver (for tests).
func (c *VulnsCollector) SetExeOwnerResolver(fn func(ctx context.Context, exePath string) []string) {
	c.mu.Lock()
	c.exeOwnerFn = fn
	c.mu.Unlock()
}

// SetGoInspectFunc overrides Go ELF binary inspection (for tests).
func (c *VulnsCollector) SetGoInspectFunc(fn func(binPath string) ([]PackageRef, error)) {
	c.mu.Lock()
	c.goInspectFn = fn
	c.mu.Unlock()
}

// SetAPKInstalledPath overrides /lib/apk/db/installed (for tests).
func (c *VulnsCollector) SetAPKInstalledPath(path string) {
	c.mu.Lock()
	c.apkInstalledPath = path
	c.mu.Unlock()
}

// SetUbuntuProStatusPath overrides /var/lib/ubuntu-advantage/status.json (for tests).
func (c *VulnsCollector) SetUbuntuProStatusPath(path string) {
	c.mu.Lock()
	c.ubuntuProStatusPath = path
	c.mu.Unlock()
}

// SetRunningKernelReleaseFunc overrides running kernel release detection (for tests).
func (c *VulnsCollector) SetRunningKernelReleaseFunc(fn func() string) {
	c.mu.Lock()
	c.runningKernelReleaseFn = fn
	c.mu.Unlock()
}

// Name returns the collector identifier.
func (c *VulnsCollector) Name() string { return "vulns" }

// Interval returns the polling interval.
func (c *VulnsCollector) Interval() time.Duration { return c.interval }

// Generation returns a monotonically increasing counter incremented whenever
// the latest vulnerability findings slice is updated.
func (c *VulnsCollector) Generation() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.generation
}

// LastScanComplete reports true ONLY when the most recent Collect ran a fresh
// OSV scan (not a stale cache fallback) with err == nil and partial == false.
func (c *VulnsCollector) LastScanComplete() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastScanComplete
}

// LatestVulns returns the latest matched vulnerability findings.
func (c *VulnsCollector) LatestVulns() []core.VulnFinding {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]core.VulnFinding, len(c.latest))
	copy(out, c.latest)
	return out
}

// Collect inventories live packages/binaries, fetches CISA KEV + OSV.dev batch matches,
// caches results locally, and emits signals for high/critical/KEV findings.
func (c *VulnsCollector) Collect(ctx context.Context) ([]core.Signal, error) {
	c.mu.RLock()
	invFn := c.inventoryFn
	c.mu.RUnlock()

	var pkgs []PackageRef
	if invFn != nil {
		pkgs = invFn(ctx)
	} else {
		pkgs = c.CollectInventory(ctx)
	}
	if len(pkgs) == 0 {
		c.mu.Lock()
		c.lastScanComplete = false
		c.mu.Unlock()
		return nil, nil
	}

	kevSet, kevErr := c.FetchCISAKEV(ctx)
	if kevErr == nil && len(kevSet) > 0 {
		fetchedAt := c.now()
		c.mu.Lock()
		c.kevSet = kevSet
		c.kevUpdatedAt = fetchedAt
		c.kevLoaded = true
		c.mu.Unlock()
		c.saveKEVCache(kevSet)
	} else {
		kevSet = c.getOrLoadKEVCache()
	}

	findings, partial, err := c.queryOSVBatchInternal(ctx, pkgs, kevSet)
	if err != nil {
		// Fall back to cached findings if offline, without marking scan complete or wiping caches.
		if cached := c.loadCache(); len(cached) > 0 {
			c.mu.Lock()
			c.latest = cached
			c.generation++
			c.lastScanComplete = false
			c.lastQueryPartial = true
			c.mu.Unlock()
			return nil, nil
		}
		c.mu.Lock()
		c.lastScanComplete = false
		c.lastQueryPartial = true
		c.mu.Unlock()
		return nil, err
	}

	c.mu.Lock()
	c.latest = findings
	c.generation++
	c.lastScanComplete = !partial
	c.lastQueryPartial = partial
	if len(kevSet) > 0 {
		c.kevSet = kevSet
	}
	c.mu.Unlock()

	// Never overwrite vulns-cache.json on partial OSV scans.
	if !partial {
		c.saveCache(findings)
	}

	return c.aggregateSignals(findings, time.Now().UTC()), nil
}

// SetOSReleasePath overrides the path read to detect Ubuntu vs Debian (for tests).
func (c *VulnsCollector) SetOSReleasePath(path string) {
	c.mu.Lock()
	c.osReleasePath = path
	c.mu.Unlock()
}

func vulnSeverity(vf core.VulnFinding) core.Severity {
	if vf.KEV && vf.Exposed {
		return core.SeverityCritical
	}
	if vf.KEV || vf.CVSS >= 8.0 || (vf.Exposed && vf.CVSS >= 7.0) {
		return core.SeverityHigh
	}
	if !vf.KEV && !vf.Exposed && vf.CVSS < 4.0 {
		return core.SeverityInfo
	}
	return core.SeverityWarn
}

// vulnBucketDigest computes a deterministic 16-char sha256 hex digest over the
// sorted findings in a severity bucket so signalStateKey detects newly added CVEs.
func vulnBucketDigest(group []core.VulnFinding) string {
	items := make([]string, len(group))
	for i, vf := range group {
		items[i] = fmt.Sprintf("%s|%s|%s|%t|%t", vf.CVE, vf.Pkg, vf.Version, vf.KEV, vf.Exposed)
	}
	sort.Strings(items)
	sum := sha256.Sum256([]byte(strings.Join(items, "\n")))
	return hex.EncodeToString(sum[:8])
}

// aggregateSignals collapses individual findings into at most 1 signal per severity tier
// (critical, high, warn) so an initial scan never triggers a signal storm.
func (c *VulnsCollector) aggregateSignals(findings []core.VulnFinding, now time.Time) []core.Signal {
	if len(findings) == 0 {
		return nil
	}
	buckets := map[core.Severity][]core.VulnFinding{
		core.SeverityCritical: nil,
		core.SeverityHigh:     nil,
		core.SeverityWarn:     nil,
	}
	for _, vf := range findings {
		sev := vulnSeverity(vf)
		buckets[sev] = append(buckets[sev], vf)
	}

	order := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityWarn}
	var signals []core.Signal
	for _, sev := range order {
		group := buckets[sev]
		if len(group) == 0 {
			continue
		}
		digest := vulnBucketDigest(group)
		if len(group) == 1 {
			vf := group[0]
			signals = append(signals, core.Signal{
				Source:         "vulns",
				NodeID:         c.nodeID,
				Fingerprint:    fmt.Sprintf("vuln:%s:%s:%s", c.nodeID, vf.CVE, vf.Pkg),
				Title:          fmt.Sprintf("Vulnerability %s in %s %s (exposed=%v, KEV=%v)", vf.CVE, vf.Pkg, vf.Version, vf.Exposed, vf.KEV),
				Severity:       sev,
				ForceImmediate: vf.KEV && vf.Exposed,
				RawData: map[string]any{
					"cve":             vf.CVE,
					"pkg":             vf.Pkg,
					"version":         vf.Version,
					"ecosystem":       vf.Ecosystem,
					"service":         vf.Service,
					"exposed":         vf.Exposed,
					"kev":             vf.KEV,
					"cvss":            vf.CVSS,
					"patch_available": vf.PatchAvailable,
					"patch_version":   vf.PatchVersion,
					"count":           1,
					"digest":          digest,
				},
				TS: now,
			})
			continue
		}

		kevCount, exposedCount, patchableCount := 0, 0, 0
		for _, vf := range group {
			if vf.KEV {
				kevCount++
			}
			if vf.Exposed {
				exposedCount++
			}
			if vf.PatchAvailable {
				patchableCount++
			}
		}

		// Pick up to 5 representative findings prioritizing KEV and exposed packages.
		const maxSamples = 5
		picked := make([]core.VulnFinding, 0, maxSamples)
		used := make([]bool, len(group))
		for pass := 0; pass < 3 && len(picked) < maxSamples; pass++ {
			for i, vf := range group {
				if used[i] || len(picked) >= maxSamples {
					continue
				}
				match := (pass == 0 && vf.KEV && vf.Exposed) ||
					(pass == 1 && (vf.KEV || vf.Exposed)) ||
					(pass == 2)
				if match {
					used[i] = true
					picked = append(picked, vf)
				}
			}
		}

		sampleLabels := make([]string, 0, len(picked))
		samples := make([]map[string]any, 0, len(picked))
		for _, vf := range picked {
			sampleLabels = append(sampleLabels, fmt.Sprintf("%s (%s)", vf.CVE, vf.Pkg))
			samples = append(samples, map[string]any{
				"cve":             vf.CVE,
				"pkg":             vf.Pkg,
				"version":         vf.Version,
				"ecosystem":       vf.Ecosystem,
				"exposed":         vf.Exposed,
				"kev":             vf.KEV,
				"cvss":            vf.CVSS,
				"patch_available": vf.PatchAvailable,
				"patch_version":   vf.PatchVersion,
			})
		}
		summary := strings.Join(sampleLabels, ", ")
		if rem := len(group) - len(picked); rem > 0 {
			summary = fmt.Sprintf("%s (+%d more)", summary, rem)
		}

		signals = append(signals, core.Signal{
			Source:         "vulns",
			NodeID:         c.nodeID,
			Fingerprint:    fmt.Sprintf("vuln:%s:summary:%s", c.nodeID, sev),
			Title:          fmt.Sprintf("%d %s vulnerabilities detected (%d KEV, %d exposed): %s", len(group), sev, kevCount, exposedCount, summary),
			Severity:       sev,
			ForceImmediate: sev == core.SeverityCritical,
			RawData: map[string]any{
				"severity":        string(sev),
				"count":           len(group),
				"kev_count":       kevCount,
				"exposed_count":   exposedCount,
				"patchable_count": patchableCount,
				"samples":         samples,
				"digest":          digest,
			},
			TS: now,
		})
	}
	return signals
}
